"""The verifier: the input, the exports' chaining, the lines, the checkpoints and their chain."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import pairwise

from . import _anchor, _checkpoint
from ._checkpoint import PAYLOAD_TYPE, Seal, signature_holds
from ._ed25519 import KEY_BYTES
from ._errors import BoundError, InputError
from ._exports import EvidenceExport
from ._judge import Judged, SealRef, Trail, judge
from ._line import EVENT_KINDS, Line, Timestamp, parse_line
from ._report import (
    BAD_SIGNATURE,
    FORK,
    GAP,
    MALFORMED,
    NO_CHECKPOINT,
    NO_START,
    OTHER_SCOPE,
    OUT_OF_ORDER,
    PREV_MISMATCH,
    REPLAY,
    UNEXPECTED_PLANE,
    Fault,
    Input,
    Limits,
    PlaneReport,
    Report,
    RequestReport,
)
from ._text import check_id, digest, id_problem

# Every kind but the unspecified one; a kind filter naming them all filters nothing.
_EVERY_KIND = frozenset(EVENT_KINDS[1:])


@dataclass(frozen=True)
class Accepted:
    """A checkpoint whose envelope verified under its plane's key and names the verified scope."""

    index: int
    plane: str
    sequence: int
    digest: str
    prev: str
    issued_at: Timestamp | None
    seals: tuple[Seal, ...]
    payload: bytes = b""


def _check_input(given: Input, limits: Limits) -> None:
    check_id(given.tenant, "tenant")
    check_id(given.project, "project")
    if not given.planes:
        raise InputError("no plane")
    if len(given.planes) > limits.planes:
        raise BoundError(f"more than {limits.planes} planes")
    for plane, key in given.planes.items():
        check_id(plane, "plane")
        if key.id == "" or len(key.public) != KEY_BYTES:
            raise InputError(f"plane {plane}: an empty key id or a key that is not 32 bytes")
    if len(given.checkpoints) > limits.checkpoints:
        raise BoundError(f"more than {limits.checkpoints} checkpoints")


def _check_chaining(given: Input, limits: Limits) -> None:
    exports = given.exports
    if not exports:
        raise InputError("no export")
    if len(exports) > limits.exports:
        raise BoundError(f"more than {limits.exports} exports")
    if exports[0].after != "":
        raise InputError("export 1 does not start at the start")
    if not exports[-1].end_reached:
        raise InputError("the last export did not reach the end")
    for i in range(1, len(exports)):
        before, this = exports[i - 1], exports[i]
        if before.end_reached or before.next_cursor == "" or this.after != before.next_cursor:
            raise InputError(f"export {i + 1} does not start where export {i} ended")
        if this.filters != exports[0].filters:
            raise InputError(f"export {i + 1} was made under other filters")
    filters = exports[0].filters
    if filters.tenants and given.tenant not in filters.tenants:
        raise InputError("the tenant filter leaves out the verified tenant")
    if filters.projects and given.project not in filters.projects:
        raise InputError("the project filter leaves out the verified project")


def _filter_sets(export: EvidenceExport) -> tuple[frozenset[str], ...]:
    f = export.filters
    return tuple(frozenset(v) for v in (f.requests, f.runs, f.tenants, f.projects, f.kinds))


def _left_out(line: Line, sets: tuple[frozenset[str], ...]) -> bool:
    values = (line.request_id, line.run_id, line.tenant_id, line.project_id, line.kind)
    return any(
        allowed and value not in allowed for allowed, value in zip(sets, values, strict=True)
    )


def _read_lines(given: Input, limits: Limits) -> tuple[dict[str, Line], set[str], int]:
    """The present lines by digest, those of the first segment, and the events read.

    An exact repeat of a line is counted and read once.
    """
    lines: dict[str, Line] = {}
    first: set[str] = set()
    requests: set[str] = set()
    events = 0
    same_source = True
    for export in given.exports:
        same_source = same_source and export.source == given.exports[0].source
        sets = _filter_sets(export)
        for raw in export.events:
            events += 1
            if events > limits.events:
                raise BoundError(f"more than {limits.events} events")
            line = parse_line(raw)
            if line.event_id == "" or line.request_id == "":
                raise InputError("an event with no event id or no request id")
            if line.tenant_id != given.tenant or line.project_id != given.project:
                raise InputError("an event of another tenant or project")
            if _left_out(line, sets):
                raise InputError("an event the export's filters leave out")
            if line.digest in lines:
                continue
            lines[line.digest] = line
            if same_source:
                first.add(line.digest)
            requests.add(line.request_id)
            if len(requests) > limits.requests:
                raise BoundError(f"more than {limits.requests} requests")
    return lines, first, events


def _judge_envelopes(given: Input, limits: Limits) -> tuple[list[Accepted], list[Fault]]:
    accepted: list[Accepted] = []
    faults: list[Fault] = []
    seals = 0
    for index, envelope in enumerate(given.checkpoints, start=1):
        if envelope.payload_type != PAYLOAD_TYPE:
            faults.append(Fault(MALFORMED, "", index))
            continue
        try:
            checkpoint = _checkpoint.decode(envelope.payload)
        except InputError:
            faults.append(Fault(MALFORMED, "", index))
            continue
        plane = checkpoint.plane_id
        at = (checkpoint.sequence, checkpoint.sequence)
        key = given.planes.get(plane)
        if key is None:
            faults.append(Fault(UNEXPECTED_PLANE, plane, index, *at))
            continue
        if not signature_holds(envelope, key.id, key.public):
            faults.append(Fault(BAD_SIGNATURE, plane, index, *at))
            continue
        if checkpoint.tenant_id != given.tenant or checkpoint.project_id != given.project:
            faults.append(Fault(OTHER_SCOPE, plane, index, *at))
            continue
        seals += len(checkpoint.seals)
        if seals > limits.seals:
            raise BoundError(f"more than {limits.seals} seals")
        accepted.append(
            Accepted(
                index=index,
                plane=plane,
                sequence=checkpoint.sequence,
                digest=digest(envelope.payload),
                prev=checkpoint.prev_checkpoint_digest,
                issued_at=checkpoint.issued_at,
                seals=checkpoint.seals,
                payload=envelope.payload,
            )
        )
    return accepted, faults


def _chain_faults(plane: str, mine: list[Accepted], head_pruned: bool) -> list[Fault]:
    """One plane's chain faults, in the order the report lists them."""
    if not mine:
        return [Fault(NO_CHECKPOINT, plane)]
    faults: list[Fault] = []
    seen: dict[int, list[str]] = {}
    highest = 0
    for c in mine:
        if c.sequence in seen:
            kind = REPLAY if c.digest in seen[c.sequence] else FORK
            faults.append(Fault(kind, plane, c.index, c.sequence, c.sequence))
        elif c.sequence < highest:
            faults.append(Fault(OUT_OF_ORDER, plane, c.index, c.sequence, c.sequence))
        seen.setdefault(c.sequence, []).append(c.digest)
        highest = max(highest, c.sequence)
    sequences = sorted(seen)
    if sequences[0] != 1 and not head_pruned:
        faults.append(Fault(NO_START, plane, 0, 1, sequences[0] - 1))
    for low, high in pairwise(sequences):
        if high > low + 1:
            faults.append(Fault(GAP, plane, 0, low + 1, high - 1))
    for c in mine:
        if c.sequence > 1 and c.sequence - 1 in seen and c.prev not in seen[c.sequence - 1]:
            faults.append(Fault(PREV_MISMATCH, plane, c.index, c.sequence, c.sequence))
    return faults


def _plane_report(plane: str, mine: list[Accepted], faults: list[Fault]) -> PlaneReport:
    count = sum(f.plane == plane for f in faults)
    if not mine:
        return PlaneReport(plane, 0, 0, 0, None, count)
    lowest = min(c.sequence for c in mine)
    newest = max(c.sequence for c in mine)
    issued = next(c.issued_at for c in mine if c.sequence == newest)
    return PlaneReport(plane, len(mine), lowest, newest, issued, count)


def verify(given: Input) -> Report:
    """Judges the exports against the checkpoints; InputError or BoundError when it cannot."""
    limits = given.limits.resolved()
    _check_input(given, limits)
    anchored = _anchor.check_anchor(given.anchor, given.tenant, given.project, given.planes)
    _check_chaining(given, limits)
    lines, first, events = _read_lines(given, limits)
    accepted, faults = _judge_envelopes(given, limits)
    head_pruned = given.head_pruned and given.exports[0].pruned_before > 0
    for plane in sorted(given.planes):
        mine = [c for c in accepted if c.plane == plane]
        faults += _chain_faults(plane, mine, head_pruned)
    planes = tuple(
        _plane_report(p, [c for c in accepted if c.plane == p], faults)
        for p in sorted(given.planes)
    )
    filters = given.exports[0].filters
    kinds = frozenset(filters.kinds)
    trail = Trail(
        lines=lines,
        first_segment=first,
        seals=[SealRef(c.plane, c.sequence, s) for c in accepted for s in c.seals],
        pruned=given.exports[0].pruned_before > 0,
        request_filter=frozenset(filters.requests) if filters.requests else None,
        partial=bool(filters.runs) or (bool(kinds) and not kinds >= _EVERY_KIND),
        requests_limit=limits.requests,
    )
    judged: list[Judged] = judge(trail)
    results: tuple[_anchor.AnchorResult, ...] = ()
    if given.anchor is not None:
        held = {
            p: [
                _anchor.Held(c.sequence, c.payload, c.digest, c.prev)
                for c in accepted
                if c.plane == p
            ]
            for p in given.planes
        }
        results = _anchor.judge(given.anchor, anchored, held, list(given.planes), head_pruned)
    return Report(
        requests=tuple(RequestReport(j.id, j.verdict, j.sealed, j.tail) for j in judged),
        faults=tuple(faults),
        planes=planes,
        events=events,
        gaps=sum(x.gaps for x in given.exports),
        duplicates=sum(x.duplicates for x in given.exports),
        anchored=given.anchor is not None,
        anchor=results,
    )


__all__ = ["id_problem", "verify"]
