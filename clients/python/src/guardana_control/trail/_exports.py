"""The two files the verifier reads: an evidence export and the checkpoint export."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from . import _members
from ._checkpoint import Envelope, parse_envelope
from ._errors import BoundError, InputError
from ._line import MAX_LINE_BYTES

# The formats are named under the dotted form of the package's name.
NAMESPACE: Final = __name__.partition(".")[0].replace("_", ".")
EVIDENCE_FORMAT: Final = NAMESPACE + ".evidence-export"
EVIDENCE_MAJOR: Final = "1"
CHECKPOINT_FORMAT: Final = NAMESPACE + ".checkpoint-export"
CHECKPOINT_MAJOR: Final = "0"

MAX_EVIDENCE_LINE_BYTES: Final = MAX_LINE_BYTES + 4096
MAX_EXPORT_LINE_BYTES: Final = MAX_LINE_BYTES + 4096
MAX_LOG_BYTES: Final = 4096
MAX_MINOR_DIGITS: Final = 9

GAP_REASONS: Final = (
    "malformed",
    "too_long",
    "unsupported_version",
    "conflicting_event_id",
    "carriage_return",
    "partial_tail",
)

_RECORD_MEMBERS: Final = {
    "header": (
        ("type", "format", "version", "file", "source", "pruned_before", "query"),
        ("type", "format", "version", "file", "query"),
    ),
    "event": (("type", "offset", "cursor", "event"),) * 2,
    "gap": (("type", "offset", "cursor", "reason"), ("type", "offset", "reason")),
    "duplicate": (("type", "offset", "event_id", "first_offset"),) * 2,
    "trailer": (
        (
            "type",
            "next_cursor",
            "end_reached",
            "tail_bytes",
            "writer_held",
            "counts",
            "scanned_bytes",
            "dedup_scope",
        ),
        (
            "type",
            "end_reached",
            "tail_bytes",
            "writer_held",
            "counts",
            "scanned_bytes",
            "dedup_scope",
        ),
    ),
}
_QUERY_MEMBERS: Final = (
    "after",
    "limit",
    "max_bytes",
    "request",
    "run",
    "tenant",
    "project",
    "kind",
)
_COUNTED: Final = ("event", "gap", "duplicate")


@dataclass(frozen=True)
class Filters:
    requests: tuple[str, ...] = ()
    runs: tuple[str, ...] = ()
    tenants: tuple[str, ...] = ()
    projects: tuple[str, ...] = ()
    kinds: tuple[str, ...] = ()


@dataclass
class EvidenceExport:
    """What the verifier reads of one evidence export; each event as its bytes stand."""

    source: str = ""
    pruned_before: int = 0
    after: str = ""
    filters: Filters = field(default_factory=Filters)
    events: list[bytes] = field(default_factory=list)
    gaps: int = 0
    duplicates: int = 0
    next_cursor: str = ""
    end_reached: bool = False


@dataclass(frozen=True)
class CheckpointExport:
    """A checkpoint export: where it starts, its envelopes, and what its trailer says follows."""

    pruned_before: int
    envelopes: tuple[Envelope, ...]
    after: int
    end_reached: bool
    next: int


def of_major(version: str, major: str) -> bool:
    """Whether version is MAJOR.MINOR of this major, the minor plain decimal of at most 9 digits."""
    head, dot, minor = version.partition(".")
    return (
        dot == "."
        and head == major
        and 0 < len(minor) <= MAX_MINOR_DIGITS
        and minor.isascii()
        and minor.isdigit()
        and not (len(minor) > 1 and minor[0] == "0")
    )


def _lines(data: bytes, bound: int) -> list[bytes]:
    """The lines of data without their line ends; each within bound, the last one ended."""
    lines = data.split(b"\n")
    if lines[-1] != b"":
        if len(lines[-1]) > bound:
            raise InputError(f"line {len(lines)}: past {bound} bytes")
        raise InputError(f"line {len(lines)}: cut short: no line end")
    lines.pop()
    for number, line in enumerate(lines, start=1):
        if len(line) > bound:
            raise InputError(f"line {number}: past {bound} bytes")
    return lines


class _EvidenceReader:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.export = EvidenceExport()
        self.counts = dict.fromkeys(_COUNTED, 0)
        self.header = False
        self.trailer = False

    def record(self, raw: bytes) -> None:
        text = _members.text_of(raw)
        found = dict(_members.scan(text))
        if "type" not in found:
            raise InputError("type: required")
        kind = _members.as_string(found["type"], "type")
        if self.trailer:
            raise InputError("a record after the trailer")
        if not self.header and kind != "header":
            raise InputError("the first record is not the header")
        if self.header and kind == "header":
            raise InputError("a second header")
        if kind not in _RECORD_MEMBERS:
            raise InputError("type: not a record type this reader knows")
        allowed, required = _RECORD_MEMBERS[kind]
        members = _members.members(text, allowed, required)
        getattr(self, "_" + kind)(members)
        if kind in self.counts:
            self.counts[kind] += 1

    def _header(self, m: dict[str, str]) -> None:
        if _members.as_string(m["format"], "format") != EVIDENCE_FORMAT:
            raise InputError(f"format: not {EVIDENCE_FORMAT}")
        version = _members.as_string(m["version"], "version")
        if not of_major(version, EVIDENCE_MAJOR):
            raise InputError(f"version: not of major {EVIDENCE_MAJOR}")
        _members.as_string(m["file"], "file")
        if "source" in m:
            self.export.source = _members.as_string(m["source"], "source")
            if self.export.source == "":
                raise InputError("source: empty")
        if "pruned_before" in m:
            self.export.pruned_before = _members.count(m["pruned_before"], "pruned_before")
        elif not version.endswith(".0"):
            raise InputError("pruned_before: required from minor 1")
        self._query(m["query"])
        self.header = True

    def _query(self, raw: str) -> None:
        m = _members.members(raw, _QUERY_MEMBERS, ("limit",))
        _members.count(m["limit"], "limit")
        if "max_bytes" in m:
            _members.count(m["max_bytes"], "max_bytes")
        if "after" in m:
            self.export.after = _members.as_string(m["after"], "after")
            if self.export.after == "":
                raise InputError("after: empty")
        self.export.filters = Filters(
            *(
                _members.strings(m[name], name) if name in m else ()
                for name in ("request", "run", "tenant", "project", "kind")
            )
        )

    def _event(self, m: dict[str, str]) -> None:
        _members.count(m["offset"], "offset")
        if _members.as_string(m["cursor"], "cursor") == "":
            raise InputError("cursor: empty")
        if len(self.export.events) >= self.limit:
            raise BoundError(f"more than {self.limit} events")
        self.export.events.append(_members.bytes_of(m["event"]))

    def _gap(self, m: dict[str, str]) -> None:
        _members.count(m["offset"], "offset")
        if _members.as_string(m["reason"], "reason") not in GAP_REASONS:
            raise InputError("reason: not one the format names")
        self.export.gaps += 1

    def _duplicate(self, m: dict[str, str]) -> None:
        _members.count(m["offset"], "offset")
        _members.count(m["first_offset"], "first_offset")
        self.export.duplicates += 1

    def _trailer(self, m: dict[str, str]) -> None:
        if "next_cursor" in m:
            self.export.next_cursor = _members.as_string(m["next_cursor"], "next_cursor")
            if self.export.next_cursor == "":
                raise InputError("next_cursor: empty")
        self.export.end_reached = _members.flag(m["end_reached"], "end_reached")
        _members.flag(m["writer_held"], "writer_held")
        _members.count(m["tail_bytes"], "tail_bytes")
        _members.count(m["scanned_bytes"], "scanned_bytes")
        counts = _members.members(m["counts"], _COUNTED, _COUNTED)
        for name in _COUNTED:
            if _members.count(counts[name], name) != self.counts[name]:
                raise InputError(f"counts: {name} does not count the records read")
        self.trailer = True


def read_evidence_export(data: bytes, limit: int) -> EvidenceExport:
    """An evidence export of at most limit events, or InputError or BoundError.

    The verifier parses each event later; here its bytes are only kept.
    """
    reader = _EvidenceReader(limit)
    for number, raw in enumerate(_lines(data, MAX_EVIDENCE_LINE_BYTES), start=1):
        try:
            reader.record(raw)
        except InputError as exc:
            raise InputError(f"line {number}: {exc}") from None
        except BoundError as exc:
            raise BoundError(f"line {number}: {exc}") from None
    if not reader.trailer:
        raise InputError("cut short before its trailer")
    return reader.export


def _checkpoint_header(raw: bytes) -> tuple[int, int]:
    names = ("type", "format", "version", "log", "pruned_before", "after")
    m = _members.members(_members.text_of(raw), names, names)
    if _members.as_string(m["type"], "type") != "header":
        raise InputError("the first record is not the header")
    if _members.as_string(m["format"], "format") != CHECKPOINT_FORMAT:
        raise InputError(f"format: not {CHECKPOINT_FORMAT}")
    if not of_major(_members.as_string(m["version"], "version"), CHECKPOINT_MAJOR):
        raise InputError(f"version: not of major {CHECKPOINT_MAJOR}")
    if _members.decoded_length(_members.as_string(m["log"], "log")) > MAX_LOG_BYTES:
        raise InputError(f"log: over {MAX_LOG_BYTES} bytes")
    return _members.count(m["pruned_before"], "pruned_before"), _members.count(m["after"], "after")


def _only(m: dict[str, str], *names: str) -> None:
    if set(m) != set(names):
        raise InputError("not the members its type has")


class _CheckpointReader:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.envelopes: list[Envelope] = []
        self.trailer: tuple[bool, int] | None = None

    def record(self, raw: bytes) -> None:
        m = _members.members(
            _members.text_of(raw), ("type", "envelope", "end_reached", "next"), ("type",)
        )
        if self.trailer is not None:
            raise InputError("a record after the trailer")
        kind = _members.as_string(m["type"], "type")
        if kind == "checkpoint":
            if len(self.envelopes) >= self.limit:
                raise BoundError(f"more than {self.limit} checkpoints")
            _only(m, "type", "envelope")
            self.envelopes.append(parse_envelope(_members.bytes_of(m["envelope"])))
        elif kind == "trailer":
            _only(m, "type", "end_reached", "next")
            self.trailer = (
                _members.flag(m["end_reached"], "end_reached"),
                _members.count(m["next"], "next"),
            )
        else:
            raise InputError("type: not a record type this reader knows")


def read_checkpoint_export(data: bytes, limit: int) -> CheckpointExport:
    """A checkpoint export of at most limit envelopes; their order and content are judged later."""
    lines = _lines(data, MAX_EXPORT_LINE_BYTES)
    if not lines:
        raise InputError("no header")
    reader = _CheckpointReader(limit)
    for number, raw in enumerate(lines, start=1):
        try:
            if number == 1:
                pruned_before, after = _checkpoint_header(raw)
            else:
                reader.record(raw)
        except InputError as exc:
            raise InputError(f"line {number}: {exc}") from None
    if reader.trailer is None:
        raise InputError("cut short before its trailer")
    end_reached, next_seq = reader.trailer
    return CheckpointExport(pruned_before, tuple(reader.envelopes), after, end_reached, next_seq)
