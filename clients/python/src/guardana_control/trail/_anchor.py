"""The checkpoint anchor: its reader, its checks against the plane keys, and its verdicts."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, Final

from . import _checkpoint, _members
from ._checkpoint import PAYLOAD_TYPE, Envelope, parse_envelope, signature_holds
from ._errors import InputError
from ._exports import MAX_MINOR_DIGITS, NAMESPACE
from ._text import check_id, digest, quote_ascii

if TYPE_CHECKING:
    from ._report import Key

ANCHOR_FORMAT: Final = NAMESPACE + ".checkpoint-anchor"
ANCHOR_VERSION: Final = "1.0"
ANCHOR_MAJOR: Final = "1"
MAX_ANCHOR_PLANES: Final = 64
MAX_ANCHOR_ENVELOPES: Final = 16
MAX_ANCHOR_BYTES: Final = 4 << 20

_TOP: Final = ("format", "version", "planes")
_PLANE: Final = ("plane_id", "tenant_id", "project_id", "sequence", "envelopes", "pruned_through")


@dataclass(frozen=True)
class AnchoredPlane:
    """One plane of an anchor: what it states, unsigned, and the envelopes at its sequence."""

    plane: str
    tenant: str
    project: str
    sequence: int
    envelopes: tuple[Envelope, ...]
    pruned_through: int | None = None


@dataclass(frozen=True)
class Anchor:
    planes: tuple[AnchoredPlane, ...]


class AnchorVerdict(IntEnum):
    """An anchor's verdict on one expected plane; the zero value is unknown, never a match."""

    UNKNOWN = 0
    MATCHED = 1
    CONTRADICTED = 2
    NOT_CHECKABLE = 3

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class AnchorResult:
    """An anchor's verdict on one plane, and the checkpoints it saw below the export's lowest.

    gone_from through gone_to, 0 when none, were pruned or removed; the anchor cannot tell which.
    """

    plane: str
    verdict: AnchorVerdict
    sequence: int
    envelopes: int
    gone_from: int = 0
    gone_to: int = 0


def _decimal(text: str) -> bool:
    return (
        0 < len(text) <= MAX_MINOR_DIGITS
        and text.isascii()
        and text.isdigit()
        and not (len(text) > 1 and text[0] == "0")
    )


def _version(version: str) -> None:
    major, dot, minor = version.partition(".")
    if not dot or not _decimal(major) or not _decimal(minor):
        raise InputError("version: not MAJOR.MINOR")
    if major != ANCHOR_MAJOR:
        raise InputError(f"version {version}: major {major} is not one this reader reads")
    if version != ANCHOR_VERSION:
        raise InputError(
            f"version {version}: a minor this reader does not know; it reads {ANCHOR_VERSION}"
        )


def _list(raw: str, name: str, most: int) -> list[str]:
    try:
        values = _members.elements(raw)
    except InputError:
        values = []
    if not 0 < len(values) <= most:
        raise InputError(f"{name}: not a list of 1 to {most}")
    return values


def _plane(raw: str) -> AnchoredPlane:
    m = _members.members(raw, _PLANE, _PLANE[:5])
    ids = []
    for name in _PLANE[:3]:
        value = _members.as_string(m[name], name)
        check_id(value, name)
        ids.append(value)
    sequence = _members.count(m["sequence"], "sequence")
    if sequence == 0:
        raise InputError("sequence: not a count from 1")
    pruned = None
    if "pruned_through" in m:
        pruned = _members.count(m["pruned_through"], "pruned_through")
        if pruned >= sequence:
            raise InputError("pruned_through: not below the anchored sequence")
    envelopes = []
    for i, line in enumerate(_list(m["envelopes"], "envelopes", MAX_ANCHOR_ENVELOPES), start=1):
        try:
            envelopes.append(parse_envelope(_members.bytes_of(line)))
        except InputError as exc:
            raise InputError(f"envelope {i}: {exc}") from None
    return AnchoredPlane(ids[0], ids[1], ids[2], sequence, tuple(envelopes), pruned)


def read_anchor(data: bytes) -> Anchor:
    """An anchor of version 1.0; its signatures and payloads are checked by check_anchor."""
    if len(data) > MAX_ANCHOR_BYTES:
        raise InputError(f"past {MAX_ANCHOR_BYTES} bytes")
    top = _members.members(_members.text_of(data), _TOP, _TOP)
    if _members.as_string(top["format"], "format") != ANCHOR_FORMAT:
        raise InputError(f"format: not {ANCHOR_FORMAT}")
    _version(_members.as_string(top["version"], "version"))
    planes: list[AnchoredPlane] = []
    for i, raw in enumerate(_list(top["planes"], "planes", MAX_ANCHOR_PLANES), start=1):
        try:
            plane = _plane(raw)
            if planes and plane.plane.encode("utf-8") <= planes[-1].plane.encode("utf-8"):
                raise InputError("plane_id: not after the plane before it")
        except InputError as exc:
            raise InputError(f"plane {i}: {exc}") from None
        planes.append(plane)
    return Anchor(tuple(planes))


def _refusal(tenant: str, project: str, plane: AnchoredPlane, key: Key, envelope: Envelope) -> str:
    if envelope.payload_type != PAYLOAD_TYPE:
        return f"not of payload type {PAYLOAD_TYPE}"
    try:
        checkpoint = _checkpoint.decode(envelope.payload)
    except InputError as exc:
        return f"the payload: {exc}"
    if not signature_holds(envelope, key.id, key.public):
        return "the signature does not verify under the --plane key"
    stated = (plane.plane, plane.tenant, plane.project, plane.sequence)
    signed = (
        checkpoint.plane_id,
        checkpoint.tenant_id,
        checkpoint.project_id,
        checkpoint.sequence,
    )
    if signed != stated:
        return (
            "the signed payload names another plane, tenant, project or sequence"
            " than the anchor states"
        )
    if (checkpoint.tenant_id, checkpoint.project_id) != (tenant, project):
        return "a checkpoint of another tenant or project than the verified one"
    return ""


def check_anchor(
    anchor: Anchor | None, tenant: str, project: str, planes: Mapping[str, Key]
) -> dict[str, list[bytes]]:
    """Each anchored plane's payloads, once every envelope verified; InputError otherwise."""
    out: dict[str, list[bytes]] = {}
    if anchor is None:
        return out
    for plane in anchor.planes:
        name = quote_ascii(plane.plane)
        key = planes.get(plane.plane)
        if key is None:
            raise InputError(f"the anchor holds plane {name}, and no --plane key is given for it")
        if plane.plane in out or not plane.envelopes:
            raise InputError(f"the anchor holds plane {name} twice or with no envelope")
        payloads: list[bytes] = []
        for i, envelope in enumerate(plane.envelopes, start=1):
            problem = _refusal(tenant, project, plane, key, envelope)
            if problem:
                raise InputError(f"the anchor's plane {name}, envelope {i}: {problem}")
            if envelope.payload in payloads:
                raise InputError(f"the anchor's plane {name} holds one payload twice")
            payloads.append(envelope.payload)
        out[plane.plane] = payloads
    return out


@dataclass(frozen=True)
class Held:
    """An accepted checkpoint of the export as the anchor's verdict reads it."""

    sequence: int
    payload: bytes
    digest: str
    prev: str


def _reaches(held: Sequence[Held], newest: int, sequence: int, want: str) -> bool:
    """Whether previous digests, followed down from every checkpoint at newest, name want."""
    at: dict[int, list[Held]] = {}
    for h in held:
        at.setdefault(h.sequence, []).append(h)
    names = {h.digest for h in at.get(newest, [])}
    for s in range(newest, sequence, -1):
        below = {h.prev for h in at.get(s, []) if h.digest in names}
        if not below:
            return False
        names = below
    return want in names


def verdict(
    payloads: Sequence[bytes], sequence: int, held: Sequence[Held], head_pruned: bool
) -> AnchorVerdict:
    """The anchor's verdict on one plane over the plane's accepted checkpoints."""
    if not payloads:
        return AnchorVerdict.NOT_CHECKABLE
    if len(payloads) > 1:
        return AnchorVerdict.CONTRADICTED
    if not held:
        return AnchorVerdict.NOT_CHECKABLE
    if head_pruned and sequence < min(h.sequence for h in held):
        return AnchorVerdict.NOT_CHECKABLE
    found = any(h.sequence == sequence and h.payload == payloads[0] for h in held)
    newest = max(h.sequence for h in held)
    if not found or not _reaches(held, newest, sequence, digest(payloads[0])):
        return AnchorVerdict.CONTRADICTED
    return AnchorVerdict.MATCHED


def gone(plane: AnchoredPlane, lowest: int) -> tuple[int, int]:
    """The checkpoints the anchor's log held past its unsigned prune mark that lie below lowest."""
    start = 1
    if plane.pruned_through is not None:
        if plane.pruned_through >= plane.sequence:
            return 0, 0
        start = plane.pruned_through + 1
    if lowest <= start:
        return 0, 0
    return start, min(lowest - 1, plane.sequence)


def judge(
    anchor: Anchor,
    payloads: Mapping[str, list[bytes]],
    held: Mapping[str, list[Held]],
    planes: Sequence[str],
    head_pruned: bool,
) -> tuple[AnchorResult, ...]:
    """The anchor's verdict on every expected plane, in id order."""
    anchored = {p.plane: p for p in anchor.planes}
    out = []
    for plane in sorted(planes):
        mine = payloads.get(plane, [])
        mine_held = held.get(plane, [])
        sequence = anchored[plane].sequence if plane in anchored else 0
        span = (0, 0)
        if mine and mine_held:
            span = gone(anchored[plane], min(h.sequence for h in mine_held))
        out.append(
            AnchorResult(
                plane,
                verdict(mine, sequence, mine_held, head_pruned),
                sequence,
                len(mine),
                *span,
            )
        )
    return tuple(out)
