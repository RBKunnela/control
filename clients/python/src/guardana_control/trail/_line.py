"""One evidence line: the checks it must pass and the members the verifier reads."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, TypeGuard

from . import _members
from ._errors import InputError
from ._text import digest, needs_escape, utf8_valid

# 3 x the contract's largest envelope, 262,144 bytes.
MAX_LINE_BYTES: Final = 786_432

EVENT_KINDS: Final = (
    "EVENT_KIND_UNSPECIFIED",
    "EVENT_KIND_ACTION_PROPOSED",
    "EVENT_KIND_POLICY_DECIDED",
    "EVENT_KIND_APPROVAL_REQUESTED",
    "EVENT_KIND_APPROVAL_DECIDED",
    "EVENT_KIND_ACTION_STARTED",
    "EVENT_KIND_ACTION_COMPLETED",
    "EVENT_KIND_ACTION_FAILED",
    "EVENT_KIND_ACTION_BLOCKED",
    "EVENT_KIND_APPROVAL_EXPIRED",
    "EVENT_KIND_FINDING_RAISED",
    "EVENT_KIND_POLICY_RELOADED",
)
ACTION_PROPOSED: Final = EVENT_KINDS[1]

ENFORCEMENT_MODES: Final = (
    "ENFORCEMENT_MODE_UNSPECIFIED",
    "ENFORCEMENT_MODE_OBSERVE",
    "ENFORCEMENT_MODE_SHADOW",
    "ENFORCEMENT_MODE_WARN",
    "ENFORCEMENT_MODE_APPROVE",
    "ENFORCEMENT_MODE_ENFORCE",
    "ENFORCEMENT_MODE_LOCKDOWN",
)

# The Event message's fields by proto name and JSON name.
_STRINGS: Final = {
    "event_id": "eventId",
    "request_id": "requestId",
    "run_id": "runId",
    "project_id": "projectId",
    "tenant_id": "tenantId",
    "schema_version": "schemaVersion",
    "execution_id": "executionId",
    "prev_event_id": "prevEventId",
    "prev_event_digest": "prevEventDigest",
}
_ENUMS: Final = {
    "kind": ("kind", EVENT_KINDS),
    "enforcement_mode": ("enforcementMode", ENFORCEMENT_MODES),
}
_PAYLOADS: Final = ("proposed", "decision", "approval", "result", "finding", "policy")
_TIMESTAMPS: Final = {"occurred_at": "occurredAt"}

_TIMESTAMP: Final = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(?:Z|([+-])([01][0-9]|2[0-4]):([0-5][0-9]|60))"
)
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


@dataclass(frozen=True)
class Timestamp:
    """A point in time as seconds since 1970 and nanoseconds, in the protobuf range."""

    seconds: int
    nanos: int

    def rfc3339_nano(self) -> str:
        """The time in UTC as Go's time.RFC3339Nano writes it: trailing zeros dropped."""
        when = _EPOCH + timedelta(seconds=self.seconds)
        text = when.strftime("%Y-%m-%dT%H:%M:%S")
        if self.nanos:
            text += "." + f"{self.nanos:09d}".rstrip("0")
        return text + "Z"


def parse_timestamp(text: str, name: str) -> Timestamp:
    """An RFC 3339 time as protojson reads a Timestamp: Z or an offset, up to nine digits."""
    parts = _TIMESTAMP.fullmatch(text)
    if parts is None:
        raise InputError(f"{name}: not a timestamp")
    year, month, day, hour, minute, second, fraction, sign, off_h, off_m = parts.groups()
    try:
        when = datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=UTC
        )
    except ValueError as exc:
        raise InputError(f"{name}: not a timestamp") from exc
    seconds = (when - _EPOCH) // timedelta(seconds=1)
    if sign is not None:
        offset = int(off_h) * 3600 + int(off_m) * 60
        seconds = seconds - offset if sign == "+" else seconds + offset
    stamp = Timestamp(seconds, int((fraction or "").ljust(9, "0")))
    check_timestamp(stamp, name)
    return stamp


# 0001-01-01T00:00:00Z and 9999-12-31T23:59:59Z.
_MIN_SECONDS: Final = -62_135_596_800
_MAX_SECONDS: Final = 253_402_300_799
_MAX_NANOS: Final = 999_999_999


def check_timestamp(stamp: Timestamp, name: str) -> None:
    if not _MIN_SECONDS <= stamp.seconds <= _MAX_SECONDS or not 0 <= stamp.nanos <= _MAX_NANOS:
        raise InputError(f"{name}: a time out of range")


@dataclass(frozen=True)
class Line:
    """A present evidence line: its bytes, their digest and what the verifier reads of the event."""

    raw: bytes
    digest: str
    event_id: str
    request_id: str
    run_id: str
    tenant_id: str
    project_id: str
    kind: str
    prev_event_id: str
    link: str


def _is_string(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and not isinstance(value, _members.Number)


def _enum(value: object, names: tuple[str, ...], name: str) -> str:
    """An enum member as a declared name, or an int32 read as Go names an undeclared one."""
    if isinstance(value, _members.Number):
        number = _members.integral(value, signed=True)
        if number is not None and -(1 << 31) <= number < 1 << 31:
            return names[number] if 0 <= number < len(names) else str(number)
    elif isinstance(value, str) and value in names:
        return value
    raise InputError(f"{name}: not a member of its enum")


def _event(value: object) -> dict[str, object]:
    """The event's members by proto name: each known, each once under either name."""
    if not isinstance(value, dict):
        raise InputError("the event is not a JSON object")
    names = {**{j: p for p, j in _STRINGS.items()}, **{p: p for p in _STRINGS}}
    names.update({j: p for p, (j, _) in _ENUMS.items()} | {p: p for p in _ENUMS})
    names.update({j: p for p, j in _TIMESTAMPS.items()} | {p: p for p in _TIMESTAMPS})
    names.update({p: p for p in _PAYLOADS})
    out: dict[str, object] = {}
    for member, member_value in value.items():
        field = names.get(member)
        if field is None:
            raise InputError("the event holds a member the Event message does not have")
        if field in out:
            raise InputError(f"the event gives {field} twice")
        out[field] = member_value
    if sum(p in out for p in _PAYLOADS) > 1:
        raise InputError("the event holds more than one payload")
    return out


def _fields(value: object) -> dict[str, str]:
    event = _event(value)
    read: dict[str, str] = {}
    for field in _STRINGS:
        member = event.get(field, "")
        if not _is_string(member) or not utf8_valid(member):
            raise InputError(f"the event's {field} is not a string")
        read[field] = member
    for field, (_, names) in _ENUMS.items():
        read[field] = _enum(event.get(field, _members.Number("0")), names, field)
    for field in _TIMESTAMPS:
        if field in event:
            stamp = event[field]
            if not _is_string(stamp):
                raise InputError(f"the event's {field} is not a timestamp")
            parse_timestamp(stamp, field)
    for field in _PAYLOADS:
        if field in event and not isinstance(event[field], dict):
            raise InputError(f"the event's {field} is not a message")
    return read


def parse_line(raw: bytes) -> Line:
    """An evidence line as the verifier reads it, or InputError.

    The bytes need not be the canonical spelling; they must hold no line end,
    no code point the encoder escapes left raw, no null, and an Event with no
    member it does not have.
    """
    if len(raw) > MAX_LINE_BYTES:
        raise InputError(f"an event line of {len(raw)} bytes, over {MAX_LINE_BYTES}")
    if b"\r" in raw or b"\n" in raw:
        raise InputError("a line end inside an event line")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError("an event line that is not valid UTF-8") from exc
    if any(needs_escape(c) for c in text):
        raise InputError("an event line holds raw a code point the encoder escapes")
    event = _members.loads(text, strict=True, numbers=True)
    if _members.holds_null(event):
        raise InputError("an event line holds a null")
    read = _fields(event)
    return Line(
        raw=raw,
        digest=digest(raw),
        event_id=read["event_id"],
        request_id=read["request_id"],
        run_id=read["run_id"],
        tenant_id=read["tenant_id"],
        project_id=read["project_id"],
        kind=read["kind"],
        prev_event_id=read["prev_event_id"],
        link=read["prev_event_digest"],
    )
