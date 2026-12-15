"""A checkpoint: its payload, its rules, its canonical encoding and its DSSE envelope."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Final

from . import _ed25519, _members
from ._ed25519 import KEY_BYTES
from ._errors import InputError
from ._line import MAX_LINE_BYTES, Timestamp, check_timestamp, parse_timestamp
from ._text import id_problem, is_link, needs_escape, utf8_valid

PAYLOAD_TYPE: Final = "application/vnd.agent-checkpoint+json"
MAX_SEALS_PER_CHECKPOINT: Final = 255
MAX_KEY_ID_BYTES: Final = 256
# The envelope's member skeleton, the payload type, the longest key id and a
# signature's 88 base64 characters, taken from the line bound; what is left
# holds the payload in base64.
_SKELETON: Final = len('{"payloadType":"","payload":"","signatures":[{"keyid":"","sig":""}]}')
MAX_PAYLOAD_BYTES: Final = (
    (MAX_LINE_BYTES - (_SKELETON + len(PAYLOAD_TYPE) + MAX_KEY_ID_BYTES + 88)) // 4 * 3
)

_FIELDS: Final = {
    "planeId": "plane_id",
    "tenantId": "tenant_id",
    "projectId": "project_id",
    "sequence": "sequence",
    "prevCheckpointDigest": "prev_checkpoint_digest",
    "issuedAt": "issued_at",
    "seals": "seals",
}
_SEAL_FIELDS: Final = {
    "requestId": "request_id",
    "chainStartDigest": "chain_start_digest",
    "eventCount": "event_count",
    "lastLineDigest": "last_line_digest",
}


@dataclass(frozen=True)
class Seal:
    request_id: str
    chain_start_digest: str
    event_count: int
    last_line_digest: str


@dataclass(frozen=True)
class Checkpoint:
    plane_id: str = ""
    tenant_id: str = ""
    project_id: str = ""
    sequence: int = 0
    prev_checkpoint_digest: str = ""
    issued_at: Timestamp | None = None
    seals: tuple[Seal, ...] = ()


def _by_proto_name(value: object, json_names: dict[str, str], what: str) -> dict[str, object]:
    """A message's members by proto name, each known and given once under either name."""
    if not isinstance(value, dict):
        raise InputError(f"{what} is not a JSON object")
    known = {**json_names, **{p: p for p in json_names.values()}}
    out: dict[str, object] = {}
    for member, member_value in value.items():
        field = known.get(member)
        if field is None:
            raise InputError(f"{what} holds a member it does not have")
        if field in out:
            raise InputError(f"{what} gives {field} twice")
        out[field] = member_value
    return out


def _string(value: object, name: str) -> str:
    if not isinstance(value, str) or isinstance(value, _members.Number) or not utf8_valid(value):
        raise InputError(f"{name}: not a string")
    return value


def _uint64(value: object, name: str) -> int:
    """A uint64 as protojson reads one: a JSON number, or a string holding one, that is integral."""
    number = _members.integral(value) if isinstance(value, str) else None
    if number is None or number > _members.MAX_UINT64:
        raise InputError(f"{name}: not a uint64")
    return number


def _seal(value: object) -> Seal:
    fields = _by_proto_name(value, _SEAL_FIELDS, "a seal")
    return Seal(
        request_id=_string(fields.get("request_id", ""), "request_id"),
        chain_start_digest=_string(fields.get("chain_start_digest", ""), "chain_start_digest"),
        event_count=_uint64(fields.get("event_count", 0), "event_count"),
        last_line_digest=_string(fields.get("last_line_digest", ""), "last_line_digest"),
    )


def decode(payload: bytes) -> Checkpoint:
    """A checkpoint payload, held to the payload bound and to check, or InputError."""
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise InputError(f"a payload of {len(payload)} bytes, over {MAX_PAYLOAD_BYTES}")
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError("a payload that is not valid UTF-8") from exc
    value = _members.loads(text, strict=True, numbers=True)
    if _members.holds_null(value):
        raise InputError("a payload holds a null")
    fields = _by_proto_name(value, _FIELDS, "the checkpoint")
    issued = fields.get("issued_at")
    seals = fields.get("seals", [])
    if not isinstance(seals, list):
        raise InputError("seals: not a list")
    checkpoint = Checkpoint(
        plane_id=_string(fields.get("plane_id", ""), "plane_id"),
        tenant_id=_string(fields.get("tenant_id", ""), "tenant_id"),
        project_id=_string(fields.get("project_id", ""), "project_id"),
        sequence=_uint64(fields.get("sequence", 0), "sequence"),
        prev_checkpoint_digest=_string(
            fields.get("prev_checkpoint_digest", ""), "prev_checkpoint_digest"
        ),
        issued_at=None
        if issued is None
        else parse_timestamp(_string(issued, "issued_at"), "issued_at"),
        seals=tuple(_seal(s) for s in seals),
    )
    check(checkpoint)
    return checkpoint


def _sort_key(seal: Seal) -> tuple[bytes, bytes]:
    return seal.request_id.encode("utf-8"), seal.chain_start_digest.encode("utf-8")


def check(checkpoint: Checkpoint) -> None:
    """Every rule a checkpoint must keep; InputError names the first broken."""
    for name in ("plane_id", "tenant_id", "project_id"):
        problem = id_problem(getattr(checkpoint, name))
        if problem:
            raise InputError(f"{name}: not an identifier: {problem}")
    if checkpoint.issued_at is None:
        raise InputError("issued_at: required")
    check_timestamp(checkpoint.issued_at, "issued_at")
    if checkpoint.sequence == 0:
        raise InputError("sequence: 0")
    if checkpoint.sequence == 1 and checkpoint.prev_checkpoint_digest != "":
        raise InputError("sequence 1 names a previous checkpoint")
    if checkpoint.sequence > 1 and not is_link(checkpoint.prev_checkpoint_digest):
        raise InputError("prev_checkpoint_digest: not a digest")
    _check_seals(checkpoint.seals)


def _check_seals(seals: tuple[Seal, ...]) -> None:
    if len(seals) > MAX_SEALS_PER_CHECKPOINT:
        raise InputError(f"more than {MAX_SEALS_PER_CHECKPOINT} seals")
    for i, seal in enumerate(seals):
        problem = id_problem(seal.request_id)
        if problem:
            raise InputError(f"seal {i + 1}: request_id: not an identifier: {problem}")
        if not is_link(seal.chain_start_digest) or not is_link(seal.last_line_digest):
            raise InputError(f"seal {i + 1}: a digest that is not one")
        if seal.event_count == 0:
            raise InputError(f"seal {i + 1}: event_count 0")
        if seal.event_count == 1 and seal.chain_start_digest != seal.last_line_digest:
            raise InputError(f"seal {i + 1}: one event whose start and last line differ")
        if i > 0 and _sort_key(seals[i - 1]) >= _sort_key(seal):
            raise InputError(f"seal {i + 1}: not after the seal before it")


def _quoted(text: str) -> str:
    """A JSON string as the canonical encoding spells it."""
    out = ['"']
    for char in text:
        code = ord(char)
        if char in ('"', "\\"):
            out.append("\\" + char)
        elif (char.isascii() and not char.isprintable()) or needs_escape(char):
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _timestamp(stamp: Timestamp) -> str:
    text = stamp.rfc3339_nano()[:-1].partition(".")[0]
    if stamp.nanos:
        digits = f"{stamp.nanos:09d}"
        while digits.endswith("000"):
            digits = digits[:-3]
        text += "." + digits
    return text + "Z"


def encode(checkpoint: Checkpoint) -> bytes:
    """The canonical payload: members in field order, defaults left out, no white space."""
    check(checkpoint)
    members = [
        f'"planeId":{_quoted(checkpoint.plane_id)}',
        f'"tenantId":{_quoted(checkpoint.tenant_id)}',
        f'"projectId":{_quoted(checkpoint.project_id)}',
        f'"sequence":"{checkpoint.sequence}"',
    ]
    if checkpoint.prev_checkpoint_digest:
        members.append(f'"prevCheckpointDigest":{_quoted(checkpoint.prev_checkpoint_digest)}')
    if checkpoint.issued_at is not None:
        members.append(f'"issuedAt":"{_timestamp(checkpoint.issued_at)}"')
    if checkpoint.seals:
        seals = ",".join(
            f'{{"requestId":{_quoted(s.request_id)},'
            f'"chainStartDigest":{_quoted(s.chain_start_digest)},'
            f'"eventCount":"{s.event_count}",'
            f'"lastLineDigest":{_quoted(s.last_line_digest)}}}'
            for s in checkpoint.seals
        )
        members.append(f'"seals":[{seals}]')
    return ("{" + ",".join(members) + "}").encode("utf-8")


def pae(payload_type: str, body: bytes) -> bytes:
    """DSSE's pre-authentication encoding; both lengths are byte counts in ASCII decimal."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(body), body)


def key_id(public: bytes) -> str:
    """ "ed25519-" and the lower-case hex of the first 8 bytes of SHA-256 over a 32-byte key."""
    if len(public) != KEY_BYTES:
        return ""
    return "ed25519-" + hashlib.sha256(public).hexdigest()[:16]


def parse_public(text: str) -> bytes:
    """A public key line: padded standard base64 of 32 bytes, optionally one newline after."""
    line = text.removesuffix("\n")
    if line.startswith("ssh-"):
        raise InputError("not a public key line: this is an SSH public key line")
    try:
        key = base64.b64decode(line.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise InputError("not a public key line") from exc
    if len(key) != KEY_BYTES or base64.b64encode(key).decode("ascii") != line:
        raise InputError("not a public key line")
    return key


@dataclass(frozen=True)
class Envelope:
    payload_type: str
    payload: bytes
    key_id: str
    sig: bytes


def parse_envelope(raw: bytes) -> Envelope:
    """One envelope line: exactly its three members, one signature, strict base64."""
    if len(raw) > MAX_LINE_BYTES:
        raise InputError(f"an envelope of {len(raw)} bytes, over {MAX_LINE_BYTES}")
    names = ("payloadType", "payload", "signatures")
    top = _members.members(_members.text_of(raw), names, names)
    signatures = _members.loads(top["signatures"])
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise InputError("signatures: not one signature")
    one = _members.members(_one_signature(top["signatures"]), ("keyid", "sig"), ("keyid", "sig"))
    key = _members.as_string(one["keyid"], "keyid")
    if key == "" or _members.decoded_length(key) > MAX_KEY_ID_BYTES:
        raise InputError("keyid: empty or over the bound")
    return Envelope(
        payload_type=_members.as_string(top["payloadType"], "payloadType"),
        payload=_members.standard_base64(top["payload"], "payload"),
        key_id=key,
        sig=_members.standard_base64(one["sig"], "sig"),
    )


def _one_signature(text: str) -> str:
    """The text of the one element of a JSON list of one."""
    inner = text.strip(" \t\n\r")
    return inner[1:-1].strip(" \t\n\r")


def signature_holds(envelope: Envelope, plane_key_id: str, public: bytes) -> bool:
    """Whether the envelope's one signature verifies under this plane's key alone."""
    if envelope.key_id == "" or envelope.key_id != plane_key_id or len(public) != KEY_BYTES:
        return False
    if _ed25519.small_order(public):
        return False
    return _ed25519.verify(public, pae(envelope.payload_type, envelope.payload), envelope.sig)
