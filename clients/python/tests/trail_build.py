"""Builds signed checkpoints and exports for the trail verifier's tests.

Signing lives here and not in the module, which only verifies.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Iterable, Sequence

from guardana_control.trail import _ed25519
from guardana_control.trail._checkpoint import PAYLOAD_TYPE, Checkpoint, Seal, encode, key_id, pae
from guardana_control.trail._exports import CHECKPOINT_FORMAT, EVIDENCE_FORMAT
from guardana_control.trail._line import Timestamp
from guardana_control.trail._text import digest

TENANT = "acme"
PROJECT = "orders"
PROPOSED = "EVENT_KIND_ACTION_PROPOSED"
DECIDED = "EVENT_KIND_POLICY_DECIDED"
SEED_A = bytes(range(32))
SEED_B = bytes(range(1, 33))
SEED_OTHER = bytes(range(2, 34))
ISSUED = Timestamp(1_796_119_200, 0)


def _expanded(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def scalar_of(seed: bytes) -> int:
    return _expanded(seed)[0]


def public_of(seed: bytes) -> bytes:
    return _ed25519.encode(_ed25519.multiply(scalar_of(seed), _ed25519.BASE))


def sign(seed: bytes, message: bytes) -> bytes:
    """RFC 8032 section 5.1.6."""
    a, prefix = _expanded(seed)
    public = public_of(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ed25519.L
    big_r = _ed25519.encode(_ed25519.multiply(r, _ed25519.BASE))
    k = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % _ed25519.L
    return big_r + ((r + k * a) % _ed25519.L).to_bytes(32, "little")


def key_line(seed: bytes) -> bytes:
    return base64.b64encode(public_of(seed)) + b"\n"


def compact(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def event(
    event_id: str,
    request_id: str,
    kind: str = DECIDED,
    prev_id: str = "",
    link: str = "",
    **more: object,
) -> bytes:
    """An evidence line of the verified scope."""
    value: dict[str, object] = {
        "eventId": event_id,
        "kind": kind,
        "requestId": request_id,
        "projectId": PROJECT,
        "tenantId": TENANT,
        "occurredAt": "2026-12-01T10:00:01Z",
        "schemaVersion": "1.0",
    }
    value.update(more)
    if prev_id:
        value["prevEventId"] = prev_id
    if link:
        value["prevEventDigest"] = link
    return compact(value)


def chain(request_id: str, prefix: str, count: int) -> list[bytes]:
    """A chain of count events from an ACTION_PROPOSED, each linking to the line before."""
    lines = [event(f"{prefix}-1", request_id, PROPOSED)]
    for n in range(2, count + 1):
        lines.append(
            event(f"{prefix}-{n}", request_id, DECIDED, f"{prefix}-{n - 1}", digest(lines[-1]))
        )
    return lines


def seal(lines: Sequence[bytes], count: int, request_id: str) -> Seal:
    return Seal(request_id, digest(lines[0]), count, digest(lines[count - 1]))


def evidence_export(
    events: Iterable[bytes],
    *,
    query: dict[str, object] | None = None,
    pruned_before: int = 0,
    end_reached: bool = True,
    next_cursor: str = "",
) -> bytes:
    """A whole evidence export holding these event lines verbatim."""
    header = {
        "type": "header",
        "format": EVIDENCE_FORMAT,
        "version": "1.1",
        "file": "trail.jsonl",
        "source": "segment-1",
        "pruned_before": pruned_before,
        "query": query if query is not None else {"limit": 1000},
    }
    out = [compact(header)]
    n = 0
    for n, line in enumerate(events, start=1):
        out.append(b'{"type":"event","offset":%d,"cursor":"c-%d","event":%s}' % (n, n, line))
    trailer: dict[str, object] = {
        "type": "trailer",
        "end_reached": end_reached,
        "tail_bytes": 0,
        "writer_held": False,
        "counts": {"event": n, "gap": 0, "duplicate": 0},
        "scanned_bytes": 0,
        "dedup_scope": "file",
    }
    if next_cursor:
        trailer["next_cursor"] = next_cursor
    out.append(compact(trailer))
    return b"\n".join(out) + b"\n"


def checkpoint(
    sequence: int,
    seals: Sequence[Seal] = (),
    prev: str = "",
    plane: str = "plane-a",
    tenant: str = TENANT,
) -> bytes:
    """A canonical payload."""
    return encode(Checkpoint(plane, tenant, PROJECT, sequence, prev, ISSUED, tuple(seals)))


def envelope(payload: bytes, seed: bytes = SEED_A, payload_type: str = PAYLOAD_TYPE) -> bytes:
    sig = sign(seed, pae(payload_type, payload))
    return compact(
        {
            "payloadType": payload_type,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [
                {"keyid": key_id(public_of(seed)), "sig": base64.b64encode(sig).decode("ascii")}
            ],
        }
    )


def checkpoints(
    seal_sets: Sequence[Sequence[Seal]], plane: str = "plane-a", seed: bytes = SEED_A
) -> list[bytes]:
    """Signed envelopes of a chain of checkpoints from sequence 1, one per seal set."""
    out: list[bytes] = []
    prev = ""
    for n, seals in enumerate(seal_sets, start=1):
        payload = checkpoint(n, seals, prev, plane)
        out.append(envelope(payload, seed))
        prev = digest(payload)
    return out


def checkpoint_export(
    envelopes: Iterable[bytes],
    pruned_before: int = 0,
    *,
    after: int = 0,
    end_reached: bool = True,
    next_seq: int | None = None,
) -> bytes:
    header = {
        "type": "header",
        "format": CHECKPOINT_FORMAT,
        "version": "0.1",
        "log": "checkpoints",
        "pruned_before": pruned_before,
        "after": after,
    }
    records = [b'{"type":"checkpoint","envelope":%s}' % e for e in envelopes]
    if next_seq is None:
        next_seq = max(pruned_before, after) + len(records)
    trailer = {"type": "trailer", "end_reached": end_reached, "next": next_seq}
    out = [compact(header), *records, compact(trailer)]
    return b"\n".join(out) + b"\n"
