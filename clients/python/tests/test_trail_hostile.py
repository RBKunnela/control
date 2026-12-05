"""Hostile checkpoints and lines: each is refused, and none crashes the reader."""

from __future__ import annotations

import base64
import json
import unittest

from guardana_control.trail import (
    InputError,
    Key,
    _checkpoint,
    _line,
    read_checkpoint_export,
    read_evidence_export,
    verify,
)
from guardana_control.trail._report import Input
from tests import trail_build as tb

CHAIN = tb.chain("req-1", "e", 3)
PAYLOAD = tb.checkpoint(1, [tb.seal(CHAIN, 3, "req-1")])
OWN_ID = _checkpoint.key_id(tb.public_of(tb.SEED_A))


def _report(envelopes: list[bytes]) -> tuple[list[tuple[str, str, int]], dict[str, str]]:
    given = Input(
        tb.TENANT,
        tb.PROJECT,
        {"plane-a": Key(OWN_ID, tb.public_of(tb.SEED_A))},
        [read_evidence_export(tb.evidence_export(CHAIN), 10**6)],
        read_checkpoint_export(tb.checkpoint_export(envelopes), 10**6).envelopes,
    )
    report = verify(given)
    faults = [(f.kind, f.plane, f.index) for f in report.faults]
    return faults, {r.id: str(r.verdict) for r in report.requests}


def _signature(envelope: bytes, **members: str) -> bytes:
    value = json.loads(envelope)
    value["signatures"][0].update(members)
    return tb.compact(value)


class Signatures(unittest.TestCase):
    def test_the_pinned_keys_own_signature_under_its_own_id_is_verified(self) -> None:
        self.assertEqual(_report([tb.envelope(PAYLOAD)]), ([], {"req-1": "verified"}))

    def test_only_the_pinned_keys_signature_under_its_own_id_holds(self) -> None:
        mine = tb.envelope(PAYLOAD)
        sig = bytearray(base64.b64decode(json.loads(mine)["signatures"][0]["sig"]))
        sig[0] ^= 1
        refused = {
            "another key under the pinned id": _signature(
                tb.envelope(PAYLOAD, tb.SEED_OTHER), keyid=OWN_ID
            ),
            "one bit of the signature flipped": _signature(
                mine, sig=base64.b64encode(bytes(sig)).decode()
            ),
            "another key id": _signature(mine, keyid="ed25519-0000000000000000"),
            "the key id in upper case": _signature(mine, keyid=OWN_ID.upper()),
        }
        for name, envelope in refused.items():
            with self.subTest(name):
                faults, verdicts = _report([envelope])
                self.assertEqual(faults[:1], [("bad_signature", "plane-a", 1)])
                self.assertEqual(verdicts, {"req-1": "unsealed"})


class GoStrings(unittest.TestCase):
    def test_a_lone_surrogate_escape_in_the_key_id_counts_three_bytes(self) -> None:
        def keyed(n: int) -> bytes:
            return tb.envelope(PAYLOAD).replace(OWN_ID.encode(), b"\\ud800" * n)

        faults, _ = _report([keyed(85)])
        self.assertEqual(faults[:1], [("bad_signature", "plane-a", 1)])
        with self.assertRaises(InputError):
            _report([keyed(86)])

    def test_a_lone_surrogate_escape_in_the_log_counts_three_bytes(self) -> None:
        export = tb.checkpoint_export(tb.checkpoints([[tb.seal(CHAIN, 3, "req-1")]]))

        def logged(n: int) -> bytes:
            return export.replace(b'"log":"checkpoints"', b'"log":"' + b"\\udc80" * n + b'"')

        self.assertEqual(len(read_checkpoint_export(logged(1365), 10**6).envelopes), 1)
        with self.assertRaises(InputError):
            read_checkpoint_export(logged(1366), 10**6)


class Nesting(unittest.TestCase):
    def test_a_deeply_nested_payload_is_malformed(self) -> None:
        for depth in (400, 2000):
            with self.subTest(depth):
                deep = b"[" * depth + b"]" * depth
                faults, _ = _report([tb.envelope(b'{"seals":' + deep + b"}")])
                self.assertEqual(faults[:1], [("malformed", "", 1)])

    def test_a_deeply_nested_event_line_is_refused(self) -> None:
        for depth in (400, 2000):
            with self.subTest(depth), self.assertRaises(InputError):
                _line.parse_line(b'{"eventId":' + b"[" * depth + b"]" * depth + b"}")


if __name__ == "__main__":
    unittest.main()
