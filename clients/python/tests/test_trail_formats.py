"""The formats the trail verifier reads, each refusal at the input that triggers it."""

from __future__ import annotations

import base64
import json
import re
import unittest
from pathlib import Path

from guardana_control.trail import (
    InputError,
    _checkpoint,
    _line,
    _members,
    _text,
    read_checkpoint_export,
    read_evidence_export,
)
from guardana_control.trail._checkpoint import Checkpoint, Seal
from tests import trail_build as tb

SET = Path(__file__).resolve().parents[3] / "testdata" / "trail-verify"
PROTO = Path(__file__).resolve().parents[3] / "api" / "proto" / "guardana" / "control" / "v1"
LINK_A, LINK_B = "sha256:" + "a" * 64, "sha256:" + "b" * 64


def _refused(test: unittest.TestCase, read: object, raw: object, pattern: str = "") -> None:
    with test.assertRaisesRegex(InputError, pattern):
        read(raw)  # type: ignore[operator]


class EventLines(unittest.TestCase):
    def test_a_line_is_read_in_either_spelling_of_its_members(self) -> None:
        raw = (
            b'{"event_id":"e","kind":1,"request_id":"r","prev_event_digest":"'
            + LINK_A.encode()
            + b'"}'
        )
        line = _line.parse_line(raw)
        self.assertEqual(
            (line.event_id, line.kind, line.request_id, line.link), ("e", tb.PROPOSED, "r", LINK_A)
        )
        self.assertEqual(line.digest, _text.digest(raw))
        self.assertEqual(_line.parse_line(b'{"kind":99}').kind, "99")

    def test_each_refusal(self) -> None:
        good = tb.event("e", "r")
        for raw, why in (
            (good[:-1] + b',"x":1}', "member the Event message does not have"),
            (b'{"eventId":"a","event_id":"b"}', "twice"),
            (b'{"eventId":"a","eventId":"b"}', "not JSON"),
            (b'{"proposed":{},"decision":{}}', "more than one payload"),
            (b'{"proposed":{"a":null}}', "null"),
            (b'{"eventId":"a\r"}'.replace(b"\\r", b"\r"), "line end"),
            (b'{"eventId":"\xc2\x85"}', "escapes"),
            (b'{"eventId":"\xe2\x80\xae"}', "escapes"),
            (b'{"eventId":"\xff"}', "UTF-8"),
            (b'{"eventId":"\\ud800"}', "not a string"),
            (b'{"eventId":1}', "not a string"),
            (b'{"kind":"EVENT_KIND_NOPE"}', "enum"),
            (b'{"kind":2147483648}', "enum"),
            (b'{"kind":true}', "enum"),
            (b'{"occurredAt":"2026-12-01"}', "timestamp"),
            (b'{"occurredAt":"2026-12-01T10:00:00.1234567890Z"}', "timestamp"),
            (b'{"proposed":"x"}', "not a message"),
            (b"[1]", "not a JSON object"),
            (b'{"eventId":NaN}', "not JSON"),
        ):
            with self.subTest(raw=raw):
                _refused(self, _line.parse_line, raw, why)

    def test_the_kind_table_is_the_contracts(self) -> None:
        text = (PROTO / "event.proto").read_text(encoding="utf-8")
        body = text[text.index("enum EventKind {") :]
        declared = re.findall(
            r"^\s*(EVENT_KIND_\w+) = (\d+);", body[: body.index("}")], re.MULTILINE
        )
        self.assertEqual([n for n, _ in declared], list(_line.EVENT_KINDS))
        self.assertEqual([int(v) for _, v in declared], list(range(len(_line.EVENT_KINDS))))
        modes = (PROTO / "common.proto").read_text(encoding="utf-8")
        body = modes[modes.index("enum EnforcementMode {") :]
        declared = re.findall(
            r"^\s*(ENFORCEMENT_MODE_\w+) = (\d+);", body[: body.index("}")], re.MULTILINE
        )
        self.assertEqual([n for n, _ in declared], list(_line.ENFORCEMENT_MODES))

    def test_a_timestamp_with_an_offset_is_read_in_utc_within_the_range(self) -> None:
        self.assertEqual(
            _line.parse_timestamp("2026-12-01T12:00:00.5+02:00", "t"),
            _line.parse_timestamp("2026-12-01T10:00:00.500Z", "t"),
        )
        _line.parse_timestamp("0001-01-01T00:00:00Z", "t")
        _line.parse_timestamp("9999-12-31T23:59:59.999999999Z", "t")
        for text in (
            "0001-01-01T00:00:00+00:01",
            "9999-12-31T23:59:59-00:01",
            "2026-12-01T10:00:60Z",
        ):
            with self.subTest(text):
                _refused(self, lambda t: _line.parse_timestamp(t, "t"), text)

    def test_the_time_is_written_as_go_writes_rfc3339_nano(self) -> None:
        for nanos, text in (
            (0, "00"),
            (500_000_000, "00.5"),
            (123_456_000, "00.123456"),
            (1, "00.000000001"),
        ):
            self.assertEqual(
                _line.Timestamp(1_796_119_200, nanos).rfc3339_nano(), f"2026-12-01T10:00:{text}Z"
            )


class Identifiers(unittest.TestCase):
    def test_what_an_identifier_may_hold(self) -> None:
        for good in ("a", "a b", "\u00e9", "<>&/", '"\\', "\U0001f600"):
            self.assertEqual(_text.id_problem(good), "", good)
        for bad in (
            "",
            " a",
            "a ",
            "a\tb",
            "a\x7fb",
            "a\x85b",
            "a\u00a0b",
            "a\u2028b",
            "a\u2029b",
            "a\u200bb",
            "a\u00adb",
            "a\u034fb",
            "a\ufe0fb",
            "a\U000e0100b",
            "a\U000e0001b",
            "a\udc80b",
        ):
            self.assertNotEqual(_text.id_problem(bad), "", repr(bad))

    def test_an_id_is_quoted_as_go_quotes_to_ascii(self) -> None:
        self.assertEqual(
            _text.quote_ascii('a"\\\u00e9\U0001f600\x01\n'), '"a\\"\\\\\\u00e9\\U0001f600\\x01\\n"'
        )


class Checkpoints(unittest.TestCase):
    def test_every_payload_of_the_set_is_its_own_canonical_encoding(self) -> None:
        seen = 0
        for path in sorted(SET.glob("*/checkpoints.jsonl")):
            try:
                envelopes = read_checkpoint_export(path.read_bytes(), 1000).envelopes
            except InputError:
                case = json.loads((path.parent / "case.json").read_text())
                self.assertEqual(case["exit"], 2, path.parent.name)
                continue
            for envelope in envelopes:
                try:
                    decoded = _checkpoint.decode(envelope.payload)
                except InputError:
                    continue
                self.assertEqual(_checkpoint.encode(decoded), envelope.payload, path.parent.name)
                seen += 1
        self.assertGreater(seen, 50)

    def test_other_spellings_are_read(self) -> None:
        payload = (
            b' { "seals": [], "issued_at": "2026-12-01T10:00:00Z", "sequence": 1,'
            b' "plane_id": "p", "tenantId": "t", "project_id": "o" } '
        )
        self.assertEqual(
            _checkpoint.decode(payload), Checkpoint("p", "t", "o", 1, "", tb.ISSUED, ())
        )

    def test_each_refusal_of_decode(self) -> None:
        base = {
            "planeId": "p",
            "tenantId": "t",
            "projectId": "o",
            "sequence": "1",
            "issuedAt": "2026-12-01T10:00:00Z",
        }
        seal = {
            "requestId": "r",
            "chainStartDigest": LINK_A,
            "eventCount": "2",
            "lastLineDigest": LINK_B,
        }
        for change, why in (
            ({"prevCheckpointDigest": None}, "null"),
            ({"plane_id": "q"}, "twice"),
            ({"extra": 1}, "does not have"),
            ({"sequence": "0"}, "sequence: 0"),
            ({"sequence": "-1"}, "uint64"),
            ({"sequence": 1.5}, "uint64"),
            ({"sequence": "2"}, "prev_checkpoint_digest"),
            ({"prevCheckpointDigest": LINK_A}, "sequence 1"),
            (
                {"sequence": "2", "prevCheckpointDigest": "sha256:" + "A" * 64},
                "prev_checkpoint_digest",
            ),
            ({"issuedAt": None}, "null"),
            ({"planeId": ""}, "plane_id"),
            ({"tenantId": " t"}, "tenant_id"),
            ({"projectId": "o\u200b"}, "project_id"),
            ({"seals": [dict(seal, requestId="")]}, "request_id"),
            ({"seals": [dict(seal, eventCount="0")]}, "event_count 0"),
            ({"seals": [dict(seal, eventCount="1")]}, "start and last line differ"),
            ({"seals": [dict(seal, lastLineDigest="")]}, "digest"),
            ({"seals": [seal, seal]}, "not after"),
            ({"seals": [dict(seal, requestId="s"), seal]}, "not after"),
            ({"seals": [dict(seal, chainStartDigest=LINK_B), seal]}, "not after"),
            ({"seals": [dict(seal, extra=1)]}, "does not have"),
        ):
            with self.subTest(change=change):
                payload = tb.compact({**base, **change})
                _refused(self, _checkpoint.decode, payload, why)
        missing = dict(base)
        del missing["issuedAt"]
        _refused(self, _checkpoint.decode, tb.compact(missing), "issued_at: required")
        _refused(self, _checkpoint.decode, b"\xff", "UTF-8")
        _checkpoint.decode(
            tb.compact({**base, "seals": [seal, dict(seal, chainStartDigest=LINK_B)]})
        )

    def test_the_canonical_encoding_omits_defaults_and_spells_uint64_as_strings(self) -> None:
        cp = Checkpoint(
            "p",
            "t",
            "o",
            2,
            LINK_A,
            _line.Timestamp(0, 500_000_000),
            (Seal("r", LINK_A, 3, LINK_B),),
        )
        self.assertEqual(
            _checkpoint.encode(cp),
            b'{"planeId":"p","tenantId":"t","projectId":"o","sequence":"2","prevCheckpointDigest":"'
            + LINK_A.encode()
            + b'","issuedAt":"1970-01-01T00:00:00.500Z",'
            + b'"seals":[{"requestId":"r","chainStartDigest":"'
            + LINK_A.encode()
            + b'","eventCount":"3","lastLineDigest":"'
            + LINK_B.encode()
            + b'"}]}',
        )
        self.assertIn(
            b'"\\"\\\\\xc3\xa9<>"',
            _checkpoint.encode(Checkpoint('"\\\u00e9<>', "t", "o", 1, "", tb.ISSUED)),
        )

    def test_pae_and_the_key_id(self) -> None:
        self.assertEqual(
            _checkpoint.pae(_checkpoint.PAYLOAD_TYPE, b"{}"),
            b"DSSEv1 37 application/vnd.agent-checkpoint+json 2 {}",
        )
        key = base64.b64decode((SET / "keys" / "plane-a.pub").read_bytes())
        self.assertEqual(_checkpoint.key_id(key), "ed25519-730a5edc28c2f8da")
        self.assertEqual(_checkpoint.key_id(key[:31]), "")


class Envelopes(unittest.TestCase):
    def test_each_refusal(self) -> None:
        good = json.loads(tb.checkpoints([[]])[0])
        sig = good["signatures"][0]
        for value, why in (
            ({k: v for k, v in good.items() if k != "payload"}, "payload: required"),
            ({**good, "extra": 1}, "does not have"),
            ({**good, "payloadType": None}, "null"),
            ({**good, "signatures": []}, "not one signature"),
            ({**good, "signatures": [sig, sig]}, "not one signature"),
            ({**good, "signatures": [{**sig, "extra": 1}]}, "does not have"),
            ({**good, "signatures": [{"sig": sig["sig"]}]}, "keyid: required"),
            ({**good, "signatures": [{**sig, "keyid": ""}]}, "keyid"),
            ({**good, "payload": good["payload"].rstrip("=")}, "base64"),
            ({**good, "payload": good["payload"] + "\n"}, "base64"),
            ({**good, "signatures": [{**sig, "sig": sig["sig"].replace("=", "") + "-"}]}, "base64"),
        ):
            with self.subTest(value=value):
                _refused(self, _checkpoint.parse_envelope, tb.compact(value), why)
        _refused(self, _checkpoint.parse_envelope, tb.compact(good) + b" x", "after")
        self.assertEqual(
            _checkpoint.parse_envelope(tb.compact(dict(reversed(good.items())))).key_id,
            sig["keyid"],
        )

    def test_a_public_key_line_is_its_one_spelling(self) -> None:
        line = tb.key_line(tb.SEED_A).decode()
        self.assertEqual(_checkpoint.parse_public(line), tb.public_of(tb.SEED_A))
        self.assertEqual(_checkpoint.parse_public(line.rstrip("\n")), tb.public_of(tb.SEED_A))
        for bad in (line + "\n", line.replace("=", ""), "AAAA" + line, line[:-3] + "B=\n"):
            with self.subTest(bad=bad):
                _refused(self, _checkpoint.parse_public, bad, "public key")


class EvidenceExports(unittest.TestCase):
    def _export(self, **change: object) -> bytes:
        return tb.evidence_export([tb.event("e-1", "req-1", tb.PROPOSED)], **change)  # type: ignore[arg-type]

    def test_what_is_kept(self) -> None:
        line = tb.event("e-1", "req-1", tb.PROPOSED)
        export = read_evidence_export(
            tb.evidence_export([line], query={"limit": 5, "request": ["a", None]}, pruned_before=2),
            10,
        )
        self.assertEqual(
            (export.events, export.pruned_before, export.filters.requests), ([line], 2, ("a", ""))
        )
        self.assertEqual(
            (export.source, export.end_reached, export.next_cursor), ("segment-1", True, "")
        )

    def test_each_refusal(self) -> None:
        good = self._export().split(b"\n")
        for n, (line, value, why) in enumerate(
            (
                (0, b'{"type":"header"}', "required"),
                (0, good[0].replace(b"1.1", b"2.1"), "major"),
                (0, good[0].replace(b"1.1", b"1.01"), "major"),
                (0, good[0].replace(b'"pruned_before":0,', b""), "pruned_before: required"),
                (0, good[0].replace(b'"segment-1"', b'""'), "source"),
                (0, good[0].replace(b'"limit":1000', b'"limit":-1'), "limit"),
                (0, good[0].replace(b'"limit":1000', b'"limit":1000,"after":""'), "after"),
                (0, good[0].replace(b'"limit":1000', b'"limit":1000,"run":[1]'), "list of strings"),
                (0, good[0].replace(b'"limit":1000', b'"limit":1000,"x":1'), "does not have"),
                (1, good[1].replace(b'"offset":1', b'"offset":"1"'), "offset"),
                (1, good[1].replace(b'"cursor":"c-1"', b'"cursor":""'), "cursor"),
                (1, good[1].replace(b'"type":"event"', b'"type":"other"'), "record type"),
                (1, good[0], "second header"),
                (2, good[2].replace(b'"event":1', b'"event":2'), "counts"),
                (2, good[2].replace(b'"end_reached":true', b'"end_reached":1'), "true or false"),
                (2, good[2].replace(b'"dedup_scope":"file"', b'"dedup_scope":null'), "null"),
                (2, good[2][:-1] + b',"next_cursor":""}', "next_cursor"),
            )
        ):
            raw = b"\n".join([*good[:line], value, *good[line + 1 :]])
            with self.subTest(n=n, why=why):
                _refused(self, lambda r: read_evidence_export(r, 10), raw, why)
        _refused(
            self, lambda r: read_evidence_export(r, 10), b"\n".join(good[:2]) + b"\n", "cut short"
        )
        _refused(
            self, lambda r: read_evidence_export(r, 10), self._export().rstrip(b"\n"), "no line end"
        )
        _refused(
            self,
            lambda r: read_evidence_export(r, 10),
            self._export() + good[1] + b"\n",
            "after the trailer",
        )
        _refused(self, lambda r: read_evidence_export(r, 10), b"\n".join(good[1:]), "first record")
        _refused(self, lambda r: read_evidence_export(r, 10), b"", "cut short")

    def test_a_gap_and_a_duplicate_are_counted(self) -> None:
        lines = self._export().split(b"\n")
        gap = b'{"type":"gap","offset":3,"reason":"partial_tail","cursor":{"any":[1]}}'
        duplicate = b'{"type":"duplicate","offset":4,"event_id":7,"first_offset":1}'
        trailer = lines[2].replace(b'"gap":0,"duplicate":0', b'"gap":1,"duplicate":1')
        export = read_evidence_export(
            b"\n".join([lines[0], lines[1], gap, duplicate, trailer, b""]), 10
        )
        self.assertEqual((export.gaps, export.duplicates), (1, 1))
        bad = gap.replace(b"partial_tail", b"other")
        _refused(
            self,
            lambda r: read_evidence_export(r, 10),
            b"\n".join([lines[0], bad, trailer, b""]),
            "reason",
        )


class CheckpointExports(unittest.TestCase):
    def test_each_refusal(self) -> None:
        good = tb.checkpoint_export(tb.checkpoints([[]])).split(b"\n")
        for line, value, why in (
            (0, good[0].replace(b'"0.1"', b'"1.1"'), "major"),
            (0, good[0].replace(b'"0.1"', b'"0."'), "major"),
            (0, good[0].replace(b"checkpoint-export", b"evidence-export"), "format"),
            (0, good[0].replace(b'"pruned_before":0', b'"pruned_before":"0"'), "pruned_before"),
            (0, good[1], "does not have"),
            (1, good[0], "does not have"),
            (1, good[1].replace(b'"type":"checkpoint"', b'"type":"header"'), "record type"),
            (1, b"", "not a JSON object"),
            (0, good[0].replace(b',"after":0', b""), "after: required"),
            (0, good[0].replace(b'"after":0', b'"after":"0"'), "after: not a count"),
            (0, good[0].replace(b'"after":0', b'"after":null'), "after: null"),
            (1, good[1][:-1] + b',"next":1}', "not the members its type has"),
            (2, good[1], "cut short before its trailer"),
            (2, good[2].replace(b',"next":1', b""), "not the members its type has"),
            (2, good[2].replace(b'"end_reached":true,', b""), "not the members its type has"),
            (2, good[2][:-1] + b',"envelope":{}}', "not the members its type has"),
            (2, good[2][:-1] + b',"log":"x"}', "does not have"),
            (2, good[2].replace(b"true", b"null"), "end_reached: null"),
            (2, good[2].replace(b"true", b'"true"'), "end_reached: not true or false"),
            (2, good[2].replace(b'"next":1', b'"next":null'), "next: null"),
            (2, good[2].replace(b'"next":1', b'"next":-1'), "next: not a count"),
            (2, good[2].replace(b'"next":1', b'"next":1.0'), "next: not a count"),
            (3, good[2] + b"\n", "line 4: a record after the trailer"),
            (3, good[1] + b"\n", "line 4: a record after the trailer"),
        ):
            raw = b"\n".join([*good[:line], value, *good[line + 1 :]])
            with self.subTest(why=why, line=line):
                _refused(self, lambda r: read_checkpoint_export(r, 10), raw, why)
        _refused(self, lambda r: read_checkpoint_export(r, 10), b"", "no header")
        _refused(
            self,
            lambda r: read_checkpoint_export(r, 10),
            b"\n".join(good).rstrip(b"\n"),
            "no line end",
        )
        self.assertEqual(read_checkpoint_export(tb.checkpoint_export([], 3), 10).pruned_before, 3)

    def test_the_header_and_trailer_say_where_it_starts_and_ends(self) -> None:
        raw = tb.checkpoint_export(tb.checkpoints([[]]), after=4, end_reached=False, next_seq=7)
        lines = raw.split(b"\n")
        self.assertTrue(lines[0].endswith(b'"pruned_before":0,"after":4}'), lines[0])
        self.assertEqual(lines[2], b'{"type":"trailer","end_reached":false,"next":7}')
        read = read_checkpoint_export(raw, 1)
        self.assertEqual((read.after, read.end_reached, read.next), (4, False, 7))
        self.assertEqual(len(read.envelopes), 1)
        empty = read_checkpoint_export(tb.checkpoint_export([]), 0)
        self.assertEqual((empty.envelopes, empty.after, empty.end_reached), ((), 0, True))


class Json(unittest.TestCase):
    def test_members_hold_each_value_as_written(self) -> None:
        self.assertEqual(
            _members.scan(' {"a" : [1, 2] ,"b":{"c":null}} '),
            [("a", "[1, 2]"), ("b", '{"c":null}')],
        )
        for text, why in (
            ('{"a":1,"a":2}', "twice"),
            ('{"a":null}', "null"),
            ('{"a":1} {}', "after"),
            ("{1:2}", "object"),
        ):
            with self.subTest(text):
                _refused(self, _members.scan, text, why)
        self.assertEqual(_members.count("18446744073709551615", "n"), 2**64 - 1)
        for bad in ("18446744073709551616", "-0", "1.0", "1e2", "01", " 1"):
            _refused(self, lambda t: _members.count(t, "n"), bad, "count")


class ProtojsonSpellings(unittest.TestCase):
    """What protojson reads beyond the canonical spelling, which a signed payload may hold."""

    def _sequence(self, spelled: str) -> int:
        payload = tb.checkpoint(1).replace(b'"sequence":"1"', b'"sequence":' + spelled.encode())
        return _checkpoint.decode(payload).sequence

    def test_a_uint64_is_any_integral_json_number_in_a_number_or_a_string(self) -> None:
        for spelled in ("1", '"1"', "1.0", '"1.0"', "1e0", '"1e0"', "10e-1", "0.1e1", "1E+0"):
            with self.subTest(spelled):
                self.assertEqual(self._sequence(spelled), 1)
        for spelled in ('"+1"', '" 1"', '"01"', "-0", "-1e0", "1.5", "1e30", "true", '"x"'):
            with self.subTest(spelled):
                _refused(self, self._sequence, spelled, "uint64")
        self.assertEqual(_members.integral("1.8446744073709551615e19"), 2**64 - 1)
        self.assertEqual(_members.integral("2" + "0" * 30 + "e-30"), 2)

    def test_an_enum_is_a_name_or_an_integral_number_in_int32_range(self) -> None:
        for spelled in (b"1", b"1.0", b"1e0", b'"EVENT_KIND_ACTION_PROPOSED"'):
            self.assertEqual(_line.parse_line(b'{"kind":' + spelled + b"}").kind, tb.PROPOSED)
        self.assertEqual(_line.parse_line(b'{"kind":-1}').kind, "-1")
        for spelled in (b'"1"', b"1.5", b"2147483648", b"-2147483649"):
            _refused(self, _line.parse_line, b'{"kind":' + spelled + b"}", "enum")
        _refused(self, _line.parse_line, b'{"eventId":5}', "not a string")

    def test_an_offset_takes_hours_to_24_and_minutes_to_60(self) -> None:
        for offset in ("+24:59", "+23:60", "-24:00"):
            _line.parse_timestamp("2026-12-01T10:00:00" + offset, "t")
        for offset in ("+25:00", "+23:61", "+2:00"):
            _refused(self, lambda t: _line.parse_timestamp(t, "t"), "2026-12-01T10:00:00" + offset)
