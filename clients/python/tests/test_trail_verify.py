"""The verifier's rules the shared set does not reach, each at the input that decides it."""

from __future__ import annotations

import base64
import dataclasses
import unittest
from collections.abc import Sequence

from guardana_control.trail import (
    InputError,
    Key,
    Verdict,
    _checkpoint,
    read_checkpoint_export,
    read_evidence_export,
    verify,
)
from guardana_control.trail._exports import EvidenceExport
from guardana_control.trail._line import EVENT_KINDS, Timestamp
from guardana_control.trail._report import Input
from guardana_control.trail._text import digest
from tests import trail_build as tb


def _key(seed: bytes) -> Key:
    return Key(_checkpoint.key_id(tb.public_of(seed)), tb.public_of(seed))


def _input(
    lines: Sequence[bytes],
    envelopes: Sequence[bytes],
    *,
    query: dict[str, object] | None = None,
    planes: dict[str, Key] | None = None,
    exports: Sequence[EvidenceExport] | None = None,
) -> Input:
    export = read_evidence_export(tb.evidence_export(lines, query=query), 10**6)
    return Input(
        tb.TENANT,
        tb.PROJECT,
        planes if planes is not None else {"plane-a": _key(tb.SEED_A)},
        exports if exports is not None else [export],
        read_checkpoint_export(tb.checkpoint_export(envelopes), 10**6).envelopes,
    )


def _verdicts(given: Input) -> dict[str, str]:
    return {r.id: str(r.verdict) for r in verify(given).requests}


def _faults(given: Input) -> list[tuple[str, str, int, int, int]]:
    return [(f.kind, f.plane, f.index, f.first, f.last) for f in verify(given).faults]


CHAIN = tb.chain("req-1", "e", 3)
SEALED = tb.checkpoints([[tb.seal(CHAIN, 3, "req-1")]])


class InputRules(unittest.TestCase):
    def test_each_refusal_of_the_input(self) -> None:
        good = _input(CHAIN, SEALED)
        verify(good)
        short = Key("ed25519-x", b"\x00" * 31)
        for given, why in (
            (dataclasses.replace(good, tenant=" acme"), "tenant"),
            (_input(CHAIN, SEALED, planes={}), "no plane"),
            (_input(CHAIN, SEALED, planes={"plane\u200b": _key(tb.SEED_A)}), "plane"),
            (_input(CHAIN, SEALED, planes={"plane-a": Key("", tb.public_of(tb.SEED_A))}), "key"),
            (_input(CHAIN, SEALED, planes={"plane-a": short}), "32 bytes"),
            (_input(CHAIN, SEALED, exports=[]), "no export"),
        ):
            with self.subTest(why=why), self.assertRaisesRegex(InputError, why):
                verify(given)

    def test_each_refusal_of_how_exports_chain(self) -> None:
        def page(after: str, end: bool, cursor: str, **query: object) -> EvidenceExport:
            q: dict[str, object] = {"limit": 9, **query}
            if after:
                q["after"] = after
            raw = tb.evidence_export(
                CHAIN[:1] if not after else CHAIN[1:], query=q, end_reached=end, next_cursor=cursor
            )
            return read_evidence_export(raw, 9)

        verify(_input(CHAIN, SEALED, exports=[page("", False, "n"), page("n", True, "")]))
        for exports, why in (
            ([page("x", True, "")], "export 1"),
            ([page("", False, "n")], "did not reach the end"),
            ([page("", True, "n"), page("n", True, "")], "export 2"),
            ([page("", False, ""), page("n", True, "")], "export 2"),
            ([page("", False, "n"), page("m", True, "")], "export 2"),
            ([page("", False, "n"), page("n", True, "", run=["r"])], "other filters"),
            (
                [page("", False, "n", project=["x"]), page("n", True, "", project=["x"])],
                "project filter",
            ),
        ):
            with self.subTest(why=why), self.assertRaisesRegex(InputError, why):
                verify(_input(CHAIN, SEALED, exports=exports))

    def test_each_refusal_of_a_line(self) -> None:
        for line, query, why in (
            (tb.event("", "req-1", tb.PROPOSED), None, "no event id"),
            (tb.event("e", "", tb.PROPOSED), None, "no request id"),
            (tb.event("e", "req-1", tb.PROPOSED, tenantId="other"), None, "another tenant"),
            (
                tb.event("e", "req-1", tb.PROPOSED, projectId="other"),
                None,
                "another tenant or project",
            ),
            (
                tb.event("e", "req-1", tb.PROPOSED),
                {"limit": 9, "request": ["req-2"]},
                "filters leave out",
            ),
            (
                tb.event("e", "req-1", tb.PROPOSED),
                {"limit": 9, "kind": [tb.DECIDED]},
                "filters leave out",
            ),
            (
                tb.event("e", "req-1", tb.PROPOSED),
                {"limit": 9, "run": ["run-9"]},
                "filters leave out",
            ),
        ):
            with self.subTest(why=why), self.assertRaisesRegex(InputError, why):
                verify(_input([line], SEALED, query=query))

    def test_an_exact_repeat_is_counted_and_read_once(self) -> None:
        report = verify(_input([*CHAIN, CHAIN[1]], SEALED))
        self.assertEqual(report.events, 4)
        self.assertEqual(
            [(r.verdict, r.sealed, r.tail) for r in report.requests], [(Verdict.VERIFIED, 3, 0)]
        )


class Queries(unittest.TestCase):
    """Whether the query explains what is missing."""

    def test_a_kind_filter_naming_every_kind_is_no_filter(self) -> None:
        every = list(EVENT_KINDS[1:])
        lines = CHAIN[:2]
        self.assertEqual(
            _verdicts(_input(lines, SEALED, query={"limit": 9, "kind": every})),
            {"req-1": "truncated"},
        )
        some = every[:-1]
        self.assertEqual(
            _verdicts(_input(lines, SEALED, query={"limit": 9, "kind": some})),
            {"req-1": "filtered"},
        )
        self.assertEqual(_verdicts(_input(lines, SEALED)), {"req-1": "truncated"})

    def test_a_run_filter_explains_what_is_missing(self) -> None:
        start = tb.event("e-1", "req-1", tb.PROPOSED, runId="run-1")
        later = tb.event("e-2", "req-1", tb.DECIDED, "e-1", digest(start))
        sealed = tb.checkpoints([[tb.seal([start, later], 2, "req-1")]])
        self.assertEqual(
            _verdicts(_input([start], sealed, query={"limit": 9, "run": ["run-1"]})),
            {"req-1": "filtered"},
        )
        self.assertEqual(_verdicts(_input([start], sealed)), {"req-1": "truncated"})

    def test_altered_outranks_what_the_query_explains(self) -> None:
        forked = [*CHAIN, tb.event("e-x", "req-1", tb.DECIDED, "e-1", digest(CHAIN[0]))]
        self.assertEqual(
            _verdicts(_input(forked, SEALED, query={"limit": 9, "run": []})), {"req-1": "altered"}
        )


class Envelopes(unittest.TestCase):
    def test_the_first_failure_is_each_envelopes_one_fault(self) -> None:
        payload = tb.checkpoint(1, [tb.seal(CHAIN, 3, "req-1")])
        envelopes = [
            tb.envelope(payload, payload_type="application/other"),
            tb.envelope(b"{}"),
            tb.envelope(tb.checkpoint(1, plane="plane-z"), tb.SEED_OTHER),
            tb.envelope(payload, tb.SEED_B),
            tb.envelope(tb.checkpoint(2, prev=digest(payload), tenant="other"), tb.SEED_B),
            tb.envelope(payload),
        ]
        self.assertEqual(
            _faults(_input(CHAIN, envelopes)),
            [
                ("malformed", "", 1, 0, 0),
                ("malformed", "", 2, 0, 0),
                ("unexpected_plane", "plane-z", 3, 1, 1),
                ("bad_signature", "plane-a", 4, 1, 1),
                ("bad_signature", "plane-a", 5, 2, 2),
            ],
        )
        planes = verify(_input(CHAIN, envelopes)).planes
        self.assertEqual([(p.checkpoints, p.faults) for p in planes], [(1, 2)])

    def test_other_scope_is_judged_after_the_signature(self) -> None:
        payload = tb.checkpoint(1, [tb.seal(CHAIN, 3, "req-1")])
        other = tb.envelope(tb.checkpoint(2, prev=digest(payload), tenant="other"))
        self.assertEqual(
            _faults(_input(CHAIN, [tb.envelope(payload), other])),
            [("other_scope", "plane-a", 2, 2, 2)],
        )

    def test_a_small_order_key_verifies_nothing(self) -> None:
        identity = (1).to_bytes(32, "little")
        payload = tb.checkpoint(1)
        envelope = tb.compact(
            {
                "payloadType": _checkpoint.PAYLOAD_TYPE,
                "payload": base64.b64encode(payload).decode(),
                "signatures": [
                    {
                        "keyid": _checkpoint.key_id(identity),
                        "sig": base64.b64encode(identity + bytes(32)).decode(),
                    }
                ],
            }
        )
        planes = {"plane-a": Key(_checkpoint.key_id(identity), identity)}
        self.assertEqual(
            _faults(_input([], [envelope], planes=planes))[0][:2], ("bad_signature", "plane-a")
        )


class Chain(unittest.TestCase):
    def _cps(self, *payloads: bytes) -> Input:
        return _input(CHAIN, [tb.envelope(p) for p in payloads])

    def test_a_missing_predecessor_is_a_gap_and_not_a_mismatch(self) -> None:
        one = tb.checkpoint(1, [tb.seal(CHAIN, 3, "req-1")])
        three = tb.checkpoint(3, prev="sha256:" + "f" * 64)
        self.assertEqual(_faults(self._cps(one, three)), [("gap", "plane-a", 0, 2, 2)])
        two = tb.checkpoint(2, prev="sha256:" + "f" * 64)
        self.assertEqual(_faults(self._cps(one, two)), [("prev_mismatch", "plane-a", 2, 2, 2)])

    def test_a_fork_and_a_replay_against_every_payload_seen_at_a_sequence(self) -> None:
        one = tb.checkpoint(1, [tb.seal(CHAIN, 3, "req-1")])
        two_a, two_b = (
            tb.checkpoint(2, prev=digest(one)),
            tb.checkpoint(2, [], digest(one), tenant=tb.TENANT),
        )
        two_b = two_b.replace(
            b'"issuedAt":"2026-12-01T10:00:00Z"', b'"issuedAt":"2026-12-01T10:00:01Z"'
        )
        faults = _faults(self._cps(one, two_a, two_b, two_a, two_b))
        self.assertEqual(
            faults,
            [
                ("fork", "plane-a", 3, 2, 2),
                ("replay", "plane-a", 4, 2, 2),
                ("replay", "plane-a", 5, 2, 2),
            ],
        )

    def test_out_of_order_and_no_start(self) -> None:
        one = tb.checkpoint(1, [tb.seal(CHAIN, 3, "req-1")])
        two = tb.checkpoint(2, prev=digest(one))
        three = tb.checkpoint(3, prev=digest(two))
        self.assertEqual(
            _faults(self._cps(three, two)),
            [("out_of_order", "plane-a", 2, 2, 2), ("no_start", "plane-a", 0, 1, 1)],
        )

    def test_the_newest_checkpoint_gives_the_planes_time(self) -> None:
        one = tb.checkpoint(1, [tb.seal(CHAIN, 3, "req-1")])
        two = tb.checkpoint(2, prev=digest(one)).replace(b"10:00:00Z", b"11:00:00.25Z")
        plane = verify(self._cps(two, one)).planes[0]
        self.assertEqual(
            (plane.lowest, plane.newest, plane.issued_at),
            (1, 2, Timestamp(1_796_122_800, 250_000_000)),
        )


class QuietInterval(unittest.TestCase):
    """A prefix is pruned only when each plane first seals position L-1 at or below its c_min."""

    def _verdicts(self, deleted: int) -> dict[str, str]:
        """Checkpoints seal r at 2, q at 2, r at 7; r's first events deleted, pruned_before 1."""
        r, q = tb.chain("req-r", "r", 7), tb.chain("req-q", "q", 2)
        sealed = tb.checkpoints(
            [[tb.seal(r, 2, "req-r")], [tb.seal(q, 2, "req-q")], [tb.seal(r, 7, "req-r")]]
        )
        lines = [line for line in [*r[:2], *q, *r[2:]] if line not in r[:deleted]]
        export = read_evidence_export(tb.evidence_export(lines, pruned_before=1), 99)
        return _verdicts(_input([], sealed, exports=[export]))

    def test_the_whole_trail_is_verified(self) -> None:
        self.assertEqual(self._verdicts(0), {"req-q": "verified", "req-r": "verified"})

    def test_events_first_sealed_after_c_min_are_truncated(self) -> None:
        # L is 5, and position 4 is first sealed by checkpoint 3, above the
        # c_min of 2 that q's seal sets.
        self.assertEqual(self._verdicts(4), {"req-q": "verified", "req-r": "truncated"})

    def test_events_sealed_below_c_min_up_to_position_l_minus_1_are_pruned(self) -> None:
        # Position 2 was sealed by checkpoint 1, below c_min.
        self.assertEqual(self._verdicts(2), {"req-q": "verified", "req-r": "pruned"})


class JudgeRules(unittest.TestCase):
    """Rules of the line checks, the walks and the classing, each at the input it decides."""

    def test_one_event_id_on_two_lines_is_altered(self) -> None:
        twin = tb.event("e-3", "req-1", tb.DECIDED, runId="other")
        self.assertEqual(_verdicts(_input([*CHAIN, twin], SEALED)), {"req-1": "altered"})
        other = tb.event("e-9", "req-1", tb.DECIDED, runId="other")
        self.assertEqual(_verdicts(_input([*CHAIN, other], SEALED)), {"req-1": "unsealed"})

    def test_what_is_missing_outranks_an_unsealed_tail(self) -> None:
        chain = tb.chain("req-1", "e", 5)
        sealed = tb.checkpoints([[tb.seal(chain, 3, "req-1")]])
        # Position 2 gone, the sealed line 3 present, and lines 4 and 5 sealed by nothing.
        lines = [chain[0], *chain[2:]]
        self.assertEqual(_verdicts(_input(lines, sealed)), {"req-1": "truncated"})

    def test_a_line_naming_the_walks_last_line_by_id_alone_is_altered(self) -> None:
        start = CHAIN[0]
        # Named by id, with no link: the forward walk finds no child and a line that names it.
        unlinked = tb.event("e-2", "req-1", tb.DECIDED, "e-1")
        self.assertEqual(_verdicts(_input([start, unlinked], SEALED)), {"req-1": "altered"})
        self.assertEqual(_verdicts(_input([start], SEALED)), {"req-1": "truncated"})

    def test_a_prefix_sealed_in_the_checkpoint_at_c_min_is_truncated(self) -> None:
        r, q = tb.chain("req-r", "r", 4), tb.chain("req-q", "q", 2)
        both = tb.checkpoints(
            [[tb.seal(q, 2, "req-q"), tb.seal(r, 2, "req-r")], [tb.seal(r, 4, "req-r")]]
        )
        export = read_evidence_export(tb.evidence_export([*q, *r[2:]], pruned_before=1), 99)
        self.assertEqual(
            _verdicts(_input([], both, exports=[export])),
            {"req-q": "verified", "req-r": "truncated"},
        )
        apart = tb.checkpoints(
            [[tb.seal(r, 2, "req-r")], [tb.seal(q, 2, "req-q"), tb.seal(r, 4, "req-r")]]
        )
        self.assertEqual(
            _verdicts(_input([], apart, exports=[export])), {"req-q": "verified", "req-r": "pruned"}
        )

    def test_a_wholly_absent_chain_beside_an_orphan_line_is_truncated(self) -> None:
        gone, q = tb.chain("req-1", "g", 2), tb.chain("req-q", "q", 2)
        sealed = tb.checkpoints([[tb.seal(gone, 2, "req-1")], [tb.seal(q, 2, "req-q")]])
        orphan = tb.event("o-1", "req-1", tb.DECIDED)
        export = read_evidence_export(tb.evidence_export([orphan, *q], pruned_before=1), 99)
        self.assertEqual(
            _verdicts(_input([], sealed, exports=[export])),
            {"req-1": "truncated", "req-q": "verified"},
        )
        export = read_evidence_export(tb.evidence_export(q, pruned_before=1), 99)
        self.assertEqual(
            _verdicts(_input([], sealed, exports=[export])),
            {"req-1": "pruned", "req-q": "verified"},
        )

    def test_a_wholly_absent_chain_sealed_at_c_min_is_truncated(self) -> None:
        gone, q = tb.chain("req-1", "g", 2), tb.chain("req-q", "q", 2)
        export = read_evidence_export(tb.evidence_export(q, pruned_before=1), 99)
        together = tb.checkpoints([[tb.seal(gone, 2, "req-1"), tb.seal(q, 2, "req-q")]])
        self.assertEqual(
            _verdicts(_input([], together, exports=[export])),
            {"req-1": "truncated", "req-q": "verified"},
        )
