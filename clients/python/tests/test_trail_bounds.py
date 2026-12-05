"""Each bound of the trail verifier at its value and one past it, and the defaults pinned."""

from __future__ import annotations

import base64
import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from guardana_control.trail import (
    BoundError,
    Bounds,
    InputError,
    Key,
    Limits,
    Refused,
    Verdict,
    _checkpoint,
    _cli,
    _exports,
    _line,
    _report,
    _text,
    read_checkpoint_export,
    read_evidence_export,
    run,
    verify,
)
from guardana_control.trail._checkpoint import Checkpoint, Seal
from guardana_control.trail._report import Input
from tests import trail_build as tb

KEY_A = Key(_checkpoint.key_id(tb.public_of(tb.SEED_A)), tb.public_of(tb.SEED_A))


def _pad_json(line: bytes, size: int) -> bytes:
    """line with spaces before its closing brace, size bytes long."""
    return line[:-1] + b" " * (size - len(line)) + b"}"


def _trail(requests: int = 1, envelopes: int = 1, events: int = 2) -> Input:
    """requests chains of events each, sealed by the first of envelopes checkpoints."""
    chains = [tb.chain(f"req-{n}", f"e{n}", events) for n in range(requests)]
    seals = [tb.seal(c, events, f"req-{n}") for n, c in enumerate(chains)]
    signed = tb.checkpoints([seals] + [[] for _ in range(envelopes - 1)])
    export = read_evidence_export(tb.evidence_export([x for c in chains for x in c]), 10**6)
    return Input(
        tb.TENANT,
        tb.PROJECT,
        {"plane-a": KEY_A},
        [export],
        read_checkpoint_export(tb.checkpoint_export(signed), 10**6).envelopes,
    )


def _with(given: Input, **limits: int) -> Input:
    return Input(
        given.tenant,
        given.project,
        given.planes,
        given.exports,
        given.checkpoints,
        given.head_pruned,
        Limits(**limits),
    )


def _paged(pages: int) -> list[_exports.EvidenceExport]:
    """One chain exported in pages, each after the cursor the one before ended at."""
    lines = tb.chain("req-1", "e", pages)
    out = []
    for n, line in enumerate(lines):
        query: dict[str, object] = {"limit": 1}
        if n:
            query["after"] = f"next-{n}"
        last = n == pages - 1
        raw = tb.evidence_export(
            [line], query=query, end_reached=last, next_cursor="" if last else f"next-{n + 1}"
        )
        out.append(read_evidence_export(raw, 10))
    return out


class Defaults(unittest.TestCase):
    def test_the_defaults_are_the_constants(self) -> None:
        self.assertEqual(
            Limits().resolved(), Limits(10_000, 1_000_000, 100_000, 100_000, 1_000_000, 64)
        )
        self.assertEqual(
            (_report.MAX_EXPORTS, _report.MAX_EVENTS, _report.MAX_REQUESTS),
            (10_000, 1_000_000, 100_000),
        )
        self.assertEqual(
            (_report.MAX_CHECKPOINTS, _report.MAX_SEALS, _report.MAX_PLANES),
            (100_000, 1_000_000, 64),
        )
        self.assertEqual(Bounds(), Bounds(268_435_456, 1_073_741_824, Limits()))
        self.assertEqual(_cli.MAX_KEY_FILE_BYTES, 1024)
        self.assertEqual(_line.MAX_LINE_BYTES, 786_432)
        self.assertEqual(_checkpoint.MAX_PAYLOAD_BYTES, 589_485)
        self.assertEqual(_checkpoint.MAX_SEALS_PER_CHECKPOINT, 255)
        self.assertEqual(_checkpoint.MAX_KEY_ID_BYTES, 256)
        self.assertEqual(_exports.MAX_EXPORT_LINE_BYTES, 790_528)
        self.assertEqual(_exports.MAX_EVIDENCE_LINE_BYTES, 790_528)
        self.assertEqual(_exports.MAX_LOG_BYTES, 4096)
        self.assertEqual(_text.MAX_ID_BYTES, 1024)

    def test_a_limit_left_at_zero_takes_its_constant_and_one_given_holds(self) -> None:
        self.assertEqual(Limits(planes=3).resolved().planes, 3)
        self.assertEqual(Limits(planes=3).resolved().exports, 10_000)


class Sizes(unittest.TestCase):
    def test_an_event_line_at_the_bound_is_read_and_one_byte_more_is_not(self) -> None:
        bare = tb.event("e-1", "req-1", executionId="")
        line = tb.event("e-1", "req-1", executionId="x" * (_line.MAX_LINE_BYTES - len(bare)))
        self.assertEqual(len(line), _line.MAX_LINE_BYTES)
        self.assertEqual(_line.parse_line(line).event_id, "e-1")
        longer = tb.event("e-1", "req-1", executionId="x" * (_line.MAX_LINE_BYTES - len(bare) + 1))
        with self.assertRaisesRegex(InputError, "over 786432"):
            _line.parse_line(longer)

    def test_a_payload_at_the_bound_is_read_and_one_byte_more_is_not(self) -> None:
        payload = tb.checkpoint(1)
        _checkpoint.decode(_pad_json(payload, _checkpoint.MAX_PAYLOAD_BYTES))
        with self.assertRaisesRegex(InputError, "over 589485"):
            _checkpoint.decode(_pad_json(payload, _checkpoint.MAX_PAYLOAD_BYTES + 1))

    def test_the_worst_case_payload_of_255_seals_fits_and_256_would_not(self) -> None:
        # Every byte of these identifiers is escaped, and the request ids differ in their last bits.
        worst_id = "\\" * 1024

        def request_id(n: int) -> str:
            return worst_id[:-9] + "".join("\\" if n >> b & 1 else '"' for b in range(8, -1, -1))

        def worst(seals: int) -> int:
            many = tuple(
                Seal(request_id(n), "sha256:" + "a" * 64, 2**64 - 1, "sha256:" + "b" * 64)
                for n in range(seals)
            )
            stamp = _line.Timestamp(0, 1)
            return len(
                _checkpoint.encode(
                    Checkpoint(
                        worst_id, worst_id, worst_id, 2**64 - 1, "sha256:" + "c" * 64, stamp, many
                    )
                )
            )

        # Each seal adds 2,284 bytes and a comma; the first seal brings the list instead.
        self.assertEqual([worst(n) for n in (0, 1, 2)], [6362, 8657, 10942])
        self.assertEqual(worst(255), 6372 + 2285 * 255)
        self.assertEqual(worst(255), 589_047)
        self.assertLessEqual(worst(255), _checkpoint.MAX_PAYLOAD_BYTES)
        self.assertGreater(6372 + 2285 * 256, _checkpoint.MAX_PAYLOAD_BYTES)

    def test_255_seals_are_checked_and_256_are_refused(self) -> None:
        def with_seals(n: int) -> Checkpoint:
            seals = tuple(
                Seal(f"r-{i:03d}", "sha256:" + "a" * 64, 1, "sha256:" + "a" * 64) for i in range(n)
            )
            return Checkpoint("p", "t", "o", 1, "", tb.ISSUED, seals)

        _checkpoint.check(with_seals(255))
        with self.assertRaisesRegex(InputError, "more than 255 seals"):
            _checkpoint.check(with_seals(256))

    def test_a_key_id_of_256_bytes_is_read_and_257_is_not(self) -> None:
        def with_key_id(n: int) -> bytes:
            sig = base64.b64encode(bytes(64)).decode()
            return tb.compact(
                {"payloadType": "t", "payload": "", "signatures": [{"keyid": "k" * n, "sig": sig}]}
            )

        self.assertEqual(len(_checkpoint.parse_envelope(with_key_id(256)).key_id), 256)
        with self.assertRaisesRegex(InputError, "keyid"):
            _checkpoint.parse_envelope(with_key_id(257))

    def test_an_identifier_of_1024_bytes_is_one_and_1025_is_not(self) -> None:
        self.assertEqual(_text.id_problem("\u00e9" * 512), "")
        self.assertEqual(_text.id_problem("a" + "\u00e9" * 512), "over 1024 bytes")

    def test_an_export_line_at_the_bound_is_read_and_one_byte_more_is_not(self) -> None:
        bound = _exports.MAX_EXPORT_LINE_BYTES
        record = b'{"type":"checkpoint","envelope":%s}' % tb.checkpoints([[]])[0]
        header = tb.checkpoint_export([]).rstrip(b"\n")
        self.assertEqual(
            len(
                read_checkpoint_export(
                    header + b"\n" + _pad_json(record, bound) + b"\n", 1
                ).envelopes
            ),
            1,
        )
        with self.assertRaisesRegex(InputError, "line 2: past 790528 bytes"):
            read_checkpoint_export(header + b"\n" + _pad_json(record, bound + 1) + b"\n", 1)

    def test_an_evidence_line_at_the_bound_is_read_and_one_byte_more_is_not(self) -> None:
        bound = _exports.MAX_EVIDENCE_LINE_BYTES
        lines = tb.evidence_export([tb.event("e-1", "req-1", tb.PROPOSED)]).split(b"\n")
        for size, works in ((bound, True), (bound + 1, False)):
            raw = b"\n".join([lines[0], _pad_json(lines[1], size), *lines[2:]])
            with self.subTest(size=size):
                if works:
                    self.assertEqual(len(read_evidence_export(raw, 1).events), 1)
                else:
                    with self.assertRaisesRegex(InputError, "line 2: past 790528 bytes"):
                        read_evidence_export(raw, 1)

    def test_a_log_of_4096_bytes_is_read_and_4097_is_not(self) -> None:
        for size, works in ((4096, True), (4097, False)):
            raw = tb.checkpoint_export([]).replace(
                b'"log":"checkpoints"', b'"log":"%s"' % (b"l" * size)
            )
            with self.subTest(size=size):
                if works:
                    read_checkpoint_export(raw, 1)
                else:
                    with self.assertRaisesRegex(InputError, "log"):
                        read_checkpoint_export(raw, 1)

    def test_a_minor_of_nine_digits_is_read_and_ten_are_not(self) -> None:
        self.assertTrue(_exports.of_major("0.123456789", "0"))
        self.assertFalse(_exports.of_major("0.1234567890", "0"))


class Totals(unittest.TestCase):
    """Each total at a small limit and one past it."""

    def test_exports(self) -> None:
        given = _trail()
        paged = Input(given.tenant, given.project, given.planes, _paged(3), given.checkpoints)
        verify(_with(paged, exports=3))
        with self.assertRaisesRegex(BoundError, "more than 2 exports"):
            verify(_with(paged, exports=2))

    def test_events(self) -> None:
        given = _trail(events=3)
        verify(_with(given, events=3))
        with self.assertRaisesRegex(BoundError, "more than 2 events"):
            verify(_with(given, events=2))
        raw = tb.evidence_export(tb.chain("req-1", "e", 3))
        self.assertEqual(len(read_evidence_export(raw, 3).events), 3)
        with self.assertRaisesRegex(BoundError, "more than 2 events"):
            read_evidence_export(raw, 2)

    def test_requests(self) -> None:
        given = _trail(requests=3)
        self.assertEqual(len(verify(_with(given, requests=3)).requests), 3)
        with self.assertRaisesRegex(BoundError, "more than 2 requests"):
            verify(_with(given, requests=2))

    def test_requests_named_only_by_seals(self) -> None:
        sealed = [tb.seal(tb.chain(f"gone-{n}", f"g{n}", 2), 2, f"gone-{n}") for n in range(3)]
        envelopes = read_checkpoint_export(
            tb.checkpoint_export(tb.checkpoints([sealed])), 9
        ).envelopes
        given = _trail()
        given = Input(given.tenant, given.project, given.planes, given.exports, envelopes)
        verify(_with(given, requests=4))
        with self.assertRaisesRegex(BoundError, "more than 3 requests"):
            verify(_with(given, requests=3))

    def test_checkpoints(self) -> None:
        given = _trail(envelopes=3)
        verify(_with(given, checkpoints=3))
        with self.assertRaisesRegex(BoundError, "more than 2 checkpoints"):
            verify(_with(given, checkpoints=2))
        raw = tb.checkpoint_export(tb.checkpoints([[], [], []]))
        self.assertEqual(len(read_checkpoint_export(raw, 3).envelopes), 3)
        with self.assertRaisesRegex(BoundError, "more than 2 checkpoints"):
            read_checkpoint_export(raw, 2)

    def test_seals(self) -> None:
        given = _trail(requests=3)
        verify(_with(given, seals=3))
        with self.assertRaisesRegex(BoundError, "more than 2 seals"):
            verify(_with(given, seals=2))

    def test_planes(self) -> None:
        given = _trail()
        planes = {
            "plane-a": KEY_A,
            "plane-b": Key(_checkpoint.key_id(tb.public_of(tb.SEED_B)), tb.public_of(tb.SEED_B)),
        }
        two = Input(given.tenant, given.project, planes, given.exports, given.checkpoints)
        verify(_with(two, planes=2))
        with self.assertRaisesRegex(BoundError, "more than 1 planes"):
            verify(_with(two, planes=1))


class Files(unittest.TestCase):
    """The command's bounds on the files it reads."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        chain = tb.chain("req-1", "e", 2)
        self.export = self._file("export.jsonl", tb.evidence_export(chain))
        self.cps = self._file(
            "cps.jsonl", tb.checkpoint_export(tb.checkpoints([[tb.seal(chain, 2, "req-1")]]))
        )
        self.key = self._file("a.pub", tb.key_line(tb.SEED_A))

    def _file(self, name: str, data: bytes) -> Path:
        (self.dir / name).write_bytes(data)
        return self.dir / name

    def _run(
        self, bounds: Bounds, *, planes: Sequence[str] = (), exports: Sequence[Path] = ()
    ) -> tuple[int, str]:
        args: list[str] = []
        for export in exports or (self.export,):
            args += ["--export", str(export)]
        args += ["--checkpoints", str(self.cps)]
        for plane in planes or (f"plane-a={self.key}",):
            args += ["--plane", plane]
        out, err = io.StringIO(), io.StringIO()
        code = run([*args, "--tenant", tb.TENANT, "--project", tb.PROJECT], out, err, bounds)
        return code, err.getvalue()

    def test_a_file_at_the_bound_is_read_and_one_byte_more_is_not(self) -> None:
        largest = max(self.export.stat().st_size, self.cps.stat().st_size)
        self.assertEqual(self._run(Bounds(file=largest))[0], 0)
        code, err = self._run(Bounds(file=largest - 1))
        self.assertEqual(code, 2)
        self.assertIn(f"over {largest - 1} bytes", err)

    def test_the_files_together_at_the_bound_are_read_and_one_byte_more_is_not(self) -> None:
        total = self.export.stat().st_size + self.cps.stat().st_size
        self.assertEqual(self._run(Bounds(total=total))[0], 0)
        code, err = self._run(Bounds(total=total - 1))
        self.assertEqual(code, 2)
        self.assertIn("--checkpoints", err)

    def test_a_key_file_of_1024_bytes_is_read_as_a_key_line_and_1025_is_not_read(self) -> None:
        line = tb.key_line(tb.SEED_A)
        at = self._file("at.pub", line + b"\n" * (1024 - len(line)))
        past = self._file("past.pub", line + b"\n" * (1025 - len(line)))
        self.assertIn("not a public key line", self._run(Bounds(), planes=[f"plane-a={at}"])[1])
        self.assertIn("over 1024 bytes", self._run(Bounds(), planes=[f"plane-a={past}"])[1])

    def test_planes_and_exports_are_counted_before_any_file_is_read(self) -> None:
        absent = str(self.dir / "absent.pub")
        planes = [f"plane-a={absent}", f"plane-b={absent}"]
        code, err = self._run(Bounds(limits=Limits(planes=1)), planes=planes)
        self.assertEqual(code, 2)
        self.assertIn("more than 1 planes or 10000 exports", err)
        code, err = self._run(Bounds(limits=Limits(planes=2)), planes=planes)
        self.assertIn("opening", err)
        exports = [self.dir / "absent-1", self.dir / "absent-2"]
        code, err = self._run(Bounds(limits=Limits(exports=1)), exports=exports)
        self.assertIn("more than 64 planes or 1 exports", err)


class Verdicts(unittest.TestCase):
    def test_the_scenario_the_totals_use_is_verified(self) -> None:
        self.assertEqual(
            [r.verdict for r in verify(_trail(requests=2)).requests], [Verdict.VERIFIED] * 2
        )
        self.assertTrue(issubclass(BoundError, Refused))
