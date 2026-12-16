"""The command's arguments, refusals, output lines and exit statuses."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from guardana_control.trail import (
    AnchorResult,
    AnchorVerdict,
    Fault,
    PlaneReport,
    Report,
    RequestReport,
    Verdict,
    _cli,
    run,
)
from guardana_control.trail._line import Timestamp
from tests import trail_build as tb


class _Broken(io.StringIO):
    def write(self, text: str) -> int:
        raise BrokenPipeError(32, "Broken pipe")


def _report(*verdicts: Verdict, faults: tuple[Fault, ...] = (), planes: int = 1) -> Report:
    return Report(
        requests=tuple(RequestReport(f"r-{n}", v, 1, 0) for n, v in enumerate(verdicts)),
        faults=faults,
        planes=tuple(PlaneReport(f"p-{n}", 1, 1, 1, Timestamp(0, 0), 0) for n in range(planes)),
        events=1,
        gaps=0,
        duplicates=0,
    )


def _anchored(*verdicts: AnchorVerdict, verdict: Verdict = Verdict.VERIFIED) -> Report:
    results = tuple(AnchorResult(f"p-{n}", a, 1, 1) for n, a in enumerate(verdicts))
    return replace(_report(verdict), anchored=True, anchor=results)


class Usage(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.dir = Path(scratch.name)
        chain = tb.chain("req-1", "e", 2)
        (self.dir / "x.jsonl").write_bytes(tb.evidence_export(chain))
        (self.dir / "c.jsonl").write_bytes(
            tb.checkpoint_export(tb.checkpoints([[tb.seal(chain, 2, "req-1")]]))
        )
        (self.dir / "a.pub").write_bytes(tb.key_line(tb.SEED_A))
        self.args = [
            "--export",
            str(self.dir / "x.jsonl"),
            "--checkpoints",
            str(self.dir / "c.jsonl"),
            "--plane",
            f"plane-a={self.dir / 'a.pub'}",
            "--tenant",
            tb.TENANT,
            "--project",
            tb.PROJECT,
        ]

    def _run(self, args: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = run(args, out, err)
        return code, out.getvalue(), err.getvalue()

    def test_the_whole_command_is_verified(self) -> None:
        code, out, err = self._run(self.args)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(
            out,
            'request "req-1" verified sealed=2 tail=0\n'
            'plane "plane-a" checkpoints=1 lowest=1 newest=1 '
            "issued_at=2026-12-01T10:00:00Z faults=0\n"
            "summary: 1 requests: verified=1 altered=0 truncated=0 unsealed=0 pruned=0 filtered=0; "
            "0 chain faults; 2 events, 0 gaps, 0 duplicates; "
            'plane "plane-a" verified checkpoints 1 through 1; anchor: none\n',
        )

    def test_flags_take_either_prefix_and_either_value_form(self) -> None:
        spelled = [a.replace("--", "-", 1) if a == "--export" else a for a in self.args]
        joined = [f"{a}={b}" for a, b in zip(self.args[::2], self.args[1::2], strict=True)]
        for args in (spelled, joined):
            self.assertEqual(self._run(args)[0], 0)

    def test_each_usage_refusal_exits_2_with_one_line_and_no_output(self) -> None:
        a = self.args
        for args, why in (
            ([*a, "extra"], "no argument"),
            ([*a, "--", "--tenant"], "no argument"),
            (a[2:], "--export at least once"),
            ([*a, "--checkpoints", a[3]], "--checkpoints once"),
            (a[:4] + a[6:], "--plane at least once"),
            ([*a, "--tenant", "other"], "--tenant once"),
            ([*a[:-1], ""], "--project once"),
            ([*a, "--run", "r", "--after", "c"], "--after is trail export's"),
            ([*a, "--kind", "k"], "--kind is trail export's"),
            ([*a, "--limit=3"], "--limit is trail export's"),
            ([*a, "--nope", "x"], "not defined: -nope"),
            ([*a, "--help"], "not defined: -help"),
            ([*a, "---export", "x"], "bad flag syntax"),
            ([*a, "--tenant"], "needs an argument"),
            ([*a[:4], "--plane", "plane-a", *a[6:]], "not id=file"),
            ([*a[:4], "--plane", "=x", *a[6:]], "not id=file"),
            ([*a, "--plane", a[5]], 'plane "plane-a" given twice'),
            ([*a[:4], "--plane", f"p={self.dir / 'x.jsonl'}", *a[6:]], "not a public key line"),
            ([*a[:2], "--export", str(self.dir), *a[2:]], "not a regular file"),
            ([*a[:2], "--export", str(self.dir / "absent"), *a[2:]], "opening"),
            ([*a[:-3], "acme", "--project", " orders"], "project: not an identifier"),
        ):
            with self.subTest(why=why):
                code, out, err = self._run(args)
                self.assertEqual((code, out), (2, ""), err)
                self.assertIn(why, err)
                self.assertTrue(err.startswith("guardana_control.trail: verify: "), err)
                self.assertEqual(err.count("\n"), 1)

    def test_a_tenant_filter_without_the_verified_tenant_exits_2(self) -> None:
        chain = tb.chain("req-1", "e", 2)
        (self.dir / "x.jsonl").write_bytes(
            tb.evidence_export(chain, query={"limit": 9, "tenant": ["other"]})
        )
        code, out, err = self._run(self.args)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("tenant filter", err)

    def test_only_a_whole_checkpoint_export_is_verified(self) -> None:
        chain = tb.chain("req-1", "e", 2)
        envelopes = tb.checkpoints([[tb.seal(chain, 2, "req-1")]])
        for why, raw in (
            ("after 1", tb.checkpoint_export(envelopes, after=1)),
            ("end_reached false", tb.checkpoint_export(envelopes, end_reached=False)),
            ("trailer", tb.checkpoint_export(envelopes).rsplit(b"\n", 2)[0] + b"\n"),
        ):
            (self.dir / "c.jsonl").write_bytes(raw)
            with self.subTest(why=why):
                code, out, err = self._run(self.args)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(why, err)
                self.assertEqual(err.count("\n"), 1)

    def test_main_takes_the_word_verify(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual((_cli.main(["export"]), _cli.main([])), (2, 2))
        self.assertEqual(err.getvalue().count("usage: verify --export"), 2)

    def test_standard_output_that_cannot_be_written_exits_1(self) -> None:
        err = io.StringIO()
        self.assertEqual(run(self.args, _Broken(), err), 1)
        self.assertIn("writing to standard output", err.getvalue())


class Output(unittest.TestCase):
    def test_each_fault_shape(self) -> None:
        faults = (
            Fault("malformed", "", 1),
            Fault("bad_signature", "p-0", 2, 4, 4),
            Fault("no_checkpoint", "p-1"),
            Fault("gap", "p-0", 0, 3, 5),
        )
        text = _cli.render(_report(faults=faults))
        self.assertIn(
            'chain - malformed checkpoint=1\nchain "p-0" bad_signature checkpoint=2 sequence=4-4\n'
            'chain "p-1" no_checkpoint\nchain "p-0" gap sequence=3-5\n',
            text,
        )

    def test_a_plane_with_faults_is_not_verified_and_one_with_none_reads_no_time(self) -> None:
        report = Report((), (), (PlaneReport("p", 0, 0, 0, None, 1),), 0, 0, 0)
        self.assertEqual(
            _cli.render(report),
            'plane "p" checkpoints=0 lowest=0 newest=0 faults=1\n'
            "summary: 0 requests: verified=0 altered=0 truncated=0 unsealed=0 pruned=0 filtered=0; "
            '0 chain faults; 0 events, 0 gaps, 0 duplicates; plane "p" not verified; '
            "anchor: none\n",
        )

    def test_exit_statuses(self) -> None:
        v = Verdict
        for report, code in (
            (_report(v.VERIFIED, v.PRUNED, v.FILTERED), 0),
            (_report(v.VERIFIED, v.UNSEALED), 3),
            (_report(v.UNSEALED, v.ALTERED), 1),
            (_report(v.TRUNCATED), 1),
            (_report(v.UNKNOWN), 1),
            (_report(v.VERIFIED, faults=(Fault("gap", "p-0", 0, 2, 2),)), 1),
            (_report(v.VERIFIED, planes=0), 1),
            (_report(), 0),
            (_anchored(AnchorVerdict.MATCHED), 0),
            (_anchored(AnchorVerdict.MATCHED, verdict=v.UNSEALED), 3),
            (_anchored(AnchorVerdict.MATCHED, AnchorVerdict.CONTRADICTED), 1),
            (_anchored(AnchorVerdict.NOT_CHECKABLE), 1),
            (_anchored(AnchorVerdict.UNKNOWN), 1),
            (_anchored(), 1),
        ):
            with self.subTest(report=report):
                self.assertEqual(_cli.exit_status(report), code)
