"""The shared adversarial set: every case under testdata/trail-verify through the command."""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from guardana_control.trail import _cli, run

HERE = Path(__file__).resolve().parent
SET = HERE.parents[2] / "testdata" / "trail-verify"
SRC = HERE.parent / "src"

_REQUEST = re.compile(r'request ("(?:[^"\\]|\\.)*") (\w+) sealed=(\d+) tail=(\d+)')
_CHAIN = re.compile(r'chain (-|"(?:[^"\\]|\\.)*") (\w+)(?: checkpoint=\d+)?(?: sequence=\d+-\d+)?')
_PLANE = re.compile(
    r'plane ("(?:[^"\\]|\\.)*") checkpoints=(\d+) lowest=(\d+) newest=(\d+)'
    r"(?: issued_at=\S+)? faults=(\d+)"
)
_ANCHOR = re.compile(r'anchor ("(?:[^"\\]|\\.)*") (\w+) sequence=(\d+) envelopes=(\d+)')
_GONE = re.compile(r'anchor_gone ("(?:[^"\\]|\\.)*") sequence=(\d+-\d+) pruned_or_removed')
_VERDICTS = ("verified", "altered", "truncated", "unsealed", "pruned", "filtered")
_ANCHOR_VERDICTS = ("matched", "contradicted", "not_checkable")
_MEMBERS = {
    "note",
    "tenant",
    "project",
    "exports",
    "checkpoints",
    "planes",
    "exit",
    "requests",
    "faults",
    "anchor",
    "anchors",
    "anchor_gone",
}


def case_directories(root: Path) -> list[Path]:
    """Every case directory of the set.

    A directory that no case names as the home of its keys must hold case.json.
    """
    directories = sorted(p for p in root.iterdir() if p.is_dir())
    cases = [d for d in directories if (d / "case.json").is_file()]
    keys = set()
    for d in cases:
        for path in json.loads((d / "case.json").read_text(encoding="utf-8"))["planes"].values():
            keys.add((d / path).resolve().parent)
    stray = [d.name for d in directories if d not in cases and d.resolve() not in keys]
    if stray:
        raise AssertionError(f"directories with no case.json: {stray}")
    if not cases:
        raise AssertionError(f"{root} holds no case")
    return cases


def arguments(directory: Path, case: dict[str, Any]) -> list[str]:
    args: list[str] = []
    for export in case["exports"]:
        args += ["--export", str(directory / export)]
    args += ["--checkpoints", str(directory / case["checkpoints"])]
    for plane, key in case["planes"].items():
        args += ["--plane", f"{plane}={directory / key}"]
    if "anchor" in case:
        args += ["--anchor", str(directory / case["anchor"])]
    return [*args, "--tenant", case["tenant"], "--project", case["project"]]


def _records(directory: Path, exports: list[str], kind: str) -> int:
    """The records of one type the exports hold, counted from the files alone."""
    total = 0
    for export in exports:
        for line in (directory / export).read_text(encoding="utf-8").splitlines():
            total += json.loads(line)["type"] == kind
    return total


class SharedSet(unittest.TestCase):
    def test_every_case_gives_its_exit_verdicts_and_faults(self) -> None:
        cases = case_directories(SET)
        ran = 0
        for directory in cases:
            case = json.loads((directory / "case.json").read_text(encoding="utf-8"))
            with self.subTest(directory.name):
                self.assertEqual(set(case) - _MEMBERS, set(), "a member the runner does not read")
                out, err = io.StringIO(), io.StringIO()
                code = run(arguments(directory, case), out, err)
                self.assertEqual(code, case["exit"], err.getvalue())
                self._holds(directory, case, out.getvalue())
                ran += 1
        self.assertEqual(ran, len(cases))
        self.assertGreaterEqual(ran, 40)

    def _holds(self, directory: Path, case: dict[str, Any], stdout: str) -> None:
        lines = stdout.splitlines()
        if case["exit"] == _cli.EXIT_USAGE:
            self.assertEqual(lines, [])
            self.assertEqual((case["requests"], case["faults"]), ({}, []))
            self.assertNotIn("anchors", case)
            return
        requests = {}
        faults = []
        planes = []
        anchors = {}
        gone = {}
        for line in lines[:-1]:
            if m := _REQUEST.fullmatch(line):
                requests[json.loads(m[1])] = m[2]
            elif m := _CHAIN.fullmatch(line):
                faults.append(m[2])
            elif m := _PLANE.fullmatch(line):
                planes.append(m)
            elif m := _ANCHOR.fullmatch(line):
                anchors[json.loads(m[1])] = m[2]
            elif m := _GONE.fullmatch(line):
                gone[json.loads(m[1])] = m[2]
            else:
                self.fail(f"a line the command does not write: {line}")
        self.assertEqual(requests, case["requests"])
        self.assertEqual(sorted(faults), sorted(case["faults"]))
        self.assertEqual([json.loads(p[1]) for p in planes], sorted(case["planes"]))
        self.assertEqual(anchors, case.get("anchors", {}))
        self.assertEqual(gone, case.get("anchor_gone", {}))
        self.assertEqual(lines[-1], self._summary(directory, case, planes))

    def _summary(self, directory: Path, case: dict[str, Any], planes: list[re.Match[str]]) -> str:
        verdicts = list(case["requests"].values())
        counts = " ".join(f"{v}={verdicts.count(v)}" for v in _VERDICTS)
        events, gaps, duplicates = (
            _records(directory, case["exports"], kind) for kind in ("event", "gap", "duplicate")
        )
        summary = (
            f"summary: {len(verdicts)} requests: {counts}; {len(case['faults'])} chain faults; "
            f"{events} events, {gaps} gaps, {duplicates} duplicates"
        )
        for p in planes:
            if p[5] == "0":
                summary += f"; plane {p[1]} verified checkpoints {p[3]} through {p[4]}"
            else:
                summary += f"; plane {p[1]} not verified"
        if "anchor" not in case:
            return summary + "; anchor: none"
        verdicts = list(case["anchors"].values())
        tally = " ".join(f"{v}={verdicts.count(v)}" for v in _ANCHOR_VERDICTS)
        return summary + "; anchor: " + tally

    def test_a_directory_with_no_case_is_refused_and_the_key_directory_is_not(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            _lay_out(root, [("keys", None), ("a", "keys")])
            self.assertEqual([d.name for d in case_directories(root)], ["a"])
            _lay_out(root, [("b", None)])
            with self.assertRaisesRegex(AssertionError, r"no case.json: \['b'\]"):
                case_directories(root)

    def test_an_empty_set_is_refused(self) -> None:
        with (
            tempfile.TemporaryDirectory() as scratch,
            self.assertRaisesRegex(AssertionError, "holds no case"),
        ):
            case_directories(Path(scratch))

    def test_the_command_runs_as_a_module(self) -> None:
        directory = SET / "untouched"
        case = json.loads((directory / "case.json").read_text(encoding="utf-8"))
        code = (
            "import runpy, sys\n"
            f"sys.path.append({str(SRC)!r})\n"
            "sys.argv = ['trail', *sys.argv[1:]]\n"
            "runpy.run_module('guardana_control.trail', run_name='__main__')\n"
        )
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-I", "-B", "-c", code, "verify", *arguments(directory, case)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertTrue(done.stdout.startswith('request "req-1" verified sealed=4 tail=0\n'))


def _lay_out(root: Path, layout: list[tuple[str, str | None]]) -> None:
    """Directories under root: (name, the key directory its case names, or None for no case)."""
    for name, keys in layout:
        (root / name).mkdir()
        if keys is not None:
            case = {"planes": {"plane-a": f"../{keys}/plane-a.pub"}}
            (root / name / "case.json").write_text(json.dumps(case), encoding="utf-8")
