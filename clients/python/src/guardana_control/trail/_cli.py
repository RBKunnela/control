"""The command: verify --export, --checkpoints, --plane, --anchor, --tenant and --project."""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final, TextIO

from ._anchor import MAX_ANCHOR_BYTES, AnchorVerdict, read_anchor
from ._checkpoint import key_id, parse_public
from ._errors import BoundError, InputError, Refused
from ._exports import CheckpointExport, read_checkpoint_export, read_evidence_export
from ._report import Input, Key, Limits, Report, Verdict
from ._text import quote_ascii
from ._verify import verify

FORM: Final = (
    "--export <file>... --checkpoints <file> --plane <id>=<public-key-file>... "
    "[--anchor <file>] --tenant <id> --project <id>"
)
MAX_FILE_BYTES: Final = 256 << 20
MAX_TOTAL_BYTES: Final = 1 << 30
MAX_KEY_FILE_BYTES: Final = 1 << 10
KEY_LINE_BYTES: Final = 44

EXIT_OK: Final = 0
EXIT_FAIL: Final = 1
EXIT_USAGE: Final = 2
EXIT_UNSEALED: Final = 3

PROGRAM: Final = __name__.rpartition(".")[0] + ": verify"

_VERIFY_FLAGS: Final = ("export", "checkpoints", "plane", "anchor", "tenant", "project")
# Flags trail export takes, which verify names and refuses.
_EXPORT_FLAGS: Final = ("after", "limit", "max-bytes", "request", "run", "kind")
_USAGE: Final = (
    "takes --export at least once, --checkpoints once, --plane at least once, "
    "--anchor at most once, --tenant once, --project once, and no argument"
)


@dataclass(frozen=True)
class Bounds:
    """What the command reads within: each file, all files together, and the verifier's totals."""

    file: int = MAX_FILE_BYTES
    total: int = MAX_TOTAL_BYTES
    limits: Limits = field(default_factory=Limits)


class _UsageError(Exception):
    pass


def parse_flags(args: Sequence[str]) -> tuple[dict[str, list[str]], list[str]]:
    """Flags as Go's flag package reads them: -name or --name, a value after = or next.

    Parsing stops at the first argument that is not a flag, or after "--".
    """
    values: dict[str, list[str]] = {name: [] for name in (*_VERIFY_FLAGS, *_EXPORT_FLAGS)}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("", "-") or not arg.startswith("-"):
            break
        if arg == "--":
            i += 1
            break
        name = arg[2:] if arg.startswith("--") else arg[1:]
        if name == "" or name[0] in "-=":
            raise _UsageError(f"bad flag syntax: {arg}")
        name, has_value, value = name.partition("=")
        if name not in values:
            raise _UsageError(f"flag provided but not defined: -{name}")
        if not has_value:
            if i + 1 >= len(args):
                raise _UsageError(f"flag needs an argument: -{name}")
            i += 1
            value = args[i]
        values[name].append(value)
        i += 1
    return values, list(args[i:])


def usage_problem(values: dict[str, list[str]], rest: list[str]) -> str:
    """Why these arguments are refused, or the empty string."""
    stray = sorted(name for name in _EXPORT_FLAGS if values[name])
    if stray:
        return f"--{stray[0]} is trail export's"
    tenants, projects = values["tenant"], values["project"]
    if (
        rest
        or not values["export"]
        or len(values["checkpoints"]) != 1
        or not values["plane"]
        or len(values["anchor"]) > 1
        or len(tenants) != 1
        or tenants[0] == ""
        or len(projects) != 1
        or projects[0] == ""
    ):
        return _USAGE
    return ""


def read_regular(path: str, limit: int) -> bytes:
    """A regular file of at most limit bytes, judged from the descriptor it is read through."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise InputError(f"opening: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise InputError("not a regular file")
        if info.st_size > limit:
            raise BoundError(f"over {limit} bytes")
        chunks: list[bytes] = []
        size = 0
        while size <= limit:
            chunk = os.read(fd, min(1 << 20, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > limit:
            raise BoundError(f"over {limit} bytes")
        return b"".join(chunks)
    except OSError as exc:
        raise InputError(f"reading: {exc.strerror}") from None
    finally:
        os.close(fd)


def _refused(flag: str, path: str, exc: Refused) -> Refused:
    return type(exc)(f"--{flag} {quote_ascii(path)}: {exc}")


def _read_key(path: str) -> bytes:
    try:
        line = read_regular(path, MAX_KEY_FILE_BYTES)
        if len(line.removesuffix(b"\n")) != KEY_LINE_BYTES:
            raise InputError("not a public key line")
        return parse_public(line.decode("ascii", "replace"))
    except Refused as exc:
        raise _refused("plane", path, exc) from None


def read_input(values: dict[str, list[str]], bounds: Bounds) -> Input:
    """The verifier's input from the files the flags name, each read within the bounds."""
    limits = bounds.limits.resolved()
    if len(values["plane"]) > limits.planes or len(values["export"]) > limits.exports:
        raise BoundError(f"more than {limits.planes} planes or {limits.exports} exports")
    planes: dict[str, Key] = {}
    for value in values["plane"]:
        plane, has_file, path = value.partition("=")
        if not has_file or plane == "" or path == "":
            raise InputError("--plane: not id=file")
        if plane in planes:
            raise InputError(f"--plane: plane {quote_ascii(plane)} given twice")
        public = _read_key(path)
        planes[plane] = Key(key_id(public), public)
    budget = bounds.total
    events = limits.events
    exports = []
    for path in values["export"]:
        try:
            raw = read_regular(path, min(bounds.file, budget))
            budget -= len(raw)
            export = read_evidence_export(raw, events)
        except Refused as exc:
            raise _refused("export", path, exc) from None
        events -= len(export.events)
        exports.append(export)
    path = values["checkpoints"][0]
    try:
        raw = read_regular(path, min(bounds.file, budget))
        budget -= len(raw)
        checkpoints = read_checkpoint_export(raw, limits.checkpoints)
        _whole(checkpoints)
    except Refused as exc:
        raise _refused("checkpoints", path, exc) from None
    anchor = None
    for path in values["anchor"]:
        try:
            anchor = read_anchor(read_regular(path, min(bounds.file, MAX_ANCHOR_BYTES, budget)))
        except Refused as exc:
            raise _refused("anchor", path, exc) from None
    return Input(
        tenant=values["tenant"][0],
        project=values["project"][0],
        planes=planes,
        exports=exports,
        checkpoints=checkpoints.envelopes,
        head_pruned=checkpoints.pruned_before > 0,
        limits=limits,
        anchor=anchor,
    )


def _whole(checkpoints: CheckpointExport) -> None:
    """Refuse an export that is not the whole log: a fork in the rest of the log is not in it."""
    if checkpoints.after != 0:
        raise InputError(
            f"written with after {checkpoints.after}, not from the log's start;"
            " trail verify takes a whole export"
        )
    if not checkpoints.end_reached:
        raise InputError(
            "its trailer says end_reached false: checkpoints follow it in the log;"
            " trail verify takes a whole export"
        )


def _plane(plane: str) -> str:
    return quote_ascii(plane) if plane else "-"


def render(report: Report) -> str:
    """The report as the command prints it: requests, chain faults, planes, then the summary."""
    out = []
    for r in report.requests:
        out.append(f"request {quote_ascii(r.id)} {r.verdict} sealed={r.sealed} tail={r.tail}\n")
    for f in report.faults:
        line = f"chain {_plane(f.plane)} {f.kind}"
        if f.index > 0:
            line += f" checkpoint={f.index}"
        if f.first > 0:
            line += f" sequence={f.first}-{f.last}"
        out.append(line + "\n")
    for p in report.planes:
        line = (
            f"plane {_plane(p.id)} checkpoints={p.checkpoints} lowest={p.lowest} newest={p.newest}"
        )
        if p.newest > 0 and p.issued_at is not None:
            line += f" issued_at={p.issued_at.rfc3339_nano()}"
        out.append(line + f" faults={p.faults}\n")
    out += _anchor_lines(report)
    counts = " ".join(
        f"{v}={sum(r.verdict == v for r in report.requests)}"
        for v in Verdict
        if v != Verdict.UNKNOWN
    )
    summary = (
        f"summary: {len(report.requests)} requests: {counts}; {len(report.faults)} chain faults; "
        f"{report.events} events, {report.gaps} gaps, {report.duplicates} duplicates"
    )
    for p in report.planes:
        if p.faults == 0:
            summary += f"; plane {_plane(p.id)} verified checkpoints {p.lowest} through {p.newest}"
        else:
            summary += f"; plane {_plane(p.id)} not verified"
    if report.anchored:
        tally = {v: sum(a.verdict == v for a in report.anchor) for v in AnchorVerdict}
        summary += (
            f"; anchor: matched={tally[AnchorVerdict.MATCHED]}"
            f" contradicted={tally[AnchorVerdict.CONTRADICTED]}"
            f" not_checkable={tally[AnchorVerdict.NOT_CHECKABLE]}"
        )
    else:
        summary += "; anchor: none"
    out.append(summary + "\n")
    return "".join(out)


def _anchor_lines(report: Report) -> list[str]:
    """The anchor's line for each plane, then its anchor_gone lines."""
    out = [
        f"anchor {_plane(a.plane)} {a.verdict} sequence={a.sequence} envelopes={a.envelopes}\n"
        for a in report.anchor
    ]
    out += [
        f"anchor_gone {_plane(a.plane)} sequence={a.gone_from}-{a.gone_to} pruned_or_removed\n"
        for a in report.anchor
        if a.gone_from > 0
    ]
    return out


def exit_status(report: Report) -> int:
    """1 on a chain fault, no plane, a request not verified, pruned, filtered or unsealed.

    Also 1 when an anchor was given and its verdict on some plane, or on every
    plane of none, is not matched. Else 3 when a request is unsealed, else 0.
    """
    if report.faults or not report.planes:
        return EXIT_FAIL
    if report.anchored and (
        not report.anchor or any(a.verdict != AnchorVerdict.MATCHED for a in report.anchor)
    ):
        return EXIT_FAIL
    code = EXIT_OK
    for r in report.requests:
        if r.verdict in (Verdict.VERIFIED, Verdict.PRUNED, Verdict.FILTERED):
            continue
        if r.verdict != Verdict.UNSEALED:
            return EXIT_FAIL
        code = EXIT_UNSEALED
    return code


def _one_line(message: str) -> str:
    return " ".join(message.split())


def run(args: Sequence[str], stdout: TextIO, stderr: TextIO, bounds: Bounds | None = None) -> int:
    """The verify command over args, which follow the word verify."""

    def refuse(message: str) -> int:
        stderr.write(f"{PROGRAM}: {_one_line(message)}\n")
        return EXIT_USAGE

    try:
        values, rest = parse_flags(args)
    except _UsageError as exc:
        return refuse(str(exc))
    problem = usage_problem(values, rest)
    if problem:
        return refuse(problem)
    try:
        report = verify(read_input(values, bounds or Bounds()))
    except Refused as exc:
        return refuse(str(exc))
    try:
        stdout.write(render(report))
        stdout.flush()
    except (OSError, ValueError) as exc:
        stderr.write(f"{PROGRAM}: writing to standard output: {exc}\n")
        return EXIT_FAIL
    return exit_status(report)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] != "verify":
        sys.stderr.write(f"{PROGRAM.rpartition(':')[0]}: usage: verify {FORM}\n")
        return EXIT_USAGE
    return run(args[1:], sys.stdout, sys.stderr)
