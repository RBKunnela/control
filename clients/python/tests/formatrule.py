"""The rule a format fixture is judged by, as internal/formatcompat judges it.

Each fixture is read from a copy under a neutral name. A refuse- fixture must
be a read- fixture with only its planted token changed, and its refusal must
name that token exactly, or carry a stand-in the reader gives that refusal
and not garbage, or be one the inventory says names nothing.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

GARBAGE = b"{not json\n"
CASES = ("major", "version", "kind", "retired", "key", "form")
NUMBER = re.compile(r"[0-9]+(\.[0-9]+)*")
KIND = re.compile(r"v[0-9]+((alpha|beta)[0-9]+)?")
WORD = re.compile(r"[a-z][a-z0-9_-]*")
_PAYLOAD = re.compile(r'"payload":"([A-Za-z0-9+/=]*)"')
_SIG = re.compile(r'"sig":"[A-Za-z0-9+/=]*"')


@dataclass(frozen=True)
class Reader:
    """A format's reader, what stands in for a refusal that names no token, and why none can."""

    read: Callable[[Path], object]
    stand_in: Callable[[Exception], str | None]
    want: dict[str, str] = field(default_factory=dict)
    nameless: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Fixture:
    file: str
    read: bool
    tokens: tuple[str, ...] = ()
    refusal: str = ""
    names: str = ""


def parse(name: str, is_dir: bool) -> Fixture | None:
    """An entry of a fixture directory as its name reads, or None."""
    if not is_dir and name.rfind(".") <= 0:
        return None
    base = name if is_dir else name[: name.rfind(".")]
    if base == "read":
        return Fixture(name, True, ("",))
    if base.startswith("read-"):
        tokens = tuple(base[5:].split("+"))
        return None if "" in tokens else Fixture(name, True, tokens)
    m = re.fullmatch(r"refuse-([a-z]+)-(.+)", base)
    if m is None or m.group(1) not in CASES:
        return None
    return Fixture(name, False, refusal=m.group(1), names=m.group(2))


def _token_byte(c: str) -> bool:
    return c.isascii() and (c.isalnum() or c in "_-")


def bounded(s: str, tok: str) -> list[int]:
    """Where tok stands in s with no letter, digit, underscore, hyphen or dot joined to it."""
    at = []
    i = s.find(tok) if tok else -1
    while i >= 0:
        j = i + len(tok)
        before = i > 0 and (_token_byte(s[i - 1]) or s[i - 1] == ".")
        after = j < len(s) and (
            _token_byte(s[j]) or (s[j] == "." and j + 1 < len(s) and _token_byte(s[j + 1]))
        )
        if not before and not after:
            at.append(i)
        i = s.find(tok, i + 1)
    return at


def _replace(s: str, tok: str, by: str) -> str:
    out, last = [], 0
    for i in bounded(s, tok):
        out.append(s[last:i] + by)
        last = i + len(tok)
    return "".join(out) + s[last:]


def _signed_view(s: str) -> str:
    def decoded(m: re.Match[str]) -> str:
        try:
            body = base64.b64decode(m.group(1), validate=True).decode("latin-1")
        except binascii.Error:
            return m.group(0)
        return '"payload":' + json.dumps(body)

    return _SIG.sub('"sig":""', _PAYLOAD.sub(decoded, s))


def _tree(path: Path) -> dict[str, str]:
    files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
    return {
        "" if p == path else p.relative_to(path).as_posix(): _signed_view(
            p.read_bytes().decode("latin-1")
        )
        for p in files
    }


def _shape(a: str, b: str) -> bool:
    return any(re.fullmatch(rx, a) and re.fullmatch(rx, b) for rx in (NUMBER, KIND, WORD))


def _token_at(r: str, d: str, planted: str) -> str:
    i = 0
    while i < len(r) and i < len(d) and r[i] == d[i]:
        i += 1
    for s in bounded(r, planted):
        if s > i or i >= s + len(planted):
            continue
        end = s
        while end < len(d) and (_token_byte(d[end]) or d[end] == "."):
            end += 1
        other = d[s:end].rstrip(".")
        if other and other != planted and _shape(planted, other):
            return other
    return ""


def _swapped(refused: dict[str, str], read: dict[str, str], planted: str) -> bool:
    if sorted(refused) != sorted(read):
        return False
    changed = [rel for rel in refused if refused[rel] != read[rel]]
    for rel in changed:
        other = _token_at(refused[rel], read[rel], planted)
        if not other or _replace(refused[rel], planted, other) != read[rel]:
            return False
    return bool(changed)


def _inserted(refused: dict[str, str], read: dict[str, str], planted: str, named: bool) -> bool:
    changed = [rel for rel in refused if refused[rel] != read.get(rel)]
    if sorted(refused) != sorted(read) or len(changed) != 1:
        return False
    r, d = refused[changed[0]], read[changed[0]]
    p = 0
    while p < len(r) and p < len(d) and r[p] == d[p]:
        p += 1
    s = 0
    while s < len(r) - p and s < len(d) - p and r[len(r) - 1 - s] == d[len(d) - 1 - s]:
        s += 1
    middle, kept = r[p : len(r) - s], d[p : len(d) - s]
    if named:
        # A key is one stretch that names planted and leaves JSON valid, so the
        # member alone is what the reader refused.
        return kept == "" and bool(bounded(middle, planted)) and (not _json(d) or _json(r))
    return kept in middle and len(middle) > len(kept)


def _json(text: str) -> bool:
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


def is_twin(folder: Path, fx: Fixture, fixtures: list[Fixture]) -> bool:
    """Whether fx is some read- fixture with only its planted token changed or inserted."""
    refused = _tree(folder / fx.file)
    for rf in (f for f in fixtures if f.read):
        read = _tree(folder / rf.file)
        insertion = fx.refusal == "key" or (fx.refusal == "form" and rf.tokens == ("",))
        if insertion and _inserted(refused, read, fx.names, fx.refusal == "key"):
            return True
        if not insertion and _swapped(refused, read, fx.names):
            return True
    return False


def planted(fx: Fixture, fixtures: list[Fixture]) -> bool:
    """Whether the planted token is a refusal of its case: another major, an unread version."""
    read = [t for f in fixtures if f.read for t in f.tokens]
    p = fx.names
    numbers = [v for v in read if NUMBER.fullmatch(v)]

    def major(v: str) -> str:
        return v.split(".", 1)[0]

    if fx.refusal == "major":
        return bool(NUMBER.fullmatch(p) and numbers and all(major(v) != major(p) for v in numbers))
    if fx.refusal == "version":
        same = [v for v in numbers if major(v) == major(p) and v.count(".") == p.count(".")]
        return bool(NUMBER.fullmatch(p) and p not in read and same)
    if fx.refusal in ("kind", "retired"):
        ok = KIND.fullmatch(p) or (fx.refusal == "retired" and NUMBER.fullmatch(p))
        return bool(ok) and p not in read
    return bool(WORD.fullmatch(p))


def staged(
    read: Callable[[Path], object], src: Path, garbage: bool
) -> tuple[Exception | None, str]:
    """What reading a copy of src under a neutral name raised, its path removed from the text."""
    with tempfile.TemporaryDirectory(prefix="formats-") as parent:
        dst = Path(parent) / ("fixture" if src.is_dir() else "fixture" + src.suffix)
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            shutil.copyfile(src, dst)
        for p in [dst] if dst.is_file() else [p for p in dst.rglob("*") if p.is_file()]:
            if garbage:
                p.write_bytes(GARBAGE)
        try:
            read(dst)
        except Exception as exc:  # every refusal is judged, of any class
            text = str(exc)
            for path in (str(dst), parent, str(src)):
                text = text.replace(path, "")
            return exc, text
    return None, ""


def _exemption(r: Reader, fx: Fixture) -> str:
    """What is wrong with the nameless reason fx's case carries, if it carries one."""
    nameless = r.nameless.get(fx.refusal)
    if nameless is None:
        return ""
    if fx.refusal == "form":
        return f"its nameless reason {nameless!r} stands for a form, whose refusal must name it"
    return "" if nameless.strip() else f"the nameless reason for {fx.refusal!r} is empty"


def _naming(folder: Path, r: Reader, fx: Fixture, exc: Exception, text: str) -> str:
    nameless = r.nameless.get(fx.refusal)
    want = r.want.get(fx.refusal)
    if exemption := _exemption(r, fx):
        return exemption
    # A form is a format's name, which a refusal may spell in capitals.
    if bounded(text, fx.names) or (fx.refusal == "form" and bounded(text.lower(), fx.names)):
        return f"is refused by {text!r}, which names {fx.names} after all" if nameless else ""
    if want is not None:
        if r.stand_in(exc) != want:
            return f"is refused by {text!r}, which neither names {fx.names} nor carries {want}"
        garbled, _ = staged(r.read, folder / fx.file, True)
        if garbled is None or r.stand_in(garbled) == want:
            return f"carries {want}, which garbage gets too"
        return ""
    return "" if nameless else f"is refused by {text!r}, which does not name {fx.names!r}"


def _judge(folder: Path, r: Reader, fx: Fixture, fixtures: list[Fixture]) -> list[str]:
    exc, text = staged(r.read, folder / fx.file, False)
    if fx.read:
        return [] if exc is None else [f"is refused: {text}"]
    if exc is None:
        return ["is read, and the client must refuse it"]
    if isinstance(exc, FileNotFoundError):
        return [f"is refused as a file that is not there: {text}"]
    problems = []
    if not planted(fx, fixtures):
        problems.append(f"plants {fx.names!r}, which is no {fx.refusal} refusal")
    if not is_twin(folder, fx, fixtures):
        problems.append(f"is no read- fixture with only {fx.names!r} changed")
    naming = _naming(folder, r, fx, exc, text)
    return [*problems, naming] if naming else problems


def run(folder: Path, r: Reader) -> tuple[list[str], int]:
    """Every fixture of folder judged: the problems and how many fixtures ran."""
    problems: list[str] = []
    fixtures: list[Fixture] = []
    for entry in sorted(folder.iterdir()):
        fx = parse(entry.name, entry.is_dir())
        if fx is None:
            problems.append(f"{entry.name} is not a fixture name")
        else:
            fixtures.append(fx)
    cases = {fx.refusal for fx in fixtures if not fx.read}
    unused = sorted(set(r.nameless) - cases)
    problems += [f"a nameless reason for {c!r}, a case no refuse- fixture is" for c in unused]
    for fx in fixtures:
        problems += [f"{fx.file}: {p}" for p in _judge(folder, r, fx, fixtures)]
    return problems, len(fixtures)
