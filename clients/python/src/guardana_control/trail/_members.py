"""Strict JSON reading: one object's members with each value's text as it stands."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Collection, Iterable
from typing import Final

from ._errors import InputError

MAX_UINT64: Final = (1 << 64) - 1

_COUNT: Final = re.compile(r"0|[1-9][0-9]*")
_SPACE: Final = " \t\n\r"


def _refuse_constant(name: str) -> object:
    raise ValueError(f"{name} is not JSON")


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for name, value in pairs:
        if name in out:
            raise ValueError("a member given twice")
        out[name] = value
    return out


# The first keeps the last of a repeated member at depth, as Go's encoding/json
# does; the second refuses one at any depth, as protojson does.
_LOOSE: Final = json.JSONDecoder(parse_constant=_refuse_constant)
_STRICT: Final = json.JSONDecoder(parse_constant=_refuse_constant, object_pairs_hook=_unique)


class Number(str):
    """A JSON number as it was written, for a reader that judges its spelling."""


# _STRICT, with every number kept as written.
_NUMBERS: Final = json.JSONDecoder(
    parse_constant=_refuse_constant,
    object_pairs_hook=_unique,
    parse_int=Number,
    parse_float=Number,
)
_NUMBER: Final = re.compile(r"(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]{1,4}))?")


def text_of(raw: bytes) -> str:
    """raw as text that encodes back to the same bytes, invalid UTF-8 kept."""
    return raw.decode("utf-8", "surrogateescape")


def bytes_of(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


_SURROGATE: Final = re.compile("[\ud800-\udfff]")


def decoded_length(value: str) -> int:
    """The UTF-8 length of a decoded JSON string as Go's encoding/json holds it.

    Go turns a lone surrogate escape, and each byte that is not UTF-8, into U+FFFD.
    """
    return len(_SURROGATE.sub("\ufffd", value).encode("utf-8"))


def _skip(text: str, i: int) -> int:
    while i < len(text) and text[i] in _SPACE:
        i += 1
    return i


def _value(text: str, i: int, decoder: json.JSONDecoder) -> tuple[object, int]:
    try:
        return decoder.raw_decode(text, i)
    except (ValueError, RecursionError) as exc:
        raise InputError("not JSON") from exc


def scan(text: str) -> list[tuple[str, str]]:
    """The members of the one JSON object text holds, in order, each value as written.

    A name given twice and a value that is null are refused, and so is
    anything after the object but white space.
    """
    i = _skip(text, 0)
    if i >= len(text) or text[i] != "{":
        raise InputError("not a JSON object")
    i = _skip(text, i + 1)
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    if i < len(text) and text[i] == "}":
        i += 1
    else:
        while True:
            if i >= len(text) or text[i] != '"':
                raise InputError("not a JSON object")
            decoded, i = _value(text, i, _LOOSE)
            name = str(decoded)
            i = _skip(text, i)
            if i >= len(text) or text[i] != ":":
                raise InputError("not a JSON object")
            start = _skip(text, i + 1)
            _, i = _value(text, start, _LOOSE)
            if name in seen:
                raise InputError(f"{name}: given twice")
            if text[start:i] == "null":
                raise InputError(f"{name}: null")
            seen.add(name)
            out.append((name, text[start:i]))
            i = _skip(text, i)
            if i < len(text) and text[i] == ",":
                i = _skip(text, i + 1)
                continue
            if i < len(text) and text[i] == "}":
                i += 1
                break
            raise InputError("not a JSON object")
    if _skip(text, i) != len(text):
        raise InputError("bytes after the object")
    return out


def elements(text: str) -> list[str]:
    """The values of the one JSON list text holds, in order, each as written.

    Anything after the list but white space is refused.
    """
    i = _skip(text, 0)
    if i >= len(text) or text[i] != "[":
        raise InputError("not a JSON list")
    i = _skip(text, i + 1)
    out: list[str] = []
    if i < len(text) and text[i] == "]":
        i += 1
    else:
        while True:
            start = i
            _, i = _value(text, start, _LOOSE)
            out.append(text[start:i])
            i = _skip(text, i)
            if i < len(text) and text[i] == ",":
                i = _skip(text, i + 1)
                continue
            if i < len(text) and text[i] == "]":
                i += 1
                break
            raise InputError("not a JSON list")
    if _skip(text, i) != len(text):
        raise InputError("bytes after the list")
    return out


def members(text: str, allowed: Collection[str], required: Iterable[str] = ()) -> dict[str, str]:
    """scan's members, each named in allowed, every one in required present."""
    found = dict(scan(text))
    for name in found:
        if name not in allowed:
            raise InputError("a member this format does not have")
    for name in required:
        if name not in found:
            raise InputError(f"{name}: required")
    return found


def loads(text: str, *, strict: bool = False, numbers: bool = False) -> object:
    """One JSON value, nothing after it.

    strict refuses a repeated member at any depth; numbers keeps each number as a Number.
    """
    decoder = _NUMBERS if numbers else _STRICT if strict else _LOOSE
    value, end = _value(text, _skip(text, 0), decoder)
    if _skip(text, end) != len(text):
        raise InputError("bytes after the value")
    return value


def holds_null(value: object) -> bool:
    stack = [value]
    while stack:
        v = stack.pop()
        if v is None:
            return True
        if isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return False


def as_string(raw: str, name: str) -> str:
    value = loads(raw)
    if not isinstance(value, str):
        raise InputError(f"{name}: not a string")
    return value


def count(raw: str, name: str) -> int:
    """A non-negative integer in plain decimal that fits 64 bits."""
    if not _COUNT.fullmatch(raw) or int(raw) > MAX_UINT64:
        raise InputError(f"{name}: not a count")
    return int(raw)


def integral(text: str, *, signed: bool = False) -> int | None:
    """The integer a JSON number spells in any notation, or None, as protojson reads one.

    1, 1.0, 10e-1 and 0.1e1 all spell 1; 1.5 and anything that is no JSON
    number spell none, and so does a negative one unless signed.
    """
    parts = _NUMBER.fullmatch(text)
    if parts is None or (parts[1] == "-" and not signed):
        return None
    magnitude = _magnitude(parts)
    if magnitude is None or parts[1] != "-":
        return magnitude
    return -magnitude


def _magnitude(parts: re.Match[str]) -> int | None:
    whole, fraction, exponent = parts[2], parts[3] or "", int(parts[4] or 0)
    digits = (whole + fraction).lstrip("0")
    if digits == "":
        return 0
    exponent -= len(fraction)
    stripped = digits.rstrip("0")
    exponent += len(digits) - len(stripped)
    if exponent < 0 or len(stripped) + exponent > len(str(MAX_UINT64)):
        return None
    return int(stripped + "0" * exponent)


def flag(raw: str, name: str) -> bool:
    if raw == "true":
        return True
    if raw == "false":
        return False
    raise InputError(f"{name}: not true or false")


def strings(raw: str, name: str) -> tuple[str, ...]:
    """A list of strings; a null inside it reads as the empty string."""
    value = loads(raw)
    if not isinstance(value, list) or not all(v is None or isinstance(v, str) for v in value):
        raise InputError(f"{name}: not a list of strings")
    return tuple("" if v is None else v for v in value)


def standard_base64(raw: str, name: str) -> bytes:
    """Padded standard base64 in the one spelling it encodes back to."""
    text = as_string(raw, name)
    try:
        decoded = base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise InputError(f"{name}: not standard base64") from exc
    if base64.b64encode(decoded).decode("ascii") != text:
        raise InputError(f"{name}: not standard base64")
    return decoded
