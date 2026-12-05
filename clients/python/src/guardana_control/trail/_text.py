"""Identifiers, links and the escapes an evidence line must spell."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from typing import Final

from ._errors import InputError

MAX_ID_BYTES: Final = 1024

_LINK: Final = re.compile(r"sha256:[0-9a-f]{64}")

# DEL and C1, U+2028 and U+2029, and Bidi_Control.
_ESCAPED: Final = (
    (0x7F, 0x9F),
    (0x2028, 0x2029),
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
)
# The code points standing for the bytes of invalid UTF-8 when text is decoded with surrogateescape.
_RAW_BYTES: Final = (0xDC80, 0xDCFF)
_BMP_LAST: Final = 0xFFFF

# Other_Default_Ignorable_Code_Point and Variation_Selector. With Cf they make
# up every default-ignorable code point an identifier may not hold.
_IGNORABLE: Final = (
    (0x034F, 0x034F),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180D),
    (0x180F, 0x180F),
    (0x2065, 0x2065),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0xE0000, 0xE0000),
    (0xE0002, 0xE001F),
    (0xE0080, 0xE00FF),
    (0xE0100, 0xE01EF),
    (0xE01F0, 0xE0FFF),
)


def _within(code: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(low <= code <= high for low, high in ranges)


def needs_escape(char: str) -> bool:
    """Whether the encoder writes char as a \\u escape: DEL, C1, U+2028, U+2029, Bidi_Control."""
    return _within(ord(char), _ESCAPED)


def utf8_valid(text: str) -> bool:
    """Whether text holds no surrogate: none of invalid UTF-8 and none of a lone escape."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _refused(char: str) -> bool:
    if char.isascii():
        return not char.isprintable()
    if unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp", "Zs"):
        return True
    return _within(ord(char), _IGNORABLE)


def id_problem(text: str) -> str:
    """Why text cannot be an identifier, or the empty string."""
    if text == "":
        return "empty"
    if not utf8_valid(text):
        return "not valid UTF-8"
    if len(text.encode("utf-8")) > MAX_ID_BYTES:
        return f"over {MAX_ID_BYTES} bytes"
    # Every other white space code point is refused below wherever it stands.
    if text[0] == " " or text[-1] == " ":
        return "white space at an end"
    if any(_refused(c) for c in text):
        return "a code point an identifier may not hold"
    return ""


def check_id(text: str, what: str) -> None:
    problem = id_problem(text)
    if problem:
        raise InputError(f"{what}: not an identifier: {problem}")


def is_link(text: str) -> bool:
    return _LINK.fullmatch(text) is not None


def digest(raw: bytes) -> str:
    """ "sha256:" and the lower-case hex of SHA-256 over raw."""
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def quote_ascii(text: str) -> str:
    """text quoted as Go's strconv.QuoteToASCII writes it."""
    out = ['"']
    for char in text:
        code = ord(char)
        if char in ('"', "\\"):
            out.append("\\" + char)
        elif char.isascii() and char.isprintable():
            out.append(char)
        elif char in _GO_ESCAPES:
            out.append(_GO_ESCAPES[char])
        elif _within(code, (_RAW_BYTES,)):
            out.append(f"\\x{code & 0xFF:02x}")
        elif char.isascii():
            out.append(f"\\x{code:02x}")
        elif unicodedata.category(char) == "Cs":
            out.append("\\ufffd")
        elif code <= _BMP_LAST:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    out.append('"')
    return "".join(out)


_GO_ESCAPES: Final = {
    "\a": "\\a",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
    "\v": "\\v",
}
