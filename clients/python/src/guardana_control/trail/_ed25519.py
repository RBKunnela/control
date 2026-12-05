"""Ed25519 verification after RFC 8032 section 5.1.7, with Go's crypto/ed25519 acceptance rules.

Verification only, and not in constant time: everything it handles is public.
Those rules: S at or above the group order is refused; R is never decoded,
the R computed is compared with the signature's by encoding; the equation is
the cofactorless [S]B = R + [k]A; and the key is decoded as Go decodes it, y
read modulo p, so a non-canonical encoding of a valid point is accepted.
"""

from __future__ import annotations

import hashlib
from typing import Final

KEY_BYTES: Final = 32
SIGNATURE_BYTES: Final = 64
P: Final = 2**255 - 19
L: Final = 2**252 + 27742317777372353535851937790883648493
_D: Final = (-121665 * pow(121666, P - 2, P)) % P
_SQRT_M1: Final = pow(2, (P - 1) // 4, P)

# A point in extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, xy = T/Z.
Point = tuple[int, int, int, int]

_IDENTITY: Final[Point] = (0, 1, 1, 0)
_BY: Final = 4 * pow(5, P - 2, P) % P


def _recover_x(y: int, sign: int) -> int | None:
    """The x of the point with this y and sign bit, or None when y is on no point."""
    xx = (y * y - 1) * pow(_D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * _SQRT_M1 % P
    if (x * x - xx) % P != 0:
        return None
    if x & 1 != sign:
        x = (P - x) % P
    return x


def _base() -> Point:
    x = _recover_x(_BY, 0)
    if x is None:
        raise ArithmeticError("the base point's y is on no point")
    return (x, _BY, 1, x * _BY % P)


BASE: Final = _base()


def add(a: Point, b: Point) -> Point:
    """RFC 8032 section 5.1.4's addition, complete on this curve."""
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    pa = (y1 - x1) * (y2 - x2) % P
    pb = (y1 + x1) * (y2 + x2) % P
    pc = t1 * 2 * _D * t2 % P
    pd = z1 * 2 * z2 % P
    e, f, g, h = pb - pa, pd - pc, pd + pc, pb + pa
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def multiply(scalar: int, point: Point) -> Point:
    result = _IDENTITY
    while scalar > 0:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def encode(point: Point) -> bytes:
    x, y, z, _ = point
    inverse = pow(z, P - 2, P)
    x, y = x * inverse % P, y * inverse % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def decode(data: bytes) -> Point | None:
    """The point a 32-byte key encodes, reading y modulo p as Go does, or None."""
    if len(data) != KEY_BYTES:
        return None
    value = int.from_bytes(data, "little")
    y = (value & ((1 << 255) - 1)) % P
    x = _recover_x(y, value >> 255)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def is_identity(point: Point) -> bool:
    x, y, z, _ = point
    return x % P == 0 and (y - z) % P == 0


def small_order(public: bytes) -> bool:
    """Whether a key that decodes is a point of order 1, 2, 4 or 8."""
    point = decode(public)
    return point is not None and is_identity(multiply(8, point))


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    a = decode(public)
    if a is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % L
    minus_ka = multiply(k, (P - a[0], a[1], a[2], P - a[3]))
    return encode(add(multiply(s, BASE), minus_ka)) == signature[:32]
