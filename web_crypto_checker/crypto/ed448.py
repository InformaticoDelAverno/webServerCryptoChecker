"""Ed448 signature verification (RFC 8032 5.2), for certificates signed with Ed448.

Only verification, and only what an X.509 chain needs: PureEdDSA with an empty
context. Nothing here touches a private key, so none of it has to be constant time.
"""

from __future__ import annotations

import hashlib
from typing import Optional, Tuple

_P = 2**448 - 2**224 - 1
_D = (-39081) % _P
_L = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
_BASE_X = int(
    "2245800402959243001876043340998960362467896416325641342461254616869504154674060329"
    "09029192869357953282578032075146446173674602635247710"
)
_BASE_Y = int(
    "2988192100784814926760179304439306734375440401540802420959282413723315061898358760"
    "03536878655418784733982303233503462500531545062832660"
)
_Point = Tuple[int, int, int]  # projective (X, Y, Z)


def _add(first: _Point, second: _Point) -> _Point:
    x1, y1, z1 = first
    x2, y2, z2 = second
    a = z1 * z2 % _P
    b = a * a % _P
    c = x1 * x2 % _P
    d = y1 * y2 % _P
    e = _D * c * d % _P
    f = (b - e) % _P
    g = (b + e) % _P
    h = (x1 + y1) * (x2 + y2) % _P
    return a * f * (h - c - d) % _P, a * g * (d - c) % _P, f * g % _P


def _multiply(scalar: int, point: _Point) -> _Point:
    result: _Point = (0, 1, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def _equal(first: _Point, second: _Point) -> bool:
    x1, y1, z1 = first
    x2, y2, z2 = second
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _decode(encoded: bytes) -> Optional[_Point]:
    """A 57-byte encoded point, or ``None`` when it is not one (RFC 8032 5.2.3)."""
    if len(encoded) != 57:
        return None
    value = int.from_bytes(encoded, "little")
    sign = value >> 455
    y = value & ((1 << 455) - 1)
    if y >= _P:
        return None
    numerator = (y * y - 1) % _P
    denominator = (_D * y * y - 1) % _P
    candidate = numerator * pow(denominator, _P - 2, _P) % _P
    x = pow(candidate, (_P + 1) // 4, _P)
    if (x * x - candidate) % _P != 0:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = _P - x
    return x, y, 1


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Whether ``signature`` is a valid Ed448 signature of ``message`` by ``public_key``."""
    if len(signature) != 114:
        return False
    point_a = _decode(public_key)
    point_r = _decode(signature[:57])
    s = int.from_bytes(signature[57:], "little")
    if point_a is None or point_r is None or s >= _L:
        return False
    digest = hashlib.shake_256(
        b"SigEd448" + bytes([0, 0]) + signature[:57] + public_key + message
    ).digest(114)
    k = int.from_bytes(digest, "little") % _L
    left = _multiply(4 * s, (_BASE_X, _BASE_Y, 1))
    right = _multiply(4, _add(point_r, _multiply(k, point_a)))
    return _equal(left, right)
