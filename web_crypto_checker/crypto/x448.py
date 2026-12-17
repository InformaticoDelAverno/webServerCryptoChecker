"""X448 (RFC 7748): the Diffie-Hellman function on Curve448.

For the TLS key exchange of a server whose only group is x448, written like
``x25519.py``: not constant time, which a scanner's throwaway key does not need.
"""

from __future__ import annotations

_P = 2**448 - 2**224 - 1
_A24 = 39081


def _decode_scalar(scalar: bytes) -> int:
    clamped = bytearray(scalar[:56])
    clamped[0] &= 252
    clamped[55] |= 128
    return int.from_bytes(clamped, "little")


def x448(scalar: bytes, u: bytes) -> bytes:
    """The X448 function: scalar multiplication on Curve448 (RFC 7748 5)."""
    k = _decode_scalar(scalar)
    x1 = int.from_bytes(u[:56], "little") % _P
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(447, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * ((da - cb) ** 2 % _P) % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    # No last conditional swap: the clamped scalar's lowest bit is always 0, so the ladder
    # always ends with (x2, z2) holding the result.
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(56, "little")


def x448_base(scalar: bytes) -> bytes:
    """The public value of ``scalar``: X448 with the base point u = 5."""
    return x448(scalar, (5).to_bytes(56, "little"))
