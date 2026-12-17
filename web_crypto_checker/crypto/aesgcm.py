"""AES-GCM (RFC 5116 / NIST SP 800-38D), by hand, for the TLS 1.3 AES suites.

Same shape as ``chacha.py`` so the record layer can treat them interchangeably:
``encrypt`` returns ``(ciphertext, tag)`` and ``decrypt`` returns the plaintext or
``None`` when the tag does not verify. The nonce is the 96-bit record nonce TLS
builds, so only that IV length is supported. Verified against the NIST GCM test
vectors for AES-128 and AES-256.
"""

from __future__ import annotations

import functools
import hmac
from typing import List, Optional, Tuple

from . import aes

_R = 0xE1 << 120  # the GCM reduction polynomial, top byte first


#: Shoup's 4-bit method (as in mbed TLS's gcm_mult): the reduction of the four bits shifted out
#: of the low end, as the 16 bits it folds into the top of the field element.
_LAST4 = (0x0000, 0x1C20, 0x3840, 0x2460, 0x7080, 0x6CA0, 0x48C0, 0x54E0,
          0xE100, 0xFD20, 0xD940, 0xC560, 0x9180, 0x8DA0, 0xA9C0, 0xB5E0)


@functools.lru_cache(maxsize=64)
def _multiples(subkey: int) -> Tuple[int, ...]:
    """i * H for every 4-bit i, in GCM's bit order: H itself is the entry for 8 (0b1000)."""
    table = [0] * 16
    table[8] = subkey
    for i in (4, 2, 1):
        v = table[2 * i]
        table[i] = (v >> 1) ^ (_R if v & 1 else 0)
    for i in (2, 4, 8):
        for j in range(1, i):
            table[i + j] = table[i] ^ table[j]
    return tuple(table)


def _gf_mul_table(x: int, table: Tuple[int, ...]) -> int:
    """``x * H`` in GF(2^128), GCM bit order, with H's 4-bit multiples: 32 lookups instead of
    128 bit steps -- the per-bit loop made GHASH a third of every TLS 1.3 record's cost."""
    z = 0
    first = True
    for byte in x.to_bytes(16, "big")[::-1]:
        for nibble in (byte & 0x0F, byte >> 4):
            if not first:
                z = (z >> 4) ^ (_LAST4[z & 0x0F] << 112)
            first = False
            z ^= table[nibble]
    return z


def _ghash(subkey: int, data: bytes) -> int:
    table = _multiples(subkey)
    accumulator = 0
    for offset in range(0, len(data), 16):
        block = int.from_bytes(data[offset : offset + 16], "big")
        accumulator = _gf_mul_table(accumulator ^ block, table)
    return accumulator


def _pad(data: bytes) -> bytes:
    return data + b"\x00" * ((-len(data)) % 16)


def _keystream_xor(schedule: object, counter_start: int, data: bytes) -> bytes:
    counter = counter_start
    out = bytearray()
    for offset in range(0, len(data), 16):
        counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)
        block = aes.encrypt_words(counter.to_bytes(16, "big"), schedule)  # type: ignore[arg-type]
        chunk = data[offset : offset + 16]
        out += bytes(a ^ b for a, b in zip(chunk, block))
    return bytes(out)


def _tag(schedule: object, subkey: int, j0: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    hashed = _ghash(subkey, _pad(aad) + _pad(ciphertext) + lengths)
    mask = int.from_bytes(aes.encrypt_words(j0, schedule), "big")  # type: ignore[arg-type]
    return (hashed ^ mask).to_bytes(16, "big")


@functools.lru_cache(maxsize=64)
def _keys(key: bytes) -> Tuple[List[int], int]:
    """The packed schedule and the hash subkey of ``key``: a connection decrypts every record
    with the same key, so they are worked out once."""
    schedule = aes.pack(aes.expand_key(key))
    return schedule, int.from_bytes(aes.encrypt_words(bytes(16), schedule), "big")


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    schedule, subkey = _keys(key)
    j0 = nonce + b"\x00\x00\x00\x01"
    ciphertext = _keystream_xor(schedule, int.from_bytes(j0, "big"), plaintext)
    return ciphertext, _tag(schedule, subkey, j0, aad, ciphertext)


def decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes, tag: bytes
) -> Optional[bytes]:
    """Return the plaintext, or ``None`` when the tag does not verify."""
    schedule, subkey = _keys(key)
    j0 = nonce + b"\x00\x00\x00\x01"
    if not hmac.compare_digest(_tag(schedule, subkey, j0, aad, ciphertext), tag):
        return None
    return _keystream_xor(schedule, int.from_bytes(j0, "big"), ciphertext)
