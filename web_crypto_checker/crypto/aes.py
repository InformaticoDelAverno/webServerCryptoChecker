"""The AES (Rijndael) block cipher, by hand, and the CBC mode TLS 1.0-1.2 use.

AES-GCM (``aesgcm.py``) only ever encrypts blocks: it XORs a keystream for the
data and derives its authentication key and tag mask from encrypted blocks too.
The CBC suites of TLS 1.0-1.2 decrypt the server's records, so the inverse cipher
is here as well, for the client that fetches a page over them.

Supports 128-, 192- and 256-bit keys. Verified against the FIPS-197 worked
example and, through ``aesgcm.py``, the NIST GCM vectors; the CBC mode against
the NIST SP 800-38A vectors.
"""

from __future__ import annotations

from typing import List

# The Rijndael S-box (FIPS-197). A table, not a computation, so the substitution
# stays obviously the standard one.
_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime2(byte: int, multiplier: int) -> int:
    """Multiply in GF(2^8) with the AES reduction polynomial 0x11B."""
    product = 0
    for _ in range(8):
        if multiplier & 1:
            product ^= byte
        high = byte & 0x80
        byte = (byte << 1) & 0xFF
        if high:
            byte ^= 0x1B
        multiplier >>= 1
    return product


def expand_key(key: bytes) -> List[List[int]]:
    """The AES key schedule as a list of 4-byte words."""
    words = [list(key[4 * i : 4 * i + 4]) for i in range(len(key) // 4)]
    key_words = len(words)
    total = 4 * (key_words + 6 + 1)
    for i in range(key_words, total):
        temp = list(words[i - 1])
        if i % key_words == 0:
            temp = [_SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= _RCON[i // key_words - 1]
        elif key_words > 6 and i % key_words == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([words[i - key_words][j] ^ temp[j] for j in range(4)])
    return words


def _word(b0: int, b1: int, b2: int, b3: int) -> int:
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3


# The round as four lookup tables (FIPS-197 5.2's "T-tables", as in the Rijndael submission):
# SubBytes and MixColumns of one byte folded into one 32-bit word, each table the previous one
# rotated a byte. Built once from the S-box and the same GF(2^8) multiplication, so they hold
# nothing that is not the standard cipher; a round is then sixteen lookups and XORs instead of
# a field multiplication per byte, which made a TLS record cost tens of milliseconds -- enough,
# with several scans at once on a loaded machine, for a server to time the handshake out.
_T0 = [_word(_xtime2(s, 2), s, s, _xtime2(s, 3)) for s in _SBOX]
_T1 = [((t >> 8) | (t << 24)) & 0xFFFFFFFF for t in _T0]
_T2 = [((t >> 8) | (t << 24)) & 0xFFFFFFFF for t in _T1]
_T3 = [((t >> 8) | (t << 24)) & 0xFFFFFFFF for t in _T2]


def pack(round_keys: List[List[int]]) -> List[int]:
    """The key schedule as 32-bit words, the form :func:`encrypt_words` takes."""
    return [_word(*word) for word in round_keys]


def encrypt_block(block: bytes, round_keys: List[List[int]]) -> bytes:
    """Encrypt one 16-byte block with an expanded key."""
    return encrypt_words(block, pack(round_keys))


def encrypt_words(block: bytes, keys: List[int]) -> bytes:
    """Encrypt one 16-byte block with a packed key schedule (:func:`pack`)."""
    rounds = len(keys) // 4 - 1
    s0 = int.from_bytes(block[0:4], "big") ^ keys[0]
    s1 = int.from_bytes(block[4:8], "big") ^ keys[1]
    s2 = int.from_bytes(block[8:12], "big") ^ keys[2]
    s3 = int.from_bytes(block[12:16], "big") ^ keys[3]
    t0, t1, t2, t3 = _T0, _T1, _T2, _T3
    for rnd in range(1, rounds):
        k = 4 * rnd
        s0, s1, s2, s3 = (
            t0[s0 >> 24] ^ t1[(s1 >> 16) & 0xFF] ^ t2[(s2 >> 8) & 0xFF] ^ t3[s3 & 0xFF] ^ keys[k],
            t0[s1 >> 24] ^ t1[(s2 >> 16) & 0xFF] ^ t2[(s3 >> 8) & 0xFF] ^ t3[s0 & 0xFF]
            ^ keys[k + 1],
            t0[s2 >> 24] ^ t1[(s3 >> 16) & 0xFF] ^ t2[(s0 >> 8) & 0xFF] ^ t3[s1 & 0xFF]
            ^ keys[k + 2],
            t0[s3 >> 24] ^ t1[(s0 >> 16) & 0xFF] ^ t2[(s1 >> 8) & 0xFF] ^ t3[s2 & 0xFF]
            ^ keys[k + 3],
        )
    # The last round has no MixColumns: SubBytes and ShiftRows only.
    box = _SBOX
    k = 4 * rounds
    out = bytearray()
    for a, b, c, d, key in ((s0, s1, s2, s3, keys[k]), (s1, s2, s3, s0, keys[k + 1]),
                            (s2, s3, s0, s1, keys[k + 2]), (s3, s0, s1, s2, keys[k + 3])):
        word = _word(box[a >> 24], box[(b >> 16) & 0xFF], box[(c >> 8) & 0xFF], box[d & 0xFF])
        out += (word ^ key).to_bytes(4, "big")
    return bytes(out)


# --- The inverse cipher, for the CBC suites of TLS 1.0-1.2 ------------------------------ #
# AES-GCM never decrypts a block, but a CBC record does. FIPS-197 5.3.5's "equivalent inverse
# cipher": the same round structure with the inverse S-box and InvMixColumns folded into four
# tables, and a key schedule taken in reverse with InvMixColumns applied to its inner words.

_INV_SBOX = bytes(_SBOX.index(value) for value in range(256))
_D0 = [
    _word(_xtime2(s, 0x0E), _xtime2(s, 0x09), _xtime2(s, 0x0D), _xtime2(s, 0x0B))
    for s in _INV_SBOX
]
_D1 = [((t >> 8) | (t << 24)) & 0xFFFFFFFF for t in _D0]
_D2 = [((t >> 8) | (t << 24)) & 0xFFFFFFFF for t in _D1]
_D3 = [((t >> 8) | (t << 24)) & 0xFFFFFFFF for t in _D2]


def _inv_mix_column(word: int) -> int:
    box = _SBOX  # D[i][S[x]] is InvMixColumns of x alone: the S-box undoes the inverse one
    return (_D0[box[word >> 24]] ^ _D1[box[(word >> 16) & 0xFF]]
            ^ _D2[box[(word >> 8) & 0xFF]] ^ _D3[box[word & 0xFF]])


def decryption_keys(key: bytes) -> List[int]:
    """The packed key schedule :func:`decrypt_words` takes, for ``key``."""
    words = pack(expand_key(key))
    rounds = len(words) // 4 - 1
    keys: List[int] = []
    for rnd in range(rounds, -1, -1):
        block = words[4 * rnd : 4 * rnd + 4]
        keys += block if rnd in (0, rounds) else [_inv_mix_column(word) for word in block]
    return keys


def decrypt_words(block: bytes, keys: List[int]) -> bytes:
    """Decrypt one 16-byte block with a schedule from :func:`decryption_keys`."""
    rounds = len(keys) // 4 - 1
    s0 = int.from_bytes(block[0:4], "big") ^ keys[0]
    s1 = int.from_bytes(block[4:8], "big") ^ keys[1]
    s2 = int.from_bytes(block[8:12], "big") ^ keys[2]
    s3 = int.from_bytes(block[12:16], "big") ^ keys[3]
    d0, d1, d2, d3 = _D0, _D1, _D2, _D3
    for rnd in range(1, rounds):
        k = 4 * rnd
        s0, s1, s2, s3 = (
            d0[s0 >> 24] ^ d1[(s3 >> 16) & 0xFF] ^ d2[(s2 >> 8) & 0xFF] ^ d3[s1 & 0xFF] ^ keys[k],
            d0[s1 >> 24] ^ d1[(s0 >> 16) & 0xFF] ^ d2[(s3 >> 8) & 0xFF] ^ d3[s2 & 0xFF]
            ^ keys[k + 1],
            d0[s2 >> 24] ^ d1[(s1 >> 16) & 0xFF] ^ d2[(s0 >> 8) & 0xFF] ^ d3[s3 & 0xFF]
            ^ keys[k + 2],
            d0[s3 >> 24] ^ d1[(s2 >> 16) & 0xFF] ^ d2[(s1 >> 8) & 0xFF] ^ d3[s0 & 0xFF]
            ^ keys[k + 3],
        )
    box = _INV_SBOX
    k = 4 * rounds
    out = bytearray()
    for a, b, c, d, key in ((s0, s3, s2, s1, keys[k]), (s1, s0, s3, s2, keys[k + 1]),
                            (s2, s1, s0, s3, keys[k + 2]), (s3, s2, s1, s0, keys[k + 3])):
        word = _word(box[a >> 24], box[(b >> 16) & 0xFF], box[(c >> 8) & 0xFF], box[d & 0xFF])
        out += (word ^ key).to_bytes(4, "big")
    return bytes(out)


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-CBC over ``data`` (a whole number of blocks; TLS pads it itself)."""
    keys = pack(expand_key(key))
    previous, out = iv, bytearray()
    for start in range(0, len(data), 16):
        block = bytes(x ^ y for x, y in zip(data[start : start + 16], previous))
        previous = encrypt_words(block, keys)
        out += previous
    return bytes(out)


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """The inverse of :func:`cbc_encrypt` (``data`` a whole number of blocks)."""
    keys = decryption_keys(key)
    previous, out = iv, bytearray()
    for start in range(0, len(data), 16):
        block = data[start : start + 16]
        out += bytes(x ^ y for x, y in zip(decrypt_words(block, keys), previous))
        previous = block
    return bytes(out)
