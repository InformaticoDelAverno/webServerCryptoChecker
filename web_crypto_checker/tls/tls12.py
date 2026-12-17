"""Completing a TLS 1.0-1.2 handshake, so the HTTP layer and the probes reach a server
without TLS 1.3.

Where ``tls13.py`` completes a 1.3 handshake, this does the classic ones a current
client offers: ECDHE (X25519, P-256, P-384, P-521, X448), DHE and static RSA key
exchange, with AES-GCM, ChaCha20-Poly1305 or AES-CBC and HMAC, in TLS 1.2 and -- for
a server that speaks nothing newer -- TLS 1.1 and 1.0. The client offers what a
browser offers and follows what the server chose, so a server configured with a
single suite or a single curve is reached as long as it is one of these; when it is
not, the caller gets an error saying so, never an empty answer. The server's
signature over its parameters is not checked: this exists to fetch a page and to
drive the probes, not to authenticate the server.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from .. import netio
from ..crypto import aes, aesgcm, chacha, ec, rsa
from ..crypto.x448 import x448, x448_base
from ..crypto.x25519 import x25519, x25519_base
from .constants import (
    CONTENT_TYPE_ALERT,
    CONTENT_TYPE_APPLICATION_DATA,
    CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE,
    EXT_ALPN,
    EXT_RENEGOTIATION_INFO,
    GROUP_UNCOMPUTABLE,
    PROTOCOL_VERSIONS,
    ProtocolVersionSpec,
    alert_description,
)
from .messages import build_client_hello, parse_server_hello
from .probe import (
    DEFAULT_TIMEOUT,
    FLIGHT_TOO_LARGE,
    MAX_FLIGHT_BYTES,
    MAX_FLIGHT_RECORDS,
    Connect,
    _recv_exact,
)
from .wire import Reader, TlsError

_TLS12 = PROTOCOL_VERSIONS[1]
#: The versions this client completes, by their code: TLS 1.2, 1.1 and 1.0.
_VERSIONS: Dict[int, ProtocolVersionSpec] = {
    spec.code: spec for spec in PROTOCOL_VERSIONS if not spec.is_tls13 and spec.code >= 0x0301
}
_TLS11 = 0x0302
_TLS12_CODE = 0x0303
_HS_SERVER_HELLO = 2
_HS_CERTIFICATE = 11
_HS_SERVER_KEY_EXCHANGE = 12
_HS_CERTIFICATE_REQUEST = 13
_HS_SERVER_HELLO_DONE = 14
_HS_CLIENT_KEY_EXCHANGE = 16
_HS_FINISHED = 20
_HS_CERTIFICATE_STATUS = 22

_Hash = Callable[..., "hashlib._Hash"]


# --------------------------------------------------------------------------- #
# What the client offers, and can then use
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class _Suite:
    """One suite this client can complete: its key exchange, its record protection and,
    for TLS 1.2, the hash of its PRF."""

    exchange: str  # "ECDHE", "DHE" or "RSA"
    cipher: str  # "GCM", "CHACHA" or "CBC"
    key_length: int
    mac: Optional[_Hash] = None  # the HMAC hash of a CBC suite
    prf: _Hash = hashlib.sha256
    tls12_only: bool = False  # AEAD suites and SHA-256/384 MACs exist only in TLS 1.2

    @property
    def mac_length(self) -> int:
        return 0 if self.mac is None else self.mac().digest_size


_SHA1, _SHA256, _SHA384 = hashlib.sha1, hashlib.sha256, hashlib.sha384

#: Every suite the client offers, in the order a current client prefers them: forward
#: secrecy and an AEAD first, static RSA and CBC last (RFC 5246, 5288, 5289, 7905).
_SUITES: Dict[int, _Suite] = {
    0xC02B: _Suite("ECDHE", "GCM", 16, tls12_only=True),  # ECDHE-ECDSA-AES128-GCM-SHA256
    0xC02F: _Suite("ECDHE", "GCM", 16, tls12_only=True),  # ECDHE-RSA-AES128-GCM-SHA256
    0xC02C: _Suite("ECDHE", "GCM", 32, prf=_SHA384, tls12_only=True),
    0xC030: _Suite("ECDHE", "GCM", 32, prf=_SHA384, tls12_only=True),
    0xCCA9: _Suite("ECDHE", "CHACHA", 32, tls12_only=True),  # ECDHE-ECDSA-CHACHA20-POLY1305
    0xCCA8: _Suite("ECDHE", "CHACHA", 32, tls12_only=True),  # ECDHE-RSA-CHACHA20-POLY1305
    0xC023: _Suite("ECDHE", "CBC", 16, _SHA256, tls12_only=True),
    0xC027: _Suite("ECDHE", "CBC", 16, _SHA256, tls12_only=True),
    0xC024: _Suite("ECDHE", "CBC", 32, _SHA384, prf=_SHA384, tls12_only=True),
    0xC028: _Suite("ECDHE", "CBC", 32, _SHA384, prf=_SHA384, tls12_only=True),
    0xC009: _Suite("ECDHE", "CBC", 16, _SHA1),  # ECDHE-ECDSA-AES128-SHA
    0xC013: _Suite("ECDHE", "CBC", 16, _SHA1),  # ECDHE-RSA-AES128-SHA
    0xC00A: _Suite("ECDHE", "CBC", 32, _SHA1),
    0xC014: _Suite("ECDHE", "CBC", 32, _SHA1),
    0x009E: _Suite("DHE", "GCM", 16, tls12_only=True),  # DHE-RSA-AES128-GCM-SHA256
    0x009F: _Suite("DHE", "GCM", 32, prf=_SHA384, tls12_only=True),
    0xCCAA: _Suite("DHE", "CHACHA", 32, tls12_only=True),
    0x0067: _Suite("DHE", "CBC", 16, _SHA256, tls12_only=True),
    0x006B: _Suite("DHE", "CBC", 32, _SHA256, tls12_only=True),
    0x0033: _Suite("DHE", "CBC", 16, _SHA1),  # DHE-RSA-AES128-SHA
    0x0039: _Suite("DHE", "CBC", 32, _SHA1),
    0x009C: _Suite("RSA", "GCM", 16, tls12_only=True),  # AES128-GCM-SHA256
    0x009D: _Suite("RSA", "GCM", 32, prf=_SHA384, tls12_only=True),
    0x003C: _Suite("RSA", "CBC", 16, _SHA256, tls12_only=True),
    0x003D: _Suite("RSA", "CBC", 32, _SHA256, tls12_only=True),
    0x002F: _Suite("RSA", "CBC", 16, _SHA1),  # AES128-SHA
    0x0035: _Suite("RSA", "CBC", 32, _SHA1),  # AES256-SHA
}
_CIPHERS = list(_SUITES)
#: The ECDHE curves offered, X25519 first as browsers do (RFC 8422, RFC 7748).
_X25519, _X448 = 0x001D, 0x001E
_NIST_CURVES = {0x0017: ec.P256, 0x0018: ec.P384, 0x0019: ec.P521}
#: Then the ffdhe groups (a DHE suite is computed whatever its prime) and, last, the Brainpool
#: curves this client cannot compute: a server whose only curve is one of them is said to be
#: beyond this client, not taken for one that refuses (R7-W-03).
_BRAINPOOL = (0x001A, 0x001B, 0x001C)
_GROUPS = [_X25519, 0x0017, 0x0018, 0x0019, _X448, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
           *_BRAINPOOL]
#: The signature schemes offered, SHA-1 last; the RSA-PSS ones reach a server whose
#: certificate is an RSA-PSS key.
_SIGNATURE_SCHEMES = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0603, 0x0806, 0x0601,
    0x0807, 0x0808, 0x0809, 0x080A, 0x080B, 0x0203, 0x0201,
]
_UNUSABLE_SUITE = "the server chose a cipher suite this client cannot complete"
_NO_COMMON_SUITE = "none of the suites the server accepts is one this client can complete"


def _offer(
    versions: Optional[List[Tuple[int, List[int]]]],
) -> Optional[Tuple[ProtocolVersionSpec, List[int]]]:
    """The version and suites to offer: what a browser offers, or -- given what the server
    was seen to accept, ``(version code, suites)`` best first -- the best version with a
    suite this client can complete, and those suites. ``None`` when there is none."""
    if versions is None:
        return _TLS12, _CIPHERS
    for code, suites in versions:
        spec = _VERSIONS.get(code)
        usable = [
            suite for suite in suites
            if suite in _SUITES and (code >= _TLS12_CODE or not _SUITES[suite].tls12_only)
        ]
        if spec is not None and usable:
            return spec, usable
    return None


# --------------------------------------------------------------------------- #
# The PRFs and the record protection
# --------------------------------------------------------------------------- #


def _p_hash(hashmod: _Hash, secret: bytes, seed: bytes, length: int) -> bytes:
    """P_hash of RFC 5246 5."""
    output = b""
    a = seed
    while len(output) < length:
        a = hmac.new(secret, a, hashmod).digest()
        output += hmac.new(secret, a + seed, hashmod).digest()
    return output[:length]


def _prf(
    secret: bytes, label: bytes, seed: bytes, length: int, hashmod: _Hash = _SHA256
) -> bytes:
    """The TLS 1.2 PRF, P_<hash> of the suite (RFC 5246 5): SHA-256 unless it names SHA-384."""
    return _p_hash(hashmod, secret, label + seed, length)


def _prf10(secret: bytes, label: bytes, seed: bytes, length: int) -> bytes:
    """The TLS 1.0 and 1.1 PRF: P_MD5 of the secret's first half XOR P_SHA1 of its second
    (RFC 2246 5, the halves overlapping by a byte when the length is odd)."""
    half = (len(secret) + 1) // 2
    md5 = _p_hash(hashlib.md5, secret[:half], label + seed, length)
    sha1 = _p_hash(_SHA1, secret[len(secret) - half :], label + seed, length)
    return bytes(x ^ y for x, y in zip(md5, sha1))


class _Protection:
    """One direction's record protection after its ChangeCipherSpec: the key, the IV and
    the MAC key of the suite, and the sequence number every record consumes."""

    def __init__(
        self, suite: _Suite, version: int, key: bytes, iv: bytes, mac_key: bytes
    ) -> None:
        self.suite, self.version = suite, version
        self.key, self.iv, self.mac_key = key, iv, mac_key
        self.sequence = 0

    def _header(self, content_type: int, length: int) -> bytes:
        return bytes([content_type]) + self.version.to_bytes(2, "big") + length.to_bytes(2, "big")

    def _nonce(self, sequence: bytes) -> bytes:  # ChaCha20 (RFC 7905 2)
        return bytes(x ^ y for x, y in zip(self.iv, bytes(4) + sequence))

    def seal(self, content_type: int, plaintext: bytes) -> bytes:
        """The protected record carrying ``plaintext``."""
        sequence = self.sequence.to_bytes(8, "big")
        self.sequence += 1
        aad = sequence + self._header(content_type, len(plaintext))
        if self.suite.cipher == "GCM":
            ciphertext, tag = aesgcm.encrypt(self.key, self.iv + sequence, plaintext, aad)
            payload = sequence + ciphertext + tag  # the explicit nonce is the sequence number
        elif self.suite.cipher == "CHACHA":
            ciphertext, tag = chacha.encrypt(self.key, self._nonce(sequence), plaintext, aad)
            payload = ciphertext + tag
        else:
            assert self.suite.mac is not None
            data = plaintext + hmac.new(self.mac_key, aad + plaintext, self.suite.mac).digest()
            padding = 15 - len(data) % 16
            data += bytes([padding]) * (padding + 1)
            if self.version >= _TLS11:  # an explicit IV per record (RFC 4346 6.2.3.2)
                explicit = os.urandom(16)
                payload = explicit + aes.cbc_encrypt(self.key, explicit, data)
            else:  # TLS 1.0 chains: the last block of a record is the next one's IV
                payload = aes.cbc_encrypt(self.key, self.iv, data)
                self.iv = payload[-16:]
        return self._header(content_type, len(payload)) + payload

    def open(self, content_type: int, payload: bytes) -> Optional[bytes]:
        """The plaintext of a protected record, or ``None`` when it does not authenticate."""
        sequence = self.sequence.to_bytes(8, "big")
        self.sequence += 1
        if self.suite.cipher == "GCM":
            if len(payload) < 24:  # an 8-byte explicit nonce and a 16-byte tag
                return None
            explicit, ciphertext, tag = payload[:8], payload[8:-16], payload[-16:]
            aad = sequence + self._header(content_type, len(ciphertext))
            return aesgcm.decrypt(self.key, self.iv + explicit, ciphertext, aad, tag)
        if self.suite.cipher == "CHACHA":
            if len(payload) < 16:
                return None
            ciphertext, tag = payload[:-16], payload[-16:]
            aad = sequence + self._header(content_type, len(ciphertext))
            return chacha.decrypt(self.key, self._nonce(sequence), ciphertext, aad, tag)
        return self._open_cbc(sequence, content_type, payload)

    def _open_cbc(self, sequence: bytes, content_type: int, payload: bytes) -> Optional[bytes]:
        assert self.suite.mac is not None
        if self.version >= _TLS11:
            iv, body = payload[:16], payload[16:]
        else:
            iv, body = self.iv, payload
        if not body or len(body) % 16:
            return None
        if self.version < _TLS11:
            self.iv = body[-16:]
        data = aes.cbc_decrypt(self.key, iv, body)
        padding, mac_length = data[-1], self.suite.mac_length
        if len(data) < padding + 1 + mac_length or data[-padding - 1 :] != bytes(
            [padding]
        ) * (padding + 1):
            return None
        plaintext = data[: len(data) - padding - 1 - mac_length]
        mac = data[len(plaintext) : len(plaintext) + mac_length]
        aad = sequence + self._header(content_type, len(plaintext))
        expected = hmac.new(self.mac_key, aad + plaintext, self.suite.mac).digest()
        return plaintext if hmac.compare_digest(mac, expected) else None


# --------------------------------------------------------------------------- #
# The server flight
# --------------------------------------------------------------------------- #


def _read_record(sock: socket.socket) -> Optional[Tuple[bytes, bytes]]:
    header = _recv_exact(sock, 5)
    if header is None:
        return None
    length = int.from_bytes(header[3:5], "big")
    fragment = _recv_exact(sock, length)
    if fragment is None:
        return None
    return header, fragment


def _messages(buffer: bytes) -> List[Tuple[int, bytes]]:
    """The complete handshake messages in ``buffer``, as ``(type, body)``."""
    found: List[Tuple[int, bytes]] = []
    position = 0
    while position + 4 <= len(buffer):
        length = int.from_bytes(buffer[position + 1 : position + 4], "big")
        if position + 4 + length > len(buffer):
            break
        found.append((buffer[position], buffer[position + 4 : position + 4 + length]))
        position += 4 + length
    return found


def _has_server_hello_done(buffer: bytes) -> bool:
    return any(kind == _HS_SERVER_HELLO_DONE for kind, _body in _messages(buffer))


def _flight_message(buffer: bytes, kind: int) -> Optional[bytes]:
    """The body of the first handshake message of type ``kind`` in the flight, or ``None``."""
    return next((body for found, body in _messages(buffer) if found == kind), None)


def _flight_requests_certificate(buffer: bytes) -> bool:
    """Whether the flight includes a CertificateRequest -- the server wants a client cert."""
    return _flight_message(buffer, _HS_CERTIFICATE_REQUEST) is not None


def _read_flight(sock: socket.socket) -> Tuple[bytes, Optional[str]]:
    """Read handshake records up to ServerHelloDone; return the handshake bytes."""
    buffer = b""
    records = 0
    while not _has_server_hello_done(buffer):
        records += 1
        if records > MAX_FLIGHT_RECORDS or len(buffer) > MAX_FLIGHT_BYTES:
            return b"", FLIGHT_TOO_LARGE
        record = _read_record(sock)
        if record is None:
            return b"", "connection closed during the handshake"
        header, fragment = record
        if header[0] == CONTENT_TYPE_ALERT and len(fragment) >= 2:
            return b"", f"server sent an alert: {alert_description(fragment[1])}"
        if header[0] != CONTENT_TYPE_HANDSHAKE:
            return b"", f"unexpected TLS record type {header[0]}"
        buffer += fragment
    return buffer, None


# --------------------------------------------------------------------------- #
# The key exchange
# --------------------------------------------------------------------------- #


def _ecdhe(curve: int, point: bytes) -> Optional[Tuple[bytes, bytes]]:
    """``(premaster, our public value)`` for the server's ephemeral ``point`` on ``curve``,
    or ``None`` for a curve this client does not do or a value that is not a valid point."""
    if curve in (_X25519, _X448):
        size, function, base = (32, x25519, x25519_base) if curve == _X25519 else (
            56, x448, x448_base)
        if len(point) != size:
            return None
        private = os.urandom(size)
        shared = function(private, point)
        # RFC 7748 6: a low-order point gives an all-zero secret, which must be refused.
        return None if shared == bytes(size) else (shared, base(private))
    nist = _NIST_CURVES.get(curve)
    if nist is None:
        return None
    scalar, public = ec.generate_keypair(nist)
    agreed = ec.ecdh_shared(nist, scalar, point)
    return None if agreed is None else (agreed, ec.encode_public(nist, public))


def _dhe_parameters(message: bytes) -> Optional[Tuple[int, int, int]]:
    """``(p, g, Ys)`` from a DHE ServerKeyExchange body (RFC 5246 7.4.3), or ``None``."""
    reader = Reader(message)
    try:
        values = [int.from_bytes(reader.read_vector(2), "big") for _field in range(3)]
    except TlsError:
        return None
    prime, generator, public = values
    # A usable group: a prime of a size a server would send, a generator and a public value
    # that are not the degenerate 0, 1 or p - 1 (which give a known premaster secret).
    if not 512 <= prime.bit_length() <= 8192:
        return None
    if generator in (0, 1, prime - 1) or not 1 < public < prime - 1 or generator >= prime:
        return None
    return prime, generator, public


def _dhe(message: bytes) -> Optional[Tuple[bytes, bytes]]:
    """``(premaster, ClientDiffieHellmanPublic body)`` for a DHE ServerKeyExchange."""
    parameters = _dhe_parameters(message)
    if parameters is None:
        return None
    prime, generator, public = parameters
    private = int.from_bytes(os.urandom(32), "big") | 1
    size = (prime.bit_length() + 7) // 8
    ours = pow(generator, private, prime).to_bytes(size, "big")
    # The premaster is Z with its leading zero bytes stripped (RFC 5246 8.1.2).
    premaster = pow(public, private, prime).to_bytes(size, "big").lstrip(b"\x00")
    return premaster, len(ours).to_bytes(2, "big") + ours


def _leaf_rsa_key(flight: bytes) -> Optional[Tuple[int, int]]:
    """The leaf certificate's RSA ``(modulus, exponent)``, or ``None``."""
    from ..pki.certificates import _parse_certificate_message, _signed_cert

    body = _flight_message(flight, _HS_CERTIFICATE)
    if body is None:
        return None
    try:
        ders = _parse_certificate_message(body)
    except TlsError:
        return None
    signed = _signed_cert(ders[0]) if ders else None
    return signed.rsa_key if signed is not None else None


#: The smallest modulus a PKCS#1 v1.5 block can carry the 48-byte premaster in: 3 framing
#: bytes and at least 8 of padding (RFC 8017 7.2.1), 59 bytes -- 472 bits.
RSA_MIN_BYTES = 59


def usable_rsa_key(modulus: int, exponent: int) -> bool:
    """Whether an RSA key from the server can encrypt a premaster at all: big enough to
    hold it, an exponent of at least 3, within the bounds the RSA code works with. A
    256-bit key once sent ``os.urandom`` a negative size (an internal error, not an F)."""
    return ((modulus.bit_length() + 7) // 8 >= RSA_MIN_BYTES and exponent >= 3
            and rsa.verifiable_key(modulus, exponent))


def _rsa(flight: bytes, version: int) -> Optional[Tuple[bytes, bytes]]:
    """``(premaster, EncryptedPreMasterSecret)`` for a static-RSA key exchange: the
    premaster (the offered version and 46 random bytes) under PKCS#1 v1.5 (RFC 5246 7.4.7.1)."""
    key = _leaf_rsa_key(flight)
    if key is None:
        return None
    modulus, exponent = key
    size = (modulus.bit_length() + 7) // 8
    if not usable_rsa_key(modulus, exponent):
        return None  # a key too small to carry a premaster, or absurd: no usable RSA key
    premaster = version.to_bytes(2, "big") + os.urandom(46)
    filler = bytes(byte or 1 for byte in os.urandom(size - 3 - len(premaster)))
    block = b"\x00\x02" + filler + b"\x00" + premaster
    encrypted = pow(int.from_bytes(block, "big"), exponent, modulus).to_bytes(size, "big")
    return premaster, len(encrypted).to_bytes(2, "big") + encrypted


def _key_exchange(
    suite: _Suite, flight: bytes, offered_version: int
) -> Tuple[Optional[Tuple[bytes, bytes]], str]:
    """``((premaster, ClientKeyExchange body), "")`` for the suite the server chose, or
    ``(None, why)``."""
    if suite.exchange == "RSA":
        exchanged = _rsa(flight, offered_version)
        return exchanged, "" if exchanged else "the server's certificate has no usable RSA key"
    message = _flight_message(flight, _HS_SERVER_KEY_EXCHANGE)
    if message is None:
        return None, "the server sent no ServerKeyExchange"
    if suite.exchange == "DHE":
        exchanged = _dhe(message)
        return exchanged, "" if exchanged else "the server's DHE parameters were unusable"
    if len(message) < 4 or message[0] != 3:  # ECCurveType.named_curve
        return None, "the server offered no usable ECDHE parameters"
    if int.from_bytes(message[1:3], "big") in _BRAINPOOL:
        return None, GROUP_UNCOMPUTABLE
    length = message[3]
    point = message[4 : 4 + length]
    ecdhe = _ecdhe(int.from_bytes(message[1:3], "big"), point) if len(point) == length else None
    if ecdhe is None:
        return None, "the server offered no usable ECDHE parameters"
    premaster, public = ecdhe
    return (premaster, bytes([len(public)]) + public), ""


# --------------------------------------------------------------------------- #
# The handshake
# --------------------------------------------------------------------------- #


@dataclass
class _Negotiated:
    """The server's first flight read and the premaster secret agreed: what the client's
    second flight is built from."""

    version: int
    suite: _Suite
    client_hello: bytes  # the ClientHello handshake message, for the transcript
    flight: bytes
    client_random: bytes
    server_random: bytes
    premaster: bytes
    client_key_exchange: bytes  # the ClientKeyExchange handshake message
    master: bytes = b""
    client: Optional[_Protection] = None
    server: Optional[_Protection] = None
    client_verify_data: bytes = b""

    def derive(self) -> None:
        """The master secret and both directions' protection (RFC 5246 6.3, 8.1)."""
        prf = self.prf
        self.master = prf(self.premaster, b"master secret",
                          self.client_random + self.server_random, 48)
        suite = self.suite
        iv_length = {"GCM": 4, "CHACHA": 12}.get(
            suite.cipher, 16 if self.version < _TLS11 else 0)
        sizes = [suite.mac_length] * 2 + [suite.key_length] * 2 + [iv_length] * 2
        block = prf(self.master, b"key expansion",
                    self.server_random + self.client_random, sum(sizes))
        parts, position = [], 0
        for size in sizes:
            parts.append(block[position : position + size])
            position += size
        client_mac, server_mac, client_key, server_key, client_iv, server_iv = parts
        self.client = _Protection(suite, self.version, client_key, client_iv, client_mac)
        self.server = _Protection(suite, self.version, server_key, server_iv, server_mac)

    def prf(self, secret: bytes, label: bytes, seed: bytes, length: int) -> bytes:
        if self.version >= _TLS12_CODE:
            return _prf(secret, label, seed, length, self.suite.prf)
        return _prf10(secret, label, seed, length)

    def verify_data(self, label: bytes, transcript: bytes) -> bytes:
        """The 12-byte Finished verify_data over the handshake ``transcript`` (RFC 5246 7.4.9)."""
        if self.version >= _TLS12_CODE:
            digest = self.suite.prf(transcript).digest()
        else:
            digest = hashlib.md5(transcript).digest() + _SHA1(transcript).digest()
        return self.prf(self.master, label, digest, 12)


def _plaintext_record(content_type: int, payload: bytes, version: int = _TLS12_CODE) -> bytes:
    return bytes([content_type]) + version.to_bytes(2, "big") + len(payload).to_bytes(
        2, "big") + payload


def _handshake_message(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + len(body).to_bytes(3, "big") + body


def _negotiate(
    sock: socket.socket, hello: bytes, timeout: float
) -> Tuple[Optional[_Negotiated], bytes, Optional[str]]:
    """Send the ClientHello over an open ``sock``, read the flight, agree the premaster.
    Returns ``(negotiated, flight, error)``; ``OSError`` propagates to the caller."""
    sock.settimeout(timeout)
    sock.sendall(hello)
    flight, error = _read_flight(sock)
    if error is not None:
        return None, flight, error
    body = _flight_message(flight, _HS_SERVER_HELLO)
    try:
        server_hello = parse_server_hello(body) if body is not None else None
    except TlsError:
        server_hello = None
    if server_hello is None or len(server_hello.random) != 32:
        return None, flight, "the server did not send a usable ServerHello"
    version = server_hello.negotiated_version
    suite = _SUITES.get(server_hello.cipher_suite)
    offered_version = int.from_bytes(hello[9:11], "big")
    if version not in _VERSIONS or version > offered_version:
        return None, flight, "the server chose a version this client did not offer"
    if suite is None or (suite.tls12_only and version < _TLS12_CODE):
        return None, flight, _UNUSABLE_SUITE
    exchanged, why = _key_exchange(suite, flight, offered_version)
    if exchanged is None:
        return None, flight, why
    premaster, cke_body = exchanged
    negotiated = _Negotiated(
        version=version, suite=suite, client_hello=hello[5:], flight=flight,
        client_random=hello[11:43], server_random=server_hello.random, premaster=premaster,
        client_key_exchange=_handshake_message(_HS_CLIENT_KEY_EXCHANGE, cke_body),
    )
    negotiated.derive()
    return negotiated, flight, None


def _send_client_flight(
    sock: socket.socket, negotiated: _Negotiated, certificate: bytes = b""
) -> None:
    """[Certificate,] ClientKeyExchange, ChangeCipherSpec and the encrypted Finished."""
    version = negotiated.version
    if certificate:
        sock.sendall(_plaintext_record(CONTENT_TYPE_HANDSHAKE, certificate, version))
    sock.sendall(_plaintext_record(
        CONTENT_TYPE_HANDSHAKE, negotiated.client_key_exchange, version))
    transcript = (negotiated.client_hello + negotiated.flight + certificate
                  + negotiated.client_key_exchange)
    verify_data = negotiated.verify_data(b"client finished", transcript)
    negotiated.client_verify_data = verify_data
    sock.sendall(_plaintext_record(CONTENT_TYPE_CHANGE_CIPHER_SPEC, b"\x01", version))
    assert negotiated.client is not None
    sock.sendall(negotiated.client.seal(
        CONTENT_TYPE_HANDSHAKE, _handshake_message(_HS_FINISHED, verify_data)))


def _drain_server_finished(sock: socket.socket, negotiated: _Negotiated) -> Optional[str]:
    """Read the server's second flight through its encrypted Finished, so both ends are in
    the steady state. ``None`` once it is in; otherwise why the handshake did not complete
    (an alert -- a client certificate it requires, say --, a close, or a Finished that does
    not decrypt)."""
    assert negotiated.server is not None
    seen_ccs = False
    while True:
        record = _read_record(sock)
        if record is None:
            return "the server closed the connection before its Finished"
        header, fragment = record
        if header[0] == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
            seen_ccs = True  # the server's write cipher starts now
            continue
        if header[0] == CONTENT_TYPE_HANDSHAKE and not seen_ccs:
            continue  # a plaintext NewSessionTicket, sent before the server's CCS
        if header[0] == CONTENT_TYPE_ALERT:
            alert: Optional[bytes] = fragment
            if seen_ccs:
                alert = negotiated.server.open(CONTENT_TYPE_ALERT, fragment)
            name = alert_description(alert[1]) if alert and len(alert) >= 2 else "unreadable"
            return f"server sent an alert: {name}"
        if header[0] == CONTENT_TYPE_HANDSHAKE and negotiated.server.open(
                CONTENT_TYPE_HANDSHAKE, fragment) is not None:
            return None
        return "the server's Finished did not decrypt"


def _negotiated_alpn(flight: bytes) -> Optional[str]:
    """The ALPN protocol the server chose, from the ServerHello of the flight."""
    try:
        server_hello = parse_server_hello(_flight_message(flight, _HS_SERVER_HELLO) or b"")
        body = server_hello.extensions.get(EXT_ALPN)
        if body is None:
            return None
        return Reader(Reader(body).read_vector(2)).read_vector(1).decode("latin1")
    except (TlsError, IndexError):
        return None


def _connect_and_negotiate(
    host: str, port: int, hello: bytes, timeout: float, connect: Optional[Connect],
    computable: Optional[bytes] = None,
) -> Tuple[Optional[socket.socket], Optional[_Negotiated], bytes, Optional[str]]:
    """Open the connection and run :func:`_negotiate`: ``(sock, negotiated, flight, error)``.
    The socket comes back whenever it was opened, for the caller to close.

    A server that picks a Brainpool curve -- offered last, a BSI TR-02102-2 server may well
    prefer it -- is asked again with ``computable``, the same hello without them: one that
    has another group then completes the handshake. Only if that hello is refused too is
    the curve its only one, and that is said (R8-W-01)."""
    opener: Connect = connect if connect is not None else netio.connect
    try:
        sock = opener((host, port), timeout)
    except OSError as exc:
        return None, None, b"", f"connection failed: {exc}"
    try:
        negotiated, flight, error = _negotiate(sock, hello, timeout)
    except OSError as exc:
        return sock, None, b"", f"network error: {exc}"
    if error == GROUP_UNCOMPUTABLE and computable is not None:
        sock.close()
        again, negotiated, flight, error = _connect_and_negotiate(
            host, port, computable, timeout, connect)
        if error is not None and error.startswith("server sent an alert"):
            error = GROUP_UNCOMPUTABLE  # it refused every group this client can compute
        return again, negotiated, flight, error
    return sock, negotiated, flight, error


def _client_hello(
    sni: str, versions: Optional[List[Tuple[int, List[int]]]] = None,
    computable: bool = False, **extra: object
) -> Optional[bytes]:
    """The ClientHello; ``computable`` leaves out the groups this client cannot compute."""
    offer = _offer(versions)
    if offer is None:
        return None
    spec, suites = offer
    groups = [group for group in _GROUPS if group not in _BRAINPOOL] if computable else _GROUPS
    return build_client_hello(
        spec, suites, server_name=sni, groups=groups, signature_schemes=_SIGNATURE_SCHEMES,
        **extra,  # type: ignore[arg-type]
    )


# --------------------------------------------------------------------------- #
# Client certificates (mutual TLS)
# --------------------------------------------------------------------------- #


def _read_auth_verdict(sock: socket.socket) -> bool:
    """Read the server's reply to our certificate-less flight and say whether it *required*
    a client certificate: a fatal alert, a close or a reset means it refused (True); its
    first record after our Finished (its ChangeCipherSpec) means it accepted (False)."""
    try:
        record = _read_record(sock)
    except OSError:
        return True  # the server reset the connection: it refused the empty certificate
    if record is None:
        return True  # closed without completing
    return record[0][0] == CONTENT_TYPE_ALERT


def _classify_client_auth(sock: socket.socket, negotiated: _Negotiated) -> bool:
    """Complete the handshake with an *empty* client certificate and watch: a server that
    requires one refuses it, one that merely requests it completes anyway."""
    empty_certificate = _handshake_message(_HS_CERTIFICATE, (0).to_bytes(3, "big"))
    try:
        _send_client_flight(sock, negotiated, empty_certificate)
    except OSError:
        return True  # refused mid-flight -> a client certificate is required
    return _read_auth_verdict(sock)


def probe_client_certificate(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> Tuple[Optional[bool], Optional[bool], Optional[str]]:
    """Whether a TLS 1.2 server requests a client certificate, and whether it requires one.

    Returns ``(requested, required, error)``. The CertificateRequest is a cleartext message
    in the server's first flight, so ``requested`` is read from that flight. To learn
    ``required``, the handshake is completed with an empty certificate: a server that
    enforces client auth refuses it (True), one that merely asks completes it (False).
    ``connect`` opens the connection (direct, or a STARTTLS upgrade).
    """
    hello = _client_hello(sni)
    assert hello is not None  # the default offer always exists
    sock, negotiated, flight, error = _connect_and_negotiate(
        host, port, hello, timeout, connect, _client_hello(sni, computable=True))
    if sock is None:
        return None, None, error
    try:
        if error is not None:
            return None, None, error
        if not _flight_requests_certificate(flight):
            return False, None, None
        assert negotiated is not None  # no error means the premaster was agreed
        return True, _classify_client_auth(sock, negotiated), None
    finally:
        sock.close()


# --------------------------------------------------------------------------- #
# OCSP stapling
# --------------------------------------------------------------------------- #


def _flight_certificate_status(buffer: bytes) -> Optional[bytes]:
    """The OCSP response a CertificateStatus message staples to the flight (RFC 6066 8:
    status_type ocsp(1), then a 3-byte-length OCSPResponse), or ``None`` if absent."""
    body = _flight_message(buffer, _HS_CERTIFICATE_STATUS)
    if body is not None and len(body) >= 4 and body[0] == 1:  # CertificateStatusType.ocsp
        return body[4 : 4 + int.from_bytes(body[1:4], "big")]
    return None


def probe_ocsp_stapling(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> Tuple[Optional[bool], Optional[bytes]]:
    """Whether a TLS 1.2 server staples an OCSP response, and the response itself.

    Offering a status_request makes a stapling server send a CertificateStatus message in
    its cleartext flight (RFC 6066 8), so reading that flight reveals it without finishing
    the handshake. Returns ``(stapled, response)``: ``(None, None)`` on error, otherwise
    ``stapled`` is whether a response was stapled and ``response`` its DER (for verifying).
    ``connect`` opens the connection (direct, or a STARTTLS upgrade)."""
    hello = _client_hello(sni, offer_status_request=True)
    assert hello is not None
    opener: Connect = connect if connect is not None else netio.connect
    try:
        sock = opener((host, port), timeout)
    except OSError:
        return None, None
    try:
        sock.settimeout(timeout)
        sock.sendall(hello)
        flight, error = _read_flight(sock)
        if error is not None:
            return None, None
        response = _flight_certificate_status(flight)
        return response is not None, response
    except OSError:
        return None, None
    finally:
        sock.close()


# --------------------------------------------------------------------------- #
# One request
# --------------------------------------------------------------------------- #


def _headers_complete(reply: bytes) -> bool:
    """A one-request HTTP fetch is done once the response header block has arrived."""
    return b"\r\n\r\n" in reply


def _read_response(
    sock: socket.socket, negotiated: _Negotiated, is_complete: Callable[[bytes], bool]
) -> Tuple[bytes, Optional[str]]:
    """The server's second flight, then application data until ``is_complete`` or a close.
    An alert, or a Finished that does not decrypt, before a byte of the reply is an error
    to report (a client certificate it requires, keys that do not match), not an empty
    reply; a close before a byte is an empty reply."""
    error = _drain_server_finished(sock, negotiated)
    if error is not None:
        if error.startswith("the server closed"):
            return b"", None
        return b"", error
    assert negotiated.server is not None
    response = b""
    while not is_complete(response):
        record = _read_record(sock)
        if record is None:
            break
        header, payload = record
        opened = negotiated.server.open(header[0], payload)
        if header[0] == CONTENT_TYPE_APPLICATION_DATA:
            response += opened or b""
        elif header[0] == CONTENT_TYPE_ALERT:
            break  # close_notify (or a fatal alert) after the reply: the reply is what came
    return response, None


def _exchange(
    sock: socket.socket, negotiated: _Negotiated, request: bytes,
    is_complete: Callable[[bytes], bool],
) -> Tuple[bytes, Optional[str]]:
    _send_client_flight(sock, negotiated)
    assert negotiated.client is not None
    sock.sendall(negotiated.client.seal(CONTENT_TYPE_APPLICATION_DATA, request))
    return _read_response(sock, negotiated, is_complete)


def exchange_over_tls12(
    host: str,
    port: int,
    request: bytes,
    sni: str,
    timeout: float,
    alpn: List[str],
    is_complete: Callable[[bytes], bool],
    connect: Optional[Connect] = None,
) -> Tuple[Optional[str], bytes, Optional[str]]:
    """Handshake offering ``alpn``, send ``request``, read until ``is_complete``.

    The TLS 1.0-1.2 counterpart of :func:`tls13.exchange_over_tls13`: returns
    ``(negotiated_alpn, response, error)`` so a caller can run a protocol chosen by
    ALPN (HTTP/2, a WebSocket upgrade, gRPC) over a server without TLS 1.3. ``connect``
    opens the connection (direct, or a STARTTLS upgrade), so the exchange reaches a mail
    service.
    """
    hello = _client_hello(sni, alpn=alpn)
    assert hello is not None
    sock, negotiated, flight, error = _connect_and_negotiate(
        host, port, hello, timeout, connect, _client_hello(sni, computable=True, alpn=alpn))
    if sock is None:
        return None, b"", error
    try:
        if error is not None:
            return None, b"", error
        assert negotiated is not None
        response, error = _exchange(sock, negotiated, request, is_complete)
        return _negotiated_alpn(flight), response, error
    except OSError as exc:
        return None, b"", f"network error: {exc}"
    finally:
        sock.close()


def fetch_over_tls12(
    host: str, port: int, request: bytes, sni: str = "", timeout: float = DEFAULT_TIMEOUT
) -> Tuple[bytes, Optional[str]]:
    """Complete a TLS 1.0-1.2 handshake, send ``request`` and read the response headers."""
    _alpn, response, error = exchange_over_tls12(
        host, port, request, sni, timeout, ["http/1.1"], _headers_complete
    )
    return response, error


# --------------------------------------------------------------------------- #
# Active probe: client-initiated renegotiation (CVE-2009-3555 / CVE-2011-1473)
# --------------------------------------------------------------------------- #


@dataclass
class RenegotiationResult:
    """The outcome of asking an established connection to renegotiate."""

    tested: bool  # whether a first handshake completed, so the probe could run at all
    accepted: bool = False  # the server began a new handshake (a ServerHello came back)
    secure: bool = False  # the first handshake negotiated RFC 5746 secure renegotiation
    detail: str = ""


def _flight_secure_renegotiation(flight: bytes) -> bool:
    """Whether the server's ServerHello carried renegotiation_info (RFC 5746 support)."""
    body = _flight_message(flight, _HS_SERVER_HELLO)
    return body is not None and EXT_RENEGOTIATION_INFO in parse_server_hello(body).extensions


def _classify_renegotiation(sock: socket.socket, negotiated: _Negotiated) -> Tuple[bool, str]:
    """Read the server's answer to a renegotiation ClientHello: a ServerHello means it
    accepted, an alert (or a close) means it refused."""
    assert negotiated.server is not None
    record = _read_record(sock)
    if record is None:
        return False, "the server closed the connection instead of renegotiating"
    header, fragment = record
    opened = negotiated.server.open(header[0], fragment)
    if header[0] == CONTENT_TYPE_HANDSHAKE and opened and opened[0] == _HS_SERVER_HELLO:
        return True, "the server began a new handshake (renegotiation accepted)"
    if header[0] == CONTENT_TYPE_ALERT and opened is not None and len(opened) >= 2:
        return False, f"the server refused to renegotiate: {alert_description(opened[1])}"
    return False, "the server did not renegotiate"


def probe_client_renegotiation(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
    versions: Optional[List[Tuple[int, List[int]]]] = None,
) -> RenegotiationResult:
    """Whether the server permits a client-initiated renegotiation on an open connection.

    Completes one handshake -- in the best version and with the suites the server was seen
    to accept (``versions``, ``(code, suites)`` best first), so a TLS 1.0-only or CBC-only
    server is tested in its own terms --, then sends a fresh ClientHello as an encrypted
    handshake record. A server that answers with a ServerHello renegotiates on demand: a
    denial-of-service surface (CVE-2011-1473), and -- if the first handshake did not
    negotiate RFC 5746 secure renegotiation -- the plaintext-injection hole of
    CVE-2009-3555. A server that refuses answers with an alert or closes. ``tested`` is
    false, with why, when no first handshake could be completed. ``connect`` opens the
    connection (direct, or a STARTTLS upgrade).
    """
    hello = _client_hello(sni, versions)
    if hello is None:
        return RenegotiationResult(tested=False, detail=_NO_COMMON_SUITE)
    sock, negotiated, flight, error = _connect_and_negotiate(
        host, port, hello, timeout, connect, _client_hello(sni, versions, computable=True))
    if sock is None:
        return RenegotiationResult(tested=False, detail=error or "")
    try:
        if error is not None:
            return RenegotiationResult(tested=False, detail=error)
        assert negotiated is not None
        secure = _flight_secure_renegotiation(flight)
        _send_client_flight(sock, negotiated)
        error = _drain_server_finished(sock, negotiated)
        if error is not None:
            return RenegotiationResult(
                tested=False, detail=f"the first handshake did not complete: {error}")
        # RFC 5746: a renegotiation hello to a secure-reneg server must carry the previous
        # client verify_data; to a legacy server, an ordinary (empty renegotiation_info) hello.
        reneg = _client_hello(
            sni, versions,
            renegotiation_info=negotiated.client_verify_data if secure else None,
        )
        assert reneg is not None and negotiated.client is not None
        sock.sendall(negotiated.client.seal(CONTENT_TYPE_HANDSHAKE, reneg[5:]))
        accepted, detail = _classify_renegotiation(sock, negotiated)
        return RenegotiationResult(tested=True, accepted=accepted, secure=secure, detail=detail)
    except OSError as exc:
        return RenegotiationResult(tested=False, detail=f"network error: {exc}")
    finally:
        sock.close()


# --------------------------------------------------------------------------- #
# Finite-field DH parameter strength (Logjam, CVE-2015-4000)
# --------------------------------------------------------------------------- #

#: DHE_RSA suites, including the 40-bit export one, offered to make the server reveal its
#: finite-field DH prime in the ServerKeyExchange.
_DHE_CIPHERS = [0x009F, 0x009E, 0x006B, 0x0067, 0x0039, 0x0033, 0x0016, 0x0015, 0x0014]
_FFDHE_GROUPS = [0x0100, 0x0101, 0x0102, 0x0103, 0x0104]  # ffdhe2048..ffdhe8192 (RFC 7919)


def _dhe_prime_bits(message: bytes) -> Optional[int]:
    """The bit length of the dh_p in a DHE ServerKeyExchange body, or ``None``."""
    if len(message) < 2:
        return None
    prime_length = int.from_bytes(message[:2], "big")
    if prime_length == 0 or len(message) < 2 + prime_length:
        return None
    return int.from_bytes(message[2 : 2 + prime_length], "big").bit_length()


def _server_key_exchange(flight: bytes) -> Optional[bytes]:
    """The body of the ServerKeyExchange in a server flight, or ``None``."""
    position = 0
    while position + 4 <= len(flight):
        length = int.from_bytes(flight[position + 1 : position + 4], "big")
        if flight[position] == _HS_SERVER_KEY_EXCHANGE:
            return flight[position + 4 : position + 4 + length]
        position += 4 + length
    return None


def _dhe_prime_bits_from_flight(flight: bytes) -> Optional[int]:
    message = _server_key_exchange(flight)
    return None if message is None else _dhe_prime_bits(message)


def _dhe_public_value(message: bytes) -> Optional[bytes]:
    """The server's dh_Ys in a DHE ServerKeyExchange body (dh_p, dh_g, dh_Ys, each with a
    two-byte length, RFC 5246 7.4.3), or ``None`` when the body does not hold all three."""
    position = 0
    value = b""
    for _field in range(3):
        if position + 2 > len(message):
            return None
        length = int.from_bytes(message[position : position + 2], "big")
        position += 2
        if length == 0 or position + length > len(message):
            return None
        value = message[position : position + length]
        position += length
    return value


def probe_dhe_key_reuse(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> Optional[bool]:
    """Whether a TLS 1.2 server hands two DHE handshakes the same public value dh_Ys.

    A reused DH secret is what the Raccoon attack needs (a timing side channel on the
    leading zero bytes of the premaster secret, 2020): two ServerKeyExchanges with the
    same dh_Ys show the server keeps its exponent across connections. ``None`` when either
    handshake negotiated no DHE suite or could not be read, so nothing was compared."""
    values = []
    for _attempt in range(2):
        hello = build_client_hello(
            _TLS12, _DHE_CIPHERS, server_name=sni, groups=_FFDHE_GROUPS,
            signature_schemes=_SIGNATURE_SCHEMES,
        )
        opener: Connect = connect if connect is not None else netio.connect
        try:
            sock = opener((host, port), timeout)
        except OSError:
            return None
        try:
            sock.settimeout(timeout)
            sock.sendall(hello)
            flight, error = _read_flight(sock)
        except OSError:
            return None
        finally:
            sock.close()
        message = _server_key_exchange(flight) if error is None else None
        public = _dhe_public_value(message) if message is not None else None
        if public is None:
            return None
        values.append(public)
    return values[0] == values[1]


def probe_dh_parameters(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> Optional[int]:
    """The bit length of the finite-field DH prime a TLS 1.2 server uses for DHE.

    Offers DHE_RSA suites (including the export one) and reads the prime the server sends
    in its ServerKeyExchange -- so a weak or Logjam-class prime (CVE-2015-4000) is caught
    without completing the exchange. ``None`` when the server negotiates no DHE suite, so
    there is no finite-field prime to weigh (an ECDHE-only server is not at issue).
    ``connect`` opens the connection (direct, or a STARTTLS upgrade)."""
    hello = build_client_hello(
        _TLS12, _DHE_CIPHERS, server_name=sni, groups=_FFDHE_GROUPS,
        signature_schemes=_SIGNATURE_SCHEMES,
    )
    opener: Connect = connect if connect is not None else netio.connect
    try:
        sock = opener((host, port), timeout)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        sock.sendall(hello)
        flight, error = _read_flight(sock)
        if error is not None:
            return None
        return _dhe_prime_bits_from_flight(flight)
    except OSError:
        return None
    finally:
        sock.close()
