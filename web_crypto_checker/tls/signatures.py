"""Enumerating which signature schemes a server will sign its handshake with.

TLS 1.3 (below) and TLS 1.2 (at the end of the module, from the ServerKeyExchange).

One scheme at a time: offer only that scheme, with a real key share so the server
would complete rather than ask to retry, and read the answer. A handshake_failure
means it cannot; a ServerHello is only a candidate, confirmed by decrypting the
flight and reading the scheme the CertificateVerify actually carries -- several
servers accept any hello and then sign with a scheme of their own. The set that
comes back is what the server would put in its CertificateVerify -- and shows, for
instance, whether it still accepts the legacy PKCS#1 schemes that TLS 1.3 was meant
to retire.
"""

from __future__ import annotations

import os
from typing import List, Optional, Tuple

from .. import netio
from ..crypto.x25519 import x25519_base
from ..models import KeyExchangeGroup
from .constants import (
    NAMED_GROUPS,
    PROTOCOL_VERSIONS,
    SIGNATURE_SCHEMES,
    TLS13_CIPHER_SUITES,
    ProtocolVersionSpec,
    cipher_suite_name,
    offered_groups,
)
from .messages import build_client_hello
from .probe import DEFAULT_TIMEOUT, Connect, ProbeResult, send_client_hello
from .tls12 import _read_flight
from .tls13 import signs_with

_TLS13 = PROTOCOL_VERSIONS[0]
_X25519 = 0x001D
_TLS13_CIPHER_IDS = list(TLS13_CIPHER_SUITES)
_TLS13_VERSION_CODE = 0x0304
#: The groups a 1.3 probe names: the key share is X25519's, and a server without it asks for
#: another one in a HelloRetryRequest rather than refusing.
_TLS13_GROUPS = [_X25519, 0x0017, 0x0018, 0x0019, 0x001E]


def _probe(
    host: str,
    port: int,
    sni: str,
    scheme: int,
    timeout: float,
    connect: Optional[Connect] = None,
) -> ProbeResult:
    hello = build_client_hello(
        _TLS13,
        _TLS13_CIPHER_IDS,
        server_name=sni,
        groups=_TLS13_GROUPS,
        signature_schemes=[scheme],
        key_share=(_X25519, x25519_base(os.urandom(32))),
    )
    return send_client_hello(host, port, hello, timeout, connect=connect)


def enumerate_signature_algorithms(
    host: str,
    port: int,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> Tuple[List[str], Optional[str]]:
    """Return ``(schemes_the_server_will_sign_with, error)`` -- error only when no
    probe drew any response at all."""
    supported: List[str] = []
    reached = False
    error: Optional[str] = None
    for code, name in SIGNATURE_SCHEMES.items():
        result = _probe(host, port, sni, code, timeout, connect=connect)
        server_hello = result.server_hello
        if server_hello is None:
            if result.alert is not None:
                reached = True  # a handshake_failure is still a response
            elif error is None:
                error = result.error
            continue
        reached = True
        # A HelloRetryRequest asks for another group (a server without X25519): it says
        # nothing about the scheme yet, so the full handshake below -- which answers the
        # retry -- is what decides it.
        if (not server_hello.is_hello_retry_request
                and server_hello.negotiated_version != _TLS13_VERSION_CODE):
            continue  # negotiated something other than 1.3: not a 1.3 capability
        if not signs_with(host, port, sni, code, timeout, connect=connect):
            continue  # it answered, but its CertificateVerify is not signed with this scheme
        supported.append(name)

    if not reached:
        return [], error
    return supported, None


# --------------------------------------------------------------------------- #
# TLS 1.2: the scheme a ServerKeyExchange is signed with
# --------------------------------------------------------------------------- #

_TLS12 = PROTOCOL_VERSIONS[1]
_TLS12_VERSION_CODE = 0x0303
_HS_SERVER_HELLO = 2
_HS_SERVER_KEY_EXCHANGE = 12
#: Groups for the probe's ECDHE: every common curve, so the curve is never the reason a
#: server refuses.
#: Its own order first, then every other group (R6-BC-01/02; constants.offered_groups).
_TLS12_GROUPS = offered_groups([0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101])


def _skip_vector(body: bytes, position: int, length_bytes: int) -> int:
    length = int.from_bytes(body[position : position + length_bytes], "big")
    return position + length_bytes + length


def ske_signature_scheme(body: bytes) -> Optional[int]:
    """The SignatureAndHashAlgorithm a TLS 1.2 ServerKeyExchange is signed with (RFC 5246
    7.4.3), for an ECDHE (RFC 8422 5.4) or a DHE body; ``None`` when it cannot be read."""
    if body[:1] == b"\x03":  # ECCurveType named_curve: curve(2), point<1..255>
        position = _skip_vector(body, 3, 1)
    else:  # ServerDHParams: dh_p, dh_g, dh_Ys, each <1..2^16-1>
        position = 0
        for _ in range(3):
            position = _skip_vector(body, position, 2)
    if position + 2 > len(body):
        return None
    return int.from_bytes(body[position : position + 2], "big")


def _flight_messages(flight: bytes) -> List[Tuple[int, bytes]]:
    messages: List[Tuple[int, bytes]] = []
    position = 0
    while position + 4 <= len(flight):
        length = int.from_bytes(flight[position + 1 : position + 4], "big")
        messages.append((flight[position], flight[position + 4 : position + 4 + length]))
        position += 4 + length
    return messages


#: What a current client offers in TLS 1.2, strongest first and SHA-1 last (browsers still
#: list it last for old servers). The scheme the server picks from this list is the one
#: its handshakes are signed with.
_CLIENT_ORDER = [
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B,
    0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
]


#: What a current client without RSA-PSS offers (OpenSSL 1.0.2, older Java and .NET): the
#: same order with the PSS and EdDSA schemes left out. A server that signs with SHA-1 for
#: it although SHA-256 was on the list signs every handshake of those clients with SHA-1.
CLIENT_ORDER_WITHOUT_PSS = [code for code in _CLIENT_ORDER if code >> 8 != 0x08]
CLIENT_ORDER = list(_CLIENT_ORDER)


def signing_paths(ciphers: List[int]) -> List[List[int]]:
    """The server's forward-secret suites split by the certificate that signs their key
    exchange: ECDSA (``ECDHE_ECDSA``), RSA (``ECDHE_RSA``, ``DHE_RSA``) and DSA (``DHE_DSS``),
    in that order, the empty ones left out. A dual-certificate server signs each with its
    own key and may pick a different scheme for each, so each is asked on its own (one
    hello with all of them only ever reaches the path the server prefers). Suites that sign
    nothing (PSK) are on no path."""
    paths: List[List[int]] = [[], [], [], []]  # ECDSA, RSA, DSA, and the suites that sign nothing
    for code in ciphers:
        name = cipher_suite_name(code)
        paths[0 if "_ECDSA_" in name else 1 if "_RSA_" in name else 2 if "_DSS_" in name
              else 3].append(code)
    return [path for path in paths[:3] if path]


def enumerate_tls12_signature_algorithms(
    host: str,
    port: int,
    ciphers: List[int],
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
    schemes: Optional[List[int]] = None,
) -> List[str]:
    """The scheme a TLS 1.2 server signs its key exchange with, offered what a current
    client offers.

    TLS 1.2 signs the ServerKeyExchange of every ECDHE and DHE suite with a scheme the
    client allowed. A server that picks SHA-1 although SHA-256 was on the list signs
    every handshake with SHA-1; one that would only fall back to it for a client that
    offers nothing else does not, and is not reported for it -- no current client does
    that, and the choice is not something an attacker can force on the server. Only the
    server's own forward-secret suites are offered (``ciphers``), since a static-RSA
    handshake signs nothing. ``schemes`` is the client's list (a current client's by
    default). Empty when the scheme could not be read.
    """
    hello = build_client_hello(
        _TLS12, ciphers, server_name=sni, groups=_TLS12_GROUPS,
        signature_schemes=schemes if schemes is not None else _CLIENT_ORDER,
        offer_extended_master_secret=True,
    )
    # Through netio like every probe: the address's waiting budget, the scan's cancellation, a
    # byte cap and a deadline on the connection (a plain socket here had none of them).
    opener: Connect = connect if connect is not None else netio.connect
    try:
        sock = opener((host, port), timeout)
    except OSError:
        return []
    try:
        sock.settimeout(timeout)
        sock.sendall(hello)
        flight, error = _read_flight(sock)
    except OSError:
        return []
    finally:
        sock.close()
    if error is not None:
        return []
    messages = dict(_flight_messages(flight))
    if messages.get(_HS_SERVER_HELLO, b"")[:2] != _TLS12_VERSION_CODE.to_bytes(2, "big"):
        return []
    key_exchange = messages.get(_HS_SERVER_KEY_EXCHANGE)
    scheme = ske_signature_scheme(key_exchange) if key_exchange is not None else None
    return [SIGNATURE_SCHEMES[scheme]] if scheme in SIGNATURE_SCHEMES else []


#: The SHA-1 schemes of TLS 1.2: rsa_pkcs1_sha1 and ecdsa_sha1 (RFC 5246 7.4.1.4.1 codes).
_SHA1_SCHEMES = [0x0201, 0x0203]


def probe_tls12_sha1_fallback(
    host: str,
    port: int,
    ciphers: List[int],
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> Optional[bool]:
    """Whether a TLS 1.2 server still signs its key exchange with SHA-1 for a client that
    offers nothing else.

    RFC 5246 lets a server do so, and most older builds do: it is not what any current
    client gets, but it is the transcript-collision surface of SLOTH (CVE-2015-7575) for
    the client that can be steered there. ``True`` when the ServerKeyExchange comes back
    signed with SHA-1, ``False`` when the server refuses or signs with something else,
    ``None`` when no answer could be read. ``ciphers`` are the server's own forward-secret
    suites, as for :func:`enumerate_tls12_signature_algorithms`.
    """
    hello = build_client_hello(
        _TLS12, ciphers, server_name=sni, groups=_TLS12_GROUPS, signature_schemes=_SHA1_SCHEMES,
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
    if error is not None:
        return False if error.startswith("server sent an alert") else None
    key_exchange = dict(_flight_messages(flight)).get(_HS_SERVER_KEY_EXCHANGE)
    if key_exchange is None:
        return None
    return ske_signature_scheme(key_exchange) in _SHA1_SCHEMES


#: The elliptic curves a TLS 1.2 ECDHE key exchange can name (RFC 8422 5.1.1, RFC 7748):
#: the named groups that are neither finite-field (RFC 7919, judged from the DH prime)
#: nor TLS 1.3 hybrids.
_TLS12_CURVES = {
    group.code: group for group in NAMED_GROUPS
    if group.code < 0x0100 and not group.post_quantum
}


def enumerate_tls12_groups(
    host: str,
    port: int,
    ciphers: List[int],
    version: ProtocolVersionSpec = _TLS12,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> List[KeyExchangeGroup]:
    """The elliptic curves a server accepts for ECDHE below TLS 1.3, in its preference.

    TLS 1.3 asks for its group in a HelloRetryRequest; TLS 1.2 (and 1.0/1.1) names it in
    the ServerKeyExchange of an ECDHE suite. Offer every curve, read the one the server
    picks, drop it and ask again, until it picks nothing (a refusal or a suite without
    ECDHE) or a curve that was not offered. ``ciphers`` are the server's own ECDHE suites
    in ``version``, so the suite is never the reason it refuses. A server that offers
    TLS 1.3 too keeps a weak curve for its older clients, and that curve is part of what
    it serves: it is judged like any other group.
    """
    remaining = dict(_TLS12_CURVES)
    chosen: List[KeyExchangeGroup] = []
    opener: Connect = connect if connect is not None else netio.connect
    while remaining:
        hello = build_client_hello(
            version, ciphers, server_name=sni, groups=list(remaining),
            signature_schemes=_CLIENT_ORDER,
        )
        try:
            sock = opener((host, port), timeout)
        except OSError:
            break
        try:
            sock.settimeout(timeout)
            sock.sendall(hello)
            flight, error = _read_flight(sock)
        except OSError:
            break
        finally:
            sock.close()
        key_exchange = dict(_flight_messages(flight)).get(_HS_SERVER_KEY_EXCHANGE, b"")
        if error is not None or len(key_exchange) < 3 or key_exchange[0] != 3:
            break  # refused, or a key exchange that names no curve
        code = int.from_bytes(key_exchange[1:3], "big")
        spec = remaining.pop(code, None)
        if spec is None:
            break  # a curve it was not offered: do not loop
        chosen.append(
            KeyExchangeGroup(name=spec.name, id=code, bits=spec.bits, protocols=[version.id])
        )
    return chosen
