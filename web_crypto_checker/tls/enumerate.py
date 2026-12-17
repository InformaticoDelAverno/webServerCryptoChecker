"""Enumerating what a server offers: which protocol versions, which suites.

The method is the one every scanner uses and none can avoid: a ServerHello
names one cipher suite, so to learn the whole set you offer everything, note the
choice, drop it, and ask again until the server runs out of things it likes and
sends a handshake_failure. The order the choices come back in is the server's
own preference, which is worth as much as the set itself.
"""

from __future__ import annotations

import functools
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .. import netio
from ..models import CipherSuite, ProtocolSupport
from .constants import (
    EXTRA_CIPHER_CODES,
    LEGACY_CIPHER_SUITES,
    OFFERED_GROUP_CODES,
    PROTOCOL_VERSIONS,
    SIGNATURE_SCHEMES,
    TLS13_CIPHER_SUITES,
    ProtocolVersionSpec,
    cipher_suite_name,
)
from .messages import build_client_hello
from .probe import DEFAULT_TIMEOUT, Connect, ProbeResult, send_client_hello

_X25519_CODE = 0x001D
#: Groups offered on every probe: x25519, secp256r1/384r1/521r1, x448, the RFC 7919
#: groups, the small P-224 and P-192, and the Brainpool curves last -- a server whose
#: certificate is on one of those can only do ECDHE_ECDSA over its own curve, and without
#: it in the list its TLS 1.2 looked absent (constants.OFFERED_GROUP_CODES).
_DEFAULT_GROUP_CODES = OFFERED_GROUP_CODES
_ALL_SIGNATURE_SCHEMES = list(SIGNATURE_SCHEMES)
#: How many of the extra code points one ClientHello offers. Some servers refuse a
#: ClientHello with hundreds of suites; a batch of this size stays well under the sizes
#: known to trip them (more than 255 suites, a hello of 512 bytes or more).
EXTRA_BATCH = 100


@dataclass
class EnumerationResult:
    """The protocol and cipher findings for one endpoint."""

    protocols: List[ProtocolSupport] = field(default_factory=list)
    cipher_suites: List[CipherSuite] = field(default_factory=list)
    reachable: bool = False
    error: Optional[str] = None


def _cipher_ids_for(version: ProtocolVersionSpec) -> List[int]:
    return list(TLS13_CIPHER_SUITES) if version.is_tls13 else list(LEGACY_CIPHER_SUITES)


def _probe(
    host: str,
    port: int,
    sni: str,
    version: ProtocolVersionSpec,
    cipher_ids: List[int],
    timeout: float,
    connect: Optional[Connect] = None,
) -> ProbeResult:
    key_share = (_X25519_CODE, os.urandom(32)) if version.is_tls13 else None
    hello = build_client_hello(
        version,
        cipher_ids,
        server_name=sni,
        groups=_DEFAULT_GROUP_CODES,
        signature_schemes=_ALL_SIGNATURE_SCHEMES,
        key_share=key_share,
        # RFC 7627: every current client sends extended_master_secret, and a server may refuse a
        # 1.2 hello without it (Botan 3 by default; FIPS 140-3 deployments, SP 800-135r1). Only
        # the ServerHello is read here, so offering it costs nothing; without it such a server
        # looked like it did not speak TLS 1.2 at all.
        offer_extended_master_secret=True,
    )
    return send_client_hello(host, port, hello, timeout, connect=connect)


def _enumerate_version(
    host: str,
    port: int,
    sni: str,
    version: ProtocolVersionSpec,
    timeout: float,
    connect: Optional[Connect] = None,
) -> Tuple[List[int], bool, Optional[str]]:
    """Return ``(cipher_ids_in_server_order, reached, error)`` for one version.

    When a probe kept failing on the network and the server stopped answering
    (``netio.attempt``), the enumeration could not be finished: the scan's journal
    records the version (or, if some suites were already seen, its cipher list) as
    *not measured*, so what was not seen is unknown rather than refused. A server
    that merely closes the connection on a hello it does not like, while still
    answering the others, has refused it, and that is an answer.
    """
    remaining = _cipher_ids_for(version)
    chosen: List[int] = []
    reached = False
    error: Optional[str] = None

    # Each turn either removes one suite from ``remaining`` or breaks, so the
    # loop ends when the server likes nothing left (it exits here) or refuses
    # (it breaks) -- never spins.
    while remaining:
        result, lost = netio.attempt(
            functools.partial(
                _probe, host, port, sni, version, list(remaining), timeout, connect=connect
            )
        )
        server_hello = result.server_hello
        if server_hello is None:
            if result.alert is None:
                error = result.error  # a network or parse failure, not a refusal
            else:
                reached = True  # an alert is still a response
            if lost:
                netio.lost(f"ciphers:{version.id}" if chosen else f"protocol:{version.id}")
            break
        reached = True
        if server_hello.negotiated_version != version.code:
            break  # the server negotiated a different version: not this one
        suite = server_hello.cipher_suite
        if suite not in remaining:
            break  # the server picked something it was not offered; do not loop
        chosen.append(suite)
        remaining.remove(suite)
        _remember_control(host, port, sni, version, suite, timeout, connect)

    if not version.is_tls13 and error is None:
        chosen += _enumerate_extra(host, port, sni, version, timeout, connect)
    return chosen, reached, error


def _remember_control(
    host: str,
    port: int,
    sni: str,
    version: ProtocolVersionSpec,
    suite: int,
    timeout: float,
    connect: Optional[Connect],
) -> None:
    """Keep, as the journal's control question, a hello this server has just accepted."""
    journal = netio.current()
    if journal is None or journal.control is not None:
        return

    def control() -> bool:
        probe = _probe(host, port, sni, version, [suite], timeout, connect=connect)
        return probe.server_hello is not None

    journal.control = control


def _enumerate_extra(
    host: str,
    port: int,
    sni: str,
    version: ProtocolVersionSpec,
    timeout: float,
    connect: Optional[Connect] = None,
) -> List[int]:
    """The suites outside the main list this version accepts, batch by batch.

    The main list covers what a verdict is usually written about; a server that only
    accepts an anonymous, NULL, static-DH, Camellia or ARIA suite outside it would
    otherwise look as if it did not speak the version at all (and an anonymous suite
    next to a good one would simply not be there). Each batch is enumerated like the
    main list: offer, note the choice, drop it, until the server refuses.
    """
    chosen: List[int] = []
    for start in range(0, len(EXTRA_CIPHER_CODES), EXTRA_BATCH):
        remaining = list(EXTRA_CIPHER_CODES[start : start + EXTRA_BATCH])
        while remaining:
            result, lost = netio.attempt(
                functools.partial(
                    _probe, host, port, sni, version, list(remaining), timeout, connect=connect
                )
            )
            if lost:
                # The server stopped answering: what was not seen is not "refused".
                netio.lost(f"ciphers:{version.id}")
                return chosen
            server_hello = result.server_hello
            if (
                server_hello is None
                or server_hello.negotiated_version != version.code
                or server_hello.cipher_suite not in remaining
            ):
                break
            chosen.append(server_hello.cipher_suite)
            remaining.remove(server_hello.cipher_suite)
    return chosen


def enumerate_endpoint(
    host: str,
    port: int,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> EnumerationResult:
    """Enumerate protocol versions and cipher suites for one endpoint.

    ``connect`` is threaded to every probe so the whole enumeration can run over
    an in-place upgrade (STARTTLS) as easily as over a direct TLS port.

    A version whose probes failed before the server had accepted anything (there
    was no control question to ask yet) is tried again once the enumeration is
    over: if the server answers the others, that failure was its refusal.
    """
    protocols: List[ProtocolSupport] = []
    cipher_map: Dict[int, CipherSuite] = {}
    reachable = False
    first_error: Optional[str] = None
    journal = netio.current()

    def run(version: ProtocolVersionSpec) -> Tuple[List[int], bool, Optional[str]]:
        return _enumerate_version(host, port, sni, version, timeout, connect=connect)

    outcomes = [run(version) for version in PROTOCOL_VERSIONS]
    if journal is not None and journal.control is not None:
        # The versions lost before there was a control question are asked again now.
        for index, version in enumerate(PROTOCOL_VERSIONS):
            label = f"protocol:{version.id}"
            if label in journal.unmeasured:
                journal.unmeasured.remove(label)
                outcomes[index] = run(version)
    for version, (chosen, reached, error) in zip(PROTOCOL_VERSIONS, outcomes):
        reachable = reachable or reached
        if error is not None and first_error is None:
            first_error = error
        protocols.append(
            ProtocolSupport(name=version.name, id=version.id, supported=bool(chosen), error=error)
        )
        for suite_id in chosen:
            suite = cipher_map.get(suite_id)
            if suite is None:
                suite = CipherSuite(name=cipher_suite_name(suite_id), id=f"0x{suite_id:04X}")
                cipher_map[suite_id] = suite
            suite.protocols.append(version.id)

    error = None if reachable else (first_error or "no TLS response on any version")
    return EnumerationResult(
        protocols=protocols,
        cipher_suites=list(cipher_map.values()),
        reachable=reachable,
        error=error,
    )
