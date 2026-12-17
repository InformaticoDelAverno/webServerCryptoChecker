"""A minimal DNS client for the PKI controls that live in DNS: CAA and DANE/TLSA.

CAA (RFC 8659) says which certificate authorities a domain authorises to issue for
it; DANE/TLSA (RFC 6698) pins the certificate or key a domain expects to present.
Both live in DNS, not in the TLS handshake, so ``getaddrinfo`` cannot reach them.
This builds each DNS query by hand, sends it to the system resolver over UDP, and
parses the records out of the answer -- then, for DANE, checks the presented chain
against the TLSA records across every usage, selector and matching type. Zero
dependencies, like the rest of the tool; a bare-IP target has no domain and is not
queried.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
import threading
import time
from typing import List, Optional, Sequence, Tuple

from . import dnssec, dnswire, resolver
from .models import (
    CaaInfo,
    CaaRecord,
    DaneInfo,
    HttpsRecord,
    Target,
    TlsaRecord,
    is_ip_literal,
)
from .pki.certificates import CertificateError, spki_der
from .tls.probe import DEFAULT_TIMEOUT

_TYPE_A = 1
_TYPE_AAAA = 28
_TYPE_CAA = 257
_TYPE_TLSA = 52
_TYPE_HTTPS = 65
_CLASS_IN = 1
_RECURSION_DESIRED = 0x0100


#: A caller-supplied override for the resolver every DNS query uses, or nothing to fall back
#: to the system resolver. ``_nameserver`` is the one place the whole DNS layer (every
#: ``query_*`` and the DNSSEC fallback) funnels through, so ``--dns-server`` need not be
#: threaded through the scores of CAA/DANE call sites. It is held PER THREAD: the scanner
#: sets it on every thread a scan runs on and clears it afterwards, so it never leaks past
#: the scan -- nor into another scan running beside it, as two scans of the web front end
#: with different DNS servers would otherwise do.
_LOCAL = threading.local()


def configure_resolvers(servers: Optional[Sequence[str]]) -> None:
    """Set the resolver override every DNS query on this thread uses; ``None`` (or empty)
    restores the system resolver.

    Each server (``addr``, ``addr:port``, ``[v6]:port`` or a name) is resolved here, once,
    to the address every query then dials (``dnswire.pin``): a name cannot point at one
    address now and at another when it is queried. A server that does not resolve is
    dropped; if none is left, queries fail rather than fall back to the system resolver
    the caller asked not to use.
    """
    _LOCAL.servers = dnswire.pin(servers) if servers else None


def configured_resolvers() -> Optional[List[Tuple[str, int]]]:
    """The pinned override in force on this thread, or ``None`` for the system resolver."""
    servers: Optional[List[Tuple[str, int]]] = getattr(_LOCAL, "servers", None)
    return servers


def _nameserver() -> Optional[Tuple[str, int]]:
    """The resolver to query: the configured override's first server, else the first
    ``nameserver`` in /etc/resolv.conf (None if there is none). A single server is queried,
    so with several ``--dns-server`` values the first is the one used."""
    servers = configured_resolvers()
    if servers is not None:
        return servers[0] if servers else None
    try:
        with open("/etc/resolv.conf") as conf:
            for line in conf:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1], dnswire.DNS_PORT
    except OSError:
        return None
    return None


def _encode_name(name: str) -> bytes:
    """A DNS name as length-prefixed labels ending in a zero byte (IDNA for Unicode);
    :class:`~web_crypto_checker.dnswire.DnsNameError` for a name DNS cannot carry."""
    return dnswire.encode_name(name)


def build_query(name: str, query_id: bytes, record_type: int = _TYPE_CAA) -> bytes:
    """A DNS query for ``name``'s ``record_type`` records (recursion desired)."""
    header = query_id + struct.pack(">HHHHH", _RECURSION_DESIRED, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack(">HH", record_type, _CLASS_IN)
    return header + question


def _skip_name(data: bytes, offset: int) -> int:
    """The offset just past a DNS name, following the one compression pointer that ends it."""
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:  # a pointer is two bytes and terminates the name
            return offset + 2
        offset += 1
        if length == 0:
            return offset
        offset += length


def _parse_caa_rdata(rdata: bytes) -> Optional[CaaRecord]:
    """A CAA resource record's RDATA: flags, a tag, and its value (RFC 8659 4.1)."""
    if len(rdata) < 2:
        return None
    tag_length = rdata[1]
    tag = rdata[2 : 2 + tag_length].decode("latin1")
    value = rdata[2 + tag_length :].decode("latin1")
    return CaaRecord(flags=rdata[0], tag=tag, value=value)


def _answer_rdata(response: bytes, record_type: int) -> List[bytes]:
    """The RDATA of every answer of ``record_type`` in a DNS response."""
    _query_id, _flags, question_count, answer_count = struct.unpack(">HHHH", response[:8])
    offset = 12
    for _ in range(question_count):
        offset = _skip_name(response, offset) + 4  # name + qtype + qclass
    rdatas: List[bytes] = []
    for _ in range(answer_count):
        offset = _skip_name(response, offset)
        answer_type, _class, _ttl, rdlength = struct.unpack(">HHIH", response[offset : offset + 10])
        offset += 10
        rdata = response[offset : offset + rdlength]
        offset += rdlength
        if answer_type == record_type:
            rdatas.append(rdata)
    return rdatas


def parse_caa(response: bytes) -> List[CaaRecord]:
    """The CAA records in a DNS response, skipping any other record types."""
    records = [_parse_caa_rdata(rdata) for rdata in _answer_rdata(response, _TYPE_CAA)]
    return [record for record in records if record is not None]


def _parse_tlsa_rdata(rdata: bytes) -> Optional[TlsaRecord]:
    """A TLSA resource record's RDATA: usage, selector, matching type, data (RFC 6698 2.1)."""
    if len(rdata) < 3:
        return None
    return TlsaRecord(usage=rdata[0], selector=rdata[1], matching=rdata[2], data=rdata[3:])


def parse_tlsa(response: bytes) -> List[TlsaRecord]:
    """The TLSA records in a DNS response, skipping any other record types."""
    records = [_parse_tlsa_rdata(rdata) for rdata in _answer_rdata(response, _TYPE_TLSA)]
    return [record for record in records if record is not None]


_SVCB_ALPN = 1
_SVCB_PORT = 3
_SVCB_ECH = 5


def _decode_name(data: bytes) -> str:
    """A dotted name from uncompressed length-prefixed labels (RFC 1035 3.1)."""
    labels: List[str] = []
    offset = 0
    while offset < len(data) and data[offset] != 0:
        length = data[offset]
        labels.append(data[offset + 1 : offset + 1 + length].decode("latin1"))
        offset += 1 + length
    return ".".join(labels)


def _parse_https_rdata(rdata: bytes) -> Optional[HttpsRecord]:
    """An HTTPS/SVCB record's RDATA: priority, target and SvcParams (RFC 9460 2.2)."""
    if len(rdata) < 3:
        return None
    priority = int.from_bytes(rdata[0:2], "big")
    params_start = _skip_name(rdata, 2)  # the TargetName is uncompressed here
    target = _decode_name(rdata[2:params_start])
    alpn: List[str] = []
    port: Optional[int] = None
    ech = False
    offset = params_start
    while offset + 4 <= len(rdata):
        key, length = struct.unpack(">HH", rdata[offset : offset + 4])
        value = rdata[offset + 4 : offset + 4 + length]
        offset += 4 + length
        if key == _SVCB_ALPN:
            position = 0
            while position < len(value):
                size = value[position]
                alpn.append(value[position + 1 : position + 1 + size].decode("latin1"))
                position += 1 + size
        elif key == _SVCB_PORT and len(value) >= 2:
            port = int.from_bytes(value[:2], "big")
        elif key == _SVCB_ECH:
            ech = True
    return HttpsRecord(priority=priority, target=target, alpn=alpn, port=port, ech=ech)


def parse_https(response: bytes) -> Optional[HttpsRecord]:
    """The first HTTPS/SVCB record in a DNS response, or ``None`` if there is none."""
    for rdata in _answer_rdata(response, _TYPE_HTTPS):
        record = _parse_https_rdata(rdata)
        if record is not None:
            return record
    return None


def _send_query(
    name: str, record_type: int, timeout: float
) -> Tuple[Optional[bytes], Optional[str]]:
    """Send one DNS query to the resolver in force and return the raw response.

    The answer must echo the query's ID and question (``dnswire.exchange``); a resolver
    the request named is subject to the deployment's restriction, the system one is not.
    """
    server = _nameserver()
    if server is None:
        return None, "no DNS resolver configured"
    try:
        query = build_query(name, os.urandom(2), record_type)
    except dnswire.DnsNameError as exc:
        return None, f"invalid DNS name: {exc}"
    response, error = dnswire.exchange(
        server, query, timeout, vet=configured_resolvers() is not None
    )
    if response is not None:
        error = dnswire.rcode_error(response)
        if error is not None:
            # SERVFAIL, REFUSED...: the resolver could not answer. That is an error of the
            # lookup, never "there are no records" -- an empty answer of another RCODE.
            return None, error
    return response, error


def query_caa(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[CaaRecord], Optional[str]]:
    """The CAA records for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_CAA, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_caa(response), None
    except (IndexError, struct.error, UnicodeDecodeError):
        return [], "malformed DNS response"


def query_tlsa(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[TlsaRecord], Optional[str]]:
    """The TLSA (DANE) records for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_TLSA, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_tlsa(response), None
    except (IndexError, struct.error):
        return [], "malformed DNS response"


def query_https(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[Optional[HttpsRecord], Optional[str]]:
    """The HTTPS/SVCB record for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_HTTPS, timeout)
    if error is not None:
        return None, error
    assert response is not None
    try:
        return parse_https(response), None
    except (IndexError, struct.error):
        return None, "malformed DNS response"


def query_addresses(
    name: str, family: int = socket.AF_UNSPEC, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[str], Optional[str]]:
    """The IPv4 and/or IPv6 addresses of ``name`` (A, then AAAA; ``family`` picks one),
    from the resolver in force -- what a scan dials when ``--dns-server`` names one, so the
    addresses come from the resolver the caller chose and not from the system's. An error
    only when no address came back."""
    addresses, errors = lookup_addresses(name, family, timeout)
    if addresses:
        return addresses, None
    return [], "; ".join(errors) or "no address records"


def lookup_addresses(
    name: str, family: int = socket.AF_UNSPEC, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[str], List[str]]:
    """``(addresses, errors)``: what :func:`query_addresses` found, and why each query that
    got no answer failed -- a scan that dials the IPv6 addresses of a name whose A query
    timed out has to say the IPv4 ones were never seen."""
    wanted = [(socket.AF_INET, _TYPE_A, 4), (socket.AF_INET6, _TYPE_AAAA, 16)]
    addresses: List[str] = []
    errors: List[str] = []
    for address_family, record_type, size in wanted:
        if family not in (socket.AF_UNSPEC, address_family):
            continue
        response, error = _send_query(name, record_type, timeout)
        if error is not None:
            errors.append(error)
            continue
        assert response is not None
        try:
            rdatas = _answer_rdata(response, record_type)
        except (IndexError, struct.error):
            errors.append("malformed DNS response")
            continue
        for rdata in rdatas:
            if len(rdata) == size:
                address = socket.inet_ntop(address_family, rdata)
                if address not in addresses:
                    addresses.append(address)
    return addresses, errors


def _authenticated_fetch(timeout: float) -> resolver.Fetch:
    """A DNSSEC-record fetcher that depends on no third party: resolve iteratively from the
    authoritative servers, falling back to the system resolver only. Transport only -- every
    signature is verified here, against the IANA root key.

    With ``--dns-server`` the records come from that resolver alone: the caller chose where
    the scan's DNS goes, and walking the Internet's root servers first would ignore it (and,
    on a network that only reaches its own resolver, wait out every root in turn)."""
    if configured_resolvers() is not None:
        return dnssec.live_fetch(timeout, _nameserver(), include_public=False, vet=True)
    return resolver.fetch_with_fallback(
        resolver.iterative_fetch(timeout),
        dnssec.live_fetch(
            timeout, _nameserver(), include_public=False, vet=configured_resolvers() is not None
        ),
    )


def check_caa(target: Target, timeout: float = DEFAULT_TIMEOUT) -> Optional[CaaInfo]:
    """The CAA policy a target's domain publishes, or None for a bare IP.

    When records are present, they are DNSSEC-authenticated to the root: an unsigned CAA
    policy can be spoofed toward a CA at issuance time, so ``dnssec_validated`` records
    whether the policy the tool reports is cryptographically genuine.
    """
    if is_ip_literal(target.host):
        return None  # CAA is keyed by domain name; an address literal has none
    records, error = query_caa(target.host, timeout)
    if error is not None:
        return CaaInfo(error=error)
    dnssec_validated = None
    if records:
        dnssec_validated = dnssec.validate_records(
            target.host, _TYPE_CAA, int(time.time()), _authenticated_fetch(timeout)
        )
    return CaaInfo(records=records, dnssec_validated=dnssec_validated)


def check_https(
    target: Target, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[Optional[HttpsRecord], Optional[str]]:
    """``(record, error)``: the HTTPS/SVCB record a target's domain publishes (ALPN, ECH),
    or None when there is none or the target is a bare IP; ``error`` when the lookup got no
    answer (a timeout, a SERVFAIL), which is not "there is none".

    A present record is DNSSEC-authenticated to the root: the ECH configuration a client
    would trust is only genuine if the record is signed, so ``dnssec_validated`` records
    whether the ALPN/ECH offer the tool reports is cryptographically genuine.
    """
    if is_ip_literal(target.host):
        return None, None
    record, error = query_https(target.host, timeout)
    if record is not None:
        record.dnssec_validated = dnssec.validate_records(
            target.host, _TYPE_HTTPS, int(time.time()), _authenticated_fetch(timeout)
        )
    return record, error


# TLSA certificate-usage fields (RFC 6698 2.1.1): where the association is anchored.
_DANE_EE_USAGES = (1, 3)  # PKIX-EE, DANE-EE -- bind the end-entity (leaf) certificate
_DANE_CA_USAGES = (0, 2)  # PKIX-TA, DANE-TA -- bind a CA/anchor in the presented chain
_DANE_PKIX_USAGES = (0, 1)  # PKIX-* additionally require ordinary PKIX validation to pass


def _association_data(certificate_der: bytes, selector: int, matching: int) -> Optional[bytes]:
    """A cert's TLSA association data for one (selector, matching), or None if unknown.

    ``selector`` picks the bytes -- the whole certificate (0) or its SubjectPublicKeyInfo
    (1) -- and ``matching`` how they are compared: verbatim (0), SHA-256 (1) or SHA-512
    (2). Together these are every form a TLSA record can take (RFC 6698 2.1.2-2.1.3).
    """
    if selector == 0:
        base = certificate_der
    elif selector == 1:
        try:
            base = spki_der(certificate_der)
        except CertificateError:
            return None  # a certificate whose key we cannot read
    else:
        return None  # a selector this tool does not know
    if matching == 0:
        return base
    if matching == 1:
        return hashlib.sha256(base).digest()
    if matching == 2:
        return hashlib.sha512(base).digest()
    return None  # a matching type this tool does not know


def _record_matches(
    record: TlsaRecord, chain_ders: List[bytes], pkix_valid: Optional[bool]
) -> Optional[bool]:
    """Whether one TLSA record is satisfied: True matched, False not, None indeterminate."""
    if record.usage in _DANE_EE_USAGES:
        candidates = chain_ders[:1]  # the end-entity certificate the server presented
    elif record.usage in _DANE_CA_USAGES:
        candidates = chain_ders  # any CA / trust anchor in the presented chain
    else:
        return None  # a usage this tool does not know
    associations = [
        association
        for association in (
            _association_data(certificate_der, record.selector, record.matching)
            for certificate_der in candidates
        )
        if association is not None
    ]
    if not associations:
        return None  # a selector/matching (or chain) this tool cannot evaluate
    if not any(association == record.data for association in associations):
        return False
    if record.usage in _DANE_PKIX_USAGES and pkix_valid is not True:
        return None  # the binding matches, but its required PKIX validation is unconfirmed
    return True


def _matches_tlsa(
    records: List[TlsaRecord], chain_ders: List[bytes], pkix_valid: Optional[bool]
) -> Optional[bool]:
    """Whether the presented chain satisfies the TLSA records (RFC 6698 2.1).

    DANE authenticates when *any* record matches, so True as soon as one does; False
    when a record we can fully evaluate contradicts the chain and none matches; None
    when no record could be evaluated (unknown fields, or a required PKIX check we did
    not run).
    """
    results = [_record_matches(record, chain_ders, pkix_valid) for record in records]
    if any(result is True for result in results):
        return True
    if any(result is False for result in results):
        return False
    return None


def check_dane(
    target: Target,
    port: int,
    chain_ders: List[bytes],
    pkix_valid: Optional[bool],
    timeout: float = DEFAULT_TIMEOUT,
) -> Optional[DaneInfo]:
    """The DANE/TLSA policy at ``_<port>._tcp.<domain>``, and whether the chain matches.

    ``chain_ders`` is the presented certificate chain (leaf first) and ``pkix_valid``
    whether ordinary PKIX validation succeeded (None when it was not run) -- both needed
    to judge every TLSA usage, selector and matching type, not just the common one.
    """
    if is_ip_literal(target.host):
        return None  # TLSA is keyed by domain name
    records, error = query_tlsa(f"_{port}._tcp.{target.host}", timeout)
    if error is not None:
        return DaneInfo(error=error)
    # DANE is only trustworthy when DNSSEC authenticates it; validate the chain to the root
    # key ourselves, over a fetcher that depends on no third-party recursive resolver.
    fetch = _authenticated_fetch(timeout)
    now = int(time.time())
    if records:
        dnssec_validated: Optional[bool] = dnssec.validate_tlsa(target.host, port, now, fetch)
    else:
        # No TLSA seen: prove it is *authentically* absent (DNSSEC denial), so "no DANE" is
        # a verified fact, not a stripped or missed lookup. Unproven absence stays None.
        dnssec_validated = dnssec.validate_denial(target.host, port, now, fetch) or None
    return DaneInfo(
        records=records,
        matches=_matches_tlsa(records, chain_ders, pkix_valid),
        dnssec_validated=dnssec_validated,
    )
