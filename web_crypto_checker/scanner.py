"""Driving the TLS engine across targets: resolve, enumerate, assemble.

A target names a host; a host can resolve to several addresses, and a domain
behind a load balancer or a CDN can be configured differently on each. So one
target becomes one result *per address*, the way SSL Labs and sslyze scan, and
the SNI carried on the wire stays the host name whichever address answered.
"""

from __future__ import annotations

import functools
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, TypeVar

from . import PRODUCT_NAME, __version__, dns, egress, netio, webclient
from .application.grpc import check_grpc
from .application.http2 import check_http2
from .application.mtls import check_mtls
from .application.sse import check_sse
from .application.websocket import check_websocket
from .assessment import assess
from .compliance import Profile, evaluate_profile
from .dns import check_caa, check_dane, check_https
from .http_layer import NOT_HTTP, advertised_http3_ports, check_cleartext_http, check_http
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import (
    ALL_REASONS,
    SEVERITY_ORDER,
    CaaInfo,
    CertificateChain,
    CertificateInfo,
    CrlPoint,
    DaneInfo,
    Finding,
    Http3Negotiation,
    HttpsRecord,
    IntermediateRevocation,
    KeyExchangeGroup,
    PostQuantumStatus,
    ProtocolSupport,
    RevocationStatus,
    ScanReport,
    ScanStatus,
    ScanSummary,
    Severity,
    Target,
    TargetResult,
    TlsCompressionStatus,
    TlsFeatures,
    TrustStatus,
    Verdict,
    observed_at,
)
from .models import is_ip_literal as _is_ip_literal
from .pki.certificates import (
    MAX_CERTIFICATE_BYTES,
    TrustStore,
    build_certificate_chain,
    complete_chain_via_aia,
    issuer_chain,
    retrieve_certificate_chain,
)
from .pki.crl import check_crl_point
from .pki.ocsp import authenticated_status, check_ocsp
from .plugins import Plugin
from .plugins.runner import run_plugins
from .policy import Policy
from .quic.reachability import negotiated_http3, probe_http3
from .quic.versions import probe_quic_versions
from .reporting.labels import probe_error_text, sentence_start
from .tls.active import check_ccs_injection, check_heartbleed
from .tls.constants import (
    LEGACY_CIPHER_SUITES,
    PROTOCOL_VERSIONS,
    ProtocolVersionSpec,
    cipher_suite_name,
    named_group,
)
from .tls.enumerate import enumerate_endpoint
from .tls.features import (
    detect_cipher_preference,
    detect_downgrade_protection,
    detect_encrypt_then_mac,
    detect_extended_master_secret,
    detect_fallback_scsv,
    detect_grease_tolerance,
    detect_ocsp_stapling,
    detect_secure_renegotiation,
    detect_session_resumption,
    detect_tls_compression,
)
from .tls.groups import enumerate_groups
from .tls.probe import DEFAULT_TIMEOUT, FLIGHT_TOO_LARGE
from .tls.robot import check_robot
from .tls.signatures import (
    CLIENT_ORDER,
    CLIENT_ORDER_WITHOUT_PSS,
    enumerate_signature_algorithms,
    enumerate_tls12_groups,
    enumerate_tls12_signature_algorithms,
    probe_tls12_sha1_fallback,
    signing_paths,
)
from .tls.sslv2 import Sslv2Result, probe_sslv2
from .tls.tls12 import (
    probe_client_renegotiation,
    probe_dh_parameters,
    probe_dhe_key_reuse,
    probe_ocsp_stapling,
)
from .tls.tls13 import probe_early_data, retrieve_tls13_certificate
from .vulnerabilities import VulnerabilityMatch, evaluate

#: Why a DNS record that was read is not measured: its DNSSEC proof got no answer.
DNSSEC_UNFETCHED = "the DNSSEC proof of the records could not be fetched"

#: The SHA-1 signature schemes of TLS 1.2, by the name the enumeration reports.
_SHA1_SCHEME_NAMES = ("rsa_pkcs1_sha1", "ecdsa_sha1")

#: Default English translator for callers (e.g. unit tests) that invoke the active-probe
#: helper directly; ``scan`` passes the report's own translator instead.
_EN = Translator(DEFAULT_LANGUAGE, MESSAGES)


#: The error of a target a cancelled scan never started.
SCAN_CANCELLED = "the scan was cancelled before this target was scanned"


class ScanError(Exception):
    """A target could not be scanned before the TLS engine was even reached."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def resolve(
    host: str, family: int = socket.AF_UNSPEC, timeout: float = DEFAULT_TIMEOUT
) -> List[str]:
    """:func:`resolve_with_gaps` without the gaps."""
    return resolve_with_gaps(host, family, timeout)[0]


def resolve_with_gaps(
    host: str, family: int = socket.AF_UNSPEC, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[str], Optional[str]]:
    """Every distinct address a host resolves to, or the literal itself.

    Both address families are returned by default, de-duplicated and in the order
    the resolver gave them, so a dual-stacked name is scanned on each address it
    answers on rather than on whichever one happened to come first. ``family``
    (``AF_INET`` / ``AF_INET6``, from ``--ipv4`` / ``--ipv6``) restricts the
    resolution to a single address family; a literal is returned unchanged.

    Under the deployment's restriction (:mod:`~web_crypto_checker.egress`) a host
    with any internal address is refused here, after the scan's own lookup: the
    scan then dials exactly the addresses that were checked.

    With ``--dns-server`` the addresses come from that resolver (A and AAAA queries), not
    from the system's: the caller chose where the scan's DNS goes. The second value is then
    why one of those queries got no answer while the other did (a timeout, a SERVFAIL): the
    addresses it would have given were never seen, and the scan has to say so.
    """
    gap: Optional[str] = None
    if _is_ip_literal(host):
        addresses = [host]
    elif dns.configured_resolvers() is not None:
        addresses, errors = dns.lookup_addresses(host, family, timeout)
        if not addresses:
            raise ScanError(f"cannot resolve {host}: {'; '.join(errors) or 'no address records'}")
        gap = "; ".join(errors) or None
    else:
        try:
            infos = socket.getaddrinfo(host, None, family=family, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, UnicodeError) as exc:
            # UnicodeError: a label IDNA cannot encode (empty, longer than 63 octets) never
            # reaches a resolver; it is this target's error, not the whole run's.
            raise ScanError(f"cannot resolve {host}: {exc}") from exc
        addresses = []
        for info in infos:
            address = str(info[4][0])
            if address not in addresses:
                addresses.append(address)
    if any(egress.refused(address) for address in addresses):
        raise ScanError(
            f"{host} resolves to a private or reserved address, "
            "which this deployment refuses to scan"
        )
    return addresses, gap


#: The waiting for the server one address may do in all -- blocked dialling, sending or
#: reading, DNS included -- as a multiple of the per-read timeout, with a floor. It is not a
#: clock: this process's own work (parsing, the pure-Python cryptography, the wait for a CPU
#: when many targets are scanned at once) does not count, so a healthy server on a loaded
#: machine is scanned to the end. A full scan is a hundred or so short connections, so this
#: only ends a scan that a hostile or throttling server is dragging out. What is left
#: unprobed when it runs out is reported as not measured.
TARGET_DEADLINE_FACTOR = 40.0
TARGET_DEADLINE_FLOOR = 120.0
#: The domain-level DNS lookups before any address is probed (CAA, HTTPS/SVCB) get their
#: own, shorter waiting allowance: a handful of queries, not a scan.
DNS_DEADLINE_FACTOR = 10.0
DNS_DEADLINE_FLOOR = 30.0

T = TypeVar("T")

#: What a probe that could not run leaves behind, typed for each probe's result.
_NO_PAIR: Tuple[Optional[bool], Optional[bool]] = (None, None)
_NO_STAPLE: Tuple[Optional[bool], Optional[bytes]] = (None, None)
_NO_GROUPS: Tuple[List[KeyExchangeGroup], PostQuantumStatus, Optional[str]] = (
    [],
    PostQuantumStatus.UNKNOWN,
    None,
)


def _target_budget(timeout: float) -> float:
    return max(TARGET_DEADLINE_FLOOR, timeout * TARGET_DEADLINE_FACTOR)


def _measure(journal: netio.Journal, label: str, call: Callable[[], T], default: T) -> T:
    """Run one probe of the address, the way every probe after the enumeration runs.

    A probe that keeps failing on the network is retried (``netio.attempt``) and, if
    the server stopped answering, recorded as not measured under ``label``. A probe
    that raises -- an answer from a hostile server it could not handle -- costs only
    its own measurement, never the rest of the address's result.
    """
    return _measure_or_lost(journal, label, call, default)[0]


def _measure_or_lost(
    journal: netio.Journal, label: str, call: Callable[[], T], default: T
) -> Tuple[T, bool]:
    """:func:`_measure`, also saying whether this measurement was lost: a value read from
    a probe the network cut cannot confirm anything (R3-B-02)."""
    try:
        value, lost = netio.attempt(call)
    except Exception as exc:  # a parser that met something it could not handle
        journal.lost(label)
        journal.details[label] = str(exc) or type(exc).__name__
        return default, True
    if lost:
        journal.lost(label)
    return value, lost


def _sslv2_control(journal: netio.Journal, address: str, port: int, timeout: float) -> None:
    """An SSL-2.0-only server accepts no TLS hello, so the enumeration had no control
    question and wrote every TLS version off as lost. Its SSL 2.0 hello is the control:
    if it still answers that, its closing on TLS was its answer (it does not speak TLS),
    the versions were measured, and the probes after this one are judged the same way."""

    def control() -> bool:
        return probe_sslv2(address, port, timeout).supported

    journal.control = control
    if control():
        journal.unmeasured = [
            label for label in journal.unmeasured if not label.startswith("protocol:")
        ]


def _scan_address(
    target: Target,
    address: str,
    caa: Optional[CaaInfo],
    https_record: Optional[HttpsRecord],
    timeout: float,
    trust_store: Optional[TrustStore],
    active: bool,
    lookups: Optional[Dict[str, str]] = None,
) -> TargetResult:
    """Probe one resolved address of a target and assemble its raw result. ``lookups``
    are the target's DNS lookups that got no answer, by label, with why."""
    journal = netio.begin(_target_budget(timeout))
    for label, why in (lookups or {}).items():
        netio.lost(label, why)
    try:
        result = _probe_address(
            journal, target, address, caa, https_record, timeout, trust_store, active
        )
    finally:
        netio.end()
    if journal.foreign and not any(p.supported for p in result.protocols):
        result.not_tls = True
    elif result.ok and journal.answered and not any(p.supported for p in result.protocols) \
            and not (result.http is not None and result.http.cleartext):
        # It speaks TLS and refused every hello: what it would take, this scanner did not
        # offer -- not "nothing supported" (R6-BC-02). Not measured, said.
        journal.lost("negotiation")
        journal.details.setdefault("negotiation", NOTHING_ACCEPTED)
    if result.ok and journal.unmeasured:
        result.incomplete = True
        result.unmeasured = list(journal.unmeasured)
        result.unmeasured_detail = dict(journal.details)
    return result


def _probe_address(
    journal: netio.Journal,
    target: Target,
    address: str,
    caa: Optional[CaaInfo],
    https_record: Optional[HttpsRecord],
    timeout: float,
    trust_store: Optional[TrustStore],
    active: bool,
) -> TargetResult:
    started = time.monotonic()
    port, sni = target.port, target.effective_sni
    enumeration = enumerate_endpoint(address, port, sni, timeout)
    # SSL 2.0 speaks a different wire format than TLS, so it is a probe of its own; a
    # positive is catastrophic (DROWN), so a rare SSL-2.0-only server still counts as
    # reachable rather than being written off.
    sslv2 = _measure(journal, "sslv2", lambda: probe_sslv2(address, port, timeout), None)
    if sslv2 is None:
        sslv2 = Sslv2Result(error="not measured")
    if sslv2.supported and journal.control is None:
        _sslv2_control(journal, address, port, timeout)
    enumeration.protocols.append(
        ProtocolSupport(name="SSL 2.0", id="ssl2", supported=sslv2.supported, error=sslv2.error)
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    result = TargetResult(
        target=target,
        ip=address,
        caa=caa,
        https_record=https_record,
        scanned_at=_now_iso(),
        duration_ms=duration_ms,
        protocols=enumeration.protocols,
        cipher_suites=enumeration.cipher_suites,
        sslv2_export_ciphers=sslv2.export_ciphers,
    )
    if not (enumeration.reachable or sslv2.reached):
        cleartext = check_cleartext_http(target, address, timeout)
        if cleartext is not None:
            # No TLS, but it serves plain HTTP: judge it (insecure), do not skip it.
            result.status = ScanStatus.OK
            result.verdict = Verdict.INSECURE
            result.http = cleartext
        elif journal.foreign:
            # It answers, in another protocol (an SSH or SMTP banner, bytes of none): a
            # reachable port that does not speak TLS, judged as such (NOT-TLS), not an error.
            result.status = ScanStatus.OK
            result.verdict = Verdict.UNKNOWN
        else:
            result.status = ScanStatus.ERROR
            result.error = enumeration.error
        return result

    result.status = ScanStatus.OK
    result.verdict = Verdict.UNKNOWN
    supports_tls13 = any(p.id == "tls1_3" and p.supported for p in enumeration.protocols)

    def measure(label: str, call: Callable[[], T], default: T) -> T:
        return _measure(journal, label, call, default)

    # The suites the server accepted below TLS 1.3, best version first: every probe that
    # needs a pre-1.3 handshake offers these, so a server that only speaks TLS 1.0, or
    # only accepts suites outside the main list, is measured rather than missed.
    legacy = legacy_suite_ids(result)
    no_chain: Tuple[CertificateChain, List[bytes]] = (CertificateChain(error="not measured"), [])
    result.certificate, chain_ders = measure(
        "certificate",
        lambda: _retrieve_certificate(
            target, address, timeout, supports_tls13, trust_store, active, legacy
        ),
        no_chain,
    )
    if (
        result.certificate.leaf is None
        and not result.certificate.unparseable
        and not _certificate_seen_absent(result.certificate.error)
        and any(p.supported and p.id != "ssl2" for p in result.protocols)
    ):
        # A TLS endpoint that answered the enumeration but never showed its certificate,
        # for no reason the server gave: the certificate is unknown, and an unknown
        # certificate cannot count as a good one. An SSL-2.0-only server has no TLS
        # handshake to show one in: certificate_not_retrieved says so, it is not a
        # measurement that was cut short.
        journal.lost("certificate")
        journal.details.setdefault("certificate", result.certificate.error or "")
    leaf = result.certificate.leaf
    if leaf is not None:
        result.alternate_certificate = measure(
            "alternate_certificate",
            lambda: _retrieve_alternate_chain(
                target, address, timeout, supports_tls13, leaf, trust_store, active
            ),
            None,
        )
        certificate = result.certificate
        result.dane = measure(
            "dane",
            lambda: check_dane(target, port, chain_ders, _pkix_valid(certificate.trust), timeout),
            None,
        )
        _note_dane(result.dane)
    result.http = measure(
        "http", lambda: check_http(target, address, timeout, supports_tls13), None
    )
    if (
        result.certificate.leaf is not None
        and result.http is not None
        and not result.http.reached
        and result.http.error != NOT_HTTP
    ):
        # No HTTP reply was read from a server that completes handshakes far enough to show
        # its certificate -- a handshake this client could not finish, a refusal (a client
        # certificate the server requires), a close: the headers were not seen, so the HTTP
        # layer was not measured, in TLS 1.3 and 1.2 alike. Only a reply that is not HTTP
        # at all is the server's answer. A server that showed no certificate has already
        # answered (or the certificate is itself not measured), and the HTTP failure
        # follows from that.
        journal.lost("http")
        journal.details.setdefault("http", result.http.error or "")
    result.websocket = measure(
        "websocket",
        lambda: check_websocket(target, address, timeout, supports_tls13, active),
        None,
    )
    result.sse = measure(
        "sse", lambda: check_sse(target, address, timeout, supports_tls13, active), None
    )
    result.http2 = measure(
        "http2", lambda: check_http2(target, address, timeout, supports_tls13), None
    )
    result.mtls = measure(
        "mtls", lambda: check_mtls(target, address, timeout, supports_tls13), None
    )
    result.grpc = measure(
        "grpc", lambda: check_grpc(target, address, timeout, supports_tls13), None
    )
    resumption_id, resumption_ticket = measure(
        "feature:session_resumption",
        lambda: detect_session_resumption(address, port, sni, timeout, cipher_ids=legacy),
        _NO_PAIR,
    )
    if supports_tls13:
        ocsp_stapling, stapled_response = measure(
            "feature:ocsp_stapling",
            lambda: detect_ocsp_stapling(address, port, sni, timeout),
            _NO_STAPLE,
        )
        early_data = measure(
            "feature:early_data",
            lambda: probe_early_data(address, port, sni, timeout)[0],
            None,
        )
    else:
        ocsp_stapling, stapled_response = measure(
            "feature:ocsp_stapling",
            lambda: probe_ocsp_stapling(address, port, sni, timeout),
            _NO_STAPLE,
        )
        early_data = None
    supported_ids = [p.id for p in enumeration.protocols if p.supported]
    result.features = TlsFeatures(
        secure_renegotiation=measure(
            "feature:secure_renegotiation",
            lambda: detect_secure_renegotiation(
                address, port, sni, timeout, cipher_ids=legacy
            ),
            None,
        ),
        extended_master_secret=measure(
            "feature:extended_master_secret",
            lambda: detect_extended_master_secret(
                address, port, sni, timeout, cipher_ids=legacy
            ),
            None,
        ),
        encrypt_then_mac=measure(
            "feature:encrypt_then_mac",
            lambda: detect_encrypt_then_mac(
                address, port, sni, timeout, cipher_ids=legacy
            ),
            None,
        ),
        fallback_scsv=measure(
            "feature:fallback_scsv",
            lambda: detect_fallback_scsv(address, port, supported_ids, sni, timeout),
            None,
        ),
        downgrade_sentinel=measure(
            "feature:downgrade_sentinel",
            lambda: detect_downgrade_protection(address, port, supported_ids, sni, timeout),
            None,
        ),
        enforces_cipher_preference=measure(
            "feature:enforces_cipher_preference",
            lambda: detect_cipher_preference(address, port, sni, timeout),
            None,
        ),
        dh_prime_bits=measure(
            "feature:dh_prime_bits",
            lambda: probe_dh_parameters(address, port, sni, timeout),
            None,
        ),
        grease_tolerant=measure(
            "feature:grease_tolerant",
            lambda: detect_grease_tolerance(address, port, sni, timeout),
            None,
        ),
        session_resumption_id=resumption_id,
        session_resumption_ticket=resumption_ticket,
        ocsp_stapling=ocsp_stapling,
        early_data=early_data,
    )
    if result.features.dh_prime_bits is not None:
        # Only a server that negotiates DHE has a DH secret to reuse: two more handshakes,
        # and only then (Raccoon).
        result.features.dhe_key_reused = measure(
            "feature:dhe_key_reused",
            lambda: probe_dhe_key_reuse(address, port, sni, timeout),
            None,
        )
    certificate = result.certificate
    if stapled_response is not None and certificate.leaf is not None and len(chain_ders) >= 2:
        # A stapled response is only worth its word if it is authentic and current.
        try:
            status, error = authenticated_status(stapled_response, chain_ders[0], chain_ders[1])
        except Exception:  # a stapled response this parser could not handle
            status, error = "", "unreadable"
        certificate.stapled_ocsp = status if error is None else "invalid"
    result.compression = measure(
        "compression",
        lambda: detect_tls_compression(address, port, sni, timeout, cipher_ids=legacy),
        TlsCompressionStatus.UNKNOWN,
    )
    _note_refused_features(journal, result, legacy)
    _probe_http3(journal, result, address, timeout)
    if not supports_tls13:
        # No TLS 1.3, no hybrid ML-KEM key exchange: "not ready", not "unknown" (C-20).
        result.post_quantum = PostQuantumStatus.NOT_READY
    if supports_tls13:
        groups, post_quantum, _ = measure(
            "groups",
            lambda: enumerate_groups(address, port, sni, timeout),
            _NO_GROUPS,
        )
        result.groups = groups
        result.post_quantum = post_quantum
        no_signatures: List[str] = []
        result.signature_algorithms = measure(
            "signatures",
            lambda: enumerate_signature_algorithms(address, port, sni, timeout)[0],
            no_signatures,
        )
    # Below TLS 1.3 the key exchange is signed and its curve named in the ServerKeyExchange,
    # whether or not the server also speaks TLS 1.3: a server that signs with SHA-1 or keeps
    # a weak curve for its older clients serves them that, and it is judged on it.
    signing = [
        code for code in legacy
        if "DHE_" in cipher_suite_name(code) and "anon" not in cipher_suite_name(code)
    ]
    if signing and any(p.id == "tls1_2" and p.supported for p in enumeration.protocols):
        _measure_tls12_signatures(journal, result, address, port, sni, timeout, signing)
    ecdhe = [
        (spec, [code for code in suites if "ECDHE_" in cipher_suite_name(code)])
        for spec, suites in _legacy_versions(result)
    ]
    ecdhe = [(spec, suites) for spec, suites in ecdhe if suites]
    if ecdhe:
        spec, suites = ecdhe[0]
        no_curves: List[KeyExchangeGroup] = []
        curves = measure(
            "groups:tls1_2",
            lambda: enumerate_tls12_groups(address, port, suites, spec, sni, timeout),
            no_curves,
        )
        result.groups = _merge_groups(result.groups, curves)
    if active:
        # While the address's journal is open: the active probes are measured like every
        # other probe -- retried, asked the control question, recorded as not measured when
        # the server stopped answering -- and stop when the scan is cancelled or out of time.
        _run_active_probes(journal, result, timeout)
    result.active_probes = active
    return result


def _measure_tls12_signatures(
    journal: netio.Journal,
    result: TargetResult,
    address: str,
    port: int,
    sni: str,
    timeout: float,
    signing: List[int],
) -> None:
    """The schemes a TLS 1.2 server signs its key exchange with, for each certificate it
    signs with (R3-A-01): a dual-certificate server may sign with SHA-256 on its ECDSA path
    and with SHA-1 on its RSA one, and one hello with every suite only reaches the path it
    prefers.

    On each path: what a current client gets; when that is RSA-PSS, what a current client
    without RSA-PSS (OpenSSL 1.0.2 and its kind) gets -- a SHA-1 picked over SHA-256 there is
    what all those clients get, and is graded like any SHA-1 choice; and when neither is
    SHA-1, whether it still signs with SHA-1 for a client that offers nothing else (SLOTH,
    the low SIGNATURE-SHA1-FALLBACK).
    """
    picked: List[str] = []
    fallback: Optional[bool] = None
    for path in signing_paths(signing):
        modern: List[str] = _measure(
            journal, "signatures:tls1_2",
            functools.partial(enumerate_tls12_signature_algorithms, address, port, path, sni,
                              timeout, schemes=CLIENT_ORDER),
            [],
        )
        if any(name.startswith("rsa_pss_") for name in modern):
            older: List[str] = _measure(
                journal, "signatures:tls1_2",
                functools.partial(enumerate_tls12_signature_algorithms, address, port, path,
                                  sni, timeout, schemes=CLIENT_ORDER_WITHOUT_PSS),
                [],
            )
            # Only its SHA-1 is news: anything else it picks there is no weaker than what a
            # current client gets, and the grade reads what a current client gets.
            modern += [name for name in older if name in _SHA1_SCHEME_NAMES]
        picked += modern
        if modern and not any(name in _SHA1_SCHEME_NAMES for name in modern):
            answer = _measure(
                journal, "feature:sha1_signature_fallback",
                functools.partial(probe_tls12_sha1_fallback, address, port, path, sni, timeout),
                None,
            )
            # One path that signs SHA-1 on request is enough; "no" needs a path that said so
            # (a lost answer is already in the journal).
            if answer is True:
                fallback = True
            elif answer is False and fallback is None:
                fallback = False
    result.signature_algorithms = list(dict.fromkeys(result.signature_algorithms + picked))
    assert result.features is not None  # _probe_address sets them before this runs
    result.features.sha1_signature_fallback = fallback


def _merge_groups(
    groups: List[KeyExchangeGroup], more: List[KeyExchangeGroup]
) -> List[KeyExchangeGroup]:
    """``groups`` with ``more`` added: a group seen in both keeps one entry naming every
    protocol it was accepted in."""
    merged = list(groups)
    for group in more:
        same = next((known for known in merged if known.id == group.id), None)
        if same is None:
            merged.append(group)
        else:
            same.protocols = list(dict.fromkeys(same.protocols + group.protocols))
    return merged


#: What a server says when it has no certificate to show, as the retrieval words it:
#: an answer (an anonymous-only server, a refusal), not a measurement that failed.
_CERTIFICATE_ABSENT_PREFIXES = (
    "server finished the handshake without a certificate",
    "server sent an alert",
)


#: Why a TLS 1.2 feature was not measured when its hello was refused although the
#: enumeration's were accepted (R7-W-01).
FEATURE_REFUSED = (
    "the server refused this scanner's hello for it, the enumeration's being accepted"
)


def _note_refused_features(
    journal: netio.Journal, result: TargetResult, legacy: List[int]
) -> None:
    """A feature probe of a server that accepted pre-1.3 hellos in the enumeration, whose
    own hello drew no ServerHello: the feature was not measured -- never "absent", never
    left out in silence (R7-W-01). Renegotiation, EMS and compression apply to every version
    below 1.3, resumption to TLS 1.2; EtM only to a CBC suite, the others to more than one
    version, so their ``None`` stays "does not apply"."""
    versions = {p.id for p in result.protocols if p.supported}
    if not legacy or not versions & {"tls1_0", "tls1_1", "tls1_2"}:
        return
    features = result.features
    assert features is not None  # measured just before, on every path that gets here
    refused = []
    if features.secure_renegotiation is None:
        refused.append("feature:secure_renegotiation")
    if features.extended_master_secret is None:
        refused.append("feature:extended_master_secret")
    if "tls1_2" in versions and features.session_resumption_id is None:
        refused.append("feature:session_resumption")
    if result.compression is TlsCompressionStatus.UNKNOWN:
        refused.append("compression")
    for label in refused:
        if label not in journal.unmeasured:
            journal.lost(label)
            journal.details.setdefault(label, FEATURE_REFUSED)


def _certificate_seen_absent(error: Optional[str]) -> bool:
    return bool(error) and str(error).startswith(_CERTIFICATE_ABSENT_PREFIXES)


def _probe_http3(
    journal: netio.Journal, result: TargetResult, address: str, timeout: float
) -> None:
    """Dial QUIC where the server says HTTP/3 lives, and say so when it could not be.

    The Alt-Svc header may move HTTP/3 to another UDP port of the same host (RFC 7838
    3), so that port is dialled first, then the TCP port's number. ``None`` -- the
    probe could not even be sent -- stays ``None``: not measured, never "no HTTP/3".
    """
    sni = result.target.effective_sni
    ports = advertised_http3_ports(result.http.alt_svc if result.http else None)
    if result.target.port not in ports:
        ports.append(result.target.port)
    reachable: Optional[bool] = False
    for port in ports:
        answer = _measure(
            journal, "http3", functools.partial(probe_http3, address, port, sni, timeout), None
        )
        if answer:
            result.http3_port = port
            reachable = True
            break
        if answer is None:
            reachable = None
    result.http3_reachable = reachable
    if reachable and result.http3_port is not None:
        quic_port = result.http3_port
        result.http3_negotiation = _measure(
            journal,
            "http3",
            lambda: _read_http3_negotiation(address, quic_port, sni, timeout),
            None,
        )
        versions: Optional[List[int]] = _measure(
            journal,
            "http3",
            lambda: probe_quic_versions(address, quic_port, sni, timeout),
            None,
        )
        result.quic_versions = versions or []


#: The most addresses of one name a scan probes (each is a full scan of its own).
MAX_ADDRESSES_PER_TARGET = 16


def scan_target(
    target: Target,
    timeout: float = DEFAULT_TIMEOUT,
    trust_store: Optional[TrustStore] = None,
    active: bool = False,
    address_family: int = socket.AF_UNSPEC,
) -> List[TargetResult]:
    """Scan one target, returning one result per resolved address."""
    try:
        addresses, gap = resolve_with_gaps(target.host, address_family, timeout)
    except ScanError as exc:
        return [
            TargetResult(
                target=target,
                status=ScanStatus.ERROR,
                error=str(exc),
                scanned_at=_now_iso(),
            )
        ]
    # The domain-level DNS properties, shared by every address, under the target's deadline
    # too: a resolver that never answers must not hold the scan past it (decision 5).
    netio.begin(max(DNS_DEADLINE_FLOOR, timeout * DNS_DEADLINE_FACTOR))
    try:
        caa = check_caa(target, timeout)
        https_record, https_error = check_https(target, timeout)  # ALPN, ECH
    finally:
        netio.end()
    # A lookup that got no answer (a timeout, a SERVFAIL) is not "no record": it is not
    # measured, on every address of the target, and said.
    lookups: Dict[str, str] = {}
    if caa is not None and caa.error is not None:
        lookups["caa"] = caa.error
    elif caa is not None and caa.records and caa.dnssec_validated is None:
        # The records were read, their DNSSEC proof could not be fetched: not "unsigned".
        lookups["caa"] = DNSSEC_UNFETCHED
    if https_error is not None:
        lookups["https_record"] = https_error
    elif https_record is not None and https_record.dnssec_validated is None:
        lookups["https_record"] = DNSSEC_UNFETCHED
    results: List[TargetResult] = []
    if gap is not None:
        results.append(
            TargetResult(
                target=target,
                status=ScanStatus.ERROR,
                error=(
                    f"{target.host}: some addresses could not be looked up ({gap}); only "
                    "those found were scanned"
                ),
                scanned_at=_now_iso(),
            )
        )
    if len(addresses) > MAX_ADDRESSES_PER_TARGET:
        # A name with hundreds of A records would multiply one target's work past every
        # cap on targets: the first ones are scanned, and the rest are said, not dropped.
        results.append(
            TargetResult(
                target=target,
                status=ScanStatus.ERROR,
                error=(
                    f"{target.host} resolves to {len(addresses)} addresses; only the first "
                    f"{MAX_ADDRESSES_PER_TARGET} were scanned"
                ),
                scanned_at=_now_iso(),
            )
        )
        addresses = addresses[:MAX_ADDRESSES_PER_TARGET]
    for address in addresses:
        try:
            results.append(
                _scan_address(target, address, caa, https_record, timeout, trust_store, active,
                              lookups)
            )
        except Exception as exc:
            # A hostile or broken endpoint must not abort the whole scan: report it as an
            # error result (faithfully, with the reason) rather than crash the run.
            results.append(
                TargetResult(
                    target=target,
                    ip=address,
                    status=ScanStatus.ERROR,
                    # Said as an internal error of this tool, never by the exception's
                    # text: that stays in the record (error_detail) for whoever debugs it.
                    error=f"internal error while scanning {target}: {exc}",
                    scanned_at=_now_iso(),
                )
            )
    return results


def _read_http3_negotiation(
    address: str, port: int, sni: str, timeout: float
) -> Optional[Http3Negotiation]:
    """The cipher, group and transport parameters HTTP/3 negotiated, or None."""
    server_hello, transport_parameters = negotiated_http3(address, port, sni, timeout)
    if server_hello is None:
        return None
    group = named_group(server_hello.selected_group) if server_hello.selected_group else None
    return Http3Negotiation(
        cipher_suite=cipher_suite_name(server_hello.cipher_suite),
        group=group.name if group else None,
        transport_parameters=transport_parameters,
    )


def legacy_suite_ids(result: TargetResult) -> List[int]:
    """The code points of the suites the server accepted in a version below TLS 1.3."""
    return [
        int(suite.id, 16)
        for suite in result.cipher_suites
        if suite.id and any(protocol != "tls1_3" for protocol in suite.protocols)
    ]


def _retrieve_certificate(
    target: Target,
    address: str,
    timeout: float,
    try_tls13: bool,
    trust_store: Optional[TrustStore],
    active: bool,
    legacy: Optional[List[int]] = None,
) -> Tuple[CertificateChain, List[bytes]]:
    """The parsed chain and the raw DERs it was built from (leaf first, empty on error)."""
    sni = target.effective_sni
    ders, error = retrieve_certificate_chain(address, target.port, sni, timeout, legacy or None)
    if not ders and try_tls13:
        # A TLS 1.3-only server sends its certificate encrypted, so the cleartext
        # 1.2 handshake never sees it; complete a 1.3 handshake instead.
        ders, _stapled, error = retrieve_tls13_certificate(address, target.port, sni, timeout)
    if not ders:
        # A flight larger than any real certificate chain is unreadable, not unmeasured.
        return CertificateChain(error=error, unparseable=error == FLIGHT_TOO_LARGE), []
    chain, ders = _build_and_complete_chain(sni or target.host, ders, trust_store, timeout)
    _note_unread_certificates(chain)
    if active:
        try:
            _check_revocation(chain, ders, timeout, trust_store)
        except Exception as exc:  # an OCSP or CRL URL or answer this could not handle (N-01)
            # The revocation was not checked; the certificate itself was read and stands.
            netio.lost("revocation", str(exc) or type(exc).__name__)
    return chain, ders


def _note_dane(dane: Optional[DaneInfo]) -> None:
    """A TLSA lookup that got no answer is not "no DANE", and TLSA records whose DNSSEC
    proof got no answer are not "unsigned": both are not measured, and said."""
    if dane is not None and dane.error is not None:
        netio.lost("dane", dane.error)
    elif dane is not None and dane.records and dane.dnssec_validated is None:
        netio.lost("dane", DNSSEC_UNFETCHED)


def _note_unread_certificates(chain: CertificateChain) -> None:
    """A presented certificate this tool could not read, in whole or in one extension, is
    not measured, and the scan says so (R4-01). Its grade stays where an unreadable or
    partly read certificate puts it (CERT-UNPARSEABLE, an untrusted path): never better
    than the certificate read. A certificate larger than any real one is the server's
    doing, not a reading this tool missed."""
    oversize = f"larger than {MAX_CERTIFICATE_BYTES // 1024} KiB" in (chain.error or "")
    if chain.unparseable and not chain.certificates and not oversize \
            and chain.error != FLIGHT_TOO_LARGE and "this tool reads" not in (chain.error or ""):
        netio.lost("certificate", chain.error or "")
    unread = [oid for certificate in chain.certificates
              for oid in certificate.unreadable_extensions]
    if unread:
        netio.lost("certificate", "certificate extension not read: " + ", ".join(unread))


def _fetch_issuer(
    url: str, timeout: float, errors: List[str], answered: List[bytes],
    fetches: Optional[Dict[str, int]] = None,
) -> Optional[bytes]:
    """The body at an AIA caIssuers URL, kept in ``answered``; or ``None``, with why in
    ``errors``. Past MAX_URLS_PER_KIND plain-HTTP URLs, nothing is fetched and the URL is
    counted in ``fetches["skipped"]``."""
    if fetches is not None and url[:7].lower() == "http://":
        if fetches["http"] == webclient.MAX_URLS_PER_KIND:
            fetches["skipped"] += 1
            return None
        fetches["http"] += 1
    body, error = webclient.http_request(url, "GET", timeout)
    if error is not None:
        errors.append(error)
    answered.extend([body] if body is not None else [])
    return body


def _build_and_complete_chain(
    host: str,
    ders: List[bytes],
    trust_store: Optional[TrustStore],
    timeout: float,
) -> Tuple[CertificateChain, List[bytes]]:
    """Build the chain and, if it does not reach a trusted root, try to complete it via AIA."""
    chain = build_certificate_chain(host, ders, trust_store)
    if trust_store is not None and not trust_store:
        # A store with no root (no system store here): whether the chain reaches a trusted
        # root was not checked -- not measured, said, and the grade cannot rise on it.
        netio.lost("trust", NO_TRUSTED_ROOTS)
    if trust_store is not None and chain.trust == TrustStatus.UNTRUSTED:
        # The presented chain did not reach a trusted root. It may only be missing an
        # intermediate the server should have sent; fetch it from the AIA caIssuers URL
        # (as a browser would) and rebuild. Completion never confers trust on its own --
        # a fetched intermediate only helps reach a root already in the store.
        errors: List[str] = []
        answered: List[bytes] = []
        fetches = {"http": 0, "skipped": 0}
        try:
            extended, fetched = complete_chain_via_aia(
                ders, lambda url: _fetch_issuer(url, timeout, errors, answered, fetches)
            )
            if fetches["skipped"]:
                errors.insert(0, webclient.not_tried(fetches["skipped"]))
        except Exception as exc:  # an AIA URL or answer this could not handle (N-01)
            # Only the completion is lost: the chain the server presented was read and is
            # judged as presented, never discarded for a URL the server chose to put in it.
            netio.lost("aia", str(exc) or type(exc).__name__)
            return chain, ders
        if errors and not answered:
            # No caIssuers URL could be fetched (none plain HTTP, none usable, no host that
            # answered): the completion was not measured, and that is said (R3-C-02) -- the
            # chain is judged as presented, not as though no intermediate existed. One URL
            # that answered (an ldap:// beside an http://, R4-C-01) is a measurement.
            netio.lost("aia", errors[0])
        if fetched:
            ders = extended
            chain = build_certificate_chain(host, ders, trust_store)
            chain.aia_completed = True
    return chain, ders


# Signature schemes / cipher suites restricted to one certificate key type, used to steer a
# dual-certificate server into presenting its RSA and its ECDSA certificate in turn.
_ECDSA_SIGNATURE_SCHEMES = [0x0403, 0x0503, 0x0603]
_RSA_SIGNATURE_SCHEMES = [0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]


def _retrieve_alternate_chain(
    target: Target,
    address: str,
    timeout: float,
    try_tls13: bool,
    primary_leaf: CertificateInfo,
    trust_store: Optional[TrustStore],
    active: bool = False,
) -> Optional[CertificateChain]:
    """A second leaf certificate, of a different key type, the server also serves, or None.

    A dual-certificate server presents an ECDSA certificate to a client that offers ECDSA
    and an RSA one otherwise; the default scan sees only whichever it prefers. This steers
    it to the *other* key type and, if a distinct certificate comes back, returns its chain
    so a weak or expired alternate cannot hide behind the strong default. Only the common
    RSA<->ECDSA pairing is steered.
    """
    if primary_leaf.key_type not in ("RSA", "EC"):
        return None
    want_ecdsa = primary_leaf.key_type == "RSA"
    sni = target.effective_sni
    ciphers = [
        code for code, name in LEGACY_CIPHER_SUITES.items() if ("_ECDSA_" in name) == want_ecdsa
    ]
    ders, _error = retrieve_certificate_chain(address, target.port, sni, timeout, ciphers)
    if not ders and try_tls13:
        schemes = _ECDSA_SIGNATURE_SCHEMES if want_ecdsa else _RSA_SIGNATURE_SCHEMES
        ders, _stapled, _error = retrieve_tls13_certificate(
            address, target.port, sni, timeout, schemes
        )
    if not ders:
        return None  # the server serves only the one key type
    chain, ders = _build_and_complete_chain(sni or target.host, ders, trust_store, timeout)
    leaf = chain.leaf
    if leaf is None or leaf.fingerprint_sha256 == primary_leaf.fingerprint_sha256:
        return None  # unparseable, or the very same certificate -- not a second one
    if active:
        # Every chain the server serves is asked about, the alternate too: a client that
        # gets this one is handed it, revoked or not (R6-A-01). The fetches count against
        # the same budget as the default chain's.
        try:
            _check_revocation(chain, ders, timeout, trust_store)
        except Exception as exc:  # an OCSP or CRL URL or answer this could not handle
            netio.lost("revocation", str(exc) or type(exc).__name__)
    return chain


def _pkix_valid(trust: TrustStatus) -> Optional[bool]:
    """Whether ordinary PKIX validation passed, for the DANE PKIX-* usages (RFC 6698).

    ``None`` when trust was not established either way -- no trust store was given, so a
    PKIX-* TLSA record can be neither confirmed nor refused.
    """
    if trust == TrustStatus.TRUSTED:
        return True
    if trust in (TrustStatus.NOT_CHECKED, TrustStatus.UNKNOWN):
        return None
    return False


def _first_answer(
    urls: List[str], ask: Callable[[str], Tuple[str, Optional[str]]]
) -> Tuple[str, Optional[str]]:
    """``(status, error)`` from the first of ``urls`` that answers: the URLs a certificate
    names are alternatives (RFC 5280 4.2.1.13, 4.2.2.1), so one that cannot be fetched --
    an ldap:// one, a host that is down -- leaves the next to try (R4-C-01). An answer is a
    status; an answer that settles nothing (an OCSP response that is not authentic, a stale
    CRL) leaves the next URL to try too, and is what is said when none answers. Only the
    first MAX_URLS_PER_KIND plain-HTTP URLs are fetched; the rest are said to be skipped."""
    tried, skipped = webclient.capped(urls)
    failed: Optional[str] = None
    unusable: Optional[str] = None
    for url in tried:
        status, error = ask(url)
        if status:
            return status, error
        if error is not None and not webclient.is_fetch_failure(error):
            # An answer that settles nothing (not authentic, stale, of another scope): the
            # next URL may hold the real one (R5-C-02); this one is said if none does.
            unusable = unusable or error
        else:
            failed = failed or error
    if unusable is not None:
        return "", unusable
    if skipped:
        return "", webclient.not_tried(skipped)
    return "", failed


def _ask_revocation(
    der: bytes, issuer: bytes, info: CertificateInfo, timeout: float
) -> Tuple[str, str, Optional[str]]:
    """``(ocsp, crl, error)`` for one certificate: its OCSP responders, then -- unless they
    said revoked -- its CRLs, each list until one answers."""
    ocsp, error = _first_answer(
        info.ocsp_urls or ([info.ocsp_url] if info.ocsp_url else []),
        lambda url: check_ocsp(der, issuer, url, timeout),
    )
    crl = ""
    if ocsp != "revoked" and info.crl_urls:
        crl, crl_error = _crl_answer(der, issuer, info, timeout)
        # The reason said is an answer's over a fetch that failed: an OCSP responder that
        # could not be reached and a CRL that answered (stale, of another scope) is a
        # revocation asked and not settled, with the CRL's reason -- not one never asked.
        error = crl_error if crl_error is not None and not webclient.is_fetch_failure(
            crl_error) and (error is None or webclient.is_fetch_failure(error)) else (
            error or crl_error)
    return ocsp, crl, error


def _crl_answer(
    der: bytes, issuer: bytes, info: CertificateInfo, timeout: float
) -> Tuple[str, Optional[str]]:
    """``(status, error)`` from a certificate's CRLs (RFC 5280 6.3.3): each distribution
    point's list (its URLs alternatives of each other) answers for the reasons it covers,
    and "good" needs every reason covered by some list. A list of another scope, a delta,
    one that cannot be read -- the next point is asked; with reasons left uncovered, the
    revocation is not known (R5-A-02)."""
    points = info.crl_points or [CrlPoint(urls=list(info.crl_urls))]
    covered = 0
    errors: List[str] = []
    for point in points:
        got = {"covered": 0}

        def ask(url: str, point: CrlPoint = point, got: Dict[str, int] = got) -> Tuple[
                str, Optional[str]]:
            status, error, covered_here = check_crl_point(
                der, issuer, url, timeout, point_urls=point.urls, reasons=point.reasons,
                is_ca=info.is_ca)
            got["covered"] = covered_here
            return status, error

        status, error = _first_answer(point.urls, ask)
        if status == "revoked":
            return "revoked", None
        covered |= got["covered"]
        if error is not None:
            errors.append(error)
        if covered == ALL_REASONS:
            return "good", None
    if errors and not covered:
        return "", errors[0]
    return "", "the CRLs answered for only some revocation reasons"


def _not_asked(ocsp: str, crl: str, error: Optional[str]) -> bool:
    """Whether neither the responder nor the list could be asked at all."""
    return error is not None and not (ocsp or crl) and webclient.is_fetch_failure(error)


def _check_revocation(
    chain: CertificateChain,
    ders: List[bytes],
    timeout: float,
    trust_store: Optional[TrustStore] = None,
) -> None:
    """Ask whether the leaf and every intermediate up the path are revoked (an active
    probe): a revoked intermediate invalidates every certificate under it (WEB-A-24). The
    path is the one :func:`issuer_chain` builds -- the last intermediate's issuer is the
    trust store's root when the server, rightly, did not send it (R4-A/C-03). A
    certificate whose OCSP and CRL could not be asked at all leaves ``revocation`` not
    measured, and that is said."""
    pairs = issuer_chain(ders, trust_store)
    presented = dict(zip(ders, chain.certificates))
    for der, issuer in pairs[1:]:
        intermediate = presented.get(der)
        if intermediate is None or intermediate.is_self_signed:
            continue  # a trust anchor (sent along, or the store's) vouches for itself
        ocsp, crl, error = _ask_revocation(der, issuer, intermediate, timeout)
        if "revoked" in (ocsp, crl):
            chain.revoked_intermediates.append(intermediate.subject)
        elif _not_asked(ocsp, crl, error):
            netio.lost("revocation", error or "")
        elif (ocsp or crl or error) and "good" not in (ocsp, crl):
            # Asked and not settled -- a stale or forged list, an "unknown": said, as for
            # the leaf, never taken for "not revoked" (R5-A-03).
            chain.revocation_unknown_intermediates.append(IntermediateRevocation(
                subject=intermediate.subject, ocsp=ocsp, crl=crl, error=error))
    leaf = chain.leaf
    if leaf is None or not pairs or not (leaf.ocsp_url or leaf.crl_urls):
        return
    revocation = RevocationStatus(checked=True)
    revocation.ocsp, revocation.crl, revocation.error = _ask_revocation(
        pairs[0][0], pairs[0][1], leaf, timeout)
    if _not_asked(revocation.ocsp, revocation.crl, revocation.error):
        # Neither the responder nor the list could be asked (a URL that names nothing
        # usable, a host that does not answer): the revocation was not measured.
        netio.lost("revocation", revocation.error or "")
    chain.revocation = revocation


#: The reason a target that could not be understood was not scanned.
INVALID_TARGET = "invalid target"


def summarise(results: Sequence[TargetResult]) -> ScanSummary:
    summary = ScanSummary(total=len(results))
    scores: List[int] = []
    for result in results:
        if result.ok:
            summary.succeeded += 1
        else:
            summary.failed += 1
        verdict_key = result.verdict.value
        summary.by_verdict[verdict_key] = summary.by_verdict.get(verdict_key, 0) + 1
        if result.grade is not None:
            summary.by_grade[result.grade] = summary.by_grade.get(result.grade, 0) + 1
        if result.post_quantum in (PostQuantumStatus.READY, PostQuantumStatus.ENFORCED):
            summary.post_quantum_ready += 1
        strength = result.security_strength
        if strength is not None and strength.level_id != "unknown":
            summary.by_strength_level[strength.level_id] = (
                summary.by_strength_level.get(strength.level_id, 0) + 1
            )
        effective = effective_score(result)
        if effective is not None:
            scores.append(effective)
        for finding in result.findings:
            key = finding.severity.value
            summary.by_severity[key] = summary.by_severity.get(key, 0) + 1
        for identifier in sorted({finding.id for finding in result.findings}):
            summary.by_finding[identifier] = summary.by_finding.get(identifier, 0) + 1
        # A known vulnerability is one settled about the server (on the wire, by a probe or
        # by the version its banner gives). "Could not tell" -- a banner without a version,
        # a platform the scan cannot see -- is counted apart, and a client-only advisory is
        # not about this server at all (R3-A-04).
        about_server = [v for v in result.vulnerabilities if v.affects != "client"]
        known = [v for v in about_server if not v.undetermined]
        if known:
            summary.vulnerable += 1
        if len(known) < len(about_server):
            summary.undetermined += 1
        for vulnerability in known:
            summary.by_vulnerability[vulnerability.id] = (
                summary.by_vulnerability.get(vulnerability.id, 0) + 1
            )
        for compliance in result.compliance:
            bucket = summary.by_profile.setdefault(compliance.profile_id, {})
            bucket[compliance.status.value] = bucket.get(compliance.status.value, 0) + 1
    if scores:
        summary.average_score = round(sum(scores) / len(scores), 1)
    # Most widespread first, so a renderer's "top N" is a slice, not a sort.
    summary.by_finding = dict(
        sorted(summary.by_finding.items(), key=lambda item: (-item[1], item[0]))
    )
    return summary


def effective_score(result: TargetResult) -> Optional[int]:
    """The score a result contributes to a fleet's mean: the score held to the top of
    the band of its grade after the caps (an F counts at most 49, not the 100 its
    classes added up to), 0 for a graded result with no score of its own (plain HTTP),
    ``None`` for one that was never graded (unreachable)."""
    if result.grade is None:
        return None
    if result.score_breakdown is not None and result.score is not None:
        return min(result.score, result.score_breakdown.final_score)
    return result.score if result.score is not None else 0


def _order_by_severity(results: Sequence[TargetResult]) -> None:
    """Sort every result's findings and vulnerabilities worst first, ONCE, after the
    last contributor (plugins, fleet checks, active probes) has added its share; the
    renderers then preserve the order instead of each sorting its own way. The sort
    is stable, so a fleet finding inserted at the front stays first within its band."""
    for result in results:
        result.findings.sort(key=lambda finding: SEVERITY_ORDER.index(finding.severity))
        result.vulnerabilities.sort(key=lambda match: SEVERITY_ORDER.index(match.severity))


#: The vulnerabilities only a crafted handshake can establish, each with the message
#: key its prose hangs off, its severity and its reference. Declared once because two
#: callers need them: the probe that finds one, and the reanalysis that carries one
#: forward out of a saved report -- which has to word it in TODAY's language and at
#: today's severity, not in whatever language the original scan happened to run in.
ACTIVE_PROBE_VULNERABILITIES: Dict[str, Tuple[str, Severity, Tuple[str, ...]]] = {
    "HEARTBLEED": ("find.heartbleed", Severity.CRITICAL, ("CVE-2014-0160",)),
    "CCS-INJECTION": ("find.ccs_injection", Severity.HIGH, ("CVE-2014-0224",)),
    "ROBOT": ("find.robot", Severity.HIGH, ("CVE-2017-13099",)),
    "INSECURE-RENEGOTIATION": ("find.insecure_renegotiation", Severity.HIGH, ("CVE-2009-3555",)),
    "CLIENT-RENEGOTIATION": ("find.client_renegotiation", Severity.LOW, ("CVE-2011-1473",)),
}


#: What an active probe writes as its evidence -> the message key that says the same
#: thing in the report's language. The probe modules are low level and translator-free
#: by design, so their English is the canonical form: it is what they emit and what
#: every saved report records, and this maps it back. Evidence with no entry is shown
#: as written -- the same treatment a chain-signature note from elsewhere gets.
_PROBE_EVIDENCE_KEYS: Dict[str, str] = {
    "an early ChangeCipherSpec held open": "find.ccs_injection.evidence",
    "the server tells valid from invalid PKCS#1 padding apart (a Bleichenbacher oracle)": (
        "find.robot.evidence"
    ),
    "the server began a new handshake (renegotiation accepted)": "find.renegotiation.evidence",
}
#: The one probe detail that carries a measurement rather than a fixed sentence.
_LEAKED_BYTES = re.compile(r"^the server leaked (\d+) bytes$")


def probe_evidence(detail: str, t: Translator) -> str:
    """One line of active-probe evidence, in the report's language.

    Without this the four sentences the probes can put in front of a reader stay
    English inside a Spanish audit -- and they survive into every report that
    records them, so a reanalysis would carry the leak forward years later.
    """
    leaked = _LEAKED_BYTES.match(detail)
    if leaked is not None:
        return t("find.heartbleed.evidence", count=leaked.group(1))
    key = _PROBE_EVIDENCE_KEYS.get(detail)
    return t(key) if key is not None else detail


def active_match(identifier: str, evidence: Sequence[str], t: Translator) -> VulnerabilityMatch:
    """One active-probe verdict, worded from the catalogue in ``t``'s language.

    The prose belongs to the tool, not to the probe, so it is built here from the
    identifier, and the evidence -- what the handshake actually showed -- is put
    into the same language. Only a detail this build does not recognise travels
    verbatim, which is what keeps a probe from elsewhere readable at all.
    """
    prefix, severity, references = ACTIVE_PROBE_VULNERABILITIES[identifier]
    return VulnerabilityMatch(
        id=identifier,
        name=t(f"{prefix}.name"),
        severity=severity,
        description=t(f"{prefix}.desc"),
        references=list(references),
        evidence=[probe_evidence(detail, t) for detail in evidence],
    )


def _legacy_versions(result: TargetResult) -> List[Tuple[ProtocolVersionSpec, List[int]]]:
    """``(version, accepted suite codes)`` for every version below TLS 1.3 the server
    accepted, best first."""
    by_version: List[Tuple[ProtocolVersionSpec, List[int]]] = []
    for spec in PROTOCOL_VERSIONS:
        if spec.is_tls13:
            continue
        suites = [
            int(suite.id, 16) for suite in result.cipher_suites
            if suite.id and spec.id in suite.protocols
        ]
        if suites:
            by_version.append((spec, suites))
    return by_version


def _run_active_probes(journal: netio.Journal, result: TargetResult, timeout: float) -> None:
    """Send the active (crafted, potentially disruptive) probes at a reachable address.

    Each one runs through :func:`_measure`, inside the address's journal, like every other
    probe: a connection cut by a rate limit or a ban is retried and, when the server has
    stopped answering, the probe is recorded as not measured (``active:<probe>``) -- the
    scan is then incomplete, never "not vulnerable". What they confirm is kept in
    ``result.active_observations``; the judgement words it in the report's language.
    """
    address, port, sni = result.ip or "", result.target.port, result.target.effective_sni
    found = result.active_observations

    def measure(label: str, call: Callable[[], T]) -> Optional[T]:
        # A probe whose measurement was lost (the address's time ran out, the scan was
        # cancelled, the server stopped answering) confirms nothing: what it read is
        # dropped, never taken for a vulnerability (R3-B-02).
        value, lost = _measure_or_lost(journal, label, call, None)
        return None if lost else value

    # Each probe speaks a version and suites the server was seen to accept, best version
    # first: Heartbleed and CCS injection live in OpenSSL 1.0.1, which is as often behind
    # a TLS 1.0-only or CBC-only configuration as anything, and a hello it refuses
    # proves nothing about it.
    versions = [(spec.code, suites) for spec, suites in _legacy_versions(result)]
    shown = result.certificate is not None and result.certificate.leaf is not None

    def untested(label: str, outcome: Any) -> None:
        # A probe whose hello the server refused asked nothing: "not vulnerable" would be
        # a guess, so the probe is not measured, with its reason -- the scan is incomplete
        # and every profile that forbids what it looks for is not assessed (R5 cross).
        if outcome is not None and not outcome.tested and shown:
            journal.lost(label)
            journal.details.setdefault(label, outcome.detail)

    for version, suites in versions:
        heartbleed = measure(
            "active:heartbleed",
            functools.partial(check_heartbleed, address, port, sni, timeout, version, suites),
        )
        if heartbleed is not None and heartbleed.vulnerable:
            found["HEARTBLEED"] = [heartbleed.detail]
            break
        untested("active:heartbleed", heartbleed)
    for version, suites in versions:
        ccs = measure(
            "active:ccs_injection",
            functools.partial(check_ccs_injection, address, port, sni, timeout, version, suites),
        )
        if ccs is not None and ccs.vulnerable:
            found["CCS-INJECTION"] = [ccs.detail]
            break
        untested("active:ccs_injection", ccs)
    # ROBOT in every version that takes static RSA: the oracle lives in the server's RSA
    # decryption, which a version's own record layer can still expose differently.
    for version, suites in versions:
        rsa = [code for code in suites if cipher_suite_name(code).startswith("TLS_RSA_WITH_")]
        if not rsa:
            continue
        robot = measure(
            "active:robot",
            functools.partial(check_robot, address, port, sni, timeout, version, rsa),
        )
        if robot is not None and robot.vulnerable:
            found["ROBOT"] = [robot.detail]
            break
        untested("active:robot", robot)
    if not versions:
        return  # TLS 1.3 has no renegotiation
    reneg = measure(
        "active:renegotiation",
        functools.partial(
            probe_client_renegotiation, address, port, sni, timeout, versions=versions
        ),
    )
    if reneg is not None and not reneg.tested and shown:
        # The first handshake never completed, so nothing was asked: not measured, said so.
        # (A server that never showed its certificate completes no handshake at all: that
        # is its answer, already judged, as for the HTTP layer.)
        journal.lost("active:renegotiation")
        journal.details["active:renegotiation"] = reneg.detail
    elif reneg is not None and reneg.accepted and not reneg.secure:
        found["INSECURE-RENEGOTIATION"] = [reneg.detail]
    elif reneg is not None and reneg.accepted:
        found["CLIENT-RENEGOTIATION"] = [reneg.detail]


def _word_active_observations(result: TargetResult, t: Translator) -> None:
    """The vulnerabilities the active probes confirmed during the scan, in ``t``'s language."""
    for identifier, evidence in result.active_observations.items():
        result.vulnerabilities.append(active_match(identifier, evidence, t))


_VERSION_NAMES = {version.id: version.name for version in PROTOCOL_VERSIONS}


def describe_unmeasured(label: str, t: Translator) -> str:
    """One id of ``TargetResult.unmeasured`` in the report's language."""
    kind, _, detail = label.partition(":")
    if kind in ("protocol", "ciphers") and detail:
        return t(f"unmeasured.{kind}", version=_VERSION_NAMES.get(detail, detail))
    key = f"unmeasured.{kind}.{detail}" if detail else f"unmeasured.{kind}"
    return t(key) if key in MESSAGES else label


def _mark_incomplete(result: TargetResult, t: Translator) -> None:
    """What an incomplete scan does to a judged result (decision: never better than
    unknown). The finding names what is missing; the verdict cannot say "secure" or
    "acceptable" about a server only partly seen -- the worst of what WAS seen still
    stands, so a server already weak or insecure keeps that verdict."""
    items = []
    for label in result.unmeasured:
        text = sentence_start(describe_unmeasured(label, t))
        detail = result.unmeasured_detail.get(label)
        # The probes' reasons are English by design; the finding is in the report's language.
        items.append(f"{text} ({probe_error_text(detail, t)})" if detail else text)
    result.findings.insert(
        0,
        Finding(
            id="SCAN-INCOMPLETE",
            severity=Severity.HIGH,
            title=t("find.scan_incomplete.title"),
            description=t("find.scan_incomplete.desc"),
            remediation=t("find.scan_incomplete.rem"),
            items=items,
        ),
    )
    if result.verdict in (Verdict.SECURE, Verdict.ACCEPTABLE):
        result.verdict = Verdict.UNKNOWN
        # SCAN-INCOMPLETE is the reason now; "kept at acceptable" would no longer be true.
        result.findings = [f for f in result.findings if f.id != "ALGORITHM-ACCEPTABLE"]


def judge(
    results: Sequence[TargetResult],
    policy: Policy,
    profiles: Sequence[Profile] = (),
    plugins: Sequence[Plugin] = (),
    translator: Optional[Translator] = None,
    language: str = DEFAULT_LANGUAGE,
    probe: Optional[Callable[[TargetResult], None]] = None,
) -> ScanSummary:
    """Turn observations into judgements, and summarise them.

    Everything after the wire: the vulnerabilities the policy matches, the
    assessment (score, grade, verdict, findings, recommendations), the
    conformance profiles, the plugins, the fleet checks and the ordering. It
    reads only what the results already carry, which is why a reanalysis of a
    saved report can go through this very function -- the same policy applied by
    the same code, so a report judged from a file and a report judged from a
    socket differ in their evidence and in nothing else.

    ``probe`` is the hook for the judgements that are NOT a function of what is
    already in the result: the active, crafted probes, which need the server. A
    reanalysis passes nothing there and declares what it therefore cannot say.
    """
    translator = translator if translator is not None else Translator(language, MESSAGES)
    for result in results:
        if result.ok:
            # Vulnerabilities first: they read only what was offered, and the
            # assessment's suggested configuration names the ones a line would
            # leave open.
            result.vulnerabilities = evaluate(result, policy.vulnerabilities(), translator)
            # The active probes before the grade: a confirmed Heartbleed is an F, and
            # a grade computed before anyone looked would say A.
            if probe is not None:
                probe(result)
            assess(result, policy, now=observed_at(result), language=language)
            if result.incomplete:
                _mark_incomplete(result, translator)
            result.compliance = [
                evaluate_profile(result, profile, translator) for profile in profiles
            ]

    run_plugins(results, plugins, translator)
    _run_fleet_checks(results, policy, plugins, translator)
    _order_by_severity(results)
    return summarise(results)


def scan(
    targets: Sequence[Target],
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = 1,
    profiles: Sequence[Profile] = (),
    plugins: Sequence[Plugin] = (),
    active: bool = False,
    trust_store: Optional[TrustStore] = None,
    command_line: str = "",
    progress: Optional[Callable[[], None]] = None,
    language: str = DEFAULT_LANGUAGE,
    retries: int = 1,
    address_family: int = socket.AF_UNSPEC,
    config: Optional[Path] = None,
    dns_servers: Optional[Sequence[str]] = None,
    refuse_internal: bool = False,
    on_finish: Optional[Callable[[List[TargetResult]], None]] = None,
    cancel: Optional[threading.Event] = None,
) -> ScanReport:
    """Scan every target and assemble the full report.

    ``progress``, when given, is called once for each target that finishes -- in
    both the serial and the concurrent path -- so a caller such as the web front
    end can report how far along a long scan is. The default of ``None`` leaves
    the command-line path unchanged.

    ``language`` selects the language of the finding and vulnerability prose the
    result carries: it loads the matching policy-data overlay (translated
    vulnerability text and strength labels) and builds the code-generated
    findings in that language, so every renderer -- machine formats included --
    emits translated values while keys and enum codes stay English. The default
    English keeps every existing caller byte-identical.

    ``config`` loads the grading policy from a custom ``algorithms.json`` instead of the
    bundled one. ``dns_servers`` overrides the resolver every DNS lookup uses (CAA, DANE,
    DNSSEC) instead of the system one; it is restored afterwards so it never leaks past this
    scan.

    ``refuse_internal`` is the web front end's ``BLOCK_PRIVATE``: every host the scan
    contacts -- the target's addresses, and the OCSP, CRL and AIA URLs and DNS delegations
    the server's answers name -- is refused when it is private or reserved (see
    :mod:`~web_crypto_checker.egress`). ``on_finish``, when given, receives each target's
    results as it finishes, observations only (they are judged at the end), so a caller can
    say which endpoints answered while the scan is still running.

    ``cancel``, when set (the web front end's job deadline, or its owner), stops the
    scan: no new connection is opened, the targets not yet started are reported as
    not scanned, and what a running probe could not finish is reported as not
    measured -- never as "not offered".
    """
    policy = Policy.load(path=config, language=language)
    translator = Translator(language, MESSAGES)
    started_at = _now_iso()
    started = time.monotonic()

    def _confine() -> None:
        # All three are per thread: set on this one and on every worker of the pool.
        dns.configure_resolvers(dns_servers)
        egress.restrict(refuse_internal)
        netio.set_cancel(cancel)

    def _finished(group: List[TargetResult]) -> None:
        if on_finish is not None:
            on_finish(group)
        if progress is not None:
            progress()

    def _scan_once(target: Target) -> List[TargetResult]:
        _confine()
        if cancel is not None and cancel.is_set():
            return [
                TargetResult(
                    target=target,
                    status=ScanStatus.ERROR,
                    error=SCAN_CANCELLED,
                    scanned_at=_now_iso(),
                )
            ]
        # Retry a target only while every address of it failed: a partial success
        # (one address up, another down) is a real finding, not a transient error.
        group = scan_target(target, timeout, trust_store, active, address_family)
        attempts = 1
        while attempts < retries and not any(result.ok for result in group):
            group = scan_target(target, timeout, trust_store, active, address_family)
            attempts += 1
        return group

    results: List[TargetResult] = []
    _confine()
    try:
        if concurrency > 1 and len(targets) > 1:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                for group in pool.map(_scan_once, targets):
                    results.extend(group)
                    _finished(group)
        else:
            for target in targets:
                group = _scan_once(target)
                results.extend(group)
                _finished(group)

        summary = judge(
            results,
            policy,
            profiles=profiles,
            plugins=plugins,
            translator=translator,
            language=language,
            probe=(
                (lambda result: _word_active_observations(result, translator))
                if active
                else None
            ),
        )
    finally:
        # Restore the system resolver so a ``--dns-server`` override never outlives the scan,
        # and lift the restriction from the thread that ran it.
        dns.configure_resolvers(None)
        egress.restrict(False)
        netio.set_cancel(None)

    duration_ms = int((time.monotonic() - started) * 1000)
    return ScanReport(
        tool=PRODUCT_NAME,
        version=__version__,
        started_at=started_at,
        finished_at=_now_iso(),
        duration_ms=duration_ms,
        policy=policy.report_metadata(),
        command_line=command_line,
        active_probes=active,
        trust_validation=trust_validation(trust_store),
        results=results,
        summary=summary,
        requested_profiles=[(profile.id, profile.name) for profile in profiles],
    )


NO_TRUSTED_ROOTS = "the trust store has no usable root"
NOTHING_ACCEPTED = "the server refused every hello this scanner offers"


def trust_validation(store: Optional[TrustStore]) -> str:
    """What the report says about how chains were validated (see ScanReport)."""
    if store is None:
        return "off"
    if not store:
        return "empty"
    return "system" if getattr(store, "public", False) else "bundle"


def _run_fleet_checks(
    results: Sequence[TargetResult],
    policy: Any,
    plugins: Sequence[Any],
    t: Optional[Translator] = None,
) -> None:
    """Run the checks that need more than one server, once the scan is done.

    Some problems are not a property of a server: a certificate is only
    "shared" relative to another one, so this cannot be found while a single
    target is scanned, however the per-server interface is shaped. ``t`` is the
    report's translator (English when absent), carried by the views so a built-in
    check's evidence reads in the report's language.
    """
    from .plugins import FleetView, ScannedServer, ServerView, english
    from .plugins.runner import run_fleet

    if not any(getattr(plugin, "kind", "") == "fleet" for plugin in plugins):
        return

    translator = t if t is not None else english()
    # A list per address, not one result: an inventory can name the same server
    # twice, and dropping the finding for all but the last would be a silent loss.
    # Only the results that were scanned: a fleet finding is about what a server
    # presented, so an address of the same target that could not be reached carries
    # nothing of it (and would count it twice in the summary).
    by_target: Dict[str, List[TargetResult]] = {}
    for result in results:
        if result.ok:
            by_target.setdefault(str(result.target), []).append(result)
    fleet = FleetView(
        policy=policy,
        t=translator,
        servers=[
            ScannedServer(
                target=str(result.target),
                label=result.target.label or "",
                view=(
                    ServerView.from_result(result, translator)
                    if result.ok
                    else ServerView(t=translator)
                ),
            )
            for result in results
        ],
    )

    for target, findings in run_fleet(plugins, fleet).items():
        # Only the addresses that answered: a fleet finding is about what a server
        # presented, and an address that never answered presented nothing (C-09).
        for result in (r for r in by_target.get(target, ()) if r.ok):
            # Inserted at the front: a shared key changes how everything below
            # it should be read.
            for finding in reversed(findings):
                result.findings.insert(0, finding)
