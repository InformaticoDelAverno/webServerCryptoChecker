"""Data structures shared by the scanner, the analyser and the reporters.

Everything here is a plain dataclass so a scan result can be turned into JSON
with :func:`to_jsonable` without custom serialisation logic scattered around the
code base. The shapes are specific to the subject: TLS and the web.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union, get_args, get_origin, get_type_hints

from .i18n import TranslatableError

#: The field metadata key of what a scan keeps in memory and a saved report does not
#: carry (see :func:`to_jsonable`).
TRANSIENT = "transient"
#: The field metadata key of an instant kept as Unix time: a saved report may only hold
#: one a date can be made of (years 1 to 9999), or every reader that prints it as a
#: date fails on it (see :func:`from_jsonable`).
UNIX_TIME = "unix_time"
_UNIX_TIME_RANGE = (-62135596800, 253402300799)

# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #


class Category(str, Enum):
    """Security classification of a single algorithm, version or property."""

    RECOMMENDED = "recommended"
    ACCEPTABLE = "acceptable"
    WEAK = "weak"
    INSECURE = "insecure"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"

    @property
    def is_scored(self) -> bool:
        """Whether the category contributes to the numeric score."""
        return self in _SCORED_CATEGORIES


_SCORED_CATEGORIES = frozenset(
    {Category.RECOMMENDED, Category.ACCEPTABLE, Category.WEAK, Category.INSECURE}
)

#: Ordering from best to worst, used to compute "the worst thing on offer".
CATEGORY_ORDER: List[Category] = [
    Category.RECOMMENDED,
    Category.ACCEPTABLE,
    Category.WEAK,
    Category.INSECURE,
]


class Severity(str, Enum):
    """Severity of a finding."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: List[Severity] = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


class Verdict(str, Enum):
    """Overall judgement for a scanned server."""

    SECURE = "secure"
    ACCEPTABLE = "acceptable"
    WEAK = "weak"
    INSECURE = "insecure"

    UNKNOWN = "unknown"
    """Reached the server, but the policy could not classify anything it offers.

    Never guess in this case: an unjudgeable server must not be reported as
    either safe or broken.
    """

    ERROR = "error"


class PostQuantumStatus(str, Enum):
    """Post-quantum readiness of the key-exchange offer.

    Determined from the key-exchange groups a server accepts: a hybrid group
    such as ``X25519MLKEM768`` is what makes a TLS 1.3 handshake quantum-safe.
    """

    ENFORCED = "enforced"
    """Every key-exchange group offered is a post-quantum hybrid."""

    READY = "ready"
    """At least one post-quantum hybrid group is offered."""

    NOT_READY = "not-ready"
    """No post-quantum key exchange is offered."""

    UNKNOWN = "unknown"
    """The key-exchange offer could not be retrieved."""


class TlsCompressionStatus(str, Enum):
    """Whether TLS-level compression is enabled.

    The safe answer is simply "off": TLS compression is the CRIME
    side channel, and every current recommendation is to disable it.
    """

    DISABLED = "disabled"
    """No TLS compression method other than null was negotiated."""
    ENABLED = "enabled"
    """The server agreed to compress, exposing the CRIME side channel."""
    UNKNOWN = "unknown"


class ScanStatus(str, Enum):
    """Outcome of the network part of the scan."""

    OK = "ok"
    ERROR = "error"


class ComplianceStatus(str, Enum):
    """Outcome of evaluating a server against one conformance profile."""

    PASS = "pass"
    FAIL = "fail"
    NOT_ASSESSED = "not-assessed"
    """The profile needs data this scan did not collect."""


class TrustStatus(str, Enum):
    """Whether the presented certificate chain builds to a trusted root."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    """A chain was built, but not to any root in the trust store."""
    SELF_SIGNED = "self-signed"
    EXPIRED = "expired"
    """The chain reaches a trusted root, but a certificate in that path has expired."""
    NOT_YET_VALID = "not-yet-valid"
    """The chain reaches a trusted root, but a certificate in that path is not yet valid."""
    HOSTNAME_MISMATCH = "hostname-mismatch"
    INCOMPLETE = "incomplete"
    """The server did not send enough of the chain to build a path."""
    NOT_CHECKED = "not-checked"
    UNKNOWN = "unknown"


#: Algorithm classes, in report order (TLS has six). ``certificate`` and
#: ``compression``
#: are presented as classes but observed as structured objects rather than as a
#: list of offered names.
_CLASS_LABELS = {
    "protocol": "Protocol versions",
    "cipher": "Cipher suites",
    "group": "Key-exchange groups",
    "signature": "Signature algorithms",
    "certificate": "Certificate",
    "compression": "Compression",
}

ALGORITHM_CLASSES: List[str] = list(_CLASS_LABELS)


def grade_sort_key(grade: str) -> Tuple[str, int]:
    """Best first, by letter and then by modifier: A+ before A before A- before B.
    Sorting grades as text puts "A" before "A+", which reads as the wrong way round."""
    letter, modifier = grade[:1], grade[1:]
    return letter, {"+": 0, "": 1, "-": 2}.get(modifier, 3)


def class_label(algorithm_class: str) -> str:
    """The human-readable label for one of :data:`ALGORITHM_CLASSES`."""
    return _CLASS_LABELS[algorithm_class]


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #


def is_ip_literal(host: str) -> bool:
    """Whether ``host`` is a numeric IPv4 or IPv6 address rather than a name.

    It matters because SNI carries a host *name*: RFC 6066 forbids sending a
    literal address in the server_name extension, so the default SNI for a bare
    IP target is no SNI at all.
    """
    import ipaddress

    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class Target:
    """A server endpoint to scan: one host, one port."""

    host: str
    port: int = 443
    scheme: str = "https"
    sni: Optional[str] = None
    """The server name to send. ``None`` means "derive it": the host when it is
    a name, and nothing when it is a bare IP address."""
    path: str = "/"
    """The request path used by the HTTP-layer checks."""
    label: Optional[str] = None
    source: Optional[str] = None
    """Where the target came from, e.g. a file name and line number."""
    spec: Optional[str] = None
    """For a target that could not be understood (and was not scanned), the text as it was
    written -- shown as it is, never as an endpoint it does not name (R7-W-05)."""

    def __str__(self) -> str:
        if self.spec is not None:
            return self.spec
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def display_name(self) -> str:
        return self.label or str(self)

    @property
    def effective_sni(self) -> str:
        """The server name actually sent, after applying the default rule.

        An explicit ``sni`` wins. Otherwise a host name is sent as-is and a bare
        IP literal is sent as no SNI at all.
        """
        if self.sni is not None:
            return self.sni
        if is_ip_literal(self.host):
            return ""
        return self.host


# --------------------------------------------------------------------------- #
# What the TLS handshake reveals
# --------------------------------------------------------------------------- #


@dataclass
class ProtocolSupport:
    """Whether the server accepts one protocol version."""

    name: str
    """Human-readable, e.g. ``TLS 1.2``."""
    id: str
    """Stable identifier used by the policy, e.g. ``tls1_2``."""
    supported: bool = False
    error: Optional[str] = None
    """Why support could not be determined, when it could not."""


@dataclass
class CipherSuite:
    """A cipher suite the server accepts."""

    name: str
    """IANA or OpenSSL name, e.g. ``TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256``."""
    id: str = ""
    """Wire identifier as hex, e.g. ``0xC02F``."""
    protocols: List[str] = field(default_factory=list)
    """The protocol version ids under which the suite was accepted."""

    @property
    def has_forward_secrecy(self) -> bool:
        """Whether the key exchange gives forward secrecy.

        Read from the suite name: ECDHE/DHE do, static RSA and static DH do not.
        TLS 1.3 suites do not name their key exchange (it is negotiated
        separately) and are always forward secret.
        """
        upper = self.name.upper()
        if "TLS_AES_" in upper or "TLS_CHACHA20" in upper:
            return True
        # "DHE" catches both ECDHE and DHE, in the IANA (TLS_ECDHE_/TLS_DHE_)
        # and OpenSSL (ECDHE-/DHE-) spellings; "EDH" is OpenSSL's old name for
        # DHE. Static RSA, DH and ECDH suites match none of these.
        return "DHE" in upper or "EDH" in upper


@dataclass
class KeyExchangeGroup:
    """A key-exchange group (named curve or finite-field group) the server accepts."""

    name: str
    """e.g. ``x25519``, ``secp256r1``, ``ffdhe2048``, ``X25519MLKEM768``."""
    id: Optional[int] = None
    """The IANA NamedGroup code point, when known."""
    bits: Optional[int] = None
    """Approximate security strength in bits, for the strength calculation."""
    protocols: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Certificates
# --------------------------------------------------------------------------- #


@dataclass
class RevocationStatus:
    """Result of checking whether the leaf certificate has been revoked."""

    checked: bool = False
    ocsp: str = ""
    """``good``, ``revoked``, ``unknown``, ``stapled`` or empty when not asked."""
    crl: str = ""
    error: Optional[str] = None


#: Every revocation reason a CRL can be scoped to (RFC 5280 4.2.1.13 ReasonFlags, bits 1
#: to 8: keyCompromise to aACompromise), as a bit mask: what a set of CRLs must cover
#: before "not on them" means "not revoked" (6.3.3 j).
ALL_REASONS = 0x1FE


@dataclass
class CrlPoint:
    """One CRL distribution point of a certificate (RFC 5280 4.2.1.13): its URLs are
    alternatives for the same list; ``reasons`` limits the revocation reasons that list
    covers (a bit mask of :data:`ALL_REASONS`, all of them when the point names none)."""

    urls: List[str] = field(default_factory=list)
    reasons: int = ALL_REASONS
    crl_issuer: bool = False
    """Whether the point names a cRLIssuer: the list is an indirect CRL, signed by
    someone else than the certificate's issuer."""


@dataclass
class IntermediateRevocation:
    """An intermediate whose revocation was asked and not settled (R5-A-03): neither
    its responder nor its lists said "good" or "revoked"."""

    subject: str = ""
    ocsp: str = ""
    crl: str = ""
    error: Optional[str] = None


@dataclass
class CertificateInfo:
    """Fields extracted from one X.509 certificate in the chain."""

    subject: str = ""
    issuer: str = ""
    serial: str = ""
    sans: List[str] = field(default_factory=list)
    has_san: bool = False
    """Whether a subjectAltName extension is present at all -- even one that carries no
    ``dNSName``. RFC 6125 6.4.4: once a SAN is present the subject CN must be ignored for
    hostname matching, so this distinguishes "no SAN" (CN fallback allowed) from "a SAN with
    no dNSName" (no match)."""
    ip_sans: List[str] = field(default_factory=list)
    """The ``iPAddress`` entries of the SAN, as text. An IP target is matched against
    these and only these (RFC 9525 6.2; never against a dNSName that spells an IP)."""
    key_type: str = ""
    """``RSA``, ``EC``, ``Ed25519``, ``Ed448``, ``DSA``, or the dotted OID of a key type
    this tool does not recognise."""
    key_bits: Optional[int] = None
    curve: str = ""
    """The named curve for an EC key, e.g. ``P-256``."""
    roca_vulnerable: bool = False
    """Whether an RSA key bears the ROCA fingerprint (CVE-2017-15361): its private key is
    recoverable by a Coppersmith attack, so the certificate is effectively compromised."""
    rsa_exponent: Optional[int] = None
    """The public exponent of an RSA key (``None`` for any other key)."""
    signature_algorithm: str = ""
    not_before: Optional[int] = field(default=None, metadata={UNIX_TIME: True})
    """Validity start, as Unix time."""
    not_after: Optional[int] = field(default=None, metadata={UNIX_TIME: True})
    """Validity end, as Unix time."""
    is_self_signed: bool = False
    is_ca: bool = False
    path_length: Optional[int] = None
    """BasicConstraints pathLenConstraint: how many CA certificates may follow this one
    in a path (RFC 5280 4.2.1.9). ``None`` when the constraint is absent."""
    key_cert_sign: Optional[bool] = None
    """Whether KeyUsage asserts keyCertSign -- required of a CA that signs certificates
    when the extension is present. ``None`` when there is no KeyUsage extension."""
    key_usages: Optional[List[str]] = None
    """The KeyUsage bits asserted (``digitalSignature``, ``keyEncipherment``,
    ``keyAgreement``, ``keyCertSign``...), or ``None`` when the extension is absent --
    which RFC 5280 reads as unrestricted."""
    extended_key_usages: List[str] = field(default_factory=list)
    """ExtendedKeyUsage purposes, by name where known (``serverAuth``, ``clientAuth``,
    ``anyExtendedKeyUsage``...) and dotted OID otherwise. Empty when the extension is
    absent -- which RFC 5280 reads as unrestricted."""
    unhandled_critical: List[str] = field(default_factory=list)
    """OIDs of extensions marked critical that this tool does not recognise. RFC 5280 4.2: a
    certificate carrying a critical extension the validator cannot process must be rejected, so
    any entry here forces the certification path to UNTRUSTED."""
    fingerprint_sha256: str = ""
    sct_count: int = 0
    """Embedded signed certificate timestamps (Certificate Transparency)."""
    verified_scts: int = 0
    """How many of those SCTs cryptographically verify against a known CT log."""
    sct_logs: List[str] = field(default_factory=list)
    """The distinct CT logs whose signature over an embedded SCT verified."""
    ocsp_must_staple: bool = False
    ocsp_url: str = ""
    """The OCSP responder URL from the Authority Information Access extension."""
    ca_issuers_url: str = ""
    """The caIssuers URL from the Authority Information Access extension: where the
    issuer's certificate can be fetched to complete a chain the server left short."""
    crl_urls: List[str] = field(default_factory=list)
    """CRL distribution point URLs, where a revocation list can be fetched."""
    crl_points: List[CrlPoint] = field(default_factory=list)
    """The distribution points themselves: the URLs of each, and the reasons its list
    covers. ``crl_urls`` is every URL of them, in order."""
    ocsp_urls: List[str] = field(default_factory=list)
    """Every OCSP responder URL, in the certificate's order (``ocsp_url`` is the first)."""
    unreadable_extensions: List[str] = field(default_factory=list)
    """Extensions (by OID) this tool could not read: the certificate was read in part, and
    each counts as a critical extension not processed (R4-01)."""
    ca_issuers_urls: List[str] = field(default_factory=list)
    """Every caIssuers URL, in the certificate's order (``ca_issuers_url`` is the first)."""

    def is_expired(self, now: float) -> bool:
        return self.not_after is not None and self.not_after < now

    def is_not_yet_valid(self, now: float) -> bool:
        return self.not_before is not None and self.not_before > now

    def days_until_expiry(self, now: float) -> Optional[int]:
        if self.not_after is None:
            return None
        return int((self.not_after - now) // 86400)


@dataclass
class CertificateChain:
    """The certificate chain the server presented, and what was made of it."""

    certificates: List[CertificateInfo] = field(default_factory=list)
    trust: TrustStatus = TrustStatus.UNKNOWN
    hostname_matches: Optional[bool] = None
    """Whether the leaf's names cover the target host; ``None`` when not checked."""
    complete: Optional[bool] = None
    """Whether the chain builds to a trusted root; ``None`` when not checked."""
    signatures_valid: Optional[bool] = None
    """Whether every presented link's signature verifies (each cert signed by the
    next, a self-signed one by itself). ``None`` when not checkable -- an
    algorithm not handled, or no issuer present without a trust store."""
    signature_note: str = ""
    revocation: Optional[RevocationStatus] = None
    stapled_ocsp: str = ""
    """The authenticated status of an OCSP response the server stapled to its certificate:
    ``good``/``revoked``/``unknown`` when the staple verifies, ``invalid`` when one was
    stapled but is not authentic or is stale, empty when none was stapled."""
    aia_completed: bool = False
    """Whether a missing intermediate had to be fetched via the AIA caIssuers URL to
    build the chain: the server presented an incomplete chain (RFC 5280 4.2.2.1)."""
    revocation_unknown_intermediates: List[IntermediateRevocation] = field(
        default_factory=list)
    """Intermediates whose revocation was asked (``--active``) and not settled: a list
    that is stale or not authentic, a responder that said "unknown" (R5-A-03)."""
    revoked_intermediates: List[str] = field(default_factory=list)
    """The subjects of presented intermediates their issuer's OCSP or CRL says are
    revoked (asked with ``--active``, like the leaf's)."""
    in_order: Optional[bool] = None
    """Whether the presented certificates form the path in the order sent with nothing
    extra (RFC 5246 7.4.2). RFC 8446 4.4.2 asks a client to tolerate either, so it is
    a remark, never a reason to distrust the path. ``None`` when not judged."""
    public_trust: Optional[bool] = None
    """Whether trust was evaluated against the system's public CA store (where
    Certificate Transparency is enforced by browsers), rather than a bundle of the
    operator's own. ``None`` when no store was used."""
    error: Optional[str] = None
    unparseable: bool = False
    """The server presented certificates, but they could not be read (malformed,
    larger than the scanner reads, or too many): no client can validate them, so the
    certificate is judged invalid, never left out of the grade."""

    @property
    def leaf(self) -> Optional[CertificateInfo]:
        """The end-entity certificate, which the server sends first."""
        return self.certificates[0] if self.certificates else None


# --------------------------------------------------------------------------- #
# TLS features and the HTTP layer
# --------------------------------------------------------------------------- #


@dataclass
class TlsFeatures:
    """Handshake-level properties that are not algorithm choices.

    Each is ``None`` when the scan did not establish it, so "off" and "not
    measured" stay distinct -- reporting the second as the first is exactly the
    silent false negative this tool is built to avoid.
    """

    secure_renegotiation: Optional[bool] = None
    session_resumption_id: Optional[bool] = None
    session_resumption_ticket: Optional[bool] = None
    ocsp_stapling: Optional[bool] = None
    extended_master_secret: Optional[bool] = None
    encrypt_then_mac: Optional[bool] = None
    """Whether the 1.2 server hardens its CBC suites with Encrypt-then-MAC (RFC 7366).
    ``False`` means its CBC records use MAC-then-encrypt, the Lucky13 padding-oracle target;
    ``None`` when no CBC suite was negotiated (AEAD-only or not 1.2), so it does not apply."""
    fallback_scsv: Optional[bool] = None
    sha1_signature_fallback: Optional[bool] = None
    """Whether the 1.2 server, offered only the SHA-1 signature schemes, still signs its key
    exchange with SHA-1 (SLOTH). Measured only when it does not already prefer SHA-1 over a
    modern list (that is SIGNATURE-INSECURE); ``None`` when not measured or not applicable."""
    enforces_cipher_preference: Optional[bool] = None
    """Whether the 1.2 server imposes its own cipher order (True) or takes the client's
    (False). ``False`` lets an attacker-steered client pull the connection to the weakest
    suite both sides share. ``None`` when not measured (not 1.2, or one suite only)."""
    downgrade_sentinel: Optional[bool] = None
    """A TLS 1.3-capable server writes the RFC 8446 4.1.3 sentinel into
    ServerHello.random when it negotiates TLS 1.2, so a 1.3 client detects a
    forced downgrade. ``False`` means a downgrade to 1.2 would be invisible."""
    dh_prime_bits: Optional[int] = None
    """The bit length of the finite-field DH prime a DHE cipher uses. ``None`` when
    the server negotiates no DHE suite; below 2048 is insecure (SP 800-131A; Logjam,
    CVE-2015-4000, below 1024)."""
    dhe_key_reused: Optional[bool] = None
    """Whether two TLS 1.2 DHE handshakes got the same server public value dh_Ys: the DH
    secret is reused across connections, the precondition of the Raccoon attack. ``None``
    when the server negotiates no DHE suite or the comparison could not be made."""
    grease_tolerant: Optional[bool] = None
    """Whether the server ignores GREASE values (RFC 8701) as it must. ``False`` means a
    greased hello was rejected -- an intolerant server that may break as TLS evolves."""
    heartbeat: Optional[bool] = None
    """The heartbeat extension is advertised: the Heartbleed attack surface."""
    early_data: Optional[bool] = None
    """The TLS 1.3 server offers 0-RTT early data (a NewSessionTicket early_data
    extension). Early data is replayable, so it is a posture worth surfacing."""
    alpn: List[str] = field(default_factory=list)
    """Application protocols the server is willing to speak, e.g. ``h2``, ``h3``."""


@dataclass
class CookieInfo:
    """The security-relevant flags on one Set-Cookie header."""

    name: str
    secure: bool = False
    http_only: bool = False
    same_site: str = ""
    path: str = ""
    domain: str = ""


@dataclass
class MixedContent:
    """Insecure ``http://`` subresources an HTTPS page pulls in (RFC-agnostic; the browser
    security model). ``active`` resources (scripts, stylesheets, iframes, framed objects,
    form targets) are *blocked* by browsers and let an on-path attacker run code; ``passive``
    ones (images, media) are downgrade-warned and can be watched or swapped."""

    active: List[str] = field(default_factory=list)
    passive: List[str] = field(default_factory=list)

    def any(self) -> bool:
        return bool(self.active or self.passive)


@dataclass
class HttpSecurity:
    """What the HTTP layer reveals once the TLS session is up."""

    reached: bool = False
    cleartext: bool = False
    """The response came over plain, unencrypted HTTP -- there was no TLS at all."""
    status_code: Optional[int] = None
    redirects_to_https: Optional[bool] = None
    cleartext_redirect: Optional[bool] = None
    """Whether the cleartext HTTP port (80) redirects to HTTPS. ``False`` means it serves
    cleartext without upgrading; ``None`` when it was not probed or is not serving HTTP."""
    hsts: Optional[str] = None
    """The raw Strict-Transport-Security header value, or ``None`` when absent."""
    hsts_max_age: Optional[int] = None
    hsts_preload: bool = False
    hsts_include_subdomains: bool = False
    """Whether HSTS covers subdomains; without it they are not protected and the
    policy is ineligible for the preload list."""
    headers: Dict[str, str] = field(default_factory=dict)
    """Security-relevant response headers, lower-cased."""
    missing_headers: List[str] = field(default_factory=list)
    cookies: List[CookieInfo] = field(default_factory=list)
    server: str = ""
    """The Server header. Often hidden or faked, so it is a hint, never a verdict."""
    alt_svc: Optional[str] = None
    """The raw Alt-Svc header value, or ``None`` when absent."""
    http3_advertised: bool = False
    """Whether Alt-Svc advertises an HTTP/3 (``h3``) endpoint. Advertised, not dialled."""
    mixed_content: Optional[MixedContent] = None
    """Insecure ``http://`` subresources found in the HTTPS page body, or ``None`` when the
    body was not scanned (cleartext, or the layer was not reached)."""
    subresources_without_sri: List[str] = field(default_factory=list)
    """Cross-origin scripts/stylesheets in the body that carry no Subresource Integrity."""
    cors_allow_origin: Optional[str] = None
    """The Access-Control-Allow-Origin the server returned to a probe Origin, or None."""
    cors_allow_credentials: bool = False
    """Whether Access-Control-Allow-Credentials: true accompanied the CORS response."""
    content_encoding: str = ""
    """The response's Content-Encoding when it compresses the body (``gzip``, ``br``,
    ``deflate``...), empty when it does not: HTTP compression over TLS is what BREACH
    (CVE-2013-3587) needs."""
    reflects_input: Optional[bool] = None
    """Whether a compressed page echoed a marker sent in the query string (a second GET):
    the reflection BREACH needs besides the compression. ``None`` when not tried (the page
    is not compressed) or the second request failed."""
    error: Optional[str] = None


@dataclass
class QuicTransportParameters:
    """The QUIC transport parameters a server advertises (RFC 9000 18.2).

    Read from the EncryptedExtensions in the server's Handshake packets -- the
    connection limits it offers, decoded from their variable-length integers.
    """

    max_idle_timeout: Optional[int] = None
    max_udp_payload_size: Optional[int] = None
    initial_max_data: Optional[int] = None
    max_streams_bidi: Optional[int] = None
    max_streams_uni: Optional[int] = None
    active_connection_id_limit: Optional[int] = None
    max_ack_delay: Optional[int] = None
    disable_active_migration: bool = False


@dataclass
class Http3Negotiation:
    """What a QUIC/HTTP-3 handshake settled on, read from the server's packets.

    Beyond mere reachability: the cipher suite and key-share group the server
    chose (from the ServerHello in its Initial) and the transport parameters it
    advertises (from the EncryptedExtensions in its Handshake packets). ``group``
    is ``None`` when the ServerHello carried no key_share; ``transport_parameters``
    is ``None`` when the Handshake could not be completed (e.g. an unsupported
    cipher).
    """

    cipher_suite: str
    group: Optional[str] = None
    transport_parameters: Optional[QuicTransportParameters] = None


@dataclass
class WebSocketInfo:
    """What a WebSocket (wss) opening handshake reveals (RFC 6455).

    The result of one Upgrade request over the audited TLS session: whether the
    endpoint speaks WebSocket, whether it computed Sec-WebSocket-Accept correctly,
    any negotiated subprotocol, and -- when the active foreign-Origin probe runs --
    whether it validates the Origin (an unvalidated one is the cross-site
    WebSocket hijacking, CSWSH, exposure).
    """

    supported: bool = False
    """A 101 Switching Protocols with a correct Sec-WebSocket-Accept."""
    status_code: Optional[int] = None
    accept_valid: Optional[bool] = None
    """Whether Sec-WebSocket-Accept matched the key we sent. None when no 101 came."""
    subprotocol: Optional[str] = None
    """The Sec-WebSocket-Protocol the server selected, if any."""
    origin_checked: bool = False
    """Whether the active foreign-Origin probe ran (it needs ``--active``)."""
    origin_enforced: Optional[bool] = None
    """True if a foreign Origin was refused; False if accepted (CSWSH risk)."""
    error: Optional[str] = None


@dataclass
class SseInfo:
    """What a Server-Sent Events (text/event-stream) endpoint reveals.

    The result of one ``Accept: text/event-stream`` request: whether the endpoint
    streams events, and -- when the active foreign-Origin probe runs -- whether it
    reflects an arbitrary Origin into Access-Control-Allow-Origin, which lets a
    cross-site page read the stream (with credentials, a data-exfiltration path).
    """

    supported: bool = False
    """A response whose Content-Type is text/event-stream."""
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    allow_origin: Optional[str] = None
    """The Access-Control-Allow-Origin the endpoint returned, if any."""
    origin_checked: bool = False
    """Whether the active foreign-Origin probe ran (it needs ``--active``)."""
    cross_origin_open: Optional[bool] = None
    """True if a foreign Origin was reflected into Access-Control-Allow-Origin."""
    error: Optional[str] = None


@dataclass
class Http2Info:
    """What an HTTP/2 (h2) connection negotiates (RFC 9113).

    The result of negotiating the ``h2`` ALPN and reading the server's SETTINGS
    frame: whether h2 is offered and the limits it advertises. A very high or
    absent concurrent-stream limit is what the Rapid Reset attack
    (CVE-2023-44487) amplifies.
    """

    supported: bool = False
    """ALPN negotiated ``h2``."""
    alpn: Optional[str] = None
    """The protocol the server actually selected, whatever it was."""
    max_concurrent_streams: Optional[int] = None
    initial_window_size: Optional[int] = None
    max_frame_size: Optional[int] = None
    header_table_size: Optional[int] = None
    max_header_list_size: Optional[int] = None
    enable_push: Optional[bool] = None
    error: Optional[str] = None


@dataclass
class MutualTls:
    """Whether the server asks clients to authenticate with a certificate (mTLS).

    Read from the handshake: a CertificateRequest in the server's flight means the
    endpoint expects a client certificate. Whether it is *enforced* (required vs
    merely requested) is not distinguished here.
    """

    requested: Optional[bool] = None
    """True if the server sent a CertificateRequest; None when it could not be read."""
    required: Optional[bool] = None
    """True if the server refuses a certificate-less handshake; False if it accepts one;
    None when it merely requested (enforcement undetermined) or did not request at all."""
    error: Optional[str] = None


@dataclass
class GrpcInfo:
    """Whether the endpoint serves gRPC (application/grpc over HTTP/2).

    The result of one gRPC call to a probe method: a response whose content-type is
    application/grpc (or that carries a grpc-status) marks the endpoint as gRPC,
    even when the method itself is unimplemented.
    """

    supported: bool = False
    error: Optional[str] = None


@dataclass
class CaaRecord:
    """One CAA DNS record (RFC 8659): a policy on who may issue for the domain."""

    flags: int
    tag: str
    value: str


@dataclass
class CaaInfo:
    """The CAA records a domain publishes -- which CAs it authorises to issue.

    ``records`` empty with no ``error`` means the domain publishes no CAA at all, so
    any CA may issue. A bare-IP target has no CAA and is not queried.
    """

    records: List[CaaRecord] = field(default_factory=list)
    error: Optional[str] = None
    dnssec_validated: Optional[bool] = None  # records present and DNSSEC-authentic (None: no query)


@dataclass
class HttpsRecord:
    """A DNS HTTPS/SVCB record (RFC 9460, type 65): how a browser discovers a service's
    ALPN, alternative port and -- notably -- its Encrypted Client Hello configuration.

    ``ech`` True means the domain publishes an ECH config, so a client can encrypt the SNI
    and hide which host it is visiting. ``None`` (the whole record) when the domain
    publishes no HTTPS record or the target is a bare IP.
    """

    priority: int = 0
    target: str = ""
    alpn: List[str] = field(default_factory=list)
    port: Optional[int] = None
    ech: bool = False
    dnssec_validated: Optional[bool] = None  # this record is DNSSEC-authentic (None: not judged)


@dataclass
class TlsaRecord:
    """One TLSA DNS record (RFC 6698 2.1): a DANE binding for the endpoint's cert."""

    usage: int
    selector: int
    matching: int
    data: bytes


@dataclass
class DaneInfo:
    """The DANE/TLSA policy at ``_<port>._tcp.<domain>``, and the chain's compliance.

    ``matches`` is True when the presented chain satisfies a TLSA record (any usage,
    selector or matching type -- RFC 6698 2.1), False when a record that can be fully
    evaluated contradicts the chain and none matches (a violation), and None when there
    are no records, or none could be evaluated (unknown fields, or a required PKIX
    check that was not run).
    """

    records: List[TlsaRecord] = field(default_factory=list)
    matches: Optional[bool] = None
    dnssec_validated: Optional[bool] = None
    """Whether the TLSA record is authenticated by DNSSEC to the root key. ``None`` when
    there are no records to validate; ``False`` means the pin is present but unauthenticated
    (spoofable), so a DANE match cannot be trusted; ``True`` means the pin is genuine."""
    error: Optional[str] = None


# --------------------------------------------------------------------------- #
# Assessment
# --------------------------------------------------------------------------- #


@dataclass
class AlgorithmAssessment:
    """One offered algorithm, version or property, classified against the policy."""

    name: str
    category: Category = Category.UNKNOWN
    tags: List[str] = field(default_factory=list)
    notes: str = ""
    score: Optional[int] = None


@dataclass
class ClassAssessment:
    """All entries offered for a single algorithm class."""

    key: str
    label: str
    algorithms: List[AlgorithmAssessment] = field(default_factory=list)
    score: Optional[int] = None
    worst_category: Optional[Category] = None
    preferred: Optional[str] = None
    """The server's first choice, which is what a permissive client negotiates."""

    def by_category(self, category: Category) -> List[AlgorithmAssessment]:
        return [a for a in self.algorithms if a.category is category]


@dataclass
class Finding:
    """An actionable issue detected on a server."""

    id: str
    severity: Severity
    title: str
    description: str
    remediation: str = ""
    items: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)


@dataclass
class Recommendation:
    """One line of server configuration that would close a finding, with the caveat
    an operator must read before pasting it.

    ``directive`` and ``value`` form the configuration line (``ssl_protocols
    TLSv1.2 TLSv1.3;``); a recommendation with an empty directive is a comment
    only -- advice that has no configuration line (a certificate to renew, an
    application header to fix)."""

    directive: str
    value: str
    comment: str = ""
    closes: List[str] = field(default_factory=list)
    """The ids of this target's findings this line closes.

    Recorded here, where the line is built and the findings are still at hand,
    because a report of many endpoints has to be able to group the work by the
    change rather than by the server -- and that grouping cannot guess what a
    directive closes. Empty means the line improves the configuration without
    closing a finding the scan raised (a key-exchange group nothing reported, the
    note about which software the block is written for)."""

    def as_config_line(self) -> str:
        return f"{self.directive} {self.value}".strip()


@dataclass
class ScoreBreakdown:
    """How the final score was reached, so the grade can be justified."""

    class_scores: Dict[str, Optional[int]] = field(default_factory=dict)
    class_weights: Dict[str, int] = field(default_factory=dict)
    total_weight: int = 0
    base_score: int = 0
    applied_caps: List[str] = field(default_factory=list)
    final_score: int = 0


@dataclass
class ComplianceViolation:
    """One reason a server does not conform to a profile."""

    algorithm_class: str
    subject: str
    reason: str


@dataclass
class ComplianceResult:
    """Verdict for a single conformance profile."""

    profile_id: str
    name: str
    authority: str
    reference: str
    edition: str = ""
    url: str = ""
    summary: str = ""
    notes: str = ""
    kind: str = "algorithm-strength"
    status: ComplianceStatus = ComplianceStatus.NOT_ASSESSED
    violations: List[ComplianceViolation] = field(default_factory=list)
    unverified: List[str] = field(default_factory=list)
    """Requirements the scan could not test at all. Non-empty means the answer
    is 'not assessed' rather than 'pass'."""

    @property
    def conforms(self) -> bool:
        return self.status is ComplianceStatus.PASS


@dataclass
class SecurityStrength:
    """Effective security strength of a server, per NIST SP 800-57."""

    effective_bits: Optional[int] = None
    level_id: str = "unknown"
    level_label: str = "unknown"
    level_description: str = ""
    per_class: Dict[str, Optional[int]] = field(default_factory=dict)
    limiting: List[str] = field(default_factory=list)
    """The algorithms that hold the effective strength down."""
    reference: str = ""


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #


@dataclass
class TargetResult:
    """Everything known about one scanned endpoint."""

    target: Target
    status: ScanStatus = ScanStatus.ERROR
    error: Optional[str] = None
    ip: Optional[str] = None
    """The resolved address this result is about, so a domain behind several
    addresses reports each one separately."""
    duration_ms: int = 0
    scanned_at: str = ""

    protocols: List[ProtocolSupport] = field(default_factory=list)
    cipher_suites: List[CipherSuite] = field(default_factory=list)
    groups: List[KeyExchangeGroup] = field(default_factory=list)
    signature_algorithms: List[str] = field(default_factory=list)
    certificate: Optional[CertificateChain] = None
    alternate_certificate: Optional[CertificateChain] = None
    """A second leaf certificate of a different key type (RSA vs ECDSA) the server also
    serves -- a dual-certificate deployment -- or ``None`` when it serves only one. Kept
    separate so a weak or expired alternate cannot hide behind the strong default."""
    features: Optional[TlsFeatures] = None
    http: Optional[HttpSecurity] = None
    websocket: Optional[WebSocketInfo] = None
    sse: Optional[SseInfo] = None
    http2: Optional[Http2Info] = None
    mtls: Optional[MutualTls] = None
    grpc: Optional[GrpcInfo] = None
    caa: Optional[CaaInfo] = None
    dane: Optional[DaneInfo] = None
    https_record: Optional[HttpsRecord] = None

    assessments: List[ClassAssessment] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    """Worst severity first: sorted once when they are assembled, so every report
    format lists them in the same order."""
    recommendations: List[Recommendation] = field(default_factory=list)
    """The ready-to-paste configuration lines that would close the findings above,
    for the server software the ``Server`` header names."""
    compliance: List[ComplianceResult] = field(default_factory=list)
    vulnerabilities: List[Any] = field(default_factory=list)
    security_strength: Optional[SecurityStrength] = None

    score: Optional[int] = None
    grade: Optional[str] = None
    verdict: Verdict = Verdict.ERROR
    post_quantum: PostQuantumStatus = PostQuantumStatus.UNKNOWN
    compression: TlsCompressionStatus = TlsCompressionStatus.UNKNOWN
    http3_reachable: Optional[bool] = None
    """Whether the server answered a QUIC Initial -- HTTP/3 dialled, not just advertised."""
    http3_port: Optional[int] = None
    """The UDP port HTTP/3 answered on: the Alt-Svc port when the header names one
    (RFC 7838 3), else the TCP port's number. ``None`` when it did not answer."""
    http3_negotiation: Optional[Http3Negotiation] = None
    """The cipher and group HTTP/3 negotiated, read from the server's Initial."""
    quic_versions: List[int] = field(default_factory=list)
    """The QUIC versions the server offers (RFC 9000 v1 = 0x1, RFC 9369 v2 = 0x6b3343cf,
    plus any drafts), from a forced Version Negotiation. Empty when none was elicited."""
    sslv2_export_ciphers: bool = False
    """Whether an SSL 2.0 server offers 40-bit export ciphers, which make DROWN practical."""
    score_breakdown: Optional[ScoreBreakdown] = None
    not_tls: bool = False
    """The port answered the TLS hellos in another protocol -- cleartext HTTP, an SSH or
    SMTP banner, bytes of no protocol -- so it does not speak TLS at all; not a server
    that answered TLS and refused what it was offered."""
    active_probes: Optional[bool] = None
    """Whether the active probes (Heartbleed, CCS injection, ROBOT, renegotiation) were
    sent to this endpoint (``--active``); ``None`` in a report written before it was kept.
    A profile rule on vulnerabilities only those probes confirm is not assessed without
    them."""
    incomplete: bool = False
    """Something the scan set out to measure could not be measured: a probe kept failing
    on the network (a reset, a timeout, a server that stopped answering -- a rate limit,
    a ban), ran out of the time allowed, or was cancelled. What it would have seen is
    unknown, never "not offered", so the verdict cannot be better than ``unknown`` and the
    grade is marked incomplete. ``unmeasured`` says what is missing."""
    unmeasured: List[str] = field(default_factory=list)
    """Stable ids of what was not measured: ``protocol:<id>`` (whether a version is
    offered), ``ciphers:<id>`` (the rest of a version's suites), ``sslv2``,
    ``certificate``, ``alternate_certificate``, ``http``, ``websocket``, ``sse``,
    ``http2``, ``mtls``, ``grpc``, ``feature:<TlsFeatures field>``, ``compression``,
    ``groups``, ``signatures``, ``signatures:tls1_2`` and ``active:<probe>`` (an active
    probe: ``heartbleed``, ``ccs_injection``, ``robot``, ``renegotiation``)."""
    unmeasured_detail: Dict[str, str] = field(default_factory=dict)
    """For an id in ``unmeasured``, why, when the probe said more than "no answer"
    (an answer it could not parse, for instance)."""
    active_observations: Dict[str, List[str]] = field(
        default_factory=dict, compare=False, repr=False, metadata={TRANSIENT: True}
    )
    """What the active probes confirmed while the address was being scanned: the
    identifier of each vulnerability they established and its evidence. The judgement
    words them as vulnerabilities in the report's language; the report carries the
    vulnerabilities, not this, so it is never written out or read back."""

    @property
    def ok(self) -> bool:
        return self.status is ScanStatus.OK

    def assessment(self, key: str) -> Optional[ClassAssessment]:
        for assessment in self.assessments:
            if assessment.key == key:
                return assessment
        return None

    def worst_severity(self) -> Optional[Severity]:
        if not self.findings:
            return None
        return min(self.findings, key=lambda f: SEVERITY_ORDER.index(f.severity)).severity


@dataclass
class ScanSummary:
    """Aggregate counters across all scanned targets."""

    total: int = 0
    succeeded: int = 0
    failed: int = 0
    by_verdict: Dict[str, int] = field(default_factory=dict)
    by_grade: Dict[str, int] = field(default_factory=dict)
    by_severity: Dict[str, int] = field(default_factory=dict)
    post_quantum_ready: int = 0
    vulnerable: int = 0
    """Targets matching at least one known vulnerability: settled about the server, on the
    wire, by a probe or by the version its banner gives -- not an undetermined or a
    client-only advisory."""
    undetermined: int = 0
    """Targets with an advisory the scan could not settle (a banner without a version, a
    platform it cannot see), and no more than that: said apart, never as vulnerable."""
    by_vulnerability: Dict[str, int] = field(default_factory=dict)
    """Vulnerability id -> how many targets matched it, worst severity first."""
    by_finding: Dict[str, int] = field(default_factory=dict)
    """Finding id -> how many targets carry it, most widespread first."""
    average_score: Optional[float] = None
    by_strength_level: Dict[str, int] = field(default_factory=dict)
    by_profile: Dict[str, Dict[str, int]] = field(default_factory=dict)


@dataclass
class NotReassessed:
    """One judgement today's policy would make that a saved report cannot support.

    A reanalysis works from what a scan wrote down. When the observation a
    judgement reads is not in the document -- the probe that produces it was
    never run, or the schema of the day did not record it -- the judgement is
    declared here instead of being left out. Leaving it out would make the
    reanalysis read *better* than the server, which is the one failure mode this
    whole feature cannot afford.
    """

    id: str
    """A stable identifier: the observation's field name, or ``active-probes``."""
    detail: str = ""
    """What was not reassessed and why, in the report's language."""
    targets: List[str] = field(default_factory=list)
    """The endpoints it affects; empty when it affects the whole report."""


@dataclass
class ReanalysisSource:
    """One saved report a reanalysis read its observations from."""

    source: str
    """The file, as the caller named it."""
    scanned_at: str = ""
    """When the ORIGINAL scan ran. The age of the evidence, not of this report."""
    tool: str = ""
    version: str = ""
    schema_version: str = ""
    command_line: str = ""
    """The invocation that produced the saved report, which is what says whether
    the active probes ran at all."""
    endpoints: int = 0


@dataclass
class ReanalysedFrom:
    """Provenance of a report that was judged again from saved observations.

    Its presence is what tells every renderer that this is not a fresh scan, so
    no format can print one as though the network had just been touched.
    """

    sources: List[ReanalysisSource] = field(default_factory=list)
    not_reassessed: List[NotReassessed] = field(default_factory=list)


@dataclass
class ScanReport:
    """The complete result of a run, and the root object of the JSON output."""

    tool: str
    version: str
    started_at: str
    finished_at: str = ""
    duration_ms: int = 0
    policy: Dict[str, Any] = field(default_factory=dict)
    command_line: str = ""
    active_probes: Optional[bool] = None
    """Whether the scan ran the active probes (``--active``): ``False`` says they were
    not run, so what only they detect is not assessed rather than clean; ``None`` for
    a report that does not say (a reanalysis, or one saved by an older version)."""
    trust_validation: Optional[str] = None
    """How certificate chains were validated: ``system`` (the public CA store),
    ``bundle`` (a ``--ca-bundle``), ``empty`` (a store with no usable root) or ``off``
    (``--no-trust``: CERT-UNTRUSTED and its cap were not evaluated). ``None`` for a
    report that does not say (a reanalysis, or one saved by an older version)."""
    results: List[TargetResult] = field(default_factory=list)
    summary: ScanSummary = field(default_factory=ScanSummary)
    reanalysed_from: Optional[ReanalysedFrom] = None
    requested_profiles: List[Tuple[str, str]] = field(
        default_factory=list, compare=False, repr=False, metadata={TRANSIENT: True}
    )
    """The conformance profiles the run was asked to evaluate, as (id, official name):
    what says, when no target could be scanned, which standards stayed unassessed.
    Not saved in the report (the JSON says it in its own ``unassessed_profiles``)."""
    """``None`` for a scan; the provenance for a report judged again from a saved
    one. Every human format leads with it and the JSON carries it, so a
    reanalysis can never be mistaken for a scan that happened today."""


# --------------------------------------------------------------------------- #
# The moment the evidence was taken
# --------------------------------------------------------------------------- #


def observed_at(result: TargetResult) -> Optional[float]:
    """The moment the observations were taken, as Unix time, or ``None`` when the
    result does not say.

    A scan judges what it saw a heartbeat ago, so this is the present and nothing
    changes. A reanalysis judges what somebody saw months ago, and there it
    decides something real: a certificate's validity is measured at the instant
    the certificate was *seen*, not at today's date. Otherwise a report whose only
    question is "what does the new policy make of this evidence" would answer with
    the passing of time as well -- every old report suddenly full of expiries that
    have nothing to do with the policy that was supposed to be under test.

    It lives here, beside the shapes it reads, because two very different callers
    need the same answer: the scanner, which judges a result, and the expiry
    calendar, which counts the days to every expiry from exactly the same instant.
    """
    try:
        return datetime.fromisoformat(result.scanned_at).timestamp()
    except ValueError:  # no timestamp, or one this build cannot read
        return None


# --------------------------------------------------------------------------- #
# Serialisation
# --------------------------------------------------------------------------- #


def _kept(item: dataclasses.Field[Any]) -> bool:
    """Whether a field is part of a saved report (a transient one is not)."""
    return not item.metadata.get(TRANSIENT, False)


#: Field and key names whose value is never written to a report, whatever it
#: holds, so a secret cannot reach a report through a path nobody thought about.
_REDACTED_FIELDS = frozenset({"password", "passphrase", "secret", "token", "private_key"})


def to_jsonable(value: Any) -> Any:
    """Recursively convert dataclasses, enums and sets into JSON-safe values.

    Fields whose name suggests a secret are redacted rather than serialised.
    """
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: (
                "[redacted]"
                if f.name in _REDACTED_FIELDS
                else to_jsonable(getattr(value, f.name))
            )
            for f in dataclasses.fields(value)
            if _kept(f)
        }
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {
            str(k): ("[redacted]" if str(k) in _REDACTED_FIELDS else to_jsonable(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


class FieldShapeError(TranslatableError, ValueError):
    """A saved value of a type its field cannot hold, named by its path in the document
    (``results[0].target.port``): what every reader of this tool says of it (R21-03)."""

    def __init__(self, field_path: str) -> None:
        super().__init__(
            "err.field.type",
            f"the field '{field_path}' holds a value of a type that is not expected",
            field=field_path,
        )
        self.field = field_path


def from_jsonable(annotation: Any, value: Any, where: str = "value") -> Any:
    """Rebuild what :func:`to_jsonable` wrote, guided by the field's annotation.

    The inverse of the serialiser, and deliberately the only one: a saved report
    is read back by the same shapes that wrote it, so a reader cannot drift from
    a writer. Keys the document does not carry are left at the dataclass's own
    default, and keys it carries that this version does not know are ignored --
    that is what lets an older document be read at all.

    A value it cannot rebuild raises :class:`FieldShapeError` naming the innermost
    field at fault, by its path from ``where``.
    """
    try:
        return _rebuilt(annotation, value, where)
    except FieldShapeError:
        raise
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise FieldShapeError(where) from exc


def _rebuilt(annotation: Any, value: Any, where: str) -> Any:
    origin = get_origin(annotation)
    if origin is Union:  # Optional[X]: the only union these models use
        if value is None:
            return None
        alternatives = [option for option in get_args(annotation) if option is not type(None)]
        return from_jsonable(alternatives[0], value, where)
    if value is None and annotation is not Any:
        # Only an Optional field may be null: a null where a name or a list goes passed the
        # reader and crashed the judgement (a group with a null name in a join).
        raise TypeError(f"expected {getattr(annotation, '__name__', annotation)}, got None")
    if origin is list:
        (item,) = get_args(annotation)
        return [from_jsonable(item, entry, f"{where}[{index}]")
                for index, entry in enumerate(_expect(value, list, annotation))]
    if origin is dict:
        _key_type, value_type = get_args(annotation)
        return {
            str(key): from_jsonable(value_type, entry, f"{where}.{key}")
            for key, entry in _expect(value, dict, annotation).items()
        }
    if dataclasses.is_dataclass(annotation):
        _expect(value, dict, annotation)
        factory: Any = annotation  # a dataclass type, which is what makes it callable
        hints = get_type_hints(factory)
        members = {}
        for item in dataclasses.fields(factory):
            if item.name in value and _kept(item):
                inner = f"{where}.{item.name}"
                rebuilt = from_jsonable(hints[item.name], value[item.name], inner)
                try:
                    members[item.name] = _instant(item, rebuilt)
                except ValueError as exc:
                    raise FieldShapeError(inner) from exc
        return factory(**members)
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        return annotation(value)
    if annotation is bytes:
        return bytes.fromhex(_expect(value, str, annotation))
    if annotation in _SCALARS:
        return _expect(value, _SCALARS[annotation], annotation)
    return value


#: What JSON may hold for each scalar a model declares: a document that puts a number
#: where a name goes (or the reverse) is refused when it is read, not discovered later
#: as a crash deep inside the judgement. A float field accepts an integer (JSON writes
#: ``70.0`` as ``70`` in some producers); no field accepts a boolean for a number.
_SCALARS: Dict[Any, Any] = {str: str, int: int, float: (int, float), bool: bool}


def _instant(item: dataclasses.Field[Any], value: Any) -> Any:
    """``value``, or ``ValueError`` when ``item`` holds Unix time and ``value`` is an
    instant no date can be made of: what a scan records always is one."""
    if (item.metadata.get(UNIX_TIME) and value is not None
            and not _UNIX_TIME_RANGE[0] <= value <= _UNIX_TIME_RANGE[1]):
        raise ValueError(f"{item.name}: {value!r:.40} is not an instant a date can be made of")
    return value


def _expect(value: Any, kind: Any, annotation: Any) -> Any:
    """``value`` if it is of ``kind`` (never a bool standing in for a number), else
    ``TypeError`` naming what was expected."""
    if isinstance(value, kind) and not (isinstance(value, bool) and kind is not bool):
        return value
    raise TypeError(f"expected {getattr(annotation, '__name__', annotation)}, got {value!r:.40}")
