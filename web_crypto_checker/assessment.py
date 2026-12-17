"""Turning what a server offers into a classification, a score and a grade.

The score is a weighted average of each algorithm class, taken at its *worst*
offered member, because that is what an attacker gets to negotiate. The grade is
that score as a letter -- except that a set of named conditions can cap it, so a
server offering something insecure, or presenting an expired or mismatched
certificate, cannot hide behind an otherwise good average. The verdict is
decided separately, from the worst category on offer, so the letter and the word
can never contradict each other.
"""

from __future__ import annotations

import re
import time
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .application.http2 import http2_findings
from .application.sse import sse_findings
from .application.websocket import websocket_findings
from .http_layer import http_findings
from .i18n import DEFAULT_LANGUAGE, Translator, sized_algorithm
from .messages import MESSAGES
from .models import (
    SEVERITY_ORDER,
    AlgorithmAssessment,
    CaaInfo,
    CaaRecord,
    Category,
    CertificateChain,
    CertificateInfo,
    ClassAssessment,
    DaneInfo,
    Finding,
    HttpSecurity,
    HttpsRecord,
    ProtocolSupport,
    Recommendation,
    ScoreBreakdown,
    Severity,
    TargetResult,
    TlsCompressionStatus,
    TlsFeatures,
    TrustStatus,
    Verdict,
    class_label,
)
from .pki.certificates import SIGNATURE_NOTE_KEYS, maximum_validity_days
from .policy import Classification, Policy
from .strength import compute_security_strength
from .tls.constants import OPENSSL_CIPHER_NAMES, OPENSSL_GROUP_NAMES

_CATEGORY_SEVERITY = {Category.INSECURE: Severity.HIGH, Category.WEAK: Severity.MEDIUM}
#: EKU values that permit TLS server authentication (RFC 5280 4.2.1.12).
_SERVER_AUTH_EKUS = {"serverAuth", "anyExtendedKeyUsage"}
_VERDICT_BY_CATEGORY = {
    Category.RECOMMENDED: Verdict.SECURE,
    Category.ACCEPTABLE: Verdict.ACCEPTABLE,
    Category.UNKNOWN: Verdict.WEAK,
    Category.WEAK: Verdict.WEAK,
    Category.INSECURE: Verdict.INSECURE,
}
_VERDICT_ORDER = [Verdict.SECURE, Verdict.ACCEPTABLE, Verdict.UNKNOWN, Verdict.WEAK,
                  Verdict.INSECURE]
_REPORTABLE = (Category.INSECURE, Category.WEAK)
_SUBTRACT_ONLY = frozenset({"group", "signature"})
#: The classes the grade weighs, best first by how an attacker gets to steer them; an
#: algorithm the policy does not recognise ranks between acceptable and weak: it is
#: never graded as good (NIST cannot vouch for what nobody named), and scores as weak.
_RANK = [Category.RECOMMENDED, Category.ACCEPTABLE, Category.UNKNOWN, Category.WEAK,
         Category.INSECURE]
#: The active probes whose positive is a working attack on this server: a confirmed one
#: is an F, whatever the severity its CVE carries.
ACTIVE_EXPLOITS = frozenset({"HEARTBLEED", "CCS-INJECTION", "ROBOT", "INSECURE-RENEGOTIATION"})


def class_worst(categories: Iterable[Category]) -> Optional[Category]:
    """The worst category of a class, counting an unrecognised one as worse than
    acceptable; ``None`` when nothing scored (only informational entries)."""
    ranked = [category for category in categories if category in _RANK]
    if not ranked:
        return None
    return max(ranked, key=_RANK.index)


def signature_note_text(note: str, t: Translator) -> str:
    """The chain-signature note in the report's language: a known note is translated
    through its key, any other (a report from elsewhere) is shown as written."""
    key = SIGNATURE_NOTE_KEYS.get(note)
    return t(key) if key is not None else note


def assess(
    result: TargetResult,
    policy: Policy,
    now: Optional[float] = None,
    language: str = DEFAULT_LANGUAGE,
) -> None:
    """Populate a reachable result's assessments, findings, score and verdict.

    ``language`` selects the language of the finding prose (title/description/
    remediation) built here, so the result object carries translated text that
    every renderer emits. The default English keeps existing callers unchanged.
    """
    moment = now if now is not None else time.time()
    t = Translator(language, MESSAGES)

    negotiation: List[ClassAssessment] = []
    supported = [protocol for protocol in result.protocols if protocol.supported]
    if supported:
        negotiation.append(
            _assess_class(
                "protocol",
                [(protocol.id, protocol.name) for protocol in supported],
                policy.classify_protocol,
            )
        )
    if result.cipher_suites:
        negotiation.append(
            _assess_class(
                "cipher",
                [(suite.name, suite.name) for suite in result.cipher_suites],
                policy.classify_cipher,
            )
        )
    groups = _group_items(result, policy)
    if groups:
        negotiation.append(_assess_items("group", groups))
    if result.signature_algorithms:
        negotiation.append(
            _assess_class(
                "signature",
                [(name, name) for name in result.signature_algorithms],
                policy.classify_signature,
            )
        )

    host = result.target.effective_sni or result.target.host
    usage = _key_usage_needs(result)
    certificate, certificate_findings, certificate_caps = _assess_certificate(
        result.certificate, host, moment, t, usage
    )
    alternate_items, alternate_findings, alternate_caps = _alternate_certificate_findings(
        result.alternate_certificate, host, moment, t, usage
    )
    if certificate is not None and alternate_items:
        # The certificate class is the worst of everything a client may be handed: a
        # strong default does not make up for an RSA-512 alternate a client gets instead.
        certificate.algorithms.extend(alternate_items)
        certificate.worst_category = class_worst(
            [certificate.worst_category or Category.UNKNOWN]
            + [item.category for item in alternate_items]
        )
        if "certificate_invalid" in alternate_caps:
            # An alternate a browser rejects counts as the default would: insecure.
            certificate.worst_category = Category.INSECURE
    certificate_caps = certificate_caps + alternate_caps
    if _certificate_not_read(result):
        certificate_findings = [*certificate_findings, _not_retrieved_finding(result, t)]
        certificate_caps = [*certificate_caps, "certificate_not_retrieved"]

    assessments = list(negotiation)
    if certificate is not None:
        assessments.append(certificate)

    result.assessments = assessments
    result.findings = (
        _findings(negotiation, t)
        + _unrecognised_findings(assessments, t)
        + _nothing_negotiated_findings(result, t)
        + certificate_findings
        + alternate_findings
        + http_findings(result.http, t)
        + websocket_findings(result.websocket, t)
        + sse_findings(result.sse, t)
        + http2_findings(result.http2, t)
        + _dane_findings(result.dane, t)
        + _caa_findings(result.caa, result.certificate, t)
        + _https_findings(result.https_record, t)
        + _feature_findings(result.features, t)
        + _compression_findings(result.compression, t)
        + _stapling_findings(result.certificate, result.features, t)
        + _sslv2_export_findings(result, t)
    )
    # Worst first, once, here: every renderer then lists findings in the same order.
    result.findings.sort(key=lambda finding: SEVERITY_ORDER.index(finding.severity))
    caps = certificate_caps + _condition_caps(result)
    # A certificate that was not read is out of the measured classes, but not out of the mean:
    # left out, the mean of what was measured would fall below what the complete scan gives,
    # and the missing certificate alone would make an F (R3-A-03). It counts at the best a
    # class can score, the most it could add; its caps (certificate_not_retrieved,
    # scan_incomplete) keep the grade where an unread certificate may leave it.
    unmeasured = ["certificate"] if certificate is None and _certificate_not_read(result) else []
    result.score, result.grade, result.verdict, result.score_breakdown = _score(
        assessments, supported, caps, policy, unmeasured
    )
    if "certificate_invalid" in alternate_caps:
        # The default certificate may be valid, but the server also serves an alternate one a
        # browser rejects; a client negotiating that key type gets an insecure connection, so
        # the verdict must say so (the grade is already capped by the folded cap above).
        result.verdict = Verdict.INSECURE
    result.verdict = _verdict_floor(result, policy)
    result.findings += _acceptable_findings(result, t)
    if result.http is not None and result.http.cleartext:
        # Unencrypted transport is an unconditional failure, whatever else was measured.
        result.score, result.grade, result.verdict = 0, policy.grade_for(0), Verdict.INSECURE
        result.score_breakdown = ScoreBreakdown(applied_caps=["cleartext_http"])
    result.security_strength = compute_security_strength(result, policy.security_strength())
    result.recommendations = _build_recommendations(result, policy, t)


def _assess_class(
    key: str,
    items: Sequence[Tuple[str, str]],
    classify: Callable[[str], Classification],
) -> ClassAssessment:
    algorithms: List[AlgorithmAssessment] = []
    for identifier, display in items:
        classification = classify(identifier)
        algorithms.append(
            AlgorithmAssessment(
                name=display,
                category=classification.category,
                tags=classification.tags,
                notes=classification.note,
            )
        )
    return ClassAssessment(
        key=key,
        label=class_label(key),
        algorithms=algorithms,
        worst_category=class_worst(algorithm.category for algorithm in algorithms),
        preferred=items[0][1],
    )


def _assess_items(key: str, algorithms: List[AlgorithmAssessment]) -> ClassAssessment:
    return ClassAssessment(
        key=key,
        label=class_label(key),
        algorithms=algorithms,
        worst_category=class_worst(algorithm.category for algorithm in algorithms),
        preferred=algorithms[0].name,
    )


def finite_field_category(bits: int) -> Category:
    """The category of a finite-field Diffie-Hellman group by the size of its prime,
    the same thresholds as an RSA modulus (NIST SP 800-57 Part 1 Rev. 5, Table 2: FFC
    and IFC with the same L give the same strength): below 2048 insecure -- under the
    112 bits SP 800-131A Rev. 2 requires, disallowed for key agreement since 2014, and
    below 1024 within reach of Logjam --, 2048 the minimum, 3072 and up the 128-bit
    level."""
    if bits < 2048:
        return Category.INSECURE
    if bits < 3072:
        return Category.ACCEPTABLE
    return Category.RECOMMENDED


def _group_items(result: TargetResult, policy: Policy) -> List[AlgorithmAssessment]:
    """The key-exchange groups a client can be handed: the named groups enumerated, and
    the finite-field group a TLS 1.2 DHE suite negotiates, judged by its prime -- a
    DHE-512 is the key exchange of that server whatever the named groups say."""
    items: List[AlgorithmAssessment] = []
    for group in result.groups:
        classification = policy.classify_group(group.name)
        items.append(
            AlgorithmAssessment(
                name=group.name, category=classification.category, notes=classification.note
            )
        )
    bits = result.features.dh_prime_bits if result.features is not None else None
    if bits is not None:
        items.append(
            AlgorithmAssessment(name=f"DHE {bits}-bit", category=finite_field_category(bits))
        )
    return items


# --------------------------------------------------------------------------- #
# Certificate
# --------------------------------------------------------------------------- #


#: The largest RSA public exponent FIPS 186-5 A.1.1 allows (e < 2^256), and the bound at or
#: below which it calls an exponent too small (2^16 < e).
_RSA_EXPONENT_BITS = 256
_RSA_SMALL_EXPONENT = 1 << 16


def _rsa_exponent_invalid(certificate: CertificateInfo) -> bool:
    """An RSA exponent no valid key has (R7-W-02): below 3 -- e = 1 makes the "signature"
    the message itself, anyone can forge it -- even, or beyond 2^256 (FIPS 186-5 A.1.1, CA/B
    Forum BR 6.1.6)."""
    e = certificate.rsa_exponent
    return e is not None and (e < 3 or e % 2 == 0 or e.bit_length() > _RSA_EXPONENT_BITS)


def _rsa_exponent_small(certificate: CertificateInfo) -> bool:
    """A valid but small RSA exponent, 3 to 2^16 (FIPS 186-5 A.1.1 asks for more)."""
    e = certificate.rsa_exponent
    return e is not None and not _rsa_exponent_invalid(certificate) and e <= _RSA_SMALL_EXPONENT


def _key_category(certificate: CertificateInfo) -> Category:
    """A certificate key by type and size. RSA and DSA by modulus: below 2048 insecure,
    because it is under the 112 bits of SP 800-57 Table 2 and SP 800-131A Rev. 2 has
    disallowed it for signatures since 2013 (the CA/B Forum Baseline Requirements
    likewise); a curve below 224 bits is under those 112 bits too (P-192 is 96), below
    256 weak; EdDSA as named. DSA is weak at best: TLS 1.3 removed it and no browser
    accepts it. Anything else, or a size that could not be read, is unknown -- which is
    never graded as good."""
    bits = certificate.key_bits
    if _rsa_exponent_invalid(certificate):
        return Category.INSECURE  # anyone can forge its signatures (R7-W-02)
    if certificate.key_type in ("Ed25519", "Ed448"):
        return Category.RECOMMENDED
    if certificate.key_type not in ("RSA", "EC", "DSA") or bits is None:
        return Category.UNKNOWN
    if certificate.key_type == "EC":
        if bits < 224:
            return Category.INSECURE
        return Category.WEAK if bits < 256 else Category.RECOMMENDED
    if bits < 2048:
        return Category.INSECURE
    if certificate.key_type == "DSA":
        return Category.WEAK
    return Category.RECOMMENDED


#: Certificate signature algorithms by the name the parser gives them. A hash below
#: 112 bits (MD2, MD4, MD5, SHA-1) is insecure whatever signs it; SHA-224 is the 112-bit
#: floor; DSA is weak at best (see _key_category). An OID that is not here is unknown.
_SIGNATURES: Dict[str, Category] = {
    "sha256WithRSAEncryption": Category.RECOMMENDED,
    "sha384WithRSAEncryption": Category.RECOMMENDED,
    "sha512WithRSAEncryption": Category.RECOMMENDED,
    "rsassaPss": Category.RECOMMENDED,
    "ecdsa-with-SHA256": Category.RECOMMENDED,
    "ecdsa-with-SHA384": Category.RECOMMENDED,
    "ecdsa-with-SHA512": Category.RECOMMENDED,
    "Ed25519": Category.RECOMMENDED,
    "Ed448": Category.RECOMMENDED,
    "sha224WithRSAEncryption": Category.ACCEPTABLE,
    "ecdsa-with-SHA224": Category.ACCEPTABLE,
    "dsa-with-SHA224": Category.WEAK,
    "dsa-with-SHA256": Category.WEAK,
}
_BROKEN_HASHES = ("md2", "md4", "md5", "sha1")


def _signature_category(signature_algorithm: str) -> Category:
    lower = signature_algorithm.lower()
    if any(name in lower for name in _BROKEN_HASHES):
        return Category.INSECURE
    return _SIGNATURES.get(signature_algorithm, Category.UNKNOWN)


def _key_label(certificate: CertificateInfo) -> str:
    label = certificate.key_type or "unknown key"
    if certificate.key_bits:
        label += f" {certificate.key_bits}-bit"
    return label + f", {certificate.signature_algorithm or 'unknown signature'}"


def _key_usage_needs(result: TargetResult) -> Tuple[bool, bool]:
    """What the leaf key is used for on this server: ``(signature, encipherment)``. An
    ephemeral key exchange (ECDHE, DHE) and every TLS 1.3 handshake sign with the key;
    static RSA key transport encrypts the premaster to it (RFC 5246 7.4.2)."""
    tls13 = any(p.id == "tls1_3" and p.supported for p in result.protocols)
    names = [suite.name.upper() for suite in result.cipher_suites]
    signs = tls13 or any("DHE_" in name for name in names)
    enciphers = any(name.startswith("TLS_RSA_WITH_") for name in names)
    return signs, enciphers


def _certificate_finding(
    identifier: str,
    severity: Severity,
    title: str,
    description: str,
    items: List[str],
    t: Translator,
) -> Finding:
    """A certificate finding with its remediation: the message key is derived from the
    identifier (``CERT-EXPIRED`` -> ``find.cert_expired.rem``), the same convention the
    title and description keys follow."""
    key = identifier.lower().replace("-", "_")
    return Finding(
        id=identifier,
        severity=severity,
        title=title,
        description=description,
        remediation=t(f"find.{key}.rem"),
        items=items,
    )


def _assess_certificate(
    chain: Optional[CertificateChain],
    host: str,
    now: float,
    t: Translator,
    usage: Tuple[bool, bool] = (True, False),
) -> Tuple[Optional[ClassAssessment], List[Finding], List[str]]:
    if chain is not None and chain.unparseable:
        # The server presented certificates no client can read: as invalid as an expired
        # one, and never a reason to leave the certificate out of the grade -- it is
        # graded as an insecure certificate, which the verdict then reflects.
        unreadable = ClassAssessment(
            key="certificate",
            label=class_label("certificate"),
            algorithms=[AlgorithmAssessment("unreadable certificate", Category.INSECURE)],
            worst_category=Category.INSECURE,
            preferred="",
        )
        return unreadable, [
            _certificate_finding(
                "CERT-UNPARSEABLE",
                Severity.HIGH,
                t("find.cert_unparseable.title"),
                t("find.cert_unparseable.desc"),
                [probe_error_text(chain.error or "", t)],
                t,
            )
        ], ["certificate_invalid"]
    if chain is None or chain.leaf is None:
        return None, [], []

    leaf = chain.leaf
    key_category = _key_category(leaf)
    signature_category = _signature_category(leaf.signature_algorithm)
    category = class_worst([key_category, signature_category]) or Category.UNKNOWN

    label = _key_label(leaf)
    items = [AlgorithmAssessment(label, category)]
    # Every certificate a client has to rely on counts, not just the leaf: whoever
    # factors a 512-bit intermediate issues certificates for any name (SP 800-52r2
    # 3.3.2: every certificate in the path at 112 bits or more). An anchor's own
    # signature is never checked, so a self-signed certificate is left out.
    weak_keys: List[str] = []
    for certificate in chain.certificates[1:]:
        if certificate.is_self_signed:
            continue
        intermediate_key = _key_category(certificate)
        intermediate = class_worst(
            [intermediate_key, _signature_category(certificate.signature_algorithm)]
        ) or Category.UNKNOWN
        items.append(
            AlgorithmAssessment(f"{certificate.subject}: {_key_label(certificate)}", intermediate)
        )
        if intermediate_key in _REPORTABLE and not _rsa_exponent_invalid(certificate):
            weak_keys.append(f"{certificate.subject}: {_key_label(certificate)}")
    assessment = ClassAssessment(
        key="certificate",
        label=class_label("certificate"),
        algorithms=items,
        worst_category=class_worst(item.category for item in items),
        preferred=leaf.subject,
    )

    findings: List[Finding] = []
    caps: List[str] = []
    if leaf.is_expired(now):
        findings.append(
            _certificate_finding(
                "CERT-EXPIRED",
                Severity.HIGH,
                t("find.cert_expired.title"),
                t("find.cert_expired.desc"),
                [leaf.subject],
                t,
            )
        )
        caps.append("certificate_invalid")
    if leaf.is_not_yet_valid(now):
        findings.append(
            _certificate_finding(
                "CERT-NOT-YET-VALID",
                Severity.HIGH,
                t("find.cert_not_yet_valid.title"),
                t("find.cert_not_yet_valid.desc"),
                [leaf.subject],
                t,
            )
        )
        caps.append("certificate_invalid")
    if chain.hostname_matches is False:
        findings.append(
            _certificate_finding(
                "CERT-HOSTNAME-MISMATCH",
                Severity.HIGH,
                t("find.cert_hostname_mismatch.title"),
                t("find.cert_hostname_mismatch.desc", host=host),
                sorted(leaf.sans) or [leaf.subject],
                t,
            )
        )
        caps.append("certificate_invalid")
    if chain.trust in (TrustStatus.EXPIRED, TrustStatus.NOT_YET_VALID) and not (
        leaf.is_expired(now) or leaf.is_not_yet_valid(now)
    ):
        # The leaf's own dates are fine, so the invalid certificate is upstream: an
        # intermediate outside its validity period breaks the path all the same.
        stale = [
            certificate.subject
            for certificate in chain.certificates[1:]
            if certificate.is_expired(now) or certificate.is_not_yet_valid(now)
        ]
        findings.append(
            _certificate_finding(
                "CERT-CHAIN-EXPIRED",
                Severity.HIGH,
                t("find.cert_chain_expired.title"),
                t("find.cert_chain_expired.desc"),
                stale or [chain.trust.value],
                t,
            )
        )
        caps.append("certificate_invalid")
    if leaf.extended_key_usages and not _SERVER_AUTH_EKUS.intersection(leaf.extended_key_usages):
        findings.append(
            _certificate_finding(
                "CERT-EKU-NO-SERVER-AUTH",
                Severity.HIGH,
                t("find.cert_eku_no_server_auth.title"),
                t("find.cert_eku_no_server_auth.desc"),
                leaf.extended_key_usages,
                t,
            )
        )
        caps.append("certificate_invalid")
    if not leaf.has_san and not leaf.sans and not leaf.ip_sans:
        # A SAN of IP addresses only is a SAN (RFC 5280 4.2.1.6): not "a CN only" (R6-BC-04).
        findings.append(
            _certificate_finding(
                "CERT-NO-SAN",
                Severity.MEDIUM,
                t("find.cert_no_san.title"),
                t("find.cert_no_san.desc"),
                [leaf.subject],
                t,
            )
        )
    if leaf.not_before is not None and leaf.not_after is not None:
        validity_days = (leaf.not_after - leaf.not_before) // 86400
        maximum_days = maximum_validity_days(leaf.not_before)
        if validity_days > maximum_days:
            findings.append(
                _certificate_finding(
                    "CERT-VALIDITY-TOO-LONG",
                    Severity.MEDIUM,
                    t("find.cert_validity_too_long.title"),
                    t(
                        "find.cert_validity_too_long.desc",
                        days=validity_days,
                        max_days=maximum_days,
                    ),
                    [leaf.subject],
                    t,
                )
            )
    if chain.trust is TrustStatus.UNTRUSTED:
        findings.append(
            _certificate_finding(
                "CERT-UNTRUSTED",
                Severity.HIGH,
                t("find.cert_untrusted.title"),
                t("find.cert_untrusted.desc"),
                [leaf.subject],
                t,
            )
        )
        caps.append("certificate_invalid")
    revocation = chain.revocation
    revoked = chain.stapled_ocsp == "revoked" or (
        revocation is not None and "revoked" in (revocation.ocsp, revocation.crl)
    )
    if revoked or chain.revoked_intermediates:
        findings.append(
            _certificate_finding(
                "CERT-REVOKED",
                Severity.HIGH,
                t("find.cert_revoked.title"),
                t("find.cert_revoked.desc"),
                ([leaf.subject] if revoked else []) + chain.revoked_intermediates,
                t,
            )
        )
        caps.append("certificate_invalid")
    else:
        # Asked and not answered: "unknown", an error, a responder that would not say.
        # That is not "not revoked" (WEB-A-24) -- for the leaf and, the same, for every
        # intermediate up the path (R5-A-03).
        unknown = [
            f"{entry.subject}: {revocation_text(entry.error, entry.ocsp or entry.crl, t)}"
            for entry in chain.revocation_unknown_intermediates
        ]
        if revocation is not None and revocation.checked and "good" not in (
            revocation.ocsp, revocation.crl
        ):
            unknown.insert(0, revocation_text(
                revocation.error, revocation.ocsp or revocation.crl, t))
        if unknown:
            findings.append(
                _certificate_finding(
                    "CERT-REVOCATION-UNKNOWN",
                    Severity.LOW,
                    t("find.cert_revocation_unknown.title"),
                    t("find.cert_revocation_unknown.desc"),
                    unknown,
                    t,
                )
            )
    if chain.stapled_ocsp == "invalid":
        findings.append(
            _certificate_finding(
                "OCSP-STAPLE-INVALID",
                Severity.MEDIUM,
                t("find.ocsp_staple_invalid.title"),
                t("find.ocsp_staple_invalid.desc"),
                [leaf.subject],
                t,
            )
        )
    if chain.aia_completed:
        findings.append(
            _certificate_finding(
                "CERT-CHAIN-INCOMPLETE",
                Severity.LOW,
                t("find.cert_chain_incomplete.title"),
                t("find.cert_chain_incomplete.desc"),
                [leaf.subject],
                t,
            )
        )
    anchors = [cert.subject for cert in chain.certificates[1:] if cert.is_self_signed]
    if anchors:
        findings.append(
            _certificate_finding(
                "CERT-CHAIN-CONTAINS-ANCHOR",
                Severity.LOW,
                t("find.cert_chain_contains_anchor.title"),
                t("find.cert_chain_contains_anchor.desc"),
                anchors,
                t,
            )
        )
    if leaf.is_self_signed:
        findings.append(
            _certificate_finding(
                "CERT-SELF-SIGNED",
                Severity.MEDIUM,
                t("find.cert_self_signed.title"),
                t("find.cert_self_signed.desc"),
                [leaf.subject],
                t,
            )
        )
        caps.append("self_signed")
    if chain.signatures_valid is False:
        findings.append(
            _certificate_finding(
                "CERT-BAD-SIGNATURE",
                Severity.HIGH,
                t("find.cert_bad_signature.title"),
                t("find.cert_bad_signature.desc"),
                [signature_note_text(chain.signature_note, t)],
                t,
            )
        )
        caps.append("certificate_invalid")
    if leaf.roca_vulnerable:
        findings.append(
            _certificate_finding(
                "CERT-ROCA",
                Severity.HIGH,
                t("find.cert_roca.title"),
                t("find.cert_roca.desc"),
                [leaf.subject],
                t,
            )
        )
        caps.append("certificate_invalid")
    forgeable = [
        f"{certificate.subject}: e = {certificate.rsa_exponent}"
        for index, certificate in enumerate(chain.certificates)
        if _rsa_exponent_invalid(certificate)
        and (index == 0 or not certificate.is_self_signed)
    ]
    if forgeable:
        # Its signatures can be forged: as invalid as a revoked certificate (R7-W-02).
        findings.append(
            _certificate_finding(
                "CERT-RSA-EXPONENT",
                Severity.HIGH,
                t("find.cert_rsa_exponent.title"),
                t("find.cert_rsa_exponent.desc"),
                forgeable,
                t,
            )
        )
        caps.append("certificate_invalid")
    small = [
        f"{certificate.subject}: e = {certificate.rsa_exponent}"
        for index, certificate in enumerate(chain.certificates)
        if _rsa_exponent_small(certificate) and (index == 0 or not certificate.is_self_signed)
    ]
    if small:
        findings.append(
            _certificate_finding(
                "CERT-RSA-SMALL-EXPONENT",
                Severity.LOW,
                t("find.cert_rsa_small_exponent.title"),
                t("find.cert_rsa_small_exponent.desc"),
                small,
                t,
            )
        )
    if key_category in _REPORTABLE and not _rsa_exponent_invalid(leaf):
        findings.append(
            _certificate_finding(
                "CERT-WEAK-KEY",
                Severity.HIGH,
                t("find.cert_weak_key.title"),
                t("find.cert_weak_key.desc", key_type=leaf.key_type),
                [sized_algorithm(label, t)],
                t,
            )
        )
    if signature_category is Category.INSECURE:
        findings.append(
            _certificate_finding(
                "CERT-WEAK-SIGNATURE",
                Severity.HIGH,
                t("find.cert_weak_signature.title"),
                t("find.cert_weak_signature.desc", algorithm=leaf.signature_algorithm),
                [leaf.signature_algorithm],
                t,
            )
        )
    if weak_keys:
        findings.append(
            _certificate_finding(
                "CERT-CHAIN-WEAK-KEY",
                Severity.HIGH,
                t("find.cert_chain_weak_key.title"),
                t("find.cert_chain_weak_key.desc"),
                [sized_algorithm(key, t) for key in weak_keys],
                t,
            )
        )
    findings.extend(_key_usage_findings(leaf, usage, t, caps))
    findings.extend(_chain_remarks(chain, t))
    weak_intermediates = [
        certificate.subject
        for certificate in chain.certificates[1:]
        if not certificate.is_self_signed
        and _signature_category(certificate.signature_algorithm) is Category.INSECURE
    ]
    if weak_intermediates:
        findings.append(
            _certificate_finding(
                "CERT-CHAIN-WEAK-SIGNATURE",
                Severity.HIGH,
                t("find.cert_chain_weak_signature.title"),
                t("find.cert_chain_weak_signature.desc"),
                weak_intermediates,
                t,
            )
        )
    if leaf.is_ca:
        findings.append(
            _certificate_finding(
                "CERT-LEAF-IS-CA",
                Severity.MEDIUM,
                t("find.cert_leaf_is_ca.title"),
                t("find.cert_leaf_is_ca.desc"),
                [leaf.subject],
                t,
            )
        )
    if "certificate_invalid" in caps:
        # Expired/not-yet-valid, wrong host, an unverifiable chain, or a non-serverAuth
        # purpose all make a browser reject the certificate: the verdict must be insecure
        # regardless of how strong the key and signature algorithm are.
        assessment.worst_category = Category.INSECURE
    return assessment, findings, caps


def _key_usage_findings(
    leaf: CertificateInfo, usage: Tuple[bool, bool], t: Translator, caps: List[str]
) -> List[Finding]:
    """A KeyUsage that forbids what the server does with the key. RFC 8446 4.4.2.2 and
    RFC 5246 7.4.2: digitalSignature for a signing key exchange (ECDHE, DHE, every TLS
    1.3 handshake), keyEncipherment for static RSA; browsers refuse the certificate
    otherwise (Firefox: SEC_ERROR_INADEQUATE_KEY_USAGE). No extension, no restriction."""
    findings: List[Finding] = []
    signs, enciphers = usage
    if leaf.key_usages is not None:
        missing = []
        if signs and "digitalSignature" not in leaf.key_usages:
            missing.append("digitalSignature")
        if enciphers and leaf.key_type == "RSA" and "keyEncipherment" not in leaf.key_usages:
            missing.append("keyEncipherment")
        if missing:
            findings.append(
                _certificate_finding(
                    "CERT-KEY-USAGE",
                    Severity.HIGH,
                    t("find.cert_key_usage.title"),
                    t("find.cert_key_usage.desc", missing=", ".join(missing)),
                    [", ".join(leaf.key_usages) or "-"],
                    t,
                )
            )
            caps.append("certificate_invalid")
    if "anyExtendedKeyUsage" in leaf.extended_key_usages:
        findings.append(
            _certificate_finding(
                "CERT-ANY-EKU",
                Severity.LOW,
                t("find.cert_any_eku.title"),
                t("find.cert_any_eku.desc"),
                leaf.extended_key_usages,
                t,
            )
        )
    return findings


def _chain_remarks(chain: CertificateChain, t: Translator) -> List[Finding]:
    """What the chain does that a client tolerates but should not have to: an order
    other than leaf-first-then-issuer (RFC 5246 7.4.2; RFC 8446 4.4.2 asks clients to
    cope, older ones do not), and -- for a certificate trusted through the public CA
    store -- no Certificate Transparency proof embedded (Chrome and Safari require SCTs
    from public CAs; ones sent in the TLS extension or the OCSP staple are not read)."""
    leaf = chain.leaf
    findings: List[Finding] = []
    if chain.in_order is False:
        findings.append(
            _certificate_finding(
                "CERT-CHAIN-ORDER",
                Severity.LOW,
                t("find.cert_chain_order.title"),
                t("find.cert_chain_order.desc"),
                [certificate.subject for certificate in chain.certificates],
                t,
            )
        )
    if (
        leaf is not None
        and chain.public_trust
        and chain.trust is TrustStatus.TRUSTED
        and leaf.verified_scts == 0
    ):
        findings.append(
            _certificate_finding(
                "CERT-NO-CT",
                Severity.MEDIUM,
                t("find.cert_no_ct.title"),
                t("find.cert_no_ct.desc", count=leaf.sct_count),
                [leaf.subject],
                t,
            )
        )
    return findings


# --------------------------------------------------------------------------- #
# Findings and scoring
# --------------------------------------------------------------------------- #


def _findings(assessments: Sequence[ClassAssessment], t: Translator) -> List[Finding]:
    findings: List[Finding] = []
    for assessment in assessments:
        for category in _REPORTABLE:
            names = sorted(item.name for item in assessment.by_category(category))
            if names:
                base = f"find.class.{assessment.key}.{category.value}"
                findings.append(
                    Finding(
                        id=f"{assessment.key}-{category.value}".upper(),
                        severity=_CATEGORY_SEVERITY[category],
                        title=t(f"{base}.title"),
                        description=t(f"{base}.desc", n=len(names)),
                        remediation=t(f"{base}.rem"),
                        # Sized names in the report's language (RSA de 2048 bits);
                        # the class keeps the stored ones --compare matches on.
                        items=[sized_algorithm(name, t) for name in names],
                    )
                )
    return findings


def _class_name(key: str, t: Translator) -> str:
    """An algorithm class as an item of a finding names it: by its label in the
    report's language (``Grupo de intercambio de claves: ffdhe1024``), never by the
    internal key (``group``)."""
    label = t(f"rep.class.{key}")
    return label[:1].upper() + label[1:]


def _unrecognised_findings(
    assessments: Sequence[ClassAssessment], t: Translator
) -> List[Finding]:
    """Everything the policy does not recognise, named: it scores as weak, and a reader
    has to be told why a server offering it lost points."""
    items = [
        f"{_class_name(assessment.key, t)}: {item.name}"
        for assessment in assessments
        for item in assessment.algorithms
        if item.category is Category.UNKNOWN
    ]
    if not items:
        return []
    return [
        Finding(
            id="ALGORITHM-UNRECOGNISED",
            severity=Severity.MEDIUM,
            title=t("find.unrecognised.title"),
            description=t("find.unrecognised.desc"),
            remediation=t("find.unrecognised.rem"),
            items=items,
        )
    ]


def _acceptable_findings(result: TargetResult, t: Translator) -> List[Finding]:
    """Why an acceptable verdict is not secure, when nothing else says it: the algorithms
    rated acceptable, named. A weak or insecure one has its own finding, and an
    acceptable verdict has no other cause (the floors only lower it to unknown or weak),
    so without this a report could read "A+, acceptable" with no reason anywhere."""
    if result.verdict is not Verdict.ACCEPTABLE:
        return []
    items = [
        f"{_class_name(assessment.key, t)}: {item.name}"
        for assessment in result.assessments
        for item in assessment.algorithms
        if item.category is Category.ACCEPTABLE
    ]
    if not items:
        return []
    return [
        Finding(
            id="ALGORITHM-ACCEPTABLE",
            severity=Severity.INFO,
            title=t("find.acceptable.title"),
            description=t("find.acceptable.desc"),
            remediation=t("find.acceptable.rem"),
            items=items,
        )
    ]


def _nothing_negotiated_findings(result: TargetResult, t: Translator) -> List[Finding]:
    """A server that answered TLS and refused every version and suite offered was not
    evaluated, and a summary of "nothing critical" about it would be false."""
    if any(protocol.supported for protocol in result.protocols):
        return []
    if result.http is not None and result.http.cleartext:
        return []  # it answered HTTP in the clear: HTTP-CLEARTEXT says what it is
    if result.not_tls:
        return [
            Finding(
                id="NOT-TLS",
                severity=Severity.HIGH,
                title=t("find.not_tls.title"),
                description=t("find.not_tls.desc"),
                remediation=t("find.not_tls.rem"),
            )
        ]
    return [
        Finding(
            id="TLS-NOTHING-NEGOTIATED",
            severity=Severity.HIGH,
            title=t("find.nothing_negotiated.title"),
            description=t("find.nothing_negotiated.desc"),
            remediation=t("find.nothing_negotiated.rem"),
        )
    ]


def probe_error_text(error: str, t: Translator) -> str:
    """A probe's reason in ``t``'s language (R4-C-02): the findings' items are read like
    the rest of the report. Imported here, not at the top: the reports import this module."""
    from .reporting.labels import probe_error_text as text

    return text(error, t)


def revocation_text(error: Optional[str], status: str, t: Translator) -> str:
    """What a revocation check that settled nothing said, in ``t``'s language."""
    from .reporting.labels import revocation_text as text

    return text(error, status, t)


def _not_retrieved_finding(result: TargetResult, t: Translator) -> Finding:
    reason = result.certificate.error if result.certificate is not None else None
    return _certificate_finding(
        "CERT-NOT-RETRIEVED",
        Severity.HIGH,
        t("find.cert_not_retrieved.title"),
        t("find.cert_not_retrieved.desc"),
        [probe_error_text(reason, t) if reason else "-"],
        t,
    )


def _certificate_not_read(result: TargetResult) -> bool:
    """A certificate that was expected and not read: not one that cannot be parsed (its
    own finding invalidates it) nor the absent one of an anonymous-only server."""
    chain = result.certificate
    if chain is None or chain.leaf is not None or chain.unparseable:
        return False
    return not result.cipher_suites or not all(
        "anon" in suite.name.lower() for suite in result.cipher_suites
    )


def _condition_caps(result: TargetResult) -> List[str]:
    """The caps that come from what the server does rather than what it offers: a
    confirmed vulnerability, TLS compression (CRIME; SP 800-52r2 3.7 requires the null
    method only) and a TLS 1.2-or-older server without RFC 5746 (SP 800-52r2 3.4.1.1).
    Only a confirmed vulnerability counts: one read from a version string, or one the
    scan could not settle, is reported and does not cap (see VulnerabilityMatch)."""
    caps: List[str] = []
    confirmed = [match for match in result.vulnerabilities if getattr(match, "confirmed", True)]
    if any(match.severity is Severity.CRITICAL for match in confirmed):
        caps.append("critical_vulnerability")
    if any(match.severity is Severity.HIGH for match in confirmed):
        caps.append("high_vulnerability")
    if any(match.id in ACTIVE_EXPLOITS for match in confirmed):
        caps.append("active_vulnerability_confirmed")
    if result.compression is TlsCompressionStatus.ENABLED:
        caps.append("tls_compression")
    if result.features is not None and result.features.secure_renegotiation is False:
        caps.append("no_secure_renegotiation")
    if result.incomplete:
        # Part of the server was not seen: the grade stands on what was, held to C so a
        # partial view cannot read as a good grade (decision 1).
        caps.append("scan_incomplete")
    return caps


def _worse_verdict(first: Verdict, second: Verdict) -> Verdict:
    """The worse of two graded verdicts (both come from the scoring, never ERROR)."""
    return max(first, second, key=_VERDICT_ORDER.index)


def _verdict_floor(result: TargetResult, policy: Policy) -> Verdict:
    """The verdict cannot read better than what the grade and the confirmed
    vulnerabilities say. An F is insecure (it is what CI gates on with
    --fail-on-insecure); a confirmed critical vulnerability or a working attack is
    insecure; a confirmed high one is at best weak; a certificate that could not be
    read, or a scan that could not measure everything, cannot be called secure or
    acceptable."""
    verdict = result.verdict
    # Read from the result, not from the caps applied: a policy may drop a cap and lift
    # the grade, but it cannot make a working attack read as acceptable.
    conditions = set(_condition_caps(result))
    if result.grade is not None and result.grade == policy.grade_ladder[-1]:
        verdict = Verdict.INSECURE
    if {"critical_vulnerability", "active_vulnerability_confirmed"} & conditions:
        verdict = Verdict.INSECURE
    if "high_vulnerability" in conditions:
        verdict = _worse_verdict(verdict, Verdict.WEAK)
    unmeasured = _certificate_not_read(result) or result.incomplete
    if unmeasured and verdict in (Verdict.SECURE, Verdict.ACCEPTABLE):
        verdict = Verdict.UNKNOWN
    return verdict


def _dane_findings(dane: Optional[DaneInfo], t: Translator) -> List[Finding]:
    if dane is None or not dane.records:
        return []
    if dane.dnssec_validated is False:
        # A pin that DNSSEC does not authenticate is spoofable, so a DANE client ignores it
        # and a "mismatch" against it is not enforceable: report the missing authentication.
        return [
            Finding(
                id="DANE-NOT-DNSSEC",
                severity=Severity.MEDIUM,
                title=t("find.dane_not_dnssec.title"),
                description=t("find.dane_not_dnssec.desc"),
                remediation=t("find.dane_not_dnssec.rem"),
            )
        ]
    if dane.matches is False:
        return [
            Finding(
                id="DANE-MISMATCH",
                severity=Severity.HIGH,
                title=t("find.dane_mismatch.title"),
                description=t("find.dane_mismatch.desc"),
                remediation=t("find.dane_mismatch.rem"),
            )
        ]
    return []


def _caa_forbids(records: List[CaaRecord], tag: str) -> bool:
    """Whether a CAA property forbids issuance outright: at least one record of ``tag`` and
    every one names an empty issuer. An empty ``issue``/``issuewild`` value authorises no CA
    at all (RFC 8659 4.2), so a certificate that exists anyway was issued against the policy.
    The issuer domain is the text before any ``;`` parameters."""
    relevant = [record for record in records if record.tag.lower() == tag]
    return bool(relevant) and all(not record.value.split(";", 1)[0].strip() for record in relevant)


def _caa_findings(
    caa: Optional[CaaInfo], chain: Optional[CertificateChain], t: Translator
) -> List[Finding]:
    # A CAA policy the tool could not authenticate to the root is spoofable toward a CA at
    # issuance time; only report the gap for a policy that actually exists (dnssec_validated
    # is set to False only when records were seen but their chain did not validate).
    if caa is None or not caa.records:
        return []
    if caa.dnssec_validated is False:
        return [
            Finding(
                id="CAA-NOT-DNSSEC",
                severity=Severity.LOW,
                title=t("find.caa_not_dnssec.title"),
                description=t("find.caa_not_dnssec.desc"),
                remediation=t("find.caa_not_dnssec.rem"),
            )
        ]
    # The policy is DNSSEC-authentic. A CAA that forbids issuance of the certificate actually
    # being served is an unambiguous anomaly -- possible mis-issuance, or a policy tightened
    # after the certificate was issued so it cannot be renewed. This needs no CA-identity
    # table (see _caa_forbids), so it is reported without the false positives that matching a
    # certificate's issuer against a CAA identifier would incur.
    leaf = chain.certificates[0] if chain and chain.certificates else None
    if caa.dnssec_validated is not True or leaf is None:
        return []
    if any(name.startswith("*.") for name in leaf.sans):
        has_issuewild = any(record.tag.lower() == "issuewild" for record in caa.records)
        # Wildcards are governed by issuewild when present, otherwise by issue (RFC 8659 4.3).
        forbidden = _caa_forbids(caa.records, "issuewild") or (
            not has_issuewild and _caa_forbids(caa.records, "issue")
        )
        if forbidden:
            return [
                Finding(
                    id="CAA-FORBIDS-WILDCARD",
                    severity=Severity.HIGH,
                    title=t("find.caa_forbids_wildcard.title"),
                    description=t("find.caa_forbids_wildcard.desc"),
                    remediation=t("find.caa_forbids_wildcard.rem"),
                )
            ]
    elif _caa_forbids(caa.records, "issue"):
        return [
            Finding(
                id="CAA-FORBIDS-ISSUANCE",
                severity=Severity.HIGH,
                title=t("find.caa_forbids_issuance.title"),
                description=t("find.caa_forbids_issuance.desc"),
                remediation=t("find.caa_forbids_issuance.rem"),
            )
        ]
    return []


def _https_findings(record: Optional[HttpsRecord], t: Translator) -> List[Finding]:
    # ECH's SNI privacy rests on the client trusting the published config; an unsigned HTTPS
    # record can be stripped on-path, forcing the SNI back into cleartext.
    if record is None or not record.ech or record.dnssec_validated is not False:
        return []
    return [
        Finding(
            id="HTTPS-ECH-NOT-DNSSEC",
            severity=Severity.LOW,
            title=t("find.https_ech_not_dnssec.title"),
            description=t("find.https_ech_not_dnssec.desc"),
            remediation=t("find.https_ech_not_dnssec.rem"),
        )
    ]


def _alternate_certificate_findings(
    alternate: Optional[CertificateChain],
    host: str,
    moment: float,
    t: Translator,
    usage: Tuple[bool, bool] = (True, False),
) -> Tuple[List[AlgorithmAssessment], List[Finding], List[str]]:
    """Assess a second (alternate key type) certificate the server serves. Reuses the leaf
    assessment, then summarises its problems as one finding so a weak or invalid alternate is
    not hidden behind a valid default. Returns (its entries for the certificate class,
    findings, caps to fold into the grade): a client that does not offer the default's key
    type gets this certificate, so its key, its signature and its trust count exactly as
    the default's would -- a self-signed alternate caps like a self-signed default."""
    if alternate is None or alternate.leaf is None:
        return [], [], []
    assessment, findings, caps = _assess_certificate(alternate, host, moment, t, usage)
    items = [
        AlgorithmAssessment(
            t("rep.cert.alternate_item", item=item.name), item.category
        )
        for item in (assessment.algorithms if assessment is not None else [])
    ]
    if not findings:
        return items, [], []  # a clean second certificate is fine
    reasons = [finding.title for finding in findings]
    carried = [cap for cap in caps if cap == "self_signed"]
    if "certificate_invalid" in caps:
        return items, [
            _certificate_finding(
                "CERT-ALTERNATE-INVALID",
                Severity.HIGH,
                t("find.cert_alternate_invalid.title"),
                t(
                    "find.cert_alternate_invalid.desc",
                    key_type=alternate.leaf.key_type,
                    reasons="; ".join(reasons),
                ),
                reasons,
                t,
            )
        ], ["certificate_invalid", *carried]
    if all(finding.severity in (Severity.LOW, Severity.INFO) for finding in findings):
        # Only notices -- a revocation that could not be settled, an expiry ahead: not a
        # weaker certificate, and said with the weight the default's would get (R7-W-04).
        return items, [
            _certificate_finding(
                "CERT-ALTERNATE-NOTICE",
                Severity.LOW,
                t("find.cert_alternate_notice.title"),
                t(
                    "find.cert_alternate_notice.desc",
                    key_type=alternate.leaf.key_type,
                    reasons="; ".join(reasons),
                ),
                reasons,
                t,
            )
        ], carried
    return items, [
        _certificate_finding(
            "CERT-ALTERNATE-WEAK",
            Severity.MEDIUM,
            t("find.cert_alternate_weak.title"),
            t(
                "find.cert_alternate_weak.desc",
                key_type=alternate.leaf.key_type,
                reasons="; ".join(reasons),
            ),
            reasons,
            t,
        )
    ], carried


def _feature_findings(features: Optional[TlsFeatures], t: Translator) -> List[Finding]:
    if features is None:
        return []
    findings: List[Finding] = []
    if features.secure_renegotiation is False:
        findings.append(
            Finding(
                id="TLS-INSECURE-RENEGOTIATION",
                severity=Severity.MEDIUM,
                title=t("find.tls_insecure_renegotiation.title"),
                description=t("find.tls_insecure_renegotiation.desc"),
                remediation=t("find.tls_insecure_renegotiation.rem"),
            )
        )
    if features.sha1_signature_fallback:
        # SLOTH: a server that prefers SHA-256 over a modern list but still signs with SHA-1
        # for a client that offers only SHA-1. No current client gets that, so it is low and
        # does not cap the grade; a server that PREFERS SHA-1 is SIGNATURE-INSECURE instead.
        findings.append(
            Finding(
                id="SIGNATURE-SHA1-FALLBACK",
                severity=Severity.LOW,
                title=t("find.signature_sha1_fallback.title"),
                description=t("find.signature_sha1_fallback.desc"),
                remediation=t("find.signature_sha1_fallback.rem"),
                references=["CVE-2015-7575"],
            )
        )
    if features.extended_master_secret is False:
        findings.append(
            Finding(
                id="TLS-NO-EXTENDED-MASTER-SECRET",
                severity=Severity.LOW,
                title=t("find.tls_no_extended_master_secret.title"),
                description=t("find.tls_no_extended_master_secret.desc"),
                remediation=t("find.tls_no_extended_master_secret.rem"),
            )
        )
    if features.encrypt_then_mac is False:
        findings.append(
            Finding(
                id="TLS-NO-ENCRYPT-THEN-MAC",
                severity=Severity.LOW,
                title=t("find.tls_no_encrypt_then_mac.title"),
                description=t("find.tls_no_encrypt_then_mac.desc"),
                remediation=t("find.tls_no_encrypt_then_mac.rem"),
            )
        )
    if features.fallback_scsv is False:
        findings.append(
            Finding(
                id="TLS-NO-FALLBACK-SCSV",
                severity=Severity.LOW,
                title=t("find.tls_no_fallback_scsv.title"),
                description=t("find.tls_no_fallback_scsv.desc"),
                remediation=t("find.tls_no_fallback_scsv.rem"),
            )
        )
    if features.downgrade_sentinel is False:
        findings.append(
            Finding(
                id="TLS-NO-DOWNGRADE-SENTINEL",
                severity=Severity.LOW,
                title=t("find.tls_no_downgrade_sentinel.title"),
                description=t("find.tls_no_downgrade_sentinel.desc"),
                remediation=t("find.tls_no_downgrade_sentinel.rem"),
            )
        )
    if features.enforces_cipher_preference is False:
        findings.append(
            Finding(
                id="TLS-NO-CIPHER-PREFERENCE",
                severity=Severity.LOW,
                title=t("find.tls_no_cipher_preference.title"),
                description=t("find.tls_no_cipher_preference.desc"),
                remediation=t("find.tls_no_cipher_preference.rem"),
            )
        )
    if features.grease_tolerant is False:
        findings.append(
            Finding(
                id="TLS-GREASE-INTOLERANT",
                severity=Severity.LOW,
                title=t("find.tls_grease_intolerant.title"),
                description=t("find.tls_grease_intolerant.desc"),
                remediation=t("find.tls_grease_intolerant.rem"),
            )
        )
    if features.dh_prime_bits is not None and features.dh_prime_bits < 2048:
        findings.append(
            Finding(
                id="TLS-WEAK-DH-PARAMS",
                severity=Severity.HIGH if features.dh_prime_bits < 1024 else Severity.MEDIUM,
                title=t("find.tls_weak_dh_params.title"),
                description=t("find.tls_weak_dh_params.desc", bits=features.dh_prime_bits),
                remediation=t("find.tls_weak_dh_params.rem"),
            )
        )
    if features.early_data:
        findings.append(
            Finding(
                id="TLS-0RTT-ENABLED",
                severity=Severity.LOW,
                title=t("find.tls_0rtt_enabled.title"),
                description=t("find.tls_0rtt_enabled.desc"),
                remediation=t("find.tls_0rtt_enabled.rem"),
            )
        )
    return findings


def _sslv2_export_findings(result: TargetResult, t: Translator) -> List[Finding]:
    """An SSL 2.0 server offering export ciphers makes DROWN practical, not just possible."""
    if not result.sslv2_export_ciphers:
        return []
    return [
        Finding(
            id="SSLV2-EXPORT-CIPHERS",
            severity=Severity.HIGH,
            title=t("find.sslv2_export_ciphers.title"),
            description=t("find.sslv2_export_ciphers.desc"),
            remediation=t("find.sslv2_export_ciphers.rem"),
        )
    ]


def _stapling_findings(
    certificate: Optional[CertificateChain], features: Optional[TlsFeatures], t: Translator
) -> List[Finding]:
    leaf = certificate.leaf if certificate is not None else None
    stapled = features.ocsp_stapling if features is not None else None
    if leaf is not None and leaf.ocsp_must_staple and stapled is False:
        return [
            Finding(
                id="OCSP-MUST-STAPLE-VIOLATED",
                severity=Severity.HIGH,
                title=t("find.ocsp_must_staple_violated.title"),
                description=t("find.ocsp_must_staple_violated.desc"),
                remediation=t("find.ocsp_must_staple_violated.rem"),
            )
        ]
    return []


def _compression_findings(compression: TlsCompressionStatus, t: Translator) -> List[Finding]:
    if compression is TlsCompressionStatus.ENABLED:
        return [
            Finding(
                id="TLS-COMPRESSION",
                severity=Severity.HIGH,
                title=t("find.tls_compression.title"),
                description=t("find.tls_compression.desc"),
                remediation=t("find.tls_compression.rem"),
            )
        ]
    return []


def _score(
    assessments: Sequence[ClassAssessment],
    supported: Sequence[ProtocolSupport],
    certificate_caps: List[str],
    policy: Policy,
    unmeasured: Sequence[str] = (),
) -> Tuple[Optional[int], Optional[str], Verdict, Optional[ScoreBreakdown]]:
    """The score, grade and verdict of what was measured. ``unmeasured`` are scored classes
    the scan could not read: each enters the mean at the best score a class can have (and
    shows as ``None`` in the breakdown), so what was not measured never pulls the grade
    down; the verdict comes from what was measured alone."""
    class_scores: Dict[str, Optional[int]] = {}
    measured: Dict[str, int] = {}
    weights = {}
    for assessment in assessments:
        if assessment.worst_category is None:
            continue
        if assessment.key in _SUBTRACT_ONLY and assessment.worst_category is Category.RECOMMENDED:
            # Groups and signatures only take points away: a class that is all
            # recommended does not enter the mean, so measuring them cannot lift a
            # server above what its versions, suites and certificate earned.
            continue
        score = policy.category_score(assessment.worst_category)
        if score is None:
            continue
        assessment.score = score
        class_scores[assessment.key] = score
        measured[assessment.key] = score
        weights[assessment.key] = policy.class_weight(assessment.key)

    # Only beside something measured: with nothing measured there is nothing to grade.
    points = {key: score * weights[key] for key, score in measured.items()}
    best = max(policy.category_score(category) or 0 for category in Category)
    for key in unmeasured if weights else ():
        class_scores[key] = None
        weights[key] = policy.class_weight(key)
        points[key] = best * weights[key]
    total_weight = sum(weights.values())
    if total_weight == 0:
        return None, None, Verdict.UNKNOWN, None

    base = round(sum(points.values()) / total_weight)

    overall_worst = class_worst(
        [a.worst_category for a in assessments if a.worst_category is not None]
    )
    verdict = _VERDICT_BY_CATEGORY.get(overall_worst, Verdict.UNKNOWN) if overall_worst else (
        Verdict.UNKNOWN
    )

    grade, applied = _apply_caps(
        policy.grade_for(base), assessments, supported, certificate_caps, policy
    )

    breakdown = ScoreBreakdown(
        class_scores=dict(class_scores),
        class_weights=weights,
        total_weight=total_weight,
        base_score=base,
        applied_caps=applied,
        # The score a capped grade stands for: no higher than the top of its band, so
        # a mean over a fleet cannot climb back over the cap that was applied.
        final_score=min(base, policy.grade_ceiling(grade)),
    )
    return base, grade, verdict, breakdown


def _apply_caps(
    grade: str,
    assessments: Sequence[ClassAssessment],
    supported: Sequence[ProtocolSupport],
    certificate_caps: List[str],
    policy: Policy,
) -> Tuple[str, List[str]]:
    supported_ids = {protocol.id for protocol in supported}
    caps = policy.grade_caps()
    has_insecure = any(a.worst_category is Category.INSECURE for a in assessments)
    # Something unrecognised counts as weak here too: never above C (decision 3).
    has_weak = any(a.worst_category in (Category.WEAK, Category.UNKNOWN) for a in assessments)
    active_names = [
        name
        for active, name in [
            (has_insecure, "any_insecure_offered"),
            (has_weak, "any_weak_offered"),
            ("ssl2" in supported_ids, "sslv2_supported"),
            ("ssl3" in supported_ids, "sslv3_supported"),
            (not {"tls1_2", "tls1_3"} & supported_ids, "no_tls12_or_higher"),
            (bool({"tls1_0", "tls1_1"} & supported_ids), "weak_protocol_supported"),
        ]
        if active
    ]
    active_names.extend(certificate_caps)

    applied: List[str] = []
    for name in active_names:
        cap = caps.get(name)
        if cap is not None and name not in applied:
            applied.append(name)
            grade = policy.worse_grade(grade, cap)
    return grade, applied


# --------------------------------------------------------------------------- #
# Suggested configuration
# --------------------------------------------------------------------------- #

#: The server software a ``Server`` header can name, and how the report calls it.
FLAVOUR_NAMES: Dict[str, str] = {"nginx": "nginx", "apache": "Apache"}
_FLAVOUR_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("nginx", re.compile(r"nginx", re.IGNORECASE)),
    ("apache", re.compile(r"apache", re.IGNORECASE)),
)
#: Protocol id -> the token nginx/Apache use for it. Only the versions a suggested
#: line may KEEP are here: anything else is dropped by omission.
_PROTOCOL_TOKENS: Dict[str, str] = {"tls1_2": "TLSv1.2", "tls1_3": "TLSv1.3"}
_DEFAULT_PROTOCOLS = ["TLSv1.2", "TLSv1.3"]
_DEFAULT_CIPHERS = [
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
]
_DEFAULT_GROUPS = ["X25519", "prime256v1", "secp384r1"]
_KEEPABLE = (Category.RECOMMENDED, Category.ACCEPTABLE)
_HSTS_IDS = frozenset({"HTTP-NO-HSTS", "HTTP-WEAK-HSTS", "HTTP-HSTS-NO-SUBDOMAINS"})
_REDIRECT_IDS = frozenset({"HTTP-CLEARTEXT", "HTTP-NO-HTTPS-REDIRECT"})
#: Missing-header finding -> (header, value, comment key). The comment tells the
#: operator what to check before pasting; a bare "safe now" when nothing is to check.
_HEADER_LINES: Tuple[Tuple[str, str, str, str], ...] = (
    ("HTTP-NO-CSP", "Content-Security-Policy", "default-src 'self'", "rep.rec.csp_adjust"),
    ("HTTP-NO-XCTO", "X-Content-Type-Options", "nosniff", "rep.rec.header_safe"),
    ("HTTP-NO-XFO", "X-Frame-Options", "DENY", "rep.rec.xfo"),
    (
        "HTTP-NO-REFERRER-POLICY",
        "Referrer-Policy",
        "strict-origin-when-cross-origin",
        "rep.rec.header_safe",
    ),
)
#: Findings that no server directive closes -- the fix is in the application -- with
#: the comment that says what to change. One comment per group, however many fire.
_COMMENT_ONLY: Tuple[Tuple[frozenset, str], ...] = (
    (
        frozenset({
            "HTTP-CSP-UNSAFE-INLINE", "HTTP-CSP-UNSAFE-EVAL", "HTTP-CSP-BROAD-SCRIPT-SRC",
            "HTTP-CSP-NO-SCRIPT-POLICY", "HTTP-FRAME-ANCESTORS-OPEN",
        }),
        "rep.rec.csp_unsafe",
    ),
    (frozenset({"HTTP-CORS-OPEN", "HTTP-CORS-CREDENTIALED"}), "rep.rec.cors"),
    (frozenset({"HTTP-MIXED-ACTIVE", "HTTP-MIXED-PASSIVE"}), "rep.rec.mixed"),
    (
        frozenset(
            {
                "HTTP-INSECURE-COOKIE",
                "HTTP-COOKIE-NO-HTTPONLY",
                "HTTP-COOKIE-WEAK-SAMESITE",
                "HTTP-COOKIE-PREFIX-INVALID",
            }
        ),
        "rep.rec.cookies",
    ),
)


def server_flavour(http: Optional[HttpSecurity]) -> Tuple[str, bool]:
    """``(flavour, recognised)``: the server software the ``Server`` header names --
    ``nginx`` or ``apache`` -- and whether it was actually recognised. An absent or
    unfamiliar header falls back to nginx, and the block says so."""
    server = http.server if http is not None else ""
    for flavour, pattern in _FLAVOUR_PATTERNS:
        if pattern.search(server):
            return flavour, True
    return "nginx", False


def _is_tls13_suite(name: str) -> bool:
    upper = name.upper()
    return upper.startswith("TLS_AES_") or upper.startswith("TLS_CHACHA20")


def _line(
    nginx: bool,
    nginx_line: str,
    apache_line: str,
    comment: str,
    closes: Iterable[str] = (),
) -> Recommendation:
    """One configuration line in the flavour that applies, split into directive and
    value at the first space. ``closes`` names the findings the line settles, sorted
    so the same scan always writes them in the same order."""
    directive, _, value = (nginx_line if nginx else apache_line).partition(" ")
    return Recommendation(
        directive=directive, value=value, comment=comment, closes=sorted(closes)
    )


def _header_line(
    nginx: bool, name: str, value: str, comment: str, closes: Iterable[str] = ()
) -> Recommendation:
    return _line(
        nginx,
        f'add_header {name} "{value}" always;',
        f'Header always set {name} "{value}"',
        comment,
        closes,
    )


def _implicated(result: TargetResult, kept: Sequence[str]) -> List[str]:
    """``name (VULN-ID, ...)`` for each kept algorithm a matched vulnerability names in
    its evidence: the line keeps it, so it does not close that finding."""
    named: Dict[str, List[str]] = {}
    for match in result.vulnerabilities:
        for item in match.evidence:
            if item in kept:
                ids = named.setdefault(item, [])
                if match.id not in ids:
                    ids.append(match.id)
    return [f"{name} ({', '.join(ids)})" for name, ids in named.items()]


def _protocol_recommendation(
    result: TargetResult, policy: Policy, present: Set[str], nginx: bool, t: Translator
) -> List[Recommendation]:
    closes = present & {"PROTOCOL-WEAK", "PROTOCOL-INSECURE"}
    if not closes:
        return []
    supported = [protocol for protocol in result.protocols if protocol.supported]
    kept = [
        _PROTOCOL_TOKENS[protocol.id]
        for protocol in supported
        if protocol.id in _PROTOCOL_TOKENS
        and policy.classify_protocol(protocol.id).category in _KEEPABLE
    ]
    dropped = [
        protocol.name
        for protocol in supported
        if policy.classify_protocol(protocol.id).category not in _KEEPABLE
    ]
    if kept:
        parts = [t("rep.rec.safe_now"), t("rep.rec.removes", items=", ".join(dropped))]
        missing = [token for token in _DEFAULT_PROTOCOLS if token not in kept]
        if missing:
            parts.append(t("rep.rec.also_recommended", items=", ".join(missing)))
    else:
        kept = list(_DEFAULT_PROTOCOLS)
        parts = [t("rep.rec.none_offered", needs=t("rep.rec.needs_protocols"))]
    return [
        _line(
            nginx,
            f"ssl_protocols {' '.join(kept)};",
            "SSLProtocol -all " + " ".join(f"+{token}" for token in kept),
            " ".join(parts),
            closes,
        )
    ]


def _cipher_recommendation(
    result: TargetResult, present: Set[str], nginx: bool, t: Translator
) -> List[Recommendation]:
    assessment = result.assessment("cipher")
    closes = present & {"CIPHER-WEAK", "CIPHER-INSECURE"}
    if assessment is None or not closes:
        return []
    legacy = [a for a in assessment.algorithms if not _is_tls13_suite(a.name)]
    candidates = [a.name for a in legacy if a.category is Category.RECOMMENDED]
    if not candidates:
        candidates = [a.name for a in legacy if a.category is Category.ACCEPTABLE]
    kept_names = {name for name in candidates if name in OPENSSL_CIPHER_NAMES}
    # Everything the line drops, not only what a finding named: the operator has to know
    # which clients a pasted line turns away, the acceptable suites included (C-03).
    dropped = [a.name for a in legacy if a.name not in kept_names and a.category in _REPORTABLE]
    also = [a.name for a in legacy if a.name not in kept_names and a.category not in _REPORTABLE]
    mapped = [OPENSSL_CIPHER_NAMES[name] for name in candidates if name in OPENSSL_CIPHER_NAMES]
    unmapped = [name for name in candidates if name not in OPENSSL_CIPHER_NAMES]
    parts: List[str] = []
    if mapped:
        # Never empty: a line is only written to close a weak or insecure suite.
        parts += [t("rep.rec.safe_now"), t("rep.rec.removes", items=", ".join(dropped))]
        if also:
            parts.append(t("rep.rec.also_removes", items=", ".join(also)))
        if unmapped:
            parts.append(t("rep.rec.unmapped", items=", ".join(unmapped)))
        still_open = _implicated(result, [n for n in candidates if n in OPENSSL_CIPHER_NAMES])
        if still_open:
            parts.append(t("rep.rec.not_every_finding", items="; ".join(still_open)))
    elif unmapped:
        mapped = list(_DEFAULT_CIPHERS)
        parts.append(t("rep.rec.unnamed_only", items=", ".join(unmapped)))
    else:
        mapped = list(_DEFAULT_CIPHERS)
        parts.append(t("rep.rec.none_offered", needs=t("rep.rec.needs_ciphers")))
    if any(_is_tls13_suite(a.name) for a in assessment.algorithms):
        parts.append(t("rep.rec.tls13_suites"))
    value = ":".join(mapped)
    # The line also closes NO-FORWARD-SECRECY when every suite that raised it goes.
    for match in result.vulnerabilities:
        if match.id == "NO-FORWARD-SECRECY" and not set(match.evidence) & kept_names:
            closes = closes | {match.id}
    return [
        _line(nginx, f"ssl_ciphers {value};", f"SSLCipherSuite {value}", " ".join(parts), closes)
    ]


def _group_recommendation(
    result: TargetResult, policy: Policy, nginx: bool, t: Translator
) -> List[Recommendation]:
    categories = [
        (group.name, policy.classify_group(group.name).category) for group in result.groups
    ]
    dropped = [name for name, category in categories if category in _REPORTABLE]
    if not dropped:
        return []
    kept = [
        OPENSSL_GROUP_NAMES.get(name, name)
        for name, category in categories
        if category is Category.RECOMMENDED
    ]
    if kept:
        comment = f"{t('rep.rec.safe_now')} {t('rep.rec.removes', items=', '.join(dropped))}"
    else:
        kept = list(_DEFAULT_GROUPS)
        comment = t("rep.rec.none_offered", needs=t("rep.rec.needs_groups"))
    value = ":".join(kept)
    return [
        _line(nginx, f"ssl_ecdh_curve {value};", f"SSLOpenSSLConfCmd Curves {value}", comment)
    ]


#: The signature algorithms a server keeps once SHA-1 is gone: ECDSA and RSA (PSS first) with
#: SHA-256 or stronger, in OpenSSL's SignatureAlgorithms syntax.
_SIGNATURE_ALGORITHMS = (
    "ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:"
    "rsa_pss_rsae_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:"
    "RSA+SHA256:RSA+SHA384:RSA+SHA512"
)


def _build_recommendations(
    result: TargetResult, policy: Policy, t: Translator
) -> List[Recommendation]:
    """The configuration lines that would close this target's findings, for the server
    software its ``Server`` header names (nginx, or Apache), each with the caveat to
    read first. Only findings actually present produce a line; a finding no directive
    closes (an application header, a certificate to renew) produces a comment instead,
    so the block never pretends a paste fixes what it does not. Each line also records
    which findings it closes, so a report of many endpoints can group the work by the
    change instead of by the server."""
    present = {finding.id for finding in result.findings}
    flavour, recognised = server_flavour(result.http)
    nginx = flavour == "nginx"
    recs: List[Recommendation] = []
    recs += _protocol_recommendation(result, policy, present, nginx, t)
    recs += _cipher_recommendation(result, present, nginx, t)
    recs += _group_recommendation(result, policy, nginx, t)
    if "TLS-NO-CIPHER-PREFERENCE" in present:
        recs.append(
            _line(
                nginx,
                "ssl_prefer_server_ciphers on;",
                "SSLHonorCipherOrder on",
                t("rep.rec.prefer_order"),
                ["TLS-NO-CIPHER-PREFERENCE"],
            )
        )
    leaf = result.certificate.leaf if result.certificate is not None else None
    stapling = result.features.ocsp_stapling if result.features is not None else None
    if stapling is False and leaf is not None and leaf.ocsp_url:
        recs.append(
            _line(
                nginx,
                "ssl_stapling on;",
                "SSLUseStapling on",
                t("rep.rec.stapling"),
                present & {"OCSP-MUST-STAPLE-VIOLATED"},
            )
        )
        recs.append(
            _line(
                nginx,
                "ssl_stapling_verify on;",
                'SSLStaplingCache "shmcb:logs/ssl_stapling(32768)"',
                "",
            )
        )
    if "TLS-0RTT-ENABLED" in present:
        if nginx:
            recs.append(
                _line(
                    True,
                    "ssl_early_data off;",
                    "",
                    t("rep.rec.early_data"),
                    ["TLS-0RTT-ENABLED"],
                )
            )
        else:
            recs.append(
                Recommendation("", "", t("rep.rec.early_data_apache"), ["TLS-0RTT-ENABLED"])
            )
    if "SIGNATURE-SHA1-FALLBACK" in present:
        recs.append(
            _line(
                nginx,
                f"ssl_conf_command SignatureAlgorithms {_SIGNATURE_ALGORITHMS};",
                f"SSLOpenSSLConfCmd SignatureAlgorithms {_SIGNATURE_ALGORITHMS}",
                t("rep.rec.signature_algorithms"),
                ["SIGNATURE-SHA1-FALLBACK"],
            )
        )
    if "TLS-WEAK-DH-PARAMS" in present:
        recs.append(
            _line(
                nginx,
                "ssl_dhparam /etc/nginx/dhparam.pem;",
                "SSLOpenSSLConfCmd DHParameters /etc/ssl/dhparam.pem",
                t("rep.rec.dhparam"),
                ["TLS-WEAK-DH-PARAMS"],
            )
        )
    if present & _HSTS_IDS:
        recs.append(
            _header_line(
                nginx,
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
                t("rep.rec.hsts"),
                present & _HSTS_IDS,
            )
        )
    for identifier, header, value, comment_key in _HEADER_LINES:
        if identifier in present:
            recs.append(_header_line(nginx, header, value, t(comment_key), [identifier]))
    for group, comment_key in _COMMENT_ONLY:
        if present & group:
            recs.append(Recommendation("", "", t(comment_key), sorted(present & group)))
    if present & _REDIRECT_IDS:
        host = result.target.effective_sni or result.target.host
        recs.append(
            _line(
                nginx,
                "return 301 https://$host$request_uri;",
                f"Redirect permanent / https://{host}/",
                t("rep.rec.redirect"),
                present & _REDIRECT_IDS,
            )
        )
    certificate_ids = sorted(identifier for identifier in present if identifier.startswith("CERT-"))
    if certificate_ids:
        comment = t("rep.rec.not_config", items=", ".join(certificate_ids))
        recs.append(Recommendation("", "", comment, certificate_ids))
    if recs and not recognised:
        recs.insert(
            0, Recommendation("", "", t("rep.rec.flavour_unknown", software=FLAVOUR_NAMES[flavour]))
        )
    return recs
