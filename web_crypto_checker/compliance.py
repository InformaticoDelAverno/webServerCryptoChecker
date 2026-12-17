"""Measuring a server against published TLS profiles.

A profile is a document somebody else maintains -- Mozilla's server-side TLS,
NIST SP 800-52, PCI DSS, the CIS web-server benchmarks -- so each lives in its
own JSON file under ``data/profiles/`` and is evaluated, never compiled in. A
profile says which protocol versions it permits, which cipher-suite shapes it
forbids or which exact suites it authorises, which key-exchange groups and
signature algorithms it allows, how strong a certificate key (and the effective
security strength) must be, and whether the HTTP layer must assert HSTS or the
server must staple OCSP. Evaluation reports every requirement the server failed,
and says *not assessed* rather than *pass* when the scan could not see enough to
judge -- an unrun check that reads as conformance is worse than no check at all.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .i18n import DEFAULT_LANGUAGE, Translator, sized_algorithm
from .messages import MESSAGES
from .models import (
    CertificateChain,
    CertificateInfo,
    ComplianceResult,
    ComplianceStatus,
    ComplianceViolation,
    TargetResult,
    TlsCompressionStatus,
    TrustStatus,
)
from .tls.constants import NAMED_GROUPS, cipher_suite_tags


class ComplianceError(Exception):
    """A profile file could not be read or parsed."""


@dataclass
class Profile:
    """One published rule set, loaded from a profile file."""

    id: str
    name: str
    authority: str = ""
    kind: str = "algorithm-strength"
    """``algorithm-strength`` (the default: check what the server offers against the
    document's rules) or ``policy-conformance`` (check what the server offers against
    this tool's own policy categories -- for a standard that names no algorithms)."""
    edition: str = ""
    edition_id: str = ""
    """The short name the edition answers to: ``--profile <id>@<edition_id>``. It
    is the file the edition lives in (without ``.json``) and nothing else."""
    current: bool = True
    """Whether this is the edition in force, which a bare ``--profile <id>`` gets."""
    reference: str = ""
    url: str = ""
    summary: str = ""
    summaries: Dict[str, str] = field(default_factory=dict)
    references: Dict[str, str] = field(default_factory=dict)
    """The passage encoded (``reference``) in other languages: the document's own
    titles and section numbers stay, the words around them are translated."""
    authorities: Dict[str, str] = field(default_factory=dict)
    """The authority in other languages, when it names a country (``ANSSI (Francia)``)."""
    """The summary in other languages (``{"es": ...}``): a description, so translated,
    unlike the name, which is the standard's own and never is."""
    editions: Dict[str, str] = field(default_factory=dict)
    """The edition in other languages, when the tool words it (``FIPS 140-3 anexo A``):
    figures and dates are neutral and stay; a word around them is translated."""
    notes: str = ""
    translated_notes: Dict[str, str] = field(default_factory=dict)
    """The notes on how the document was encoded, in other languages (norm 55): the
    document's own words stay as published, between quotation marks."""
    allowed_protocols: Optional[List[str]] = None
    disallowed_protocols: List[str] = field(default_factory=list)
    disallowed_cipher_tags: List[str] = field(default_factory=list)
    allowed_cipher_suites: Optional[List[str]] = None
    """An allowlist of exact IANA cipher-suite names. A document that publishes a table
    of authorised suites (BSI Table 3/13, CCN-STIC-807 Tables 4-1/4-2, CNSA, FIPS) is
    encoded here rather than by shape-tag, because a tag cannot tell AES from ChaCha20."""
    allowed_groups: Optional[List[str]] = None
    disallowed_groups: List[str] = field(default_factory=list)
    allowed_signature_algorithms: Optional[List[str]] = None
    disallowed_signature_algorithms: List[str] = field(default_factory=list)
    min_rsa_bits: Optional[int] = None
    min_ec_bits: Optional[int] = None
    disallow_sha1_certificate: bool = False
    """Refuse a SHA-1 -- or weaker: MD5, MD4, MD2 -- signature on any certificate a
    client has to rely on (the leaf, every non-anchor intermediate, an alternate)."""
    allowed_certificate_key_types: Optional[List[str]] = None
    """The leaf key types the document authorises (``rsa``, ``ecdsa``, ``eddsa``)."""
    required_certificate_key_types: Optional[List[str]] = None
    """Key types at least one of the server's leaves must have: SP 800-52r2 3.2 wants
    "at a minimum" an RSA or an ECDSA certificate, and allows others only beside it."""
    allowed_certificate_signatures: Optional[List[str]] = None
    """The leaf signature algorithms the document authorises, by the parser's names."""
    require_valid_certificate: bool = False
    """The certificate must validate: trusted, within its dates, for this name, not
    revoked, with a usage that allows TLS server authentication."""
    min_group_order_bits: Optional[int] = None
    """The smallest elliptic-curve group order (in bits) the key exchange may use:
    ANSSI's RègleCourbeElliptiqueGFp (250), Mozilla's ``ecdh_param_size`` (256, read as the
    curve size: 5.7 lists X25519, whose order is 252 bits, at that size). A finite-field
    group is judged by ``min_dh_bits``, a hybrid post-quantum one by neither."""
    min_dh_bits: Optional[int] = None
    """The smallest finite-field DH prime a DHE suite may negotiate."""
    require_no_compression: bool = False
    require_secure_renegotiation: bool = False
    forbid_vulnerabilities: List[str] = field(default_factory=list)
    """Severities of a confirmed vulnerability (wire or active probe) that break the
    profile: a document that requires a secure configuration is not met by a server an
    attacker can read the memory of."""
    min_security_strength: Optional[int] = None
    """The minimum effective security strength in bits the server must reach, read from
    ``result.security_strength`` (NIST SP 800-57 Part 1). ``None`` when the document
    states no single figure (ANSSI publishes none on purpose)."""
    require_hsts: bool = False
    hsts_min_age: Optional[int] = None
    require_ocsp_stapling: bool = False
    forbidden_local_categories: List[str] = field(default_factory=list)
    """For a ``policy-conformance`` profile: the local-policy categories (``weak``,
    ``insecure``) that any offered algorithm falling into is a non-conformance."""

    def summary_in(self, language: str) -> str:
        """The summary in ``language``, falling back to the English one."""
        return self.summaries.get(language) or self.summary

    def reference_in(self, language: str) -> str:
        """The passage encoded in ``language``, falling back to the English one."""
        return self.references.get(language) or self.reference

    def notes_in(self, language: str) -> str:
        """The notes on how the document was encoded, in ``language`` (norm 55: a report
        in another language says as much as an English one), falling back to English."""
        return self.translated_notes.get(language) or self.notes

    def edition_in(self, language: str) -> str:
        """The edition in ``language``, falling back to the English one."""
        return self.editions.get(language) or self.edition

    def authority_in(self, language: str) -> str:
        """The authority in ``language``, falling back to the English one."""
        return self.authorities.get(language) or self.authority


def default_profiles_directory() -> Path:
    return Path(__file__).resolve().parent / "data" / "profiles"


def _profile_from(
    data: dict, profile_id: str, edition_id: str = "", current: bool = True
) -> Profile:
    protocols = data.get("protocols", {})
    cipher_tags = data.get("cipher_tags", {})
    cipher_suites = data.get("cipher_suites", {})
    groups = data.get("groups", {})
    signatures = data.get("signature_algorithms", {})
    certificate = data.get("certificate", {})
    hsts = data.get("hsts", {})
    ocsp = data.get("ocsp_stapling", {})
    return Profile(
        id=profile_id,
        name=data["name"],
        authority=data.get("authority", ""),
        kind=data.get("kind", "algorithm-strength"),
        edition=data.get("edition", ""),
        edition_id=edition_id,
        current=current,
        reference=data.get("reference", ""),
        url=data.get("url", ""),
        summary=data.get("summary", ""),
        summaries=dict(data.get("summaries", {})),
        references=dict(data.get("references", {})),
        authorities=dict(data.get("authorities", {})),
        editions=dict(data.get("editions", {})),
        notes=data.get("notes", ""),
        translated_notes=dict(data.get("translated_notes", {})),
        allowed_protocols=protocols.get("allow"),
        disallowed_protocols=list(protocols.get("disallow", [])),
        disallowed_cipher_tags=list(cipher_tags.get("disallow", [])),
        allowed_cipher_suites=cipher_suites.get("allow"),
        allowed_groups=groups.get("allow"),
        disallowed_groups=list(groups.get("disallow", [])),
        min_group_order_bits=groups.get("min_order_bits"),
        allowed_signature_algorithms=signatures.get("allow"),
        disallowed_signature_algorithms=list(signatures.get("disallow", [])),
        min_rsa_bits=certificate.get("min_rsa_bits"),
        min_ec_bits=certificate.get("min_ec_bits"),
        disallow_sha1_certificate=bool(certificate.get("disallow_sha1", False)),
        allowed_certificate_key_types=certificate.get("allowed_key_types"),
        required_certificate_key_types=certificate.get("required_key_types"),
        allowed_certificate_signatures=certificate.get("allowed_signatures"),
        require_valid_certificate=bool(certificate.get("require_valid", False)),
        min_dh_bits=data.get("dh", {}).get("min_bits"),
        require_no_compression=bool(data.get("compression", {}).get("forbid", False)),
        require_secure_renegotiation=bool(
            data.get("renegotiation", {}).get("require_secure", False)
        ),
        forbid_vulnerabilities=list(data.get("vulnerabilities", {}).get("forbid", [])),
        min_security_strength=data.get("minimum_security_strength"),
        require_hsts=bool(hsts.get("require", False)),
        hsts_min_age=hsts.get("min_age"),
        require_ocsp_stapling=bool(ocsp.get("require", False)),
        forbidden_local_categories=list(data.get("forbid_local_categories", [])),
    )


_EDITION_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]*$")


def _load_profile_directory(location: Path) -> Tuple[Dict[str, Profile], Dict[str, Profile]]:
    """One directory per profile, one file per edition.

    A standard is a document someone else revises on their own calendar, so an
    edition is a file that can be added and asked for by name -- ``id@edition`` --
    rather than a paragraph edited in place. Returns the edition in force per id,
    and every edition keyed ``id@edition``.
    """
    current_by_id: Dict[str, Profile] = {}
    all_editions: Dict[str, Profile] = {}
    for folder in sorted(p for p in location.iterdir() if p.is_dir()):
        profile_id = folder.name
        editions: Dict[str, Profile] = {}
        for path in sorted(folder.glob("*.json")):
            edition_id = path.stem
            if not _EDITION_NAME.match(edition_id):
                raise ComplianceError(
                    f"profiles/{profile_id}/{path.name}: an edition is named by its "
                    "file, so use lower-case letters, digits, dots and dashes"
                )
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ComplianceError(f"cannot read profile {path}: {exc}") from exc
            editions[edition_id] = _profile_from(
                data, profile_id, edition_id=edition_id, current=bool(data.get("current", False))
            )
        if not editions:
            continue
        _mark_edition_in_force(profile_id, editions)
        for edition_id, profile in editions.items():
            all_editions[f"{profile_id}@{edition_id}"] = profile
            if profile.current:
                current_by_id[profile_id] = profile
    return current_by_id, all_editions


def _mark_edition_in_force(profile_id: str, editions: Dict[str, Profile]) -> None:
    """Which edition a bare ``--profile <id>`` means. With one there is nothing to
    decide; with more than one the file has to say, because which edition is in
    force is exactly what a compliance tool must not guess."""
    if len(editions) == 1:
        only = next(iter(editions))
        editions[only] = replace(editions[only], current=True)
        return
    declared = [edition_id for edition_id, profile in editions.items() if profile.current]
    if len(declared) != 1:
        which = "none" if not declared else "several (" + ", ".join(sorted(declared)) + ")"
        raise ComplianceError(
            f"profiles/{profile_id} has {len(editions)} editions and {which} declare "
            '"current": true; exactly one must be in force'
        )


def load_profiles(directory: Optional[Path] = None) -> Dict[str, Profile]:
    """The edition in force of every profile, keyed by profile id."""
    location = directory or default_profiles_directory()
    return _load_profile_directory(location)[0]


def load_profile_editions(directory: Optional[Path] = None) -> Dict[str, Profile]:
    """Every edition of every profile, keyed ``id@edition`` -- for ``--profile id@edition``."""
    location = directory or default_profiles_directory()
    return _load_profile_directory(location)[1]


@lru_cache(maxsize=1)
def _official_names() -> Dict[str, str]:
    """The official name of every profile this build ships, keyed by id."""
    return {profile_id: profile.name for profile_id, profile in load_profiles().items()}


def profile_label(profile_id: str, name: Optional[str] = None) -> str:
    """A profile as every human-facing line names it: its official name with its id in
    parentheses -- «ANSSI-PG-083 (anssi)» -- never the id alone. ``name`` is the one the
    report carries; without it, the name this build knows; an id nobody names (a
    profile from another build) is said as it came."""
    name = name or _official_names().get(profile_id)
    return f"{name} ({profile_id})" if name and name != profile_id else profile_id


def _protocol_violations(
    supported: List[str], profile: Profile, violations: List[ComplianceViolation], t: Translator
) -> None:
    for protocol_id in supported:
        if profile.allowed_protocols is not None and protocol_id not in profile.allowed_protocols:
            violations.append(
                ComplianceViolation("protocol", protocol_id, t("cmp.not_permitted"))
            )
        elif protocol_id in profile.disallowed_protocols:
            violations.append(ComplianceViolation("protocol", protocol_id, t("cmp.disallowed")))


#: What every SSL 2.0 cipher is, whichever of them the server picked: SSL 2.0 has no
#: other MAC or key derivation than MD5 (all seven are ``SSL_CK_*_WITH_MD5``), so the
#: cipher rules of a profile meet it even though it is not a TLS suite (R2-A-03).
SSL2_CIPHERS = "SSL 2.0 (*_WITH_MD5)"


def _ssl2_violation(
    result: TargetResult, profile: Profile, violations: List[ComplianceViolation], t: Translator
) -> None:
    if not any(p.id == "ssl2" and p.supported for p in result.protocols):
        return
    tags = ["md5"] + (["export"] if result.sslv2_export_ciphers else [])
    offending = sorted(tag for tag in tags if tag in profile.disallowed_cipher_tags)
    if offending:
        reason = t("cmp.disallowed_tags", tags=", ".join(offending))
        violations.append(ComplianceViolation("cipher", SSL2_CIPHERS, reason))
    elif profile.allowed_cipher_suites is not None:
        # No list of authorised suites names an SSL 2.0 cipher: none is a TLS suite.
        violations.append(ComplianceViolation("cipher", SSL2_CIPHERS, t("cmp.not_authorised")))


def _cipher_violations(
    result: TargetResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    _ssl2_violation(result, profile, violations, t)
    allow = profile.allowed_cipher_suites
    for suite in result.cipher_suites:
        offending = sorted(
            tag for tag in cipher_suite_tags(suite.name) if tag in profile.disallowed_cipher_tags
        )
        if offending:
            reason = t("cmp.disallowed_tags", tags=", ".join(offending))
            violations.append(ComplianceViolation("cipher", suite.name, reason))
        elif allow is not None and suite.name not in allow:
            violations.append(
                ComplianceViolation("cipher", suite.name, t("cmp.not_authorised"))
            )
    if allow is not None and not result.cipher_suites:
        unverified.append(t("cmp.unv.ciphers"))


def _group_violations(
    result: TargetResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    allow = profile.allowed_groups
    for group in result.groups:
        if allow is not None and group.name not in allow:
            violations.append(
                ComplianceViolation("group", group.name, t("cmp.not_permitted"))
            )
        elif group.name in profile.disallowed_groups:
            violations.append(ComplianceViolation("group", group.name, t("cmp.disallowed")))
    if allow is not None and not result.groups:
        unverified.append(t("cmp.unv.groups"))
    refused = {v.subject for v in violations if v.algorithm_class == "group"}
    for group in result.groups:
        name = group.name.lower()
        if _is_post_quantum(group.name) or group.name in refused:
            # A post-quantum half is not a discrete-logarithm group; a group already not
            # permitted is not reported a second time for its size.
            continue
        if name.startswith("ffdhe") and profile.min_dh_bits is not None:
            if int(name[5:]) < profile.min_dh_bits:
                violations.append(ComplianceViolation(
                    "group", group.name, t("cmp.below_bits", bits=profile.min_dh_bits)))
        elif not name.startswith("ffdhe") and profile.min_group_order_bits is not None:
            # The order of a curve is about twice its security strength (SP 800-57 pt 1,
            # Table 2); a curve whose size this tool does not know is not taken as large.
            bits = group.bits or _GROUP_BITS.get(group.name)
            order = 2 * bits if bits else 0
            if order < profile.min_group_order_bits:
                violations.append(ComplianceViolation(
                    "group", group.name,
                    t("cmp.below_bits", bits=profile.min_group_order_bits)))


#: The strength of every group this tool knows, by name: a result read back without it.
_GROUP_BITS = {group.name: group.bits for group in NAMED_GROUPS}


def _is_post_quantum(name: str) -> bool:
    """Whether a group is a hybrid with a post-quantum key encapsulation (ML-KEM, Kyber)."""
    upper = name.upper()
    return "MLKEM" in upper or "KYBER" in upper


def _signature_violations(
    result: TargetResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    allow = profile.allowed_signature_algorithms
    for name in result.signature_algorithms:
        if allow is not None and name not in allow:
            violations.append(
                ComplianceViolation("signature", name, t("cmp.not_permitted"))
            )
        elif name in profile.disallowed_signature_algorithms:
            violations.append(ComplianceViolation("signature", name, t("cmp.disallowed")))
    if allow is not None and not result.signature_algorithms:
        unverified.append(t("cmp.unv.signatures"))


#: What a certificate a client may be handed shows when it does not validate. One of
#: these on the result is a certificate a browser rejects.
_INVALID_CERTIFICATE_FINDINGS = frozenset({
    "CERT-EXPIRED", "CERT-NOT-YET-VALID", "CERT-HOSTNAME-MISMATCH", "CERT-CHAIN-EXPIRED",
    "CERT-EKU-NO-SERVER-AUTH", "CERT-UNTRUSTED", "CERT-REVOKED", "CERT-BAD-SIGNATURE",
    "CERT-KEY-USAGE", "CERT-ROCA", "CERT-RSA-EXPONENT", "CERT-ALTERNATE-INVALID",
})
_KEY_TYPE_FAMILY = {"RSA": "rsa", "EC": "ecdsa", "Ed25519": "eddsa", "Ed448": "eddsa",
                    "DSA": "dsa"}
_WEAK_HASHES = ("sha1", "md5", "md4", "md2")


def _relied_on(result: TargetResult) -> List[CertificateInfo]:
    """Every certificate a client may have to rely on: each leaf it can be handed (the
    default and the alternate) and their non-anchor intermediates."""
    relied: List[CertificateInfo] = []
    for chain in (result.certificate, result.alternate_certificate):
        if chain is not None and chain.leaf is not None:
            relied.append(chain.leaf)
            relied.extend(cert for cert in chain.certificates[1:] if not cert.is_self_signed)
    return relied


def _leaves(result: TargetResult) -> List[CertificateInfo]:
    return [
        chain.leaf
        for chain in (result.certificate, result.alternate_certificate)
        if chain is not None and chain.leaf is not None
    ]


def _key_size_violations(
    certificate: CertificateInfo,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    minimum = {"RSA": profile.min_rsa_bits, "DSA": profile.min_rsa_bits,
               "EC": profile.min_ec_bits}.get(certificate.key_type)
    sized = profile.min_rsa_bits or profile.min_ec_bits
    if certificate.key_type in ("Ed25519", "Ed448") or not sized:
        return
    if certificate.key_type not in ("RSA", "EC", "DSA") or certificate.key_bits is None:
        # A key the tool cannot size is not a key that meets the minimum.
        unverified.append(t("cmp.unv.key_size", subject=certificate.subject or "-"))
        return
    if minimum and certificate.key_bits < minimum:
        violations.append(
            ComplianceViolation(
                "certificate",
                f"{certificate.subject}: "
                + t("rep.con.key_bits", type=certificate.key_type, bits=certificate.key_bits),
                t("cmp.below_bits", bits=minimum),
            )
        )


def _certificate_violations(
    result: TargetResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    requires_certificate = bool(
        profile.min_rsa_bits or profile.min_ec_bits or profile.disallow_sha1_certificate
        or profile.allowed_certificate_key_types or profile.allowed_certificate_signatures
        or profile.required_certificate_key_types or profile.require_valid_certificate
    )
    chain = result.certificate
    if chain is None or chain.leaf is None:
        # A certificate requirement that was never measured is not met -- it is skipped; passing it
        # silently is how a scanner certifies a service it never understood (see evaluate_profile).
        if requires_certificate:
            unverified.append(t("cmp.unv.certificate"))
        return
    for certificate in _relied_on(result):
        _key_size_violations(certificate, profile, violations, unverified, t)
        if profile.disallow_sha1_certificate:
            name = certificate.signature_algorithm.lower()
            if not name:
                unverified.append(t("cmp.unv.sha1"))
            elif any(weak in name for weak in _WEAK_HASHES):
                violations.append(
                    ComplianceViolation(
                        "certificate",
                        f"{certificate.subject}: {certificate.signature_algorithm}",
                        t("cmp.sha1"),
                    )
                )
    for leaf in _leaves(result):
        allowed_types = profile.allowed_certificate_key_types
        if allowed_types is not None and _KEY_TYPE_FAMILY.get(leaf.key_type) not in allowed_types:
            violations.append(
                ComplianceViolation(
                    "certificate", f"{leaf.subject}: {leaf.key_type}",
                    t("cmp.key_type_not_allowed", allowed=", ".join(allowed_types)),
                )
            )
        allowed_signatures = profile.allowed_certificate_signatures
        if allowed_signatures is not None and leaf.signature_algorithm not in allowed_signatures:
            violations.append(
                ComplianceViolation(
                    "certificate", f"{leaf.subject}: {leaf.signature_algorithm}",
                    t("cmp.signature_not_allowed"),
                )
            )
    required_types = profile.required_certificate_key_types
    if required_types is not None and not any(
        _KEY_TYPE_FAMILY.get(leaf.key_type) in required_types for leaf in _leaves(result)
    ):
        violations.append(
            ComplianceViolation(
                "certificate",
                ", ".join(f"{leaf.subject}: {leaf.key_type}" for leaf in _leaves(result)),
                t("cmp.key_type_required", required=", ".join(required_types)),
            )
        )
    if profile.require_valid_certificate:
        invalid = sorted(
            finding.id for finding in result.findings
            if finding.id in _INVALID_CERTIFICATE_FINDINGS
        )
        if invalid:
            violations.append(
                ComplianceViolation("certificate", ", ".join(invalid), t("cmp.invalid_certificate"))
            )
        elif chain.trust in (TrustStatus.NOT_CHECKED, TrustStatus.UNKNOWN):
            unverified.append(t("cmp.unv.trust"))


def _handshake_violations(
    result: TargetResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    """DH size, compression, renegotiation and confirmed vulnerabilities: what the
    server does with the algorithms, which a document that requires a secure
    configuration rules on as well."""
    features = result.features
    if profile.min_dh_bits is not None and any(
        "DHE_" in suite.name and "ECDHE" not in suite.name for suite in result.cipher_suites
    ):
        bits = features.dh_prime_bits if features is not None else None
        if bits is None:
            unverified.append(t("cmp.unv.dh", bits=profile.min_dh_bits))
        elif bits < profile.min_dh_bits:
            violations.append(
                ComplianceViolation(
                    "group", t("rep.con.key_bits", type="DHE", bits=bits),
                    t("cmp.below_bits", bits=profile.min_dh_bits),
                )
            )
    if profile.require_no_compression:
        if result.compression is TlsCompressionStatus.ENABLED:
            violations.append(
                ComplianceViolation("protocol", t("rep.class.compression"), t("cmp.compression"))
            )
        elif result.compression is TlsCompressionStatus.UNKNOWN and _speaks_legacy(result):
            unverified.append(t("cmp.unv.compression"))
    if profile.require_secure_renegotiation and _speaks_legacy(result):
        secure = features.secure_renegotiation if features is not None else None
        if secure is False:
            violations.append(
                ComplianceViolation("protocol", "renegotiation_info", t("cmp.renegotiation"))
            )
        elif secure is None:
            unverified.append(t("cmp.unv.renegotiation"))
    if profile.forbid_vulnerabilities:
        for match in result.vulnerabilities:
            confirmed = getattr(match, "confirmed", True)
            if confirmed and match.severity.value in profile.forbid_vulnerabilities:
                violations.append(
                    ComplianceViolation(
                        "vulnerability", match.id,
                        t("cmp.vulnerability", severity=t(f"rep.severity.{match.severity.value}")),
                    )
                )


def _speaks_legacy(result: TargetResult) -> bool:
    """Whether a version below TLS 1.3 was negotiated, where compression and
    renegotiation exist at all."""
    return any(p.supported and p.id != "tls1_3" for p in result.protocols)


def _strength_violation(
    result: TargetResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    minimum = profile.min_security_strength
    if minimum is None:
        return
    strength = result.security_strength
    if strength is None or strength.effective_bits is None:
        unverified.append(t("cmp.unv.strength", bits=minimum))
        return
    if strength.effective_bits < minimum:
        violations.append(
            ComplianceViolation(
                "strength",
                t("cmp.effective_strength", bits=strength.effective_bits),
                t("cmp.below_bits", bits=minimum),
            )
        )


def _http_violations(
    result: TargetResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    if profile.require_hsts:
        http = result.http
        if http is None or not http.reached:
            unverified.append(t("cmp.unv.hsts"))
        elif http.hsts is None:
            violations.append(
                ComplianceViolation("http", "Strict-Transport-Security", t("cmp.no_hsts"))
            )
        elif profile.hsts_min_age is not None and (
            http.hsts_max_age is None or http.hsts_max_age < profile.hsts_min_age
        ):
            got = http.hsts_max_age if http.hsts_max_age is not None else 0
            violations.append(
                ComplianceViolation(
                    "http", "Strict-Transport-Security",
                    t("cmp.hsts_max_age", got=got, bits=profile.hsts_min_age),
                )
            )
    if profile.require_ocsp_stapling:
        features = result.features
        if features is None or features.ocsp_stapling is None:
            unverified.append(t("cmp.unv.stapling"))
        elif not features.ocsp_stapling:
            violations.append(
                ComplianceViolation(
                    "certificate", t("cmp.subject.ocsp_stapling"), t("cmp.no_stapling")
                )
            )


def _local_policy_violations(
    result: TargetResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    if not result.assessments:
        unverified.append(t("cmp.unv.local"))
        return
    forbidden = set(profile.forbidden_local_categories)
    for assessment in result.assessments:
        flagged = False
        for algorithm in assessment.algorithms:
            if algorithm.category.value in forbidden:
                flagged = True
                violations.append(
                    ComplianceViolation(
                        assessment.key, sized_algorithm(algorithm.name, t),
                        t("cmp.local_category", category=_category(algorithm.category.value, t)),
                    )
                )
        worst = assessment.worst_category
        if not flagged and worst is not None and worst.value in forbidden:
            # The class is worse than any of its algorithms: an invalid certificate is
            # insecure under the local policy however good its key.
            violations.append(
                ComplianceViolation(
                    assessment.key, assessment.preferred or assessment.key,
                    t("cmp.local_category", category=_category(worst.value, t)),
                )
            )


def _category(value: str, t: Translator) -> str:
    """A local-policy category as the reader's language names it: the label of the
    report's badges (``reporting.labels.category_label``), never the internal code."""
    return t("rep.category." + value.replace("-", "_"))


#: The inputs every protocol and suite rule reads.
_OFFER = ("protocol", "sslv2", "ciphers", "negotiation")
_CERTIFICATE = ("certificate", "alternate_certificate")
_SIGNATURES = ("signatures", "feature:sha1_signature_fallback")
_GROUPS = ("groups",)
_DH = ("groups", "feature:dh_prime_bits")

#: Every rule a profile can make -- the :class:`Profile` field that states it -- and the
#: inputs it reads: the labels of ``TargetResult.unmeasured`` (``kind`` or
#: ``kind:detail``) and the ones :func:`unmeasured_inputs` adds (the active probes not
#: sent, the revocation not asked or not settled). A rule whose input was not measured is
#: not met, it is skipped: the profile is "not assessed", never "pass" (R3-A-02, R5-A-01).
#: A test checks every rule field is here.
RULE_INPUTS: Dict[str, Tuple[str, ...]] = {
    "allowed_protocols": _OFFER,
    "disallowed_protocols": _OFFER,
    "disallowed_cipher_tags": _OFFER,
    "allowed_cipher_suites": _OFFER,
    "allowed_groups": _OFFER + _GROUPS,
    "disallowed_groups": _OFFER + _GROUPS,
    "min_group_order_bits": _OFFER + _GROUPS,
    "min_dh_bits": _OFFER + _DH,
    "allowed_signature_algorithms": _OFFER + _SIGNATURES,
    "disallowed_signature_algorithms": _OFFER + _SIGNATURES,
    "min_rsa_bits": _OFFER + _CERTIFICATE,
    "min_ec_bits": _OFFER + _CERTIFICATE,
    "disallow_sha1_certificate": _OFFER + _CERTIFICATE,
    "allowed_certificate_key_types": _OFFER + _CERTIFICATE,
    "required_certificate_key_types": _OFFER + _CERTIFICATE,
    "allowed_certificate_signatures": _OFFER + _CERTIFICATE,
    "require_valid_certificate": _OFFER + _CERTIFICATE + ("aia", "revocation", "trust"),
    "require_no_compression": (*_OFFER, "compression"),
    "require_secure_renegotiation": (*_OFFER, "feature:secure_renegotiation"),
    "forbid_vulnerabilities": (*_OFFER, "active"),
    "min_security_strength": _OFFER + _GROUPS + _DH + _SIGNATURES + _CERTIFICATE,
    "require_hsts": (*_OFFER, "http"),
    "hsts_min_age": (*_OFFER, "http"),
    "require_ocsp_stapling": (*_OFFER, "feature:ocsp_stapling"),
    # The tool's own policy judges every algorithm the scan reads, and the certificate by
    # its class -- an invalid one (revoked, untrusted, a chain it could not complete) is
    # "insecure" however good its key (R6-A-03).
    "forbidden_local_categories": (
        _OFFER + _GROUPS + _DH + _SIGNATURES + _CERTIFICATE + ("aia", "revocation", "trust")),
}


def _rule_set(profile: Profile, name: str) -> bool:
    value = getattr(profile, name)
    return value is not None and value is not False and value != []


def _depends_on(label: str, profile: Profile) -> bool:
    """Whether a rule of ``profile`` reads what the scan's ``label`` (an id of
    ``TargetResult.unmeasured``, or one :func:`unmeasured_inputs` adds) would have
    measured. Every profile judges the versions and suites offered."""
    kind = label.partition(":")[0]
    return kind in _OFFER or any(
        _rule_set(profile, name) and (label in inputs or kind in inputs)
        for name, inputs in RULE_INPUTS.items()
    )


#: The versions the active probes speak (TLS 1.3 has no Heartbleed, CCS or ROBOT to find).
_ACTIVE_PROBED = ("ssl3", "tls1_0", "tls1_1", "tls1_2")


def _revocation_input(result: TargetResult, t: Translator) -> Optional[str]:
    """Why the revocation of a chain the server serves is not known -- the default one or
    the alternate (R6-A-01) -- or ``None`` when it is (or there is nothing anyone could
    ask: no certificate names a responder or a list). Without ``--active`` nothing was
    asked, unless the server stapled an authentic answer for its leaf and no intermediate
    names one; with it, a leaf or an intermediate whose answer settled nothing, or a chain
    whose leaf names one and was never asked (a report saved before it was)
    (R5-A-01/03)."""
    if "revocation" in result.unmeasured:
        return None
    for chain in (result.certificate, result.alternate_certificate):
        reason = _chain_revocation(chain, result.active_probes is True, t)
        if reason is not None:
            return reason
    return None


def _chain_revocation(
    chain: Optional[CertificateChain], active: bool, t: Translator
) -> Optional[str]:
    if chain is None or not chain.certificates:
        return None
    askable = [
        certificate for index, certificate in enumerate(chain.certificates)
        if not certificate.is_self_signed
        and (certificate.ocsp_url or certificate.ocsp_urls or certificate.crl_urls)
        and not (index == 0 and chain.stapled_ocsp in ("good", "revoked"))
    ]
    if not active:
        return t("cmp.unv.revocation") if askable else None
    revocation = chain.revocation
    if revocation is None and askable and askable[0] is chain.certificates[0]:
        return t("cmp.unv.revocation")  # the leaf names one and was never asked
    leaf_unknown = revocation is not None and revocation.checked and not (
        {"good", "revoked"} & {revocation.ocsp, revocation.crl})
    if leaf_unknown or chain.revocation_unknown_intermediates:
        return t("cmp.unv.revocation_unknown")
    return None


def unmeasured_inputs(result: TargetResult, t: Translator) -> List[Tuple[str, str]]:
    """Every input of a profile rule the scan did not measure, as ``(label, reason)``:
    the probes cut or lost (``TargetResult.unmeasured``), the active probes not sent to a
    TLS 1.2-or-older endpoint, and a revocation not asked or not settled. The one list
    every rule consults through :data:`RULE_INPUTS` (R5-A-01)."""
    from .scanner import describe_unmeasured  # the scanner imports this module

    inputs = [(label, t("cmp.unv.unmeasured", what=describe_unmeasured(label, t)))
              for label in getattr(result, "unmeasured", [])]
    legacy = any(p.supported and p.id in _ACTIVE_PROBED for p in result.protocols)
    if legacy and result.active_probes is not True and not any(
            label.partition(":")[0] == "active" for label, _ in inputs):
        # Heartbleed, CCS injection and ROBOT are confirmed by the active probes only.
        inputs.append(("active", t("cmp.unv.active")))
    revocation = _revocation_input(result, t)
    if revocation is not None:
        inputs.append(("revocation", revocation))
    return inputs


def _unmeasured_inputs(
    result: TargetResult, profile: Profile, unverified: List[str], t: Translator
) -> None:
    """R3-A-02, R5-A-01: a rule that reads something the scan did not measure has not
    been met, it has been skipped -- whatever the rest says. A violation still settles
    the profile; without one, it is "not assessed", never "pass"."""
    for label, reason in unmeasured_inputs(result, t):
        if _depends_on(label, profile) and reason not in unverified:
            unverified.append(reason)


def evaluate_profile(
    result: TargetResult, profile: Profile, t: Optional[Translator] = None
) -> ComplianceResult:
    """Evaluate one server against one profile.

    ``t`` is the report's translator: the reasons a violation or an unverified
    requirement carries are prose, and come out in the report's language (English
    when absent). Ids, subjects and statuses stay as they are.
    """
    if t is None:
        t = Translator(DEFAULT_LANGUAGE, MESSAGES)
    outcome = ComplianceResult(
        profile_id=profile.id,
        name=profile.name,
        authority=profile.authority_in(t.language),
        reference=profile.reference_in(t.language),
        edition=profile.edition_in(t.language),
        url=profile.url,
        summary=profile.summary_in(t.language),
        notes=profile.notes_in(t.language),
        kind=profile.kind,
    )

    supported = [protocol.id for protocol in result.protocols if protocol.supported]
    if not supported:
        outcome.status = ComplianceStatus.NOT_ASSESSED
        outcome.unverified = [t("cmp.unv.no_protocols")]
        return outcome

    violations: List[ComplianceViolation] = []
    unverified: List[str] = []

    if profile.kind == "policy-conformance":
        _local_policy_violations(result, profile, violations, unverified, t)
        _handshake_violations(result, profile, violations, unverified, t)
    else:
        _protocol_violations(supported, profile, violations, t)
        _cipher_violations(result, profile, violations, unverified, t)
        _group_violations(result, profile, violations, unverified, t)
        _signature_violations(result, profile, violations, unverified, t)
        _certificate_violations(result, profile, violations, unverified, t)
        _handshake_violations(result, profile, violations, unverified, t)
        _strength_violation(result, profile, violations, unverified, t)
        _http_violations(result, profile, violations, unverified, t)

    _unmeasured_inputs(result, profile, unverified, t)
    outcome.violations = violations
    outcome.unverified = unverified
    # A violation is proof and settles the question. Without one, a profile is a
    # pass only when every requirement it makes was actually testable: a check the
    # scan could not run has not been met, it has been skipped, and reporting the
    # two the same way is how a scanner certifies a server it never understood.
    if violations:
        outcome.status = ComplianceStatus.FAIL
    elif unverified:
        outcome.status = ComplianceStatus.NOT_ASSESSED
    else:
        outcome.status = ComplianceStatus.PASS
    return outcome
