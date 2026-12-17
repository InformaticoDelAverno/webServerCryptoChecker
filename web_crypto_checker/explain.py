"""Answering "what is this, why is it judged that way, and who says so?".

Everything this tool teaches is already inside it -- the policy with its
categories and its per-algorithm notes, the vulnerability catalogue, the
conformance profiles, and the citation map that quotes the exact sentence of the
standard behind every encoded rule. Until now it could only be read by opening
files or by scanning something. This module makes it *askable*: an identifier
goes in, and out come the explanations of everything the tool knows by that name.

An identifier is resolved against every catalogue, not the first one that
matches: ``rc4`` is both a cipher-suite shape the policy scores and a
vulnerability the policy detects, and answering with one of the two would be
choosing for the reader. Each match is an :class:`Explanation`, which carries
codes (category, severity, stance) rather than prose, so the renderers in
``reporting.explanation`` can label them in the report's language.

Nothing here opens a socket or reads a scan: the answer is composed from the
policy file, the profile files and the citations in ``data/citations.json``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .compliance import Profile
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import Category
from .policy import Classification, Policy
from .tls.constants import (
    LEGACY_CIPHER_SUITES,
    OPENSSL_CIPHER_NAMES,
    PROTOCOL_VERSIONS,
    TLS13_CIPHER_SUITES,
    cipher_suite_tags,
    group_by_name,
)

__all__ = [
    "ALLOW",
    "FORBID",
    "PUBLISH",
    "REQUIRE",
    "Citation",
    "Explanation",
    "Knowledge",
    "Verdict",
    "default_citation_path",
    "default_translated_citation_path",
    "explain",
    "finding_message_bases",
    "load_citation_map",
    "load_translated_citations",
]

#: The kinds of thing an identifier can name. Stable English codes: they key the
#: catalogue entry that labels each one, and they are what the JSON shape emits.
CIPHER_SUITE = "cipher-suite"
CIPHER_TAG = "cipher-tag"
PROTOCOL = "protocol"
GROUP = "group"
SIGNATURE = "signature"
FINDING = "finding"
VULNERABILITY = "vulnerability"
PROFILE = "profile"

#: What a profile says about the subject. ``PUBLISH`` is the profile speaking
#: about itself -- the only stance a standard takes on its own text.
ALLOW = "allow"
REQUIRE = "require"
FORBID = "forbid"
PUBLISH = "publish"

#: Protocol versions the probe does not negotiate through the version table, so
#: they carry no :class:`~.tls.constants.ProtocolVersionSpec` to be named by.
_EXTRA_PROTOCOL_NAMES = {"ssl2": "SSL 2.0"}

#: Finding -> the profile field whose requirement the finding reports unmet. A
#: profile that sets it *requires* what the finding says is missing; there is no
#: other mechanical link between a finding and a published rule.
_FINDING_REQUIREMENT = {
    "HTTP-NO-HSTS": "require_hsts",
    "HTTP-WEAK-HSTS": "require_hsts",
    "HTTP-HSTS-NO-SUBDOMAINS": "require_hsts",
    "HTTP-HSTS-PRELOAD-INELIGIBLE": "require_hsts",
    "OCSP-STAPLE-INVALID": "require_ocsp_stapling",
    "OCSP-MUST-STAPLE-VIOLATED": "require_ocsp_stapling",
}

#: The encoded rules of a profile, as (label code, profile attribute). One table
#: rather than one branch each: a field added to :class:`~.compliance.Profile`
#: and forgotten here is a rule the reader is never shown.
_PROFILE_RULES: Tuple[Tuple[str, str], ...] = (
    ("protocols_allow", "allowed_protocols"),
    ("protocols_disallow", "disallowed_protocols"),
    ("cipher_suites_allow", "allowed_cipher_suites"),
    ("cipher_tags_disallow", "disallowed_cipher_tags"),
    ("groups_allow", "allowed_groups"),
    ("groups_disallow", "disallowed_groups"),
    ("signatures_allow", "allowed_signature_algorithms"),
    ("signatures_disallow", "disallowed_signature_algorithms"),
    ("min_rsa_bits", "min_rsa_bits"),
    ("min_ec_bits", "min_ec_bits"),
    ("disallow_sha1", "disallow_sha1_certificate"),
    ("certificate_key_types", "allowed_certificate_key_types"),
    ("certificate_required_key_types", "required_certificate_key_types"),
    ("certificate_signatures", "allowed_certificate_signatures"),
    ("require_valid_certificate", "require_valid_certificate"),
    ("min_dh_bits", "min_dh_bits"),
    ("forbid_compression", "require_no_compression"),
    ("require_secure_renegotiation", "require_secure_renegotiation"),
    ("forbid_vulnerabilities", "forbid_vulnerabilities"),
    ("min_strength", "min_security_strength"),
    ("require_hsts", "require_hsts"),
    ("hsts_min_age", "hsts_min_age"),
    ("require_ocsp_stapling", "require_ocsp_stapling"),
    ("forbid_local_categories", "forbidden_local_categories"),
)

#: The categories that make a cipher-suite shape worth citing a standard about.
#: A suite is named by no document; the tag that condemns it is, so the tag is
#: the term the citation map is searched for.
_CONDEMNING = (Category.WEAK, Category.INSECURE)


@dataclass(frozen=True)
class Verdict:
    """One profile's position on the subject."""

    profile_id: str
    name: str
    authority: str
    edition: str
    stance: str


@dataclass(frozen=True)
class Citation:
    """One row of the citation map: the standard's own words, and where they are."""

    profile_id: str
    name: str
    authority: str
    edition: str
    rule: str
    location: str
    text: str


@dataclass
class Explanation:
    """What the tool knows about one identifier, under one of its meanings."""

    kind: str
    id: str
    name: str = ""
    facts: List[Tuple[str, str]] = field(default_factory=list)
    """(label code, value) pairs for the "what it is" section."""
    severity: str = ""
    category: str = ""
    score: Optional[int] = None
    note: str = ""
    remediation: str = ""
    tags: List[Tuple[str, str]] = field(default_factory=list)
    """(shape tag, category code) for a cipher suite: why it lands where it does."""
    rules: List[Tuple[str, str]] = field(default_factory=list)
    """(label code, value) pairs for the "how it is judged" section. An empty value
    means the label says the whole rule (``Requires HSTS``)."""
    verdicts: List[Verdict] = field(default_factory=list)
    citations: List[Citation] = field(default_factory=list)


@dataclass(frozen=True)
class Knowledge:
    """Everything an explanation is composed from, loaded once."""

    policy: Policy
    profiles: Dict[str, Profile]
    """The edition in force of each profile, keyed by profile id."""
    editions: Dict[str, Profile]
    """Every edition, keyed ``id@edition``."""
    citations: Dict[str, List[Tuple[str, str, str]]]
    """Profile id -> the citation map's (rule, location, quoted source) rows."""
    t: Translator
    translated_citations: Dict[str, List[Tuple[str, str, str]]] = field(default_factory=dict)
    """The same rows in the reader's language, in the same order (norm 55): empty for
    English, which reads the map itself."""


# --------------------------------------------------------------------------- #
# The citation map
# --------------------------------------------------------------------------- #


def default_citation_path() -> Path:
    """``data/citations.json``, inside the package, beside the policy.

    The standards' own words reach an installed copy through this file and not
    through ``docs/estandares/CITATION_MAP.md``. The map is where they are
    written and kept, but it quotes the documents at length and several of them
    are not ours to redistribute, so it stays out of the release; the rows it
    holds are generated into this data file, which travels with the package.
    ``tools/citations.py`` does the generating and ``tests/test_citations.py``
    holds the two together, so the derived file cannot quietly drift from its
    source.
    """
    return Path(__file__).resolve().parent / "data" / "citations.json"


def load_citation_map(
    path: Optional[Path] = None,
) -> Dict[str, List[Tuple[str, str, str]]]:
    """The citations as profile id -> rows of (rule, location, quoted source).

    Defensive on purpose, like the policy's language overlay: a missing file, an
    unreadable one, invalid JSON or a document of the wrong shape all come back
    empty. The quote is the one part of an explanation that is an extra --
    losing it costs the reader a citation, and inventing one would cost them the
    trust the whole section exists for.
    """
    location = path if path is not None else default_citation_path()
    try:
        with location.open(encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return {}
    profiles = document.get("profiles") if isinstance(document, dict) else None
    if not isinstance(profiles, dict):
        return {}
    return {
        profile_id: [
            (entry.get("rule", ""), entry.get("location", ""), entry.get("quote", ""))
            for entry in entries
        ]
        for profile_id, entries in profiles.items()
    }


def default_translated_citation_path(language: str) -> Path:
    """``data/i18n/citations.<language>.json``: the map's rows in ``language``."""
    return Path(__file__).resolve().parent / "data" / "i18n" / f"citations.{language}.json"


def load_translated_citations(
    language: str, path: Optional[Path] = None,
) -> Dict[str, List[Tuple[str, str, str]]]:
    """The citation map's rows in ``language``, as profile id -> rows of (rule,
    location, quoted source) in the order of the English map.

    The map is written in English around the documents' own words: its readings
    ("R curves: ... and up", "FLAG (our reading): ..."), its locations ("Table 2",
    "Appendix G") and its rules are this tool's, and a report in another language
    says them in that language rather than dropping them (norm 55); the quotations
    stay as they were published. English, and a file that is missing or of the wrong
    shape, give nothing, as :func:`load_citation_map` does."""
    if language == DEFAULT_LANGUAGE:
        return {}
    return load_citation_map(
        path if path is not None else default_translated_citation_path(language)
    )


def _mentions(text: str, term: str) -> bool:
    """Whether ``text`` names ``term`` as a whole word.

    The boundary counts a hyphen as part of a word, so ``des`` does not match
    inside ``3des`` and ``rc4`` does not match inside ``TLS_RSA_WITH_RC4_128_MD5``:
    a rule that names the suite has to name the suite.
    """
    pattern = r"(?<![\w-])" + re.escape(term) + r"(?![\w-])"
    return re.search(pattern, text, re.IGNORECASE) is not None


def _cite(profile: Profile, row: Tuple[str, str, str], language: str) -> Citation:
    rule, location, text = row
    return Citation(
        profile_id=profile.id,
        name=profile.name,
        authority=profile.authority_in(language),
        edition=profile.edition_in(language),
        rule=rule,
        location=location,
        text=text,
    )


def _citations(known: Knowledge, terms: Sequence[str], whole: str = "") -> List[Citation]:
    """Every quoted rule that names one of ``terms``; every rule of ``whole``'s own
    section when the subject is a profile."""
    found: List[Citation] = []
    language = known.t.language
    for profile_id in sorted(known.profiles):
        profile = known.profiles[profile_id]
        translated = known.translated_citations.get(profile_id, [])
        for index, row in enumerate(known.citations.get(profile_id, [])):
            # Matched on the map's own row, so every language cites the same rows.
            haystack = " ".join(row)
            if profile_id == whole or any(_mentions(haystack, term) for term in terms):
                if language != DEFAULT_LANGUAGE:
                    # A row the translation lacks is not shown in English in the
                    # middle of another language: a source with nothing under it is
                    # not a quotation.
                    row = translated[index] if index < len(translated) else ("", "", "")
                citation = _cite(profile, row, language)
                if citation.text:
                    found.append(citation)
    return found


# --------------------------------------------------------------------------- #
# What each profile says
# --------------------------------------------------------------------------- #


def _listed_verdict(allow: Optional[List[str]], disallow: List[str], name: str) -> str:
    """An allowlist settles the question for everything; a denylist only for what
    it names. Silence is not consent, so anything else gets no stance at all."""
    if allow is not None:
        return ALLOW if name in allow else FORBID
    if name in disallow:
        return FORBID
    return ""


def _suite_verdict(profile: Profile, name: str, tags: Sequence[str]) -> str:
    if any(tag in profile.disallowed_cipher_tags for tag in tags):
        return FORBID
    if profile.allowed_cipher_suites is not None:
        return ALLOW if name in profile.allowed_cipher_suites else FORBID
    return ""


#: Informational tags that stand for several ciphers: a document that forbids one of them
#: forbids a way the attack happens (SWEET32 needs a 64-bit block; PCI forbids 3DES).
_TAG_MEMBERS = {"block-64": ("3des", "des", "idea")}


def _tag_verdict(profile: Profile, tag: str) -> str:
    """A shape a document forbids by name is forbidden; one that no authorised
    suite carries is forbidden by the allowlist that leaves it out."""
    if tag in profile.disallowed_cipher_tags or any(
        member in profile.disallowed_cipher_tags for member in _TAG_MEMBERS.get(tag, ())
    ):
        return FORBID
    allow = profile.allowed_cipher_suites
    if allow is None:
        return ""
    return ALLOW if any(tag in cipher_suite_tags(suite) for suite in allow) else FORBID


def _vulnerability_verdict(
    profile: Profile, protocols: Sequence[str], tags: Sequence[str]
) -> str:
    """A profile forbids a vulnerability when it forbids something the attack needs."""
    for protocol_id in protocols:
        if (
            _listed_verdict(
                profile.allowed_protocols, profile.disallowed_protocols, protocol_id
            )
            == FORBID
        ):
            return FORBID
    for tag in tags:
        if _tag_verdict(profile, tag) == FORBID:
            return FORBID
    return ""


def _finding_verdict(profile: Profile, finding_id: str, category: str) -> str:
    attribute = _FINDING_REQUIREMENT.get(finding_id)
    if attribute is not None:
        return REQUIRE if getattr(profile, attribute) else ""
    if category and category in profile.forbidden_local_categories:
        return FORBID
    return ""


def _verdicts(
    known: Knowledge, stance_of: Callable[[Profile], str]
) -> List[Verdict]:
    """Ask every profile in force where it stands, keeping the ones that answer."""
    found: List[Verdict] = []
    for profile_id in sorted(known.profiles):
        profile = known.profiles[profile_id]
        stance = stance_of(profile)
        if stance:
            found.append(
                Verdict(
                    profile_id=profile.id,
                    name=profile.name,
                    authority=profile.authority_in(known.t.language),
                    edition=profile.edition_in(known.t.language),
                    stance=stance,
                )
            )
    return found


# --------------------------------------------------------------------------- #
# One resolver per catalogue
# --------------------------------------------------------------------------- #


def _cipher_suite_index() -> Dict[str, str]:
    """Every spelling of a cipher suite the tool answers to -> its IANA name.

    The OpenSSL spelling is in because it is the one an operator has in front of
    them, in ``ssl_ciphers`` or ``SSLCipherSuite``.
    """
    index = {name.upper(): name for name in TLS13_CIPHER_SUITES.values()}
    index.update({name.upper(): name for name in LEGACY_CIPHER_SUITES.values()})
    index.update({alias.upper(): name for name, alias in OPENSSL_CIPHER_NAMES.items()})
    return index


def _as_cipher_suite(identifier: str, known: Knowledge) -> Optional[Explanation]:
    name = _cipher_suite_index().get(identifier.upper())
    if name is None:
        return None
    classification = known.policy.classify_cipher(name)
    tag_categories = known.policy.cipher_tags()
    facts: List[Tuple[str, str]] = []
    alias = OPENSSL_CIPHER_NAMES.get(name)
    if alias is not None:
        facts.append(("openssl", alias))
    explanation = Explanation(
        kind=CIPHER_SUITE,
        id=name,
        name=name,
        facts=facts,
        category=classification.category.value,
        score=known.policy.category_score(classification.category),
        tags=[
            (tag, tag_categories[tag].value)
            for tag in classification.tags
            if tag in tag_categories
        ],
    )
    explanation.verdicts = _verdicts(
        known, lambda profile: _suite_verdict(profile, name, classification.tags)
    )
    condemning = [
        tag
        for tag, category in explanation.tags
        if Category(category) in _CONDEMNING
    ]
    explanation.citations = _citations(known, [name, *condemning])
    return explanation


def _as_cipher_tag(identifier: str, known: Knowledge) -> Optional[Explanation]:
    tags = known.policy.cipher_tags()
    tag = next((name for name in tags if name.lower() == identifier.lower()), None)
    if tag is None:
        return None
    category = tags[tag]
    explanation = Explanation(
        kind=CIPHER_TAG,
        id=tag,
        name=tag,
        category=category.value,
        score=known.policy.category_score(category),
    )
    explanation.verdicts = _verdicts(known, lambda profile: _tag_verdict(profile, tag))
    explanation.citations = _citations(known, [tag])
    return explanation


def _classified(
    identifier: str, table: Dict[str, Classification], kind: str, known: Knowledge
) -> Optional[Tuple[str, Explanation]]:
    """The shared half of protocol, group and signature: find the entry whatever
    its case, and start an explanation from the policy's opinion of it."""
    name = next((entry for entry in table if entry.lower() == identifier.lower()), None)
    if name is None:
        return None
    classification = table[name]
    return name, Explanation(
        kind=kind,
        id=name,
        name=name,
        category=classification.category.value,
        score=known.policy.category_score(classification.category),
        note=classification.note,
    )


def _as_protocol(identifier: str, known: Knowledge) -> Optional[Explanation]:
    found = _classified(identifier, known.policy.protocols(), PROTOCOL, known)
    if found is None:
        return None
    name, explanation = found
    versions = {spec.id: spec.name for spec in PROTOCOL_VERSIONS}
    versions.update(_EXTRA_PROTOCOL_NAMES)
    explanation.name = versions.get(name, name)
    explanation.verdicts = _verdicts(
        known,
        lambda profile: _listed_verdict(
            profile.allowed_protocols, profile.disallowed_protocols, name
        ),
    )
    explanation.citations = _citations(known, [name])
    return explanation


def _as_group(identifier: str, known: Knowledge) -> Optional[Explanation]:
    found = _classified(identifier, known.policy.groups(), GROUP, known)
    if found is None:
        return None
    name, explanation = found
    spec = group_by_name(name)
    if spec is not None and spec.bits is not None:
        explanation.facts.append(("bits", str(spec.bits)))
    if spec is not None and spec.post_quantum:
        explanation.facts.append(("post_quantum", known.t("exp.value.yes")))
    explanation.verdicts = _verdicts(
        known,
        lambda profile: _listed_verdict(
            profile.allowed_groups, profile.disallowed_groups, name
        ),
    )
    explanation.citations = _citations(known, [name])
    return explanation


def _as_signature(identifier: str, known: Knowledge) -> Optional[Explanation]:
    found = _classified(identifier, known.policy.signatures(), SIGNATURE, known)
    if found is None:
        return None
    name, explanation = found
    explanation.verdicts = _verdicts(
        known,
        lambda profile: _listed_verdict(
            profile.allowed_signature_algorithms,
            profile.disallowed_signature_algorithms,
            name,
        ),
    )
    explanation.citations = _citations(known, [name])
    return explanation


def finding_message_bases() -> Dict[str, str]:
    """Every finding the tool can raise -> the catalogue key its prose lives under.

    The findings are built in half a dozen modules, but each one's title,
    description and remediation follow one convention (``CERT-EXPIRED`` ->
    ``find.cert_expired.*``, and the per-class ones ``find.class.<class>.<category>.*``).
    That convention is the catalogue, so it is read rather than kept by hand: a
    finding added with its messages is explainable the same day.
    """
    bases: Dict[str, str] = {}
    for key in MESSAGES:
        if not key.startswith("find.") or not key.endswith(".title"):
            continue
        base = key[: -len(".title")]
        stem = base[len("find.") :]
        if stem.startswith("class."):
            stem = stem[len("class.") :]
        bases[stem.upper().replace("_", "-").replace(".", "-")] = base
    return bases


def _generic(known: Knowledge, key: str) -> str:
    """The catalogue text for ``key`` when it stands on its own.

    A sentence with a ``{placeholder}`` in it is written about one server's
    measurement ("offers {n} insecure suites"), and there is no measurement here:
    printing the template, braces and all, would be worse than the silence.
    """
    if key not in MESSAGES:
        return ""
    text = known.t(key)
    return "" if "{" in text else text


def _builtin_plugin_finding(identifier: str, known: Knowledge) -> Optional[Explanation]:
    """A finding a built-in plugin raises (``shared-certificate``, ``CLIENT-SIMULATION``):
    every report can carry one, so --explain has to know it too (C-17)."""
    from .plugins.builtin import BUILTIN_IDS

    finding_id = next((entry for entry in BUILTIN_IDS if entry.lower() == identifier.lower()),
                      None)
    if finding_id is None:
        return None
    base = "plg." + finding_id.lower().replace("-", "_")
    return Explanation(
        kind=FINDING,
        id=finding_id,
        name=known.t(base + ".name"),
        note=_generic(known, base + ".description"),
        remediation=_generic(known, base + ".remediation"),
    )


def _as_finding(identifier: str, known: Knowledge) -> Optional[Explanation]:
    bases = finding_message_bases()
    finding_id = next(
        (entry for entry in bases if entry.lower() == identifier.lower()), None
    )
    if finding_id is None:
        return _builtin_plugin_finding(identifier, known)
    base = bases[finding_id]
    explanation = Explanation(
        kind=FINDING,
        id=finding_id,
        name=known.t(base + ".title"),
        note=_generic(known, base + ".desc"),
        remediation=_generic(known, base + ".rem"),
    )
    if base.startswith("find.class."):
        # A per-class finding IS a policy category ("insecure cipher suites"), so
        # it is judged by exactly the scale the algorithms themselves are.
        category = Category(base.rsplit(".", 1)[-1])
        explanation.category = category.value
        explanation.score = known.policy.category_score(category)
    explanation.verdicts = _verdicts(
        known,
        lambda profile: _finding_verdict(profile, finding_id, explanation.category),
    )
    explanation.citations = _citations(known, [finding_id])
    return explanation


def _detection_atoms(node: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """The protocol versions and cipher shapes a detection rule rests on."""
    protocols: List[str] = []
    tags: List[str] = []
    if "protocol" in node:
        protocols.append(node["protocol"])
    if "cipher_tag" in node:
        tags.append(node["cipher_tag"])
    children: List[Dict[str, Any]] = []
    for key in ("all", "any"):
        children.extend(node.get(key, []))
    if "not" in node:
        children.append(node["not"])
    for child in children:
        more_protocols, more_tags = _detection_atoms(child)
        protocols.extend(more_protocols)
        tags.extend(more_tags)
    return protocols, tags


def _as_vulnerability(identifier: str, known: Knowledge) -> Optional[Explanation]:
    entry = next(
        (
            item
            for item in known.policy.vulnerabilities()
            if str(item.get("id", "")).lower() == identifier.lower()
        ),
        None,
    )
    if entry is None:
        return None
    facts: List[Tuple[str, str]] = []
    references = entry.get("references") or []
    if references:
        facts.append(("references", ", ".join(references)))
    protocols, tags = _detection_atoms(entry["detection"])
    explanation = Explanation(
        kind=VULNERABILITY,
        id=entry["id"],
        name=entry.get("name", entry["id"]),
        facts=facts,
        severity=entry["severity"],
        note=entry.get("description", ""),
        remediation=entry.get("remediation", ""),
    )
    if protocols:
        explanation.rules.append(("detects_protocols", ", ".join(protocols)))
    if tags:
        explanation.rules.append(("detects_tags", ", ".join(tags)))
    explanation.verdicts = _verdicts(
        known, lambda profile: _vulnerability_verdict(profile, protocols, tags)
    )
    explanation.citations = _citations(known, [explanation.id, *protocols, *tags])
    return explanation


def _rule_text(value: object) -> str:
    """A rule's value as one string; a flag's value is the label's own business."""
    if isinstance(value, bool):
        return ""
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    return str(value)


#: The rules whose values are words of the catalogue (severities, local-policy
#: categories), said in the reader's language, not by their stored ids.
_WORDED_RULES = {"forbid_vulnerabilities": "rep.severity.",
                 "forbidden_local_categories": "rep.category."}


def _rule_words(attribute: str, value: object, t: Translator) -> object:
    prefix = _WORDED_RULES.get(attribute)
    if prefix is None or not isinstance(value, list):
        return value
    return [t(prefix + str(item)) for item in value]


def _as_profile(identifier: str, known: Knowledge) -> Optional[Explanation]:
    table = {**known.profiles, **known.editions}
    key = next((entry for entry in table if entry.lower() == identifier.lower()), None)
    if key is None:
        return None
    profile = table[key]
    t = known.t
    facts: List[Tuple[str, str]] = [("profile_kind", t(f"cli.lp.kind.{profile.kind}"))]
    for code, value in (
        ("edition", profile.edition_in(t.language)),
        ("reference", profile.reference_in(t.language)),
        ("url", profile.url),
    ):
        if value:
            facts.append((code, value))
    explanation = Explanation(
        kind=PROFILE,
        id=key,
        name=profile.name,
        facts=facts,
        note=profile.summary_in(known.t.language),
        verdicts=[
            Verdict(profile.id, profile.name, profile.authority_in(known.t.language),
                    profile.edition_in(t.language), PUBLISH)
        ],
    )
    for code, attribute in _PROFILE_RULES:
        value = getattr(profile, attribute)
        if value:
            explanation.rules.append((code, _rule_text(_rule_words(attribute, value, t))))
    explanation.citations = _citations(known, [], whole=profile.id)
    return explanation


#: Every catalogue, asked in turn. Order is the order the answers come out in:
#: the algorithms first (the most common question), then the tool's own findings,
#: then the catalogue of attacks, then the documents.
_RESOLVERS = (
    _as_cipher_suite,
    _as_cipher_tag,
    _as_protocol,
    _as_group,
    _as_signature,
    _as_finding,
    _as_vulnerability,
    _as_profile,
)


def explain(identifier: str, known: Knowledge) -> List[Explanation]:
    """Every meaning ``identifier`` has, explained; empty when it has none.

    All of them on purpose. An identifier that names two things names two things,
    and picking one would be answering a question the reader did not ask.
    """
    found = []
    for resolver in _RESOLVERS:
        explanation = resolver(identifier, known)
        if explanation is not None:
            found.append(explanation)
    return found
