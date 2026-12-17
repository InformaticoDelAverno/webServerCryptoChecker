"""Matching known vulnerabilities against what a server was seen to offer.

The detection is data, never code: each entry in the policy carries a small tree
of conditions combined with all/any/not, and this module only evaluates the tree
that is already there:

``protocol``
    A protocol version is supported.
``cipher_tag``
    An offered cipher suite carries a shape-tag. With ``"protocols": [...]`` the
    suite has to be negotiated in one of those versions, so BEAST (a CBC suite
    *in TLS 1.0*) is not raised by a CBC suite that only TLS 1.2 offers.
``observed``
    Something the scan measured on the wire, by name (:data:`OBSERVATIONS`): the HTTP
    response over TLS came compressed, the compressed page reflected the request, two DHE
    handshakes got the same server key.
``version``
    The software the ``Server`` header names falls in an affected window, as the
    vendor's advisory states it: ``{"product": "nginx", "affected": [{"introduced":
    "1.9.5", "fixed": "1.16.1"}, ...]}`` (``fixed`` empty: no fixed release).

A version match is not a measurement. Distributions backport fixes without
changing the number they advertise, and a ``Server`` header never carries the
package revision, so:

- a header that names a distribution (``nginx/1.18.0 (Ubuntu)``, ``Apache/2.4.38
  (Debian)``) cannot tell a patched package from an unpatched one: the match is
  reported **undetermined**, with what would settle it;
- a header without one (an upstream build) is reported **version-based**: the
  version is in the window, and the report says it was read from the header;
- a header that names the product but hides the version (``server_tokens off``)
  is undetermined too.

Neither kind moves the grade: only what was observed on the wire or confirmed by
an active probe does (:attr:`VulnerabilityMatch.confirmed`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import Severity, TargetResult
from .tls.constants import cipher_suite_tags

#: What would settle an undetermined version match.
NEED_DISTRIBUTION_REVISION = "distribution package revision"
NEED_VERSION = "software version (the Server header hides it)"
NEED_PLATFORM = "server platform (the Server header names none)"

#: Words in a ``Server`` header comment that name a distribution that backports
#: security fixes into an older upstream version.
_DISTRIBUTIONS = (
    "debian", "ubuntu", "raspbian", "centos", "red hat", "redhat", "rhel", "fedora",
    "rocky", "almalinux", "amazon", "suse", "opensuse", "oracle", "mageia", "gentoo",
)
#: Words in a ``Server`` header comment that name the platform a build runs on. Apache
#: says ``(Win32)``/``(Win64)``, ``(Unix)`` or the distribution; nginx says nothing.
_WINDOWS_WORDS = ("win32", "win64", "windows")
_OTHER_PLATFORM_WORDS = (
    "unix", "linux", "bsd", "darwin", "macos", "solaris", "sunos", "aix", "hp-ux",
    *_DISTRIBUTIONS,
)
_PRODUCT = re.compile(r"([A-Za-z][A-Za-z0-9_.\-]*)(?:/([0-9][A-Za-z0-9_.\-]*))?")
_COMMENT = re.compile(r"\(([^)]*)\)")
_COMPONENT = re.compile(r"^(\d+)([a-z]*)$")


@dataclass
class VulnerabilityMatch:
    """One known vulnerability a server matched, and what showed it."""

    id: str
    name: str
    severity: Severity
    description: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    version_based: bool = False
    """Matched on the version the ``Server`` header advertises, not on the wire."""
    undetermined: bool = False
    """The rule could not be settled from what the scan saw (see ``needs``)."""
    needs: List[str] = field(default_factory=list)
    """What would have to be known to settle an undetermined match."""
    affects: str = "server"
    """``server`` or ``client``: a client-only issue never weighs against the server."""

    @property
    def confirmed(self) -> bool:
        """Whether this match may move the grade, the verdict and the conformance.

        Observed on the wire or confirmed by a probe, about the server. A version
        read from a header is a reason to go and look, an undetermined one is "we
        could not tell", and a client issue is not about this server: all three are
        reported and weigh nothing.
        """
        return not self.version_based and not self.undetermined and self.affects != "client"


# --------------------------------------------------------------------------- #
# The Server header
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ServerSoftware:
    """What a ``Server`` header says: the products, their versions, the comments."""

    products: Tuple[Tuple[str, str], ...] = ()
    """``(name, version)`` pairs in header order; the version is empty when hidden."""
    distribution: str = ""
    """The distribution a comment names, or empty for an upstream build."""
    platform: str = ""
    """``windows`` when a comment names a Windows build, ``other`` when it names another
    platform (Unix, a distribution, a BSD), empty when the header does not say."""

    def version_of(self, product: str) -> Optional[str]:
        """The advertised version of ``product`` (case-insensitive), ``""`` when the
        product is named without one, ``None`` when it is not named at all."""
        wanted = product.lower()
        for name, version in self.products:
            if name.lower() == wanted:
                return version
        return None


def parse_server_header(header: str) -> ServerSoftware:
    """The products and the distribution a ``Server`` header names."""
    comments = " ".join(_COMMENT.findall(header)).lower()
    bare = _COMMENT.sub(" ", header)
    products = tuple(
        (match.group(1), match.group(2) or "") for match in _PRODUCT.finditer(bare)
    )
    distribution = next((name for name in _DISTRIBUTIONS if name in comments), "")
    if any(word in comments for word in _WINDOWS_WORDS):
        platform = "windows"
    elif any(word in comments for word in _OTHER_PLATFORM_WORDS):
        platform = "other"
    else:
        platform = ""
    return ServerSoftware(products=products, distribution=distribution, platform=platform)


def version_key(version: str) -> Optional[Tuple[Tuple[int, str], ...]]:
    """A comparable form of a dotted version: ``1.0.1f`` -> ((1,''), (0,''), (1,'f')).

    A letter suffix sorts after the bare number (OpenSSL's 1.0.1 < 1.0.1a < 1.0.1g,
    0.9.8z < 0.9.8za); anything after a ``-`` or ``+`` (``-fips``, ``+deb``) is a
    build tag and is ignored. ``None`` for a string that is not a version at all.
    """
    core = re.split(r"[-+~_]", version.strip(), maxsplit=1)[0].lower()
    parts = []
    for piece in core.split("."):
        matched = _COMPONENT.match(piece)
        if matched is None:
            return None
        parts.append((int(matched.group(1)), matched.group(2)))
    return tuple(parts) if parts else None


def _padded(key: Tuple[Tuple[int, str], ...], width: int) -> Tuple[Tuple[int, str], ...]:
    return key + ((0, ""),) * (width - len(key))


def version_in_window(version: str, introduced: str, fixed: str) -> bool:
    """Whether ``introduced <= version < fixed`` (``fixed`` empty: no upper bound)."""
    current = version_key(version)
    low = version_key(introduced or "0")
    if current is None or low is None:
        return False
    high = version_key(fixed) if fixed else None
    width = max(len(current), len(low), len(high) if high else 0)
    if _padded(current, width) < _padded(low, width):
        return False
    return high is None or _padded(current, width) < _padded(high, width)


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #


#: What an ``observed`` condition can name, and how each is read from a result.
OBSERVATIONS = ("http_compression", "http_compression_reflected", "dhe_key_reuse")


def _observations(result: TargetResult, t: Translator) -> Dict[str, str]:
    """The observations a result carries, each with the evidence that showed it, in
    ``t``'s language."""
    seen: Dict[str, str] = {}
    http = result.http
    if http is not None and http.reached and not http.cleartext and http.content_encoding:
        seen["http_compression"] = f"Content-Encoding: {http.content_encoding}"
        if http.reflects_input:
            seen["http_compression_reflected"] = t("vuln.evidence.reflects_input")
    features = result.features
    if features is not None and features.dhe_key_reused:
        seen["dhe_key_reuse"] = t("vuln.evidence.dhe_key_reuse")
    return seen


@dataclass
class _Context:
    supported: set
    suites: Dict[str, Tuple[List[str], List[str]]]
    """suite name -> (tags, protocol ids it was negotiated in)."""
    software: ServerSoftware
    used_version: bool = False
    needs: List[str] = field(default_factory=list)
    observed: Dict[str, str] = field(default_factory=dict)


def _version_matches(context: _Context, rule: Dict[str, Any]) -> Tuple[bool, List[str]]:
    if rule.get("transport") == "dtls":
        # An advisory about DTLS: this tool scans TLS over TCP, where that code never runs.
        return False, []
    product = str(rule.get("product", ""))
    version = context.software.version_of(product)
    if version is None:
        return False, []
    windows = rule.get("affected") or []
    if not version:
        context.needs.append(NEED_VERSION)
        return False, []
    for window in windows:
        if version_in_window(version, str(window.get("introduced", "0")),
                             str(window.get("fixed", ""))):
            if rule.get("platform") == "windows" and context.software.platform != "windows":
                if context.software.platform == "":
                    # The version is in the window and only a Windows build is affected,
                    # but the header does not say what the server runs on.
                    context.needs.append(NEED_PLATFORM)
                return False, []
            if context.software.distribution:
                # The window says affected; the distribution may well have backported
                # the fix without changing the number. Neither answer is honest.
                context.needs.append(NEED_DISTRIBUTION_REVISION)
                return False, []
            context.used_version = True
            return True, [f"{product} {version}"]
    return False, []


def _match(condition: Dict[str, Any], context: _Context) -> Tuple[bool, List[str]]:
    if "protocol" in condition:
        protocol = condition["protocol"]
        hit = protocol in context.supported
        return hit, [protocol] if hit else []

    if "cipher_tag" in condition:
        tag = condition["cipher_tag"]
        within = set(condition.get("protocols") or [])
        hits = [
            name for name, (tags, protocols) in context.suites.items()
            if tag in tags and (not within or within & set(protocols))
        ]
        return bool(hits), hits

    if "version" in condition:
        return _version_matches(context, condition["version"])

    if "observed" in condition:
        evidence_text = context.observed.get(condition["observed"])
        return evidence_text is not None, [evidence_text] if evidence_text else []

    if "all" in condition:
        evidence: List[str] = []
        for sub in condition["all"]:
            matched, found = _match(sub, context)
            if not matched:
                return False, []
            evidence.extend(found)
        return True, evidence

    if "any" in condition:
        evidence = []
        matched_any = False
        for sub in condition["any"]:
            matched, found = _match(sub, context)
            if matched:
                matched_any = True
                evidence.extend(found)
        return matched_any, evidence

    # The only remaining validated key is "not".
    matched, _found = _match(condition["not"], context)
    return not matched, []


def evaluate(
    result: TargetResult,
    definitions: Sequence[Dict[str, Any]],
    t: Optional[Translator] = None,
) -> List[VulnerabilityMatch]:
    """Every vulnerability whose detection tree matches this result, the evidence of an
    observation worded in ``t``'s language (English when none is given).

    A version rule that could not be settled -- the header names a distribution,
    or hides the version -- is returned too, marked ``undetermined`` with what
    would settle it: leaving it out would read as "checked, and not affected".
    """
    server = result.http.server if result.http is not None else ""
    software = parse_server_header(server or "")
    suites = {
        suite.name: (cipher_suite_tags(suite.name), list(suite.protocols))
        for suite in result.cipher_suites
    }
    supported = {protocol.id for protocol in result.protocols if protocol.supported}
    observed = _observations(result, t or Translator(DEFAULT_LANGUAGE, MESSAGES))

    matches: List[VulnerabilityMatch] = []
    for entry in definitions:
        context = _Context(
            supported=supported, suites=suites, software=software, observed=observed
        )
        detected, evidence = _match(entry["detection"], context)
        base = dict(
            id=entry["id"],
            name=entry["name"],
            description=entry.get("description", ""),
            remediation=entry.get("remediation", ""),
            references=list(entry.get("references", [])),
            affects=str(entry.get("affects", "server")),
        )
        if detected:
            matches.append(
                VulnerabilityMatch(
                    severity=Severity(entry["severity"]),
                    evidence=sorted(set(evidence)),
                    version_based=context.used_version,
                    **base,
                )
            )
        elif context.needs:
            matches.append(
                VulnerabilityMatch(
                    severity=Severity.INFO,
                    evidence=[server] if server else [],
                    undetermined=True,
                    needs=sorted(set(context.needs)),
                    **base,
                )
            )
    return matches
