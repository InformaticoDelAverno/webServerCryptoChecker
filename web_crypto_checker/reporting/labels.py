"""Human labels for the model enums, in the reader's language.

The machine formats serialise ``enum.value`` directly and stay English; the
human renderers (console, text, HTML) route the same value through here so a
``--lang es`` report reads ``seguro`` where the JSON keeps ``secure``. Each
helper is a single catalog lookup keyed on the enum value (hyphens folded to
underscores so ``not-ready`` becomes the key ``rep.pq.not_ready``).
"""

from __future__ import annotations

import re
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from ..i18n import Translator
from ..models import (
    Category,
    ComplianceStatus,
    PostQuantumStatus,
    ScanReport,
    Severity,
    TargetResult,
    TrustStatus,
    Verdict,
)
from ..tls.constants import alert_description
from ..tls.probe import FLIGHT_TOO_LARGE


def _key(prefix: str, value: str) -> str:
    return prefix + value.replace("-", "_")


def verdict_label(t: Translator, verdict: Verdict) -> str:
    return t(_key("rep.verdict.", verdict.value))


def not_scanned(result: TargetResult) -> bool:
    """Whether ``result`` is a target that could not be understood, so was never tried:
    not scanned, never unreachable (R23)."""
    return result.target.spec is not None


def result_verdict_label(t: Translator, result: TargetResult) -> str:
    """The verdict of ``result`` as a summary shows it: «not scanned» for a target that
    could not be understood, its verdict otherwise."""
    if not_scanned(result):
        return t("rep.verdict.not_scanned")
    return verdict_label(t, result.verdict)


def unreachable_and_not_scanned(results: Sequence[TargetResult]) -> Tuple[int, int]:
    """How many of ``results`` were tried and not reached, and how many were never tried
    because they are not targets (R23): counted apart, never one as the other."""
    invalid = sum(1 for result in results if not_scanned(result))
    failed = sum(1 for result in results if not result.ok)
    return failed - invalid, invalid


def severity_label(t: Translator, severity: Severity) -> str:
    return t(_key("rep.severity.", severity.value))


def category_label(t: Translator, category: Category) -> str:
    return t(_key("rep.category.", category.value))


def compliance_label(t: Translator, status: ComplianceStatus) -> str:
    return t(_key("rep.compliance.", status.value))


def post_quantum_label(t: Translator, status: PostQuantumStatus) -> str:
    return t(_key("rep.pq.", status.value))


def trust_label(t: Translator, status: TrustStatus) -> str:
    return t(_key("rep.trust.", status.value))


#: What the probes write as a reason (English, the canonical form saved in every
#: report) -> the catalogue key that says it in the reader's language. Anything else
#: is shown as written.
#: What the operating system says when a connection fails, as words a reader knows,
#: matched in its (English) message: the known causes are said in the reader's
#: language, anything else is kept as written behind a translated prefix.
_OS_ERRORS = (
    ("rep.err.os_refused", ("connection refused",)),
    ("rep.err.os_timeout", ("timed out", "timeout")),
    ("rep.err.os_unresolved", (
        "name or service not known", "nodename nor servname", "no address associated",
        "temporary failure in name resolution",
    )),
    ("rep.err.os_unroutable", ("no route to host", "network is unreachable")),
    ("rep.err.os_reset", ("connection reset", "broken pipe", "connection aborted")),
)

_PROBE_ERRORS = (
    ("server sent an alert: ", "rep.err.alert"),
    ("server closed the connection before the certificate", "rep.err.closed_before_certificate"),
    ("connection closed during the handshake", "rep.err.closed_handshake"),
    ("server finished the handshake without a certificate", "rep.err.no_certificate"),
    ("the server presented no certificate", "rep.err.no_certificate"),
    ("the server offered no usable ECDHE parameters", "rep.err.no_ecdhe"),
    ("the server did not send a usable ServerHello", "rep.err.no_server_hello"),
    ("connection failed: ", "rep.err.connection_failed"),
    ("network error: ", "rep.err.network"),
)


#: The reasons that carry a number or a nested reason, matched whole: the pattern's
#: groups fill the key's fields (``alert`` is a TLS alert code, named in the text).
_PROBE_ERROR_PATTERNS = (
    (re.compile(r"alert (\d+) before the reply"), "rep.err.alert_before_reply", ("alert",)),
    (re.compile(r"no ServerHello after (\d+) records"), "rep.err.no_server_hello_after",
     ("count",)),
    (re.compile(r"the server sent more than (\d+) bytes"), "rep.err.too_many_bytes",
     ("count",)),
    (re.compile(r"nested deeper than (\d+) levels"), "rep.err.asn1_too_deep", ("count",)),
    (re.compile(r"cannot parse certificate: (.*)", re.S), "rep.err.unparseable_certificate",
     ("detail",)),
    (re.compile(r"DNS query not sent: (.*)", re.S), "rep.err.dns_not_sent", ("detail",)),
    (re.compile(r"(\S+) resolves to (\d+) addresses; only the first (\d+) were scanned"),
     "rep.err.too_many_addresses", ("host", "count", "cap")),
    (re.compile(r"the first handshake did not complete: (.*)", re.S),
     "rep.err.first_handshake", ("detail",)),
    (re.compile(r"the URL is not usable: (.*)", re.S), "rep.err.unusable_url", ("detail",)),
    (re.compile(r"cannot resolve (\S*): (.*)", re.S), "rep.err.cannot_resolve",
     ("host", "detail")),
    (re.compile(r"(\S*) resolves to a private or reserved address, which this deployment "
                r"refuses to contact"), "rep.err.egress_refused", ("host",)),
    (re.compile(r"unexpected TLS record type (\d+)"), "rep.err.unexpected_record", ("count",)),
    (re.compile(r"unexpected handshake message (\d+)"), "rep.err.unexpected_message",
     ("count",)),
    (re.compile(r"malformed (ServerHello|handshake|Certificate message|alert): (.*)", re.S),
     "rep.err.malformed", ("what", "detail")),
    (re.compile(r"read failed: (.*)", re.S), "rep.err.read_failed", ("detail",)),
    (re.compile(r"scan failed: (.*)", re.S), "rep.err.scan_failed", ("detail",)),
    (re.compile(r"internal error while scanning (\S+): (.*)", re.S), "rep.err.internal",
     ("target", "cause")),
    (re.compile(r"invalid DNS name: (.*)", re.S), "rep.err.invalid_dns_name", ("detail",)),
    (re.compile(r"hello retry request for group (\d+)"), "rep.err.hello_retry", ("count",)),
    (re.compile(r"invalid target: (.*)", re.S), "rep.err.invalid_target", ("detail",)),
    (re.compile(r"the server refused the probe's hello: (.*)", re.S),
     "rep.err.hello_refused_detail", ("detail",)),
    (re.compile(r"URLs not tried: (\d+) beyond the first (\d+)"), "rep.err.urls_not_tried",
     ("count", "cap")),
    (re.compile(r"malformed HTTP response: (.*)", re.S), "rep.err.malformed_http_detail",
     ("detail",)),
    (re.compile(r"malformed chunked body: (.*)", re.S), "rep.err.malformed_chunked",
     ("detail",)),
    (re.compile(r"the CRL entry has an extension it cannot use: (\S+)"),
     "rep.err.crl_entry_extension", ("detail",)),
    (re.compile(r"the CRL has a critical extension it cannot process: (\S+)"),
     "rep.err.crl_critical_extension", ("detail",)),
    (re.compile(r"the CRL could not be read: (.*)", re.S), "rep.err.crl_unreadable",
     ("detail",)),
    (re.compile(r"the server answered HTTP status (.*)", re.S), "rep.err.http_status",
     ("detail",)),
    (re.compile(r"certificate extension not read: (.*)", re.S), "rep.err.extension_unread",
     ("detail",)),
    (re.compile(r"the resolver answered (\S+)"), "rep.err.resolver_answered", ("code",)),
    (re.compile(r"DNS query failed: (.*)", re.S), "rep.err.dns_failed", ("detail",)),
    (re.compile(r"(\S+): some addresses could not be looked up \((.*)\); only those found "
                r"were scanned", re.S), "rep.err.partial_resolution", ("host", "detail")),
    (re.compile(r"the server presented (\d+) certificates, more than the (\d+) this tool "
                r"reads"), "rep.err.too_many_certificates", ("count", "cap")),
)
#: The fixed sentences, matched whole.
_PROBE_ERROR_SENTENCES = {
    "the scan was cancelled before this target was scanned": "rep.err.cancelled_before",
    "no HTTP response after the TLS handshake": "rep.err.no_http_response",
    "the reply is not an HTTP response": "rep.err.not_http",
    "truncated TLS record": "rep.err.truncated_record",
    "server closed the connection without responding": "rep.err.closed_silently",
    "the server sent no ServerHello in the first 64 KiB": "rep.err.no_server_hello_64k",
    "the time allowed for this target ran out": "rep.err.target_deadline",
    "the connection ran out of time": "rep.err.connection_deadline",
    "the scan was cancelled": "rep.err.cancelled",
    FLIGHT_TOO_LARGE: "rep.err.flight_too_large",
    "no response to the ClientHello": "rep.err.no_response",
    "truncated ServerHello": "rep.err.truncated_server_hello",
    "expected a ServerHello": "rep.err.expected_server_hello",
    "the server sent no ServerKeyExchange": "rep.err.no_server_key_exchange",
    "the server did not negotiate TLS 1.3": "rep.err.not_tls13",
    "the server selected a key-exchange group the client did not offer":
        "rep.err.group_not_offered",
    "the server asked for a key-exchange group the client cannot use": "rep.err.group_unusable",
    "the server's key share is not a valid point for the selected group":
        "rep.err.bad_key_share",
    "the ServerHello carried no usable key share": "rep.err.no_key_share",
    "the server did not select an offered cipher suite": "rep.err.suite_not_offered",
    "the server chose a version this client did not offer": "rep.err.version_not_offered",
    "could not decrypt the server's handshake": "rep.err.undecryptable",
    "connection closed or truncated during the TLS 1.3 handshake": "rep.err.closed_tls13",
    "could not read the certificate": "rep.err.unreadable_certificate",
    "the URL is not plain HTTP": "rep.err.url_not_http",
    "malformed HTTP response": "rep.err.malformed_http",
    "malformed DNS response": "rep.err.malformed_dns",
    "no DNS resolver configured": "rep.err.no_resolver",
    "the DNSSEC proof of the records could not be fetched": "rep.err.dnssec_unfetched",
    "not measured": "rep.err.not_measured",
    "a control character, a space or a non-ASCII byte": "rep.err.url_bad_byte",
    "user information in the authority": "rep.err.url_userinfo",
    "a bad host": "rep.err.url_bad_host",
    "a bad port": "rep.err.url_bad_port",
    "the fetches allowed for this address are spent": "rep.err.fetch_budget",
    "the trust store has no usable root": "rep.err.no_trusted_roots",
    "the server refused every hello this scanner offers": "rep.err.nothing_accepted",
    "the server takes only a key-exchange group this client cannot compute":
        "rep.err.group_uncomputable",
    "the server refused this scanner's hello for it, the enumeration's being accepted":
        "rep.err.feature_refused",
    "the RSA key is too small or malformed to carry a premaster": "rep.err.rsa_unusable",
    "the server refused the probe's hello": "rep.err.hello_refused",
    "the server does not offer RSA key exchange": "rep.err.no_rsa_kex",
    "a chunk-size line that does not end": "rep.err.chunk_line",
    "a chunk size that is not hex digits": "rep.err.chunk_size",
    "a chunked body larger than this reads": "rep.err.chunk_too_large",
    "a chunk not followed by its CRLF": "rep.err.chunk_no_crlf",
    "more chunks than this reads": "rep.err.chunk_too_many",
    "could not read the certificate serial": "rep.err.rev_no_serial",
    "CRL is not an authentic, current list from the issuer": "rep.err.crl_not_authentic",
    "the CRLs answered for only some revocation reasons": "rep.err.crls_some_reasons",
    "the CRL names its distribution point relative to its issuer": "rep.err.crl_relative_name",
    "the CRL has an unexpected field": "rep.err.crl_unexpected_field",
    "the CRL is a delta CRL, which lists only changes": "rep.err.crl_delta",
    "the CRL is an indirect CRL, which is not used": "rep.err.crl_indirect",
    "the CRL does not cover this kind of certificate": "rep.err.crl_other_kind",
    "the CRL is the list of another distribution point": "rep.err.crl_other_point",
    "the CRL covers none of the revocation reasons asked for": "rep.err.crl_no_reasons",
    "OCSP responder returned an error status": "rep.err.ocsp_error_status",
    "OCSP response signature did not verify": "rep.err.ocsp_bad_signature",
    "malformed OCSP response": "rep.err.ocsp_malformed",
    "OCSP response does not cover this certificate, or is stale": "rep.err.ocsp_stale",
    "could not build the OCSP request": "rep.err.ocsp_no_request",
}


def probe_error_text(error: str, t: Translator) -> str:
    """A probe's reason for not measuring something, in ``t``'s language (C-18, N-08).

    A reason that wraps another ("network error: the time allowed ... ran out") has the
    inner one translated too; what no entry knows (an operating-system message) is shown
    as written."""
    known = _known_error_text(error, t)
    return error if known is None else known


def _known_error_text(error: str, t: Translator) -> Optional[str]:
    """``error`` in ``t``'s language when this module knows it, else ``None``: whether a
    reason was recognised is said here, never guessed by comparing the translation with
    the original (in English the two are the same text: R19-03)."""
    sentence = _PROBE_ERROR_SENTENCES.get(error)
    if sentence is not None:
        return t(sentence)
    for pattern, key, names in _PROBE_ERROR_PATTERNS:
        match = pattern.fullmatch(error)
        if match is not None:
            fields = dict(zip(names, match.groups()))
            if "alert" in fields:
                fields["alert"] = alert_description(int(fields["alert"]))
            if "detail" in fields:
                known = _os_error(fields["detail"], t)
                if known:  # a known system error is said alone, never wrapped
                    return known
                fields["detail"] = probe_error_text(fields["detail"], t)
            return t(key, **fields)
    for prefix, key in _PROBE_ERRORS:
        if error.startswith(prefix):
            # A known system error is said alone, not wrapped in "the connection failed
            # (...)": the reader gets one sentence for one cause.
            known = _os_error(error[len(prefix):], t)
            return known or t(key, detail=probe_error_text(error[len(prefix):], t))
    return _os_error(error, t) or None


def _os_error(error: str, t: Translator) -> str:
    """The reader's words for a system error this module knows, or ``""``."""
    lowered = error.lower()
    for key, needles in _OS_ERRORS:
        if any(needle in lowered for needle in needles):
            return t(key)
    return ""


def target_error_text(error: str, t: Translator) -> str:
    """Why a target could not be scanned, in ``t``'s language: what
    :func:`probe_error_text` knows, translated and alone (norm 40); anything else behind
    a translated prefix, the original detail in parentheses -- never a bare English
    message."""
    known = _known_error_text(error, t) if error else error
    return known if known is not None else t("rep.err.os_other", detail=error)


#: The answers an OCSP responder or a CRL gives, as the reports say them.
_REVOCATION_STATUSES = {"good": "rep.rev.good", "revoked": "rep.rev.revoked",
                        "unknown": "rep.rev.unknown"}


def revocation_status_text(status: str, t: Translator) -> str:
    """An OCSP or CRL answer (``good``, ``revoked``, ``unknown``) in ``t``'s language."""
    key = _REVOCATION_STATUSES.get(status)
    return t(key) if key is not None else status


def revocation_text(error: Optional[str], status: str, t: Translator) -> str:
    """What a revocation check that settled nothing said: its error, else its answer."""
    if error:
        return probe_error_text(error, t)
    return revocation_status_text(status, t) if status else "-"


def grade_text(result: TargetResult, t: Translator, missing: str = "-") -> str:
    """The grade as a reader sees it: marked incomplete when the scan could not measure
    everything (decision 1), ``missing`` when there is none."""
    if result.grade is None:
        return missing
    if getattr(result, "incomplete", False):
        return t("rep.grade.incomplete", grade=result.grade)
    return result.grade


def sentence_start(text: str) -> str:
    """``text`` as the start of a sentence or of a table cell: its first letter in
    capitals. A first word that already has a capital in it is a name written its own
    way (``webServerCryptoChecker``, ``iPhone``) and is left as it is, as is anything
    that does not start with a letter (an address, a code span) and an identifier whose
    first word carries more than letters (``x25519``, ``tls1_2``, ``nginx/1.24``)."""
    first = text.split(" ", 1)[0].rstrip(".,;:")
    if not text[:1].islower() or first != first.lower() or not first.isalpha():
        return text
    return text[0].upper() + text[1:]


def policy_label(policy: Mapping[str, Any], missing: str) -> str:
    """The policy a report was judged with, as its name and version -- the name does not
    say "policy", so a template that does never says it twice (R13-web-01); ``missing``
    for a report that does not say."""
    name = str(policy.get("name") or "")
    version = str(policy.get("version") or "")
    return f"{name} {version}".strip() or missing


def finding_titles(report: ScanReport) -> Dict[str, str]:
    """Every finding and vulnerability id the report holds -> its title (a finding's)
    or name (a vulnerability's), in the language the report was judged in: a list of
    findings names each one by what it is, not by its id alone."""
    titles: Dict[str, str] = {}
    for result in report.results:
        titles.update((finding.id, finding.title) for finding in result.findings)
        titles.update(
            (vulnerability.id, vulnerability.name) for vulnerability in result.vulnerabilities
        )
    return titles


def titled(identifier: str, titles: Mapping[str, str]) -> str:
    """A finding or vulnerability as a reader is told it: its title with the id in
    brackets (``Certificado no confiable (CERT-UNTRUSTED)``); the id alone when no
    title is known, or when the title is the id itself."""
    title = titles.get(identifier, "")
    return f"{title} ({identifier})" if title and title != identifier else identifier
