"""SARIF 2.1.0: the format GitHub code scanning and Azure DevOps ingest.

Each endpoint is an artifact addressed by its URL, each finding and each
vulnerability a result keyed on its identifier, so a dashboard can tell a
problem that reappears from a new one. Every rule carries the full text a
reviewer needs in the code-scanning view -- what it is, why it matters, how to
fix it and where to read more -- so the alert is actionable without the report.

Every result carries a ``partialFingerprints`` entry -- the endpoint and the rule,
stable across runs -- so a dashboard tells a recurring alert from a new one even
when the message is reworded or translated; a profile the endpoint fails is a
result too (rule ``profile-<id>``); and the run records its ``invocations``: the
command line and when it started and ended, which is what says what was asked.
A rule whose references carry no web address but name a CVE points at the CVE's
NVD page, so the code-scanning view always has somewhere to send the reader.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence

from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import ComplianceResult, ComplianceStatus, ScanReport, Severity
from .conditions import not_checked, unassessed_profiles
from .fleet import profile_detail
from .labels import compliance_label
from .lists import named

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
#: GitHub's ``security-severity`` scale (a CVSS-like 0-10 as text).
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.5",
}
#: The key of every partial fingerprint this tool writes; versioned, so a change in
#: what a fingerprint covers can never be mistaken for the old one.
_FINGERPRINT = "webCryptoChecker/v1"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _help_uri(references: Sequence[str]) -> Optional[str]:
    """The first web reference, or the NVD page of the first CVE, or nothing."""
    uri = next((ref for ref in references if ref.startswith("http")), None)
    if uri is not None:
        return uri
    cve = next((ref for ref in references if _CVE.match(ref)), None)
    return f"https://nvd.nist.gov/vuln/detail/{cve}" if cve is not None else None


def _rule(
    t: Translator,
    identifier: str,
    title: str,
    description: str,
    remediation: str,
    severity: Severity,
    references: Sequence[str],
) -> Dict[str, Any]:
    rule: Dict[str, Any] = {
        "id": identifier,
        # The identifier itself: a rule name derived from it would make the report depend on
        # the spelling of the id, which the vulnerability catalogue must be free to rename.
        "name": identifier,
        "shortDescription": {"text": title},
        "fullDescription": {"text": description or title},
        # In the report's language, like every other text in it.
        "help": {
            "text": remediation or t("rep.sarif.no_remediation"),
            "markdown": (f"**{t('rep.sarif.fix')}:** {remediation}" if remediation
                         else t("rep.sarif.no_remediation")),
        },
        "defaultConfiguration": {"level": _LEVEL[severity]},
        "properties": {
            "security-severity": _SECURITY_SEVERITY[severity],
            "tags": ["security", "tls"],
        },
    }
    uri = _help_uri(references)
    if uri is not None:
        rule["helpUri"] = uri
    return rule


def _result_entry(
    rule_id: str, severity: Severity, message: str, uri: str, level: str = ""
) -> Dict[str, Any]:
    return {
        "ruleId": rule_id,
        "level": level or _LEVEL[severity],
        "message": {"text": message},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
        "partialFingerprints": {_FINGERPRINT: f"{uri}#{rule_id}"},
    }


def _detailed(title: str, details: List[str]) -> str:
    """A result's message: its title and, after it, every item or piece of evidence it
    carries -- the detail of one target, so never capped."""
    return f"{title}: {'; '.join(details)}" if details else title


def _profile_message(entry: ComplianceResult, t: Translator) -> str:
    """``<Name>: <status> — <detail>``: the status in the report's language, the detail
    as the CSV gives it (every violation with its reason, then what was not verified)."""
    status = compliance_label(t, entry.status)
    detail = "; ".join(profile_detail(entry, t))
    return f"{entry.name}: {status} — {detail}" if detail else f"{entry.name}: {status}"


def _notifications(report: ScanReport, t: Translator) -> List[Dict[str, Any]]:
    """A target the run could not scan (an error), or scanned only in part (a warning),
    in ``t``'s language: the reason and what was not measured too (R6-BC-06)."""
    from ..scanner import describe_unmeasured  # the scanner imports the reports
    from .labels import target_error_text

    notes: List[Dict[str, Any]] = []
    for result in report.results:
        uri = f"{result.target.scheme}://{result.target}"
        # A target that could not be understood names no endpoint: no location, never a
        # URI made up of its text (R7-W-05).
        location = ([] if result.target.spec is not None
                    else [{"physicalLocation": {"artifactLocation": {"uri": uri}}}])
        if not result.ok:
            notes.append({
                "level": "error",
                "descriptor": {"id": "target-not-scanned"},
                "message": {"text": t(
                    "rep.sarif.not_scanned", target=result.target.display_name,
                    reason=target_error_text(result.error or result.status.value, t))},
                "locations": location,
            })
        elif getattr(result, "incomplete", False):
            notes.append({
                "level": "warning",
                "descriptor": {"id": "target-scanned-in-part"},
                "message": {"text": t(
                    "rep.sarif.scanned_in_part", target=result.target.display_name,
                    missing="; ".join(describe_unmeasured(label, t)
                                      for label in result.unmeasured))},
                "locations": location,
            })
    # A standard asked for that no target could be assessed against: said, by name.
    notes.extend(
        {
            "level": "warning",
            "descriptor": {"id": "profiles-not-assessed"},
            "message": {"text": t("rep.cond.profiles_unassessed", profiles=named(unassessed, t))},
            "locations": [],
        }
        for unassessed in [unassessed_profiles(report)] if unassessed
    )
    return notes


def render(report: ScanReport, t: Optional[Translator] = None) -> str:
    t = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for result in report.results:
        if not result.ok:
            continue
        uri = f"{result.target.scheme}://{result.target}"
        for finding in result.findings:
            rules.setdefault(
                finding.id,
                _rule(
                    t,
                    finding.id,
                    finding.title,
                    finding.description,
                    finding.remediation,
                    finding.severity,
                    finding.references,
                ),
            )
            results.append(_result_entry(
                finding.id, finding.severity, _detailed(finding.title, finding.items), uri))
        for vulnerability in result.vulnerabilities:
            rules.setdefault(
                vulnerability.id,
                _rule(
                    t,
                    vulnerability.id,
                    vulnerability.name,
                    vulnerability.description,
                    vulnerability.remediation,
                    vulnerability.severity,
                    vulnerability.references,
                ),
            )
            results.append(
                _result_entry(vulnerability.id, vulnerability.severity,
                              _detailed(vulnerability.name, vulnerability.evidence), uri)
            )
        for entry in result.compliance:
            # A profile met with nothing more to say is no result; a failed one is a
            # warning, an unassessed one a note -- its message says why, every reason.
            if entry.status is ComplianceStatus.PASS:
                continue
            rule_id = f"profile/{entry.profile_id}"
            rules.setdefault(
                rule_id,
                _rule(
                    t,
                    rule_id,
                    entry.name,
                    entry.summary or entry.reference,
                    "",
                    Severity.MEDIUM,
                    [entry.url] if entry.url else [],
                ),
            )
            entry_level = "warning" if entry.status is ComplianceStatus.FAIL else "note"
            results.append(_result_entry(
                rule_id, Severity.MEDIUM, _profile_message(entry, t), uri, entry_level))

    # A profile rule is a warning only when one of its results is: a standard that was only
    # ever left unassessed is a note, with no security severity to sort it by.
    warned = {entry["ruleId"] for entry in results if entry["level"] == "warning"}
    for rule_id, rule in rules.items():
        if rule_id.startswith("profile/") and rule_id not in warned:
            rule["defaultConfiguration"]["level"] = "note"
            del rule["properties"]["security-severity"]

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    # What the run did not check, for a dashboard to read.
                    "activeProbes": report.active_probes,
                    "notChecked": not_checked(report),
                    "trustValidation": report.trust_validation,
                    "incompleteTargets": [
                        result.target.display_name for result in report.results
                        if getattr(result, "incomplete", False)
                    ],
                },
                "invocations": [
                    {
                        # A target that could not be scanned is an analysis that did not
                        # run: said, never a clean run (and a target scanned in part, a
                        # warning).
                        "executionSuccessful": all(result.ok for result in report.results),
                        "toolExecutionNotifications": _notifications(report, t),
                        "commandLine": report.command_line,
                        "startTimeUtc": report.started_at,
                        "endTimeUtc": report.finished_at or report.started_at,
                    }
                ],
            }
        ],
    }
    return json.dumps(document, indent=2)
