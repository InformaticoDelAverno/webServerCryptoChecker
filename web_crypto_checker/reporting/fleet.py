"""What the whole run looks like, worked out once for every format that shows it.

The console, the HTML, OpenMetrics and the inventory all answer the same two
questions about an estate -- how each standard sees it, and how many findings and
vulnerabilities of each severity an endpoint carries -- and four formats working
them out four ways is how they start disagreeing. So they are computed here, from
the model, and every format only dresses them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from ..i18n import Translator
from ..models import ComplianceResult, ComplianceStatus, ScanReport, Severity, TargetResult

__all__ = [
    "ProfileTally", "finding_counts", "profile_detail", "profile_tallies", "vulnerability_counts",
]


@dataclass
class ProfileTally:
    """How one compliance profile fared across the whole run."""

    profile_id: str
    name: str
    authority: str
    edition: str
    passed: List[str] = field(default_factory=list)
    failed: List[str] = field(default_factory=list)
    not_assessed: List[str] = field(default_factory=list)
    offenders: Dict[str, List[str]] = field(default_factory=dict)
    """Endpoint -> what in it the profile objected to, for the failing ones."""

    @property
    def assessed(self) -> int:
        """The endpoints the profile could judge: a pass or a fail, not a shrug."""
        return len(self.passed) + len(self.failed)


def profile_tallies(report: ScanReport) -> Dict[str, ProfileTally]:
    """profile_id -> tally, in first-seen order, from the per-endpoint results."""
    tallies: Dict[str, ProfileTally] = {}
    for result in report.results:
        name = result.target.display_name
        for entry in result.compliance:
            tally = tallies.get(entry.profile_id)
            if tally is None:
                tally = ProfileTally(
                    entry.profile_id, entry.name or entry.profile_id, entry.authority, entry.edition
                )
                tallies[entry.profile_id] = tally
            if entry.status is ComplianceStatus.PASS:
                tally.passed.append(name)
            elif entry.status is ComplianceStatus.NOT_ASSESSED:
                tally.not_assessed.append(name)
            else:
                tally.failed.append(name)
                offenders = sorted({v.subject for v in entry.violations if v.subject})
                if offenders:
                    tally.offenders[name] = offenders
    return tallies


def profile_detail(entry: ComplianceResult, t: Translator) -> List[str]:
    """Everything a profile's verdict rests on, for a CSV row or a SARIF message, in this
    order: each violation with its reason (``subject (reason)``), then each requirement
    it could not test, said as such ("not verified: ..."), never as a violation."""
    return [
        *(f"{v.subject} ({v.reason})" if v.reason else v.subject for v in entry.violations),
        *(t("rep.cmp.unverified_item", reason=reason) for reason in entry.unverified),
    ]


def finding_counts(result: TargetResult) -> Dict[Severity, int]:
    """How many findings of each severity one endpoint carries, every severity present."""
    counts = dict.fromkeys(Severity, 0)
    for finding in result.findings:
        counts[finding.severity] += 1
    return counts


def vulnerability_counts(result: TargetResult) -> Dict[Severity, int]:
    """How many vulnerabilities of each severity one endpoint matched -- the policy's
    and the active probes' alike -- every severity present."""
    counts = dict.fromkeys(Severity, 0)
    for vulnerability in result.vulnerabilities:
        counts[vulnerability.severity] += 1
    return counts
