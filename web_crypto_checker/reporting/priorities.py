"""What to fix first, what closes the most across the fleet, and what decided each
grade -- shared by the human formats.

Three questions a reader asks before anything else: "across everything scanned,
what do I fix today?", "which single change closes the most of it?" and "why did
this server get this letter?". All three are answered here once, from the model,
so console, text and HTML say the same thing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence, Tuple

from ..assessment import class_worst, server_flavour
from ..i18n import Translator
from ..models import (
    SEVERITY_ORDER,
    Category,
    Finding,
    ReanalysisSource,
    ScanReport,
    Severity,
    TargetResult,
    Verdict,
)
from .labels import severity_label
from .lists import named, shown
from .options import RenderOptions

__all__ = [
    "PlannedChange",
    "counted",
    "fix_first",
    "grade_reasons",
    "plan_applies",
    "plan_closes",
    "plan_targets",
    "reanalysis_source_line",
    "remediation_plan",
    "urgent",
]

_URGENT = frozenset({Severity.CRITICAL, Severity.HIGH})
#: The certificate findings behind the ``certificate_invalid`` grade cap; the grade
#: driver names the actual one(s) rather than the cap.
_CERTIFICATE_INVALID_IDS = frozenset(
    {
        "CERT-EXPIRED",
        "CERT-NOT-YET-VALID",
        "CERT-HOSTNAME-MISMATCH",
        "CERT-CHAIN-EXPIRED",
        "CERT-EKU-NO-SERVER-AUTH",
        "CERT-UNTRUSTED",
        "CERT-REVOKED",
        "CERT-BAD-SIGNATURE",
        "CERT-ROCA",
        "CERT-RSA-EXPONENT",
        "CERT-UNPARSEABLE",
        "CERT-KEY-USAGE",
        "CERT-ALTERNATE-INVALID",
    }
)
_CLASS_REASON_KEYS = {
    Category.INSECURE: "rep.cap.class_insecure",
    Category.WEAK: "rep.cap.class_weak",
    Category.UNKNOWN: "rep.cap.class_unknown",
    Category.ACCEPTABLE: "rep.cap.class_acceptable",
}
_JUDGED = (Verdict.ACCEPTABLE, Verdict.WEAK, Verdict.INSECURE)


def fix_first(report: ScanReport) -> List[Tuple[TargetResult, Finding]]:
    """What the "fix first" list names: the first entries of :func:`urgent`, capped
    like every run-wide list (:mod:`.lists`); the rest are counted, not dropped."""
    return shown(urgent(report))


def urgent(report: ScanReport) -> List[Tuple[TargetResult, Finding]]:
    """Every critical and high finding and vulnerability across every reachable target,
    worst first (a vulnerability the scan could not settle, or one about the client, does
    not qualify). The sort is stable, so within a severity the scan's own order (target,
    then the target's already-sorted findings) is kept."""
    pairs: List[Tuple[TargetResult, Finding, int]] = []
    for result in report.results:
        if not result.ok:
            continue
        pairs.extend((result, finding, 0) for finding in result.findings
                     if finding.severity in _URGENT)
        pairs.extend(
            (result, _as_finding(match), 0 if getattr(match, "confirmed", True) else 1)
            for match in result.vulnerabilities
            if match.severity in _URGENT
            and not getattr(match, "undetermined", False)
            and getattr(match, "affects", "server") != "client"
        )
    # Worst severity first; within it, what was measured before what was only read from a
    # version string (a Heartbleed the probe confirmed outranks a CVE a banner suggests).
    pairs.sort(key=lambda pair: (SEVERITY_ORDER.index(pair[1].severity), pair[2]))
    return [(result, finding) for result, finding, _rank in pairs]


def _as_finding(match: Any) -> Finding:
    """A vulnerability in the shape "Fix first" lists: a Heartbleed is as urgent as any
    finding, and leaving it out is how "nothing critical" came to be printed over one."""
    return Finding(
        id=match.id,
        severity=match.severity,
        title=match.name,
        description=match.description,
        remediation=match.remediation,
        items=list(match.evidence),
        references=list(match.references),
    )


@dataclass(frozen=True)
class PlannedChange:
    """One change to apply, and what applying it settles across the whole scan."""

    change: str
    """The configuration line to apply -- or the lines one caveat covers -- and, when no
    directive closes the finding, the advice itself."""
    comment: str
    """The caveat: what the change stops accepting. Empty only when ``pasteable`` is
    false, because a line somebody pastes without being told what it drops is the
    dangerous artefact this section could otherwise produce."""
    pasteable: bool
    """Whether ``change`` is configuration to paste (and so carries a caveat) or prose."""
    caveat_target: str
    """The endpoint ``comment`` was written for: the first one in scan order that needs
    this change."""
    caveat_varies: bool
    """Whether the endpoints of this entry disagree on what the change drops. The caveat
    names what a server stops accepting, so it is written per server: apply one entry to
    eight machines on the strength of the first machine's caveat and the fifth may lose
    something the caveat never mentioned. True makes the report say so."""
    targets: Tuple[str, ...]
    """Where it applies, in scan order, each endpoint named once."""
    by_severity: Tuple[Tuple[Severity, int], ...]
    """How many findings it closes, per severity, worst first. Never empty: a change
    that closes nothing is not in the plan."""
    unidentified: Tuple[str, ...] = ()
    """The endpoints among ``targets`` whose ``Server`` header named no software the
    tool recognises: the line is written for nginx there, and each one's own block
    says so; the plan has to say it too (C-05)."""

    @property
    def closes(self) -> int:
        """How many findings this one change closes across the scan."""
        return sum(count for _, count in self.by_severity)

    @property
    def severity(self) -> Severity:
        """The worst severity it closes, which is what the plan is ordered by."""
        return self.by_severity[0][0]


#: What an operator would actually do, as a grouping key: the kind of change, the
#: finding it belongs to (only when the finding's own remediation is the change) and
#: the text itself.
_Key = Tuple[str, str, str]


@dataclass
class _Draft:
    """One change: gathered per target first, then merged across the whole scan."""

    change: str
    comment: str
    pasteable: bool
    caveat_target: str = ""
    caveat_varies: bool = False
    targets: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    unidentified: List[str] = field(default_factory=list)


def _by_id(findings: Sequence[Finding]) -> Dict[str, List[Finding]]:
    grouped: Dict[str, List[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.id, []).append(finding)
    return grouped


def _closed(grouped: Dict[str, List[Finding]], ids: Sequence[str]) -> List[Finding]:
    """The findings of this target that the named ids stand for. An id with no finding
    behind it (a line written for a condition nothing reported) simply contributes none."""
    return [finding for identifier in ids for finding in grouped.get(identifier, [])]


def _config_changes(result: TargetResult) -> List[Tuple[List[str], str, List[str]]]:
    """This target's configuration lines folded into units of work: a commented line,
    plus any later line that carries no caveat of its own -- a directive and the setting
    it needs are one change, and the caveat above covers both."""
    changes: List[Tuple[List[str], str, List[str]]] = []
    for recommendation in result.recommendations:
        if not recommendation.directive:
            continue
        if not recommendation.comment and changes:
            lines, _, ids = changes[-1]
            lines.append(recommendation.as_config_line())
            ids.extend(recommendation.closes)
            continue
        changes.append(
            ([recommendation.as_config_line()], recommendation.comment, list(recommendation.closes))
        )
    return changes


def _target_changes(result: TargetResult) -> List[Tuple[_Key, _Draft]]:
    """Every change this one target needs, keyed by what an operator would actually do:
    the configuration line, the advice when there is no line, and -- for a finding no
    recommendation covers -- the finding's own remediation, so nothing with a fix is
    left out of the plan."""
    grouped = _by_id(result.findings)
    changes: List[Tuple[_Key, _Draft]] = []
    covered: List[str] = []
    for lines, comment, ids in _config_changes(result):
        if not comment:
            # A pasteable line with no caveat never enters the plan: what it stops
            # accepting would go unsaid. The target's own block still shows it, under
            # the commented change it belongs to.
            continue
        change = "\n".join(lines)
        changes.append(
            (
                ("config", "", change),
                _Draft(change, comment, True, findings=_closed(grouped, ids)),
            )
        )
        covered.extend(ids)
    for recommendation in result.recommendations:
        # Advice with no text says nothing, so it is no change: whatever it claimed to
        # close falls through to the finding's own remediation below.
        if recommendation.directive or not recommendation.comment:
            continue
        advice = recommendation.comment
        changes.append(
            (
                ("advice", "", advice),
                _Draft(advice, "", False, findings=_closed(grouped, recommendation.closes)),
            )
        )
        covered.extend(recommendation.closes)
    for finding in result.findings:
        if finding.id in covered or not finding.remediation:
            continue
        changes.append(
            (
                ("finding", finding.id, finding.remediation),
                _Draft(finding.remediation, "", False, findings=[finding]),
            )
        )
    return changes


def _freeze(draft: _Draft) -> PlannedChange:
    counts: Dict[Severity, int] = {}
    for finding in draft.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return PlannedChange(
        change=draft.change,
        comment=draft.comment,
        pasteable=draft.pasteable,
        caveat_target=draft.caveat_target,
        caveat_varies=draft.caveat_varies,
        targets=tuple(draft.targets),
        unidentified=tuple(draft.unidentified),
        by_severity=tuple(
            (severity, counts[severity]) for severity in SEVERITY_ORDER if severity in counts
        ),
    )


def remediation_plan(report: ScanReport) -> List[PlannedChange]:
    """The whole scan's work grouped by the change that closes it, instead of by the
    server it was found on.

    "Fix first" answers what is worst; on a fleet the question is the other one: which
    single change closes the most, so the afternoon is spent on one directive rolled out
    everywhere rather than on sixty per-server sections read one by one. Changes group by
    what an operator does -- the configuration line, the advice when there is no line, the
    finding's own remediation when no recommendation covers it -- and carry the caveat
    that says what each stops accepting.

    Worst severity closed first, then how many findings it closes, then how many
    endpoints it applies to, and the text of the change to break any remaining tie: the
    same scan always produces the same plan, in the same order. A change that closes
    nothing, and a pasteable line with no caveat, are both left out.
    """
    drafts: Dict[_Key, _Draft] = {}
    for result in report.results:
        if not result.ok:
            continue
        name = result.target.display_name
        _flavour, recognised = server_flavour(result.http)
        for key, change in _target_changes(result):
            if not change.findings:
                continue
            draft = drafts.get(key)
            if draft is None:
                # The first target that needs a change also gives it its caveat, and is
                # named as its author: the wording differs between servers (each names
                # what it drops), and the per-target block stays the authority.
                draft = _Draft(change.change, change.comment, change.pasteable, name)
                drafts[key] = draft
            elif change.comment != draft.comment:
                draft.caveat_varies = True
            if name not in draft.targets:
                draft.targets.append(name)
                if change.pasteable and not recognised:
                    draft.unidentified.append(name)
            draft.findings.extend(change.findings)
    plan = [_freeze(draft) for draft in drafts.values()]
    plan.sort(
        key=lambda entry: (
            SEVERITY_ORDER.index(entry.severity),
            -entry.closes,
            -len(entry.targets),
            entry.change,
        )
    )
    return plan


def plan_applies(report: ScanReport, options: RenderOptions) -> bool:
    """Whether this report has a fleet plan to show at all -- asked by every format, so
    the console, the HTML and the JSON never disagree about it.

    It takes more than one endpoint (with one, its own configuration block already says
    everything the plan would), and a caller who wants configuration suggestions: the
    plan is made of them, so ``--no-config-suggestions`` takes it too."""
    return len(report.results) > 1 and options.include_config_snippet


def counted(t: Translator, base: str, n: int, **fields: object) -> str:
    """One counted phrase, picked by the count: ``<base>_one`` when there is exactly
    one, ``<base>_many`` (which gets ``{n}``) otherwise.

    Every counted phrase in the catalogue is two messages rather than one written
    with "finding(s)": that parenthesis is a calque nobody writes, and Spanish would
    still have to agree the article, the adjective and the verb with the number.
    The choice lives here so the console and the HTML cannot make it differently.
    """
    if n == 1:
        return t(f"{base}_one", **fields)
    return t(f"{base}_many", n=n, **fields)


def plan_closes(change: PlannedChange, t: Translator) -> str:
    """What one entry settles, as a sentence. Singular and plural are separate messages
    because "closes 1 finding(s)" is not a sentence anybody writes."""
    severity = severity_label(t, change.severity)
    return counted(t, "rep.plan.closes", change.closes, severity=severity)


def plan_targets(change: PlannedChange, t: Translator) -> str:
    """Where a change applies, as one line: the first endpoints by name and the rest
    counted (:func:`.lists.named`). A plan entry that spells out forty host names is a
    row nobody reads."""
    return named(change.targets, t)


def reanalysis_source_line(source: ReanalysisSource, t: Translator) -> str:
    """Where a reanalysed report's evidence came from, as one line: the file, **when
    the original scan ran** and how much of it there was.

    Computed here rather than in each renderer so the console and the HTML cannot
    end up describing the same provenance differently. Singular and plural are
    separate messages, like everything else counted in this package.
    """
    when = source.scanned_at or t("rep.con.unknown")
    if source.endpoints == 1:
        return t(
            "rep.rea.source_one",
            source=source.source,
            scanned_at=when,
            schema_version=source.schema_version,
        )
    return t(
        "rep.rea.source_many",
        source=source.source,
        scanned_at=when,
        endpoints=source.endpoints,
        schema_version=source.schema_version,
    )


def _lower_first(text: str) -> str:
    return text[:1].lower() + text[1:]


def grade_reasons(result: TargetResult, t: Translator) -> List[str]:
    """Why the grade is what it is, as short phrases: the caps that were applied
    (naming the certificate finding behind a certificate cap), cleartext transport, an
    invalid alternate certificate, and the algorithm class whose worst category set
    the verdict when no cap already says so. Empty means nothing held the grade back."""
    reasons: List[str] = []
    if result.http is not None and result.http.cleartext:
        reasons.append(t("rep.cap.cleartext"))
    caps = list(result.score_breakdown.applied_caps) if result.score_breakdown else []
    ids = {finding.id for finding in result.findings}
    for cap in caps:
        if cap == "cleartext_http":
            continue  # said above, in the words of the transport
        if cap == "certificate_invalid":
            named = [
                _lower_first(finding.title)
                for finding in result.findings
                if finding.id in _CERTIFICATE_INVALID_IDS
            ]
            reasons.extend(named or [t("rep.cap.certificate_invalid")])
        else:
            reasons.append(t(f"rep.cap.{cap}"))
    if "CERT-ALTERNATE-INVALID" in ids and "certificate_invalid" not in caps:
        reasons.append(t("rep.cap.alternate_certificate"))
    if result.verdict in _JUDGED:
        worst = class_worst(
            a.worst_category for a in result.assessments if a.worst_category is not None
        )
        explained = worst is Category.INSECURE and "any_insecure_offered" in caps
        if worst in _CLASS_REASON_KEYS and not explained:
            labels = [
                t(f"rep.html.class_{a.key}").lower()
                for a in result.assessments
                if a.worst_category is worst
            ]
            reasons.append(t(_CLASS_REASON_KEYS[worst], label=join_and(labels, t)))
    return reasons


def join_and(items: Sequence[str], t: Translator) -> str:
    """``a``, ``a and b``, ``a, b and c`` -- in the report's language."""
    if len(items) <= 1:
        return "".join(items)
    return t("rep.list.and", head=", ".join(items[:-1]), last=items[-1])


def join_reasons(reasons: Sequence[str]) -> str:
    """The reasons behind a grade, one clause each: separated by "; " so a reason that
    names several things ("versions and suites") still reads as one."""
    return "; ".join(reasons)
