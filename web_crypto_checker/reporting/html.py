"""A single self-contained HTML file: no external fonts, scripts or styles.

Nothing is fetched when the report is opened, so it leaks nothing to the network
and works offline. It adapts to the reader's light or dark theme, prints cleanly,
and uses a rich layout: a summary of the whole run
(stat cards, the most widespread vulnerabilities, conformance by profile, a table
of every target), the fleet remediation plan when there is more than one target,
the expiry calendar (always drawn, empty or not),
and then one collapsible card per target with its overview,
certificate, standards conformance, algorithm ratings, offered protocols,
vulnerabilities and configuration findings.
"""

from __future__ import annotations

import html as _html
import re
from typing import Dict, List, Optional, Sequence, Tuple

from ..assessment import FLAVOUR_NAMES, server_flavour
from ..i18n import Translator, sized_algorithm
from ..models import (
    CATEGORY_ORDER,
    SEVERITY_ORDER,
    ClassAssessment,
    ComplianceResult,
    ComplianceStatus,
    Finding,
    PostQuantumStatus,
    ScanReport,
    ScanSummary,
    SecurityStrength,
    Severity,
    TargetResult,
    TlsCompressionStatus,
    Verdict,
)
from .conditions import scan_conditions, unassessed_profiles
from .console import limiting_classes, strength_level_word
from .expiry import expiring, item_fields, unchecked, window_phrase
from .fleet import profile_tallies
from .labels import (
    category_label,
    compliance_label,
    finding_titles,
    grade_text,
    policy_label,
    post_quantum_label,
    probe_error_text,
    result_verdict_label,
    sentence_start,
    severity_label,
    target_error_text,
    titled,
    trust_label,
    unreachable_and_not_scanned,
)
from .lists import more_html, named, shown
from .options import RenderOptions
from .priorities import (
    counted,
    fix_first,
    grade_reasons,
    join_reasons,
    plan_applies,
    plan_closes,
    plan_targets,
    reanalysis_source_line,
    remediation_plan,
    urgent,
)
from .protocols import offered_protocols

__all__ = ["render"]

#: NIST security-strength band -> badge CSS class.
_STRENGTH_CLASSES = {
    "high": "recommended",
    "moderate": "acceptable",
    "legacy": "weak",
    "inadequate": "insecure",
}

#: A per-target conformance table longer than this folds behind a summary line.
_COLLAPSE_CONFORMANCE_OVER = 6

#: Verdict -> badge CSS class.
_VERDICT_CLASSES = {
    Verdict.SECURE: "recommended",
    Verdict.ACCEPTABLE: "acceptable",
    Verdict.WEAK: "weak",
    Verdict.INSECURE: "insecure",
    Verdict.UNKNOWN: "unknown",
    Verdict.ERROR: "unknown",
}

#: Post-quantum status -> (label key, badge CSS class).
_PQ_CLASSES = {
    PostQuantumStatus.ENFORCED: "recommended",
    PostQuantumStatus.READY: "acceptable",
    PostQuantumStatus.NOT_READY: "weak",
    PostQuantumStatus.UNKNOWN: "info",
}


_STYLE = """
:root {
  color-scheme: light dark;
  --bg: #f5f6f8;
  --surface: #ffffff;
  --surface-alt: #f0f2f5;
  --border: #d9dee5;
  --text: #1b1f24;
  --muted: #5c6773;
  --accent: #2563eb;
  --ok: #17803d;
  --ok-bg: #e7f6ec;
  --acceptable: #1d4ed8;
  --acceptable-bg: #e6edfe;
  --weak: #a35a00;
  --weak-bg: #fdf0dc;
  --insecure: #b3261e;
  --insecure-bg: #fbe6e4;
  --unknown: #6b3fa0;
  --unknown-bg: #f0e9f9;
  --info: #55606d;
  --info-bg: #eceff3;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14171c;
    --surface: #1c2027;
    --surface-alt: #232830;
    --border: #333b46;
    --text: #e6e9ee;
    --muted: #9aa5b1;
    --accent: #7aa2f7;
    --ok: #4ade80; --ok-bg: #14301f;
    --acceptable: #7aa2f7; --acceptable-bg: #172136;
    --weak: #fbbf24; --weak-bg: #33260a;
    --insecure: #f87171; --insecure-bg: #3a1a18;
    --unknown: #c4a2f5; --unknown-bg: #271a38;
    --info: #9aa5b1; --info-bg: #242a32;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 0 1rem 4rem;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
    "Helvetica Neue", Arial, sans-serif;
  font-size: 15px;
  line-height: 1.55;
}
.wrap { max-width: 1100px; margin: 0 auto; }
code, pre, .mono {
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas,
    "Liberation Mono", monospace;
}
h1, h2, h3 { line-height: 1.25; margin: 0; }
h1 { font-size: 1.6rem; }
h2 { font-size: 1.2rem; margin-bottom: .75rem; }
h3 {
  font-size: .95rem;
  text-transform: uppercase;
  letter-spacing: .06em;
  color: var(--muted);
  margin-bottom: .5rem;
  margin-top: 1.5rem;
}
h4 { margin: 0; font-size: .95rem; }
a { color: var(--accent); }
header.page {
  padding: 2rem 0 1.25rem;
  border-bottom: 1px solid var(--border);
  margin-bottom: 1.5rem;
}
header.page .meta { color: var(--muted); font-size: .875rem; margin-top: .5rem; }
header.page .meta span { margin-right: 1.25rem; display: inline-block; max-width: 100%; }
section { margin-bottom: 2rem; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.25rem;
  margin-bottom: 1.5rem;
}
.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: .75rem;
  margin-bottom: 1.5rem;
}
.stat {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: .9rem 1rem;
}
.stat .value { font-size: 1.75rem; font-weight: 650; line-height: 1.1; }
.stat .label {
  color: var(--muted);
  font-size: .8rem;
  text-transform: uppercase;
  letter-spacing: .05em;
  margin-top: .2rem;
}
.table-scroll { overflow-x: auto; -webkit-overflow-scrolling: touch; }
table { border-collapse: collapse; width: 100%; font-size: .9rem; }
th, td {
  text-align: left;
  padding: .5rem .65rem;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  font-size: .78rem;
  text-transform: uppercase;
  letter-spacing: .05em;
  color: var(--muted);
  font-weight: 600;
  white-space: nowrap;
}
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover { background: var(--surface-alt); }
.badge {
  display: inline-block;
  padding: .1rem .5rem;
  border-radius: 999px;
  font-size: .74rem;
  font-weight: 650;
  letter-spacing: .03em;
  white-space: nowrap;
}
.badge.recommended { color: var(--ok); background: var(--ok-bg); }
.badge.acceptable { color: var(--acceptable); background: var(--acceptable-bg); }
.badge.weak { color: var(--weak); background: var(--weak-bg); }
.badge.insecure { color: var(--insecure); background: var(--insecure-bg); }
.badge.unknown { color: var(--unknown); background: var(--unknown-bg); }
.badge.informational, .badge.info { color: var(--info); background: var(--info-bg); }
.badge.critical { color: #fff; background: var(--insecure); }
.badge.high { color: var(--insecure); background: var(--insecure-bg); }
.badge.medium { color: var(--weak); background: var(--weak-bg); }
.badge.low { color: var(--acceptable); background: var(--acceptable-bg); }
.grade {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 3rem;
  height: 3rem;
  border-radius: 10px;
  font-size: 1.5rem;
  font-weight: 700;
  padding: 0 .5rem;
}
.grade.g-Aplus, .grade.g-A { color: var(--ok); background: var(--ok-bg); }
.grade.g-B { color: var(--acceptable); background: var(--acceptable-bg); }
.grade.g-C, .grade.g-D { color: var(--weak); background: var(--weak-bg); }
.grade.g-F { color: #fff; background: var(--insecure); }
.grade.g-none { color: var(--info); background: var(--info-bg); }
details.profile { border: 1px solid var(--border); border-radius: 8px; margin-top: .6rem; }
details.profile > summary {
  cursor: pointer; padding: .6rem .9rem; display: flex; gap: .6rem;
  align-items: center; flex-wrap: wrap;
}
details.profile > summary::-webkit-details-marker { display: none; }
details.profile .conf-groups { padding: 0 .9rem .6rem; }
.conf-group { margin-top: .6rem; }
.conf-group h4 { color: var(--muted); font-size: .82rem; text-transform: uppercase; }
.conf-group ul { margin: .3rem 0; padding-left: 1.2rem; }
.target { margin-bottom: 1.5rem; }
.target > summary {
  cursor: pointer;
  list-style: none;
  padding: 1rem 1.25rem;
  display: flex;
  align-items: center;
  gap: 1rem;
  flex-wrap: wrap;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
}
.target[open] > summary { border-radius: 10px 10px 0 0; border-bottom: none; }
.target > summary::-webkit-details-marker { display: none; }
.target > summary:hover { background: var(--surface-alt); }
.target .name { font-size: 1.1rem; font-weight: 650; }
.target .sub { color: var(--muted); font-size: .85rem; }
.target .spacer { flex: 1 1 auto; }
.target .body {
  border: 1px solid var(--border);
  border-top: none;
  border-radius: 0 0 10px 10px;
  padding: 1.25rem;
  background: var(--surface);
}
.kv {
  display: grid;
  grid-template-columns: minmax(7rem, max-content) minmax(0, 1fr);
  gap: .3rem 1rem;
  font-size: .9rem;
  margin-bottom: 1rem;
}
.kv dt { color: var(--muted); }
.kv dd { margin: 0; overflow-wrap: anywhere; }
.finding {
  border-left: 3px solid var(--border);
  padding: .1rem 0 .1rem .9rem;
  margin-bottom: 1.1rem;
}
.finding.critical, .finding.high { border-left-color: var(--insecure); }
.finding.medium { border-left-color: var(--weak); }
.finding.low { border-left-color: var(--acceptable); }
.finding.info { border-left-color: var(--info); }
.finding .title { font-weight: 650; margin-left: .4rem; }
.finding p { margin: .4rem 0; }
.finding .fix { color: var(--muted); }
.finding ul { margin: .4rem 0; padding-left: 1.2rem; }
.finding li {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: .85rem;
  overflow-wrap: anywhere;
}
.tags { color: var(--muted); font-size: .8rem; }
.note { color: var(--muted); font-size: .85rem; }
.more { color: var(--muted); font-size: .85rem; margin: .25rem 0 0; }
/* The reanalysis banner. Loud on purpose and above everything else: a reader who
   mistakes a reanalysed report for a fresh scan is reading an audit dated today
   about a server as it was months ago. */
.reanalysis {
  background: var(--weak-bg);
  border: 1px solid var(--weak);
  border-radius: 8px;
  padding: .9rem 1rem;
  margin-bottom: 1.25rem;
}
.reanalysis h2 { color: var(--weak); font-size: 1rem; margin-bottom: .4rem; }
.reanalysis ul { margin: .35rem 0 0; padding-left: 1.2rem; }
.reanalysis li { font-size: .85rem; }
pre.config {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: .9rem 1rem;
  font-size: .85rem;
}
pre.config .comment { color: var(--muted); }
.error { color: var(--insecure); font-weight: 600; }
ul.plain { margin: .4rem 0; padding-left: 1.2rem; }
ol.plan { margin: .4rem 0; padding-left: 1.6rem; }
ol.plan li { margin-bottom: .9rem; }
ol.plan li p { margin: .2rem 0; }
footer {
  border-top: 1px solid var(--border);
  padding-top: 1rem;
  margin-top: 2rem;
  color: var(--muted);
  font-size: .82rem;
}
/* A condition of the scan the reader must not miss (the active probes not run). */
.notice {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 4px solid var(--weak);
  border-radius: 8px;
  padding: .8rem 1rem;
  margin-bottom: 1.25rem;
  font-size: .9rem;
}
/* Responsive: the report never makes the page wider than the screen, on its
   own or inside the web page's iframe, from a 390 px phone to a desktop. Long
   unbroken strings (hashes, fingerprints, algorithm names, URLs, command
   lines) wrap anywhere; a wide table scrolls inside its own .table-scroll box,
   its words kept whole and its headings unwrapped so no column is shredded;
   on a phone a table.stack (algorithms, conformance detail) turns each row
   into a card instead; a <pre> keeps its lines and scrolls on its own, with
   its comments wrapped. */
html { -webkit-text-size-adjust: 100%; }
body { overflow-wrap: anywhere; }
table { overflow-wrap: break-word; }
th, .badge, .grade { overflow-wrap: normal; }
.table-scroll { max-width: 100%; }
pre { max-width: 100%; overflow-x: auto; white-space: pre; }
pre .comment { white-space: pre-wrap; }
img, svg { max-width: 100%; height: auto; }
@media (max-width: 640px) {
  body { font-size: 14px; padding: 0 .75rem 3rem; }
  h1 { font-size: 1.3rem; }
  h2 { font-size: 1.1rem; }
  header.page { padding: 1.25rem 0 1rem; margin-bottom: 1rem; }
  header.page .meta span { margin-right: .75rem; }
  .card, .target .body { padding: .9rem; }
  .target > summary { padding: .75rem .9rem; gap: .5rem .75rem; }
  .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .5rem; }
  .stat { padding: .7rem .8rem; }
  .stat .value { font-size: 1.4rem; }
  table { font-size: .85rem; }
  th, td { padding: .4rem .5rem; }
  .kv { grid-template-columns: minmax(0, 1fr); gap: 0; }
  .kv dt { margin-top: .4rem; }
  table.stack thead {
    position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0);
  }
  table.stack, table.stack tbody, table.stack tr { display: block; width: 100%; }
  table.stack tr { padding: .55rem 0; border-bottom: 1px solid var(--border); }
  table.stack tbody tr:last-child { border-bottom: none; }
  table.stack td { display: block; border: none; padding: .15rem 0; overflow-wrap: anywhere; }
  table.stack td:not(:last-child) { display: inline-block; margin-right: .6rem; }
}
@media print {
  body { background: #fff; padding: 0; font-size: 11pt; }
  .card, .stat, .target > summary, .target .body { border-color: #bbb; break-inside: avoid; }
  .target > summary { background: #fff; }
  details { display: block; }
  details > summary { list-style: none; }
  pre { white-space: pre-wrap; overflow: visible; }
  .table-scroll { overflow: visible; }
}
"""

_SCRIPT = """
document.addEventListener('click', function (event) {
  var action = event.target && event.target.dataset ? event.target.dataset.action : null;
  if (!action) return;
  var open = action === 'expand';
  document.querySelectorAll('details.target').forEach(function (node) { node.open = open; });
});
"""


def _e(value: object) -> str:
    """HTML-escape any value."""
    return _html.escape(str(value), quote=True)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "target"


def _grade_class(grade: Optional[str]) -> str:
    if not grade:
        return "g-none"
    return "g-" + grade.replace("+", "plus")


def _badge(text: str, css_class: str) -> str:
    return f'<span class="badge {_e(css_class)}">{_e(text)}</span>'


# --------------------------------------------------------------------------- #
# Sections
# --------------------------------------------------------------------------- #


def _header(report: ScanReport, t: Translator) -> str:
    return (
        '<header class="page"><div class="wrap">'
        f"<h1>{_e(report.tool)} &mdash; {_e(t('rep.html.audit_title'))}</h1>"
        '<div class="meta">'
        f"<span>{_e(t('rep.html.generated', when=report.finished_at or report.started_at))}</span>"
        f"<span>{_e(counted(t, 'rep.html.targets_count', report.summary.total))}</span>"
        f"<span>{_e(t('rep.html.policy', name=policy_label(report.policy, '?')))}</span>"
        f"<span>{_e(report.tool)} {_e(report.version)}</span>"
        "</div></div></header>"
    )


def _reanalysis_section(report: ScanReport, t: Translator) -> str:
    """The banner that keeps a reanalysed report from passing for a scan.

    Above the summary, because it qualifies every number below it: where the
    evidence came from, when it was really gathered, and every judgement the
    saved evidence cannot support -- spelled out rather than left out, since an
    omission here would be read as a clean result.
    """
    provenance = report.reanalysed_from
    if provenance is None:
        return ""
    sources = "".join(
        f"<li>{_e(reanalysis_source_line(source, t))}</li>"
        for source in shown(provenance.sources)
    )
    gaps = ""
    if provenance.not_reassessed:
        items = "".join(
            f"<li>{_e(gap.detail)}"
            + (
                f'<br><span class="note">'
                f'{_e(t("rep.rea.gap_targets", targets=named(gap.targets, t)))}</span>'
                if gap.targets
                else ""
            )
            + "</li>"
            for gap in provenance.not_reassessed
        )
        gaps = f"<p><strong>{_e(t('rep.rea.not_reassessed'))}</strong></p><ul>{items}</ul>"
    return (
        f'<section class="reanalysis"><h2>{_e(t("rep.rea.banner"))}</h2>'
        f"<ul>{sources}</ul>{more_html(provenance.sources, t)}{gaps}</section>"
    )


def _stat(t: Translator, value: object, label_key: str, css_class: str = "") -> str:
    style = f' style="color: var(--{css_class})"' if css_class else ""
    return (
        f'<div class="stat"><div class="value"{style}>{_e(value)}</div>'
        f'<div class="label">{_e(t(label_key))}</div></div>'
    )


def _conf_group(
    t: Translator, status: ComplianceStatus, names: List[str], css_class: str
) -> str:
    if not names:
        return ""
    items = "".join(f"<li>{_e(name)}</li>" for name in shown(names))
    return (
        f'<div class="conf-group"><h4>{_e(compliance_label(t, status))} '
        f'{_badge(str(len(names)), css_class)}</h4><ul>{items}</ul>{more_html(names, t)}</div>'
    )


def _conformance_by_profile(report: ScanReport, t: Translator, web: bool = False) -> str:
    """One collapsible accordion per profile: how the whole run looks to each standard.

    With nothing evaluated it says how to ask for it: the command line's notice
    names the flag, the web's points at the form, because a reader of the web
    front end has no ``--profile`` to type.
    """
    profiles = profile_tallies(report)
    if not profiles:
        # Standards asked for and assessed on no target are named, unassessed; the
        # advice to ask for one is only for a run that asked for none.
        unassessed = unassessed_profiles(report)
        key = "rep.html.conformance_not_evaluated" + ("_web" if web else "")
        text = (t("rep.cond.profiles_unassessed", profiles=named(unassessed, t))
                if unassessed else t(key))
        return (
            f'<div class="card"><h2>{_e(t("rep.html.conformance_heading"))}</h2>'
            f'<p class="note">{_e(text)}</p></div>'
        )

    blocks = []
    for agg in profiles.values():
        assessed = len(agg.passed) + len(agg.failed)
        css_class = "recommended" if not agg.failed and agg.passed else (
            "insecure" if not agg.passed else "acceptable"
        )
        # The name, authority and edition are the standard's own words, quoted from the
        # profile data; the ``cita`` class marks them as such.
        meta = f' &middot; <span class="cita">{_e(agg.authority)}</span>' if agg.authority else ""
        edition = f' <span class="mono cita">{_e(agg.edition)}</span>' if agg.edition else ""
        fail_group = ""
        if agg.failed:
            items = "".join(
                f"<li>{_e(server)}"
                + (
                    ': <span class="mono">' + _e(", ".join(agg.offenders[server])) + "</span>"
                    if agg.offenders.get(server)
                    else ""
                )
                + "</li>"
                for server in shown(agg.failed)
            )
            fail_group = (
                '<div class="conf-group"><h4>'
                f'{_e(compliance_label(t, ComplianceStatus.FAIL))} '
                f'{_badge(str(len(agg.failed)), "insecure")}'
                f"</h4><ul>{items}</ul>{more_html(agg.failed, t)}</div>"
            )
        groups = (
            _conf_group(t, ComplianceStatus.PASS, agg.passed, "recommended")
            + fail_group
            + _conf_group(t, ComplianceStatus.NOT_ASSESSED, agg.not_assessed, "weak")
        )
        badge = _badge(
            t("rep.html.conf_summary", passed=len(agg.passed), total=assessed), css_class
        )
        blocks.append(
            f'<details class="profile"><summary><span class="cita">{_e(agg.name)}</span>'
            f'{meta}{edition} {badge}</summary><div class="conf-groups">{groups}</div></details>'
        )
    return (
        f'<div class="card"><h2>{_e(t("rep.html.conformance_heading"))}</h2>'
        f'<p class="note">{_e(t("rep.html.conformance_intro"))}</p>'
        f'{"".join(blocks)}</div>'
    )


def _active_probes_notice(report: ScanReport, t: Translator, web: bool) -> str:
    """The active probes that did not run, said instead of left out.

    Without them what only they detect is not assessed; a report that stayed silent
    would pass that off as clean. A report that does not say (``None``: a reanalysis,
    or one saved by an older version) gets no notice: it cannot know.
    """
    if report.active_probes is not False:
        return ""
    body = t("rep.html.active_off_web" if web else "rep.html.active_off_cli")
    return (
        '<div class="notice" role="note">'
        f'<strong>{_e(t("rep.html.active_off_title"))}</strong> {_e(body)}</div>'
    )


def _conditions_notice(report: ScanReport, t: Translator, web: bool = False) -> str:
    """The other conditions of the scan (chain validation off, targets measured in part),
    in the same notice box as the active probes: what was not checked is said."""
    notices = [
        condition for condition in scan_conditions(report, t, web)
        if not condition.startswith(t("rep.html.active_off_title"))
    ]
    return "".join(f'<div class="notice" role="note">{_e(text)}</div>' for text in notices)


def _summary_section(report: ScanReport, t: Translator, web: bool = False) -> str:
    summary: ScanSummary = report.summary
    cards = [
        _stat(t, summary.total, "rep.html.stat_targets"),
        _stat(t, summary.by_verdict.get(Verdict.SECURE.value, 0), "rep.html.stat_secure", "ok"),
        _stat(
            t,
            summary.by_verdict.get(Verdict.ACCEPTABLE.value, 0),
            "rep.html.stat_acceptable",
            "acceptable",
        ),
        _stat(
            t,
            # Every non-secure, non-acceptable verdict needs attention, INCLUDING unjudgeable and
            # errored ones -- otherwise a server whose verdict is neither SECURE nor ACCEPTABLE
            # (an UNKNOWN/ERROR result) would vanish from both cards and the totals would not
            # add up.
            summary.by_verdict.get(Verdict.WEAK.value, 0)
            + summary.by_verdict.get(Verdict.INSECURE.value, 0)
            + summary.by_verdict.get(Verdict.UNKNOWN.value, 0)
            + summary.by_verdict.get(Verdict.ERROR.value, 0),
            "rep.html.stat_need_action",
            "insecure",
        ),
        _stat(t, f"{summary.post_quantum_ready}/{summary.total}", "rep.html.stat_pq_ready"),
        _stat(t, summary.vulnerable, "rep.html.stat_cve", "insecure"),
        _stat(
            t,
            summary.average_score if summary.average_score is not None else "-",
            "rep.html.stat_avg_score",
        ),
    ]
    if summary.undetermined:
        cards.append(_stat(t, summary.undetermined, "rep.html.stat_undetermined", "weak"))
    unreachable, invalid = unreachable_and_not_scanned(report.results)
    if unreachable:
        cards.append(_stat(t, unreachable, "rep.html.stat_unreachable", "weak"))
    if invalid:
        cards.append(_stat(t, invalid, "rep.html.stat_not_scanned", "weak"))

    rows = []
    for result in report.results:
        anchor = _slug(str(result.target))
        pq = _badge(post_quantum_label(t, result.post_quantum), _PQ_CLASSES[result.post_quantum])
        verdict_class = _VERDICT_CLASSES[result.verdict]
        trust = (
            _badge(trust_label(t, result.certificate.trust), "info")
            if result.certificate is not None
            else "-"
        )
        rows.append(
            "<tr>"
            f'<td><a href="#{_e(anchor)}">{_e(result.target.display_name)}</a></td>'
            f'<td><strong>{_e(grade_text(result, t))}</strong></td>'
            f'<td>{_e(result.score if result.score is not None else "-")}</td>'
            f"<td>{_badge(result_verdict_label(t, result), verdict_class)}</td>"
            f"<td>{pq}</td>"
            f"<td>{trust}</td>"
            "</tr>"
        )

    titles = finding_titles(report)
    widespread = _count_table(
        t, ("rep.html.widespread_heading", "rep.html.col_vulnerability"),
        summary.by_vulnerability, summary.total, titles,
    )
    frequent = ""
    if len(report.results) > 1:
        frequent = _count_table(
            t, ("rep.sumhdr.most_frequent", "rep.html.col_finding"),
            summary.by_finding, summary.total, titles,
        )

    return (
        '<section id="summary">'
        f'<div class="cards">{"".join(cards)}</div>'
        f"{_fix_first_card(report, t)}"
        f"{widespread}{frequent}"
        f"{_conformance_by_profile(report, t, web)}"
        f'<div class="card"><h2>{_e(t("rep.html.all_targets"))}</h2>'
        '<div class="table-scroll"><table>'
        f"<thead><tr><th>{_e(t('rep.html.col_target'))}</th><th>{_e(t('rep.field.grade'))}</th>"
        f"<th>{_e(t('rep.html.col_score'))}</th><th>{_e(t('rep.field.verdict'))}</th>"
        f"<th>{_e(t('rep.html.col_post_quantum'))}</th><th>{_e(t('rep.html.col_trust'))}</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div></div></section>"
    )


def _count_table(
    t: Translator,
    keys: Tuple[str, str],
    counts: Dict[str, int],
    total: int,
    titles: Dict[str, str],
) -> str:
    """A card listing findings or vulnerabilities by how many targets they hit, most
    first (the summary already ordered them), each by its title with its id beside it;
    ``keys`` are the card's heading and its first column. Empty counts produce no card."""
    if not counts:
        return ""
    heading_key, column_key = keys
    rows = "".join(
        f"<tr><td>{_e(titled(identifier, titles))}</td>"
        f"<td>{_e(t('rep.html.count_of', count=count, total=total))}</td></tr>"
        for identifier, count in shown(list(counts.items()))
    )
    return (
        f'<div class="card"><h2>{_e(t(heading_key))}</h2>'
        '<div class="table-scroll"><table>'
        f"<thead><tr><th>{_e(t(column_key))}</th>"
        f"<th>{_e(t('rep.html.col_targets'))}</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
        f"{more_html(counts, t)}</div>"
    )


def _fix_first_card(report: ScanReport, t: Translator) -> str:
    """The worst findings across every target, worst first, each linking to its card;
    no card at all when there is nothing to fix (norm 44)."""
    pairs = fix_first(report)
    if not pairs:
        return ""
    items = "".join(
        f'<li><a href="#{_e(_slug(str(result.target)))}">{_e(result.target.display_name)}</a>'
        f" &mdash; {_badge(severity_label(t, finding.severity), finding.severity.value)} "
        f"{_e(finding.title)}</li>"
        for result, finding in pairs
    )
    body = f'<ul class="plain">{items}</ul>{more_html(urgent(report), t)}'
    return f'<div class="card"><h2>{_e(t("rep.sumhdr.fix_first"))}</h2>{body}</div>'


def _remediation_plan_section(report: ScanReport, t: Translator, options: RenderOptions) -> str:
    """The whole scan's work grouped by the change that closes it, between the summary
    and the per-target detail. Only with more than one endpoint, and only when the
    caller wants configuration suggestions at all. A pasteable line always carries its
    comment, in the same shape as a target's own block, so nobody copies a directive
    without reading what it stops accepting -- and when the servers of one entry
    disagree about what it drops, the entry says whose caveat is on show.

    The entries are an ordered list: the browser numbers them, which is the same
    ranking the console spells out with ``rep.plan.item``."""
    if not plan_applies(report, options):
        return ""
    plan = remediation_plan(report)
    if not plan:
        body = f'<p class="note">{_e(t("rep.plan.none"))}</p>'
    else:
        items = []
        for change in plan:
            if change.pasteable:
                comment = f'<span class="comment"># {_e(change.comment)}</span>\n'
                what = f'<pre class="config">{comment}{_e(change.change)}</pre>'
            else:
                what = f"<p>{_e(change.change)}</p>"
            if change.caveat_varies:
                varies = t("rep.plan.caveat_varies", target=change.caveat_target)
                what += f'<p class="note">{_e(varies)}</p>'
            if change.unidentified:
                unidentified = t("rep.plan.unidentified", targets=named(change.unidentified, t))
                what += f'<p class="note">{_e(unidentified)}</p>'
            targets = t("rep.plan.targets", targets=plan_targets(change, t))
            items.append(
                f"<li>{what}"
                f'<p class="note">{_e(plan_closes(change, t))}</p>'
                f'<p class="note">{_e(targets)}</p></li>'
            )
        body = f'<ol class="plan">{"".join(items)}</ol>'
    return (
        f'<section id="remediation-plan" class="card">'
        f'<h2>{_e(t("rep.sec.remediation_plan"))}</h2>'
        f'<p class="note">{_e(t("rep.plan.intro"))}</p>{body}</section>'
    )


def _expiry_section(report: ScanReport, t: Translator, options: RenderOptions) -> str:
    """The expiry calendar, between the fleet plan and the per-target detail.

    Always a section, never an omission: when nothing is due the card says so,
    for the same reason the console does -- a reader must be able to tell "checked,
    and nothing is coming" from "nobody looked". An expired entry leads with a
    badge so the eye finds it without reading the dates.
    """
    items = expiring(report, options.expiry_window)
    missing = unchecked(report)
    if not items:
        body = f'<p class="note">{_e(t("rep.cal.none_read" if missing else "rep.cal.none"))}</p>'
    else:
        rows = []
        for item in items:
            mark = _badge(t("rep.cal.expired"), "critical") + " " if item.expired else ""
            fields = {name: _e(value) for name, value in item_fields(item, t).items()}
            rows.append(f"<li>{t('rep.cal.item', mark=mark, **fields)}</li>")
        body = f'<ul class="plain">{"".join(rows)}</ul>'
    if missing:
        body += f'<p class="note">{_e(t("rep.cal.unchecked", targets=named(missing, t)))}</p>'
    window = t("rep.cal.window", window=window_phrase(t, options.expiry_window))
    return (
        '<section id="expiry-calendar" class="card">'
        f'<h2>{_e(t("rep.sec.expiring"))}</h2>'
        f'<p class="note">{_e(window)}</p>{body}</section>'
    )


def _overview(result: TargetResult, t: Translator) -> str:
    entries: List[Tuple[str, str]] = []
    host = result.ip or result.target.host
    address = (result.target.spec if result.target.spec is not None  # R7-W-05: as written
               else f"{host}:{result.target.port}")
    entries.append((t("rep.html.address"), f'<span class="mono">{_e(address)}</span>'))
    if result.grade is not None:
        reasons = grade_reasons(result, t)
        entries.append(
            (
                t("rep.html.grade_driver"),
                _e(sentence_start(join_reasons(reasons)))
                if reasons
                else _e(t("rep.html.no_limitations")),
            )
        )
    strength = result.security_strength
    if strength is not None and strength.effective_bits is not None:
        entries.append((t("rep.html.security_strength"), _strength_value(strength, t)))
    entries.append(
        (t("rep.html.post_quantum"),
         _e(post_quantum_label(t, result.post_quantum)))
    )
    compression = _e(t("rep.html.compression_" + result.compression.value))
    if result.compression is TlsCompressionStatus.ENABLED:
        compression = f'<span class="error">{compression}</span>'
    entries.append((t("rep.html.compression"), compression))
    entries.extend(_http_entries(result, t))
    if result.scanned_at:
        entries.append((t("rep.html.scanned_at"), _e(result.scanned_at)))
    entries.append((t("rep.html.duration"), f"{result.duration_ms} ms"))

    items = "".join(f"<dt>{_e(label)}</dt><dd>{value}</dd>" for label, value in entries)
    return f'<dl class="kv">{items}</dl>'


def _http_entries(result: TargetResult, t: Translator) -> List[Tuple[str, str]]:
    """The HTTP layer in the overview: what it answered, or that it was not measured and
    so its headers were not checked -- the HTML is the report people share, and it said
    nothing either way (C-06)."""
    http = result.http
    entries: List[Tuple[str, str]] = []
    if http is not None and http.reached:
        summary = t(
            "rep.html.http_summary",
            status=http.status_code if http.status_code is not None else "-",
            hsts=http.hsts if http.hsts is not None else t("rep.con.hsts_absent"),
            server=http.server or t("rep.con.server_hidden"),
        )
        entries.append((t("rep.html.http_layer"), _e(summary)))
    elif http is not None:
        reason = probe_error_text(http.error or "", t) or "-"
        warning = _e(t("rep.html.http_not_measured", reason=reason))
        entries.append((t("rep.html.http_layer"), f'<span class="error">{warning}</span>'))
    if result.http2 is not None:
        entries.append((t("rep.html.http2_label"),
                        _e(t("rep.html.http2_yes" if result.http2.supported
                             else "rep.html.http2_no"))))
    if result.http3_reachable is not None:
        entries.append((t("rep.html.http3_label"),
                        _e(t(_HTTP3_KEYS[result.http3_reachable]))))
    elif result.ok and not (http and http.cleartext):
        # The QUIC probe could not even be sent: not measured, which is not "no HTTP/3" --
        # said here as the console and the text say it (N-09).
        warning = _e(t("rep.con.http3_unchecked"))
        entries.append((t("rep.html.http3_label"), f'<span class="error">{warning}</span>'))
    return entries


_HTTP3_KEYS = {True: "rep.con.http3_reachable", False: "rep.con.http3_not_reachable"}


def _strength_value(strength: SecurityStrength, t: Translator) -> str:
    """The badge, the bits, the level's one-line explanation, what holds it down and
    where the bands come from -- once, in the overview."""
    level_class = _STRENGTH_CLASSES.get(strength.level_id, "info")
    parts = [
        f"{_badge(strength_level_word(strength), level_class)} "
        f"{_e(t('rep.html.n_bit', bits=strength.effective_bits))}"
    ]
    if strength.level_description:
        parts.append(f"&mdash; {_e(strength.level_description)}")
    if strength.limiting:
        parts.append(_e(t("rep.html.held_down_by", items=limiting_classes(strength, t))))
    if strength.reference:
        source = _e(t("rep.html.source", ref=strength.reference))
        parts.append(f'<span class="note">{source}</span>')
    return " ".join(parts)


def _certificate_block(result: TargetResult, t: Translator) -> str:
    chain = result.certificate
    if chain is None:
        return ""
    leaf = chain.leaf
    if leaf is None:
        reason = probe_error_text(chain.error or "", t)
        return (
            f"<h3>{_e(t('rep.html.certificate_heading'))}</h3>"
            f'<p class="note">{_e(t("rep.html.certificate_not_retrieved", error=reason))}</p>'
        )
    key = leaf.key_type
    if leaf.key_bits:
        key = t("rep.con.key_bits", type=leaf.key_type, bits=leaf.key_bits)
    elif leaf.curve:
        key = f"{leaf.key_type} ({leaf.curve})"
    entries: List[Tuple[str, str]] = [
        (t("rep.html.cert_subject"), f'<span class="mono">{_e(leaf.subject)}</span>'),
        (t("rep.html.cert_key"), _e(key)),
        (t("rep.html.cert_signature"), _e(leaf.signature_algorithm)),
        (t("rep.html.cert_trust"), _badge(trust_label(t, chain.trust), "info")),
    ]
    names = [*leaf.sans, *leaf.ip_sans]  # the IP addresses of the SAN too (R6-BC-04)
    if names:
        entries.append(
            (t("rep.html.cert_sans"), f'<span class="mono">{_e(", ".join(names))}</span>')
        )
    items = "".join(f"<dt>{_e(label)}</dt><dd>{value}</dd>" for label, value in entries)
    return f"<h3>{_e(t('rep.html.certificate_heading'))}</h3><dl class=\"kv\">{items}</dl>"


def _algorithm_table(assessment: ClassAssessment, t: Translator) -> str:
    if not assessment.algorithms:
        return ""
    rows = []
    for algorithm in assessment.algorithms:
        rows.append(
            "<tr>"
            f"<td>{_badge(category_label(t, algorithm.category), algorithm.category.value)}</td>"
            f'<td class="mono">{_e(sized_algorithm(algorithm.name, t))}</td>'
            f'<td class="tags">{_e(", ".join(algorithm.tags))}</td>'
            f'<td class="note">{_e(algorithm.notes)}</td>'
            "</tr>"
        )
    title = _e(t("rep.html.class_" + assessment.key))
    if assessment.score is not None:
        title += f' <span class="note">({assessment.score}/100)</span>'
    return (
        f"<h3>{title}</h3>"
        '<div class="table-scroll"><table class="stack"><thead><tr>'
        f"<th>{_e(t('rep.html.col_rating'))}</th><th>{_e(t('rep.html.col_algorithm'))}</th>"
        f"<th>{_e(t('rep.html.col_properties'))}</th><th>{_e(t('rep.html.col_notes'))}</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _protocols_block(result: TargetResult, t: Translator) -> str:
    offered = offered_protocols(result)
    if not offered:
        return ""
    items = "".join(f"<li>{_e(name)}</li>" for name in offered)
    return (
        f"<h3>{_e(t('rep.html.protocols_offered'))}</h3><ul class=\"plain\">{items}</ul>"
    )


def _compliance_block(result: TargetResult, t: Translator) -> str:
    """Per-standard conformance, independent of this tool's own grade."""
    if not result.compliance:
        return ""
    # Failing profiles first, then the ones that could not be assessed, then the
    # conforming ones -- the same order the console prints.
    ordered = sorted(
        result.compliance,
        key=lambda entry: (
            entry.status is ComplianceStatus.PASS,
            entry.status is ComplianceStatus.NOT_ASSESSED,
        ),
    )
    rows = "".join(_compliance_row(entry, t) for entry in ordered)
    table = (
        '<div class="table-scroll"><table class="stack"><thead><tr>'
        f"<th>{_e(t('rep.html.col_result'))}</th><th>{_e(t('rep.html.col_standard'))}</th>"
        f"<th>{_e(t('rep.html.col_detail'))}</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
    )
    if len(ordered) > _COLLAPSE_CONFORMANCE_OVER:
        # A long table folds behind one line of totals, so the card stays readable.
        passed = sum(1 for entry in ordered if entry.status is ComplianceStatus.PASS)
        summary = t("rep.html.conformance_rows", total=len(ordered), passed=passed)
        table = f'<details class="profile"><summary>{_e(summary)}</summary>{table}</details>'
    return f"<h3>{_e(t('rep.html.conformance_section'))}</h3>" + table


def _compliance_row(entry: ComplianceResult, t: Translator) -> str:
    passed = entry.status is ComplianceStatus.PASS
    if passed:
        badge = _badge(compliance_label(t, entry.status), "recommended")
    elif entry.status is ComplianceStatus.NOT_ASSESSED:
        badge = _badge(compliance_label(t, entry.status), "weak")
    else:
        badge = _badge(compliance_label(t, entry.status), "insecure")
    # The profile's summary is the standard quoted verbatim from the profile data.
    detail = f'<div class="note cita">{_e(entry.summary)}</div>' if entry.summary else ""
    if entry.status is ComplianceStatus.NOT_ASSESSED:
        detail += "".join(
            f'<p class="note">{_e(t("rep.cmp.unverified_item", reason=reason))}</p>'
            for reason in entry.unverified
        )
    if not passed and entry.violations:
        # The per-target detail is complete: only run-wide lists are capped.
        items = "".join(
            f"<li>{_e(sentence_start(violation.subject))}</li>" for violation in entry.violations
        )
        reasons: List[str] = []
        for violation in entry.violations:
            if violation.reason and violation.reason not in reasons:
                reasons.append(violation.reason)
        detail += f"<ul>{items}</ul>"
        detail += "".join(
            f'<p class="note">{_e(sentence_start(reason))}</p>' for reason in reasons
        )
        # What a failed profile could not test as well, said as such: the console, the
        # text, the CSV and SARIF say it too.
        detail += "".join(
            f'<p class="note">{_e(t("rep.cmp.unverified_item", reason=reason))}</p>'
            for reason in entry.unverified
        )
    name = f'<span class="cita">{_e(entry.name)}</span>'
    if entry.url:
        # A new tab: inside the web front end's sandboxed frame a link would not navigate.
        name = f'<a href="{_e(entry.url)}" rel="noreferrer" target="_blank">{name}</a>'
    authority = _e(entry.authority)
    if entry.edition:
        authority += f" &middot; {_e(entry.edition)}"
    return (
        "<tr>"
        f"<td>{badge}</td>"
        f"<td><strong>{name}</strong><div class=\"note cita\">{authority}</div></td>"
        f"<td>{detail}</td>"
        "</tr>"
    )


def _vulnerabilities_block(result: TargetResult, t: Translator) -> str:
    if not result.vulnerabilities:
        return ""
    blocks = []
    # Sorted here too: a report loaded from elsewhere may not have been ordered by the scan.
    for match in sorted(result.vulnerabilities, key=lambda m: SEVERITY_ORDER.index(m.severity)):
        evidence = ""
        if match.evidence:
            evidence = "<ul>" + "".join(f"<li>{_e(item)}</li>" for item in match.evidence) + "</ul>"
        fix = (
            f'<p class="fix"><strong>{_e(t("rep.html.fix_label"))}</strong> '
            f"{_e(match.remediation)}</p>"
            if match.remediation
            else ""
        )
        references = (
            f'<p class="note">{_e(t("rep.html.see_label"))} {_e(", ".join(match.references))}</p>'
            if match.references
            else ""
        )
        description = f"<p>{_e(match.description)}</p>" if match.description else ""
        blocks.append(
            f'<div class="finding {_e(match.severity.value)}">'
            f'<h4><span class="badge {_e(match.severity.value)}">'
            f"{_e(severity_label(t, match.severity))}</span> "
            f"{_e(match.id)}: {_e(match.name)}</h4>"
            f"{description}{evidence}{fix}{references}"
            "</div>"
        )
    return f"<h3>{_e(t('rep.html.vulnerabilities_section'))}</h3>" + "".join(blocks)


def _findings_block(findings: Sequence[Finding], t: Translator) -> str:
    if not findings:
        return (
            f"<h3>{_e(t('rep.html.findings_section'))}</h3>"
            f'<p class="note">{_e(t("rep.html.no_issue"))}</p>'
        )
    blocks = []
    for finding in findings:
        severity = finding.severity.value
        items = ""
        if finding.items:
            items = "<ul>" + "".join(f"<li>{_e(item)}</li>" for item in finding.items) + "</ul>"
        fix = (
            f'<p class="fix"><strong>{_e(t("rep.html.fix_label"))}</strong> '
            f"{_e(finding.remediation)}</p>"
            if finding.remediation
            else ""
        )
        references = (
            f'<p class="note">{_e(t("rep.html.see_label"))} {_e(", ".join(finding.references))}</p>'
            if finding.references
            else ""
        )
        blocks.append(
            f'<div class="finding {_e(severity)}">'
            f"{_badge(severity_label(t, finding.severity), severity)}"
            f'<span class="title">{_e(finding.title)}</span>'
            f"<p>{_e(finding.description)}</p>{items}{fix}{references}</div>"
        )
    return f"<h3>{_e(t('rep.html.findings_section'))}</h3>" + "".join(blocks)


def _config_block(result: TargetResult, t: Translator) -> str:
    """The ready-to-paste block: each comment as a dimmed ``#`` line above its
    directive, in the flavour (nginx or Apache) the server named."""
    if not result.recommendations:
        return ""
    software = FLAVOUR_NAMES[server_flavour(result.http)[0]]
    lines: List[str] = []
    for recommendation in result.recommendations:
        if recommendation.comment:
            lines.append(f'<span class="comment"># {_e(recommendation.comment)}</span>')
        if recommendation.directive:
            lines.append(_e(recommendation.as_config_line()))
    body = "\n".join(lines)
    return (
        f"<h3>{_e(t('rep.sec.recommendations', software=software))}</h3>"
        f'<p class="note">{_e(t("rep.html.config_intro", software=software))}</p>'
        f'<pre class="config">{body}</pre>'
    )


def _target_section(result: TargetResult, t: Translator, options: RenderOptions) -> str:
    anchor = _slug(str(result.target))
    grade = result.grade or "-"
    verdict_class = _VERDICT_CLASSES[result.verdict]
    subtitle = str(result.target) if result.target.label else ""
    critical = sum(
        1 for f in result.findings if f.severity in {Severity.CRITICAL, Severity.HIGH}
    )
    finding_note = counted(t, "rep.html.finding_note", critical) if critical else ""

    summary = (
        "<summary>"
        f'<span class="grade {_grade_class(result.grade)}">{_e(grade)}</span>'
        "<span>"
        f'<span class="name">{_e(result.target.display_name)}</span><br>'
        f'<span class="sub">{_e(subtitle)}</span>'
        "</span>"
        '<span class="spacer"></span>'
        f"{_badge(result_verdict_label(t, result), verdict_class)}"
        f'<span class="sub">{_e(finding_note)}</span>'
        "</summary>"
    )

    if not result.ok:
        error = target_error_text(result.error, t) if result.error else t("rep.html.unknown_error")
        body = (
            '<div class="body"><p class="error">'
            f'{_e(t("rep.html.scan_failed", error=error))}'
            "</p></div>"
        )
        return f'<details class="target" id="{_e(anchor)}">{summary}{body}</details>'

    # The same order as the console: identity and grade, findings, vulnerabilities,
    # the suggested configuration, conformance, and last the technical detail.
    parts = [
        _overview(result, t),
        _findings_block(result.findings, t),
        _vulnerabilities_block(result, t),
    ]
    if options.include_config_snippet:
        parts.append(_config_block(result, t))
    parts.append(_compliance_block(result, t))
    parts.append(_certificate_block(result, t))
    parts.extend(_algorithm_table(assessment, t) for assessment in result.assessments)
    parts.append(_protocols_block(result, t))
    body = f'<div class="body">{"".join(part for part in parts if part)}</div>'
    return f'<details class="target" id="{_e(anchor)}" open>{summary}{body}</details>'


def _legend(t: Translator) -> str:
    rows = [
        f"<tr><td>{_badge(category_label(t, category), category.value)}</td>"
        f'<td class="note">{_e(t("rep.html.legend_" + category.value))}</td></tr>'
        for category in CATEGORY_ORDER
    ]
    return (
        f'<section class="card"><h2>{_e(t("rep.html.legend_heading"))}</h2>'
        '<div class="table-scroll"><table><tbody>' + "".join(rows) + "</tbody></table></div>"
        f'<p class="note">{_e(t("rep.html.scoring"))}</p></section>'
    )


def render(report: ScanReport, t: Translator, options: Optional[RenderOptions] = None) -> str:
    """Render the report as a single self-contained HTML document. Of the options only
    ``include_config_snippet`` applies: the rest shape terminal text."""
    options = options or RenderOptions()
    targets = "".join(_target_section(result, t, options) for result in report.results)
    controls = (
        f'<p class="note"><a href="#" data-action="expand">{_e(t("rep.html.expand_all"))}</a> '
        f'&middot; <a href="#" data-action="collapse">{_e(t("rep.html.collapse_all"))}</a></p>'
        if len(report.results) > 1
        else ""
    )
    return (
        "<!DOCTYPE html>\n"
        f'<html lang="{_e(t.language)}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{_e(t('rep.html.doc_title', tool=report.tool))}</title>"
        f"<style>{_STYLE}</style></head><body>"
        + _header(report, t)
        + '<div class="wrap">'
        + _reanalysis_section(report, t)
        + _active_probes_notice(report, t, options.surface == "web")
        + _conditions_notice(report, t, options.surface == "web")
        + _summary_section(report, t, options.surface == "web")
        + _remediation_plan_section(report, t, options)
        + _expiry_section(report, t, options)
        + f'<section><h2>{_e(t("rep.html.details_heading"))}</h2>{controls}{targets}</section>'
        + _legend(t)
        + "<footer>"
        + f"{_e(t('rep.html.footer_generated_by', tool=report.tool, version=report.version))} "
        + f"{_e(t('rep.html.footer_command'))} "
        + f'<span class="mono">{_e(report.command_line or "-")}</span>. '
        + _e(t("rep.html.footer_reflects"))
        + "</footer></div>"
        + f"<script>{_SCRIPT}</script>"
        + "</body></html>\n"
    )
