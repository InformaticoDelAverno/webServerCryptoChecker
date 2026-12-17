"""Cryptographic inventory, in the shape an auditor asks for.

PCI DSS v4.0.1 requirement 12.3.3 is not a scan; it is a document. From
31 March 2025 an assessed entity has to keep an inventory of the cipher suites
and protocols in use, review it at least every twelve months, watch for
algorithms losing their standing, and hold a written plan for replacing them.

A scan already collects every fact that inventory needs -- which protocol
versions, cipher suites, groups, signature schemes and certificate keys each
server offers, and what the policy thinks of each one. What was missing was the
framing: an auditor wants one document listing the estate's cryptography, not
fifty per-server reports to collate by hand.

The output is Markdown, in the reader's language, so it can be pasted into a
compliance system, printed, or committed next to the evidence from other tools.
Nothing here is a new judgement: every standing comes from the policy the scan
was judged with, so an inventory produced today and one produced after the next
policy update differ exactly where the view of an algorithm has changed -- which
is the review the requirement is really asking for. The same document as the
sibling checkers', for TLS instead of SSH. The one-row-per-endpoint CSV this
format used to be lives on as ``inventory-csv``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Set, Tuple

from ..i18n import Translator, sized_algorithm
from ..models import Category, PostQuantumStatus, ScanReport, TargetResult
from . import sanitize
from .conditions import scan_conditions
from .fleet import profile_tallies
from .labels import grade_text, policy_label, sentence_start, target_error_text
from .lists import more_lines, named, shown
from .options import RenderOptions

__all__ = ["render"]

#: The algorithm classes the inventory lists, in the order a TLS handshake meets them.
_CLASSES = ("protocol", "cipher", "group", "signature", "certificate")

#: Worst first, for the table of algorithms that need action.
_ACTION_ORDER = {Category.INSECURE: 0, Category.WEAK: 1, Category.UNKNOWN: 2}

_Usage = Dict[str, Dict[str, Tuple[Category, str, Set[str]]]]


def _scanned(report: ScanReport) -> List[TargetResult]:
    return [result for result in report.results if result.ok]


def _collect(scanned: Sequence[TargetResult]) -> _Usage:
    """class -> algorithm -> (category, the policy's note, the servers offering it)."""
    usage: _Usage = {}
    for result in scanned:
        server = str(result.target)
        for assessment in result.assessments:
            algorithms = usage.setdefault(assessment.key, {})
            for algorithm in assessment.algorithms:
                entry = algorithms.get(algorithm.name)
                if entry is None:
                    algorithms[algorithm.name] = (algorithm.category, algorithm.notes, {server})
                else:
                    entry[2].add(server)
    return usage


def _code(text: str) -> str:
    """``text`` as an inline code span: nothing in it is interpreted, but a backtick
    would close it early, so it is replaced, and the span is cleaned like any text."""
    return "`" + sanitize.clean(text).replace("`", "'") + "`"


def _cell(text: str) -> str:
    """A table cell: a code span stays one (its pipes escaped, which GitHub-style
    tables need even there); any other text is escaped as Markdown, so a ``Server``
    header or an error cannot inject markup, HTML or a row of its own."""
    if len(text) >= 2 and text.startswith("`") and text.endswith("`"):
        return _code(text[1:-1]).replace("|", "\\|")
    return sanitize.markdown(text)


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> List[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines.extend("| " + " | ".join(_cell(cell) for cell in row) + " |" for row in rows)
    return lines


def _where_used(servers: Set[str], total: int, t: Translator) -> str:
    if len(servers) == total:
        return sentence_start(
            t("inv.where_all_one") if total == 1 else t("inv.where_all_many", n=total)
        )
    return named(sorted(servers), t)


def _standing(category: Category, t: Translator) -> str:
    return t(f"inv.standing.{category.value}")


def _expiry(result: TargetResult) -> str:
    chain = result.certificate
    leaf = chain.leaf if chain is not None else None
    if leaf is None or leaf.not_after is None:
        return "-"
    return datetime.fromtimestamp(leaf.not_after, timezone.utc).date().isoformat()


def _implementation(result: TargetResult, t: Translator) -> str:
    server = result.http.server if result.http is not None else ""
    return server or t("inv.unknown")


def _ready(result: TargetResult) -> bool:
    return result.post_quantum in (PostQuantumStatus.READY, PostQuantumStatus.ENFORCED)


def _header(report: ScanReport, scanned: Sequence[TargetResult], t: Translator) -> List[str]:
    lines = [f"# {t('inv.title')}", "", t("inv.intro"), ""]
    lines += _table(
        [t("inv.col_field"), t("inv.col_value")],
        [
            [t("inv.scope"), t("inv.scope_value")],
            [t("inv.inventoried"), str(len(scanned))],
            [t("inv.unreachable"), str(len(report.results) - len(scanned))],
            [t("inv.compiled"), report.finished_at or report.started_at],
            [t("inv.method"), t("inv.method_value")],
            [t("inv.tool"), f"{report.tool} {report.version}"],
            [t("inv.policy"), sentence_start(policy_label(report.policy, "")) or t("inv.unknown")],
            [t("inv.next_review"), t("inv.next_review_value")],
        ],
    )
    conditions = scan_conditions(report, t)
    if conditions:
        lines += [""] + [f"> {_cell(condition)}" for condition in conditions]
    unreachable = [result for result in report.results if not result.ok]
    if unreachable:
        lines += ["", f"### {t('inv.exclusions')}", "", t("inv.exclusions_intro"), ""]
        lines += _table(
            [t("inv.col_server"), t("inv.col_label"), t("inv.col_why")],
            [
                [str(result.target), result.target.label or "",
                 sentence_start(target_error_text(result.error or result.status.value, t))]
                for result in unreachable
            ],
        )
    return lines


def _systems(scanned: Sequence[TargetResult], t: Translator) -> List[str]:
    lines = ["", f"## 1. {t('inv.systems')}", "", t("inv.systems_intro"), ""]
    lines += _table(
        [
            t("inv.col_server"),
            t("inv.col_label"),
            t("inv.col_implementation"),
            t("inv.col_grade"),
            t("inv.col_pq"),
            t("inv.col_expires"),
        ],
        [
            [
                str(result.target),
                result.target.label or "",
                _implementation(result, t),
                grade_text(result, t),
                sentence_start(t("inv.yes") if _ready(result) else t("inv.no")),
                _expiry(result),
            ]
            for result in scanned
        ],
    )
    return lines


def _in_use(usage: _Usage, total: int, t: Translator) -> List[str]:
    lines = ["", f"## 2. {t('inv.in_use')}", "", t("inv.in_use_intro"), ""]
    if not usage:
        return [*lines, t("inv.nothing"), ""]
    for key in _CLASSES:
        algorithms = usage.get(key)
        if not algorithms:
            continue
        lines += [f"### {t(f'inv.class.{key}')}", "", t(f"inv.purpose.{key}"), ""]
        rows = [
            [f"`{sized_algorithm(name, t)}`", _standing(category, t),
             _where_used(servers, total, t)]
            for name, (category, _note, servers) in sorted(algorithms.items())
        ]
        lines += _table([t("inv.col_algorithm"), t("inv.col_standing"), t("inv.col_where")], rows)
        lines.append("")
    return lines


def _action(usage: _Usage, total: int, t: Translator) -> List[str]:
    lines = [f"## 3. {t('inv.action')}", ""]
    problems: List[Tuple[int, str, List[str]]] = []
    for key in _CLASSES:
        for name, (category, note, servers) in usage.get(key, {}).items():
            if category in _ACTION_ORDER:
                problems.append(
                    (
                        _ACTION_ORDER[category],
                        name,
                        [
                            f"`{sized_algorithm(name, t)}`",
                            t(f"inv.class.{key}"),
                            _standing(category, t),
                            note,
                            _where_used(servers, total, t),
                        ],
                    )
                )
    if not problems:
        return [*lines, t("inv.action_none"), ""]
    problems.sort(key=lambda problem: (problem[0], problem[1]))
    lines += _table(
        [
            t("inv.col_algorithm"),
            t("inv.col_class"),
            t("inv.col_standing"),
            t("inv.col_reason"),
            t("inv.col_where"),
        ],
        [row for _rank, _name, row in problems],
    )
    return [*lines, ""]


def _post_quantum(scanned: Sequence[TargetResult], t: Translator) -> List[str]:
    total = len(scanned)
    ready = sorted(str(result.target) for result in scanned if _ready(result))
    lines = [
        f"## 4. {t('inv.pq')}",
        "",
        t("inv.pq_intro"),
        "",
        f"- {t('inv.pq_ready', n=len(ready), total=total)}",
        f"- {t('inv.pq_not_ready', n=total - len(ready), total=total)}",
        "",
    ]
    if ready and len(ready) < total:
        lines += [t("inv.pq_list", servers=named(ready, t)), ""]
    return lines


def _strategy(scanned: Sequence[TargetResult], t: Translator) -> List[str]:
    lines = [f"## 5. {t('inv.strategy')}", "", t("inv.strategy_intro"), ""]
    lines += [f"{index}. {t(f'inv.strategy_{index}')}" for index in range(1, 5)]
    lines.append("")
    remediations: Dict[str, Set[str]] = {}
    for result in scanned:
        for finding in result.findings:
            if finding.remediation:
                remediations.setdefault(finding.remediation, set()).add(str(result.target))
    if remediations:
        lines += [f"### {t('inv.outstanding')}", ""]
        lines += _table(
            [t("inv.col_action"), t("inv.col_servers")],
            [
                [action, _where_used(servers, len(scanned), t)]
                for action, servers in sorted(remediations.items())
            ],
        )
        lines.append("")
    return lines


def _conformance(report: ScanReport, t: Translator) -> List[str]:
    tallies = profile_tallies(report)
    if not tallies:
        return []
    lines = [f"## {t('inv.conformance')}", ""]
    lines += _table(
        [
            t("inv.col_profile"),
            t("inv.col_authority"),
            t("inv.col_conform"),
            t("inv.col_fail"),
            t("inv.col_not_assessed"),
        ],
        [
            [
                tally.name,
                tally.authority,
                f"{len(tally.passed)}/{tally.assessed}",
                str(len(tally.failed)),
                str(len(tally.not_assessed)),
            ]
            for tally in tallies.values()
        ],
    )
    lines.append("")
    for tally in tallies.values():
        if not tally.failed:
            continue
        lines += [t("inv.not_met_by", name=tally.name), ""]
        for server in shown(tally.failed):
            offenders: Optional[List[str]] = tally.offenders.get(server)
            detail = f": {sanitize.markdown(', '.join(offenders))}" if offenders else ""
            lines.append(f"- {_code(server)}{detail}")
        lines += [*more_lines(tally.failed, t, "- "), ""]
    return lines


def render(report: ScanReport, t: Translator, options: Optional[RenderOptions] = None) -> str:
    """The cryptographic inventory, as a Markdown document in ``t``'s language."""
    del options  # the document has one shape, whatever the screen options say
    scanned = _scanned(report)
    usage = _collect(scanned)
    total = len(scanned)
    lines = _header(report, scanned, t)
    lines += _systems(scanned, t)
    lines += _in_use(usage, total, t)
    lines += _action(usage, total, t)
    lines += _post_quantum(scanned, t)
    lines += _strategy(scanned, t)
    lines += _conformance(report, t)
    lines += ["---", "", t("inv.footer", tool=report.tool, version=report.version), ""]
    return "\n".join(lines)
