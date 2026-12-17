"""Running loaded plugins and folding their results into the report.

Plugins run *after* the grade is computed, and each is handed a
:class:`ServerView` with no score in it, so a plugin -- absent, broken or
third-party -- cannot move the number an auditor relies on. A plugin that raises
becomes a finding that names it, never a dead scan.

The prose a plugin declares (``NAME``, ``DESCRIPTION``, ``REMEDIATION``) stays
the literal it wrote: a third-party plugin needs no catalogue. A built-in one is
translated by an overlay -- when the message catalogue carries
``plg.<id>.name`` / ``.description`` / ``.remediation`` for its id, the report
takes the translation; otherwise the literal.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, cast

from ..i18n import Translator
from ..models import Finding, Severity, TargetResult, from_jsonable, to_jsonable
from ..vulnerabilities import VulnerabilityMatch
from . import Detected, FleetView, ForTarget, Plugin, ServerView, Undetermined, english

__all__ = ["plugin_text", "run_fleet", "run_plugins"]


def _key_id(plugin_id: str) -> str:
    """``CAA-ISSUER-NOT-AUTHORISED`` -> ``caa_issuer_not_authorised``: the catalogue's spelling."""
    return plugin_id.lower().replace("-", "_")


def plugin_text(plugin: Plugin, which: str, t: Translator) -> str:
    """The plugin's ``name``, ``description`` or ``remediation`` in the report's language
    when the catalogue has a key for it, else the plugin's own literal."""
    key = f"plg.{_key_id(plugin.id)}.{which}"
    if t.has(key):
        return t(key)
    return str(getattr(plugin, which))


def _error_finding(plugin: Plugin, exc: BaseException, t: Translator) -> Finding:
    return Finding(
        id=f"PLUGIN-ERROR-{plugin.id}",
        severity=Severity.INFO,
        title=t("plg.error.title", id=plugin.id),
        # A field of the plugin's finding of another type is said in the run's language,
        # by its path; what the plugin itself raised, as it raised it.
        description=t.error(exc),
    )


def run_plugins(
    results: Sequence[TargetResult], plugins: Sequence[Plugin], t: Optional[Translator] = None
) -> None:
    translator = t if t is not None else english()
    for result in results:
        if not result.ok:
            continue
        view = ServerView.from_result(result, translator)
        for plugin in plugins:
            if plugin.kind == "fleet":
                continue  # a fleet check sees the whole scan; run_fleet handles it
            _run_one(plugin, view, result)


def _run_one(plugin: Plugin, view: ServerView, result: TargetResult) -> None:
    """One plugin against one server, in the language the view carries."""
    try:
        outcome = cast(Any, plugin.check)(view)
        _record(plugin, outcome, result, view.t)
    except (Exception, SystemExit) as exc:  # a broken plugin, or what it returned
        result.findings.append(_error_finding(plugin, exc, view.t))


def _record(plugin: Plugin, outcome: Any, result: TargetResult, t: Translator) -> None:
    if outcome is None or outcome is False:
        return

    name = plugin_text(plugin, "name", t)
    if isinstance(outcome, Undetermined):
        needs = ", ".join(_texts(outcome.needs)) or t("plg.undetermined.more_data")
        result.findings.append(
            Finding(
                id=f"{plugin.id}-UNDETERMINED",
                severity=Severity.INFO,
                title=t("plg.undetermined.title", name=name),
                description=t("plg.undetermined.needs", needs=needs),
            )
        )
        return

    if isinstance(outcome, Detected):
        severity = Severity(outcome.severity) if outcome.severity else plugin.severity
        evidence = _texts(outcome.evidence)
        note = f" {outcome.note}" if outcome.note else ""
    else:  # any other truthy value (e.g. True): affected, no evidence
        severity = plugin.severity
        evidence = []
        note = ""

    description = plugin_text(plugin, "description", t) + note
    remediation = plugin_text(plugin, "remediation", t)
    if plugin.kind == "vulnerability":
        result.vulnerabilities.append(
            VulnerabilityMatch(
                id=plugin.id,
                name=name,
                severity=severity,
                description=description,
                remediation=remediation,
                references=list(plugin.references),
                evidence=evidence,
            )
        )
    else:
        result.findings.append(
            Finding(
                id=plugin.id,
                severity=severity,
                title=name,
                description=description,
                remediation=remediation,
                items=evidence,
                references=list(plugin.references),
            )
        )


def _texts(values: Any) -> List[str]:
    """What a plugin returned as a list of lines (evidence, what it needs), as text, read
    as every tool of the family reads it (R23): a list, tuple or set, each of its items
    as text without the ``None`` in it (never written as «None»); nothing (absent,
    ``None``, empty text) as nothing; a single value alone in one -- never a text
    iterated letter by letter, never a refusal in Python's words."""
    if isinstance(values, (list, tuple, set, frozenset)):
        return [str(value) for value in values if value is not None]
    if values is None or (isinstance(values, str) and not values):
        return []
    return [str(values)]


def _overlay(finding: Finding, plugin: Plugin, t: Translator) -> Finding:
    """A fleet finding built from the plugin's own literals gets the same overlay a
    per-server one does; a field the plugin wrote differently is its own and stays."""
    if finding.title == plugin.name:
        finding.title = plugin_text(plugin, "name", t)
    if finding.description == plugin.description:
        finding.description = plugin_text(plugin, "description", t)
    if finding.remediation == plugin.remediation:
        finding.remediation = plugin_text(plugin, "remediation", t)
    return finding


def run_fleet(plugins: Sequence[Plugin], fleet: FleetView) -> Dict[str, List[Finding]]:
    """Run the fleet checks, returning findings keyed by target.

    Separate from :func:`run_plugins` because it happens at a different time:
    after every server, once, over all of them. A fleet check returns
    :class:`ForTarget` values saying which server each finding belongs to; one
    naming a server the scan never produced is dropped rather than invented, and
    a fleet check that raises becomes a finding on the first server, never a dead
    scan. The language is the fleet view's.
    """
    by_target: Dict[str, List[Finding]] = {}
    known = {server.target for server in fleet.servers}
    t = fleet.t

    for plugin in plugins:
        if plugin.kind != "fleet":
            continue
        try:
            returned = cast(Any, plugin.check)(fleet)
        except (Exception, SystemExit) as exc:  # a broken plugin must not break the scan
            if fleet.servers:
                by_target.setdefault(fleet.servers[0].target, []).append(
                    _error_finding(plugin, exc, t)
                )
            continue

        outcomes = returned if isinstance(returned, list) else [returned]
        for outcome in outcomes:
            if not isinstance(outcome, ForTarget):
                continue
            if not isinstance(outcome.target, str) or outcome.target not in known:
                continue
            finding = outcome.finding
            if isinstance(finding, Finding):
                try:
                    # Read back as a saved report would be: a field of the wrong type is
                    # the plugin's error, never a crash of whoever prints the report.
                    finding = from_jsonable(Finding, to_jsonable(finding), "finding")
                except (TypeError, ValueError, RecursionError) as exc:
                    finding = _error_finding(plugin, exc, t)
                else:
                    finding = _overlay(finding, plugin, t)
            else:
                finding = Finding(
                    id=plugin.id,
                    severity=plugin.severity,
                    title=plugin_text(plugin, "name", t),
                    description=plugin_text(plugin, "description", t),
                    remediation=plugin_text(plugin, "remediation", t),
                    references=list(plugin.references),
                )
            by_target.setdefault(outcome.target, []).append(finding)
    return by_target
