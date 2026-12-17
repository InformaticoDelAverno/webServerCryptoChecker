"""Comparing a scan against an earlier JSON report.

A report says how a server is today. What a fleet usually needs to know is what
*changed* -- what appeared since the last audit, what was fixed, and what got
worse in silence after a package update nobody announced. This reads a JSON
report as the baseline and reports the movement, keyed on identifiers rather than
on text so a finding that reappears is not mistaken for a new one.

Every line is a sentence about data. The sentence comes from the catalogue, so a
``--lang es`` run reads the comparison in Spanish like the rest of the report;
what it is a sentence *about* -- the endpoint, the grades, the finding and
vulnerability identifiers, the algorithm names -- is what the two reports
recorded, and travels untouched.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .compliance import profile_label
from .explain import finding_message_bases
from .i18n import DEFAULT_LANGUAGE, Translator, sized_algorithm
from .messages import MESSAGES
from .models import FieldShapeError, ScanReport, Verdict
from .plugins.builtin import BUILTIN_IDS
from .policy import Policy
from .reporting.labels import finding_titles, titled
from .saved_report import (
    CompareError,
    ReportShapeError,
    TargetShapeError,
    check_results,
    check_target,
    load_document,
    read_report,
)

__all__ = ["CompareError", "Comparison", "TargetShapeError", "check_target", "compare",
           "load_baseline", "load_document"]

_GRADE_ORDER = ["A+", "A", "B", "C", "D", "E", "F"]


def _rank(grade: Any) -> int:
    """A grade's position, worst for anything ungraded (None, unknown)."""
    return _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else len(_GRADE_ORDER)


def _key(host: str, port: Any, ip: Any) -> str:
    return f"{host}:{port}@{ip}"


def _shown(key: str) -> str:
    """An endpoint as a line names it: one with no address (not resolved) by its host and
    port alone, never with Python's ``None`` after them."""
    return key[: -len("@None")] if key.endswith("@None") else key


@dataclass
class _Endpoint:
    grade: Any = None
    findings: Set[str] = field(default_factory=set)
    vulnerabilities: Set[str] = field(default_factory=set)
    algorithms: Dict[str, Set[str]] = field(default_factory=dict)
    """Offered algorithms per class (cipher, protocol, group, signature ...)."""
    certificate: str = ""
    """The leaf certificate's SHA-256 fingerprint, or '' when there is none."""
    insecure: bool = False
    """Whether the endpoint was judged insecure (grade F or the insecure verdict) --
    only read for an endpoint the baseline does not have."""
    compliance: Dict[str, str] = field(default_factory=dict)
    """Profile id -> ``pass`` / ``fail`` / ``not-assessed``, as evaluated."""
    incomplete: bool = False
    """Whether the scan could not measure everything, or nothing at all (the endpoint was
    unreachable): its grade, its findings and what it offers are a part of the server, not
    the server, and compare with nothing."""


@dataclass
class Comparison:
    """The differences between a scan and its baseline."""

    changes: List[str] = field(default_factory=list)
    regressed: bool = False


def load_baseline(path: Path) -> Dict[str, Any]:
    """The report a saved document holds, read and checked whole as ``--reanalyse``
    checks it (R23): the same fields, the same words, the same order."""
    report: Dict[str, Any] = read_report(path, "compare")["report"]
    return report


def _current_endpoints(report: ScanReport) -> Dict[str, _Endpoint]:
    endpoints: Dict[str, _Endpoint] = {}
    for result in report.results:
        if result.target.spec is not None:
            continue  # not an endpoint: compare() says it on a line of its own (R7-W-05)
        leaf = result.certificate.leaf if result.certificate is not None else None
        endpoints[_key(result.target.host, result.target.port, result.ip)] = _Endpoint(
            grade=result.grade,
            findings={finding.id for finding in result.findings},
            vulnerabilities={vulnerability.id for vulnerability in result.vulnerabilities},
            algorithms={
                assessment.key: {alg.name for alg in assessment.algorithms}
                for assessment in result.assessments
            },
            certificate=leaf.fingerprint_sha256 if leaf is not None else "",
            insecure=result.grade == "F" or result.verdict is Verdict.INSECURE,
            compliance={entry.profile_id: entry.status.value for entry in result.compliance},
            # An endpoint that could not be scanned (unreachable) measured nothing at all.
            incomplete=bool(result.incomplete) or not result.ok,
        )
    return endpoints


def _baseline_endpoints(baseline: Dict[str, Any]) -> Dict[str, _Endpoint]:
    """The baseline's endpoints. The baseline has been checked whole (a saved one by
    :func:`load_baseline`, one handed to :func:`compare` there): every field read here
    has the shape of a report's."""
    endpoints: Dict[str, _Endpoint] = {}
    for result in baseline["results"]:
        target = result["target"]
        # The error as the scan recorded it: 1.6 says it in the report's language.
        recorded = result.get("error_detail") or result.get("error") or ""
        if target.get("spec") is not None or recorded.startswith("invalid target"):
            continue  # never scanned, not an endpoint: it cannot be "gone" (R8-W-03)
        certificates = (result.get("certificate") or {}).get("certificates") or []
        endpoints[_key(target["host"], target["port"], result.get("ip"))] = _Endpoint(
            grade=result.get("grade"),
            findings={item["id"] for item in result.get("findings") or []},
            vulnerabilities={item["id"] for item in result.get("vulnerabilities") or []},
            algorithms={
                assessment.get("key") or "": {
                    alg.get("name") or "" for alg in assessment.get("algorithms") or []}
                for assessment in result.get("assessments") or []
            },
            certificate=certificates[0].get("fingerprint_sha256") or "" if certificates else "",
            compliance={entry["profile_id"]: entry.get("status") or ""
                        for entry in result.get("compliance") or []},
            incomplete=result.get("incomplete") is True or result.get("status", "ok") != "ok",
        )
    return endpoints


def _profile_names(current: ScanReport, baseline: Dict[str, Any]) -> Dict[str, str]:
    """The official name of every profile either report evaluated, keyed by id: a line
    about a standard names it, never by its id alone. The baseline's names first, so a
    profile this scan also evaluated is named as this scan names it."""
    # The baseline has already been read whole by _baseline_endpoints: its results and
    # their compliance entries have the shape of a report's.
    names = {
        str(entry["profile_id"]): str(entry.get("name") or "")
        for result in baseline.get("results", [])
        for entry in result.get("compliance") or []
    }
    names.update(
        (compliance.profile_id, compliance.name)
        for current_result in current.results
        for compliance in current_result.compliance
    )
    return names


def _catalogue_title(identifier: str, t: Translator, vulnerabilities: Dict[str, str]) -> str:
    """The title this build's catalogue gives ``identifier``, in ``t``'s language: a
    finding's from the message catalogue, a built-in plugin's from its name, a
    vulnerability's from the policy's catalogue (``vulnerabilities``, id -> name). Empty
    when this build does not know the id -- a baseline written by another version."""
    base = finding_message_bases().get(identifier)
    if base is not None:
        return t(base + ".title")
    if identifier in BUILTIN_IDS:
        return t("plg." + identifier.lower().replace("-", "_") + ".name")
    return vulnerabilities.get(identifier, "")


def _finding_titles(
    current: ScanReport, baseline: Dict[str, Any], t: Translator
) -> Dict[str, str]:
    """The title of every finding (the name of every vulnerability) either report holds,
    keyed by id: a line about a finding names it, never by its id alone, and always in
    this run's language. One this scan found is named as this scan names it; one it no
    longer has (a resolved one) by this build's catalogue; only an id the catalogue does
    not know keeps the title the baseline wrote, in whatever language that was."""
    # Read whole by _baseline_endpoints already: its findings have the shape of a report's.
    titles = {
        str(item["id"]): str(item.get(field) or "")
        for result in baseline.get("results", [])
        for collection, field in (("findings", "title"), ("vulnerabilities", "name"))
        for item in result.get(collection) or []
    }
    vulnerabilities = {
        str(entry["id"]): str(entry.get("name") or "")
        for entry in Policy.load(language=t.language).vulnerabilities()
    }
    for identifier, stored in list(titles.items()):
        titles[identifier] = _catalogue_title(identifier, t, vulnerabilities) or stored
    titles.update(finding_titles(current))
    return titles


def _class_name(algorithm_class: str, t: Translator) -> str:
    """One algorithm class by its name rather than by its internal key: a reader is
    told the server now offers a *cipher suite*, not a ``cipher``. A class this build
    has no label for -- a baseline written elsewhere -- is named as it came."""
    key = f"rep.class.{algorithm_class}"
    return t(key) if t.has(key) else algorithm_class


def _grade(grade: Any, t: Translator) -> str:
    """A grade as the comparison says it: "no grade" for an endpoint that has none (it was
    not reached), never "None" (R6-BC-07)."""
    return str(grade) if grade is not None else t("cmp.no_grade")


def compare(
    current: ScanReport, baseline: Dict[str, Any], t: Optional[Translator] = None
) -> Comparison:
    """Report every change from ``baseline`` to ``current``, in ``t``'s language.

    Each line is a sentence about data: the endpoint, the grades, the finding and
    vulnerability identifiers (each beside its title) and the algorithm names travel
    exactly as they are -- they are what the two reports recorded -- and only the
    sentence around them is translated. ``t`` defaults to English, so a caller that
    passes none gets what it always got.
    """
    t = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    try:
        check_results(baseline)
    except (ReportShapeError, TargetShapeError, FieldShapeError) as exc:
        raise CompareError("err.compare.shape_reason",
                           f"cannot read the reference report: {exc}", reason=exc) from exc
    now = _current_endpoints(current)
    before = _baseline_endpoints(baseline)
    names = _profile_names(current, baseline)
    titles = _finding_titles(current, baseline, t)
    comparison = Comparison()
    # A target this scan could not reach has no address: its baseline endpoints (same
    # host and port, any address) are not "gone", and it is not "new" -- nothing about
    # them is known now, and --fail-on-regression cannot pass on that (R5 cross-check).
    for key in [key for key, endpoint in now.items()
                if key.endswith("@None") and endpoint.incomplete]:
        prefix = key[: -len("None")]
        matched = [known for known in before if known.startswith(prefix) and known not in now]
        if matched:
            unreachable = now.pop(key)
            for known in matched:
                now[known] = unreachable

    for result in current.results:
        if result.target.spec is not None:
            comparison.changes.append(t("cmp.invalid_target", target=result.target.spec))
    for key in sorted(set(now) | set(before)):
        shown = _shown(key)
        here = now.get(key)
        there = before.get(key)
        if there is None:
            # Growth is not a regression -- a new endpoint that is itself insecure is:
            # a change that exposes one more broken server has made the estate worse,
            # and --fail-on-regression has to say so (the criterion of the sibling
            # checkers).
            if here is not None and here.insecure:
                comparison.regressed = True
                comparison.changes.append(t("cmp.new_insecure_endpoint", endpoint=shown))
            else:
                comparison.changes.append(t("cmp.new_endpoint", endpoint=shown))
            continue
        if here is None:
            comparison.changes.append(t("cmp.gone", endpoint=shown))
            continue
        if here.incomplete or there.incomplete:
            # One of the two scans saw only part of the server: a better grade, a finding
            # that is gone, an algorithm no longer listed may be nothing but what it did not
            # measure. Nothing is claimed. A current scan that is incomplete cannot show the
            # absence of a regression either, so --fail-on-regression does not pass it.
            comparison.regressed = comparison.regressed or here.incomplete or here.insecure
            comparison.changes.append(
                t("cmp.not_comparable_now" if here.incomplete else "cmp.not_comparable_before",
                  endpoint=shown, before=_grade(there.grade, t), after=_grade(here.grade, t))
            )
            continue

        if here.grade != there.grade:
            regressed = _rank(here.grade) > _rank(there.grade)
            comparison.regressed = comparison.regressed or regressed
            comparison.changes.append(
                t(
                    "cmp.regressed" if regressed else "cmp.improved",
                    endpoint=shown,
                    before=_grade(there.grade, t),
                    after=_grade(here.grade, t),
                )
            )

        for new in sorted(here.findings - there.findings):
            comparison.changes.append(
                t("cmp.new_finding", endpoint=shown, name=titled(new, titles))
            )
            comparison.regressed = True
        for resolved in sorted(there.findings - here.findings):
            comparison.changes.append(
                t("cmp.resolved_finding", endpoint=shown, name=titled(resolved, titles))
            )
        for new in sorted(here.vulnerabilities - there.vulnerabilities):
            comparison.changes.append(
                t("cmp.new_vulnerability", endpoint=shown, name=titled(new, titles))
            )
            comparison.regressed = True
        for resolved in sorted(there.vulnerabilities - here.vulnerabilities):
            comparison.changes.append(
                t("cmp.resolved_vulnerability", endpoint=shown, name=titled(resolved, titles))
            )

        for class_key in sorted(set(here.algorithms) | set(there.algorithms)):
            kind = _class_name(class_key, t)
            old = there.algorithms.get(class_key, set())
            new_offered = here.algorithms.get(class_key, set())
            for name in sorted(new_offered - old):
                comparison.changes.append(
                    t("cmp.now_offers", endpoint=shown, kind=kind,
                      name=sized_algorithm(name, t))
                )
            for name in sorted(old - new_offered):
                comparison.changes.append(
                    t("cmp.no_longer_offers", endpoint=shown, kind=kind,
                      name=sized_algorithm(name, t))
                )

        # A standard the endpoint met and no longer meets is a regression as real as a
        # new finding: it is what a reanalysis against a new edition is for.
        for profile_id in sorted(set(here.compliance) | set(there.compliance)):
            was, now_status = there.compliance.get(profile_id), here.compliance.get(profile_id)
            profile = profile_label(profile_id, names.get(profile_id))
            if was == "pass" and now_status == "fail":
                comparison.regressed = True
                comparison.changes.append(t("cmp.profile_failed", endpoint=shown, profile=profile))
            elif was == "fail" and now_status == "pass":
                comparison.changes.append(t("cmp.profile_passed", endpoint=shown, profile=profile))
            elif was is not None and now_status is None and here.compliance:
                # Only when this report evaluates standards at all: one that evaluates
                # none says so once in its own header (a reanalysis without --profile).
                comparison.changes.append(
                    t("cmp.profile_not_evaluated", endpoint=shown, profile=profile)
                )

        # A leaf certificate that changed is worth a line -- on a server nobody
        # reissued, a new fingerprint is a reason to stop and find out why -- but
        # not a regression by itself.
        if here.certificate and there.certificate and here.certificate != there.certificate:
            comparison.changes.append(
                t(
                    "cmp.certificate_changed",
                    endpoint=shown,
                    before=there.certificate,
                    after=here.certificate,
                )
            )

    return comparison
