"""What a scan did not check, said in every human format.

A report that stays silent about a probe that was not sent, a trust store that was
not used or a target that could not be measured in full passes those off as clean.
Each condition here is one sentence the console, the text, the HTML and the
inventory print near the top, and a code (:func:`not_checked`) the JSON, the SARIF and
the OpenMetrics carry, so no format is quieter than another about it; the CSV says it
per endpoint, in its ``revocation`` column.
"""

from __future__ import annotations

from typing import List, Tuple

from ..compliance import profile_label
from ..i18n import Translator
from ..models import ScanReport
from .lists import named

__all__ = [
    "not_checked",
    "scan_conditions",
    "unassessed_detail",
    "unassessed_entries",
    "unassessed_profiles",
]


def unassessed_entries(report: ScanReport) -> List[Tuple[str, str]]:
    """The standards asked for that no target was assessed against, as ``(id, name)``."""
    evaluated = {entry.profile_id for result in report.results for entry in result.compliance}
    return [(profile_id, name) for profile_id, name in report.requested_profiles
            if profile_id not in evaluated]


def unassessed_detail(t: Translator) -> str:
    """Why such a standard has no verdict, with the "not verified: " mark: the ``detail``
    of its JSON entry and of its CSV ``profile`` row, in ``t``'s language."""
    return t("rep.cmp.unverified_item", reason=t("rep.cond.profile_unassessed_reason"))


def unassessed_profiles(report: ScanReport) -> List[str]:
    """The standards the run was asked for that no target was assessed against (none
    could be scanned), each by its official name with its id: «ENS (Esquema Nacional
    de Seguridad) (ens)». They are unassessed, never met, and every format says so."""
    return [profile_label(profile_id, name) for profile_id, name in unassessed_entries(report)]


def scan_conditions(report: ScanReport, t: Translator, web: bool = False) -> List[str]:
    """The sentences that qualify the whole report, in ``t``'s language."""
    conditions: List[str] = []
    if report.active_probes is False:
        conditions.append(
            t("rep.html.active_off_title") + " "
            + t("rep.html.active_off_web" if web else "rep.html.active_off_cli")
        )
    if report.active_probes is False:
        conditions.append(t("rep.cond.revocation_off_web" if web else "rep.cond.revocation_off"))
    if report.trust_validation in ("off", "empty"):
        conditions.append(t(f"rep.cond.trust_{report.trust_validation}"))
    incomplete = [
        result.target.display_name for result in report.results
        if getattr(result, "incomplete", False)
    ]
    if incomplete:
        conditions.append(t("rep.cond.incomplete", targets=named(incomplete, t)))
    unassessed = unassessed_profiles(report)
    if unassessed:
        conditions.append(t("rep.cond.profiles_unassessed", profiles=named(unassessed, t)))
    return conditions


def not_checked(report: ScanReport) -> List[str]:
    """The same conditions as codes, for the machine formats (JSON, SARIF, OpenMetrics):
    ``active_probes`` and ``revocation`` (no ``--active``), ``chain_trust`` (validation
    off or with an empty store), ``incomplete_targets`` (a target measured in part),
    ``profiles`` (a standard asked for that no target could be assessed against)."""
    codes: List[str] = []
    if report.active_probes is False:
        codes += ["active_probes", "revocation"]
    if report.trust_validation in ("off", "empty"):
        codes.append("chain_trust")
    if any(getattr(result, "incomplete", False) for result in report.results):
        codes.append("incomplete_targets")
    if unassessed_profiles(report):
        codes.append("profiles")
    return codes
