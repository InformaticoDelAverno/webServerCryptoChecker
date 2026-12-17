"""Plain text: the console report plus an aggregate summary footer.

Meant to be attached to a ticket or an email -- no escape sequences, and the
whole-scan counts at the end so a reader sees the shape of a fleet at a glance.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Optional

from ..i18n import Translator
from ..models import ScanReport, grade_sort_key
from . import console
from .options import RenderOptions


def render(report: ScanReport, t: Translator, options: Optional[RenderOptions] = None) -> str:
    options = options or RenderOptions()
    summary = report.summary
    lines = [
        # A text report is meant for a ticket or an email, so it never carries
        # escape sequences even when the caller asked for colour on the console --
        # and it always carries the suggested configuration: the ticket is what the
        # operator applies from.
        console.render(report, t, replace(options, color=False, include_config_snippet=True)),
        "",
        t("rep.txt.summary"),
        t(
            "rep.txt.counts",
            total=summary.total,
            reachable=summary.succeeded,
            failed=summary.failed,
        ),
    ]
    if summary.average_score is not None:
        lines.append(t("rep.txt.average_score", score=summary.average_score))
    if summary.by_grade:
        ordered = sorted(summary.by_grade.items(), key=lambda item: grade_sort_key(item[0]))
        grades = ", ".join(f"{grade}:{count}" for grade, count in ordered)
        lines.append(t("rep.txt.grades", grades=grades))
    if summary.vulnerable:
        lines.append(t("rep.txt.vulnerable", n=summary.vulnerable))
    if summary.undetermined:
        lines.append(t("rep.txt.undetermined", n=summary.undetermined))
    return "\n".join(lines)
