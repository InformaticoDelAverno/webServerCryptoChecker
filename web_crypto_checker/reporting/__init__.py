"""The report formats, and a small registry to pick one by name.

Each format is a module with a ``render`` function; this ties them to a name and
a file extension so the command line can offer ``--format`` without knowing what
any one of them does.

The human formats (console, text, html, and the Markdown inventory an auditor
reads) render in the caller's language: a
:class:`~web_crypto_checker.i18n.Translator` is built here and threaded into
them. The machine formats (json, csv, sarif, inventory-csv, openmetrics) keep
their English enum values and keys so downstream parsers are unaffected, so they
take no translator at all.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional

from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import ScanReport
from . import (
    console,
    csv_report,
    html,
    inventory,
    inventory_csv,
    json_report,
    openmetrics,
    sanitize,
    sarif,
    text,
)
from .options import DEFAULT_EXPIRY_WINDOW, RenderOptions

__all__ = [
    "DEFAULT_EXPIRY_WINDOW",
    "EXTENSIONS",
    "FORMATS",
    "RenderOptions",
    "available_formats",
    "render",
]

#: Mixed signatures on purpose: the human renderers take ``(report, translator,
#: options)``, JSON takes ``(report, options)`` and the rest take ``(report)``.
#: ``render`` below dispatches on membership of the two sets, so the language
#: never reaches a parser format.
FORMATS: Dict[str, Callable[..., str]] = {
    "console": console.render,
    "text": text.render,
    "json": json_report.render,
    "csv": csv_report.render,
    "html": html.render,
    "sarif": sarif.render,
    "inventory": inventory.render,
    "inventory-csv": inventory_csv.render,
    "openmetrics": openmetrics.render,
}

#: The formats that render human prose, and so take a translator and honour
#: :class:`RenderOptions` (colour, summary-only, per-algorithm notes, the
#: suggested-configuration block). HTML ignores the text-shaping flags and
#: honours only the configuration block.
_OPTIONED_FORMATS = frozenset({"console", "text", "html", "inventory"})
#: The formats a person reads as plain text, or opens in a spreadsheet: they render
#: from a copy of the report with every server-written string cleaned.
_CLEANED_FORMATS = frozenset({"console", "text", "inventory", "csv", "inventory-csv"})

#: The machine format that honours the options without a translator: JSON keeps its
#: English keys, but its ``remediation_plan`` has to disappear when the caller asked
#: for no configuration suggestions, or the flag would mean one thing on the console
#: and another in the file next to it.
_UNTRANSLATED_OPTIONED_FORMATS = frozenset({"json"})

EXTENSIONS: Dict[str, str] = {
    # Not plain "txt": the text report is that, and two downloads of one scan
    # must not share a name.
    "console": "console.txt",
    "text": "txt",
    "json": "json",
    "csv": "csv",
    "html": "html",
    "sarif": "sarif.json",
    "inventory": "inventory.md",
    "inventory-csv": "inventory.csv",
    "openmetrics": "prom",
}


def available_formats() -> List[str]:
    return sorted(FORMATS)


def render(
    report: ScanReport,
    name: str,
    language: str = DEFAULT_LANGUAGE,
    options: Optional[RenderOptions] = None,
) -> str:
    """Render ``report`` in the format ``name``, human prose in ``language``.

    ``options`` shapes the console, text and HTML formats (colour, summary-only,
    notes, the configuration block) and reaches JSON for the configuration block
    alone; it is ignored by every other format. ``None`` means the defaults, so an
    existing caller that passes no options gets byte-identical output.
    """
    renderer = FORMATS[name]
    if name in _CLEANED_FORMATS:
        # What the scanned servers wrote is printed only once it can no longer drive a
        # terminal, forge a line or run in a spreadsheet (reporting.sanitize).
        report = sanitize.clean_report(report)
    if name in _OPTIONED_FORMATS:
        return renderer(report, Translator(language, MESSAGES), options or RenderOptions())
    if name in _UNTRANSLATED_OPTIONED_FORMATS:
        # English keys and enum values; only the reason of a standard left unassessed
        # is prose, in the report's language.
        return renderer(report, options or RenderOptions(), Translator(language, MESSAGES))
    # SARIF's notifications and messages, and the CSV's "not verified", are prose in the
    # report's language (R6-BC-06).
    if name in ("sarif", "csv"):
        return renderer(report, Translator(language, MESSAGES))
    return renderer(report)
