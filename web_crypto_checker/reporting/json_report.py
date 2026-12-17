"""A versioned JSON document with everything the scan observed and concluded.

The whole report is serialised through :func:`to_jsonable`, so every field --
the raw algorithm lists, the score breakdown, the certificate, the
vulnerabilities -- travels, and any field whose name suggests a secret is
redacted on the way out. For dashboards and history, not for a person.

It also carries ``remediation_plan``: the same work the human reports group by
change instead of by server, computed by the one shared function, so a dashboard
never has to reconstruct "which directive closes the most" from the per-target
recommendations. The key is always present and is an empty list when there is no
plan -- a single endpoint, or a caller who asked for no configuration
suggestions -- so a consumer never has to tell "the key is missing" from "there
is nothing to do", and never receives a plan the human reports suppressed.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from ..assessment import signature_note_text
from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import ScanReport, to_jsonable
from ..pki.certificates import SIGNATURE_NOTE_CODES
from .conditions import not_checked, unassessed_detail, unassessed_entries
from .expiry import expiring, unchecked
from .labels import probe_error_text, sentence_start, target_error_text
from .options import RenderOptions
from .priorities import plan_applies, remediation_plan

#: Bumped to 1.1 by ``remediation_plan``, to 1.2 by ``expiring``, to 1.3 by
#: ``not_checked`` (with the HTTP compression and DHE-reuse observations), to 1.4 by
#: ``expiry_unchecked`` and to 1.5 by a certificate's ``rsa_exponent`` and a target's
#: ``spec``: new keys each time, nothing renamed or removed, so every 1.0 reader still
#: parses a 1.5 document. 1.6 says every ``error`` and a certificate's
#: ``signature_note`` in the report's language, as the other formats do, and keeps
#: what the scan recorded beside them (``error_detail``, ``signature_note_code``).
#: 1.7 names the note's code ``signature_note_id``, as ``level_id`` names a level's
#: (norm 57), and opens both sentences with a capital; a reanalysis reads either name.
SCHEMA_VERSION = "1.7"


def _plan(report: ScanReport, options: RenderOptions) -> List[Dict[str, Any]]:
    """The remediation plan as data: the change, its caveat and whose caveat it is,
    what it closes per severity, and every endpoint it applies to -- the full list, not
    the collapsed one the human formats print, because a machine reader has no reason to
    be spared it. Empty whenever the human reports would show no plan at all."""
    if not plan_applies(report, options):
        return []
    return [
        {
            "change": change.change,
            "comment": change.comment,
            "caveat_target": change.caveat_target,
            "caveat_varies": change.caveat_varies,
            "closes": change.closes,
            "severity": change.severity.value,
            "by_severity": {severity.value: count for severity, count in change.by_severity},
            "targets": list(change.targets),
            "unidentified_software": list(change.unidentified),
        }
        for change in remediation_plan(report)
    ]


def _expiring(report: ScanReport, options: RenderOptions) -> List[Dict[str, Any]]:
    """The expiry calendar as data: what expires, where, when and how long that
    leaves, soonest first, with anything already past marked.

    Codes and dates, not prose: ``what`` is the identifier of the role the
    certificate plays rather than a translated phrase, so a dashboard groups by it
    whatever language the human reports were rendered in. The key is always present
    and is an empty list when nothing is due, so a consumer never has to tell "the
    tool did not look" from "nothing is coming".
    """
    return [
        {
            "what": item.what,
            "subject": item.subject,
            "target": item.target,
            "not_after": item.not_after,
            "expires_on": item.date,
            "days_remaining": item.days,
            "expired": item.expired,
        }
        for item in expiring(report, options.expiry_window)
    ]


def _class_labels(results: List[Dict[str, Any]], t: Translator) -> None:
    """Each algorithm class's ``label`` in the report's language (``Suites de
    cifrado``): the ``key`` beside it is the code a parser matches on."""
    for result in results:
        for assessment in result["assessments"]:
            assessment["label"] = t(f"inv.class.{assessment['key']}")


def _readable(node: Any, t: Translator) -> None:
    """Every nested ``error`` and ``signature_note`` of ``node`` in ``t``'s language,
    as a sentence (norm 57): the error as the other formats say it, what the probe
    recorded in ``error_detail``; the note's text, its code in ``signature_note_id``."""
    if isinstance(node, list):
        for item in node:
            _readable(item, t)
        return
    if not isinstance(node, dict):
        return
    for value in node.values():
        _readable(value, t)
    error = node.get("error")
    if isinstance(error, str) and error:
        node["error_detail"] = error
        node["error"] = sentence_start(probe_error_text(error, t))
    note = node.get("signature_note")
    if isinstance(note, str) and note:
        node["signature_note_id"] = SIGNATURE_NOTE_CODES.get(note, note)
        node["signature_note"] = sentence_start(signature_note_text(note, t))


def _readable_results(results: List[Dict[str, Any]], t: Translator) -> None:
    """The prose of each result in the report's language (norm 54): why a target
    could not be scanned, worded as every other format words it, and the errors and
    notes inside it; the recorded originals travel beside them, and a reanalysis
    reads those."""
    for result in results:
        error = result.get("error")
        result["error"] = None  # said below, as a target's error rather than a probe's
        _readable(result, t)
        result["error"] = sentence_start(target_error_text(error, t)) if error else error
        if error:
            result["error_detail"] = error


def render(
    report: ScanReport,
    options: Optional[RenderOptions] = None,
    t: Optional[Translator] = None,
) -> str:
    """The document. ``options`` is honoured for two things only -- whether the
    remediation plan travels, and how far ahead the expiry calendar looks -- so that
    a JSON consumer is never handed a plan the caller suppressed everywhere else,
    nor a calendar with a different horizon from the one on screen; everything
    observed travels regardless."""
    options = options or RenderOptions()
    t = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    document = {
        "schema_version": SCHEMA_VERSION,
        "report": to_jsonable(report),
        "not_checked": not_checked(report),
        # The standards asked for that no target was assessed against: unassessed,
        # named, never met (every name, as data), with the status and the reason the CSV
        # gives them; the reason is the one prose field, in the report's language.
        "unassessed_profiles": [
            {"id": profile_id, "name": name, "status": "not-assessed",
             "detail": unassessed_detail(t)}
            for profile_id, name in unassessed_entries(report)
        ],
        "remediation_plan": _plan(report, options),
        "expiring": _expiring(report, options),
        "expiry_window_days": options.expiry_window,
        # The endpoints whose certificate was not read: "expiring" says nothing about them.
        "expiry_unchecked": unchecked(report),
    }
    _class_labels(document["report"].get("results", []), t)
    _readable_results(document["report"].get("results", []), t)
    return json.dumps(document, indent=2)
