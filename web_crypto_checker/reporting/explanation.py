"""Rendering an explanation: the same four questions, in three shapes.

``--explain`` answers *what is this*, *how is it judged and why*, *who says so*
and *what exactly do they say*. That shape does not change with the format; only
its clothes do, so one builder walks the :class:`~..explain.Explanation` and each
renderer dresses it: indented prose for the terminal and for a text file, a
self-contained page for HTML, and a machine document for JSON.

This is not one of the report formats in :mod:`~web_crypto_checker.reporting`: a
format there renders a scan, and an explanation is the answer to a question
nobody scanned for. It lives beside them because it shares their style sheet,
their escaping and their labels.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence

from ..explain import Citation, Explanation, Verdict
from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import Category, Severity
from .html import _STYLE, _e
from .labels import category_label, severity_label

__all__ = ["EXPLAIN_FORMATS", "render"]

#: The formats an explanation can be asked for. The rest of ``--format`` describes
#: a scan -- a CSV row per endpoint, a SARIF run, Prometheus metrics -- and there
#: is no endpoint here to describe, so they are refused rather than approximated.
EXPLAIN_FORMATS = ("console", "text", "html", "json")

_INDENT = "  "

#: The scan report has no quotations, so its style sheet has no rule for one.
#: This is the only thing an explanation needs that the report does not, and it
#: is written in the report's own colour tokens so it follows the reader's theme.
_QUOTE_STYLE = """
blockquote.cita {
  margin: .6rem 0;
  padding: .5rem .9rem;
  border-left: 3px solid var(--border);
  background: var(--surface-alt);
}
blockquote.cita footer {
  color: var(--muted);
  font-size: .85rem;
  margin-top: .35rem;
}
"""


def _kind_label(t: Translator, kind: str) -> str:
    return t("exp.kind." + kind.replace("-", "_"))


def _source(verdict: Verdict) -> str:
    """The standard named as it names itself: title, author, edition.

    Joined here rather than in the catalogue because every part is a proper name
    that travels as it was published; the sentence around it is what gets
    translated, and it takes the whole thing as one argument.
    """
    return " · ".join(part for part in (verdict.name, verdict.authority, verdict.edition) if part)


def _cite_source(citation: Citation) -> str:
    return " · ".join(
        part for part in (citation.name, citation.authority, citation.edition) if part
    )


def _cite_line(citation: Citation, t: Translator) -> str:
    """Where a quotation comes from: the document, the passage and the rule, each
    only when the row carries it."""
    source = _cite_source(citation)
    if not citation.location:
        return source
    if not citation.rule:
        return t("exp.quote.source_bare", source=source, location=citation.location)
    return t("exp.quote.source", source=source, location=citation.location,
             rule=citation.rule)


_STRAIGHT_QUOTES = re.compile(r'"([^"]*)"')


def _quoted(t: Translator, text: str) -> str:
    """The standard's words between quotation marks, nested the way the language
    nests them: the map quotes its sources with straight marks, and leaving those
    inside the outer pair gives a sentence with two openings and no hierarchy."""
    inner = _STRAIGHT_QUOTES.sub(
        lambda match: t("exp.quote.inner", text=match.group(1)), text
    )
    return t("exp.quote.text", text=inner)


# --------------------------------------------------------------------------- #
# Text
# --------------------------------------------------------------------------- #


def _what(explanation: Explanation, t: Translator) -> List[str]:
    lines = []
    if explanation.name:
        lines.append(f"{t('exp.fact.name')}: {explanation.name}")
    for code, value in explanation.facts:
        lines.append(f"{t('exp.fact.' + code)}: {value}")
    if explanation.severity:
        label = severity_label(t, Severity(explanation.severity))
        lines.append(f"{t('exp.fact.severity')}: {label}")
    if explanation.tags:
        shapes = ", ".join(
            t("exp.tag", tag=tag, category=category_label(t, Category(code)))
            for tag, code in explanation.tags
        )
        lines.append(f"{t('exp.fact.tags')}: {shapes}")
    return lines


def _judged(explanation: Explanation, t: Translator) -> List[str]:
    lines = []
    if explanation.category:
        category = category_label(t, Category(explanation.category))
        lines.append(t("exp.judged.category", category=category))
    if explanation.score is not None:
        lines.append(t("exp.judged.score", score=explanation.score))
    if explanation.note:
        lines.append(explanation.note)
    for code, value in explanation.rules:
        label = t("exp.rule." + code)
        lines.append(f"{label}: {value}" if value else label)
    if explanation.remediation:
        lines.append(t("exp.judged.remediation", text=explanation.remediation))
    return lines


def _who(explanation: Explanation, t: Translator) -> List[str]:
    if not explanation.verdicts:
        return [t("exp.none_say")]
    return [
        t(
            "exp.who.line",
            stance=t("exp.stance." + verdict.stance),
            source=_source(verdict),
            id=verdict.profile_id,
        )
        for verdict in explanation.verdicts
    ]


def _text(explanations: Sequence[Explanation], t: Translator) -> str:
    lines: List[str] = []
    for explanation in explanations:
        if lines:
            lines.append("")
        lines.append(
            t("exp.heading", id=explanation.id, kind=_kind_label(t, explanation.kind))
        )
        for key, body in (
            ("exp.sec.what", _what(explanation, t)),
            ("exp.sec.judged", _judged(explanation, t)),
            ("exp.sec.who_says", _who(explanation, t)),
        ):
            lines.append(_INDENT + t(key))
            lines.extend(_INDENT * 2 + line for line in body)
        if explanation.citations:
            lines.append(_INDENT + t("exp.sec.quote"))
            for citation in explanation.citations:
                lines.append(_INDENT * 2 + _cite_line(citation, t))
                if citation.text:
                    lines.append(_INDENT * 3 + _quoted(t, citation.text))
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #


def _html_section(key: str, body: List[str], t: Translator) -> str:
    items = "".join(f"<li>{_e(line)}</li>" for line in body)
    return f"<h3>{_e(t(key))}</h3><ul>{items}</ul>"


def _html_quotes(explanation: Explanation, t: Translator) -> str:
    if not explanation.citations:
        return ""
    blocks = "".join(
        '<blockquote class="cita">'
        + (_e(_quoted(t, citation.text)) if citation.text else "")
        + f"<footer>{_e(_cite_line(citation, t))}</footer></blockquote>"
        for citation in explanation.citations
    )
    return f"<h3>{_e(t('exp.sec.quote'))}</h3>{blocks}"


def _html(explanations: Sequence[Explanation], t: Translator) -> str:
    cards = "".join(
        "<section>"
        + f"<h2>{_e(explanation.id)} "
        + f'<span class="note">{_e(_kind_label(t, explanation.kind))}</span></h2>'
        + _html_section("exp.sec.what", _what(explanation, t), t)
        + _html_section("exp.sec.judged", _judged(explanation, t), t)
        + _html_section("exp.sec.who_says", _who(explanation, t), t)
        + _html_quotes(explanation, t)
        + "</section>"
        for explanation in explanations
    )
    return (
        "<!DOCTYPE html>\n"
        f'<html lang="{_e(t.language)}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{_e(t('exp.html.title'))}</title>"
        f"<style>{_STYLE}{_QUOTE_STYLE}</style></head><body>"
        f'<header class="page"><div class="wrap">'
        f'<h1>{_e(t("exp.html.title"))}</h1></div></header>'
        f'<div class="wrap">{cards}</div></body></html>\n'
    )


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #


def _labelled(t: Translator, prefix: str, pairs: Sequence[Any]) -> List[Dict[str, str]]:
    """Catalogue-keyed pairs as JSON: the code stays English, the label is prose.

    The same contract as the JSON report -- keys and codes a parser can match on,
    values a person can read in the language they asked for.
    """
    return [
        {"code": code, "label": t(prefix + code), "value": value} for code, value in pairs
    ]


def _json(explanations: Sequence[Explanation], t: Translator) -> str:
    document = [
        {
            "id": explanation.id,
            "kind": explanation.kind,
            "name": explanation.name,
            "facts": _labelled(t, "exp.fact.", explanation.facts),
            "severity": explanation.severity,
            "category": explanation.category,
            "score": explanation.score,
            "note": explanation.note,
            "remediation": explanation.remediation,
            "tags": [{"tag": tag, "category": code} for tag, code in explanation.tags],
            "rules": _labelled(t, "exp.rule.", explanation.rules),
            "says": [
                {
                    "profile": verdict.profile_id,
                    "name": verdict.name,
                    "authority": verdict.authority,
                    "edition": verdict.edition,
                    "stance": verdict.stance,
                }
                for verdict in explanation.verdicts
            ],
            "quotes": [
                {
                    "profile": citation.profile_id,
                    "name": citation.name,
                    "authority": citation.authority,
                    "edition": citation.edition,
                    "rule": citation.rule,
                    "location": citation.location,
                    "text": citation.text,
                }
                for citation in explanation.citations
            ],
        }
        for explanation in explanations
    ]
    return json.dumps({"explanations": document}, indent=2, ensure_ascii=False)


def render(
    explanations: Sequence[Explanation],
    name: str = "console",
    language: str = DEFAULT_LANGUAGE,
    t: Optional[Translator] = None,
) -> str:
    """Render ``explanations`` in the format ``name``.

    ``t`` is the translator the explanations were built with, when the caller has
    one; otherwise one is built for ``language``. Both say the same thing -- the
    argument exists so a caller does not build two translators for one answer.
    """
    if t is None:
        t = Translator(language, MESSAGES)
    if name == "json":
        return _json(explanations, t)
    if name == "html":
        return _html(explanations, t)
    return _text(explanations, t)
