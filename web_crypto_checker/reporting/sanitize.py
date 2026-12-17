"""The one place text from a scanned server is made safe to print.

A certificate's subject and SANs, a ``Server`` header, an error a server provoked:
all of it is chosen by whoever runs the scanned server, and the human formats put
it in front of an operator. Printed as it came, an escape sequence clears the
screen and writes a fake «grade: A+» over the real one, an OSC 8 sequence turns
text into a link somewhere else, a right-to-left override reverses what a line
seems to say, a newline forges a line of its own -- and in a spreadsheet, a cell
that starts with ``=`` is a formula that runs when the CSV is opened.

* :func:`clean` neutralises the characters a terminal or a plain-text reader acts
  on: C0 controls and DEL, C1 controls (U+0080-U+009F) and the bidirectional
  controls (U+202A-U+202E, U+2066-U+2069) become a visible ``\\xNN`` / ``\\uNNNN``;
  a line break or a tab inside a field becomes a space.
* :func:`clean_report` is a copy of a whole report with every string cleaned; the
  terminal and text formats render from it.
* :func:`markdown` escapes, on top, what Markdown and the HTML a Markdown viewer
  passes through would interpret.
* :func:`csv_cell` neutralises a spreadsheet formula (a leading ``=``, ``+``,
  ``-``, ``@``, tab or carriage return gets a ``'`` in front, the OWASP advice).

The machine formats that escape by construction (JSON, SARIF, OpenMetrics) and the
HTML report (``html.escape`` everywhere) keep the evidence as the server sent it.
"""

from __future__ import annotations

import copy
import dataclasses
import re
from enum import Enum
from typing import Any, TypeVar

__all__ = ["clean", "clean_report", "csv_cell", "markdown"]

T = TypeVar("T")

_SPACE = re.compile("[\\t\\n\\r\\v\\f\\x85\\u2028\\u2029]")
_CONTROL = re.compile("[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f\\u202a-\\u202e\\u2066-\\u2069]")
_MARKDOWN = re.compile(r"([\\`*\[\]<>|])")
_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def _visible(match: re.Match[str]) -> str:
    code = ord(match.group(0))
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def clean(text: str) -> str:
    """``text`` with nothing a terminal or a reader would act on (see the module)."""
    return _CONTROL.sub(_visible, _SPACE.sub(" ", text))


def _cleaned(value: Any) -> Any:
    if isinstance(value, Enum):
        return value
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, list):
        return [_cleaned(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_cleaned(item) for item in value)
    if isinstance(value, dict):
        return {_cleaned(key): _cleaned(item) for key, item in value.items()}
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        duplicate = copy.copy(value)
        for item in dataclasses.fields(value):
            object.__setattr__(duplicate, item.name, _cleaned(getattr(value, item.name)))
        return duplicate
    return value


def clean_report(report: T) -> T:
    """A copy of ``report`` (any dataclass tree) with every string :func:`clean`-ed."""
    cleaned: T = _cleaned(report)
    return cleaned


def markdown(text: str) -> str:
    """``text`` cleaned and escaped for a Markdown document (and its inline HTML)."""
    return _MARKDOWN.sub(r"\\\1", clean(text)).replace("&", "&amp;")


def csv_cell(value: str) -> str:
    """A CSV cell a spreadsheet will show as text, never evaluate as a formula."""
    text = clean(value)
    return "'" + text if text.startswith(_FORMULA_LEAD) else text
