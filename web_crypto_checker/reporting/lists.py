"""The one cap on every list that spans the whole run.

A notice, a summary line or a section that names endpoints (or profiles, or saved
reports) for the whole run names at most :data:`LIST_LIMIT` of them and counts the
rest -- "and 35 more", "y 35 más" -- in every format: the console, the text, the
HTML, the inventory and the web front end's summary. A line with forty host names
in it is a line nobody reads, and five formats each choosing their own cut is how
one said four, another ten and a third every one of them.

Only what is listed is capped: counts stay whole, the machine formats (JSON, SARIF
properties, CSV) keep every name, and the per-target detail is never shortened.
:func:`capped` is the single place the cap is applied; everything else here, and
every renderer, goes through it.
"""

from __future__ import annotations

import html
from typing import Collection, List, Tuple, TypeVar

from ..i18n import Translator

__all__ = ["LIST_LIMIT", "capped", "more", "more_html", "more_lines", "named", "shown"]

#: How many entries a run-wide list names before it counts the rest.
LIST_LIMIT = 5

T = TypeVar("T")


def capped(items: Collection[T]) -> Tuple[List[T], int]:
    """The entries a run-wide list names, and how many it leaves out."""
    entries = list(items)
    return entries[:LIST_LIMIT], max(0, len(entries) - LIST_LIMIT)


def shown(items: Collection[T]) -> List[T]:
    """The entries a run-wide list names (the first :data:`LIST_LIMIT`)."""
    return capped(items)[0]


def more(items: Collection[object], t: Translator) -> str:
    """"and N more" for what the list leaves out, in ``t``'s language (``rep.list.more``,
    the one wording every list uses); ``""`` when nothing is left out."""
    hidden = capped(items)[1]
    return t("rep.list.more", n=hidden) if hidden else ""


def named(items: Collection[str], t: Translator, separator: str = ", ") -> str:
    """The list as one phrase: the first entries by name, the rest counted at its end."""
    text = separator.join(shown(items))
    rest = more(items, t)
    return f"{text} {rest}" if rest else text


def more_lines(items: Collection[object], t: Translator, prefix: str = "") -> List[str]:
    """The "and N more" line a list printed one entry per line ends with, if any."""
    rest = more(items, t)
    return [prefix + rest] if rest else []


def more_html(items: Collection[object], t: Translator) -> str:
    """The same line in HTML, to go AFTER the list it belongs to: a paragraph of class
    ``more`` (muted, no bullet), never one more item of the list."""
    rest = more(items, t)
    return f'<p class="more">{html.escape(rest)}</p>' if rest else ""
