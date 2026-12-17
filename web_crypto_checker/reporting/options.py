"""Presentation choices for the human reports.

Kept in its own module so both the format registry and the individual
renderers (``console``, ``text``, ``html``) can import it without a cycle
through the package ``__init__``.
"""

from __future__ import annotations

from dataclasses import dataclass

#: How far ahead the expiry calendar looks when the caller does not say: a
#: quarter, which is the span an operator plans certificate renewals over and
#: comfortably longer than the notice any public CA gives. Lives here, beside
#: the option that carries it, so the command line, the renderers and the
#: calendar itself cannot each have their own idea of "the default window".
DEFAULT_EXPIRY_WINDOW = 90


@dataclass
class RenderOptions:
    """How to shape the console, text and HTML reports.

    ``color`` wraps the grade and each severity in ANSI escapes; ``summary_only``
    drops the per-endpoint detail and keeps just the header (and, for the text
    format, its aggregate footer); ``notes`` appends the policy's per-algorithm
    explanation under each offered cipher suite; ``include_config_snippet``
    keeps the suggested-configuration block under each target's findings and,
    with it, the fleet remediation plan the block feeds (the text format always
    includes both, whatever this says; the JSON honours it for the plan alone,
    so the flag does not mean one thing on screen and another in the file next
    to it). Every flag but the last is off by default, so a caller that renders
    without options gets the previous output plus the block.

    ``expiry_window`` is how many days ahead the expiry calendar looks. It is not
    a flag: the section is drawn whatever it says -- an empty calendar is the
    proof that the question was asked -- and this only moves the horizon.

    ``surface`` is who reads the report: ``"cli"`` (the default) or ``"web"``.
    Only the advice changes -- the web front end has no ``--profile`` to type, so
    the HTML report sends its reader to the form instead.
    """

    color: bool = False
    summary_only: bool = False
    notes: bool = False
    include_config_snippet: bool = True
    expiry_window: int = DEFAULT_EXPIRY_WINDOW
    surface: str = "cli"
