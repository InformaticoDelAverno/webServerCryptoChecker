"""Command line interface.

Resolves targets, scans them, and writes one or more reports. The formats live
in :mod:`web_crypto_checker.reporting`; this only parses the command line, runs
the scan and hands the result to the format the caller asked for.

Exit codes (the same scheme as the sibling checkers):

===  ==========================================================================
0    every target was scanned and no gate tripped
1    a gate tripped: --fail-on, --fail-on-insecure, --require-profile or
     --fail-on-regression
2    the command line was invalid, an input could not be read (policy, target
     file, baseline, history) or a report could not be written
3    at least one target could not be scanned (and no gate tripped)
===  ==========================================================================
"""

from __future__ import annotations

import argparse
import functools
import math
import re
import shutil
import socket
import sys
from pathlib import Path
from typing import IO, Any, Callable, Dict, List, NoReturn, Optional, Sequence, Tuple

from . import PRODUCT_NAME, __version__, dnswire, history, reporting
from .compare import CompareError, compare, load_baseline
from .compliance import Profile, load_profile_editions, load_profiles
from .explain import (
    Explanation,
    Knowledge,
    explain,
    load_citation_map,
    load_translated_citations,
)
from .i18n import DEFAULT_LANGUAGE, LANGUAGES, Translator, number_too_long, resolve_language
from .messages import MESSAGES
from .models import (
    SEVERITY_ORDER,
    ScanReport,
    ScanStatus,
    Severity,
    Target,
    TargetResult,
    Verdict,
)
from .pki.certificates import TrustStoreError, load_trust_store
from .plugins import load_plugins
from .plugins.runner import plugin_text
from .policy import (
    ENV_VAR,
    Policy,
    PolicyError,
    candidate_policy_paths,
    default_policy_path,
    find_policy_path,
)
from .reanalysis import ReanalysisError, reanalyse
from .reporting import DEFAULT_EXPIRY_WINDOW, RenderOptions, explanation, sanitize
from .reporting.labels import severity_label
from .reporting.priorities import counted
from .scanner import ACTIVE_PROBE_VULNERABILITIES, INVALID_TARGET, scan, summarise
from .targets import TargetError, build_targets, invalid_target, parse_ports
from .tls.probe import DEFAULT_TIMEOUT

__all__ = [
    "ALL_PROFILES",
    "EXIT_FINDINGS",
    "EXIT_INTERRUPTED",
    "EXIT_OK",
    "EXIT_SCAN_ERROR",
    "EXIT_USAGE",
    "build_parser",
    "main",
]

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_SCAN_ERROR = 3
#: Ctrl+C: what a shell reports for a process ended by SIGINT (128 + 2).
EXIT_INTERRUPTED = 130

#: The ``--profile`` selector that stands for every shipped profile.
ALL_PROFILES = "all"

#: Other spellings ``--format`` accepts for a format: the sibling checkers call
#: the plain-text report ``txt``, and a script written for one of them must not
#: fail here over the name.
FORMAT_ALIASES: Dict[str, str] = {"txt": "text"}

#: The formats a person reads on a terminal. When everything that went to stdout
#: is one of these, the --compare and --history blocks follow it there; when a
#: document went to stdout (JSON, SARIF, HTML...), they go to stderr instead, so
#: the document stays parseable.
_SCREEN_FORMATS = frozenset({"console", "text"})

#: Help-ish arguments argparse would otherwise reject: ``--h`` is ambiguous
#: (--help, --history, --history-report) and ``-help`` / ``-?`` are not options at
#: all. Intercepted wherever they appear, so ``--h --lang es`` shows the help.
_HELP_REQUESTS = frozenset({"--h", "-help", "-?"})


class _HelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Keeps the description and the examples verbatim, widens the help column, and
    opens the usage line with ``usage_prefix``: the run's language, not argparse's
    English (norm 27)."""

    def __init__(self, prog: str, usage_prefix: str = "usage: ") -> None:
        width = shutil.get_terminal_size(fallback=(100, 24)).columns
        super().__init__(prog, max_help_position=30, width=max(80, min(width, 110)))
        self._usage_prefix = usage_prefix

    def add_usage(self, usage: Optional[str], actions: Any, groups: Any,
                  prefix: Optional[str] = None) -> None:
        super().add_usage(usage, actions, groups,
                          self._usage_prefix if prefix is None else prefix)


#: The longest time limit -t accepts, in seconds (an hour): the same in every tool of
#: the family.
MAX_TIMEOUT = 3600.0

#: The bounds of -c, -r and --expiry-window (R23): the same in every tool of the family.
MAX_CONCURRENCY = 1000
MAX_RETRIES = 10
MAX_EXPIRY_WINDOW = 36500


#: argparse's own error messages, as patterns, and the catalogue key that says each
#: one in the run's language (norm 34): the captured parts are the option names and
#: the values, kept as written.
_ARGPARSE_ERRORS: Tuple[Tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.S), key) for pattern, key in (
        (r"unrecognized arguments: (?P<a>.*)", "cli.ap.unrecognized"),
        (r"the following arguments are required: (?P<a>.*)", "cli.ap.required"),
        (r"argument (?P<a>.+?): expected (?:at least )?one argument", "cli.ap.one_value"),
        (r"argument (?P<a>.+?): the number is too long", "cli.ap.number_too_long"),
        (r"argument (?P<a>.+?): invalid (?:\w+ )?value: (?P<b>.*)", "cli.ap.invalid_value"),
        (r"argument (?P<a>.+?): invalid choice: (?P<b>.*?)(?: \(choose from (?P<c>.*)\))?$",
         "cli.ap.invalid_choice"),
        (r"argument (?P<a>.+?): ignored explicit argument (?P<b>.*)", "cli.ap.no_value"),
        (r"argument (?P<a>.+?): not allowed with argument (?P<b>.*)", "cli.ap.not_with"),
        (r"ambiguous option: (?P<a>\S+) could match (?P<b>.*)", "cli.ap.ambiguous"),
        # Last, and matching anything: a message the table does not know, as argparse
        # wrote it.
        (r"(?P<a>.*)", "cli.ap.other"),
    )
)


def _integer(text: str) -> int:
    """A whole-number option (``-c``, ``-r``, ``--expiry-window``): one of thousands of
    digits is said as too long (R21), never shown whole nor refused in Python's words."""
    try:
        return int(text)
    except ValueError as exc:
        if number_too_long(exc):
            raise argparse.ArgumentTypeError("the number is too long") from exc
        raise


_integer.__name__ = "int"  # what argparse names the type in its own refusal


def _argparse_message(message: str, t: Translator) -> str:
    """One of argparse's error messages in the run's language: the first pattern that
    matches says it (the last matches anything)."""
    match, key = next((match, key) for match, key in (
        (pattern.match(message), key) for pattern, key in _ARGPARSE_ERRORS) if match)
    return t(key, **{name: value or "" for name, value in match.groupdict().items()})


class _Parser(argparse.ArgumentParser):
    """argparse in the run's language: its section titles, the usage line, the help
    option and its error messages come from the catalogue, not from argparse's
    English (norms 27 and 34)."""

    def __init__(self, *args: Any, translator: Translator, **kwargs: Any) -> None:
        self._t = translator
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        self.exit(EXIT_USAGE, _refusal(self, _argparse_message(message, self._t), self._t))


def _refusal(parser: argparse.ArgumentParser, message: str, t: Translator) -> str:
    """A refusal of the command line in argparse's own form: the usage line goes to stderr,
    and ``prog: error: message`` comes back to be written after it. For argparse's errors
    and for a value it took that the tool cannot use (R22), so both read the same."""
    parser.print_usage(sys.stderr)
    return t("cli.ap.error", prog=parser.prog, message=message) + "\n"


#: The options that take a number (R22). argparse would read a negative one after them
#: ("-t -1") as an option of its own, since the parser has options that look like
#: negative numbers (-4, -6), and say the value is missing; so the value is attached
#: ("-t=-1") before parsing, and the number is refused for what it is.
_NUMBER_OPTIONS = frozenset({"--timeout", "--concurrency", "--retries", "--expiry-window"})


def _takes_a_number(token: str, parser: argparse.ArgumentParser) -> bool:
    """Whether ``token`` names one of :data:`_NUMBER_OPTIONS`: in full, by its short form,
    or by an abbreviation argparse would accept (a prefix of one long option only)."""
    if not token.startswith("--"):
        token = {"-t": "--timeout", "-c": "--concurrency", "-r": "--retries"}.get(token, "")
    longs = [name for action in parser._actions for name in action.option_strings
             if name.startswith("--")]
    named = [name for name in longs if name == token] or [
        name for name in longs if len(token) > 2 and name.startswith(token)]
    return len(named) == 1 and named[0] in _NUMBER_OPTIONS


def _negative_numbers_attached(tokens: Sequence[str],
                               parser: argparse.ArgumentParser) -> List[str]:
    """``tokens`` with every negative number that follows a number option joined to it
    (``-t -1`` becomes ``-t=-1``), so argparse hands it to the option as its value; what
    follows ``--`` is left alone."""
    joined: List[str] = []
    rest = list(tokens)
    while rest:
        token = rest.pop(0)
        if token == "--":
            joined += [token, *rest]
            break
        if rest and rest[0].startswith("-") and _is_number(rest[0]) \
                and _takes_a_number(token, parser):
            token = f"{token}={rest.pop(0)}"
        joined.append(token)
    return joined


def _is_number(text: str) -> bool:
    """Whether ``text`` reads as a number (``-1``, ``-0.5``, ``-1e3``, ``-inf``)."""
    try:
        float(text)
    except ValueError:
        return False
    return True


def _number_refusal(args: argparse.Namespace, t: Translator) -> Optional[str]:
    """Why a number option cannot be used, in the run's language, or ``None`` (R21-02,
    R22, R23): -t a finite time above zero and of an hour at most, -c from 1 to 1000, -r
    from 0 to 10, --expiry-window from 0 to 36500 days -- the same bounds in the whole
    family."""
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        return t("cli.err.bad_timeout")
    if args.timeout > MAX_TIMEOUT:
        return t("cli.err.timeout_too_long", max=f"{MAX_TIMEOUT:g}")
    if not 1 <= args.concurrency <= MAX_CONCURRENCY:
        return t("cli.err.bad_concurrency", max=MAX_CONCURRENCY)
    if not 0 <= args.retries <= MAX_RETRIES:
        return t("cli.err.bad_retries", max=MAX_RETRIES)
    # A window of zero days is a fair question ("what is already gone?"); a negative one
    # is not a window at all, and the calendar would answer it with a sentence nobody
    # can read.
    if not 0 <= args.expiry_window <= MAX_EXPIRY_WINDOW:
        return t("cli.err.bad_expiry_window", max=MAX_EXPIRY_WINDOW)
    return None


def build_parser(t: Optional[Translator] = None) -> argparse.ArgumentParser:
    """Build the argument parser, with help text in the translator's language.

    ``t`` defaults to English, which is what the documentation tests, the MCP
    server (whose tool schema is derived from this parser) and any other caller
    that does not care about language get. ``main`` passes a translator resolved
    from ``--lang`` (or the locale) so ``--help`` comes out in the chosen
    language. Public on purpose.
    """
    if t is None:
        t = Translator(DEFAULT_LANGUAGE, MESSAGES)
    parser = _Parser(
        prog="web-crypto-checker",
        description=t("cli.desc"),
        epilog=t("cli.epilog"),
        formatter_class=functools.partial(_HelpFormatter, usage_prefix=t("cli.ap.usage")),
        add_help=False,
        translator=t,
    )
    parser._positionals.title = t("cli.ap.positionals")
    parser._optionals.title = t("cli.ap.options")
    parser.add_argument("-h", "--help", action="help", help=t("cli.h.help"))
    parser.add_argument(
        "targets",
        nargs="*",
        metavar=t("cli.mv.target"),
        help=t("cli.h.targets"),
    )
    parser.add_argument(
        "-w",
        "--wizard",
        action="store_true",
        help=t("cli.wizard.help"),
    )
    parser.add_argument(
        "--lang",
        metavar=t("cli.mv.lang"),
        help=t("cli.lang.help"),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help=t("cli.h.version"),
    )

    sources = parser.add_argument_group(t("cli.grp.sources"))
    sources.add_argument(
        "-f",
        "--file",
        action="append",
        default=[],
        metavar=t("cli.mv.file"),
        help=t("cli.h.file"),
    )
    sources.add_argument(
        "-p",
        "--port",
        metavar=t("cli.mv.ports"),
        help=t("cli.h.port"),
    )
    sources.add_argument(
        "--sni",
        metavar=t("cli.mv.name"),
        help=t("cli.h.sni"),
    )
    sources.add_argument(
        "--reanalyse",
        action="append",
        default=[],
        metavar=t("cli.mv.file"),
        help=t("cli.h.reanalyse"),
    )

    scanning = parser.add_argument_group(t("cli.grp.scanning"))
    scanning.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar=t("cli.mv.seconds"),
        help=t("cli.h.timeout", default=f"{DEFAULT_TIMEOUT:g}"),
    )
    scanning.add_argument(
        "-c",
        "--concurrency",
        type=_integer,
        default=1,
        metavar=t("cli.mv.n"),
        help=t("cli.h.concurrency"),
    )
    scanning.add_argument(
        "-r",
        "--retries",
        type=_integer,
        default=1,
        metavar=t("cli.mv.n"),
        help=t("cli.h.retries"),
    )
    family = scanning.add_mutually_exclusive_group()
    family.add_argument(
        "-4",
        "--ipv4",
        action="store_true",
        help=t("cli.h.ipv4"),
    )
    family.add_argument(
        "-6",
        "--ipv6",
        action="store_true",
        help=t("cli.h.ipv6"),
    )
    scanning.add_argument(
        "--dns-server",
        dest="dns_server",
        action="append",
        default=[],
        metavar=t("cli.mv.addr"),
        help=t("cli.h.dns_server"),
    )
    scanning.add_argument(
        "--active",
        action="store_true",
        help=t("cli.h.active"),
    )
    scanning.add_argument(
        "--ca-bundle",
        metavar=t("cli.mv.file"),
        help=t("cli.h.ca_bundle"),
    )
    scanning.add_argument(
        "--no-trust",
        action="store_true",
        help=t("cli.h.no_trust"),
    )

    policy = parser.add_argument_group(t("cli.grp.policy"))
    policy.add_argument(
        "--config",
        metavar=t("cli.mv.file"),
        help=t("cli.h.config", env_var=ENV_VAR),
    )
    policy.add_argument(
        "--export-policy",
        metavar=t("cli.mv.file"),
        help=t("cli.h.export_policy"),
    )
    policy.add_argument(
        "--show-policy",
        action="store_true",
        help=t("cli.h.show_policy"),
    )
    policy.add_argument(
        "--plugin-dir",
        action="append",
        default=[],
        metavar=t("cli.mv.dir"),
        help=t("cli.h.plugin_dir"),
    )
    policy.add_argument(
        "--list-plugins",
        action="store_true",
        help=t("cli.h.list_plugins"),
    )
    policy.add_argument(
        "--list-vulnerabilities",
        action="store_true",
        help=t("cli.h.list_vulnerabilities"),
    )
    policy.add_argument(
        "--list-profiles",
        action="store_true",
        help=t("cli.h.list_profiles"),
    )
    policy.add_argument(
        "--explain",
        action="append",
        default=[],
        metavar=t("cli.mv.id"),
        help=t("cli.h.explain"),
    )

    output = parser.add_argument_group(t("cli.grp.output"))
    output.add_argument(
        "--format",
        action="append",
        default=[],
        metavar=t("cli.mv.fmt"),
        help=t("cli.h.format", formats=", ".join(reporting.available_formats())),
    )
    output.add_argument(
        "-o",
        "--output",
        metavar=t("cli.mv.path"),
        help=t("cli.h.output"),
    )
    output.add_argument(
        "--color",
        choices=["auto", "always", "never"],
        default="auto",
        help=t("cli.h.color"),
    )
    output.add_argument(
        "--no-color",
        action="store_true",
        help=t("cli.h.no_color"),
    )
    output.add_argument(
        "-s",
        "--summary-only",
        action="store_true",
        help=t("cli.h.summary_only"),
    )
    output.add_argument(
        "--notes",
        action="store_true",
        help=t("cli.h.notes"),
    )
    output.add_argument(
        "--no-config-suggestions",
        action="store_true",
        help=t("cli.h.no_config_suggestions"),
    )
    output.add_argument(
        "--expiry-window",
        dest="expiry_window",
        type=_integer,
        default=DEFAULT_EXPIRY_WINDOW,
        metavar=t("cli.mv.days"),
        help=t("cli.h.expiry_window", default=DEFAULT_EXPIRY_WINDOW),
    )
    output.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help=t("cli.h.quiet"),
    )
    output.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help=t("cli.h.verbose"),
    )

    behaviour = parser.add_argument_group(t("cli.grp.behaviour"))
    behaviour.add_argument(
        "--history",
        metavar=t("cli.mv.file"),
        help=t("cli.h.history"),
    )
    behaviour.add_argument(
        "--history-report",
        action="store_true",
        help=t("cli.h.history_report"),
    )
    behaviour.add_argument(
        "--compare",
        metavar=t("cli.mv.file"),
        help=t("cli.h.compare"),
    )
    behaviour.add_argument(
        "--fail-on-regression",
        action="store_true",
        help=t("cli.h.fail_on_regression"),
    )
    behaviour.add_argument(
        "--profile",
        action="append",
        default=[],
        metavar=t("cli.mv.id"),
        help=t("cli.h.profile"),
    )
    behaviour.add_argument(
        "--require-profile",
        dest="require_profile",
        action="append",
        default=[],
        metavar=t("cli.mv.id"),
        help=t("cli.h.require_profile"),
    )
    behaviour.add_argument(
        "--fail-on",
        choices=["never", "critical", "high", "medium", "low", "info"],
        default="never",
        help=t("cli.h.fail_on"),
    )
    behaviour.add_argument(
        "--fail-on-insecure",
        action="store_true",
        help=t("cli.h.fail_on_insecure"),
    )
    return parser


# --------------------------------------------------------------------------- #
# Formats and destinations
# --------------------------------------------------------------------------- #


def _parse_formats(values: Sequence[str], t: Translator) -> Optional[List[str]]:
    """The requested formats, in order and once each, or ``None`` (having said why
    on stderr) when one of them is not a report format.

    ``--format`` repeats and takes commas, so ``--format json --format html`` and
    ``--format json,html`` ask for the same two reports. Names are case-blind and
    ``txt`` is ``text``. Nothing asked for is the console.
    """
    valid = reporting.available_formats()
    formats: List[str] = []
    for value in values:
        for chunk in value.split(","):
            name = chunk.strip().lower()
            if not name:
                continue
            name = FORMAT_ALIASES.get(name, name)
            if name not in valid:
                print(
                    t("cli.err.unknown_format", name=chunk.strip(), valid=", ".join(valid)),
                    file=sys.stderr,
                )
                return None
            if name not in formats:
                formats.append(name)
    return formats or ["console"]


def _destination(output: Optional[str], fmt: str) -> Optional[Path]:
    """The file one format goes to, or ``None`` for the screen.

    ``console`` is the screen whatever ``-o`` says, and so is every format when
    there is no ``-o`` or it is ``-``. Otherwise the format's extension is
    appended to ``output`` unless the name already carries it, so ``-o report
    --format html`` writes ``report.html`` and ``-o report.html`` is left as-is
    (never doubled). With several formats a shared base name resolves to one
    distinct file per format.
    """
    if output is None or output == "-" or fmt == "console":
        return None
    extension = "." + reporting.EXTENSIONS[fmt]
    if output.lower().endswith(extension.lower()):
        return Path(output)
    return Path(output + extension)


def _ended(content: str) -> str:
    """The document with one final line break: added when it has none, never a second
    one (a CSV already ends in CRLF, and an extra newline is an empty record)."""
    return content if content.endswith("\n") else content + "\n"


def _write(content: str, destination: Path) -> None:
    """Write one report, creating the directories it goes into. ``newline=""``: what
    the renderer wrote is what lands on disk (the CSV's CRLF stays CRLF)."""
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with open(destination, "w", encoding="utf-8", newline="") as handle:
            handle.write(_ended(content))
    except OSError as exc:
        # The error names the file asked for, never the directory ``mkdir`` met on
        # the way (a file in the middle of the path is not what is missing: R19-01).
        raise OSError(exc.errno, exc.strerror, str(destination)) from exc


def _check_destinations(formats: Sequence[str], output: Optional[str], t: Translator) -> bool:
    """Whether the formats have somewhere to go: several of them cannot share the
    screen, because nobody can tell where one document ends and the next begins."""
    if len(formats) > 1 and output is None:
        print(t("cli.err.output_required"), file=sys.stderr)
        return False
    return True


def _emit(
    report: ScanReport,
    formats: List[str],
    output: Optional[str],
    language: str,
    options: Optional[RenderOptions] = None,
    quiet: bool = False,
) -> bool:
    """Render every requested format: ``console`` means the screen and always goes to
    stdout; with ``-o`` every other format goes to its own file, each announced on
    stderr (``Wrote <file>``, unless ``--quiet``). ``-o`` with only the console asked
    for writes nothing, and says so.

    Returns whether a document that is not for the screen went to stdout, which is
    what decides where the --compare and --history blocks go. Raises ``OSError``
    when a file cannot be written.
    """
    t = Translator(language, MESSAGES)
    if output not in (None, "-") and all(name == "console" for name in formats):
        print(t("cli.msg.console_is_screen"), file=sys.stderr)
    document_on_stdout = False
    for name in formats:
        rendered = reporting.render(report, name, language, options)
        destination = _destination(output, name)
        if destination is None:
            print(_ended(rendered), end="")
            document_on_stdout = document_on_stdout or name not in _SCREEN_FORMATS
            continue
        _write(rendered, destination)
        if not quiet:
            print(t("cli.msg.wrote", path=destination), file=sys.stderr)
    return document_on_stdout


# --------------------------------------------------------------------------- #
# Language
# --------------------------------------------------------------------------- #


def _prescan_language(argv: Optional[Sequence[str]]) -> Optional[str]:
    """Read ``--lang`` off the raw argv before argparse builds its (translated) help."""
    tokens = list(sys.argv[1:] if argv is None else argv)
    for index, token in enumerate(tokens):
        if token == "--lang" and index + 1 < len(tokens):
            return tokens[index + 1]
        if token.startswith("--lang="):
            return token[len("--lang=") :]
    return None


def _language_is_known(value: str) -> bool:
    """Whether ``--lang`` names a language this build speaks (``es``, ``es_ES``, ``es-ES``)."""
    choice = value.lower()
    return choice in LANGUAGES or choice[:2] in LANGUAGES


# --------------------------------------------------------------------------- #
# The list-and-exit commands
# --------------------------------------------------------------------------- #


def _show_policy(policy: Policy, t: Translator) -> int:
    """``--show-policy``: what the grade rests on, where it was read from, and where
    the next run would look for a policy."""
    for line in policy.describe(t):
        print(line)
    print()
    print(t("cli.sp.search_order"))
    for candidate in candidate_policy_paths():
        marker = "*" if candidate == policy.source else " "
        missing = "" if candidate.is_file() else t("cli.sp.missing")
        print(f"  {marker} {candidate}{missing}")
    return EXIT_OK


def _labelled_rows(labels: Dict[str, str]) -> Callable[[str, object], str]:
    """A row printer that lines every value up after the longest label."""
    width = max(len(label) for label in labels.values())

    def row(key: str, value: object) -> str:
        return f"  {labels[key].ljust(width)} : {value}"

    return row


def _list_profiles(
    available: Dict[str, Profile], editions: Dict[str, Profile], t: Translator
) -> int:
    """``--list-profiles``: one card per standard -- who publishes it, what kind of
    check it is, the edition in force and the others, where to read it."""
    print(
        t(
            "cli.lp.header",
            profiles=counted(t, "cli.lp.profiles", len(available)),
            editions=counted(t, "cli.lp.editions", len(editions)),
        )
    )
    print()
    row = _labelled_rows(
        {
            key: t(key)
            for key in (
                "cli.lp.lbl_authority",
                "cli.lp.lbl_kind",
                "cli.lp.lbl_edition",
                "cli.lp.lbl_reference",
                "cli.lp.lbl_url",
                "cli.lp.lbl_editions",
                "cli.lp.lbl_minimum",
                "cli.lp.lbl_summary",
            )
        }
    )
    for profile_id in sorted(available):
        profile = available[profile_id]
        print(f"{profile.id}  ·  {profile.name}")
        if profile.authority:
            print(row("cli.lp.lbl_authority", profile.authority_in(t.language)))
        print(row("cli.lp.lbl_kind", t(f"cli.lp.kind.{profile.kind}")))
        if profile.edition:
            print(row("cli.lp.lbl_edition", profile.edition_in(t.language)))
        if profile.reference:
            print(row("cli.lp.lbl_reference", profile.reference_in(t.language)))
        if profile.url:
            print(row("cli.lp.lbl_url", profile.url))
        others = sorted(selector for selector in editions if selector.startswith(f"{profile.id}@"))
        if others:
            marked = [
                t("cli.lp.in_force", selector=selector) if editions[selector].current else selector
                for selector in others
            ]
            print(row("cli.lp.lbl_editions", ", ".join(marked)))
        if profile.min_security_strength is not None:
            print(
                row(
                    "cli.lp.lbl_minimum",
                    t("cli.lp.minimum_value", bits=profile.min_security_strength),
                )
            )
        if profile.summary:
            print(row("cli.lp.lbl_summary", profile.summary_in(t.language)))
        print()
    print(t("cli.lp.footer"))
    return EXIT_OK


#: What each detection key of a vulnerability rule reads, as a message key.
_DETECTION_SOURCES = (
    ("protocol", "cli.det.protocol"),
    ("cipher_tag", "cli.det.cipher_tag"),
    ("version", "cli.det.version"),
    ("observed", "cli.det.observed"),
)


def _detection_keys(condition: object, found: Optional[set] = None) -> set:
    """Every condition key in a detection tree, nested ones included. The policy
    loader has already refused any tree that is not made of objects and lists."""
    found = set() if found is None else found
    if isinstance(condition, dict):
        for key, value in condition.items():
            found.add(key)
            if key in ("all", "any"):
                for item in value:
                    _detection_keys(item, found)
            elif key == "not":
                _detection_keys(value, found)
    return found


def _describe_detection(detection: object, t: Translator) -> str:
    """Say what a policy rule reads to decide: the versions offered, the shapes of
    the cipher suites, or both."""
    keys = _detection_keys(detection)
    sources = [t(key) for name, key in _DETECTION_SOURCES if name in keys]
    return ", ".join(sources) if sources else t("cli.det.always")


def _severity_text(value: object, t: Translator) -> str:
    """A policy rule's severity in the reader's language; ``?`` when it has none."""
    return {severity.value: severity_label(t, severity) for severity in Severity}.get(
        str(value), "?")


def _list_vulnerabilities(policy: Policy, t: Translator) -> int:
    """``--list-vulnerabilities``: every vulnerability this tool can report -- the
    policy's rules, read off the handshake, and the ones only an active probe
    establishes (``--active``) -- each with what detects it."""
    rules = policy.vulnerabilities()
    total = len(rules) + len(ACTIVE_PROBE_VULNERABILITIES)
    print(t("cli.lv.header", count=counted(t, "cli.lv.known", total), source=policy.source))
    print()
    row = _labelled_rows(
        {key: t(key) for key in ("cli.lv.lbl_detected", "cli.lv.lbl_references")}
    )
    for vulnerability in rules:
        severity = _severity_text(vulnerability.get("severity"), t)
        print(f"{vulnerability.get('id', '?')}  [{severity}]")
        if vulnerability.get("name"):
            print(f"  {vulnerability['name']}")
        if vulnerability.get("description"):
            print(f"  {vulnerability['description']}")
        print(row("cli.lv.lbl_detected", _describe_detection(vulnerability.get("detection"), t)))
        references = vulnerability.get("references") or []
        if references:
            print(row("cli.lv.lbl_references", ", ".join(references)))
        print()
    for identifier, (prefix, severity, references) in ACTIVE_PROBE_VULNERABILITIES.items():
        print(f"{identifier}  [{severity_label(t, severity)}]")
        print(f"  {t(f'{prefix}.name')}")
        print(f"  {t(f'{prefix}.desc')}")
        print(row("cli.lv.lbl_detected", t("cli.det.active")))
        print(row("cli.lv.lbl_references", ", ".join(references)))
        print()
    print(t("cli.lv.footer"))
    print(t("cli.lv.not_covered"))
    return EXIT_OK


def _list_plugins(plugins: Sequence[Any], t: Translator) -> int:
    for plugin in plugins:
        print(f"{plugin.id}  [{t(f'cli.pl.kind.{plugin.kind}')}]  {plugin_text(plugin, 'name', t)}")
    return EXIT_OK


def _explain(
    identifiers: Sequence[str],
    formats: Sequence[str],
    output: Optional[str],
    policy: Policy,
    profiles: Dict[str, Profile],
    editions: Dict[str, Profile],
    t: Translator,
    quiet: bool,
) -> int:
    """Answer ``--explain``: what each identifier is, how it is judged, who says so.

    Every meaning of every identifier, in the order they were asked for. An
    identifier nobody knows is the caller's mistake, so it is named on stderr and
    the run ends at 2 -- but the ones that did resolve are still answered, because
    a typo in the third of four questions is no reason to withhold the other three.
    ``-o`` is honoured like a scan's: the console on the screen, every other
    format in its own file.
    """
    known = Knowledge(
        policy=policy,
        profiles=profiles,
        editions=editions,
        citations=load_citation_map(),
        t=t,
        translated_citations=load_translated_citations(t.language),
    )
    found: List[Explanation] = []
    unknown: List[str] = []
    for identifier in identifiers:
        matches = explain(identifier, known)
        if matches:
            found.extend(matches)
        else:
            unknown.append(identifier)
    if found:
        for name in formats:
            rendered = explanation.render(found, name, t.language, t)
            destination = _destination(output, name)
            if destination is None:
                print(_ended(rendered), end="")
                continue
            try:
                _write(rendered, destination)
            except OSError as exc:
                print(t("cli.err.could_not_write", path=destination, reason=t.reason(exc)),
                      file=sys.stderr)
                return EXIT_USAGE
            if not quiet:
                print(t("cli.msg.wrote", path=destination), file=sys.stderr)
    for identifier in unknown:
        print(t("exp.unknown", name=identifier), file=sys.stderr)
    return EXIT_USAGE if unknown else EXIT_OK


def _export_policy(destination: Path, t: Translator, config: Optional[Path] = None) -> int:
    """Write the effective scoring policy -- ``config``, the one a scan would use
    (:func:`~.policy.find_policy_path`), or the bundled one when there is none -- to
    ``destination`` and exit.

    In this order, as in the sibling tools: the source is read and validated exactly as
    a scan would read it, so what cannot be used to scan is never exported (the same
    error and code as ``--config``); then an existing destination is refused; then it
    is written, and a failure names the destination asked for.
    """
    source = config if config is not None else default_policy_path()
    try:
        text = source.read_text(encoding="utf-8")
        Policy.load(path=source, language=t.language)
    except (OSError, ValueError) as exc:  # not there, or not text: what --config says
        unreadable = t("err.policy.unreadable", path=source, reason=t.reason(exc))
        print(t("cli.err.generic", exc=unreadable), file=sys.stderr)
        return EXIT_USAGE
    except PolicyError as exc:  # text, but not a policy a scan could use
        print(t("cli.err.generic", exc=t.error(exc)), file=sys.stderr)
        return EXIT_USAGE
    if destination.exists():
        print(t("cli.err.export_exists", path=destination), file=sys.stderr)
        return EXIT_USAGE
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding="utf-8")
    except OSError as exc:  # an unwritable destination
        print(t("cli.err.could_not_write", path=destination, reason=t.reason(exc)),
              file=sys.stderr)
        return EXIT_USAGE
    print(t("cli.msg.wrote", path=destination), file=sys.stderr)
    print(t("cli.msg.export_hint", path=destination, var=ENV_VAR), file=sys.stderr)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# The gates
# --------------------------------------------------------------------------- #


def _threshold_exceeded(report: ScanReport, fail_on: str) -> bool:
    """Whether any endpoint carries a finding or a vulnerability at or above the
    ``--fail-on`` severity.

    Vulnerabilities count as much as findings, and that includes the ones only an
    active probe confirms: a Heartbleed that ``--active`` proved must stop a
    pipeline whether or not any finding reached the threshold.
    """
    if fail_on == "never":
        return False
    limit = SEVERITY_ORDER.index(Severity(fail_on))
    for result in report.results:
        severities = [finding.severity for finding in result.findings]
        # A client-side advisory is not about this server (decision 2): it is reported, and
        # does not stop a pipeline.
        severities += [vulnerability.severity for vulnerability in result.vulnerabilities
                       if getattr(vulnerability, "affects", "server") != "client"]
        if any(SEVERITY_ORDER.index(severity) <= limit for severity in severities):
            return True
    return False


def _has_insecure_verdict(report: ScanReport) -> bool:
    """Whether any endpoint was judged insecure -- the ``--fail-on-insecure`` gate."""
    return any(result.verdict is Verdict.INSECURE for result in report.results)


def _profile_not_met(report: ScanReport, required: Sequence[str]) -> bool:
    """Whether any scanned endpoint fails a profile the caller demanded with --require-profile.

    Asked of the compliance result, not of an absence: a profile that could not be
    tested (``not-assessed``) has not conformed, so a scan that never gathered the
    evidence must not pass a gate the way a scan that proved conformance does.
    """
    if not required:
        return False
    # A target that could not be scanned was assessed against nothing, so it met
    # nothing: a required standard is not satisfied, with the same code as a failure.
    return any(not result.ok for result in report.results) or any(
        not entry.conforms
        for result in report.results
        for entry in result.compliance
        if entry.profile_id in required
    )


def _resolve_profiles(
    selectors: Sequence[str],
    available: Dict[str, Profile],
    editions: Dict[str, Profile],
    t: Translator,
) -> Optional[List[Profile]]:
    """Every profile the selectors name, once each, in the order they were named --
    or ``None`` (having said which on stderr) when one is unknown.

    A selector is an id (the edition in force), ``id@edition``, or ``all``; the flag
    repeats and takes commas, so ``--profile a,b`` and ``--profile a --profile b``
    ask for the same thing.
    """
    resolved: List[Profile] = []
    for value in selectors:
        for chunk in value.split(","):
            selector = chunk.strip()
            if not selector:
                continue
            if selector == ALL_PROFILES:
                matches = [available[profile_id] for profile_id in sorted(available)]
            else:
                profile = available.get(selector) or editions.get(selector)
                if profile is None:
                    print(t("cli.err.unknown_profile", name=selector), file=sys.stderr)
                    return None
                matches = [profile]
            for profile in matches:
                if profile not in resolved:
                    resolved.append(profile)
    return resolved


# --------------------------------------------------------------------------- #
# Presentation helpers
# --------------------------------------------------------------------------- #


def _use_color(color: str, no_color: bool) -> bool:
    """Resolve --color / --no-color to a yes/no for the terminal report.

    ``never`` (or ``--no-color``) is off; otherwise ``always`` is on and ``auto``
    colours only a real terminal. Only the console report is coloured, and the
    console only ever goes to the screen, so no file can receive an escape
    sequence (the text report strips colour on its own).
    """
    if no_color or color == "never":
        return False
    if color == "always":
        return True
    return sys.stdout.isatty()


def _progress_callback(quiet: bool, total: int, t: Translator) -> Optional[Callable[[], None]]:
    """A per-target progress counter on stderr, or ``None`` when --quiet asked for silence."""
    if quiet:
        return None
    state = {"done": 0}

    def on_finish() -> None:
        state["done"] += 1
        sys.stderr.write("\r" + t("cli.msg.scanning", done=state["done"], total=total))
        if state["done"] == total:
            sys.stderr.write("\r" + " " * 32 + "\r")
        sys.stderr.flush()

    return on_finish


def _print_block(stream: IO[str], heading: str, lines: Sequence[str]) -> None:
    """One of the blocks that follow the report (comparison, history), with its heading."""
    print("\n" + heading, file=stream)
    for line in lines:
        # A comparison or a trend quotes the reports' own text (target names, finding
        # titles): printed only once it cannot drive the terminal.
        print(f"  {sanitize.clean(line)}", file=stream)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def _invalid_target(error: TargetError, translator: Translator) -> TargetResult:
    """A target that could not be understood, as the report's entry for it: not scanned,
    its text as written (no port or brackets it never had), where it was read, and the
    reason in the report's language -- it is the user's input, not a probe's (R7-W-05)."""
    spec = (error.spec or "").strip() or error.source or "?"
    return TargetResult(Target(spec, source=error.source, spec=spec), status=ScanStatus.ERROR,
                        error=f"{INVALID_TARGET}: {translator.error(error)}")


def _run_wizard(translator: Translator) -> int:
    if not sys.stdin.isatty():
        print(translator("cli.err.wizard_needs_tty"), file=sys.stderr)
        return EXIT_USAGE
    from .wizard import run_wizard

    profiles_available = load_profiles()
    fmt_options = ["console", *sorted(n for n in reporting.FORMATS if n != "console")]
    profile_labels = {pid: profile.name for pid, profile in profiles_available.items()}
    built = run_wizard(
        sorted(profiles_available),
        fmt_options,
        ask=input,
        emit=lambda line: print(line),
        t=translator,
        profile_labels=profile_labels,
    )
    if built is None:
        return EXIT_OK
    return main(built)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the command line interface and return the process exit code.

    Ctrl+C -- or a plugin that raises KeyboardInterrupt -- at any moment ends the run
    with one line, "interrupted", and code 130, as every tool of the family ends it
    (R23): never a traceback."""
    tokens = list(sys.argv[1:] if argv is None else argv)
    try:
        return _main(tokens)
    except KeyboardInterrupt:
        language = resolve_language(_prescan_language(tokens))
        print(Translator(language, MESSAGES)("cli.err.interrupted"), file=sys.stderr)
        return EXIT_INTERRUPTED


def _main(tokens: List[str]) -> int:
    requested_language = _prescan_language(tokens)
    translator = Translator(resolve_language(requested_language), MESSAGES)
    parser = build_parser(translator)

    # With no arguments, or when any argument is a request for help, show the full
    # help and exit cleanly -- the same "help wins wherever it appears" argparse
    # gives '-h'.
    if not tokens or any(token in _HELP_REQUESTS for token in tokens):
        parser.print_help(sys.stdout)
        return EXIT_OK

    args = parser.parse_args(_negative_numbers_attached(tokens, parser))
    # A number the tool cannot use is refused on the command line, before anything runs,
    # in argparse's form, as every tool of the family refuses it (R21-02, R22).
    refused = _number_refusal(args, translator)
    if refused is not None:
        print(_refusal(parser, refused, translator), end="", file=sys.stderr)
        return EXIT_USAGE
    if requested_language is not None and not _language_is_known(requested_language):
        print(
            translator("cli.warn.unknown_language", name=requested_language),
            file=sys.stderr,
        )

    if args.wizard:
        return _run_wizard(translator)

    if args.version:
        print(f"{PRODUCT_NAME} {__version__}")
        return EXIT_OK

    # The policy a scan would use: --config's, or the first of the search order that
    # exists (the environment variable's, ./web-crypto-checker.json...), or the bundled one.
    config = find_policy_path(Path(args.config) if args.config else None)

    if args.export_policy:
        # Exactly the policy a scan would use, found the same way (R22): a variable that
        # names no file is passed over here as it is when scanning.
        return _export_policy(Path(args.export_policy), translator, config)

    available_profiles = load_profiles()
    profile_editions = load_profile_editions()
    if args.list_profiles:
        return _list_profiles(available_profiles, profile_editions, translator)

    if args.show_policy or args.list_vulnerabilities or args.explain:
        try:
            policy = Policy.load(path=config, language=translator.language)
        except PolicyError as exc:
            print(translator("cli.err.generic", exc=translator.error(exc)), file=sys.stderr)
            return EXIT_USAGE
        if args.explain:
            explain_formats = _parse_formats(args.format, translator)
            if explain_formats is None:
                return EXIT_USAGE
            for name in explain_formats:
                if name not in explanation.EXPLAIN_FORMATS:
                    print(
                        translator(
                            "exp.err.format",
                            name=name,
                            valid=", ".join(explanation.EXPLAIN_FORMATS),
                        ),
                        file=sys.stderr,
                    )
                    return EXIT_USAGE
            if not _check_destinations(explain_formats, args.output, translator):
                return EXIT_USAGE
            return _explain(
                args.explain,
                explain_formats,
                args.output,
                policy,
                available_profiles,
                profile_editions,
                translator,
                args.quiet,
            )
        if args.show_policy:
            return _show_policy(policy, translator)
        return _list_vulnerabilities(policy, translator)

    plugin_dirs = [Path(directory) for directory in args.plugin_dir]
    plugins, plugin_problems = load_plugins(plugin_dirs or None)
    for problem in plugin_problems:
        print(translator("cli.warn.plugin_not_loaded", problem=translator.error(problem)),
              file=sys.stderr)
    if args.list_plugins:
        return _list_plugins(plugins, translator)

    formats = _parse_formats(args.format, translator)
    if formats is None or not _check_destinations(formats, args.output, translator):
        return EXIT_USAGE

    # --reanalyse reads reports that are already on disk, so it neither needs nor
    # accepts something to scan; taking both would leave the reader guessing which
    # half of the output came off the wire.
    if args.reanalyse and (args.targets or args.file):
        print(translator("cli.err.reanalyse_conflicts"), file=sys.stderr)
        return EXIT_USAGE
    # The grade history is a series of scans. A reanalysis written into it would be
    # a point nobody measured, indistinguishable from the ones somebody did, and the
    # trend would quietly stop meaning what it says.
    if args.reanalyse and (args.history or args.history_report):
        print(translator("cli.err.reanalyse_history"), file=sys.stderr)
        return EXIT_USAGE
    # A reanalysis sends nothing: --active would change nothing, and the reader would take
    # the active probes for done. What the saved report holds of them is what it says.
    if args.reanalyse and args.active:
        print(translator("cli.err.reanalyse_active"), file=sys.stderr)
        return EXIT_USAGE
    if not args.reanalyse and not args.targets and not args.file:
        print(translator("cli.err.no_targets"), file=sys.stderr)
        return EXIT_USAGE

    selected_profiles = _resolve_profiles(
        args.profile, available_profiles, profile_editions, translator
    )
    # --require-profile is --profile plus a gate: the profile has to be evaluated
    # (so it joins the selected set) and every endpoint has to conform, or the run
    # exits 1.
    required_profiles = _resolve_profiles(
        args.require_profile, available_profiles, profile_editions, translator
    )
    if selected_profiles is None or required_profiles is None:
        return EXIT_USAGE
    selected_profiles += [p for p in required_profiles if p not in selected_profiles]
    required_profile_ids = list(dict.fromkeys(profile.id for profile in required_profiles))

    # The arguments as given, under the command's own name: what was asked, without
    # the path the interpreter happened to run the entry point from.
    command_line = " ".join(["web-crypto-checker", *tokens])

    if args.reanalyse:
        try:
            report = reanalyse(
                [Path(name) for name in args.reanalyse],
                profiles=selected_profiles,
                plugins=plugins,
                language=translator.language,
                config=config,
                command_line=command_line,
            )
        except (PolicyError, ReanalysisError) as exc:
            print(translator("cli.err.generic", exc=translator.error(exc)), file=sys.stderr)
            return EXIT_USAGE
    else:
        ports: List[int] = []
        if args.port:
            try:
                ports = parse_ports(args.port)
            except TargetError as exc:
                print(translator("cli.err.generic", exc=translator.error(exc)), file=sys.stderr)
                return EXIT_USAGE

        files = [Path(name) for name in args.file]
        try:
            targets, errors = build_targets(args.targets, files=files, ports=ports, sni=args.sni)
        except TargetError as exc:
            print(translator("cli.err.generic", exc=translator.error(exc)), file=sys.stderr)
            return EXIT_USAGE

        # Nothing at all to scan is a usage error, and so is nothing valid to scan (R22):
        # each target that is not one is said with its reason, then the run ends with 2.
        # Beside a valid one, it is a target not scanned (code 3): in the report, in every
        # format, never left to a line on stderr -- and the warning says so.
        if not targets and not errors:
            print(translator("cli.err.no_targets"), file=sys.stderr)
            return EXIT_USAGE
        reported = "reported" if targets else "skipped"
        for error in errors:
            print(translator(f"cli.warn.{reported}_target",
                             problem=invalid_target(error, translator)), file=sys.stderr)
        if not targets:
            print(translator("cli.err.no_valid_targets"), file=sys.stderr)
            return EXIT_USAGE
        for server in args.dns_server:
            try:
                usable = bool(dnswire.pin([server]))
            except ValueError:
                usable = False
            if not usable:
                # No server to ask (not an address, a name that does not resolve, a bad
                # port): every lookup would fail as "no resolver" -- a usage error.
                print(translator("cli.err.dns_server", value=server), file=sys.stderr)
                return EXIT_USAGE

        if args.active:
            print(translator("cli.warn.active"), file=sys.stderr)
        try:
            trust_store = None if args.no_trust else load_trust_store(
                args.ca_bundle, strict=args.ca_bundle is not None)
        except TrustStoreError as exc:
            # A bundle that was named and cannot be used is a usage error: scanning on
            # would leave every chain unchecked behind the user's back.
            print(translator("cli.err.generic", exc=translator.error(exc)), file=sys.stderr)
            return EXIT_USAGE
        address_family = (
            socket.AF_INET if args.ipv4 else socket.AF_INET6 if args.ipv6 else socket.AF_UNSPEC
        )
        if not args.quiet:
            print(counted(translator, "cli.msg.scan_start", len(targets)), file=sys.stderr)
        try:
            report = scan(
                targets,
                timeout=args.timeout,
                concurrency=args.concurrency,
                profiles=selected_profiles,
                plugins=plugins,
                active=args.active,
                trust_store=trust_store,
                command_line=command_line,
                language=translator.language,
                retries=args.retries,
                address_family=address_family,
                progress=_progress_callback(args.quiet, len(targets), translator),
                config=config,
                dns_servers=args.dns_server or None,
            )
        except PolicyError as exc:
            print(translator("cli.err.generic", exc=translator.error(exc)), file=sys.stderr)
            return EXIT_USAGE
        if errors:
            # A target that could not be understood was not scanned: it is in the report,
            # in every format, as one -- never left to a line on stderr -- and it counts for
            # the exit code like any target not scanned (R6-BC-05).
            report.results.extend(_invalid_target(error, translator) for error in errors)
            report.summary = summarise(report.results)
        if args.verbose and not args.quiet:
            for index, result in enumerate(report.results, start=1):
                status = result.grade if result.ok else translator("cli.msg.unreachable")
                line = f"{result.target.display_name} [{result.ip or '-'}]: {status}"
                print(
                    f"[{index}/{len(report.results)}] {sanitize.clean(line)}",
                    file=sys.stderr,
                )

    if args.history:
        try:
            history.append(report, Path(args.history))
        except history.HistoryError as exc:
            print(translator("cli.err.generic", exc=translator.error(exc)), file=sys.stderr)
            return EXIT_USAGE

    comparison = None
    if args.compare:
        try:
            baseline = load_baseline(Path(args.compare))
            comparison = compare(report, baseline, translator)
        except CompareError as exc:
            print(translator("cli.err.generic", exc=translator.error(exc)), file=sys.stderr)
            return EXIT_USAGE

    options = RenderOptions(
        color=_use_color(args.color, args.no_color),
        summary_only=args.summary_only,
        notes=args.notes,
        include_config_snippet=not args.no_config_suggestions,
        expiry_window=args.expiry_window,
    )
    try:
        document_on_stdout = _emit(
            report, formats, args.output, translator.language, options, quiet=args.quiet
        )
    except OSError as exc:
        print(
            translator("cli.err.could_not_write", path=exc.filename or args.output,
                       reason=translator.reason(exc)),
            file=sys.stderr,
        )
        return EXIT_USAGE

    # The blocks below are for a person. Under a document on stdout (JSON, SARIF,
    # HTML...) they would break it, so they go to stderr there.
    blocks = sys.stderr if document_on_stdout else sys.stdout
    if comparison is not None:
        if comparison.changes:
            _print_block(blocks, translator("cli.msg.compare_changes"), comparison.changes)
        else:
            print("\n" + translator("cli.msg.compare_none"), file=blocks)
    if args.history_report:
        if args.history:
            try:
                trend = history.trend(report, Path(args.history))
                movement = history.summarise(report, Path(args.history), translator)
            except history.HistoryError as exc:
                print(translator("cli.err.generic", exc=translator.error(exc)), file=sys.stderr)
                return EXIT_USAGE
            _print_block(blocks, translator("cli.msg.grade_history"), trend)
            _print_block(blocks, translator("cli.msg.estate_movement"), movement)
        else:
            print(translator("cli.err.history_report_needs_history"), file=sys.stderr)

    regressed = comparison is not None and args.fail_on_regression and comparison.regressed
    if (
        regressed
        or _profile_not_met(report, required_profile_ids)
        or _threshold_exceeded(report, args.fail_on)
        or (args.fail_on_insecure and _has_insecure_verdict(report))
    ):
        return EXIT_FINDINGS
    if report.summary.failed or any(result.incomplete for result in report.results):
        # An unreachable target, or one only partly measured: nothing to fail on was
        # found, but the scan cannot vouch for what it did not see.
        return EXIT_SCAN_ERROR
    return EXIT_OK
