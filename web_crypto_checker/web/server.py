"""A small web front end over the same scan the command line runs.

An ADDITIONAL way in, not a replacement: the page collects the same options the
CLI takes, the scan is the same ``scan()`` evaluating the same compliance
profiles, and the report is the same ``render()`` -- shown on the page and
downloadable in every format the tool defines, in either language. Zero
dependencies, like everything else here: the server is ``http.server`` from the
standard library.

Run it with::

    python -m web_crypto_checker.web [--host 127.0.0.1] [--port 8443]

Routes (the contract the checkers of this family share; ``web/README.md`` has it
in full):

=====================================  ========================================
``GET|HEAD /``                         the page (``page.html``)
``GET|HEAD /healthz``                  ``ok`` -- for probes; reads no disk
``GET /api/meta?lang=``                languages, profiles, formats, options
``POST /api/scan``                     start a scan; answers ``{"id": ...}``
``GET /api/scan/<id>?lang=``           progress, and the summary once done
``GET /api/scan/<id>/view?lang=``      the HTML report, inline and sandboxed
``GET /api/scan/<id>/report?format=``  a download, in any format (``&lang=``)
=====================================  ========================================

Every refusal is ``{"error_code": ..., "message": ...}``: the code is stable,
for programs, and the message is in the language the request asked for.

Deployment-time functionality arrives the way containers expect, not through
web forms:

- **Custom policy**: mount it and set ``WEB_CRYPTO_CHECKER_CONFIG`` (the same
  variable, and the same search order, the CLI honours).
- **Detection plugins**: set ``WEB_CRYPTO_CHECKER_WEB_PLUGIN_DIR`` (path-separated
  directories); loaded once at start-up, exactly as ``--plugin-dir`` would.
- **Access token** (optional): set ``WEB_CRYPTO_CHECKER_WEB_TOKEN`` and every
  ``/api/*`` request must carry it (``X-Auth-Token`` header, constant-time
  compare of the bytes). Leave it unset -- the default -- for **open access**:
  anyone who reaches the port uses it, on any interface, no accounts, no
  sign-in. That is the frictionless shape on a trusted LAN; setting the token is
  the one switch that closes it. For an internet-facing deployment pair the
  token with the private-target filter below and a TLS-terminating proxy.
- **Refuse internal targets**: set ``WEB_CRYPTO_CHECKER_WEB_BLOCK_PRIVATE=1``
  and every host the scan would contact that resolves to an address that is not
  globally reachable (private, loopback, link-local, CGNAT 100.64.0.0/10,
  reserved...) is turned away: the targets and the DNS servers of the request
  before the scan starts (the servers then pinned to the address checked), and,
  while it runs, the OCSP, CRL and AIA URLs and the DNS delegations the scanned
  server's answers name (``egress.py``, ``dnswire.py``). Defence in depth for an
  internet-facing deployment.
- **Trust store**: chains validate against the system store by default. Point
  ``WEB_CRYPTO_CHECKER_WEB_CA_BUNDLE`` at a PEM file to use your own roots, or
  set ``WEB_CRYPTO_CHECKER_WEB_NO_TRUST=1`` to skip chain validation entirely
  (the ``--ca-bundle`` / ``--no-trust`` of the CLI).

What deliberately stays CLI-only: ``--active`` (the crafted, possibly disruptive
probes) is OFF in the web unless a deployment opts in with
``WEB_CRYPTO_CHECKER_WEB_ALLOW_ACTIVE=1`` -- an open service that fires attack
traffic at whatever host a stranger names is an abuse amplifier, so the switch
is a deployment decision, never a form field. History, comparison and
reanalysis stay on the command line: they live on the operator's filesystem.

Security posture (what this layer is, and is not):

- The web layer caps every dimension an anonymous caller could inflate -- body
  size, target and port count, concurrency, timeout, retries, and the number of
  scans running at once -- so a request cannot exhaust the service. Responses
  carry ``nosniff``, ``X-Frame-Options``, a strict ``Content-Security-Policy``
  and ``Referrer-Policy: no-referrer``; downloads are attachments, and the
  inline report view has a CSP of its own with ``sandbox``; the token compare is
  constant time; the report renderer escapes everything a scanned server
  controls (a hostile banner cannot inject script). ``tests/test_web*.py`` hold
  all of this.
- Two things it cannot fix in code, only at the boundary. First, scanning
  arbitrary hosts IS the tool's function, so an open deployment is an SSRF
  machine: gate it with the token, the private-target filter, and network
  placement (an egress firewall with no route to your internal ranges is the
  hard guarantee the app-level filter only approximates). Second,
  ``http.server`` is the standard library's basic server, not a hardened edge:
  for the open internet put it behind a reverse proxy that terminates TLS,
  rate-limits, and rejects malformed requests. Treat this as an internal tool
  unless you have done both.

Layout of this file. The checkers of this family carry the same web front end,
copied rather than shared -- the projects are independent. The sections marked
COMMON are the same code in all of them, give or take the names of the package;
the ones marked WEB are what this domain adds: its options, its private-address
filter, how a request becomes the arguments of ``scan()``.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .. import PRODUCT_NAME, __version__, dnswire
from ..compliance import Profile, load_profile_editions, load_profiles
from ..egress import internal as _is_private_address
from ..i18n import DEFAULT_LANGUAGE, LANGUAGES, TranslatableError, Translator
from ..i18n import resolve_language as _resolve_language
from ..messages import MESSAGES
from ..models import ComplianceStatus, ScanReport, TargetResult, TrustStatus
from ..pki.certificates import TrustStore, TrustStoreError, load_trust_store
from ..plugins import Plugin, load_plugins
from ..policy import Policy, PolicyError, find_policy_path
from ..reanalysis import rejudge
from ..reporting import DEFAULT_EXPIRY_WINDOW, EXTENSIONS, FORMATS, RenderOptions, render
from ..reporting.labels import sentence_start, target_error_text
from ..reporting.lists import LIST_LIMIT, more, named, shown
from ..reporting.priorities import urgent
from ..scanner import describe_unmeasured, scan
from ..targets import (
    DEFAULT_PORT,
    TargetError,
    build_targets,
    check_sni,
    invalid_target,
    not_text,
    parse_ports,
)
from ..tls.probe import DEFAULT_TIMEOUT

__all__ = ["create_server", "main"]

# =========================================================================== #
# WEB -- names                                                                 #
# =========================================================================== #

#: The command's name: downloads are called ``<TOOL_SLUG>-<id><extension>``.
TOOL_SLUG = "web-crypto-checker"
#: Set truthy to REQUIRE a token: every /api request must then carry a matching
#: X-Auth-Token. Unset (the default) the API is OPEN -- anyone who can reach the
#: port uses it, no accounts, no sign-in. Setting a token is the one switch that
#: closes it; on a public edge pair it with BLOCK_PRIVATE_VAR and a TLS proxy.
TOKEN_VAR = "WEB_CRYPTO_CHECKER_WEB_TOKEN"
PLUGIN_VAR = "WEB_CRYPTO_CHECKER_WEB_PLUGIN_DIR"
#: When set to a truthy value, a host the scan would contact that resolves to a
#: private, loopback, link-local or otherwise-reserved address is refused.
#: Defence in depth for an internet-facing deployment: it stops the obvious "use
#: your scanner to reach my internal network / 169.254.169.254" abuse, whether
#: the address is typed into the form or named by the scanned server (its
#: certificate's OCSP, CRL or AIA URL, its DNS delegation). It is BEST EFFORT;
#: the hard guarantee is network egress control, documented beside it.
BLOCK_PRIVATE_VAR = "WEB_CRYPTO_CHECKER_WEB_BLOCK_PRIVATE"
#: A PEM bundle of roots to validate chains against, in place of the system
#: store (the CLI's --ca-bundle).
CA_BUNDLE_VAR = "WEB_CRYPTO_CHECKER_WEB_CA_BUNDLE"
#: Truthy: do not validate the certificate chain against any store (--no-trust).
NO_TRUST_VAR = "WEB_CRYPTO_CHECKER_WEB_NO_TRUST"
#: Truthy: allow the active (crafted, possibly disruptive) probes. OFF by
#: default because an open service firing attack traffic at arbitrary hosts is
#: an abuse amplifier; turning it on is a deployment decision.
ALLOW_ACTIVE_VAR = "WEB_CRYPTO_CHECKER_WEB_ALLOW_ACTIVE"
DEFAULT_WEB_PORT = 8443
#: The selector that stands for every profile the tool ships (the CLI's).
ALL_PROFILES = "all"

# =========================================================================== #
# COMMON -- ceilings                                                           #
# =========================================================================== #

#: Finished jobs kept for download. Oldest evicted beyond this; a container
#: serving one team does not need more, and unbounded memory is a bug.
MAX_JOBS = 64

# --- Resource ceilings. Every dimension an anonymous caller could inflate has
# a cap, because "publish it on the internet" means someone will try. Generous
# for real use, finite against abuse. --------------------------------------- #
#: Largest request body accepted, before it is read (a huge Content-Length must
#: not turn into a huge allocation). Covers targets + a pasted inventory.
MAX_BODY_BYTES = 2 * 1024 * 1024
#: Most targets one request may ask for. Beyond this it is a scan of somebody
#: else's estate, or an attempt to tie up the service.
MAX_TARGETS = 2048
#: Most DNS servers one request may name.
MAX_DNS_SERVERS = 8
#: Scans allowed to run at once across all callers. Past this the answer is
#: 503, not an unbounded pile of threads and sockets.
MAX_RUNNING_JOBS = 8
#: The longest one scan may run before it is cancelled (an hour: two thousand
#: targets at the highest concurrency fit well inside it).
MAX_JOB_SECONDS = 3600.0
#: How long a cancelled scan (by its owner or the deadline) may take to stop before its
#: slot is given back anyway and the job is marked abandoned: a thread Python cannot stop
#: must not hold a slot (R5-B-01).
CANCEL_GRACE_SECONDS = 30.0
#: Handler threads (TCP connections) allowed at once. Bounds the one dimension
#: the token cannot -- a connection is accepted, and its thread spawned, before
#: auth runs -- so a flood cannot exhaust threads/FDs anonymously. The reverse
#: proxy is still the real edge; this is the in-process floor.
MAX_CONNECTIONS = 64
#: The longest a client may take to send one whole request (line, headers and
#: body), counted from when the server starts waiting for it: a slow-loris client
#: that trickles bytes is closed after this, whatever the per-read timeout says.
REQUEST_DEADLINE = 15.0
#: The longest the server may spend writing one response: a client that asks and
#: then does not read (a "slow read") blocks the write, and the per-operation
#: socket timeout renews on every byte it does take. Past this the connection is
#: closed, however the write is going.
RESPONSE_DEADLINE = 60.0
#: A response whose write has been blocked this long gives up its slot to a new
#: connection when every slot is taken, like a connection still waiting for its
#: request: a reader that takes nothing must not keep /healthz out.
WRITE_EVICTABLE = 5.0
#: How often the connections that are late are looked for.
REAPER_INTERVAL = 1.0
#: How long a new connection waits for the slot an evicted idle one frees.
EVICTION_WAIT = 2.0
#: How many finished targets the progress payload lists (the newest). The page
#: polls it every second; a fleet of two thousand must not make that heavy.
MAX_RECENT = 20

# =========================================================================== #
# WEB -- ceilings and defaults of this domain's options                       #
# =========================================================================== #

#: Most default ports one request may list. Every host without a port of its
#: own is scanned on each of them, so the list multiplies the target count
#: before the cap on targets can see it.
MAX_PORTS = 16
#: Upper bounds on the numeric knobs, so none can be set to "occupy a worker
#: forever". Lower than the CLI's, on purpose: a shared public form is not an
#: operator tuning their own ulimit.
LIMITS = {
    "timeout": (0.1, 120.0),
    "concurrency": (1, 32),
    "retries": (0, 5),
    "expiry_window": (0, 3650),
}
#: The value each numeric option takes when the request leaves it out. Served by
#: /api/meta so the form starts from the same place. The CLI's defaults, except
#: the concurrency: the command line scans one target at a time, the form four.
DEFAULTS: Dict[str, float] = {
    "timeout": DEFAULT_TIMEOUT,
    "concurrency": 4,
    "retries": 1,
    "expiry_window": DEFAULT_EXPIRY_WINDOW,
}
#: The command line's defaults, against which the equivalent command is written.
_CLI_DEFAULTS: Dict[str, float] = {**DEFAULTS, "concurrency": 1}
#: The boolean options the form offers, by their request names.
FLAGS = ("summary_only", "notes", "no_config_suggestions")

# =========================================================================== #
# COMMON -- content types and headers                                          #
# =========================================================================== #

_PAGE = Path(__file__).with_name("page.html")

_CONTENT_TYPES = {
    "console": "text/plain; charset=utf-8",
    "text": "text/plain; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "sarif": "application/json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "inventory": "text/markdown; charset=utf-8",
    "inventory-csv": "text/csv; charset=utf-8",
    "openmetrics": "application/openmetrics-text; version=1.0.0; charset=utf-8",
}

#: Locks in the browser: no framing, no sniffing, and a policy that forbids
#: loading anything off-origin. The page is entirely self-contained, so the
#: strictest CSP that still lets its own inline script run is the right one.
#: ``frame-src blob:`` is the one opening: the report is shown in an iframe
#: built from a blob the page fetched (so the token travels in a header, never
#: in a URL), and a blob document inherits this policy.
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "img-src data:; connect-src 'self'; frame-src blob:; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'"
    ),
}

#: The inline report view: the report's own style and script, nothing else,
#: sandboxed (an opaque origin with no access to the page or its token) and
#: frameable only by this origin. Opened directly in a tab it is just as shut.
_VIEW_HEADERS = {
    "X-Frame-Options": "SAMEORIGIN",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; "
        "sandbox allow-scripts allow-popups allow-popups-to-escape-sandbox"
    ),
}

#: Appended to the inline view: the report tells the page how tall it is, so
#: the iframe grows with it instead of nesting a second scroll bar (it cannot
#: be measured from outside: the sandbox makes it another origin). It posts a
#: number and nothing else, again whenever the body changes size (a narrower
#: iframe wraps more, a section opens), and the page checks it came from its
#: own iframe.
_VIEW_HEIGHT_SCRIPT = (
    "<script>(function(){var last=0;function s(){"
    "var h=Math.ceil(document.body.getBoundingClientRect().height);"
    "if(h!==last){last=h;parent.postMessage({reportHeight:h},'*')}}"
    "addEventListener('load',s);addEventListener('resize',s);"
    "document.addEventListener('toggle',s,true);"
    "document.addEventListener('click',function(){setTimeout(s,60)});"
    "if(window.ResizeObserver){new ResizeObserver(s).observe(document.body)}})();</script>"
)

# =========================================================================== #
# COMMON -- refusals, in the caller's language                                 #
# =========================================================================== #

_ENGLISH = Translator(DEFAULT_LANGUAGE, MESSAGES)


class WebError(TranslatableError, ValueError):
    """A request the API refuses, with the HTTP status it is refused with.

    Its key is its identity (``web.err.<code>``): the JSON answer carries the
    code for programs and the sentence in the caller's language for people.
    ``str()`` is the English sentence, as for every :class:`TranslatableError`.
    """

    http_status = 400

    def __init__(self, key: str, **fields: Any) -> None:
        super().__init__(key, _ENGLISH(key, **fields), **fields)

    @property
    def code(self) -> str:
        return self.key.rsplit(".", 1)[-1]


class TooBusyError(WebError):
    """Raised when the concurrent-scan ceiling is reached; becomes a 503."""

    http_status = 503


def _error_payload(error: TranslatableError, language: str) -> Dict[str, str]:
    code = error.code if isinstance(error, WebError) else error.key
    # A sentence the page shows as it is: it opens with a capital even when the
    # catalogue text starts with a reason handed up from elsewhere (``web.err.bad_sni``).
    message = sentence_start(Translator(language, MESSAGES).error(error))
    return {"error_code": code, "message": message}


def _pick_language(*candidates: Any) -> str:
    """The first language a caller named, else English -- never the server's locale.

    ``es``, ``es_ES`` and ``es-ES`` are all Spanish (the CLI's leniency). A web
    server's own locale says nothing about the person at the browser, so unlike
    the command line it is not a fallback here.
    """
    for candidate in candidates:
        if isinstance(candidate, str) and candidate.strip():
            return _resolve_language(candidate.strip())
    return DEFAULT_LANGUAGE


def _accept_language(header: Optional[str]) -> str:
    """The first tag of an ``Accept-Language`` header, or ``""``."""
    return (header or "").split(",", 1)[0].split(";", 1)[0].strip()


def _body_length(header_value: Optional[str]) -> int:
    """The validated request-body length, or raise WebError.

    A pure helper so the malformed cases are testable without a socket (and so
    a handler thread's coverage never hides them).
    """
    try:
        length = int(header_value or 0)
    except ValueError:
        raise WebError("web.err.bad_length") from None
    if length < 0:
        raise WebError("web.err.bad_length")
    return length


def _token_matches(supplied: str, expected: str) -> bool:
    """Constant-time comparison of the BYTES of two tokens.

    ``http.server`` decodes headers as Latin-1, so a header is turned back into
    the bytes that came over the wire and compared with the UTF-8 bytes of the
    configured token. ``compare_digest`` on two ``str`` raises TypeError as
    soon as either holds a non-ASCII character -- which turned a wrong token
    into a crashed handler instead of a 401.
    """
    return secrets.compare_digest(supplied.encode("latin-1"), expected.encode("utf-8"))


# =========================================================================== #
# COMMON -- jobs and their summary                                             #
# =========================================================================== #


def _progress_entry(result: TargetResult) -> Dict[str, Any]:
    """One finished target, as the progress panel lists it."""
    return {
        "target": result.target.display_name,
        "ok": result.ok,
        "grade": result.grade,
        "score": result.score,
    }


def _summary(
    report: ScanReport, ladder: Sequence[str], required: Sequence[str],
    language: str = DEFAULT_LANGUAGE,
) -> Dict[str, Any]:
    """The common summary: what the page's cards and «Fix first» show.

    The same keys in every checker of the family, so the page that reads them is
    the same page. ``required_failed`` are the required standards that at least
    one target fails, ``required_unassessed`` the other required ones that some target
    left unassessed or that an unscanned target never passed ('all' required means
    every one evaluated). ``ladder`` is the policy's grade scale, best first. Every text
    in it is in ``language``, the reasons unreachable targets give too.
    """
    t = Translator(language, MESSAGES)
    results = report.results
    reachable = [result for result in results if result.ok]
    grades: Dict[str, int] = {}
    for result in reachable:
        if result.grade:
            grades[result.grade] = grades.get(result.grade, 0) + 1
    worst = (
        max(grades, key=lambda grade: ladder.index(grade) if grade in ladder else len(ladder))
        if grades else None
    )
    profiles = {
        profile_id: {
            "pass": counts.get("pass", 0),
            "fail": counts.get("fail", 0),
            "not_assessed": counts.get("not-assessed", 0),
        }
        for profile_id, counts in report.summary.by_profile.items()
    }
    # A required standard is failed when some endpoint fails it, and otherwise not
    # assessed -- never met -- when some endpoint left it unassessed or could not be
    # scanned at all: a target nobody looked at met nothing.
    failing = {
        entry.profile_id
        for result in results
        for entry in result.compliance
        if entry.status is ComplianceStatus.FAIL
    }
    unassessed = {
        entry.profile_id
        for result in results
        for entry in result.compliance
        if entry.status is ComplianceStatus.NOT_ASSESSED
    }
    evaluated = sorted({entry.profile_id for result in results for entry in result.compliance})
    # «All» with nothing evaluated (no target could be scanned) is still a requirement
    # nobody met: the standards the run asked for stay, by id, to be said «not
    # assessed» by name, never «0 required» nor "all".
    asked = [profile_id for profile_id, _name in report.requested_profiles]
    wanted = ((evaluated or asked or [ALL_PROFILES]) if ALL_PROFILES in required
              else list(required))
    unscanned = any(not result.ok for result in results)
    required_failed = [profile_id for profile_id in wanted if profile_id in failing]
    required_unassessed = [
        profile_id for profile_id in wanted
        if profile_id not in failing and (unscanned or profile_id in unassessed)
    ]
    average = report.summary.average_score
    # Every list below names at most LIST_LIMIT entries and comes with its "<list>_more":
    # "and N more", already in ``language``, or "" when nothing is left out. The counts
    # stay whole.
    unreachable = [result for result in results if not result.ok]
    incomplete = [result for result in reachable if result.incomplete]
    pending = urgent(report)
    return {
        "total": len(results),
        "reachable": len(reachable),
        "unreachable": len(unreachable),
        "unreachable_targets": [
            {"target": result.target.display_name,
             "error": _unreachable_reason(result.error or "", t)}
            for result in shown(unreachable)
        ],
        "unreachable_targets_more": more(unreachable, t),
        "average_score": None if average is None else round(average, 1),
        "worst_grade": worst,
        "grades": {grade: grades[grade] for grade in ladder if grade in grades},
        "fix_first": [
            {
                "target": result.target.display_name,
                "severity": finding.severity.value,
                "title": finding.title,
            }
            for result, finding in shown(pending)
        ],
        "fix_first_more": more(pending, t),
        "profiles": profiles,
        "required": list(required),
        # The required standards themselves (never "all"): what the card names.
        "required_profiles": shown(wanted) if required else [],
        "required_profiles_more": more(wanted, t) if required else "",
        "required_failed": shown(required_failed),
        "required_failed_more": more(required_failed, t),
        "required_unassessed": shown(required_unassessed),
        "required_unassessed_more": more(required_unassessed, t),
        # WEB: whether the active probes ran, so the page says what they left unassessed.
        "active_probes": report.active_probes,
        # What the scan could not measure, and the chains it did not validate: said on
        # the page, not only inside the report (a gap is never shown as a pass).
        "incomplete": len(incomplete),
        "incomplete_targets": [
            {
                "target": result.target.display_name,
                "missing": [describe_unmeasured(label, t) for label in result.unmeasured],
            }
            for result in shown(incomplete)
        ],
        "incomplete_targets_more": more(incomplete, t),
        "trust_not_checked": sum(
            1
            for result in reachable
            if result.certificate is not None
            and result.certificate.trust is TrustStatus.NOT_CHECKED
        ),
    }


class Job:
    """One scan: its progress while running, its report when done."""

    def __init__(self, language: str, total: int, presentation: Dict[str, Any],
                 required: List[str], ladder: Sequence[str] = (),
                 profiles: Sequence[Profile] = (), plugins: Sequence[Plugin] = (),
                 config: Optional[Path] = None):
        self.id = secrets.token_urlsafe(8)
        self.language = language
        self.total = total
        self.presentation = presentation
        self.required = required
        self.ladder = tuple(ladder)
        #: What the scan evaluated, with which plugins and policy: judging the
        #: same observations in the other language needs exactly the same.
        self.profiles = tuple(profiles)
        self.plugins = tuple(plugins)
        self.config = config
        self.started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.done = 0
        self.recent: List[Dict[str, Any]] = []
        self.status = "running"
        self.error = ""
        self.report: Optional[ScanReport] = None
        #: Set to stop the scan: by its owner (POST /api/scan/<id>/cancel) or by the
        #: job deadline. The scan then opens no new connection, so it ends promptly
        #: and what it had not measured is reported as not measured.
        self.cancel = threading.Event()
        self.cancelled = ""
        """Why the scan was stopped early: ``owner`` or ``deadline``; empty if it was not."""
        self.abandoned = False
        """Whether the scan did not stop within CANCEL_GRACE_SECONDS of being cancelled:
        its slot was given back and its thread, if it ever ends, files nothing."""
        #: Gives the job's slot back, once (set by _launch).
        self.give_back: Callable[[], bool] = lambda: False
        #: Rendered output, cached per format and language: a report is
        #: re-requested (each download, the view, a language switch) and
        #: rendering is O(targets), so the same bytes are produced once.
        self.rendered: Dict[str, bytes] = {}
        #: The report judged in another language, cached the same way.
        self._translated: Dict[str, ScanReport] = {}
        self._lock = threading.Lock()

    def tick(self, results: Optional[Sequence[TargetResult]] = None) -> None:
        """One target finished (with its results, one per address). Called from
        several scanner threads at once, so the update is locked -- an unlocked
        += drops updates."""
        with self._lock:
            self.done += 1
            for result in results or ():
                self.recent.append(_progress_entry(result))
            del self.recent[:-MAX_RECENT]

    def report_in(self, language: str) -> ScanReport:
        """The finished report, judged in ``language``.

        The scan's own language is the report as it came; the other is the
        same observations judged again in that language (nothing is
        contacted), once, then kept.
        """
        assert self.report is not None  # guarded by the callers
        if language == self.language:
            return self.report
        with self._lock:
            cached = self._translated.get(language)
            if cached is None:
                cached = rejudge(
                    self.report, self.profiles, self.plugins, language, self.config
                )
                self._translated[language] = cached
        return cached

    def as_status(self, language: Optional[str] = None) -> Dict[str, Any]:
        language = language or self.language
        with self._lock:
            payload: Dict[str, Any] = {
                "id": self.id, "status": self.status,
                "done": self.done, "total": self.total,
                "started_at": self.started_at, "lang": self.language,
                "recent": list(self.recent),
                "cancelled": self.cancelled or None,
                "abandoned": self.abandoned,
            }
        if self.status == "error":
            error = (WebError("web.err.abandoned", seconds=int(CANCEL_GRACE_SECONDS))
                     if self.abandoned else WebError("web.err.scan_failed", detail=self.error))
            payload.update(_error_payload(error, language))
        if self.report is not None:
            payload["summary"] = _summary(
                self.report_in(language), self.ladder, self.required, language
            )
        return payload


class _State:
    """What the handler needs beyond the request: jobs and configuration."""

    def __init__(
        self,
        token: str = "",
        plugins: Tuple[Plugin, ...] = (),
        block_private: bool = False,
        trust_store: Optional[TrustStore] = None,
        allow_active: bool = False,
        trust_source: str = "system",
        profiles: Optional[Dict[str, Profile]] = None,
        editions: Optional[Dict[str, Profile]] = None,
        config: Optional[Path] = None,
    ):
        self.token = token
        self.plugins = plugins
        self.block_private = block_private
        self.trust_store = trust_store
        #: Where the roots came from: "system" or "bundle" (CA_BUNDLE_VAR).
        self.trust_source = trust_source
        self.allow_active = allow_active
        self.profiles = load_profiles() if profiles is None else profiles
        self.editions = load_profile_editions() if editions is None else editions
        #: The policy file, found once at start-up the way the CLI finds it
        #: (``None``: the bundled one).
        self.config = config
        self.jobs: OrderedDict[str, Job] = OrderedDict()
        self.running = 0
        self.lock = threading.Lock()

    def reserve(self) -> None:
        """Claim one of the concurrent-scan slots, or refuse."""
        with self.lock:
            if self.running >= MAX_RUNNING_JOBS:
                raise TooBusyError("web.err.busy", n=MAX_RUNNING_JOBS)
            self.running += 1

    def release(self) -> None:
        with self.lock:
            self.running = max(0, self.running - 1)

    def add(self, job: Job) -> None:
        """File a job, forgetting the oldest FINISHED ones beyond MAX_JOBS.

        A running job is never forgotten: its owner would get "no such scan" for a
        scan still holding a slot. There are at most MAX_RUNNING_JOBS of them, far
        below MAX_JOBS, so there is always a finished one to drop.
        """
        with self.lock:
            self.jobs[job.id] = job
            finished = [key for key, held in self.jobs.items() if held.status != "running"]
            for key in finished[: max(0, len(self.jobs) - MAX_JOBS)]:
                del self.jobs[key]

    def get(self, job_id: str) -> Optional[Job]:
        with self.lock:
            return self.jobs.get(job_id)

    def remove(self, job_id: str) -> None:
        with self.lock:
            self.jobs.pop(job_id, None)


def _render_job(job: Job, output_format: str, language: Optional[str] = None) -> bytes:
    """The finished report in one format and language, rendered once and kept."""
    if output_format not in FORMATS:
        raise WebError(
            "web.err.unknown_format", name=output_format, valid=", ".join(sorted(FORMATS))
        )
    language = language or job.language
    cache_key = f"{output_format}:{language}"
    cached = job.rendered.get(cache_key)
    if cached is not None:
        return cached
    options = RenderOptions(
        summary_only=job.presentation.get("summary_only", False),
        notes=job.presentation.get("notes", False),
        include_config_snippet=not job.presentation.get("no_config_suggestions", False),
        expiry_window=job.presentation.get("expiry_window", DEFAULT_EXPIRY_WINDOW),
        surface="web",
    )
    body = render(job.report_in(language), output_format, language, options).encode("utf-8")
    job.rendered[cache_key] = body
    return body


def _render_view(job: Job, language: Optional[str] = None) -> bytes:
    """The HTML report for the inline view: the download plus its height reporter."""
    document = _render_job(job, "html", language)
    return document.replace(b"</body>", _VIEW_HEIGHT_SCRIPT.encode("utf-8") + b"</body>", 1)


# =========================================================================== #
# WEB -- reading a request                                                     #
# =========================================================================== #


def _parse_request(body: Any) -> Dict[str, Any]:
    """Validate the scan request into plain values, or raise WebError.

    The names mirror the CLI options on purpose: the page is a form over the
    same vocabulary, not a second vocabulary.
    """
    if not isinstance(body, dict):
        raise WebError("web.err.body_not_object")
    language = _pick_language(body.get("lang"))

    def _list_of_str(name: str, cap: int) -> List[str]:
        value = body.get(name, [])
        if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
            raise WebError("web.err.not_a_list", name=name)
        cleaned = [x.strip() for x in value if x.strip()]
        if len(cleaned) > cap:
            raise WebError("web.err.list_too_long", name=name, n=len(cleaned), cap=cap)
        return cleaned

    targets = _list_of_str("targets", MAX_TARGETS)
    inventory = body.get("inventory", "")
    if not isinstance(inventory, str):
        raise WebError("web.err.inventory_not_text")
    if inventory.count("\n") + 1 > MAX_TARGETS:
        raise WebError("web.err.inventory_lines", cap=MAX_TARGETS)
    if not targets and not inventory.strip():
        raise WebError("web.err.nothing_to_scan")

    def _number(name: str) -> float:
        low, high = LIMITS[name]
        value = body.get(name, DEFAULTS[name])
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise WebError("web.err.not_a_number", name=name)
        if not (low <= value <= high):
            raise WebError("web.err.out_of_range", name=name, low=low, high=high)
        return float(value)

    def _whole(name: str) -> int:
        value = body.get(name, DEFAULTS[name])
        if isinstance(value, bool) or not isinstance(value, int):
            raise WebError("web.err.not_whole", name=name)
        low, high = LIMITS[name]
        if not (low <= value <= high):
            raise WebError("web.err.out_of_range", name=name, low=low, high=high)
        return value

    family = body.get("family", "auto")
    if family not in ("auto", "4", "6"):
        raise WebError("web.err.bad_family")

    sni = body.get("sni", "")
    if not isinstance(sni, str):
        raise WebError("web.err.not_text", name="sni")
    try:
        check_sni(sni.strip() or None)
    except TargetError as exc:
        raise WebError("web.err.bad_sni", reason=Translator(language, MESSAGES).error(exc)) \
            from exc

    def _flag(name: str) -> bool:
        return bool(body.get(name, False))

    return {
        "targets": targets,
        "inventory": inventory,
        "ports": _ports(body, language),
        "sni": sni.strip() or None,
        "timeout": _number("timeout"),
        "concurrency": int(_number("concurrency")),
        "retries": int(_number("retries")),
        "family": family,
        "dns_servers": _list_of_str("dns_servers", MAX_DNS_SERVERS),
        "profiles": _list_of_str("profiles", 128),
        "require": _list_of_str("require", 128),
        "lang": language,
        "summary_only": _flag("summary_only"),
        "notes": _flag("notes"),
        "no_config_suggestions": _flag("no_config_suggestions"),
        "expiry_window": _whole("expiry_window"),
    }


def _ports(body: Dict[str, Any], language: str) -> List[int]:
    """The default port(s) for hosts that name none, as the CLI's ``-p`` (a
    single number or a comma-separated list), or raise WebError."""
    value = body.get("port", DEFAULT_PORT)
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise WebError("web.err.bad_ports", detail=value)
    try:
        ports = parse_ports(str(value))
    except TargetError as exc:
        raise WebError(
            "web.err.bad_ports", detail=Translator(language, MESSAGES).error(exc)
        ) from exc
    ports = list(dict.fromkeys(ports))
    if len(ports) > MAX_PORTS:
        raise WebError("web.err.list_too_long", name="port", n=len(ports), cap=MAX_PORTS)
    return ports


#: The longest the BLOCK_PRIVATE check before a scan may hold the request on its lookups,
#: all of them at once: a resolver that never answers must not pin the request's thread
#: (and with it a connection slot) for the system resolver's own retries per name.
PRECHECK_SECONDS = 5.0
#: Lookups of that check in flight at once, across every request. A lookup cannot be
#: cancelled, so a mute resolver leaves its threads behind until the system gives up; this
#: is what keeps them from piling up. A name that finds no free lookup before
#: PRECHECK_SECONDS is not checked here.
MAX_PRECHECK_LOOKUPS = 32
_PRECHECK_SLOTS = threading.BoundedSemaphore(MAX_PRECHECK_LOOKUPS)


def _resolve_one(
    host: str, port: int, proto: int, answers: Dict[Any, List[str]], slot: Any
) -> None:
    """One lookup of the pre-scan check, on its own thread: the addresses go into
    ``answers`` (none when the name does not resolve), and its ``slot`` is freed."""
    import socket

    try:
        infos = socket.getaddrinfo(host, port, proto=proto)
        answers[(host, port)] = [str(info[4][0]) for info in infos]
    except (OSError, UnicodeError):
        answers[(host, port)] = []
    finally:
        slot.release()


def _bounded_lookups(names: Sequence[Tuple[str, int]], proto: int) -> Dict[Any, List[str]]:
    """The addresses of each distinct ``(host, port)``, looked up in parallel within
    PRECHECK_SECONDS in all, MAX_PRECHECK_LOOKUPS at a time. A name missing from the
    answer was not resolved in time: the caller decides what that means."""
    answers: Dict[Any, List[str]] = {}
    threads = []
    deadline = time.monotonic() + PRECHECK_SECONDS
    slots = _PRECHECK_SLOTS
    for host, port in dict.fromkeys(names):
        # A slot frees as each lookup ends; with none free until the deadline, the
        # names still to look up are left unchecked.
        if not slots.acquire(timeout=max(0.0, deadline - time.monotonic())):
            break
        thread = threading.Thread(
            target=_resolve_one, args=(host, port, proto, answers, slots), daemon=True
        )
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    return dict(answers)


def _refuse_private_targets(targets: Any) -> None:
    """Refuse any target that resolves to an internal address, before scanning.

    Best effort, on by ``BLOCK_PRIVATE_VAR``: it answers at once, with a 400,
    the obvious abuse of a public scanner -- 127.0.0.1, 169.254.169.254,
    10.0.0.0/8 and the rest. Every address a name resolves to is checked, not
    just the first. The names are looked up in parallel and within PRECHECK_SECONDS:
    a name not resolved by then, or one that does not resolve, is left to the scan,
    where the same check runs again on the addresses it dials (``egress``) -- which
    also covers a name that rebinds between here and the scan, and the hosts the
    scanned server names itself.
    """
    import socket

    names = [(target.host, target.port) for target in targets]
    answers = _bounded_lookups(names, socket.IPPROTO_TCP)
    for host, port in names:
        if any(_is_private_address(address) for address in answers.get((host, port), ())):
            raise WebError("web.err.private_target", host=host)


def _refuse_private_dns(dns_servers: List[str]) -> List[str]:
    """The DNS servers of the request are other hosts this service will reach
    out to (CAA, DANE, the HTTPS record), so the private-address filter has to
    cover them too -- otherwise BLOCK_PRIVATE leaves a UDP channel straight at
    169.254.169.254 and friends.

    Every address a server's name resolves to is checked, and the servers come
    back pinned to the address checked (``ip`` or ``[ip]:port``), so the scan
    dials exactly that and a name cannot rebind to an internal address between
    this check and the query. A server that does not resolve is refused: it
    could only be resolved again, later, to something else.
    """
    import socket

    servers: List[Tuple[str, int]] = []
    for spec in dns_servers:
        try:
            servers.append(dnswire.parse_server(spec))
        except ValueError:
            raise WebError("web.err.bad_dns", host=spec) from None
    # Looked up like the targets (in parallel, within PRECHECK_SECONDS); a server not
    # resolved in time is refused like one that does not resolve.
    answers = _bounded_lookups(servers, socket.IPPROTO_UDP)
    pinned: List[str] = []
    for host, port in servers:
        addresses = answers.get((host, port), [])
        if not addresses:
            raise WebError("web.err.bad_dns", host=host)
        if any(_is_private_address(address) for address in addresses):
            raise WebError("web.err.private_dns", host=host)
        address = addresses[0]
        literal = f"[{address}]" if ":" in address else address
        pinned.append(literal if port == dnswire.DNS_PORT else f"{literal}:{port}")
    return pinned


def _resolve_profiles(
    state: _State, wanted: List[str], require: List[str]
) -> Tuple[List[Profile], List[str]]:
    """The CLI's rules, held here too: selectors must exist, require ⊆ evaluate.

    A selector is an id (the edition in force), ``id@edition`` or ``all``.
    Nothing picked evaluates nothing, exactly as the command line does without
    --profile, and the report carries the notice saying so. Returns the
    profiles to evaluate and the ids to require (``["all"]`` for all of them).
    """

    def _profiles(selectors: List[str]) -> List[Profile]:
        resolved: List[Profile] = []
        for selector in selectors:
            if selector == ALL_PROFILES:
                matches = [state.profiles[key] for key in sorted(state.profiles)]
            else:
                profile = state.profiles.get(selector) or state.editions.get(selector)
                if profile is None:
                    raise WebError("web.err.unknown_profile", id=selector)
                matches = [profile]
            resolved += [profile for profile in matches if profile not in resolved]
        return resolved

    evaluated = _profiles(wanted)
    required = _profiles(require)
    # Requiring implies evaluating, as on the command line: a gate on a
    # profile nobody measured would never fire.
    evaluated += [profile for profile in required if profile not in evaluated]
    if ALL_PROFILES in require:
        return evaluated, [ALL_PROFILES]
    return evaluated, list(dict.fromkeys(profile.id for profile in required))


def _start_scan(state: _State, request: Dict[str, Any]) -> Job:
    """Build everything the scan needs and launch it on its own thread."""
    import socket

    language = request["lang"]
    t = Translator(language, MESSAGES)
    try:
        policy = Policy.load(path=state.config, language=language)
    except PolicyError as exc:
        raise WebError("web.err.policy", detail=t.error(exc)) from exc
    # The lists it returns are the ones to scan and gate with, not just a
    # validation: a required profile joins the evaluated ones.
    evaluated, required = _resolve_profiles(state, request["profiles"], request["require"])

    files: List[Path] = []
    inventory_path = ""
    if not_text(request["inventory"]) or any(not_text(spec) for spec in request["targets"]):
        # A lone surrogate (a JSON "\\ud800") has no UTF-8 form: it can be neither staged
        # nor sent, so it is a bad target -- said, not a dropped request (R5-B-03).
        raise WebError("web.err.bad_targets", detail=t("err.target.not_text_any"))
    if request["inventory"].strip():
        # The inventory is staged to a temp file so read_target_file parses it
        # exactly as the CLI parses -f: same labels, comments and per-line rules.
        # It must outlive this scope (build_targets reads it below), so it is
        # created delete-on-nobody and unlinked by hand in the finally.
        handle, inventory_path = tempfile.mkstemp(suffix=".txt", prefix="wcc-web-")
        os.close(handle)
        try:
            Path(inventory_path).write_text(request["inventory"], encoding="utf-8")
        except OSError:
            os.unlink(inventory_path)
            raise WebError("web.err.inventory_stage") from None
        files = [Path(inventory_path)]
    try:
        targets, errors = build_targets(request["targets"], files, request["ports"], request["sni"])
    finally:
        if inventory_path:
            os.unlink(inventory_path)
    if errors:
        # The parser labels inventory errors with the temp path; the caller has
        # no business seeing it (it names the tempdir and the naming scheme).
        # Rendered in the caller's language first, then the path is replaced --
        # only when there IS a temp path: replacing "" would corrupt every one.
        rendered = [invalid_target(error, t) for error in errors]
        if inventory_path:
            rendered = [line.replace(inventory_path, "inventory") for line in rendered]
        raise WebError("web.err.bad_targets", detail=named(rendered, t, "; "))
    if not targets:
        raise WebError("web.err.no_valid_target")
    # The two target sources are capped apart; their sum must not exceed the cap.
    if len(targets) > MAX_TARGETS:
        raise WebError("web.err.too_many_targets", cap=MAX_TARGETS)
    if state.block_private:
        _refuse_private_targets(targets)
        request["dns_servers"] = _refuse_private_dns(request["dns_servers"])

    job = Job(
        language=language,
        total=len(targets),
        presentation={
            "summary_only": request["summary_only"],
            "notes": request["notes"],
            "no_config_suggestions": request["no_config_suggestions"],
            "expiry_window": request["expiry_window"],
        },
        required=required,
        ladder=policy.grade_ladder,
        profiles=evaluated,
        plugins=state.plugins,
        config=state.config,
    )
    # Claim a concurrency slot last, once the request is known good, so a
    # rejected request never consumes one. TooBusyError propagates to a 503.
    state.reserve()
    state.add(job)

    command_line = _equivalent_command(request, _deployment_flags(state))
    family = {"4": socket.AF_INET, "6": socket.AF_INET6}.get(request["family"], socket.AF_UNSPEC)

    def work() -> ScanReport:
        return scan(
            targets,
            timeout=request["timeout"],
            concurrency=request["concurrency"],
            profiles=evaluated,
            plugins=state.plugins,
            active=state.allow_active,
            trust_store=state.trust_store,
            command_line=command_line,
            language=language,
            retries=request["retries"],
            address_family=family,
            config=state.config,
            dns_servers=request["dns_servers"] or None,
            refuse_internal=state.block_private,
            on_finish=job.tick,
            cancel=job.cancel,
        )

    _launch(state, job, work)
    return job


def _deployment_flags(state: _State) -> List[str]:
    """What the deployment adds to every scan, as the CLI would say it.

    A bundle's path on the server says nothing to the reader of a report (and
    something to an attacker), so it is named by a placeholder, like a pasted
    inventory.
    """
    flags = ["--active"] if state.allow_active else []
    if state.trust_store is None:
        flags.append("--no-trust")
    elif state.trust_source == "bundle":
        flags += ["--ca-bundle", "CA_BUNDLE"]
    return flags


def _equivalent_command(request: Dict[str, Any], deployment: Sequence[str] = ()) -> str:
    """The command line that runs the same scan, for the report's «command» field.

    A reader of a report the web produced can repeat it, or fold it into a
    script, without guessing which boxes were ticked. Defaults are left out, as
    a person would; a pasted inventory becomes ``-f INVENTORY``, because its
    text lives in no file the reader has.
    """
    import shlex

    def num(value: float) -> str:
        return str(int(value)) if float(value).is_integer() else str(value)

    parts = [TOOL_SLUG, *request["targets"]]
    if request["inventory"].strip():
        parts += ["-f", "INVENTORY"]
    if request["ports"] != [DEFAULT_PORT]:
        parts += ["--port", ",".join(str(port) for port in request["ports"])]
    if request["sni"]:
        parts += ["--sni", request["sni"]]
    numbers = (
        ("timeout", "--timeout"), ("concurrency", "--concurrency"),
        ("retries", "--retries"), ("expiry_window", "--expiry-window"),
    )
    for name, flag in numbers:
        if request[name] != _CLI_DEFAULTS[name]:
            parts += [flag, num(request[name])]
    if request["family"] != "auto":
        parts.append("-" + request["family"])
    switches = (
        ("summary_only", "--summary-only"), ("notes", "--notes"),
        ("no_config_suggestions", "--no-config-suggestions"),
    )
    parts += [flag for name, flag in switches if request[name]]
    for server in request["dns_servers"]:
        parts += ["--dns-server", server]
    parts += list(deployment)
    if request["profiles"]:
        parts += ["--profile", ",".join(request["profiles"])]
    if request["require"]:
        parts += ["--require-profile", ",".join(request["require"])]
    parts += ["--lang", request["lang"]]
    return " ".join(shlex.quote(part) for part in parts)


def _meta_options(state: _State) -> Dict[str, Any]:
    """The options the form offers: each number with its default and bounds."""
    numbers = {
        name: {"default": DEFAULTS[name], "min": low, "max": high}
        for name, (low, high) in LIMITS.items()
    }
    return {
        "numbers": numbers,
        "flags": list(FLAGS),
        "family": ["auto", "4", "6"],
        "port": str(DEFAULT_PORT),
        "max_ports": MAX_PORTS,
        "max_targets": MAX_TARGETS,
        "max_dns_servers": MAX_DNS_SERVERS,
    }


def _settings(state: _State) -> List[Dict[str, Any]]:
    """WEB: what this deployment decided for every scan.

    Chain validation is on only when the store holds roots: a store that came
    out empty (no system bundle, a CA_BUNDLE that names no file or no
    certificate) still "validates", against nothing, so every chain fails --
    reported as its own state, never as on.
    """
    roots = len(state.trust_store or {})
    trust = _setting(
        "chain_validation", bool(roots), CA_BUNDLE_VAR, NO_TRUST_VAR,
        source="none" if state.trust_store is None else state.trust_source, roots=roots,
    )
    if state.trust_store is not None and not roots:
        trust["state"] = "empty"
    return [
        _setting("active_probes", state.allow_active, ALLOW_ACTIVE_VAR),
        trust,
        _setting("block_private", state.block_private, BLOCK_PRIVATE_VAR),
        _setting("token", bool(state.token), TOKEN_VAR),
    ]


# =========================================================================== #
# COMMON -- the server's settings, and why a target could not be scanned       #
# =========================================================================== #


def _setting(setting_id: str, on: bool, *env: str, **extra: Any) -> Dict[str, Any]:
    """One setting of this deployment, as the page lists it under «Server settings».

    Its id (the page names it and explains what it means for a scan), its state
    and the environment variables the administrator changes it with -- the real
    names this module reads, so the page can never point at one that does not
    exist. Shown, never offered: the form has no way to change it.
    """
    return {"id": setting_id, "state": "on" if on else "off", "env": list(env), **extra}


def _unreachable_reason(error: str, t: Translator) -> str:
    """Why a target could not be scanned, in ``t``'s language ("" when it does not say):
    the reports' own words (``reporting.labels.target_error_text``), one source for both."""
    return target_error_text(error, t) if error else ""


# =========================================================================== #
# COMMON -- running a job, the metadata, the handler                           #
# =========================================================================== #


def cancel_job(job: Job, reason: str) -> None:
    """Stop a running scan (idempotent): no new connection is opened for it. A scan that
    has not stopped CANCEL_GRACE_SECONDS later -- a thread busy on something that waits
    for no connection -- is abandoned: its slot is given back (R5-B-01)."""
    if job.status == "running" and not job.cancel.is_set():
        job.cancelled = reason
        job.cancel.set()
        watchdog = threading.Timer(CANCEL_GRACE_SECONDS, abandon_job, (job,))
        watchdog.daemon = True
        watchdog.start()


def abandon_job(job: Job) -> None:
    """Give up on a cancelled scan that did not stop: marked abandoned (an error, said),
    its slot given back. Its thread, if it ever ends, files nothing."""
    with job._lock:
        if job.status != "running":
            return
        job.abandoned = True
        job.status = "error"
        job.error = "abandoned"
    job.give_back()


def _launch(state: _State, job: Job, work: Any) -> None:
    """Run ``work()`` (the scan) on a daemon thread and file its report on the job.

    The job deadline (MAX_JOB_SECONDS) cancels a scan that runs too long, so a
    hostile or slow fleet cannot hold one of the MAX_RUNNING_JOBS slots for ever;
    the slot is given back in every outcome.
    """
    timer = threading.Timer(MAX_JOB_SECONDS, cancel_job, (job, "deadline"))
    timer.daemon = True
    held = [True]
    held_lock = threading.Lock()

    def give_back() -> bool:
        with held_lock:
            if not held[0]:
                return False
            held[0] = False
        state.release()
        return True

    job.give_back = give_back

    def _run() -> None:
        try:
            report = work()
            with job._lock:
                if not job.abandoned:
                    job.report = report
                    job.status = "done"
        except Exception as exc:  # the net under a scan that blew up
            with job._lock:
                if not job.abandoned:
                    job.status = "error"
                    job.error = str(exc) or exc.__class__.__name__
        finally:
            timer.cancel()
            give_back()

    try:
        threading.Thread(target=_run, daemon=True).start()
        timer.start()
    except BaseException as err:
        # start() can raise (thread/memory exhaustion). Without this the slot
        # reserved above would leak, and eight leaks wedge the service until a
        # restart. Give it back and drop the job, then let it become a 503.
        give_back()
        state.remove(job.id)
        raise TooBusyError("web.err.no_capacity") from err


def _meta(state: _State, language: str) -> Dict[str, Any]:
    t = Translator(language, MESSAGES)
    return {
        "tool": PRODUCT_NAME,
        "version": __version__,
        "languages": list(LANGUAGES),
        # How many entries a run-wide list names: the page caps its own lists with it.
        "list_limit": LIST_LIMIT,
        # The one "and N more" (rep.list.more), as a template with {n}: the page fills it
        # when it draws a list, in the language it is showing then.
        "and_more": t("rep.list.more"),
        "formats": [
            {"id": name, "extension": "." + EXTENSIONS[name], "description": t(f"web.fmt.{name}")}
            for name in ["console", *sorted(n for n in FORMATS if n != "console")]
        ],
        "profiles": [
            # 'all' first, and synthetic: it is a choice the form offers, not
            # a standard, and without it the only way to measure everything
            # would be ticking every box.
            {
                "id": ALL_PROFILES,
                "name": t("web.profile.all"),
                "authority": "",
                "edition": "",
                "summary": "",
            },
            *[
                {
                    "id": profile.id,
                    "name": profile.name,
                    "authority": profile.authority_in(t.language),
                    "edition": profile.edition_in(t.language),
                    "summary": profile.summary_in(t.language),
                }
                for profile in state.profiles.values()
            ],
        ],
        "options": _meta_options(state),
        "settings": _settings(state),
    }


def _make_handler(state: _State, page: bytes) -> type:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"{PRODUCT_NAME}-web/{__version__}"
        protocol_version = "HTTP/1.1"
        #: A slow client must not pin a thread forever (a slow-loris hedge; the
        #: real edge protection is a reverse proxy, documented in server.py).
        timeout = 30

        def version_string(self) -> str:
            return self.server_version  # not the Python version too; free fingerprint

        def handle_one_request(self) -> None:
            # The clock for this request starts now; _request_read stops it.
            self._mark(time.monotonic())
            super().handle_one_request()

        def _mark(self, since: Optional[float]) -> None:
            self.server.waiting(self.request, since)  # type: ignore[attr-defined]

        def _request_read(self) -> None:
            """The whole request is in: it is no longer the client's to delay."""
            self._mark(None)

        def log_message(self, format: str, *args: Any) -> None:
            pass  # a scan target in every access-log line helps nobody

        # -- plumbing --------------------------------------------------- #

        def _send(self, code: int, body: bytes, content_type: str,
                  extra: Optional[Dict[str, str]] = None, head: bool = False) -> None:
            self.send_response(code)
            # One request per connection: a client cannot queue requests behind a reply it
            # does not read (pipelining), and every reply starts a fresh connection's clock.
            self.send_header("Connection", "close")
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in {**_SECURITY_HEADERS, **(extra or {})}.items():
                self.send_header(name, value)
            # The write is the client's to delay: timed whole, not per byte (RESPONSE_DEADLINE).
            self.server.writing(self.request, time.monotonic())  # type: ignore[attr-defined]
            try:
                self.end_headers()
                if not head:
                    self.wfile.write(body)
            finally:
                self.server.writing(self.request, None)  # type: ignore[attr-defined]

        def _json(self, code: int, payload: Dict[str, Any]) -> None:
            self._send(code, json.dumps(payload).encode("utf-8"),
                       "application/json; charset=utf-8")

        def _refuse(self, error: WebError, language: str) -> None:
            self._json(error.http_status, _error_payload(error, language))

        def _language(self, params: Dict[str, str], body: Any = None) -> str:
            asked = body.get("lang") if isinstance(body, dict) else None
            return _pick_language(
                asked, params.get("lang"), _accept_language(self.headers.get("Accept-Language"))
            )

        def _authorised(self, language: str) -> bool:
            if not state.token:
                return True
            # Constant time and on bytes: a plain == leaks the token one
            # character at a time; compare_digest on str crashes on non-ASCII.
            if _token_matches(self.headers.get("X-Auth-Token", ""), state.token):
                return True
            error = WebError("web.err.unauthorised")
            error.http_status = 401
            self._refuse(error, language)
            return False

        def _path_and_query(self) -> Tuple[str, Dict[str, str]]:
            from urllib.parse import unquote

            path, _, query = self.path.partition("?")
            params = {}
            for pair in query.split("&"):
                name, _, value = pair.partition("=")
                if name:
                    params[name] = unquote(value)
            return path, params

        def _job(self, job_id: str, language: str) -> Optional[Job]:
            job = state.get(job_id)
            if job is None:
                error = WebError("web.err.no_such_scan", n=MAX_JOBS)
                error.http_status = 404
                self._refuse(error, language)
            return job

        def _not_found(self, language: str) -> None:
            error = WebError("web.err.not_found")
            error.http_status = 404
            self._refuse(error, language)

        # -- routes ----------------------------------------------------- #

        def _static(self, path: str, head: bool) -> bool:
            """The two routes outside the API: the page and the health probe."""
            if path in ("/", "/index.html"):
                self._send(200, page, "text/html; charset=utf-8", head=head)
                return True
            if path == "/healthz":
                self._send(200, b"ok\n", "text/plain; charset=utf-8", head=head)
                return True
            return False

        def do_HEAD(self) -> None:  # http.server dispatch name
            self._request_read()
            path, _params = self._path_and_query()
            if self._static(path, head=True):
                return
            self.send_response(404)
            self.send_header("Connection", "close")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # http.server dispatch name
            self._request_read()
            path, params = self._path_and_query()
            if self._static(path, head=False):
                return
            language = self._language(params)
            if not path.startswith("/api/"):
                self._not_found(language)
                return
            if not self._authorised(language):
                return
            if path == "/api/meta":
                self._json(200, _meta(state, language))
                return
            parts = path.split("/")  # '', 'api', 'scan', <id>[, 'report' | 'view']
            if len(parts) == 4 and parts[2] == "scan":
                job = self._job(parts[3], language)
                if job is not None:
                    self._json(200, job.as_status(language))
                return
            if len(parts) == 5 and parts[2] == "scan" and parts[4] in ("report", "view"):
                job = self._job(parts[3], language)
                if job is None:
                    return
                if job.report is None:
                    error = WebError("web.err.not_ready", status=job.status)
                    error.http_status = 409
                    self._refuse(error, language)
                    return
                report_language = _pick_language(params.get("lang"), job.language)
                if parts[4] == "view":
                    self._send(200, _render_view(job, report_language),
                               "text/html; charset=utf-8", _VIEW_HEADERS)
                    return
                name = params.get("format", "console")
                try:
                    body = _render_job(job, name, report_language)
                except WebError as exc:
                    self._refuse(exc, language)
                    return
                filename = f"{TOOL_SLUG}-{job.id}.{EXTENSIONS[name]}"
                self._send(200, body, _CONTENT_TYPES[name], {
                    "Content-Disposition": f'attachment; filename="{filename}"',
                })
                return
            self._not_found(language)

        def do_POST(self) -> None:  # http.server dispatch name
            path, params = self._path_and_query()
            language = self._language(params)
            parts = path.split("/")  # '', 'api', 'scan'[, <id>, 'cancel']
            if len(parts) == 5 and parts[2] == "scan" and parts[4] == "cancel":
                self._request_read()  # a cancel carries no body worth reading
                self.close_connection = True
                if not self._authorised(language):
                    return
                job = self._job(parts[3], language)
                if job is not None:
                    cancel_job(job, "owner")
                    self._json(202, {"id": job.id, "status": job.status})
                return
            if path != "/api/scan":
                self._not_found(language)
                return
            if not self._authorised(language):
                # The body was not read: on a keep-alive socket the next request
                # would be parsed starting mid-body. Close instead of desyncing.
                self.close_connection = True
                return
            try:
                length = _body_length(self.headers.get("Content-Length"))
            except WebError as exc:
                self.close_connection = True  # body unread; same desync hazard
                self._refuse(exc, language)
                return
            if length > MAX_BODY_BYTES:
                # Do not read the oversized body: reject and drop the connection
                # rather than allocate it or leave it half-read for the next
                # request on a keep-alive socket to trip over.
                self.close_connection = True
                error = WebError("web.err.body_too_large", cap=MAX_BODY_BYTES)
                error.http_status = 413
                self._refuse(error, language)
                return
            raw = self.rfile.read(length) if length else b""
            self._request_read()
            try:
                body = json.loads(raw.decode("utf-8") or "null")
            except (ValueError, RecursionError) as exc:
                # ValueError covers JSONDecodeError and UnicodeDecodeError;
                # RecursionError is deeply nested JSON, well under the size cap.
                detail = str(exc) or exc.__class__.__name__
                self._refuse(WebError("web.err.bad_json", detail=detail), language)
                return
            language = self._language(params, body)
            try:
                job = _start_scan(state, _parse_request(body))
            except WebError as exc:
                self._refuse(exc, language)
                return
            self._json(202, {"id": job.id})

    return Handler


class _BoundedServer(ThreadingHTTPServer):
    """A ThreadingHTTPServer that will not spawn more than MAX_CONNECTIONS
    handler threads at once, and that a few idle sockets cannot shut down.

    ``http.server`` starts a thread per connection, before any auth runs, so
    without a cap a flood of open sockets exhausts threads and file descriptors
    anonymously -- the one dimension the token cannot guard. But a cap alone is an
    off switch: 64 sockets that trickle a byte every few seconds would hold every
    slot, and every other connection (``/healthz`` and the orchestrator's probes
    included) would be closed on arrival. So:

    * every request must be read whole -- request line, headers and body -- within
      REQUEST_DEADLINE seconds of its first byte being awaited, however slowly the
      client sends it; a reaper closes the connections that are late;
    * every response is written whole within RESPONSE_DEADLINE seconds, and the
      connection closes after it (no keep-alive, no pipelining): a client that asks
      and does not read cannot hold a slot by taking a byte now and then;
    * at the cap, a new connection takes the slot of the connection that has been
      waiting longest for its request (slow), or whose response write has been
      blocked for WRITE_EVICTABLE seconds, never of one whose request is being worked
      on.

    The reverse proxy remains the real edge; this is the in-process floor.
    """

    daemon_threads = True
    state: _State

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        #: Each open connection -> when it started waiting for its current request
        #: (``None`` while that request is being answered).
        self._waiting: Dict[Any, Optional[float]] = {}
        #: Each connection whose response is being written -> when the write started.
        self._writing: Dict[Any, float] = {}
        self._waiting_lock = threading.Lock()
        self._stop = threading.Event()
        threading.Thread(target=self._reap, daemon=True).start()

    def waiting(self, request: Any, since: Optional[float]) -> None:
        """Note that ``request`` awaits a request (``since``) or is being answered.

        A connection that has waited since it was accepted keeps that moment: its handler
        thread marking "waiting" when it starts would reorder the connections by thread
        scheduling, and the oldest would no longer be the one evicted first (the accept
        order, in the serving thread, is the only one that is not a race)."""
        with self._waiting_lock:
            if request in self._waiting and (since is None or self._waiting[request] is None):
                self._waiting[request] = since

    def writing(self, request: Any, since: Optional[float]) -> None:
        """Note that ``request``'s response is being written (``since``) or is done."""
        with self._waiting_lock:
            if since is None:
                self._writing.pop(request, None)
            elif request in self._waiting:
                self._writing[request] = since

    def _close_late(self, now: float) -> None:
        with self._waiting_lock:
            late = [
                request for request, since in self._waiting.items()
                if since is not None and now - since > REQUEST_DEADLINE
            ] + [
                request for request, since in self._writing.items()
                if now - since > RESPONSE_DEADLINE
            ]
        for request in late:
            self._drop(request)

    def _reap(self) -> None:
        while not self._stop.wait(REAPER_INTERVAL):
            self._close_late(time.monotonic())

    @staticmethod
    def _drop(request: Any) -> None:
        with contextlib.suppress(OSError):
            request.shutdown(socket.SHUT_RDWR)  # the handler's read returns, it exits

    def _evict_oldest_waiting(self) -> bool:
        now = time.monotonic()
        with self._waiting_lock:
            candidates = [
                (since, id(request), request)
                for request, since in self._waiting.items() if since is not None
            ] + [
                (since, id(request), request)
                for request, since in self._writing.items() if now - since > WRITE_EVICTABLE
            ]
        if not candidates:
            return False
        self._drop(min(candidates)[2])
        return True

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False) and not (
            self._evict_oldest_waiting() and self._slots.acquire(timeout=EVICTION_WAIT)
        ):
            self.close_request(request)  # every slot is answering a request: drop it
            return
        with self._waiting_lock:
            self._waiting[request] = time.monotonic()
        super().process_request(request, client_address)

    def shutdown_request(self, request: Any) -> None:
        # Runs in the handler thread's finally, once per accepted connection --
        # exactly the ones that acquired a slot, so releases balance acquires.
        try:
            super().shutdown_request(request)
        finally:
            with self._waiting_lock:
                self._waiting.pop(request, None)
                self._writing.pop(request, None)
            self._slots.release()

    def server_close(self) -> None:
        self._stop.set()
        super().server_close()

    def handle_error(self, request: Any, client_address: Any) -> None:
        # A connection the reaper closed, or a client that went away, is routine;
        # anything else is a bug and is reported as before.
        if isinstance(sys.exc_info()[1], OSError):
            return
        super().handle_error(request, client_address)


def _trust_store_from_env() -> Optional[TrustStore]:
    """The store chains validate against: the system store by default, a named
    PEM bundle if given, or nothing when trust is switched off."""
    if _is_truthy(os.environ.get(NO_TRUST_VAR, "")):
        return None
    bundle = os.environ.get(CA_BUNDLE_VAR, "").strip()
    return load_trust_store(bundle or None, strict=bool(bundle))


def create_server(host: str, port: int) -> ThreadingHTTPServer:
    """Build the configured server (not yet serving); tests drive it directly."""
    token = os.environ.get(TOKEN_VAR, "")
    plugin_dirs = [Path(part) for part in os.environ.get(PLUGIN_VAR, "").split(os.pathsep) if part]
    plugins, problems = load_plugins(plugin_dirs or None)
    for problem in problems:
        print(f"warning: plugin not loaded: {problem}")  # str(): the English sentence
    trust_store = _trust_store_from_env()
    if trust_store is not None and not trust_store:
        # Validating against nothing fails every chain: say so where the
        # operator looks first, as the page says it to whoever scans.
        print("warning: the CA store has no certificate; no chain will be trusted")
    state = _State(
        token=token,
        plugins=tuple(plugins),
        block_private=_is_truthy(os.environ.get(BLOCK_PRIVATE_VAR, "")),
        trust_store=trust_store,
        trust_source="bundle" if os.environ.get(CA_BUNDLE_VAR, "").strip() else "system",
        allow_active=_is_truthy(os.environ.get(ALLOW_ACTIVE_VAR, "")),
        config=find_policy_path(),
    )
    # Read once: the page is part of the release, and a probe or a reload must
    # not cost a disk read each time.
    server = _BoundedServer((host, port), _make_handler(state, _PAGE.read_bytes()))
    server.state = state  # the job store, for whoever holds the server (the tests)
    return server


def _is_truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m web_crypto_checker.web",
        description=f"Web front end for {PRODUCT_NAME} (same scan, same reports).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="bind address (default: %(default)s; 0.0.0.0 in a container)",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_WEB_PORT,
                        help="listen port (default: %(default)s)")
    args = parser.parse_args(argv)

    # Open by default: with no token anyone who can reach the port uses it, on
    # any interface -- that is the frictionless local deployment. Setting a token
    # is the switch that closes it; the internet-exposure guidance lives in the
    # docs, not in a startup nag.
    guard = "token required" if os.environ.get(TOKEN_VAR) else "OPEN - no token"
    try:
        server = create_server(args.host, args.port)
    except TrustStoreError as exc:
        # A named bundle that cannot be used: the service does not start on a store it
        # was not given.
        print(f"error: {CA_BUNDLE_VAR}: {exc}", file=sys.stderr)
        return 2
    print(f"{PRODUCT_NAME} web {__version__} on http://{args.host}:{args.port}/  [{guard}]")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
