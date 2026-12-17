"""Detections that need code rather than a data rule.

Most checks are matched declaratively from the policy file. What that cannot
express is a check that has to *compute* something -- factor a modulus, correlate
two observations, decide from arithmetic. This is for those. A plugin is one
file:

    ID = "EXAMPLE-1"
    NAME = "Something a rule cannot express"
    SEVERITY = "high"
    DESCRIPTION = "What is wrong, and why it matters."
    REMEDIATION = "What to do about it."

    def check(server):
        if server.offers_cipher("TLS_RSA_WITH_RC4_128_SHA"):
            return Detected(evidence=["RC4"])
        return None

Two properties matter more than the convenience. *A plugin cannot change the
grade:* it is handed a :class:`ServerView` of what was observed -- never the
score -- and its result becomes a report item, added after the grade is already
computed. *A broken plugin cannot break the scan:* anything it raises is caught
and reported as a finding that names it. Loading code is loading code, so plugin
directories are explicit, never the working directory, and one writable by
others is refused rather than trusted.
"""

from __future__ import annotations

import importlib.util
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, cast

from ..i18n import DEFAULT_LANGUAGE, TranslatableError, Translator
from ..messages import MESSAGES
from ..models import CaaRecord, CertificateInfo, ClassAssessment, Severity, TargetResult
from ..tls.constants import cipher_suite_tags

__all__ = [
    "Detected",
    "FleetView",
    "ForTarget",
    "Plugin",
    "PluginError",
    "ScannedServer",
    "ServerView",
    "Undetermined",
    "builtin_directory",
    "default_plugin_directories",
    "english",
    "load_plugins",
]

KINDS = ("vulnerability", "check", "fleet")


class PluginError(TranslatableError):
    """A plugin could not be loaded, said by catalogue key and data (norm 59): whoever
    prints the warning says it in the reader's language with :meth:`Translator.error`;
    ``str()`` is the English sentence, for a log or a library caller."""

    def __init__(self, key: str, **fields: Any) -> None:
        super().__init__(key, key, **fields)
        self.args = (english().error(self),)


def english() -> Translator:
    """The translator a view carries when the scan named no language: English, so
    a plugin built or tested outside a scan reads exactly as its literals say."""
    return Translator(DEFAULT_LANGUAGE, MESSAGES)


@dataclass
class Detected:
    """Something a plugin found, with the evidence that showed it."""

    evidence: List[str] = field(default_factory=list)
    severity: Optional[str] = None
    note: str = ""


@dataclass
class Undetermined:
    """The plugin could not decide, and says what would settle it."""

    needs: List[str] = field(default_factory=list)


@dataclass
class ServerView:
    """What was observed, and nothing that was concluded.

    A plugin can see the protocols and suites a server offered and the
    certificate it presented; it cannot see the score, the grade or the verdict,
    because they are not here. That boundary is the point.
    """

    supported_protocols: List[str] = field(default_factory=list)
    offered_ciphers: List[str] = field(default_factory=list)
    key_exchange_groups: List[str] = field(default_factory=list)
    signature_algorithms: List[str] = field(default_factory=list)
    leaf: Optional[CertificateInfo] = None
    caa_records: List[CaaRecord] = field(default_factory=list)
    assessments: List[ClassAssessment] = field(default_factory=list)
    t: Translator = field(default_factory=english, repr=False, compare=False)
    """The report's translator, so a plugin's evidence reads in the report's language
    (``server.t("plg.<id>.<key>", ...)``); a key the catalogue lacks comes back as
    the key, never a crash, so a third-party plugin may ignore it entirely."""

    @classmethod
    def from_result(cls, result: TargetResult, t: Optional[Translator] = None) -> ServerView:
        return cls(
            supported_protocols=[p.id for p in result.protocols if p.supported],
            offered_ciphers=[suite.name for suite in result.cipher_suites],
            key_exchange_groups=[group.name for group in result.groups],
            signature_algorithms=list(result.signature_algorithms),
            leaf=result.certificate.leaf if result.certificate is not None else None,
            caa_records=list(result.caa.records) if result.caa is not None else [],
            assessments=list(result.assessments),
            t=t if t is not None else english(),
        )

    def supports(self, protocol_id: str) -> bool:
        return protocol_id in self.supported_protocols

    def offers_cipher(self, name: str) -> bool:
        return name in self.offered_ciphers

    def cipher_tags(self, name: str) -> List[str]:
        return cipher_suite_tags(name)

    def certificate(self) -> Optional[CertificateInfo]:
        return self.leaf

    def assessment(self, key: str) -> Optional[ClassAssessment]:
        for assessment in self.assessments:
            if assessment.key == key:
                return assessment
        return None


@dataclass
class ForTarget:
    """A fleet finding, and which server it is about.

    A fleet check sees every server, so it has to say who each result belongs
    to. ``target`` is the address as the report prints it (``str(target)``);
    anything naming a server the scan did not produce is dropped, not invented.
    """

    target: str
    finding: Any


@dataclass
class ScannedServer:
    """One server in a fleet view: what it is called, and what was seen."""

    target: str
    """The address as the report prints it."""
    label: str = ""
    view: ServerView = field(default_factory=ServerView)
    """Always present, even for a target that could not be reached.

    An unreachable server has an empty view rather than no view, so a fleet
    check that walks the scan sees every target it was asked about. The
    alternative -- dropping the failures -- makes "do all my servers present the
    same certificate" answer from whichever ones happened to be up.
    """


@dataclass
class FleetView:
    """Every server in the scan, for a check that needs more than one.

    Holds the same observations as a :class:`ServerView`, one per server, and
    the same boundary applies: no score, no grade, no verdict. A fleet check can
    see that two servers present the same certificate; it cannot see, or change,
    what either of them was graded.
    """

    servers: List[ScannedServer] = field(default_factory=list)
    policy: Any = None
    t: Translator = field(default_factory=english, repr=False, compare=False)
    """The report's translator, as on :class:`ServerView`."""

    def __iter__(self) -> Iterator[ScannedServer]:
        return iter(self.servers)

    def __len__(self) -> int:
        return len(self.servers)

    def with_certificates(self) -> List[ScannedServer]:
        """The servers that actually presented a leaf certificate."""
        return [server for server in self.servers if server.view.leaf is not None]


@dataclass
class Plugin:
    """One loaded detection."""

    id: str
    name: str
    severity: Severity
    description: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    kind: str = "vulnerability"
    source: str = ""
    check: Optional[Callable[[ServerView], Any]] = None


def builtin_directory() -> Path:
    return Path(__file__).resolve().parent / "builtin"


def default_plugin_directories() -> List[Path]:
    """Where plugins are looked for. Deliberately not the working directory."""
    directories = [builtin_directory()]
    configured = os.environ.get("WCC_PLUGIN_DIR")
    if configured:
        directories += [Path(part) for part in configured.split(os.pathsep) if part]
    home = Path(os.path.expanduser("~"))
    directories.append(home / ".config" / "webcryptochecker" / "plugins")
    return directories


def _unsafe(path: Path) -> Optional[PluginError]:
    """Why loading code from ``path`` would let someone else run code as whoever runs the
    scan, or ``None``. Not only ``path``: every directory above its real location too,
    since whoever can write any of them can put another file in its place. Each must
    belong to the user running the scan or to root and be writable by nobody else; the
    one exception is a directory above, owned by root, with the sticky bit (``/tmp``),
    where nobody can rename or replace what they do not own."""
    uid = os.getuid()
    try:
        real = path.resolve(strict=True)
        chain = [(entry, entry.stat()) for entry in (real, *real.parents)]
    except OSError as exc:
        return PluginError("err.plugin.cannot_check", path=path, reason=exc)
    for entry, info in chain:
        if info.st_uid not in (uid, 0):
            return PluginError("err.plugin.other_owner", path=path, entry=entry,
                               uid=info.st_uid)
        writable = info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        sticky = entry != real and info.st_mode & stat.S_ISVTX and info.st_uid == 0
        if writable and not sticky:
            return PluginError("err.plugin.writable", path=path, entry=entry)
    return None


def load_plugins(
    directories: Optional[List[Path]] = None,
    include_builtin: bool = True,
) -> tuple:
    """Load every plugin found, returning ``(plugins, problems)``: each problem a
    :class:`PluginError`, to be said in the reader's language. Never raises."""
    search: List[Path] = []
    if directories is None:
        search = list(default_plugin_directories())
    else:
        if include_builtin:
            search.append(builtin_directory())
        search += [Path(directory) for directory in directories]

    plugins: List[Plugin] = []
    problems: List[PluginError] = []
    seen: Dict[str, str] = {}
    builtin = builtin_directory()

    for directory in search:
        if not directory.is_dir():
            continue
        external = directory.resolve() != builtin.resolve()
        if external:
            refusal = _unsafe(directory)
            if refusal is not None:
                problems.append(refusal)
                continue
        for path in sorted(directory.glob("*.py")):
            if path.name.startswith("_"):
                continue
            if external:
                refusal = _unsafe(path)
                if refusal is not None:
                    problems.append(refusal)
                    continue
            try:
                plugin = _load_one(path)
            except PluginError as exc:
                problems.append(exc)
                continue
            previous = seen.get(plugin.id)
            if previous is not None:
                problems.append(PluginError("err.plugin.duplicate_id", path=path, id=plugin.id,
                                            previous=previous))
                continue
            seen[plugin.id] = str(path)
            plugins.append(plugin)
    return plugins, problems


def _load_one(path: Path) -> Plugin:
    if not path.is_file():
        raise PluginError("err.plugin.not_a_file", path=path)
    module_name = f"_wcc_plugin_{path.stem}_{abs(hash(str(path))) & 0xFFFFFF:x}"
    # A '.py' path that exists always yields a spec with a source loader, so
    # there is no None case to guard once the path is known to be a file.
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(cast(Any, spec))
    try:
        cast(Any, cast(Any, spec).loader).exec_module(module)
        return _declared(module, path)
    except PluginError:
        raise
    except (Exception, SystemExit) as exc:  # any failure is the plugin's, not ours
        # Even a sys.exit() at import, or a name whose value cannot be read: a plugin
        # cannot end the scan. Python's own words go in parentheses (norm 59).
        raise PluginError("err.plugin.import", path=path,
                          detail=str(exc) or type(exc).__name__) from exc


def _listed(value: Any) -> List[Any]:
    """REFERENCES as a list whatever the plugin wrote (R21-07), as every tool of the
    family reads it: a list, tuple or set as it is, without the None in it (never
    written as «None»); nothing (absent, None, empty text) as nothing; a single value
    alone in one -- never a text iterated letter by letter."""
    if isinstance(value, (list, tuple, set, frozenset)):
        return [item for item in value if item is not None]
    if value is None or (isinstance(value, str) and not value):
        return []
    return [value]


def _declared(module: Any, path: Path) -> Plugin:
    """The plugin ``module`` declares, or :class:`PluginError` saying what it lacks."""
    missing = [
        field_name
        for field_name in ("ID", "NAME", "SEVERITY", "DESCRIPTION")
        if not getattr(module, field_name, None)
    ]
    if missing:
        raise PluginError("err.plugin.missing_one" if len(missing) == 1
                          else "err.plugin.missing_many", path=path, fields=", ".join(missing))

    check = getattr(module, "check", None)
    if not callable(check):
        raise PluginError("err.plugin.no_check", path=path)

    try:
        severity = Severity(str(module.SEVERITY).lower())
    except ValueError:
        raise PluginError("err.plugin.severity", path=path, value=repr(module.SEVERITY),
                          valid=", ".join(level.value for level in Severity)) from None

    kind = str(getattr(module, "KIND", "vulnerability")).lower()
    if kind not in KINDS:
        raise PluginError("err.plugin.kind", path=path, value=repr(kind),
                          valid=", ".join(KINDS))

    references = _listed(getattr(module, "REFERENCES", None))

    return Plugin(
        id=str(module.ID),
        name=str(module.NAME),
        severity=severity,
        description=str(module.DESCRIPTION),
        remediation=str(getattr(module, "REMEDIATION", "")),
        references=[str(item) for item in references],
        kind=kind,
        source=str(path),
        check=check,
    )
