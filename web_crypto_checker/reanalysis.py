"""Judging a saved report again with today's policy, without touching the network.

When a CVE lands or a rule changes, the question is whether the estate still
passes -- and the only way to answer it has been to scan again, which needs
access, permission and a window. But a JSON report does not only record the
verdicts: it records **what was seen on the wire**, which is the raw material the
verdicts were made from. So the verdicts can be made again, from the file, with
today's policy and today's profiles, and nothing has to be dialled.

Two rules hold this honest, and they are the reason the module exists rather
than being three lines in the command line:

1. A reanalysed report can never be mistaken for a fresh one. Every report it
   produces carries :class:`~web_crypto_checker.models.ReanalysedFrom` -- the
   file it came from and **when the original scan ran** -- and every human
   format leads with it. An audit dated today over evidence from six months ago,
   with nothing saying so, is a lie in the shape of a report.
2. What cannot be recalculated is declared, never omitted. An observation the
   saved report does not carry -- a probe that was not run then, a field the
   schema of the day did not record -- silences the judgements that read it, and
   each one is listed as NOT reassessed instead of quietly counting as clean. A
   reanalysis that comes out better than the server because of what it kept
   quiet would be worse than having no reanalysis at all.
"""

from __future__ import annotations

import dataclasses
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import PRODUCT_NAME, __version__
from .compliance import Profile, profile_label
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import (
    NotReassessed,
    ReanalysedFrom,
    ReanalysisSource,
    ScanReport,
    TargetResult,
    from_jsonable,
    to_jsonable,
)
from .plugins import Plugin
from .policy import Policy
from .reporting.labels import sentence_start
from .reporting.lists import named
from .saved_report import (
    OBSERVED_FIELDS,
    RESULT_HINTS,
    SUPPORTED_SCHEMA_VERSIONS,
    CompareError,
    as_recorded,
    read_report,
)
from .scanner import ACTIVE_PROBE_VULNERABILITIES, active_match, judge
from .vulnerabilities import VulnerabilityMatch

__all__ = [
    "ACTIVE_ONLY_VULNERABILITIES",
    "OBSERVED_FIELDS",
    "SUPPORTED_SCHEMA_VERSIONS",
    "ReanalysisError",
    "reanalyse",
    "rejudge",
]

#: The observations whose absence silences a judgement, in the order they are
#: declared. A saved result that does not carry the key was written by a scan
#: that never recorded it, so the judgements reading it are declared unevaluated
#: instead of passing for clean. The value is the message key naming what the
#: observation is, so the declaration reads as prose and not as a field name.
_JUDGED_OBSERVATIONS: Tuple[Tuple[str, str], ...] = (
    ("protocols", "rea.obs.protocols"),
    ("cipher_suites", "rea.obs.cipher_suites"),
    ("groups", "rea.obs.groups"),
    ("signature_algorithms", "rea.obs.signature_algorithms"),
    ("certificate", "rea.obs.certificate"),
    ("alternate_certificate", "rea.obs.alternate_certificate"),
    ("features", "rea.obs.features"),
    ("compression", "rea.obs.compression"),
    ("http", "rea.obs.http"),
    ("http2", "rea.obs.http2"),
    ("websocket", "rea.obs.websocket"),
    ("sse", "rea.obs.sse"),
    ("caa", "rea.obs.caa"),
    ("dane", "rea.obs.dane"),
    ("https_record", "rea.obs.https_record"),
    ("sslv2_export_ciphers", "rea.obs.sslv2_export_ciphers"),
)

#: Observations a report of an earlier schema carries the parent of but not the field:
#: ``(parent, field, label)``. A 1.2 report has an HTTP layer but no Content-Encoding, and
#: features but no DHE-reuse comparison, so BREACH and Raccoon cannot be judged from it --
#: said, rather than read as "not compressed" and "not reused".
_JUDGED_SUBFIELDS: Tuple[Tuple[str, str, str], ...] = (
    ("http", "content_encoding", "rea.obs.http_compression"),
    ("features", "dhe_key_reused", "rea.obs.dhe_key_reuse"),
)

#: The vulnerabilities that ONLY an active probe can establish: they are answered
#: by a crafted handshake against the server, never by looking at what it offers.
#: A reanalysis cannot run them, so it carries forward what the original probe
#: found and says it did -- and, when the original never probed, says that the
#: silence means nothing. Taken from the probe's own table rather than repeated
#: here, so the two can never come to disagree about what only a probe can answer.
ACTIVE_ONLY_VULNERABILITIES: Tuple[str, ...] = tuple(ACTIVE_PROBE_VULNERABILITIES)


#: How the active-probe gap is worded, by how many verdicts were carried forward:
#: none at all, one, or -- the default below -- several. A lookup rather than a
#: chain of conditions, and three messages rather than one with "match(es)":
#: singular and plural are different sentences in both languages.
_ACTIVE_GAP_KEYS: Dict[int, str] = {
    0: "rea.gap.active_absent",
    1: "rea.gap.active_carried_one",
}


class ReanalysisError(Exception):
    """A saved report could not be judged again, and why."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class _CarryForward:
    """The active-probe results a saved report already holds, put back after the
    policy has been applied.

    It is the reanalysis's stand-in for the probe itself: :func:`judge` calls it
    where a scan would send crafted handshakes, and it answers with what the
    original scan measured instead of with silence. Results are matched by
    identity, so two endpoints of the same host cannot be confused for each other.
    """

    def __init__(self) -> None:
        self._known: List[Tuple[TargetResult, List[VulnerabilityMatch]]] = []
        self.carried = 0

    def remember(self, result: TargetResult, matches: List[VulnerabilityMatch]) -> None:
        self._known.append((result, matches))
        self.carried += len(matches)

    def __call__(self, result: TargetResult) -> None:
        for known, matches in self._known:
            if known is result:
                result.vulnerabilities.extend(matches)


def _result_from(data: Dict[str, Any], where: str) -> TargetResult:
    """One saved result -- checked whole already -- rebuilt from its observations alone;
    ``where`` is its path in the document."""
    data = as_recorded(data)
    return TargetResult(
        **{
            name: from_jsonable(RESULT_HINTS[name], data[name], f"{where}.{name}")
            for name in OBSERVED_FIELDS
            if name in data
        }
    )


def _carried_matches(data: Dict[str, Any], t: Translator) -> List[VulnerabilityMatch]:
    """The active-probe verdicts the saved result records, carried forward.

    What travels is the verdict and its evidence -- the identifier the probe
    established and what the handshake showed. The prose does not: the saved
    report was written in whatever language that scan ran in, and reprinting its
    English inside a Spanish audit would be a leak. So the wording, the severity
    and the references are rebuilt from today's catalogue, exactly as they would
    be for a probe run right now.
    """
    return [
        active_match(entry["id"], list(entry.get("evidence") or []), t)
        for entry in data.get("vulnerabilities") or []
        if entry["id"] in ACTIVE_ONLY_VULNERABILITIES
    ]


def _read(
    path: Path, t: Translator
) -> Tuple[ReanalysisSource, List[TargetResult], _CarryForward, Dict[str, List[str]],
           Dict[str, Any]]:
    """One saved report: its provenance, its rebuilt results, its carried-forward
    active verdicts, the observations it does not carry (per endpoint), and what it says
    of the whole run (``active_probes``, ``trust_validation``: R5-C-04)."""
    try:
        document = read_report(path, "reanalyse")
    except CompareError as exc:
        raise ReanalysisError(t.error(exc)) from exc
    schema_version = document["schema_version"]
    report = document["report"]

    results: List[TargetResult] = []
    carry = _CarryForward()
    absent: Dict[str, List[str]] = {}
    profile_names: Dict[str, str] = {}
    for index, data in enumerate(report["results"]):
        result = _result_from(data, f"report.results[{index}]")
        results.append(result)
        for entry in data.get("compliance") or []:
            absent.setdefault(_PROFILES_KEY, []).append(entry["profile_id"])
            # Named only when the report names it.
            profile_names.update(
                [(entry["profile_id"], entry["name"])] if entry.get("name") else [])
        carry.remember(result, _carried_matches(data, t))
        if not result.ok:
            # Nothing was judged about an endpoint that never answered, so nothing
            # about it is missing either.
            continue
        for field_name, _label_key in _JUDGED_OBSERVATIONS:
            if field_name not in data:
                absent.setdefault(field_name, []).append(str(result.target))
        for parent, child, _label_key in _JUDGED_SUBFIELDS:
            holder = data.get(parent)
            if isinstance(holder, dict) and child not in holder:
                absent.setdefault(f"{parent}.{child}", []).append(str(result.target))
        if _rsa_without_exponent(data):
            # Saved before the exponent was recorded (schema 1.4 or older): CERT-RSA-EXPONENT
            # cannot be judged, so it is said, and the certificate is not measured in full --
            # the grade cannot rest on it (R8-W-02).
            absent.setdefault(_RSA_EXPONENT, []).append(str(result.target))
            result.unmeasured = list(dict.fromkeys([*result.unmeasured, _RSA_EXPONENT_LABEL]))
            result.incomplete = True

    flags = {"active_probes": report.get("active_probes"),
             "trust_validation": report.get("trust_validation"),
             "profile_names": profile_names}
    source = ReanalysisSource(
        source=str(path),
        scanned_at=str(report.get("started_at") or ""),
        tool=str(report.get("tool") or ""),
        version=str(report.get("version") or ""),
        schema_version=schema_version,
        command_line=str(report.get("command_line") or ""),
        endpoints=len(results),
    )
    return source, results, carry, absent, flags


#: The gap, and the unmeasured label, of a saved RSA certificate without its exponent.
_RSA_EXPONENT = "certificate.rsa_exponent"
_RSA_EXPONENT_LABEL = "certificate:rsa_exponent"


def _rsa_without_exponent(data: Dict[str, Any]) -> bool:
    """Whether a saved result holds an RSA certificate whose exponent was not recorded."""
    for chain in (data.get("certificate"), data.get("alternate_certificate")):
        certificates = chain.get("certificates") if isinstance(chain, dict) else None
        for certificate in certificates if isinstance(certificates, list) else []:
            if (isinstance(certificate, dict) and certificate.get("key_type") == "RSA"
                    and "rsa_exponent" not in certificate):
                return True
    return False


def _least_favourable(values: List[Any], order: Sequence[Any]) -> Any:
    """Of what the sources say about a whole run (whether the active probes ran, how the
    chains were validated), the one that claims least: the first of ``order`` any of them
    says; ``None`` -- does not say -- when one does not say and none says worse."""
    return next((value for value in order if value in values), None)


#: Where :func:`_read` notes the profiles the source evaluated (not an observation:
#: the key cannot collide with a field name).
_PROFILES_KEY = "<profiles>"


def _declare(
    absent: Dict[str, List[str]],
    carried: int,
    t: Translator,
    evaluated: Sequence[str] = (),
    names: Optional[Dict[str, str]] = None,
) -> List[NotReassessed]:
    """Everything today's policy would have judged and the evidence cannot support,
    and the conformance profiles the source evaluated that this reanalysis does not --
    by their official names (``names``, as the sources carry them), the first
    :data:`~.reporting.lists.LIST_LIMIT` of them and the rest counted."""
    gaps = [
        NotReassessed(
            id="active-probes",
            detail=sentence_start(
                t(_ACTIVE_GAP_KEYS.get(carried, "rea.gap.active_carried_many"), count=carried)
            ),
        )
    ]
    dropped = sorted(set(absent.get(_PROFILES_KEY, [])) - set(evaluated))
    if dropped:
        gaps.append(
            NotReassessed(
                id="compliance",
                detail=sentence_start(t(
                    "rea.gap.compliance",
                    profiles=named(
                        [profile_label(profile_id, (names or {}).get(profile_id))
                         for profile_id in dropped],
                        t,
                    ),
                )),
            )
        )
    judged = list(_JUDGED_OBSERVATIONS) + [
        (f"{parent}.{child}", label_key) for parent, child, label_key in _JUDGED_SUBFIELDS
    ] + [(_RSA_EXPONENT, "rea.obs.rsa_exponent")]
    for field_name, label_key in judged:
        targets = absent.get(field_name)
        if targets is None:
            continue
        gaps.append(
            NotReassessed(
                id=field_name,
                detail=sentence_start(t("rea.gap.absent", observation=t(label_key))),
                targets=sorted(set(targets)),
            )
        )
    return gaps


def reanalyse(
    paths: Sequence[Path],
    profiles: Sequence[Profile] = (),
    plugins: Sequence[Plugin] = (),
    language: str = DEFAULT_LANGUAGE,
    config: Optional[Path] = None,
    command_line: str = "",
) -> ScanReport:
    """Judge every saved report in ``paths`` again, and return one report.

    The observations are read from the files and handed to the very function a
    scan hands its own to, so the policy is applied by the same code down to the
    letter. Several files become one report, the way several targets do: the
    estate is the unit, not the file.
    """
    t = Translator(language, MESSAGES)
    policy = Policy.load(path=config, language=language)
    started_at = _now_iso()
    started = time.monotonic()

    sources: List[ReanalysisSource] = []
    results: List[TargetResult] = []
    carries: List[_CarryForward] = []
    absent: Dict[str, List[str]] = {}
    run_flags: List[Dict[str, Any]] = []
    for path in paths:
        source, rebuilt, carry, missing, flags = _read(path, t)
        run_flags.append(flags)
        sources.append(source)
        results.extend(rebuilt)
        carries.append(carry)
        for field_name, targets in missing.items():
            absent.setdefault(field_name, []).extend(targets)

    def carry_forward(result: TargetResult) -> None:
        for carry in carries:
            carry(result)

    summary = judge(
        results,
        policy,
        profiles=profiles,
        plugins=plugins,
        translator=t,
        language=language,
        probe=carry_forward,
    )
    return ScanReport(
        tool=PRODUCT_NAME,
        version=__version__,
        started_at=started_at,
        finished_at=_now_iso(),
        duration_ms=int((time.monotonic() - started) * 1000),
        policy=policy.report_metadata(),
        command_line=command_line,
        # What the saved scans did not check stays said (R5-C-04): the active probes not
        # sent, the chains not validated -- the least any source claims.
        active_probes=_least_favourable(
            [flags["active_probes"] for flags in run_flags], (False, None, True)),
        trust_validation=_least_favourable(
            [flags["trust_validation"] for flags in run_flags],
            ("off", "empty", None, "bundle", "system")),
        results=results,
        summary=summary,
        reanalysed_from=ReanalysedFrom(
            sources=sources,
            not_reassessed=_declare(
                absent,
                sum(c.carried for c in carries),
                t,
                [profile.id for profile in profiles],
                {profile_id: name for flags in run_flags
                 for profile_id, name in flags["profile_names"].items()},
            ),
        ),
        requested_profiles=[(profile.id, profile.name) for profile in profiles],
    )




def rejudge(
    report: ScanReport,
    profiles: Sequence[Profile] = (),
    plugins: Sequence[Plugin] = (),
    language: str = DEFAULT_LANGUAGE,
    config: Optional[Path] = None,
) -> ScanReport:
    """The same report judged again in ``language``, in memory, contacting nothing.

    What the web front end uses to show a finished scan in the other language: the
    policy and the catalogue carry the language, so judging the same observations
    again gives every title, explanation and recommendation in that language -- the
    report the scan would have produced had it been asked for in the first place.
    The observations go through the same serialisation a saved report does, so
    nothing the original results hold is shared or changed, and the verdicts of the
    active probes are carried forward exactly as :func:`reanalyse` carries them.

    Unlike :func:`reanalyse` there is no provenance block: nothing was read from a
    file, and the scan's own dates and command line still describe it.
    """
    t = Translator(language, MESSAGES)
    policy = Policy.load(path=config, language=language)
    results: List[TargetResult] = []
    carry = _CarryForward()
    for index, original in enumerate(report.results):
        data = to_jsonable(original)
        result = _result_from(data, f"results[{index}]")
        results.append(result)
        carry.remember(result, _carried_matches(data, t))
    summary = judge(
        results,
        policy,
        profiles=profiles,
        plugins=plugins,
        translator=t,
        language=language,
        probe=carry,
    )
    return dataclasses.replace(report, results=results, summary=summary)
