"""The default human-readable report: one block per endpoint."""

from __future__ import annotations

import textwrap
from typing import Dict, List, Optional, Sequence

from ..assessment import FLAVOUR_NAMES, server_flavour, signature_note_text
from ..compliance import profile_label
from ..i18n import Translator, sized_algorithm
from ..models import (
    CertificateChain,
    CertificateInfo,
    ComplianceStatus,
    Finding,
    QuicTransportParameters,
    RevocationStatus,
    ScanReport,
    SecurityStrength,
    Severity,
    TargetResult,
    TlsCompressionStatus,
)
from .conditions import scan_conditions
from .expiry import expiring, item_fields, unchecked, window_phrase
from .fleet import profile_tallies
from .labels import (
    category_label,
    compliance_label,
    finding_titles,
    grade_text,
    post_quantum_label,
    probe_error_text,
    result_verdict_label,
    revocation_status_text,
    sentence_start,
    severity_label,
    target_error_text,
    titled,
    trust_label,
    unreachable_and_not_scanned,
    verdict_label,
)
from .lists import more_lines, named, shown
from .options import RenderOptions
from .priorities import (
    counted,
    fix_first,
    grade_reasons,
    join_reasons,
    plan_applies,
    plan_closes,
    plan_targets,
    reanalysis_source_line,
    remediation_plan,
    urgent,
)

#: ANSI colour per severity, and one for the grade. Applied only when the caller
#: asks for colour (``--color``); the escape is closed by ``_ANSI_RESET``.
_ANSI_RESET = "\x1b[0m"
_ANSI_GRADE = "\x1b[1m"  # bold, neutral: the grade already carries its own letter
_ANSI_DIM = "\x1b[2m"
#: Where the prose under a finding wraps; the indent is part of the message.
_WRAP_WIDTH = 96
_PROSE_INDENT = " " * 6
_COMMENT_INDENT = "    # "
#: Where a remediation-plan entry starts; what hangs off it is indented further by
#: the width of its own number, so the body lines up under the change.
_PLAN_INDENT = " " * 2
_ANSI_SEVERITY: Dict[Severity, str] = {
    Severity.CRITICAL: "\x1b[1;31m",  # bold red
    Severity.HIGH: "\x1b[31m",  # red
    Severity.MEDIUM: "\x1b[33m",  # yellow
    Severity.LOW: "\x1b[36m",  # cyan
    Severity.INFO: "\x1b[2m",  # dim
}



def _status(code: object) -> object:
    """An HTTP status as a line shows it: ``-`` when none was recorded, never ``None``."""
    return "-" if code is None else code

def _paint(text: str, code: str, options: RenderOptions) -> str:
    """Wrap ``text`` in an ANSI colour when the caller asked for colour."""
    return f"{code}{text}{_ANSI_RESET}" if options.color else text

#: Value -> message key maps. A dict lookup (not a branch) keeps the renderer at
#: 100% coverage without a test for every possible value: the literal is one
#: covered statement, and only the values a sample exercises are ever indexed.
_SIGNATURE_KEYS: Dict[bool, str] = {
    True: "rep.con.sig_verified",
    False: "rep.con.sig_invalid",
}
_RENEGOTIATION_KEYS: Dict[bool, str] = {True: "rep.con.yes", False: "rep.con.no_reneg"}
_EMS_KEYS: Dict[bool, str] = {True: "rep.con.yes", False: "rep.con.no_ems"}
_SCSV_KEYS: Dict[bool, str] = {True: "rep.con.yes", False: "rep.con.no_scsv"}
_YES_NO_KEYS: Dict[Optional[bool], str] = {
    True: "rep.con.yes",
    False: "rep.con.no",
    None: "rep.con.unknown",
}
_STAPLING_KEYS: Dict[bool, str] = {True: "rep.con.yes", False: "rep.con.no"}
_HTTP3_REACHABLE_KEYS: Dict[bool, str] = {
    True: "rep.con.http3_reachable",
    False: "rep.con.http3_not_reachable",
}
_DANE_KEYS: Dict[Optional[bool], str] = {
    True: "rep.con.dane_matches",
    False: "rep.con.dane_mismatch",
    None: "rep.con.dane_not_validated",
}
_DNSSEC_KEYS: Dict[Optional[bool], str] = {
    True: "rep.con.dnssec_yes",
    False: "rep.con.dnssec_no",
    None: "rep.con.dnssec_unchecked",
}
_COMPRESSION_KEYS: Dict[TlsCompressionStatus, str] = {
    TlsCompressionStatus.DISABLED: "rep.con.compression_disabled",
    TlsCompressionStatus.ENABLED: "rep.con.compression_enabled",
}


def _revocation_line(revocation: RevocationStatus, t: Translator) -> str:
    """A compact line of what the OCSP and CRL checks found."""
    parts = [
        f"OCSP {revocation_status_text(revocation.ocsp, t)}" if revocation.ocsp else "",
        f"CRL {revocation_status_text(revocation.crl, t)}" if revocation.crl else "",
    ]
    return ", ".join(part for part in parts if part) or (
        probe_error_text(revocation.error, t) if revocation.error else t("rep.con.no_answer"))


def _quic_parameters(parameters: QuicTransportParameters, t: Translator) -> str:
    """A compact line of the notable QUIC transport parameters a server advertises."""
    parts: List[str] = []
    if parameters.max_idle_timeout is not None:
        parts.append(t("rep.con.quic_idle", ms=parameters.max_idle_timeout))
    if parameters.max_streams_bidi is not None:
        parts.append(t("rep.con.quic_bidi", n=parameters.max_streams_bidi))
    if parameters.active_connection_id_limit is not None:
        parts.append(t("rep.con.quic_cid", n=parameters.active_connection_id_limit))
    if parameters.disable_active_migration:
        parts.append(t("rep.con.quic_migration_disabled"))
    return ", ".join(parts) if parts else t("rep.con.none_advertised")


_QUIC_VERSION_NAMES: Dict[int, str] = {0x00000001: "v1", 0x6B3343CF: "v2"}


def _name_quic_versions(versions: List[int], t: Translator) -> str:
    """Name the QUIC versions a server offers, skipping the reserved GREASE values
    (RFC 9000 15) a server echoes for anti-ossification."""
    named = [
        _QUIC_VERSION_NAMES.get(version, f"0x{version:08x}")
        for version in versions
        if version & 0x0F0F0F0F != 0x0A0A0A0A
    ]
    return ", ".join(named) if named else t("rep.con.none_recognised")


def _revocation_summary(leaf: CertificateInfo, t: Translator) -> str:
    """A compact line of the revocation and transparency a certificate advertises."""
    parts = []
    if leaf.sct_count:
        verified = t("rep.con.ct_verified", n=leaf.verified_scts) if leaf.verified_scts else ""
        parts.append(t("rep.con.ct", n=leaf.sct_count, verified=verified))
    if leaf.ocsp_url:
        parts.append("OCSP")
    if leaf.crl_urls:
        parts.append("CRL")
    if leaf.ocsp_must_staple:
        parts.append("must-staple")
    return ", ".join(parts) if parts else t("rep.con.none_advertised")


def _key_description(leaf: CertificateInfo, t: Translator) -> str:
    """``RSA 2048-bit`` (or ``Ed25519`` when the key carries no bit length)."""
    if leaf.key_bits:
        return t("rep.con.key_bits", type=leaf.key_type, bits=leaf.key_bits)
    return leaf.key_type


def _wrapped(text: str, indent: str = _PROSE_INDENT) -> List[str]:
    """``text`` wrapped for the terminal, every line carrying ``indent``."""
    return textwrap.wrap(
        text, width=_WRAP_WIDTH, initial_indent=indent, subsequent_indent=indent,
        break_on_hyphens=False,
    )


def _render_findings(
    lines: List[str], findings: Sequence[Finding], t: Translator, options: RenderOptions
) -> None:
    """One block per finding, in the order the model sorted them (worst first): the
    severity and title, the why, the offending items, the fix and where to read more.
    Nothing dangles: an empty part is simply not printed."""
    for finding in findings:
        severity = _paint(
            severity_label(t, finding.severity), _ANSI_SEVERITY[finding.severity], options
        )
        lines.append(t("rep.con.finding", severity=severity, title=finding.title))
        if finding.description:
            lines.extend(_paint(line, _ANSI_DIM, options) for line in _wrapped(finding.description))
        for item in finding.items:
            lines.append(t("rep.con.finding_item", item=item))
        if finding.remediation:
            lines.extend(_wrapped(t("rep.con.fix", text=finding.remediation).strip()))
        if finding.references:
            see = t("rep.con.see", refs=", ".join(finding.references)).strip()
            lines.extend(_paint(line, _ANSI_DIM, options) for line in _wrapped(see))


def _render_vulnerabilities(
    lines: List[str], result: TargetResult, t: Translator, options: RenderOptions
) -> None:
    """The same block shape as a finding, keyed on the vulnerability id."""
    for match in result.vulnerabilities:
        severity = _paint(
            severity_label(t, match.severity), _ANSI_SEVERITY[match.severity], options
        )
        lines.append(t("rep.con.vuln", severity=severity, id=match.id, name=match.name))
        if match.description:
            lines.extend(_paint(line, _ANSI_DIM, options) for line in _wrapped(match.description))
        for item in match.evidence:
            lines.append(t("rep.con.finding_item", item=item))
        if match.remediation:
            lines.extend(_wrapped(t("rep.con.fix", text=match.remediation).strip()))
        if match.references:
            see = t("rep.con.see", refs=", ".join(match.references)).strip()
            lines.extend(_paint(line, _ANSI_DIM, options) for line in _wrapped(see))


def _render_recommendations(
    lines: List[str], result: TargetResult, t: Translator, options: RenderOptions
) -> None:
    """The ready-to-paste block: each line preceded by its comment, in the flavour
    (nginx or Apache) the server named."""
    if not result.recommendations:
        return
    software = FLAVOUR_NAMES[server_flavour(result.http)[0]]
    lines.append(f"  {t('rep.sec.recommendations', software=software)}")
    lines.append(t("rep.con.recommendations_intro", software=software))
    for recommendation in result.recommendations:
        if recommendation.comment:
            lines.extend(
                _paint(line, _ANSI_DIM, options)
                for line in _wrapped(recommendation.comment, _COMMENT_INDENT)
            )
        if recommendation.directive:
            lines.append(f"    {recommendation.as_config_line()}")


def _render_reanalysis(lines: List[str], report: ScanReport, t: Translator) -> None:
    """The first thing on the page when the report was judged from a file.

    It is first, and not a footnote, for one reason: a reader who takes this for a
    scan that just ran would be reading an audit dated today about a server as it
    was whenever the original scan happened. So the banner says what it is, each
    source says when it was really scanned, and everything today's policy would
    have judged and could not is listed underneath -- because an omission here
    reads exactly like a clean sheet.
    """
    provenance = report.reanalysed_from
    if provenance is None:
        return
    lines.append(t("rep.rea.banner"))
    # A fleet reanalysed from sixty files must not open with sixty lines of file names.
    for source in shown(provenance.sources):
        lines.append("  " + reanalysis_source_line(source, t))
    lines.extend(more_lines(provenance.sources, t, "  "))
    if provenance.not_reassessed:
        lines.append("  " + t("rep.rea.not_reassessed"))
        for gap in provenance.not_reassessed:
            # A hanging indent: the dash starts the item and what wraps under it
            # lines up with the prose, so a long declaration stays one item.
            lines.extend(
                textwrap.wrap(
                    f"- {gap.detail}",
                    width=_WRAP_WIDTH,
                    initial_indent="    ",
                    subsequent_indent="      ",
                    break_on_hyphens=False,
                )
            )
            if gap.targets:
                lines.extend(
                    _wrapped(t("rep.rea.gap_targets", targets=named(gap.targets, t)), "      ")
                )


def _render_priorities(lines: List[str], report: ScanReport, t: Translator) -> None:
    """The executive summary: what to fix first across every target, and -- for a
    fleet -- the findings that recur most."""
    if not report.results:
        return
    lines.append("")
    # Only when there is something to fix: nothing scanned, or nothing critical or
    # high, is no section at all, not a section saying so (norm 44).
    pairs = fix_first(report)
    lines.extend([f"{t('rep.sumhdr.fix_first')}:"] if pairs else [])
    for result, finding in pairs:
        lines.append(
            t("rep.con.fix_first_item", target=result.target.display_name, title=finding.title)
        )
    lines.extend(more_lines(urgent(report), t, "    "))
    if len(report.results) > 1 and report.summary.by_finding:
        lines.append(f"{t('rep.sumhdr.most_frequent')}:")
        titles = finding_titles(report)
        for identifier, count in shown(list(report.summary.by_finding.items())):
            lines.append(t(
                "rep.con.frequent_item", name=titled(identifier, titles), count=count,
                total=report.summary.total,
            ))
        lines.extend(more_lines(report.summary.by_finding, t, "    "))
    _render_fleet_sections(lines, report, t)


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> List[str]:
    """An aligned table, two spaces between columns, indented under its heading."""
    widths = [len(header) for header in headers]
    for row in rows:
        widths = [max(width, len(cell)) for width, cell in zip(widths, row)]
    return [
        "  " + "  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip()
        for row in (headers, *rows)
    ]


def _render_summary(lines: List[str], report: ScanReport, t: Translator) -> None:
    """The estate at a glance, before anything else: one row per endpoint -- grade,
    score, verdict, strength and post-quantum readiness -- then the counters and the
    findings by severity, the way the sibling checkers open their reports."""
    if not report.results:
        return
    summary = report.summary
    rows = []
    for result in report.results:
        strength = result.security_strength
        bits = strength.effective_bits if strength is not None else None
        rows.append(
            [
                result.target.display_name,
                grade_text(result, t),
                "-" if result.score is None else str(result.score),
                result_verdict_label(t, result),
                "-" if bits is None else t("rep.sum.bits", bits=bits),
                post_quantum_label(t, result.post_quantum) if result.ok else "-",
            ]
        )
    lines.append("")
    lines.append(f"{t('rep.sum.heading')}:")
    lines.extend(
        _table(
            [
                t("rep.html.col_target"),
                t("rep.sum.col_grade"),
                t("rep.html.col_score"),
                t("rep.sum.col_verdict"),
                t("rep.sum.col_strength"),
                t("rep.html.col_post_quantum"),
            ],
            rows,
        )
    )
    counters = [counted(t, "rep.sum.scanned", summary.total)]
    unreachable, invalid = unreachable_and_not_scanned(report.results)
    if unreachable:
        counters.append(counted(t, "rep.sum.unreachable", unreachable))
    if invalid:
        counters.append(counted(t, "rep.sum.not_scanned", invalid))
    if summary.average_score is not None:
        counters.append(t("rep.sum.average", score=summary.average_score))
    counters.append(counted(t, "rep.sum.pq_ready", summary.post_quantum_ready))
    if summary.vulnerable:
        counters.append(counted(t, "rep.sum.vulnerable", summary.vulnerable))
    if summary.undetermined:
        counters.append(counted(t, "rep.sum.undetermined", summary.undetermined))
    lines.extend(_wrapped(", ".join(counters), "  "))
    parts = [
        counted(t, f"rep.sum.sev.{severity.value}", summary.by_severity[severity.value])
        for severity in Severity
        if summary.by_severity.get(severity.value)
    ]
    if parts:
        lines.append("  " + t("rep.sum.findings", counts=", ".join(parts)))


def _render_fleet_sections(lines: List[str], report: ScanReport, t: Translator) -> None:
    """The two estate questions the HTML already answered and the terminal did not:
    which vulnerabilities are most widespread, and how each standard sees the run."""
    summary = report.summary
    if summary.by_vulnerability:
        lines.append(f"{t('rep.html.widespread_heading')}:")
        ranked = sorted(summary.by_vulnerability.items(), key=lambda item: (-item[1], item[0]))
        titles = finding_titles(report)
        for identifier, count in shown(ranked):
            lines.append(t(
                "rep.con.frequent_item", name=titled(identifier, titles), count=count,
                total=summary.total,
            ))
        lines.extend(more_lines(ranked, t, "    "))
    tallies = profile_tallies(report)
    if not tallies:
        return
    lines.append(f"{t('rep.html.conformance_heading')}:")
    for tally in tallies.values():
        # By identifier, as the sibling checkers do: the profile's name and edition
        # are the standard's own words, in its own language, and the identifier is
        # what --profile and --explain take: both, the official name first.
        lines.append(
            t(
                "rep.sum.profile_line",
                name=tally.name,
                id=tally.profile_id,
                passed=len(tally.passed),
                total=tally.assessed,
            )
        )
        for server in shown(tally.failed):
            offenders = tally.offenders.get(server)
            text = (
                t("rep.sum.profile_fail_items", target=server, items=", ".join(offenders))
                if offenders
                else t("rep.sum.profile_fail", target=server)
            )
            lines.extend(_wrapped(text, " " * 8))
        lines.extend(more_lines(tally.failed, t, " " * 8))
        if tally.not_assessed:
            lines.extend(
                _wrapped(
                    t("rep.sum.profile_not_assessed", targets=named(tally.not_assessed, t)),
                    " " * 8,
                )
            )


def _render_plan(
    lines: List[str], report: ScanReport, t: Translator, options: RenderOptions
) -> None:
    """The same work as the per-target blocks, grouped by the change that closes it:
    with a fleet, what matters is which directive closes the most, not which server is
    worst. Only with more than one endpoint -- with one, its own configuration block
    already says all of this. Each entry carries the caveat: a line somebody can paste
    without being told what it stops accepting is exactly what this section must not
    produce -- and, when the servers of one entry disagree about what it drops, the
    warning that the caveat shown belongs to just one of them."""
    if not plan_applies(report, options):
        return
    lines.append("")
    lines.append(f"{t('rep.sec.remediation_plan')}:")
    lines.extend(_wrapped(t("rep.plan.intro"), _PLAN_INDENT))
    plan = remediation_plan(report)
    for number, change in enumerate(plan, start=1):
        # The entry is numbered, so everything under it hangs off the number's width:
        # "10." pushes its own body one column further than "9." does.
        body = _PLAN_INDENT + " " * len(t("rep.plan.item", n=number, change=""))
        # A configuration line is copied, so it is never wrapped; prose is, like every
        # other paragraph the terminal prints.
        if change.pasteable:
            first, *rest = change.change.split("\n")
        else:
            first, *rest = textwrap.wrap(
                change.change, width=_WRAP_WIDTH - len(body), break_on_hyphens=False
            )
        lines.append(_PLAN_INDENT + t("rep.plan.item", n=number, change=first))
        lines.extend(f"{body}{line}" for line in rest)
        if change.comment:
            lines.extend(
                _paint(line, _ANSI_DIM, options)
                for line in _wrapped(change.comment, f"{body}# ")
            )
        if change.caveat_varies:
            lines.extend(
                _paint(line, _ANSI_DIM, options)
                for line in _wrapped(t("rep.plan.caveat_varies", target=change.caveat_target), body)
            )
        if change.unidentified:
            lines.extend(
                _paint(line, _ANSI_DIM, options)
                for line in _wrapped(
                    t("rep.plan.unidentified", targets=named(change.unidentified, t)), body
                )
            )
        lines.extend(_wrapped(plan_closes(change, t), body))
        # Five endpoint names are still a long line on a terminal, so it wraps like
        # any other prose -- the names themselves are never broken.
        lines.extend(_wrapped(t("rep.plan.targets", targets=plan_targets(change, t)), body))
    if not plan:
        lines.append(_PLAN_INDENT + t("rep.plan.none"))


def _render_expiry(
    lines: List[str], report: ScanReport, t: Translator, options: RenderOptions
) -> None:
    """The expiry calendar: what runs out inside the window, soonest first, with
    anything already past its date in front of it and marked.

    Drawn every time, including when the list is empty -- exactly like the
    remediation plan above it. "Nothing expires in this window" is the proof that
    the question was asked; leaving the section out when the answer is good would
    make a clean calendar indistinguishable from a calendar nobody drew.
    """
    lines.append("")
    lines.append(f"{t('rep.sec.expiring')}:")
    window = window_phrase(t, options.expiry_window)
    lines.extend(_wrapped(t("rep.cal.window", window=window), _PLAN_INDENT))
    items = expiring(report, options.expiry_window)
    for item in items:
        # The mark goes in front of the entry, not after it: a reader scanning the
        # left edge of the list has to be able to see what is already late.
        mark = f"[{t('rep.cal.expired')}] " if item.expired else ""
        # A hanging indent, like the reanalysis gaps: a long subject wraps under
        # the entry it belongs to instead of starting what looks like a new one.
        lines.extend(
            textwrap.wrap(
                t("rep.cal.item", mark=mark, **item_fields(item, t)),
                width=_WRAP_WIDTH,
                initial_indent=_PLAN_INDENT,
                subsequent_indent=_PLAN_INDENT + "    ",
                break_on_hyphens=False,
            )
        )
    missing = unchecked(report)
    if not items:
        lines.append(_PLAN_INDENT + t("rep.cal.none_read" if missing else "rep.cal.none"))
    if missing:
        # A certificate that was not read may expire tomorrow: said, never "nothing expires".
        lines.extend(_wrapped(t("rep.cal.unchecked", targets=named(missing, t)), _PLAN_INDENT))


def _grade_line(result: TargetResult, t: Translator) -> Optional[str]:
    """One line saying what decided the grade, or that nothing held it back."""
    if result.grade is None:
        return None
    reasons = grade_reasons(result, t)
    if reasons:
        return t("rep.con.grade_driver", grade=grade_text(result, t),
                 reasons=join_reasons(reasons))
    return t("rep.con.grade_uncapped", grade=grade_text(result, t))


def _signatures_word(chain: CertificateChain, t: Translator) -> str:
    """``verified`` / ``INVALID`` when the chain signatures were checked; when they
    could not be (no link to verify without the root, an algorithm not verified
    here, an unparseable certificate) say so and why, in a calm tone."""
    if chain.signatures_valid is not None:
        return t(_SIGNATURE_KEYS[chain.signatures_valid])
    if chain.signature_note:
        return t("rep.con.sig_unverified", why=signature_note_text(chain.signature_note, t))
    return t("rep.con.sig_unchecked")


def limiting_classes(strength: SecurityStrength, t: Translator) -> str:
    """The classes holding the strength down, named (``certificate key``, ``key-exchange
    group``…) rather than by their raw keys."""
    return ", ".join(
        t(f"rep.class.{name}") if t.has(f"rep.class.{name}") else name
        for name in strength.limiting
    )


def _lower_first(text: str) -> str:
    """The first letter lowered, for a sentence that goes on inside another one; an
    acronym at the start (``NIST …``) is left as it is."""
    return text if text[1:2].isupper() else text[:1].lower() + text[1:]


def strength_level_word(strength: SecurityStrength) -> str:
    """The level as a word inside the sentence (``transitional``, ``transitorio``): the
    policy's label lowered, as every other state of the report (a report written before
    the JSON lowered it too may still carry the capital); any capital in HTML comes from
    the CSS."""
    return strength.level_label.lower()


def _strength_lines(strength: SecurityStrength, t: Translator) -> List[str]:
    """``security strength: 112-bit — transitional (acceptable through 2030
    under NIST SP 800-57), limited by certificate key``: the level's one-line explanation
    once, from the policy overlay, when it has one -- wrapped for the terminal like
    any other prose. The bits are printed here, so the explanation does not repeat
    them."""
    description = (
        t(
            "rep.con.strength_description",
            description=_lower_first(strength.level_description.rstrip(".")),
        )
        if strength.level_description
        else ""
    )
    line = t(
        "rep.con.security_strength",
        bits=strength.effective_bits,
        label=strength_level_word(strength),
        description=description,
        limiting=limiting_classes(strength, t),
    )
    return _wrapped(line.strip(), "  ")


def _render_conformance(lines: List[str], result: TargetResult, t: Translator) -> None:
    """Failing profiles first, each with its violations; then the ones that could not
    be assessed, with why; then every conforming profile on one line. Without a
    profile evaluated, one line says so and how to ask for one."""
    if not result.compliance:
        lines.extend(_wrapped(t("rep.con.conformance_not_evaluated").strip(), "  "))
        return
    lines.append(f"  {t('rep.sec.conformance')}")
    ordered = sorted(
        result.compliance,
        key=lambda entry: (
            entry.status is ComplianceStatus.PASS,
            entry.status is ComplianceStatus.NOT_ASSESSED,
        ),
    )
    passing: List[str] = []
    for compliance in ordered:
        if compliance.status is ComplianceStatus.PASS:
            passing.append(profile_label(compliance.profile_id, compliance.name))
            continue
        lines.append(
            t(
                "rep.con.compliance",
                name=compliance.name,
                id=compliance.profile_id,
                status=compliance_label(t, compliance.status),
            )
        )
        for violation in compliance.violations:
            lines.append(
                t(
                    "rep.con.violation",
                    subject=sentence_start(violation.subject),
                    reason=violation.reason,
                )
            )
        # What it could not test, said as such: never read as one more violation.
        for reason in compliance.unverified:
            lines.append(
                t("rep.con.unverified",
                  reason=t("rep.cmp.unverified_item", reason=reason))
            )
    if passing:
        lines.append(t("rep.con.compliance_passing", ids=", ".join(passing)))


def _render_technical_detail(
    lines: List[str], result: TargetResult, t: Translator, options: RenderOptions
) -> None:
    """What was observed, after what to do about it: versions, suites, groups,
    signatures, handshake features, compression, the certificate, DNS, HTTP and the
    application protocols."""
    lines.append(f"  {t('rep.sec.technical_detail')}")
    supported = [protocol.name for protocol in result.protocols if protocol.supported]
    versions = ", ".join(supported) if supported else t("rep.con.none")
    lines.append(t("rep.con.tls_versions", versions=versions))
    cipher = result.assessment("cipher")
    if cipher is not None:
        lines.append(t("rep.con.cipher_suites", n=len(cipher.algorithms)))
        for algorithm in cipher.algorithms:
            lines.append(f"    [{category_label(t, algorithm.category)}] "
                         f"{sized_algorithm(algorithm.name, t)}")
            if options.notes and algorithm.notes:
                lines.append(f"        {algorithm.notes}")
    if result.groups:
        names = ", ".join(group.name for group in result.groups)
        lines.append(t("rep.con.key_exchange_groups", names=names))
        lines.append(
            t("rep.con.post_quantum", status=post_quantum_label(t, result.post_quantum))
        )
    if result.signature_algorithms:
        lines.append(
            t("rep.con.signature_schemes", schemes=", ".join(result.signature_algorithms))
        )
    features = result.features
    if features is not None and features.secure_renegotiation is not None:
        word = t(_RENEGOTIATION_KEYS[features.secure_renegotiation])
        lines.append(t("rep.con.secure_renegotiation", value=word))
    if features is not None and features.extended_master_secret is not None:
        word = t(_EMS_KEYS[features.extended_master_secret])
        lines.append(t("rep.con.extended_master_secret", value=word))
    if features is not None and features.fallback_scsv is not None:
        word = t(_SCSV_KEYS[features.fallback_scsv])
        lines.append(t("rep.con.downgrade_protection", value=word))
    if features is not None and features.session_resumption_id is not None:
        lines.append(
            t(
                "rep.con.session_resumption",
                id=t(_YES_NO_KEYS[features.session_resumption_id]),
                ticket=t(_YES_NO_KEYS[features.session_resumption_ticket]),
            )
        )
    if features is not None and features.ocsp_stapling is not None:
        word = t(_STAPLING_KEYS[features.ocsp_stapling])
        lines.append(t("rep.con.ocsp_stapling", value=word))
    if features is not None and features.early_data is not None:
        value = t("rep.con.yes") if features.early_data else t("rep.con.no")
        lines.append(t("rep.con.early_data", value=value))
    if result.compression is not TlsCompressionStatus.UNKNOWN:
        lines.append(
            t("rep.con.compression", value=t(_COMPRESSION_KEYS[result.compression]))
        )
    certificate = result.certificate
    if certificate is not None:
        leaf = certificate.leaf
        if leaf is not None:
            lines.append(t("rep.con.certificate", subject=leaf.subject))
            if leaf.sans or leaf.ip_sans:
                lines.append(t("rep.con.cert_names", names=", ".join([*leaf.sans, *leaf.ip_sans])))
            lines.append(
                t(
                    "rep.con.cert_detail",
                    keydesc=_key_description(leaf, t),
                    sig=leaf.signature_algorithm,
                    trust=trust_label(t, certificate.trust),
                    hostname=t(_YES_NO_KEYS[certificate.hostname_matches]),
                    signatures=_signatures_word(certificate, t),
                )
            )
            lines.append(
                t("rep.con.revocation_summary", detail=_revocation_summary(leaf, t))
            )
            revocation = certificate.revocation
            if revocation is not None and revocation.checked:
                lines.append(
                    t("rep.con.revocation", detail=_revocation_line(revocation, t))
                )
        else:
            lines.append(t("rep.con.certificate_not_retrieved",
                           error=probe_error_text(certificate.error or "", t)))
    alternate = result.alternate_certificate
    if alternate is not None and alternate.leaf is not None:
        lines.append(
            t(
                "rep.con.alternate_certificate",
                keydesc=_key_description(alternate.leaf, t),
                sig=alternate.leaf.signature_algorithm,
                trust=trust_label(t, alternate.trust),
            )
        )
    caa = result.caa
    if caa is not None and caa.error is None:
        if caa.records:
            issuers = ", ".join(f"{record.tag} {record.value}" for record in caa.records)
            lines.append(t("rep.con.caa", issuers=issuers))
        else:
            lines.append(t("rep.con.caa_none"))
    dane = result.dane
    if dane is not None and dane.error is None and dane.records:
        lines.append(
            counted(
                t,
                "rep.con.dane",
                len(dane.records),
                match=t(_DANE_KEYS[dane.matches]),
                dnssec=t(_DNSSEC_KEYS[dane.dnssec_validated]),
            )
        )
    elif dane is not None and dane.error is None and dane.dnssec_validated:
        lines.append(t("rep.con.dane_absent"))
    https_record = result.https_record
    if https_record is not None:
        parts = []
        if https_record.alpn:
            parts.append(t("rep.con.https_rr_alpn", names=",".join(https_record.alpn)))
        if https_record.ech:
            parts.append(t("rep.con.https_rr_ech"))
        if https_record.port:
            parts.append(t("rep.con.https_rr_port", port=https_record.port))
        detail = ", ".join(parts) or t("rep.con.https_rr_published")
        lines.append(t("rep.con.https_rr", detail=detail))
    http = result.http
    if http is not None and http.cleartext:
        server = http.server or t("rep.con.server_hidden")
        lines.append(
            t("rep.con.http_cleartext", status=_status(http.status_code), server=server)
        )
    elif http is not None and http.reached:
        hsts = http.hsts if http.hsts is not None else t("rep.con.hsts_absent")
        http3 = t("rep.con.http3_advertised") if http.http3_advertised else ""
        line = t(
            "rep.con.http",
            status=_status(http.status_code),
            hsts=hsts,
            server=http.server or t("rep.con.server_hidden"),
            http3=http3,
        )
        mixed = http.mixed_content
        if mixed is not None and mixed.any():
            line += t(
                "rep.con.mixed_content", active=len(mixed.active), passive=len(mixed.passive)
            )
        lines.append(line)
    elif http is not None:
        lines.append(t("rep.con.http_not_measured", error=probe_error_text(http.error or "", t)))
    if result.http3_reachable is None and result.ok and not (http and http.cleartext):
        # The QUIC probe could not even be sent: not measured, which is not "no HTTP/3".
        lines.append(t("rep.con.http3_label", value=t("rep.con.http3_unchecked")))
    if result.http3_reachable is not None:
        value = t(_HTTP3_REACHABLE_KEYS[result.http3_reachable])
        if result.http3_reachable and result.http3_port not in (None, result.target.port):
            value += t("rep.con.http3_port", port=result.http3_port)
        line = t("rep.con.http3_label", value=value)
        negotiation = result.http3_negotiation
        if negotiation is not None:
            detail = negotiation.cipher_suite
            if negotiation.group is not None:
                detail += f", {negotiation.group}"
            line += f" ({detail})"
        lines.append(line)
        if negotiation is not None and negotiation.transport_parameters is not None:
            summary = _quic_parameters(negotiation.transport_parameters, t)
            lines.append(t("rep.con.quic_parameters", detail=summary))
        if result.quic_versions:
            lines.append(
                t("rep.con.quic_versions", detail=_name_quic_versions(result.quic_versions, t))
            )
    websocket = result.websocket
    if websocket is not None and websocket.supported:
        detail = t("rep.con.supported")
        if websocket.subprotocol:
            detail += t("rep.con.ws_subprotocol", name=websocket.subprotocol)
        if websocket.origin_checked:
            detail += (
                t("rep.con.ws_origin_enforced")
                if websocket.origin_enforced
                else t("rep.con.ws_origin_not_enforced")
            )
        lines.append(t("rep.con.websocket", detail=detail))
    sse = result.sse
    if sse is not None and sse.supported:
        detail = t("rep.con.supported")
        if sse.origin_checked:
            detail += (
                t("rep.con.sse_cross_origin")
                if sse.cross_origin_open
                else t("rep.con.sse_same_origin")
            )
        lines.append(t("rep.con.sse", detail=detail))
    http2 = result.http2
    if http2 is not None and http2.supported:
        detail = t("rep.con.supported")
        if http2.max_concurrent_streams is not None:
            detail += t("rep.con.http2_max_streams", n=http2.max_concurrent_streams)
        lines.append(t("rep.con.http2", detail=detail))
    if result.mtls is not None and result.mtls.requested:
        enforcement = (
            t("rep.con.mtls_required") if result.mtls.required else t("rep.con.mtls_requested")
        )
        lines.append(t("rep.con.mtls", enforcement=enforcement))
    if result.grpc is not None and result.grpc.supported:
        lines.append(t("rep.con.grpc", value=t("rep.con.supported")))


def render(report: ScanReport, t: Translator, options: Optional[RenderOptions] = None) -> str:
    """Header, priorities, -- with more than one endpoint -- the remediation plan and
    the expiry calendar (which is always drawn, empty or not),
    then one block per endpoint: identity, grade and verdict,
    what decides the grade, the strength; the findings, the vulnerabilities, the
    suggested configuration, the standards conformance; and last the technical
    detail of what was observed."""
    options = options or RenderOptions()
    lines: List[str] = []
    _render_reanalysis(lines, report, t)
    lines.append(
        t(
            "rep.con.header",
            tool=report.tool,
            version=report.version,
            endpoints=counted(t, "rep.con.header_endpoints", report.summary.total),
            reachable=counted(t, "rep.con.header_reachable", report.summary.succeeded),
        )
    )
    for condition in scan_conditions(report, t, options.surface == "web"):
        lines.extend(
            textwrap.wrap(f"! {condition}", width=_WRAP_WIDTH, subsequent_indent="  ",
                          break_on_hyphens=False)
        )
    _render_summary(lines, report, t)
    _render_priorities(lines, report, t)
    _render_plan(lines, report, t, options)
    _render_expiry(lines, report, t, options)
    if options.summary_only:
        # Only the header and the priorities: the per-endpoint detail is dropped, and
        # the text format follows this with its aggregate footer.
        return "\n".join(lines)
    for result in report.results:
        lines.append("")
        address = f"  [{result.ip}]" if result.ip and result.ip != result.target.host else ""
        lines.append(f"{result.target.display_name}{address}")
        if not result.ok:
            lines.append(t("rep.con.error", error=target_error_text(result.error or "", t)))
            continue
        grade = _paint(grade_text(result, t, t("rep.con.na")), _ANSI_GRADE, options)
        lines.append(
            f"  {t('rep.field.grade')}: {grade}"
            f"    {t('rep.field.verdict')}: {verdict_label(t, result.verdict)}"
        )
        driver = _grade_line(result, t)
        if driver is not None:
            lines.append(driver)
        strength = result.security_strength
        if strength is not None and strength.effective_bits is not None:
            lines.extend(_strength_lines(strength, t))
        if result.findings:
            lines.append(f"  {t('rep.sec.findings')}")
            _render_findings(lines, result.findings, t, options)
        if result.vulnerabilities:
            lines.append(f"  {t('rep.sec.vulnerabilities')}")
            _render_vulnerabilities(lines, result, t, options)
        if options.include_config_snippet:
            _render_recommendations(lines, result, t, options)
        _render_conformance(lines, result, t)
        _render_technical_detail(lines, result, t, options)
        if options.notes:
            _render_notes(lines, result, t)
    return "\n".join(lines)


#: The classes whose notes ``--notes`` gathers at the end of an endpoint, in the
#: order the technical detail lists them. The cipher suites are left out: their
#: notes already sit under each suite, where the suite is named.
_NOTED_CLASSES = ("protocol", "group", "signature", "certificate")


def _render_notes(lines: List[str], result: TargetResult, t: Translator) -> None:
    """``--notes``: what the policy says about each protocol version, group,
    signature scheme and the certificate this endpoint offered -- the prose the
    policy file carries beside its verdicts -- plus the chain-signature note."""
    noted: List[str] = []
    for key in _NOTED_CLASSES:
        assessment = result.assessment(key)
        if assessment is None:
            continue
        for algorithm in assessment.algorithms:
            if algorithm.notes:
                noted.extend(
                    _wrapped(
                        t(
                            "rep.notes.item",
                            kind=t(f"rep.class.{key}"),
                            name=sized_algorithm(algorithm.name, t),
                            note=algorithm.notes,
                        ),
                        "    ",
                    )
                )
    chain = result.certificate
    if chain is not None and chain.signature_note:
        noted.extend(
            _wrapped(
                t(
                    "rep.notes.item",
                    kind=t("rep.class.certificate"),
                    name=t("rep.notes.chain"),
                    note=signature_note_text(chain.signature_note, t),
                ),
                "    ",
            )
        )
    lines.append(f"  {t('rep.notes.heading')}")
    lines.extend(noted or [f"    {t('rep.notes.none')}"])
