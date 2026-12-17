"""One row per finding, with the endpoint's columns repeated on each.

This is what filters a fleet by severity in a spreadsheet, or imports the
backlog into an issue tracker: every row carries the finding's title, its
items and the remediation, so a ticket can be raised from the row alone. An
endpoint with nothing wrong still gets a row, so a clean server is
distinguishable from one that was never scanned.

The first eight columns are the shape every checker of the family shares:
``target,kind,id,title,severity,status,detail,remediation``. ``kind`` is
``finding``, ``vulnerability``, ``profile`` (one row per profile evaluated on the
endpoint, its id as is, its ``status`` -- ``pass``, ``fail`` or ``not-assessed`` --
and no severity or remediation), ``ok`` (an endpoint scanned with no finding or
vulnerability row; it comes besides its profile rows) or ``error`` (an endpoint that
could not be scanned; ``detail`` is the error). A standard asked for that no target
was assessed against gets, after every target's rows, a ``profile`` row with an empty
``target``, ``status`` ``not-assessed`` and its reason in ``detail``. ``detail`` carries
the whole detail of the row, joined with "; ": a finding's items, a vulnerability's evidence, a
profile's violations as ``subject (reason)`` and then the requirements it could not
test ("not verified: ..."); nothing is capped. This tool's own columns follow: the
address, the scan status, grade and verdict, and the endpoint's facts -- label, score,
strength, post-quantum readiness, versions, when the certificate expires, revocation
-- and the references.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any, List, Optional, Sequence

from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import PostQuantumStatus, ScanReport, TargetResult
from . import sanitize
from .conditions import unassessed_detail, unassessed_entries
from .fleet import profile_detail
from .labels import sentence_start, target_error_text

#: The first eight columns are the common shape of every checker's CSV; this tool's
#: own columns follow them.
_HEADER = [
    "target",
    "kind",
    "id",
    "title",
    "severity",
    "status",
    "detail",
    "remediation",
    "ip",
    "scan_status",
    "grade",
    "verdict",
    "label",
    "score",
    "security_strength_bits",
    "post_quantum",
    "tls_versions",
    "certificate_expires",
    "revocation",
    "references",
]


def _endpoint(result: TargetResult) -> List[str]:
    """The endpoint facts every one of its rows repeats, after the finding columns."""
    strength = result.security_strength
    bits = strength.effective_bits if strength is not None else None
    leaf = result.certificate.leaf if result.certificate is not None else None
    expires = ""
    if leaf is not None and leaf.not_after is not None:
        expires = datetime.fromtimestamp(leaf.not_after, timezone.utc).date().isoformat()
    ready = result.post_quantum in (PostQuantumStatus.READY, PostQuantumStatus.ENFORCED)
    return [
        result.target.label or "",
        "" if result.score is None else str(result.score),
        "" if bits is None else str(bits),
        ("yes" if ready else "no") if result.ok else "",
        ";".join(protocol.name for protocol in result.protocols if protocol.supported),
        expires,
        _revocation(result) if result.ok else "",
    ]


def _revocation(result: TargetResult) -> str:
    """What is known of the leaf's revocation: the responder's or the CRL's answer, a
    stapled answer, or ``not_checked`` -- an empty cell would read as nothing to say."""
    chain = result.certificate
    revocation = chain.revocation if chain is not None else None
    if revocation is not None and revocation.checked:
        return revocation.ocsp or revocation.crl or "unknown"
    if chain is not None and chain.stapled_ocsp in ("good", "revoked", "unknown"):
        return f"stapled:{chain.stapled_ocsp}"
    return "not_checked"


class _FormulaSafeWriter:
    """A ``csv.writer`` whose every cell goes through :func:`sanitize.csv_cell`, so no
    value a server wrote (a SAN, a CAA record, an error) is evaluated as a formula."""

    def __init__(self, writer: Any) -> None:
        self._writer = writer

    def writerow(self, row: Sequence[Any]) -> None:
        self._writer.writerow([sanitize.csv_cell(str(cell)) for cell in row])


def render(report: ScanReport, t: Optional[Translator] = None) -> str:
    t = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    output = io.StringIO()
    writer = _FormulaSafeWriter(csv.writer(output))
    writer.writerow(_HEADER)
    for result in report.results:
        target = str(result.target)
        facts = [
            result.ip or "",
            result.status.value,
            result.grade or "",
            result.verdict.value,
            *_endpoint(result),
        ]
        if not result.ok:
            # The error as every other format words it, in the report's language.
            reason = sentence_start(target_error_text(result.error or result.status.value, t))
            writer.writerow([target, "error", "", "", "", "", reason, "", *facts, ""])
            continue
        for finding in result.findings:
            writer.writerow([
                target, "finding", finding.id, finding.title, finding.severity.value, "",
                "; ".join(finding.items), finding.remediation, *facts,
                "; ".join(finding.references),
            ])
        for vulnerability in result.vulnerabilities:
            writer.writerow([
                target, "vulnerability", vulnerability.id, vulnerability.name,
                vulnerability.severity.value, "", "; ".join(vulnerability.evidence),
                vulnerability.remediation, *facts, "; ".join(vulnerability.references),
            ])
        if not result.findings and not result.vulnerabilities:
            writer.writerow([target, "ok", "", "", "", "", "", "", *facts, ""])
        for entry in result.compliance:
            writer.writerow([
                target, "profile", entry.profile_id, entry.name, "", entry.status.value,
                "; ".join(profile_detail(entry, t)), "", *facts, entry.url,
            ])
    # A standard asked for that no target was assessed against (none it applies to could
    # be scanned): a ``profile`` row with no target, after every target's rows.
    blank_facts = [""] * (len(_HEADER) - 9)
    for profile_id, name in unassessed_entries(report):
        writer.writerow([
            "", "profile", profile_id, name, "", "not-assessed", unassessed_detail(t), "",
            *blank_facts, "",
        ])
    return output.getvalue()
