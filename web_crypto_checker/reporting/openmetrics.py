"""OpenMetrics (Prometheus) exposition, so a scan can be scraped and alerted on.

A gauge per endpoint with target/ip labels, plus the run totals: reachable,
score, vulnerable, the effective security strength, post-quantum readiness, the
days left on the leaf certificate, findings and vulnerabilities by severity, and
conformance with each profile evaluated. The point is a dashboard that goes red
when a server's grade drops, a vulnerability appears, a certificate is about to
run out or a standard stops being met -- the same numbers the other formats show,
in the shape a time-series database wants. Ends with the required ``# EOF``.

Every family is always declared, with its HELP and TYPE, even when no endpoint
contributes a sample: an alert rule written against a metric must not find it
missing on the day nothing matched.
"""

from __future__ import annotations

import time
from typing import Dict, List

from ..models import ComplianceStatus, PostQuantumStatus, ScanReport, observed_at
from .fleet import finding_counts, profile_tallies, vulnerability_counts

_PREFIX = "web_crypto_checker"

_SECONDS_PER_DAY = 86400


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _labels(**pairs: str) -> str:
    return ",".join(f'{name}="{_escape(value)}"' for name, value in pairs.items())


def _family(name: str, help_text: str, samples: List[str]) -> List[str]:
    return [f"# HELP {name} {help_text}", f"# TYPE {name} gauge", *samples]


def _sample(name: str, value: object, **labels: str) -> str:
    if not labels:
        return f"{_PREFIX}_{name} {value}"
    return f"{_PREFIX}_{name}{{{_labels(**labels)}}} {value}"


def render(report: ScanReport) -> str:
    summary = report.summary
    policy = f"{report.policy.get('name', '')} {report.policy.get('version', '')}".strip()
    lines: List[str] = []
    lines += _family(
        f"{_PREFIX}_scan_info", "Always 1, carrying the tool and policy versions as labels.",
        [_sample("scan_info", 1, tool=report.tool, version=report.version, policy=policy)],
    )
    lines += _family(
        f"{_PREFIX}_scan_duration_seconds", "Wall-clock time of the run.",
        [_sample("scan_duration_seconds", (report.duration_ms or 0) / 1000)],
    )
    lines += _family(
        f"{_PREFIX}_scan_endpoints", "Endpoints scanned.",
        [_sample("scan_endpoints", summary.total)],
    )
    lines += _family(
        f"{_PREFIX}_scan_reachable", "Endpoints that responded.",
        [_sample("scan_reachable", summary.succeeded)],
    )
    lines += _family(
        f"{_PREFIX}_scan_vulnerable", "Endpoints with a known vulnerability.",
        [_sample("scan_vulnerable", summary.vulnerable)],
    )
    lines += _family(
        f"{_PREFIX}_scan_vulnerability_undetermined",
        "Endpoints with an advisory the scan could not settle (not counted as vulnerable).",
        [_sample("scan_vulnerability_undetermined", summary.undetermined)],
    )
    lines += _family(
        f"{_PREFIX}_scan_active_probes", "1 when the active probes were sent (--active).",
        [_sample("scan_active_probes", 1 if report.active_probes else 0)],
    )
    lines += _family(
        f"{_PREFIX}_scan_revocation_checked",
        "1 when the certificates' OCSP responders and CRLs were asked (only with --active; "
        "a staple is read either way).",
        [_sample("scan_revocation_checked", 1 if report.active_probes else 0)],
    )
    if summary.average_score is not None:
        lines += _family(
            f"{_PREFIX}_scan_average_score",
            "Mean effective score across graded endpoints (each held to its grade's band).",
            [_sample("scan_average_score", summary.average_score)],
        )

    samples: Dict[str, List[str]] = {
        name: []
        for name in (
            "reachable", "score", "vulnerable", "security_strength_bits", "post_quantum",
            "certificate_expiry_days", "findings", "vulnerabilities", "profile_conformance",
            "profile_not_assessed",
        )
    }
    for result in report.results:
        where = {"target": str(result.target), "ip": result.ip or ""}
        samples["reachable"].append(_sample("endpoint_reachable", 1 if result.ok else 0, **where))
        if not result.ok:
            continue
        samples["vulnerable"].append(
            _sample("endpoint_vulnerable", 1 if result.vulnerabilities else 0, **where)
        )
        if result.score is not None:
            samples["score"].append(
                _sample(
                    "endpoint_score", result.score, **where,
                    grade=result.grade or "", verdict=result.verdict.value,
                )
            )
        strength = result.security_strength
        if strength is not None and strength.effective_bits is not None:
            samples["security_strength_bits"].append(
                _sample("endpoint_security_strength_bits", strength.effective_bits, **where)
            )
        ready = result.post_quantum in (PostQuantumStatus.READY, PostQuantumStatus.ENFORCED)
        samples["post_quantum"].append(_sample("endpoint_post_quantum", int(ready), **where))
        leaf = result.certificate.leaf if result.certificate is not None else None
        if leaf is not None and leaf.not_after is not None:
            # From the moment the endpoint was observed, like the expiry calendar: a
            # reanalysed report must not age its certificates by the time on the shelf.
            seen = observed_at(result) or time.time()
            days = int((leaf.not_after - seen) // _SECONDS_PER_DAY)
            samples["certificate_expiry_days"].append(
                _sample("endpoint_certificate_expiry_days", days, **where)
            )
        for severity, count in finding_counts(result).items():
            samples["findings"].append(
                _sample("endpoint_findings", count, **where, severity=severity.value)
            )
        for severity, count in vulnerability_counts(result).items():
            samples["vulnerabilities"].append(
                _sample("endpoint_vulnerabilities", count, **where, severity=severity.value)
            )
        for entry in result.compliance:
            assessed = entry.status is not ComplianceStatus.NOT_ASSESSED
            samples["profile_conformance"].append(
                _sample(
                    "endpoint_profile_conformance", int(entry.conforms), **where,
                    profile=entry.profile_id,
                )
            )
            samples["profile_not_assessed"].append(
                _sample(
                    "endpoint_profile_not_assessed", int(not assessed), **where,
                    profile=entry.profile_id,
                )
            )

    families = (
        ("reachable", "1 if the endpoint responded."),
        ("score", "Endpoint score, 0-100."),
        ("vulnerable", "1 if a known vulnerability matched."),
        ("security_strength_bits", "Effective security strength in bits (NIST SP 800-57)."),
        ("post_quantum", "1 when a hybrid post-quantum key exchange is offered."),
        (
            "certificate_expiry_days",
            "Days from the observation to the leaf certificate's expiry (negative: expired).",
        ),
        ("findings", "Findings on this endpoint, by severity."),
        (
            "vulnerabilities",
            "Vulnerabilities on this endpoint, by severity (active probes included only "
            "when the scan ran them -- see scan_active_probes).",
        ),
        (
            "profile_conformance",
            "1 when the endpoint conforms to the profile; 0 when it fails it or the scan "
            "could not check every requirement -- see endpoint_profile_not_assessed.",
        ),
        ("profile_not_assessed", "1 when the profile could not be assessed on this endpoint."),
    )
    for key, help_text in families:
        lines += _family(f"{_PREFIX}_endpoint_{key}", help_text, samples[key])

    by_profile: List[str] = []
    for tally in profile_tallies(report).values():
        for status, servers in (
            (ComplianceStatus.PASS.value, tally.passed),
            (ComplianceStatus.FAIL.value, tally.failed),
            (ComplianceStatus.NOT_ASSESSED.value, tally.not_assessed),
        ):
            by_profile.append(
                _sample("scan_profile_endpoints", len(servers), profile=tally.profile_id,
                        status=status)
            )
    lines += _family(
        f"{_PREFIX}_scan_profile_endpoints", "Endpoints per profile and conformance status.",
        by_profile,
    )
    lines.append("# EOF")
    return "\n".join(lines) + "\n"
