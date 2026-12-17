"""Reading a saved JSON report: the one reader ``--compare`` and ``--reanalyse`` share.

Both modes read a report this tool wrote, and a document that is not one has to be
refused by both in the same words, for the same fields, in the same order (R23): two
readers with two validators is how one of them comes to accept what the other refuses.
So the whole document is checked here, once, before either mode looks at it; what each
mode does next is extraction from a document known to have the shape of a report.

What is refused, and why, is said as the reason of the mode's own sentence ("cannot read
the reference report X: ..." / "cannot read the report to reanalyse X: ..."):

* a document of another tool, or of another shape (no report object, results that are
  not a list, a result that is not an object or names no endpoint): it does not look
  like a report of this tool;
* a report without ``schema_version``, one whose version is not text (the type this tool
  writes), or one this build cannot read;
* a field of a type it cannot hold, by its path in the document;
* a port outside 1-65535.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Tuple, get_type_hints

from . import PRODUCT_NAME
from .i18n import TranslatableError
from .models import FieldShapeError, TargetResult, from_jsonable
from .pki.certificates import SIGNATURE_NOTE_CODES
from .targets import shown, valid_host_name

__all__ = [
    "OBSERVED_FIELDS",
    "SUPPORTED_SCHEMA_VERSIONS",
    "CompareError",
    "ReportShapeError",
    "TargetShapeError",
    "as_recorded",
    "check_document",
    "check_results",
    "check_target",
    "load_document",
    "read_report",
]

#: The document versions this build can read. A report written by a newer build
#: may record an observation under a name this one does not know, and reading it
#: anyway would mean judging with part of the evidence while looking complete.
SUPPORTED_SCHEMA_VERSIONS = ("1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7")

#: The fields of a saved result that are OBSERVATIONS: what the scan saw on the
#: wire, in the certificate or in DNS. Everything else a result carries -- the
#: findings, the score, the grade, the verdict, the recommendations, the
#: conformance -- is a judgement, and a reanalysis recomputes every one of them
#: rather than carrying it forward. That is the whole point: carry the evidence,
#: never the conclusion.
OBSERVED_FIELDS: Tuple[str, ...] = (
    "target",
    "status",
    "error",
    "ip",
    "duration_ms",
    "scanned_at",
    "protocols",
    "cipher_suites",
    "groups",
    "signature_algorithms",
    "certificate",
    "alternate_certificate",
    "features",
    "http",
    "websocket",
    "sse",
    "http2",
    "mtls",
    "grpc",
    "caa",
    "dane",
    "https_record",
    "post_quantum",
    "compression",
    "http3_reachable",
    "http3_negotiation",
    "quic_versions",
    "sslv2_export_ciphers",
    "http3_port",
    "active_probes",
    "incomplete",
    "unmeasured",
    "unmeasured_detail",
)

#: The annotation of every field of a result, resolved once: it is what tells the
#: rebuilder what shape each saved value has to come back as.
RESULT_HINTS: Dict[str, Any] = get_type_hints(TargetResult)

#: A signature note by the code a 1.6 or later document gives it.
_SIGNATURE_NOTES = {code: note for note, code in SIGNATURE_NOTE_CODES.items()}

#: The names a report of this tool gives it: the product's, and the command's that
#: earlier builds wrote.
_TOOL_NAMES = (PRODUCT_NAME, "web-crypto-checker")

#: What the provenance of a report says of the scan, as text (or nothing).
_PROVENANCE = ("started_at", "tool", "version", "command_line")


class CompareError(TranslatableError):
    """A saved report could not be read, or is not a report: ``--compare``'s baseline
    or a report ``--reanalyse`` judges again, each named as what it is (R18-01)."""


class TargetShapeError(TranslatableError):
    """A saved target that is not one this tool writes: malformed (no host or port, a field
    of another type) or naming a port no server can listen on (R22). The reason a saved
    report cannot be read, the same for ``--compare`` and ``--reanalyse``."""


class ReportShapeError(TranslatableError):
    """Why a document is not a report this build can read: not a report of this tool,
    no schema_version, or one this build does not read. A reason, said after the
    sentence of the mode that read the file."""


def _not_report() -> ReportShapeError:
    return ReportShapeError("err.report.not_report", "does not look like a report of this tool")


#: The fields of a saved target besides its host and port, and whether each may be null.
_TARGET_TEXT = {"scheme": False, "path": False, "sni": True, "label": True, "source": True,
                "spec": True}

_MAX_PORT = 65535


def check_target(target: Any, where: str) -> Dict[str, Any]:
    """Refuse a saved target (``where`` is its path in the document) that is not one this
    tool writes, with :class:`TargetShapeError`: one that is not an object, has no host or
    no port, a host that is not a host name (empty, an empty label, a space or a control
    character: R23), or holds a field of another type does not look like a report of this
    tool; a port outside 1-65535 is out of range. A target the scan could not understand
    (``spec``) keeps what was typed as its host. The target itself comes back when it is
    one."""
    if (not isinstance(target, dict) or not isinstance(target.get("host"), str)
            or type(target.get("port")) is not int
            or any(not isinstance(target[name], str) and not (nullable and target[name] is None)
                   for name, nullable in _TARGET_TEXT.items() if name in target)):
        raise TargetShapeError("err.report.not_report", "does not look like a report of this tool")
    if not 1 <= target["port"] <= _MAX_PORT:
        raise TargetShapeError("err.report.port_range", f"{where}.port: port out of range",
                               field=f"{where}.port")
    return target


def as_recorded(node: Any) -> Any:
    """``node`` as the scan recorded it: a 1.6 or later document says its errors and
    signature notes in the report's language and keeps the originals beside them
    (``error_detail``; the note's code in ``signature_note_id``, or in
    ``signature_note_code`` as 1.6 named it), which are what is read."""
    if isinstance(node, list):
        return [as_recorded(item) for item in node]
    if not isinstance(node, dict):
        return node
    recorded = {key: as_recorded(value) for key, value in node.items()}
    if "error_detail" in recorded:
        recorded["error"] = recorded["error_detail"]
    code = recorded.get("signature_note_id", recorded.get("signature_note_code"))
    if isinstance(code, str):
        recorded["signature_note"] = _SIGNATURE_NOTES.get(code, code)
    return recorded


def load_document(path: Path, purpose: str = "compare") -> Dict[str, Any]:
    """Read a JSON report file whole, as a JSON object; ``purpose`` (``compare`` or
    ``reanalyse``) is the operation a refusal names: a reanalysis has no baseline."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        # ValueError covers a JSON syntax error and bytes that are not UTF-8;
        # RecursionError, a document nested deeper than the parser's stack. The
        # reason is the exception itself, said in the reader's words when printed.
        raise CompareError(
            f"err.{purpose}.unreadable", f"cannot read {path}: {exc}", path=path, reason=exc
        ) from exc
    if not isinstance(data, dict):
        raise CompareError(
            f"err.{purpose}.not_report", f"{path} does not contain a report", path=path
        )
    return data


def read_report(path: Path, purpose: str) -> Dict[str, Any]:
    """The document at ``path``, read and checked whole (:func:`check_document`), or
    :class:`CompareError` with the sentence of ``purpose`` and the reason."""
    document = load_document(path, purpose)
    try:
        check_document(document)
    except (ReportShapeError, TargetShapeError, FieldShapeError) as exc:
        raise CompareError(f"err.{purpose}.unreadable", f"cannot read {path}: {exc}",
                           path=path, reason=exc) from exc
    return document


def check_document(document: Dict[str, Any]) -> None:
    """Refuse a document that is not a report this build reads, with the reason: in this
    order, a report object of this tool, its schema_version, its provenance, its
    results."""
    report = document.get("report")
    if not isinstance(report, dict) or report.get("tool", PRODUCT_NAME) not in _TOOL_NAMES:
        raise _not_report()
    if "schema_version" not in document:
        raise ReportShapeError("err.report.schema_absent", "has no schema_version")
    version = document["schema_version"]
    if not isinstance(version, str):
        # This tool writes it as text ("1.7"): a number is not a version it wrote.
        raise FieldShapeError("schema_version")
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ReportShapeError("err.report.schema", f"unsupported schema_version {version}",
                               found=shown(version))
    for name in _PROVENANCE:
        # Repeated in the provenance of a reanalysis, as text: never True or {} in it.
        if report.get(name) is not None and not isinstance(report[name], str):
            raise FieldShapeError(f"report.{name}")
    check_results(report, "report.")


def check_results(report: Dict[str, Any], prefix: str = "") -> None:
    """Refuse results that are not a report's: not a list, a result that is not an object
    or names no endpoint (not a report of this tool), or a field of another type, by its
    path from ``prefix``. An empty list is a report of nothing, and valid."""
    results = report.get("results")
    if not isinstance(results, list):
        raise _not_report()
    for index, result in enumerate(results):
        where = f"{prefix}results[{index}]"
        if not isinstance(result, dict):
            raise _not_report()
        target = check_target(result.get("target"), f"{where}.target")
        recorded = as_recorded(result)
        for name in OBSERVED_FIELDS:
            if name in recorded:
                from_jsonable(RESULT_HINTS[name], recorded[name], f"{where}.{name}")
        # A host that is not a host name (empty, an empty label, a space or a control
        # character: R23) is not one this tool scans -- unless the entry is a target the
        # scan could not understand, which keeps what was typed (``spec``, or before 1.5
        # only its error).
        understood = target.get("spec") is None and not (
            recorded.get("error") or "").startswith("invalid target")
        if understood and not valid_host_name(target["host"]):
            raise _not_report()
        _check_judgements(result, where)


def _text(holder: Dict[str, Any], name: str, where: str) -> None:
    """``holder[name]`` is text, or absent or null."""
    if holder.get(name) is not None and not isinstance(holder[name], str):
        raise FieldShapeError(f"{where}.{name}")


def _objects(holder: Dict[str, Any], name: str, where: str) -> list:
    """``holder[name]`` as a list of objects (empty when absent or null)."""
    value = holder.get(name)
    if value is None:
        return []
    if not isinstance(value, list):
        raise FieldShapeError(f"{where}.{name}")
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise FieldShapeError(f"{where}.{name}[{index}]")
    return value


def _named(item: Dict[str, Any], key: str, at: str) -> None:
    """``item[key]`` names it (an id, a profile): present, or the document is not a
    report; text, never null."""
    if key not in item:
        raise _not_report()
    if not isinstance(item[key], str):
        raise FieldShapeError(f"{at}.{key}")


def _check_judgements(result: Dict[str, Any], where: str) -> None:
    """The judgements a saved result carries that a reader shows (its grade, the titles of
    its findings, the names of its algorithms and of its profiles, the evidence of its
    vulnerabilities): of the type the tool writes, or refused by their path."""
    _text(result, "grade", where)
    for collection, label in (("findings", "title"), ("vulnerabilities", "name")):
        for index, item in enumerate(_objects(result, collection, where)):
            at = f"{where}.{collection}[{index}]"
            _named(item, "id", at)
            _text(item, label, at)
            evidence = item.get("evidence")
            # Evidence is what the server showed, in words: anything else would be shown
            # as Python writes it (None, True) in the report.
            if evidence is not None and (not isinstance(evidence, list) or not all(
                    isinstance(line, str) for line in evidence)):
                raise FieldShapeError(f"{at}.evidence")
    for index, assessment in enumerate(_objects(result, "assessments", where)):
        at = f"{where}.assessments[{index}]"
        _text(assessment, "key", at)
        for number, algorithm in enumerate(_objects(assessment, "algorithms", at)):
            _text(algorithm, "name", f"{at}.algorithms[{number}]")
    for index, entry in enumerate(_objects(result, "compliance", where)):
        at = f"{where}.compliance[{index}]"
        _named(entry, "profile_id", at)
        _text(entry, "name", at)
        _text(entry, "status", at)
