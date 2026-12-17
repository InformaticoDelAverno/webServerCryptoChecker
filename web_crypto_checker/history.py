"""A rolling history of scans, for watching a fleet's grades over time.

Each scan appends one compact JSON line per endpoint to a file; reading them back,
grouped by endpoint, shows how a grade has moved. It is the accumulating cousin of
``--compare``: ``--compare`` diffs against a single baseline, ``--history`` keeps
the whole series so a slow drift is visible, not just the last step.

The file is written over months, by runs that can be interrupted, so it is read
tolerantly: a blank line, a truncated write or a record from somebody else's tool
is skipped rather than fatal, and a line appended after a truncated one starts on
a line of its own instead of being glued to it and lost.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .i18n import DEFAULT_LANGUAGE, TranslatableError, Translator
from .messages import MESSAGES
from .models import ScanReport

__all__ = ["HistoryError", "append", "read", "summarise", "trend"]


class HistoryError(TranslatableError):
    """The history file could not be read or written."""


def _needs_newline(path: Path) -> bool:
    """Whether the file ends in the middle of a line (an interrupted write)."""
    try:
        with path.open("rb") as handle:
            handle.seek(0, 2)
            if handle.tell() == 0:
                return False
            handle.seek(-1, 2)
            return handle.read(1) != b"\n"
    except FileNotFoundError:
        return False


def append(report: ScanReport, path: Path) -> None:
    """Append one JSON line per endpoint of ``report`` to the history at ``path``.

    The parent directory is created when it is missing. Opened in append mode so
    two scans finishing at once interleave whole lines; and when the file ends in
    the middle of a line -- a write that was cut short -- a newline goes first, so
    the new records do not join the broken one and vanish with it.
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        broken_tail = _needs_newline(path)
        with path.open("a", encoding="utf-8") as handle:
            if broken_tail:
                handle.write("\n")
            for result in report.results:
                record = {
                    "at": report.started_at,
                    "target": str(result.target),
                    "ip": result.ip or "",
                    "grade": result.grade,
                    "score": result.score,
                    "verdict": result.verdict.value,
                    "vulnerabilities": len(result.vulnerabilities),
                    # A grade of a scan that could not measure everything is not a
                    # measurement of the server: kept, and marked, so it is never read
                    # as an improvement or a regression.
                    "incomplete": bool(result.incomplete),
                }
                handle.write(json.dumps(record) + "\n")
    except OSError as exc:
        raise HistoryError(
            "err.history.write",
            f"cannot write the history file {path}: {exc}",
            path=path,
            reason=exc,
        ) from exc


def read(path: Path) -> List[Dict[str, Any]]:
    """Every record in the file, oldest first.

    A line that is blank, will not parse, or is not a record of this tool (no
    ``target``) is skipped: one truncated write must not make the rest of a
    history that took months to gather unreadable.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise HistoryError(
            "err.history.read",
            f"cannot read the history file {path}: {exc}",
            path=path,
            reason=exc,
        ) from exc
    records: List[Dict[str, Any]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):  # a broken line, or one nested beyond the stack
            continue
        if isinstance(record, dict) and isinstance(record.get("target"), str):
            _check_record(record, f"{path}:{number}")
            records.append(record)
    return records


def _number(value: Any) -> bool:
    """A finite number that is not a boolean: what a score is."""
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value))


#: What each field a record of this tool is read for may hold besides null.
_RECORD_FIELDS = (
    ("ip", lambda value: isinstance(value, str)),
    ("grade", lambda value: isinstance(value, str)),
    ("score", _number),
    ("incomplete", lambda value: isinstance(value, bool)),
)


def _check_record(record: Dict[str, Any], where: str) -> None:
    """A record of this tool whose fields are of another type is refused naming the field
    (never shown as ``True`` or ``{}`` in the movement, nor a traceback: R21)."""
    for name, accepted in _RECORD_FIELDS:
        value = record.get(name)
        if value is not None and not accepted(value):
            raise HistoryError(
                "err.history.field",
                f"cannot read the history file {where}: the field '{name}' holds a value of "
                "a type that is not expected",
                path=where,
                field=name,
            )


def _key(record: Dict[str, Any]) -> Tuple[str, str]:
    return str(record.get("target", "")), str(record.get("ip") or "")


def trend(report: ScanReport, path: Path) -> List[str]:
    """One line per current endpoint: its grade across every recorded scan, a grade of a
    scan that could not measure everything marked ``*``."""
    history = read(path)
    lines: List[str] = []
    for result in report.results:
        key = (str(result.target), result.ip or "")
        grades = [
            str(record.get("grade") or "?") + ("*" if record.get("incomplete") is True else "")
            for record in history if _key(record) == key
        ]
        lines.append(f"{result.target.display_name} [{result.ip or '-'}]: {' -> '.join(grades)}")
    return lines


def summarise(report: ScanReport, path: Path, t: Optional[Translator] = None) -> List[str]:
    """How the estate moved across the recorded scans (for ``--history-report``).

    Where ``trend`` prints the raw grade series -- grades and addresses, data with
    no sentence around it -- this reads the *movement*, and a movement has to be
    put into words: for each current endpoint, its first recorded grade against
    its last and whether its score rose or fell, plus a one-line estate roll-up.
    Direction is taken from the numeric score, so ``A`` to ``A`` with a lower
    score still reads as a regression the letter alone would hide. Those words
    come from the catalogue in ``t``'s language; ``t`` defaults to English.
    """
    t = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    series: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for record in read(path):
        series.setdefault(_key(record), []).append(record)

    lines: List[str] = []
    improved = regressed = steady = unknown = 0
    for result in report.results:
        entries = series.get((str(result.target), result.ip or ""))
        if not entries:
            continue
        first, last = entries[0], entries[-1]
        first_score, last_score = first.get("score"), last.get("score")
        if isinstance(first_score, (int, float)) and isinstance(last_score, (int, float)):
            delta = last_score - first_score
        else:
            delta = 0
        if first.get("incomplete") is True or last.get("incomplete") is True:
            # Either end saw only part of the server: its score is not a measurement.
            unknown += 1
            move = t("hist.move_not_comparable")
        elif delta > 0:
            improved += 1
            move = t("hist.move_improved", delta=delta)
        elif delta < 0:
            regressed += 1
            move = t("hist.move_regressed", delta=delta)
        else:
            steady += 1
            move = t("hist.move_steady")
        # Singular and plural are two messages, not one with "scan(s)".
        lines.append(
            t(
                "hist.line_one" if len(entries) == 1 else "hist.line_many",
                endpoint=result.target.display_name,
                ip=result.ip or "-",
                before=first.get("grade") or "?",
                after=last.get("grade") or "?",
                move=move,
                n=len(entries),
            )
        )
    lines.append(
        t("hist.estate", improved=improved, regressed=regressed, steady=steady,
          unknown=unknown)
    )
    return lines
