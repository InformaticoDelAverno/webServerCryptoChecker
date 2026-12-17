"""Loading and querying the editable policy in ``data/algorithms.json``.

Data, not code: which TLS version, cipher suite, group or signature is
recommended, weak or insecure lives in a JSON file, and so do the weights and
the grade scale. Changing the criterion is editing that file, on a server at
three in the morning if need be, not shipping a new release.
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .i18n import DEFAULT_LANGUAGE, NotAJSONObjectError, TranslatableError, Translator
from .messages import MESSAGES
from .models import CATEGORY_ORDER, Category, Severity
from .targets import shown
from .tls.constants import cipher_suite_tags

_VALID_CATEGORIES = {category.value for category in Category}
_CONDITION_KEYS = {"protocol", "cipher_tag", "version", "observed", "all", "any", "not"}
#: The conditions a grade cap may be keyed on (see ``assessment._apply_caps``). A cap
#: whose name is not here would never fire, which is a safety limit vanishing
#: without a word, so the loader refuses it.
GRADE_CAP_NAMES = frozenset({
    "any_insecure_offered", "any_weak_offered", "sslv2_supported", "sslv3_supported",
    "no_tls12_or_higher",
    "weak_protocol_supported", "certificate_invalid", "self_signed",
    "tls_compression", "no_secure_renegotiation", "scan_incomplete",
    "critical_vulnerability", "high_vulnerability", "active_vulnerability_confirmed",
    "certificate_not_retrieved",
})


def _validate_detection(condition: Any, vulnerability_id: str) -> None:
    where = f"vulnerabilities.{vulnerability_id}.detection"
    keys = _CONDITION_KEYS & set(_check(condition, "object", where))
    if len(keys) != 1:
        raise PolicyError(
            "err.policy.detection_node",
            f"vulnerability {vulnerability_id}: each detection node needs exactly one of "
            f"{', '.join(sorted(_CONDITION_KEYS))}",
            id=vulnerability_id,
            keys=", ".join(sorted(_CONDITION_KEYS)),
        )
    key = next(iter(keys))
    # What each node holds: a name where a name goes, nodes where nodes go -- a list
    # where a protocol name goes is a policy of another shape, not a crash of the match.
    _check(condition[key], _NODE_KINDS.get(key, "text"), f"{where}.{key}")
    if key == "version":
        _validate_version_rule(condition["version"], vulnerability_id)
    elif key == "cipher_tag" and not isinstance(condition.get("protocols", []), list):
        raise PolicyError(
            "err.policy.detection_shape",
            f"vulnerability {vulnerability_id}: malformed detection rule (cipher_tag.protocols)",
            id=vulnerability_id,
            detail="cipher_tag.protocols",
        )
    elif key == "observed":
        from .vulnerabilities import OBSERVATIONS  # local: vulnerabilities imports models only

        if condition["observed"] not in OBSERVATIONS:
            # An observation nobody makes would never match: a vulnerability reported as
            # "not affected" for want of a measurement that does not exist.
            raise PolicyError(
                "err.policy.detection_shape",
                f"vulnerability {vulnerability_id}: malformed detection rule (observed)",
                id=vulnerability_id,
                detail="observed",
            )
    elif key in ("all", "any"):
        for sub in condition[key]:
            _validate_detection(sub, vulnerability_id)
    elif key == "not":
        _validate_detection(condition["not"], vulnerability_id)


def _validate_version_rule(rule: Any, vulnerability_id: str) -> None:
    """A version rule names a product and at least one window of parseable versions:
    a window that cannot be read would silently never match, which is a missed
    vulnerability reported as "not affected"."""
    from .vulnerabilities import version_key  # local: vulnerabilities imports models only

    def refuse(detail: str) -> PolicyError:
        return PolicyError(
            "err.policy.detection_shape",
            f"vulnerability {vulnerability_id}: malformed detection rule ({detail})",
            id=vulnerability_id,
            detail=detail,
        )

    if not isinstance(rule, dict) or not str(rule.get("product", "")).strip():
        raise refuse("version.product")
    # The scope of an advisory: only Windows builds, only DTLS. Any other value would be a
    # scope nobody checks -- the entry silently held against every server, or never.
    if rule.get("platform", "windows") != "windows":
        raise refuse("version.platform")
    if rule.get("transport", "dtls") != "dtls":
        raise refuse("version.transport")
    windows = rule.get("affected")
    if not isinstance(windows, list) or not windows:
        raise refuse("version.affected")
    for window in windows:
        if not isinstance(window, dict) or version_key(str(window.get("introduced", ""))) is None:
            raise refuse("version.affected.introduced")
        fixed = str(window.get("fixed", ""))
        if fixed and version_key(fixed) is None:
            raise refuse("version.affected.fixed")


class PolicyError(TranslatableError):
    """The policy file could not be read, parsed or validated.

    It complains by ``key`` and ``fields`` (see
    :class:`~.i18n.TranslatableError`): the policy is edited by an operator who
    may well be reading the tool in Spanish, and a validation message composed
    here could only ever be in one language.
    """


#: What each detection node holds besides a name (``protocol``, ``cipher_tag``,
#: ``observed``): the version rule is read by :func:`_validate_version_rule`.
_NODE_KINDS = {"all": "list", "any": "list", "not": "object", "version": "any"}

#: The largest whole number the policy may give a weight, a bit count or a threshold:
#: far beyond any real one, and small enough that no arithmetic on it overflows.
_WHOLE_LIMIT = 10**6

_KIND_ENGLISH = {
    "score": "a whole number from 0 to 100, or null",
    "whole": f"a whole number from 0 to {_WHOLE_LIMIT}",
    "positive": f"a whole number from 1 to {_WHOLE_LIMIT}",
    "pair": "a list of two values",
}


#: The policy versions this build reads; a policy without one is read as the first.
POLICY_SCHEMA_VERSIONS = ("1.0",)


def _whole(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _check(value: Any, kind: str, field_name: str) -> Any:
    """``value`` if it is of ``kind``, else :class:`PolicyError` naming the field: every
    member a scan, a listing or a report reads is of the type it is read as, so an edit
    that puts a number where a list goes is refused when the policy is read, never
    found later as a traceback in the middle of a scan (norm 59)."""
    integer = isinstance(value, int) and not isinstance(value, bool)
    # Of the type it is read as at all: anything else is said in the words every
    # reader of this tool uses for it (R21-03), never by Python's name for the type.
    typed = {
        "any": True,
        "object": isinstance(value, dict),
        "list": isinstance(value, list),
        "text": isinstance(value, str),
        "number": (integer or isinstance(value, float)) and math.isfinite(value),
        "score": value is None or integer,
        "whole": integer,
        "positive": integer,
        "pair": isinstance(value, list),
    }[kind]
    if not typed:
        raise PolicyError(
            "err.policy.type.field",
            f"the field '{field_name}' holds a value of a type that is not expected",
            field=field_name,
        )
    # Of the right type and out of its range (or a list of another length).
    accepted = {
        "score": value is None or _whole(value, 0, 100),
        "whole": _whole(value, 0, _WHOLE_LIMIT),
        "positive": _whole(value, 1, _WHOLE_LIMIT),
        "pair": isinstance(value, list) and len(value) == 2,
    }.get(kind, True)
    if not accepted:
        raise PolicyError(f"err.policy.type.{kind}",
                          f"field '{field_name}' must be {_KIND_ENGLISH[kind]}", field=field_name)
    return value


def _check_entries(data: Dict[str, Any], table: str, key: str) -> None:
    """A table of classified names (protocols, groups, signatures)."""
    for index, entry in enumerate(_check(data.get(table, []), "list", table)):
        where = f"{table}[{index}]"
        _check(entry, "object", where)
        for name in (key, "category"):
            _check(entry.get(name), "text", f"{where}.{name}")
        _check(entry.get("note", ""), "text", f"{where}.note")


def _check_strength(strength: Any) -> None:
    """``security_strength``: the bit tables and the levels."""
    _check(strength, "object", "security_strength")
    _check(strength.get("reference", ""), "text", "security_strength.reference")
    for table, first in (("symmetric", "text"), ("hash", "text")):
        for index, pair in enumerate(
            _check(strength.get(table, []), "list", f"security_strength.{table}")
        ):
            where = f"security_strength.{table}[{index}]"
            _check(pair, "pair", where)
            _check(pair[0], first, f"{where}[0]")
            _check(pair[1], "whole", f"{where}[1]")
    asymmetric = _check(strength.get("asymmetric", {}), "object", "security_strength.asymmetric")
    for name, bits in _check(asymmetric.get("named", {}), "object",
                             "security_strength.asymmetric.named").items():
        _check(bits, "whole", f"security_strength.asymmetric.named.{name}")
    _check(asymmetric.get("ec_divisor", 2), "positive", "security_strength.asymmetric.ec_divisor")
    for index, pair in enumerate(_check(asymmetric.get("rsa_thresholds", []), "list",
                                        "security_strength.asymmetric.rsa_thresholds")):
        where = f"security_strength.asymmetric.rsa_thresholds[{index}]"
        _check(pair, "pair", where)
        _check(pair[0], "whole", f"{where}[0]")
        _check(pair[1], "whole", f"{where}[1]")
    for index, level in enumerate(_check(strength.get("levels", []), "list",
                                         "security_strength.levels")):
        where = f"security_strength.levels[{index}]"
        _check(level, "object", where)
        _check(level.get("min_bits"), "whole", f"{where}.min_bits")
        for name in ("id", "label", "description"):
            _check(level.get(name, ""), "text", f"{where}.{name}")


def _check_types(data: Dict[str, Any]) -> None:
    """Every member of a policy is of the type it is read as (see :func:`_check`)."""
    version = _check(data.get("schema_version", POLICY_SCHEMA_VERSIONS[0]), "text",
                     "schema_version")
    if version not in POLICY_SCHEMA_VERSIONS:
        # Of the right type and not a version this build reads (R23): said as written.
        raise PolicyError("err.policy.schema", f"unsupported schema_version {version}",
                          found=shown(version))
    metadata = _check(data.get("metadata", {}), "object", "metadata")
    for name in ("name", "version", "description"):
        _check(metadata.get(name, ""), "text", f"metadata.{name}")
    for position, reference in enumerate(_check(metadata.get("references", []), "list",
                                                "metadata.references")):
        _check(reference, "text", f"metadata.references[{position}]")
    for name, spec in _check(data.get("categories", {}), "object", "categories").items():
        _check(spec, "object", f"categories.{name}")
        _check(spec.get("score"), "score", f"categories.{name}.score")
        _check(spec.get("label", ""), "text", f"categories.{name}.label")
    for table, key in (("protocols", "id"), ("groups", "name"), ("signatures", "name")):
        _check_entries(data, table, key)
    for tag, value in _check(data.get("cipher_tag_categories", {}), "object",
                             "cipher_tag_categories").items():
        _check(value, "text", f"cipher_tag_categories.{tag}")
    scoring = _check(data.get("scoring", {}), "object", "scoring")
    for name, weight in _check(scoring.get("class_weights", {}), "object",
                               "scoring.class_weights").items():
        _check(weight, "whole", f"scoring.class_weights.{name}")
    for index, grade in enumerate(_check(scoring.get("grades", []), "list", "scoring.grades")):
        _check(grade, "object", f"scoring.grades[{index}]")
        _check(grade.get("grade"), "text", f"scoring.grades[{index}].grade")
        if "min" in grade:  # absent, the scale is out of order (_validate_scale says it)
            _check(grade["min"], "number", f"scoring.grades[{index}].min")
    for name, grade in _check(scoring.get("grade_caps", {}), "object",
                              "scoring.grade_caps").items():
        _check(grade, "text", f"scoring.grade_caps.{name}")
    _check_strength(data.get("security_strength", {}))
    for index, entry in enumerate(_check(data.get("vulnerabilities", []), "list",
                                         "vulnerabilities")):
        where = f"vulnerabilities[{index}]"
        _check(entry, "object", where)
        for name, default in (("id", None), ("name", ""), ("severity", None),
                              ("description", ""), ("remediation", ""), ("affects", "server")):
            _check(entry.get(name, default), "text", f"{where}.{name}")
        for position, reference in enumerate(_check(entry.get("references", []), "list",
                                                    f"{where}.references")):
            _check(reference, "text", f"{where}.references[{position}]")


@dataclass
class Classification:
    """The policy's opinion of one algorithm, version or property."""

    category: Category
    tags: List[str] = field(default_factory=list)
    note: str = ""


def worst_category(categories: List[Category]) -> Optional[Category]:
    """The worst scored category present, or ``None`` if none are scored.

    Informational and unknown do not count: a server is graded on the things
    the policy actually has an opinion about, and 'the worst thing on offer' is
    what an attacker gets to negotiate.
    """
    scored = [category for category in categories if category in CATEGORY_ORDER]
    if not scored:
        return None
    return max(scored, key=CATEGORY_ORDER.index)


def _validate_scale(
    grades: List[Dict[str, Any]], caps: Dict[str, str], rank: Dict[str, int]
) -> None:
    """The grade scale must cover every score down to 0, best first, and every cap
    must name a known condition and a grade of the scale. A scale without a floor
    leaves a low score with no letter; a cap to a letter the scale does not have
    used to compare as the best grade, so it never capped anything."""
    minimums = [grade.get("min") for grade in grades]
    if any(not isinstance(value, (int, float)) for value in minimums) or minimums != sorted(
        minimums, reverse=True  # type: ignore[type-var]
    ):
        raise PolicyError(
            "err.policy.grade_order",
            "the grade scale must go from the best grade to the worst, each with a numeric 'min'",
        )
    if minimums[-1] != 0:
        raise PolicyError(
            "err.policy.grade_floor",
            f"the lowest grade of the scale must start at 0, not at {minimums[-1]}",
            value=minimums[-1],
        )
    for name, grade in caps.items():
        if name not in GRADE_CAP_NAMES:
            raise PolicyError(
                "err.policy.unknown_cap",
                f"grade cap '{name}' is not a condition the tool evaluates; the conditions "
                f"are: {', '.join(sorted(GRADE_CAP_NAMES))}",
                name=name,
                names=", ".join(sorted(GRADE_CAP_NAMES)),
            )
        if grade not in rank:
            raise PolicyError(
                "err.policy.cap_grade",
                f"grade cap '{name}' caps at '{grade}', which is not a grade of the scale",
                name=name,
                value=grade,
            )


def default_policy_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "algorithms.json"


#: The environment variable that names a policy file, first in the search order.
ENV_VAR = "WEB_CRYPTO_CHECKER_CONFIG"


def candidate_policy_paths() -> List[Path]:
    """Every place a policy is looked for when ``--config`` names none, in order.

    1. ``$WEB_CRYPTO_CHECKER_CONFIG``
    2. ``./web-crypto-checker.json`` in the current directory
    3. ``~/.config/web-crypto-checker/algorithms.json``
    4. ``/etc/web-crypto-checker/algorithms.json``
    5. the copy bundled with the package

    The same order, and the same idea, as the sibling checkers: a host keeps one
    policy for every run without repeating ``--config`` on each command line.
    """
    candidates: List[Path] = []
    env_value = os.environ.get(ENV_VAR)
    if env_value:
        candidates.append(Path(env_value).expanduser())
    candidates.append(Path.cwd() / "web-crypto-checker.json")
    candidates.append(Path.home() / ".config" / "web-crypto-checker" / "algorithms.json")
    candidates.append(Path("/etc/web-crypto-checker/algorithms.json"))
    candidates.append(default_policy_path())
    return candidates


def find_policy_path(explicit: Optional[Path] = None) -> Optional[Path]:
    """The policy file a run uses: ``explicit`` when given, otherwise the first
    candidate that exists -- or ``None`` when only the bundled copy is left, which
    is what every loader already falls back to."""
    if explicit is not None:
        return explicit
    for candidate in candidate_policy_paths()[:-1]:
        if candidate.is_file():
            return candidate
    return None


def _category(value: str, kind: str, name: str) -> Category:
    """The category ``value`` names, or complain about the ``kind`` of entry that
    used it (a protocol, a group, a signature, a cipher tag) and its ``name``.

    The kind travels in the KEY rather than as an argument because it is a word,
    and a word has to be translated: one catalogue entry per kind is what lets
    the complaint read as a sentence in either language.
    """
    if value not in _VALID_CATEGORIES:
        raise PolicyError(
            f"err.policy.category.{kind}",
            f"{kind.replace('_', ' ')} '{name}': '{value}' is not a valid category",
            name=name,
            value=value,
        )
    return Category(value)


class Policy:
    """The algorithm database and scoring rules, loaded from JSON."""

    def __init__(self, data: Dict[str, Any], source: Optional[Path] = None) -> None:
        _check_types(data)
        self._metadata: Dict[str, Any] = data.get("metadata", {})
        self.source: Path = source or default_policy_path()
        """The file this policy was read from (the bundled copy when none was named)."""
        self.schema_version: str = str(data.get("schema_version", ""))

        self._category_scores: Dict[str, Optional[int]] = {}
        for name, spec in data.get("categories", {}).items():
            self._category_scores[name] = spec.get("score")

        self._protocols = self._index(data.get("protocols", []), "id", "protocol")
        self._groups = self._index(data.get("groups", []), "name", "group")
        self._signatures = self._index(data.get("signatures", []), "name", "signature")

        self._cipher_tag_categories: Dict[str, Category] = {}
        for tag, value in data.get("cipher_tag_categories", {}).items():
            self._cipher_tag_categories[tag] = _category(value, "cipher_tag", tag)

        scoring = data.get("scoring", {})
        self._class_weights: Dict[str, int] = {
            key: int(weight) for key, weight in scoring.get("class_weights", {}).items()
        }
        self._grades: List[Dict[str, Any]] = list(scoring.get("grades", []))
        if not self._grades:
            raise PolicyError("err.policy.no_grades", "policy has no grade scale")
        self._grade_caps: Dict[str, str] = dict(scoring.get("grade_caps", {}))
        self._grade_rank = {grade["grade"]: index for index, grade in enumerate(self._grades)}
        _validate_scale(self._grades, self._grade_caps, self._grade_rank)

        self._security_strength: Dict[str, Any] = dict(data.get("security_strength", {}))
        self._vulnerabilities: List[Dict[str, Any]] = list(data.get("vulnerabilities", []))
        for entry in self._vulnerabilities:
            try:
                Severity(entry["severity"])
            except ValueError as exc:
                # The ValueError's own text names the enum class, which is an
                # implementation detail and untranslatable; the severity that
                # was written is what the operator needs to see.
                raise PolicyError(
                    "err.policy.bad_severity",
                    f"vulnerability {entry['id']}: '{entry['severity']}' is not a valid severity",
                    id=entry["id"],
                    value=entry["severity"],
                ) from exc
            _validate_detection(entry["detection"], entry["id"])

    @staticmethod
    def _index(entries: List[Dict[str, Any]], key: str, kind: str) -> Dict[str, Classification]:
        table: Dict[str, Classification] = {}
        for entry in entries:
            table[entry[key]] = Classification(
                category=_category(entry["category"], kind, entry[key]),
                note=entry.get("note", ""),
            )
        return table

    @classmethod
    def load(cls, path: Optional[Path] = None, language: str = DEFAULT_LANGUAGE) -> Policy:
        """Load the policy, optionally overlaying a language's translatable prose.

        ``language`` other than English loads ``data/i18n/algorithms.<language>.json``
        and merges its prose (category labels, security-strength level labels and
        descriptions, and each vulnerability's name/description/remediation, plus the
        metadata prose) onto the loaded data, keyed by the same ids. A missing, broken
        or partial overlay silently falls back to English; ids, enum codes and
        algorithm names are never translated.
        """
        location = path or default_policy_path()
        try:
            data = json.loads(location.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise NotAJSONObjectError("the document is not a JSON object")
        except (OSError, ValueError, RecursionError) as exc:
            # ValueError covers broken JSON, bytes that are not UTF-8 and a document
            # that is not an object; RecursionError, one nested beyond the parser's
            # stack. Each is said as such, never as Python's exception (norm 59).
            raise PolicyError(
                "err.policy.unreadable",
                f"cannot read the policy {location}: {exc}",
                path=location,
                reason=exc,
            ) from exc
        overlay = _language_overlay(language)
        try:
            # The types first, so a member of another type is named (R21-03) before the
            # language overlay walks the document and trips on it.
            _check_types(data)
            bundled = location.resolve() == default_policy_path()
            if overlay is not None:
                _apply_overlay_to_raw(data, overlay, bundled=bundled)
            if bundled:
                # The built-in policy is shown as the default one, in the reader's
                # language; the file says its name alone, so an exported copy -- a
                # policy of the user's from then on -- never claims to be it (R23).
                data["metadata"] = {**data.get("metadata", {}), "name": Translator(
                    language, MESSAGES)("pol.default_name", name=data.get(
                        "metadata", {}).get("name", ""))}
            return cls(data, location)
        except PolicyError as exc:
            # A value the policy cannot hold (a category nobody defined, a scale out of
            # order): said after the file it is in, like every other unreadable policy.
            raise PolicyError(
                "err.policy.unreadable",
                f"cannot read the policy {location}: {exc}",
                path=location,
                reason=exc,
            ) from exc
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:
            # An object whose members are not what a policy holds (a list where a
            # table goes, a table without its key): a document of another shape.
            raise PolicyError(
                "err.policy.shape",
                f"cannot read the policy {location}: does not have the shape of a scoring policy",
                path=location,
            ) from exc

    # -- classification -------------------------------------------------- #

    def classify_protocol(self, protocol_id: str) -> Classification:
        return self._protocols.get(protocol_id) or Classification(Category.UNKNOWN)

    def classify_group(self, name: str) -> Classification:
        return self._groups.get(name) or Classification(Category.UNKNOWN)

    def classify_signature(self, name: str) -> Classification:
        return self._signatures.get(name) or Classification(Category.UNKNOWN)

    def classify_cipher(self, name: str) -> Classification:
        if name.upper().startswith("UNKNOWN-"):
            # A code point the tool cannot name has no shape to read; it is unknown,
            # never "acceptable" for lacking a DHE in a name it does not have.
            return Classification(Category.UNKNOWN, [])
        tags = cipher_suite_tags(name)
        categories = [
            self._cipher_tag_categories[tag] for tag in tags if tag in self._cipher_tag_categories
        ]
        return Classification(worst_category(categories) or Category.UNKNOWN, tags)

    # -- scoring --------------------------------------------------------- #

    def category_score(self, category: Category) -> Optional[int]:
        return self._category_scores.get(category.value)

    def class_weight(self, key: str) -> int:
        return self._class_weights.get(key, 0)

    def grade_for(self, score: int) -> str:
        return str(
            next(
                (grade["grade"] for grade in self._grades if score >= grade["min"]),
                self._grades[-1]["grade"],
            )
        )

    @property
    def grade_ladder(self) -> List[str]:
        """Every grade of the scale, best first: the order a summary sorts them in."""
        return [str(grade["grade"]) for grade in self._grades]

    def grade_caps(self) -> Dict[str, str]:
        return dict(self._grade_caps)

    def vulnerabilities(self) -> List[Dict[str, Any]]:
        return [dict(entry) for entry in self._vulnerabilities]

    # -- what the policy has an opinion about ---------------------------- #
    #
    # ``classify_*`` answers about one name the scan found. These answer the
    # other half of the question -- which names the policy knows at all -- which
    # is what ``--explain`` needs to resolve an identifier without a scan.

    def protocols(self) -> Dict[str, Classification]:
        return dict(self._protocols)

    def groups(self) -> Dict[str, Classification]:
        return dict(self._groups)

    def signatures(self) -> Dict[str, Classification]:
        return dict(self._signatures)

    def cipher_tags(self) -> Dict[str, Category]:
        return dict(self._cipher_tag_categories)

    def security_strength(self) -> Dict[str, Any]:
        return self._security_strength

    def worse_grade(self, first: str, second: str) -> str:
        """The lower of two grades, by their position in the scale (both are grades of
        the scale: the loader refuses a cap to any other letter)."""
        if self._grade_rank[second] > self._grade_rank[first]:
            return second
        return first

    def grade_ceiling(self, grade: str) -> int:
        """The highest score a grade can stand for: 100 for the best one, one below the
        next better grade's minimum otherwise. A score capped to a grade is reported at
        no more than this, so a mean of scores cannot climb back over the cap."""
        position = self._grade_rank[grade]
        if position == 0:
            return 100
        return int(self._grades[position - 1]["min"]) - 1

    @property
    def metadata(self) -> Dict[str, Any]:
        return dict(self._metadata)

    def report_metadata(self) -> Dict[str, Any]:
        """What a report records about the policy that judged it: its name and
        version, the schema it was written in and the file it was read from --
        enough to tell, months later, which criterion a grade was given under."""
        return {
            "name": self._metadata.get("name", ""),
            "version": self._metadata.get("version", ""),
            "schema_version": self.schema_version,
            "source": str(self.source),
        }

    def describe(self, t: Optional[Translator] = None) -> List[str]:
        """A human-readable summary of the loaded scoring policy (for ``--show-policy``).

        Lists where the policy came from, the category scores, the class weights, the
        grade scale and the caps, and how many protocols, groups, signatures and cipher
        tags it classifies, by category -- so an operator can see the criteria the grade
        rests on, or confirm a ``--config`` override, without reading the JSON. The
        labels are in ``t``'s language (English by default); the data is as written."""
        t = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
        name = f"{self._metadata.get('name', 'algorithms')} {self._metadata.get('version', '')}"
        scores = ", ".join(
            f"{_label(t, 'rep.category.', category)}={'-' if score is None else score}"
            for category, score in self._category_scores.items()
        )
        weights = ", ".join(
            f"{_label(t, 'rep.class.', key)}={weight}"
            for key, weight in self._class_weights.items()
        )
        scale = " ".join(f"{grade['grade']}>={grade['min']}" for grade in self._grades)
        caps = ", ".join(f"{key}->{grade}" for key, grade in self._grade_caps.items())
        lines = [
            t("pol.desc.name", name=name.strip()),
            t("pol.desc.source", path=self.source),
            t("pol.desc.schema", version=self.schema_version or "-"),
            t("pol.desc.categories", scores=scores),
            t("pol.desc.weights", weights=weights),
            t("pol.desc.scale", scale=scale),
            t("pol.desc.caps", caps=caps or t("pol.desc.none")),
        ]
        # Each table counts in its own noun's gender ("2 protocolos inseguros", "6
        # etiquetas inseguras"): the agreement lives in the catalogue, the order is the
        # categories' own, from the best down.
        tables = (
            ("pol.desc.protocols", "m", [entry.category for entry in self._protocols.values()]),
            ("pol.desc.groups", "m", [entry.category for entry in self._groups.values()]),
            ("pol.desc.signatures", "m", [entry.category for entry in self._signatures.values()]),
            ("pol.desc.cipher_tags", "f", list(self._cipher_tag_categories.values())),
        )
        for key, gender, categories in tables:
            breakdown = ", ".join(
                _counted_category(t, gender, category, categories.count(category))
                for category in Category
                if category in categories
            )
            lines.append(t(key, n=len(categories), breakdown=breakdown or "-"))
        lines.append(t("pol.desc.vulnerabilities", n=len(self._vulnerabilities)))
        return lines


def _label(t: Translator, prefix: str, name: str) -> str:
    """A category or a class as ``--show-policy`` names it: by its label in ``t``'s
    language; a name this build has no label for (a policy written for another
    version) as it was written."""
    key = prefix + name
    return t(key) if t.has(key) else name


def _counted_category(t: Translator, gender: str, category: Category, n: int) -> str:
    """``n`` entries of one category, the adjective agreeing with the number and with
    the table's noun (``gender``: ``m`` or ``f``)."""
    form = "one" if n == 1 else "many"
    return t(f"pol.desc.count.{gender}.{category.value}_{form}", n=n)


# --------------------------------------------------------------------------- #
# Language overlay (data-level i18n)
# --------------------------------------------------------------------------- #


def _language_overlay(language: str) -> Optional[Dict[str, Any]]:
    """The prose overlay for ``language`` (Spanish etc.), or None for English.

    Lives beside the bundled policy at ``data/i18n/algorithms.<language>.json`` and
    is keyed by stable identifiers (category key, level id, vulnerability id). It is
    defensive: a missing file, an unreadable one, invalid JSON or a non-object all
    return None so English stays the fallback, and a partial overlay is valid.
    """
    if language == DEFAULT_LANGUAGE:
        return None
    path = default_policy_path().parent / "i18n" / f"algorithms.{language}.json"
    if not path.is_file():
        return None
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _overlay_fields(entry: Dict[str, Any], translation: Any, fields: Sequence[str]) -> None:
    """Copy each present, non-empty translated field onto ``entry`` in place."""
    if isinstance(translation, dict):
        for name in fields:
            if translation.get(name):
                entry[name] = translation[name]


def _overlay_by_id(
    entries: Any, translations: Any, fields: Sequence[str], key: str = "id"
) -> None:
    """Overlay a list of dicts (vulnerabilities, protocols...) by matching ``key``.

    ``key`` is what identifies an entry in its section: ``id`` for vulnerabilities
    and protocols, ``name`` for groups and signatures.
    """
    if not isinstance(entries, list) or not isinstance(translations, dict):
        return
    for entry in entries:
        if isinstance(entry, dict):
            _overlay_fields(entry, translations.get(entry.get(key)), fields)


def _apply_overlay_to_raw(raw: Dict[str, Any], overlay: Dict[str, Any],
                          bundled: bool = True) -> None:
    """Swap the translatable prose in the raw policy for the overlay's, in place.

    Only human prose is touched; keys, ids, enum codes and algorithm names stay as
    written. Anything the overlay omits keeps its English text. The policy's own name
    and description are the bundled policy's, and translated only for it (``bundled``):
    a policy of the user's keeps the name it was given, never presented as the default
    one (R22).
    """
    categories = overlay.get("categories") or {}
    for key, value in (raw.get("categories") or {}).items():
        if isinstance(value, dict):
            _overlay_fields(value, categories.get(key), ("label",))

    levels = overlay.get("security_strength_levels") or {}
    for level in (raw.get("security_strength") or {}).get("levels") or []:
        if isinstance(level, dict):
            _overlay_fields(level, levels.get(level.get("id")), ("label", "description"))

    _overlay_by_id(
        raw.get("vulnerabilities"),
        overlay.get("vulnerabilities"),
        ("name", "description", "remediation"),
    )

    # The per-algorithm note ("Deprecated by RFC 8996.", "SHA-1 signature.") is
    # prose too, and it is printed beside the algorithm in the report. Left out
    # of the overlay it came out in English inside a Spanish audit.
    _overlay_by_id(raw.get("protocols"), overlay.get("protocols"), ("note",))
    _overlay_by_id(raw.get("groups"), overlay.get("groups"), ("note",), key="name")
    _overlay_by_id(raw.get("signatures"), overlay.get("signatures"), ("note",), key="name")

    metadata = overlay.get("metadata")
    if bundled and isinstance(metadata, dict) and isinstance(raw.get("metadata"), dict):
        _overlay_fields(raw["metadata"], metadata, ("name", "description"))
