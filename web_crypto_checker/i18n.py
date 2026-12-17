"""Language selection and a tiny translation engine (English, Spanish of Spain).

The tool is bilingual. English is the default; Spanish is selected with
``--lang es`` or by a Spanish system locale (``LANG``/``LC_ALL`` starting with
``es``), unless ``--lang`` overrides it. The message catalogs live in
``messages.py`` as ``{key: {"en": ..., "es": ...}}``; a test checks that every
key has both languages, so 'complete in both' is enforced rather than hoped for.

:class:`TranslatableError` is the same idea for errors. A module that validates
input has no business choosing a language -- it does not know who will read the
complaint, or whether anybody will -- so it raises an error whose identity is a
catalogue key plus the data that fills it, and whoever prints it decides the
language with :meth:`Translator.error`.
"""

# This module is intentionally kept generic and portable.

from __future__ import annotations

import errno
import json
import os
import re
import string
from typing import Any, Dict, List, Mapping, Optional

#: The languages the tool ships. English first: it is the default and the
#: fallback when a Spanish string is somehow missing.
LANGUAGES = ("en", "es")
DEFAULT_LANGUAGE = "en"

#: The system errors a reader meets reading or writing a file, by errno, said in the
#: reader's words (norm 59); any other keeps the system's text, in parentheses.
_ERRNO_KEYS: Dict[Optional[int], str] = {
    errno.ENOENT: "err.file.missing",
    errno.EACCES: "err.file.denied",
    errno.EPERM: "err.file.denied",
    errno.EISDIR: "err.file.directory",
    errno.ENOTDIR: "err.file.not_directory",
    # What creating the directories of a path meets when one of them is a file: the
    # file asked for does not exist, part of its path is not a directory (R19-01).
    errno.EEXIST: "err.file.not_directory",
    errno.ENOSPC: "err.file.no_space",
    errno.EROFS: "err.file.read_only",
    errno.ENAMETOOLONG: "err.file.name_too_long",
    errno.ELOOP: "err.file.loop",
}

#: Environment variables that name the system locale, most specific first.
_LOCALE_VARS = ("LC_ALL", "LC_MESSAGES", "LANG")


def resolve_language(
    explicit: Optional[str] = None, env: Optional[Mapping[str, str]] = None
) -> str:
    """Pick the language: an explicit choice wins, then a Spanish locale, else English.

    ``explicit`` is the value of ``--lang`` (or None). ``env`` defaults to the
    process environment. A locale like ``es_ES.UTF-8`` selects Spanish; anything
    else, including an unset or ``C`` locale, stays English.
    """
    if explicit is not None:
        choice = explicit.lower()
        if choice in LANGUAGES:
            return choice
        # A short form such as 'es_ES' or 'en-GB' is accepted by its prefix.
        if choice[:2] in LANGUAGES:
            return choice[:2]
        return DEFAULT_LANGUAGE
    environ = os.environ if env is None else env
    for var in _LOCALE_VARS:
        value = environ.get(var, "")
        if value[:2].lower() == "es":
            return "es"
    return DEFAULT_LANGUAGE


def number_too_long(exc: BaseException) -> bool:
    """Whether ``exc`` is Python refusing to convert a number of more digits than it
    converts (thousands of them, in a JSON document or an argument)."""
    return isinstance(exc, ValueError) and "integer string conversion" in str(exc)


class NotAJSONObjectError(ValueError):
    """A document that parsed as JSON but is not the object the reader expects (a
    list, a number): :meth:`Translator.reason` says it as such, never as Python's
    ``'list' object has no attribute ...`` (norm 59)."""


class TranslatableError(Exception):
    """An error whose identity is a catalogue key, not a sentence in English.

    The modules that read what the user typed -- the target grammar, the policy
    file -- raise these. Each carries ``key``, the catalogue entry that says the
    same thing in every language, and ``fields``, the data that fills its
    ``{placeholders}``: a specification, a path, a port number. The reason is
    twofold. A caller can now recognise an error by its key rather than by
    matching its text, which is the only stable way to handle one by program;
    and the text can be produced in the reader's language at the point where it
    is printed, which is the only place that knows what that language is.

    ``str(exc)`` stays English on purpose: a library user who never builds a
    :class:`Translator` still reads a sentence, and so does a traceback.
    """

    def __init__(self, key: str, english: str, **fields: Any) -> None:
        super().__init__(english)
        self.key = key
        # Not ``args``: BaseException owns that name and coerces whatever is put
        # there into a tuple, so the mapping would not survive the assignment.
        self.fields: Dict[str, Any] = fields


def _contracted(template: str, fields: Mapping[str, object]) -> str:
    """``template`` filled with ``fields``, with Spanish's contractions: where it says
    «de {what}» or «a {what}» and ``what`` starts with the article «el», the two join --
    «depende del algoritmo», never «depende de el algoritmo». Only at a placeholder: what
    the catalogue writes itself is already right, and the data is never touched."""
    formatter = string.Formatter()
    out: List[str] = []
    for literal, name, spec, conversion in formatter.parse(template):
        value = ""
        if name is not None:
            field = fields[name]
            value = format(formatter.convert_field(field, conversion) if conversion else field,
                           spec or "")
            for preposition, joined in (("de ", "del "), ("a ", "al ")):
                if value.startswith("el ") and (
                    literal == preposition or literal.endswith(" " + preposition)
                ):
                    literal, value = literal[: -len(preposition)] + joined, value[3:]
                    break
        out += [literal, value]
    return "".join(out)


class Translator:
    """Turns a message key into text in the chosen language.

    Callable: ``t("key")`` or ``t("key", name="x")`` for a string with
    ``{name}`` placeholders. A missing key returns the key itself (so a gap is
    visible, never a crash); a key present in English but not Spanish falls back
    to English.
    """

    def __init__(self, language: str, catalog: Dict[str, Dict[str, str]]):
        self.language = language if language in LANGUAGES else DEFAULT_LANGUAGE
        self._catalog = catalog

    def __call__(self, key: str, **kwargs: object) -> str:
        entry = self._catalog.get(key)
        if entry is None:
            return key
        text = entry.get(self.language) or entry.get(DEFAULT_LANGUAGE) or key
        if not kwargs:
            return text
        return _contracted(text, kwargs) if self.language == "es" else text.format(**kwargs)

    def error(self, exc: BaseException) -> str:
        """The text of an exception in this language.

        A :class:`TranslatableError` whose key the catalogue knows is rendered
        from the catalogue, with its data filled in (an exception among the data, the
        system's or the parser's reason, in this language: :meth:`reason`). Anything
        else -- an exception from another module, a key nobody has translated
        yet -- comes back as it stands, which is English, because there is nothing
        to look up.
        """
        if isinstance(exc, TranslatableError) and self.has(exc.key):
            fields = {
                name: self.reason(value) if isinstance(value, BaseException) else value
                for name, value in exc.fields.items()
            }
            return self(exc.key, **fields)
        return str(exc)

    def reason(self, exc: BaseException) -> str:
        """Why a file could not be read or written, in this language (norm 59).

        A common system error (no such file, permission denied, a directory, a path
        through something that is not one, no space, a read-only file system...) in the reader's
        words; any other system error behind words of its own with the system's text
        in parentheses. A file that is not JSON says where the parser stopped, one
        that is not UTF-8 says so; anything else the parser refused is JSON it cannot
        read: never the text of a Python exception as the reason.
        """
        if isinstance(exc, TranslatableError):
            # A refusal of the tool's own behind the sentence of the file it is in (a
            # policy value the loader does not accept): its own words, translated.
            return self.error(exc)
        if isinstance(exc, OSError):
            key = _ERRNO_KEYS.get(exc.errno)
            if key is not None:
                return self(key)
            return self("err.file.os_other", detail=exc.strerror or str(exc))
        if isinstance(exc, json.JSONDecodeError):
            return self("err.file.not_json", line=exc.lineno, column=exc.colno)
        if isinstance(exc, UnicodeDecodeError):
            return self("err.file.not_utf8")
        if isinstance(exc, RecursionError):
            return self("err.file.too_deep")
        if isinstance(exc, NotAJSONObjectError):
            return self("err.file.not_object")
        if number_too_long(exc):
            return self("err.file.number_too_long")
        # Any other ValueError of the parser.
        return self("err.file.not_json_plain")

    def has(self, key: str) -> bool:
        """Whether the catalogue carries ``key`` at all (in any language).

        For an overlay that translates a literal only when a key exists for it --
        a built-in plugin's prose -- and otherwise keeps the literal as written.
        """
        return key in self._catalog


#: A key or a group named by its size the way every report stores it, in English
#: (``RSA 2048-bit``, ``DHE 2048-bit``): the stored name is what ``--compare`` matches
#: on, so it stays as it is and only its display is translated.
_SIZED = re.compile(r"(?<![\w-])([A-Za-z][\w-]*) (\d+)-bit\b")

#: The stored placeholders of a certificate key the tool could not name.
_UNNAMED = (("unknown key", "rep.alg.unknown_key"),
            ("unknown signature", "rep.alg.unknown_signature"))


def sized_algorithm(name: str, t: Translator) -> str:
    """``name`` as the reader's language says it: ``RSA 2048-bit`` is «RSA de 2048
    bits» in Spanish, through the one key every report uses for a key size."""
    text = _SIZED.sub(
        lambda match: t("rep.con.key_bits", type=match.group(1), bits=match.group(2)), name
    )
    for stored, key in _UNNAMED:
        text = text.replace(stored, t(key))
    return text
