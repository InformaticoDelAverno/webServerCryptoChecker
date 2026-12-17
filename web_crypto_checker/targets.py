"""Parsing of the target specifications accepted on the command line.

Supported forms::

    example.com                 # default port 443
    example.com:8443
    https://example.com/path    # scheme and path are kept
    http://example.com          # default port 80
    192.0.2.10
    192.0.2.10:8443
    [2001:db8::1]:443           # IPv6 with an explicit port
    2001:db8::1                 # bare IPv6, default port
    admin@example.com           # the user part is ignored

A host given without a port is expanded across every port in ``ports`` (from
``-p``), so "one host, several ports" produces one target per port. A host that
names its own port keeps it and is not expanded.

Files use one target per line. ``#`` starts a comment; anything after the first
whitespace-separated token becomes the target's label.
"""

from __future__ import annotations

import re
import sys
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, TextIO, Tuple
from urllib.parse import quote

from .i18n import TranslatableError, Translator
from .models import Target, is_ip_literal

__all__ = [
    "DEFAULT_PORT",
    "TargetError",
    "build_targets",
    "invalid_target",
    "parse_ports",
    "parse_target",
    "read_target_file",
    "shown",
    "valid_host_name",
]

DEFAULT_PORT = 443
_SCHEME_PORTS = {"https": 443, "http": 80}
_MAX_PORT = 65535


class TargetError(TranslatableError, ValueError):
    """Raised when a target specification cannot be understood.

    It complains by ``key`` and ``fields`` (see
    :class:`~.i18n.TranslatableError`), never in prose composed here: this
    module has no idea what language the reader wants, and the spec it is
    holding is data, not a sentence. Still a ``ValueError``, so callers that
    only care that the input was bad keep working.

    ``source`` names where the specification was read -- ``"<file>:<line>"`` --
    when it came from an inventory file, and is ``None`` for one typed on the
    command line. It stays a field of its own rather than being glued onto the
    message, so each language can lay the two out however it wants to.
    """

    def __init__(self, key: str, english: str, **fields: object) -> None:
        # What was typed is shown cut short when it is overlong, and with its control
        # characters escaped (R22, R23): a target of thousands of characters is named by
        # its first ones, never repeated whole, and nothing typed reaches the terminal
        # as an escape sequence.
        super().__init__(key, english, **{
            name: shown(value) if name in _TYPED and isinstance(value, str) else value
            for name, value in fields.items()
        })
        self.source: Optional[str] = None
        #: The target as it was written, when the error is about one (the report keeps
        #: it as written); the reason (the message) never repeats it.
        self.spec: Optional[str] = None


#: The fields of a :class:`TargetError` that hold what was typed.
_TYPED = frozenset({"value", "port", "sni"})


def invalid_target(error: TargetError, t: Translator) -> str:
    """``'X' is not a valid target (reason)`` in ``t``'s language: what was typed, cut
    short and escaped, the reason and, for a line of an inventory, where it was read --
    the same form for every target that is not one (R23)."""
    reason = t.error(error)
    spec = shown(error.spec or "")
    if error.source:
        return t("err.target.invalid_at", spec=spec, reason=reason, source=error.source)
    return t("err.target.invalid", spec=spec, reason=reason)


@dataclass(frozen=True)
class _Spec:
    """A parsed specification, before the port is resolved to a number."""

    scheme: str
    scheme_explicit: bool
    host: str
    port: Optional[int]
    path: str


def parse_ports(text: str) -> List[int]:
    """Parse a ``-p`` value such as ``443,8443`` into a list of port numbers."""
    ports: List[int] = []
    for piece in text.split(","):
        token = piece.strip()
        if not token:
            continue
        try:
            ports.append(_parse_port(token))
        except TargetError as exc:
            raise TargetError("err.target.bad_ports", f"invalid ports '{text}': {exc}",
                              value=text, reason=exc) from exc
    if not ports:
        raise TargetError("err.target.no_ports", f"no port numbers in '{text}'", value=text)
    return ports


def parse_target(
    spec: str,
    default_port: int = DEFAULT_PORT,
    sni: Optional[str] = None,
    label: Optional[str] = None,
    source: Optional[str] = None,
) -> Target:
    """Turn one specification string into a single :class:`~.models.Target`."""
    check_sni(sni)
    parsed = _parse_spec(spec)
    port = parsed.port if parsed.port is not None else _default_port(parsed, default_port)
    return Target(
        host=parsed.host,
        port=port,
        scheme=parsed.scheme,
        sni=sni,
        path=parsed.path,
        label=label,
        source=source,
    )


def _default_port(parsed: _Spec, fallback: int) -> int:
    """The port to use when the specification named none.

    An explicit scheme fixes the port it implies; a bare host takes the caller's
    fallback, which is 443 unless ``-p`` supplied something else.
    """
    if parsed.scheme_explicit:
        return _SCHEME_PORTS[parsed.scheme]
    return fallback


def _parse_spec(spec: str) -> _Spec:
    """Split a specification into scheme, host, optional port and path; a
    :class:`TargetError` names the specification in its ``spec``."""
    try:
        return _parse(spec)
    except TargetError as exc:
        exc.spec = spec
        raise


def _parse(spec: str) -> _Spec:
    text = spec.strip()
    if not text:
        raise TargetError("err.target.empty", "empty target")

    scheme = "https"
    scheme_explicit = False
    for candidate in ("https://", "http://"):
        if text.lower().startswith(candidate):
            scheme = candidate[:-3]
            scheme_explicit = True
            text = text[len(candidate) :]
            break

    path = "/"
    slash = text.find("/")
    if slash >= 0:
        # slash >= 0 means text[slash:] starts with '/', so it is never empty.
        path = _request_path(text[slash:])
        text = text[:slash]

    if "@" in text:
        _user, _, text = text.rpartition("@")
        if not text:
            raise _bad_name()

    host, port = _split_host_port(text)

    # Empty, with an empty label, a space or a control character: one reason for all,
    # the same in the whole family (R23).
    if not host or any(character.isspace() for character in host):
        raise _bad_name()
    _check_host_name(host)
    # The port range is enforced in _parse_port, the single place a port number
    # is produced, so there is no second check to drift out of step with it.

    return _Spec(scheme=scheme, scheme_explicit=scheme_explicit, host=host, port=port, path=path)


#: What may stay as written in a request path; everything else is percent-encoded.
_PATH_SAFE = "/?=&%:;,+@!$'()*~-._"
#: One DNS label as it goes on the wire (letters, digits, hyphens, the underscore some
#: services use); an IDN is checked after its IDNA encoding.
_WIRE_LABEL = re.compile(r"[A-Za-z0-9_-]+")


def _controls(text: str) -> bool:
    """Whether ``text`` holds a control character (C0, DEL, C1) or a line or paragraph
    separator: what would end a request line or a header and start another (R4-B-02)."""
    return any(unicodedata.category(char) in ("Cc", "Zl", "Zp") for char in text)


def not_text(text: str) -> bool:
    """Whether ``text`` holds a lone surrogate (what a command line in a UTF-8 locale makes
    of a byte that is not UTF-8, or a JSON ``\\ud800``): it has no UTF-8 encoding, so it
    can go in no request and no file (R5-B-03)."""
    return any(unicodedata.category(char) == "Cs" for char in text)


def _request_path(path: str) -> str:
    """The path of a target as it goes in the request line: a control character is
    refused (a CR or LF would let the target smuggle a second request or headers to the
    server), the fragment is dropped (a browser never sends it), and anything outside the
    characters a request target may carry -- a space, a non-ASCII character -- is
    percent-encoded, never copied (R4-B-02)."""
    if _controls(path):
        raise TargetError(
            "err.target.path_control", "the path has a control character or a line break")
    if not_text(path):
        raise TargetError(
            "err.target.not_text", "a character is not text (a lone surrogate)")
    return quote(path.split("#", 1)[0], safe=_PATH_SAFE) or "/"


def wire_path(path: str) -> str:
    """``path`` as it may go in a request line (or an HTTP/2 ``:path``): percent-encoded,
    an already encoded one left as it is, so nothing in it can end the line (R4-B-02)."""
    return quote(path or "/", safe=_PATH_SAFE)


def wire_host(host: str, port: Optional[int] = None, default: int = DEFAULT_PORT) -> str:
    """``host`` as it may go in a ``Host`` header or ``:authority``: its IDNA form, with
    anything that is not a visible ASCII character left out (R4-B-02). The targets module
    refuses a host IDNA cannot encode before any request is built."""
    # The port goes with it when it is not the scheme's own (RFC 9110 7.2: the Host is the
    # authority as written, R6-BC-09): a vhost or a redirect built from it must not be
    # another site's.
    suffix = f":{port}" if port is not None and port != default else ""
    if ":" in host and is_ip_literal(host.strip("[]")):
        # An IPv6 literal goes in brackets (RFC 9110 7.2, RFC 3986 3.2.2): "Host: ::1"
        # is a header a strict server refuses, and its error page is what gets judged.
        return f"[{host.strip('[]')}]{suffix}"
    host = host if host.isascii() else host.encode("idna").decode("ascii")
    return "".join(char for char in host if "!" <= char <= "~") + suffix


def check_sni(sni: Optional[str]) -> None:
    """Refuse a server name (``--sni``) that is not a host name: it goes in the TLS
    server_name extension and in the ``Host`` header, so a control character, a space or
    anything else a DNS name cannot hold would be written into the request (R4-B-02)."""
    if sni is None:
        return
    name = sni[:-1] if sni.endswith(".") else sni
    try:
        encoded = name.encode("idna").decode("ascii") if name.isascii() is False else name
    except UnicodeError:
        encoded = ""
    labels = encoded.split(".")
    if _controls(sni) or len(encoded) > _MAX_NAME or not all(
        _WIRE_LABEL.fullmatch(label) and len(label) <= _MAX_LABEL for label in labels
    ):
        raise TargetError("err.target.bad_sni", f"invalid server name (--sni): {sni!r}",
                          sni=repr(sni))


#: RFC 1035 2.3.4: a label is at most 63 octets, a whole name at most 253 characters
#: in its dotted text form (255 octets on the wire).
_MAX_LABEL = 63
_MAX_NAME = 253


def valid_host_name(host: str) -> bool:
    """Whether ``host`` is a host name (or an address) a target could hold: not empty, no
    empty label, no space or control character -- what a saved report is read against
    too (R23)."""
    try:
        if not host or any(character.isspace() for character in host):
            raise _bad_name()
        _check_host_name(host)
    except TargetError:
        return False
    return True


def _bad_name() -> TargetError:
    return TargetError("err.target.bad_name", "invalid host name")


def _check_host_name(host: str) -> None:
    """Refuse a host name no resolver could look up: an empty label (``a..b``), a label
    longer than 63 octets, a name longer than 253 characters, or one that IDNA cannot
    encode. Caught here it is one bad target with its reason; left for ``getaddrinfo``
    it was a ``UnicodeError`` out of the resolver that ended the whole run."""
    if is_ip_literal(host.split("%", 1)[0]):
        return
    name = host[:-1] if host.endswith(".") else host
    try:
        encoded = name.encode("idna")
    except UnicodeError:
        encoded = b""  # not encodable: as bad as an empty label
    labels = encoded.split(b".")
    # On the wire every label is letters, digits, hyphens or an underscore: anything else
    # (a NUL, a control character IDNA let through) would go into the Host header.
    if len(encoded) > _MAX_NAME or any(
        not 0 < len(label) <= _MAX_LABEL or not _WIRE_LABEL.fullmatch(label.decode("ascii"))
        for label in labels
    ):
        raise _bad_name()


def _split_host_port(text: str) -> Tuple[str, Optional[int]]:
    """Split a ``host[:port]`` string, coping with IPv6 literals."""
    if text.startswith("["):
        closing = text.find("]")
        if closing < 0:
            raise TargetError("err.target.unbalanced", "unbalanced '['")
        host = text[1:closing]
        remainder = text[closing + 1 :]
        if not remainder:
            return host, None
        if not remainder.startswith(":"):
            raise TargetError("err.target.after_bracket", "unexpected text after ']'")
        return host, _parse_port(remainder[1:])

    # More than one colon means a bare IPv6 literal: there is no way to tell a
    # port apart from another group, so the whole string is the address.
    if text.count(":") > 1:
        return text, None

    if ":" in text:
        host, _, port_text = text.partition(":")
        return host, _parse_port(port_text)

    return text, None


def _parse_port(text: str) -> int:
    port_text = text.strip()
    if not port_text:
        raise TargetError("err.target.no_port", "missing port number after ':'")
    # Deliberately not str.isdigit(): that accepts superscripts and other
    # Unicode digits, which either crash int() or silently parse as a different
    # number than the one that was typed.
    if not all(character in "0123456789" for character in port_text):
        raise TargetError("err.target.bad_port", f"invalid port '{port_text}'", port=port_text)
    # A port of thousands of digits is out of range, said as such: int() would refuse
    # it with Python's own limit on conversions instead (R21-01); the target that holds
    # it is shown cut short, never as a screenful of digits.
    if len(port_text.lstrip("0")) > len(str(_MAX_PORT)) or not 1 <= int(port_text) <= _MAX_PORT:
        raise TargetError("err.target.port_range", "port out of range")
    return int(port_text)


#: How many characters of an overlong value an error shows: the first ones and an
#: ellipsis, never more than this in all.
_SHOWN = 40


def shown(text: str) -> str:
    """``text`` as an error may show it (R23): cut to its first characters and an
    ellipsis when longer than :data:`_SHOWN`, and every control character (and anything
    that is not text) escaped -- ``\\x1b``, ``\\n`` -- never written raw to a terminal."""
    cut = text if len(text) <= _SHOWN else text[: _SHOWN - 1] + "…"
    return "".join(
        repr(char)[1:-1] if unicodedata.category(char) in ("Cc", "Zl", "Zp", "Cs") else char
        for char in cut
    )


def _expand(parsed: _Spec, ports: Sequence[int], sni: Optional[str],
            label: Optional[str], source: str) -> List[Target]:
    """One target per port: the named port if any, else every port in ``ports``."""
    if parsed.port is not None:
        chosen: List[int] = [parsed.port]
    elif ports:
        chosen = list(ports)
    else:
        chosen = [_default_port(parsed, DEFAULT_PORT)]
    return [
        Target(
            host=parsed.host,
            port=port,
            scheme=parsed.scheme,
            sni=sni,
            path=parsed.path,
            label=label,
            source=source,
        )
        for port in chosen
    ]


def _lines(handle: TextIO, name: str) -> Iterable[Tuple[int, str]]:
    """The numbered lines of a target file; a file that is not UTF-8 text is an error of
    that file (R5-B-03), never a traceback that ends the run."""
    try:
        yield from enumerate(handle, start=1)
    except (UnicodeDecodeError, OSError) as exc:
        # The same sentence as any other unreadable target file, with the reason in
        # the reader's words: "no es texto UTF-8", a system error by its errno.
        raise TargetError(
            "err.target.file_unreadable", f"cannot read the targets file {name}: {exc}",
            path=name, reason=exc,
        ) from exc


def read_target_file(
    path: Path,
    ports: Sequence[int] = (),
    sni: Optional[str] = None,
) -> Tuple[List[Target], List[TargetError]]:
    """Read a target list file, returning ``(targets, errors)``.

    A single malformed line does not abort the run: the error is collected and
    reported so a long inventory can still be scanned. The errors are the
    :class:`TargetError` objects themselves, each with its ``source`` filled in,
    rather than sentences: the caller prints them in the reader's language.
    """
    targets: List[Target] = []
    errors: List[TargetError] = []

    handle: TextIO
    if str(path) == "-":
        handle = sys.stdin
        display_name = "<stdin>"
        close_handle = False
    else:
        try:
            handle = path.open("r", encoding="utf-8")
        except OSError as exc:
            raise TargetError(
                "err.target.file_unreadable",
                f"cannot read the targets file {path}: {exc}",
                path=path,
                reason=exc,
            ) from exc
        display_name = str(path)
        close_handle = True

    try:
        for number, raw_line in _lines(handle, display_name):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            fields = line.split()
            spec = fields[0]
            label = " ".join(fields[1:]) or None
            source = f"{display_name}:{number}"
            try:
                parsed = _parse_spec(spec)
            except TargetError as exc:
                # _parse_spec never names the line, so the source is always set
                # here; the error was raised inside this call and has no other
                # owner, so filling it in is not reaching into somebody's state.
                exc.source = source
                errors.append(exc)
                continue
            targets.extend(_expand(parsed, ports, sni, label, source))
    finally:
        if close_handle:
            handle.close()

    return targets, errors


def build_targets(
    specs: Sequence[str],
    files: Iterable[Path] = (),
    ports: Sequence[int] = (),
    sni: Optional[str] = None,
) -> Tuple[List[Target], List[TargetError]]:
    """Collect targets from command line arguments and files.

    Each host without its own port is expanded across ``ports``. Duplicates
    (same host and port) are removed, keeping the first occurrence so its label
    and path survive.

    The errors come back as :class:`TargetError` objects, not sentences, for the
    reason given on that class: only the caller knows who is going to read them.
    """
    check_sni(sni)
    targets: List[Target] = []
    errors: List[TargetError] = []

    for spec in specs:
        try:
            parsed = _parse_spec(spec)
        except TargetError as exc:
            errors.append(exc)
            continue
        targets.extend(_expand(parsed, ports, sni, None, "command line"))

    for path in files:
        file_targets, file_errors = read_target_file(path, ports=ports, sni=sni)
        targets.extend(file_targets)
        errors.extend(file_errors)

    seen = set()
    unique: List[Target] = []
    for target in targets:
        key = (target.host.lower(), target.port)
        if key in seen:
            continue
        seen.add(key)
        unique.append(target)

    return unique, errors
