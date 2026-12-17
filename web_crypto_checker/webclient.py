"""A tiny plaintext HTTP/1.1 client for the revocation checks (OCSP and CRL).

OCSP responders and CRL distribution points are nearly always plain ``http://``,
so this GETs or POSTs to one and returns the response body. Deliberately minimal:
no redirects, no TLS; a chunked body is put back together, strictly (RFC 9112 7.1) --
just enough to fetch a DER blob from a URL the certificate itself named.

The URL comes from the scanned server, so the host goes through
:func:`~web_crypto_checker.egress.vet` first: a deployment that refuses internal
addresses refuses them here too, and connects to the address it checked.
"""

from __future__ import annotations

import ipaddress
import re
from typing import List, Optional, Tuple
from urllib.parse import quote

from . import egress, netio
from .models import is_ip_literal

#: The prefix of every refusal of a URL before anything is sent: the URL is the scanned
#: server's, so a caller can tell "it named nothing usable" from "the fetch failed".
UNUSABLE_URL = "the URL is not usable: "

#: How a non-2xx answer is reported (the status code follows).
HTTP_STATUS = "the server answered HTTP status "
#: How every failure of :func:`http_request` starts (see :func:`is_fetch_failure`).
MALFORMED_HTTP = "malformed HTTP response"
#: At most this many plain-HTTP URLs of one kind (caIssuers, OCSP, CRL) of one certificate
#: are fetched: they are alternatives, and a certificate naming two hundred of them at a
#: host that never answers would otherwise hold the scan for minutes.
MAX_URLS_PER_KIND = 4
#: And at most this many fetches for one scanned address, every kind and certificate
#: together.
MAX_FETCHES = 24
FETCH_BUDGET_SPENT = "the fetches allowed for this address are spent"
URLS_NOT_TRIED = "URLs not tried: "
_FETCH_ERRORS = (
    HTTP_STATUS,
    UNUSABLE_URL,
    "the URL is not plain HTTP",
    "cannot resolve ",
    "connection failed: ",
    "network error: ",
    MALFORMED_HTTP,
    FETCH_BUDGET_SPENT,
    URLS_NOT_TRIED,
)


def capped(urls: List[str]) -> Tuple[List[str], int]:
    """The URLs of one kind to try, in order -- every one that is not plain HTTP (refused
    without a byte sent) and the first :data:`MAX_URLS_PER_KIND` that are -- and how many
    were left out."""
    tried: List[str] = []
    http = 0
    for url in urls:
        if url[:7].lower() == "http://":
            if http == MAX_URLS_PER_KIND:
                continue
            http += 1
        tried.append(url)
    return tried, len(urls) - len(tried)


def not_tried(count: int) -> str:
    """Why the URLs past the cap were not fetched."""
    return f"{URLS_NOT_TRIED}{count} beyond the first {MAX_URLS_PER_KIND}"
#: One DNS label (letters, digits, hyphens and the underscore some CAs use), 1-63 octets.
_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
#: What may stay as written in the path and query; everything else is percent-encoded.
_PATH_SAFE = "/?=&%:;,+@!$'()*~-._"


def is_fetch_failure(error: str) -> bool:
    """Whether ``error`` is one :func:`http_request` returns: the URL named nothing usable,
    or the fetch did not get an HTTP answer -- the question was not asked, as opposed to an
    answer that says nothing (an OCSP response that is not authentic, a CRL out of date)."""
    return error.startswith(_FETCH_ERRORS) or error.endswith(egress.REFUSAL_SUFFIX)


def parse_http_url(url: str) -> Tuple[Optional[Tuple[str, int, str, str]], Optional[str]]:
    """``((host, port, authority, request_target), None)`` for a plain ``http://`` URL that is
    safe to put in a request, or ``(None, why)``. The authority is the URL's own, as a
    browser sends it in ``Host``.

    The URL comes from the scanned server's certificate (AIA, OCSP, CRL), so nothing in it
    may reach the request as written: a CR or LF would end the request line and let the
    server choose the method, headers and body this client sends to any host and port
    (R3-B-01). Every byte must be visible ASCII (RFC 3986 2: no control character, space,
    DEL or byte above 0x7E), the authority is a host name or IP literal and an optional
    port 1-65535 (no user information), and the path is percent-encoded, never copied.
    """
    if any(not 0x21 <= ord(char) <= 0x7E for char in url):
        return None, UNUSABLE_URL + "a control character, a space or a non-ASCII byte"
    if url[:7].lower() != "http://":
        return None, "the URL is not plain HTTP"
    rest = url[7:].split("#", 1)[0]
    cut = min((i for i in (rest.find("/"), rest.find("?")) if i >= 0), default=len(rest))
    authority, target = rest[:cut], rest[cut:]
    if "@" in authority:
        return None, UNUSABLE_URL + "user information in the authority"
    if authority.startswith("["):
        host, bracket, port_text = authority[1:].partition("]")
        if not bracket or (port_text and not port_text.startswith(":")):
            return None, UNUSABLE_URL + "a bad host"
        port_text = port_text[1:] if port_text else ""
        try:
            if ipaddress.ip_address(host).version != 6:
                raise ValueError(host)
        except ValueError:
            return None, UNUSABLE_URL + "a bad host"
    else:
        host, colon, port_text = authority.partition(":")
        if colon and not port_text:
            return None, UNUSABLE_URL + "a bad port"
        name = host[:-1] if host.endswith(".") else host
        if not name or len(name) > 253 or not all(
            _LABEL.fullmatch(label) for label in name.split(".")
        ):
            return None, UNUSABLE_URL + "a bad host"
    if port_text and not (
        port_text.isascii() and port_text.isdigit() and 1 <= int(port_text) <= 65535
    ):
        return None, UNUSABLE_URL + "a bad port"
    port = int(port_text) if port_text else 80
    if not target.startswith("/"):
        target = "/" + target
    return (host, port, authority, quote(target, safe=_PATH_SAFE)), None


def _dns_override_in_force() -> bool:
    """Whether this thread's scan named its own DNS resolver (``--dns-server``)."""
    from . import dns  # here: dns imports the PKI layer, which imports this module

    return dns.configured_resolvers() is not None


def http_request(
    url: str, method: str, timeout: float, body: bytes = b"", content_type: str = ""
) -> Tuple[Optional[bytes], Optional[str]]:
    """Fetch ``url``; return ``(response_body, error)`` with exactly one set."""
    parsed, refusal = parse_http_url(url)
    if parsed is None:
        return None, refusal
    journal = netio.current()
    if journal is not None:
        if journal.fetches >= MAX_FETCHES:
            return None, FETCH_BUDGET_SPENT
        journal.fetches += 1
    host, port, authority, target = parsed
    lines = [f"{method} {target} HTTP/1.1", f"Host: {authority}", "Connection: close"]
    if body:
        lines += [f"Content-Type: {content_type}", f"Content-Length: {len(body)}"]
    # Every line is visible ASCII by construction (the method and content type are this
    # module's callers' constants), so ascii() cannot fail and nothing else can slip in.
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body

    if _dns_override_in_force() and not is_ip_literal(host):
        # --dns-server: the URL's host is resolved by the resolver the caller chose.
        from . import dns

        addresses, error = dns.query_addresses(host, timeout=timeout)
        if not addresses:
            return None, f"cannot resolve {host}: {error}"
        host = addresses[0]
    destination, refusal = egress.vet(host, port)
    if destination is None:
        return None, refusal
    try:
        sock = netio.connect((destination, port), timeout)
    except OSError as exc:  # the host and port were checked above: only the network is left
        return None, f"connection failed: {exc}"
    try:
        sock.settimeout(timeout)
        sock.sendall(request)
        received = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            received += chunk
    except OSError as exc:
        return None, f"network error: {exc}"
    finally:
        sock.close()

    return _body(bytes(received))


def _body(raw: bytes) -> Tuple[Optional[bytes], Optional[str]]:
    """The body of an HTTP/1.x response, or why there is none to read.

    Only a 2xx answer carries the CRL, the OCSP response or the certificate asked for:
    any other status (a 404 page, a 503 from a responder that is down) is a fetch that
    failed, not a document that says something, and the question stays unasked. A
    chunked body is put back together before it is read."""
    from .http_layer import ChunkError, _dechunk  # the HTTP layer imports what imports this

    head, separator, body = raw.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].split(b" ")
    if not separator or len(status) < 2 or not status[0].startswith(b"HTTP/1."):
        return None, MALFORMED_HTTP
    if not (status[1].isdigit() and status[1].startswith(b"2") and len(status[1]) == 3):
        return None, HTTP_STATUS + status[1].decode("ascii", "replace")[:3]
    chunked = any(
        line.lower().startswith(b"transfer-encoding:") and b"chunked" in line.lower()
        for line in head.split(b"\r\n")[1:]
    )
    if not chunked:
        return body, None
    try:
        return _dechunk(body), None
    except ChunkError as exc:
        # Not an answer at all: the question stays unasked (a failed fetch), never "good".
        return None, f"{MALFORMED_HTTP}: {exc}"
