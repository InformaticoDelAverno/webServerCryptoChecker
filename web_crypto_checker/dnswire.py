"""The DNS wire, shared by every lookup the scan makes itself (CAA, HTTPS, DANE, DNSSEC).

Three things every query needs and none of them may get wrong:

* **The name.** A target can be an internationalised name, or something that is not
  a valid DNS name at all (an empty label, a label longer than 63 octets, a name
  longer than 255). :func:`encode_name` writes the A-label (IDNA) form and refuses
  the rest with :class:`DnsNameError`, which every caller turns into an error of
  the target instead of a traceback.
* **The answer.** A UDP answer is accepted only when it echoes the query's
  transaction ID and question and is a response (RFC 5452 4.3, 9.1); anything else
  is a stale or forged datagram and is skipped while the wait lasts. A truncated
  answer (TC) is asked again over TCP (RFC 7766).
* **The destination.** The server is an IP literal fixed once (:func:`pin`), so a
  name cannot resolve to one address when it is checked and to another when it is
  dialled; and under the deployment's restriction (:mod:`egress`) a server chosen
  by somebody else -- a resolver named in a request, a nameserver a delegation
  names -- is refused when it is internal.
"""

from __future__ import annotations

import socket
import time
from typing import List, Optional, Sequence, Tuple

from . import egress, netio

__all__ = ["DnsNameError", "encode_name", "exchange", "parse_server", "pin"]

DNS_PORT = 53
#: A server answering with more than this many datagrams that are not the answer is
#: not going to send it.
MAX_DATAGRAMS = 16
MAX_RESPONSE = 65535


class DnsNameError(ValueError):
    """A name that cannot be written as a DNS name."""


def encode_name(name: str) -> bytes:
    """``name`` as length-prefixed labels ending in a zero byte (RFC 1035 3.1).

    A Unicode label is written in its IDNA A-label form (``xn--...``). An empty
    label, a label over 63 octets or a name over 255 octets is refused.
    """
    stripped = name.rstrip(".") if name not in ("", ".") else ""
    encoded = bytearray()
    if stripped:
        for label in stripped.split("."):
            if not label:
                raise DnsNameError(f"{name!r} has an empty label")
            try:
                octets = label.encode("ascii")
            except UnicodeEncodeError:
                try:
                    octets = label.encode("idna")
                except UnicodeError as exc:
                    raise DnsNameError(f"{name!r} is not a valid name: {exc}") from exc
            if len(octets) > 63:
                raise DnsNameError(f"{name!r} has a label longer than 63 octets")
            encoded.append(len(octets))
            encoded += octets
    encoded.append(0)
    if len(encoded) > 255:
        raise DnsNameError(f"{name!r} is longer than 255 octets")
    return bytes(encoded)


def parse_server(spec: str) -> Tuple[str, int]:
    """``(host, port)`` from ``addr``, ``addr:port``, ``[v6]`` or ``[v6]:port``."""
    host, port_text = spec.strip(), ""
    if host.startswith("[") and "]" in host:
        inner, _, rest = host[1:].partition("]")
        host, port_text = inner, rest[1:] if rest.startswith(":") else ""
    elif host.count(":") == 1:
        host, _, port_text = host.partition(":")
    if not host:
        raise ValueError(f"{spec!r} names no DNS server")
    if not port_text:
        return host, DNS_PORT
    if not (port_text.isascii() and port_text.isdigit()) or not 0 < int(port_text) < 65536:
        raise ValueError(f"{spec!r} has a bad port")
    return host, int(port_text)


def pin(specs: Sequence[str]) -> List[Tuple[str, int]]:
    """Resolve each server once, to the IP literal every query will then use.

    A server whose name does not resolve is left out: its queries could only fail.
    """
    pinned: List[Tuple[str, int]] = []
    for spec in specs:
        host, port = parse_server(spec)
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_UDP)
        except (socket.gaierror, UnicodeError):
            continue
        pinned.append((str(infos[0][4][0]), port))
    return pinned


#: The response codes that are not an answer about the name (RFC 1035 4.1.1, RFC 6895 2.3).
_RCODE_NAMES = {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}


def rcode_error(response: bytes) -> Optional[str]:
    """Why ``response`` says nothing about the name, or ``None`` when it does: NOERROR is an
    answer (records, or none of that type) and NXDOMAIN a negative one; any other RCODE --
    SERVFAIL, REFUSED, ... -- means the server could not answer, never "there is none"."""
    # Too short to carry a header: not this function's to judge (its parser says malformed).
    code = response[3] & 0x0F if len(response) > 3 else 0
    if code in (0, 3):
        return None
    return f"the resolver answered {_RCODE_NAMES.get(code, f'RCODE {code}')}"


def _question_end(packet: bytes) -> int:
    """Where the (single) question of a query ends: after its name, type and class."""
    offset = 12
    while offset < len(packet) and packet[offset] != 0:
        offset += 1 + packet[offset]
    return offset + 5


def answers(query: bytes, response: bytes) -> bool:
    """Whether ``response`` is the answer to ``query``: same ID, a response, the same
    question (names compared without regard to case, RFC 4343)."""
    end = _question_end(query)
    return (
        len(response) >= end
        and response[:2] == query[:2]
        and bool(response[2] & 0x80)
        and response[4:6] == query[4:6]
        and response[12:end].lower() == query[12:end].lower()
    )


def _family(host: str) -> int:
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def _tcp_exchange(host: str, port: int, query: bytes, timeout: float) -> Optional[bytes]:
    from . import netio  # the bounded connection every probe uses

    try:
        sock = netio.connect((host, port), timeout, max_bytes=MAX_RESPONSE + 2)
    except OSError:
        return None
    try:
        sock.sendall(len(query).to_bytes(2, "big") + query)
        data = bytearray()
        while len(data) < 2 or len(data) < 2 + int.from_bytes(data[:2], "big"):
            chunk = sock.recv(4096)
            if not chunk:
                return None
            data += chunk
    except OSError:
        return None
    finally:
        sock.close()
    response = bytes(data[2 : 2 + int.from_bytes(data[:2], "big")])
    return response if answers(query, response) else None


def exchange(
    server: Tuple[str, int], query: bytes, timeout: float, vet: bool = False
) -> Tuple[Optional[bytes], Optional[str]]:
    """Send ``query`` to ``server`` and return ``(answer, error)``, exactly one set.

    ``vet`` subjects the server to the deployment's restriction: the resolvers a
    request named and the nameservers a delegation named are other people's
    choices, the system resolver is the deployment's own.
    """
    host, port = server
    if vet and egress.refused(host):
        return None, f"{host} is a private or reserved address, which this deployment refuses"
    left = netio.remaining()
    if left is not None:
        if left <= 0:
            # The target's time is up: a DNS lookup does not get to extend it (decision 5).
            return None, "DNS query not sent: the time allowed for this target ran out"
        timeout = min(timeout, left)
    try:
        sock = socket.socket(_family(host), socket.SOCK_DGRAM)
    except OSError as exc:
        return None, f"DNS query failed: {exc}"
    deadline = time.monotonic() + timeout
    try:
        sock.connect((host, port))
        sock.send(query)
        for _datagram in range(MAX_DATAGRAMS):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            started = time.monotonic()
            try:
                response = sock.recv(4096)
            finally:
                netio.charge(time.monotonic() - started)  # the waiting counts against the address
            if not answers(query, response):
                continue  # stale or forged: keep waiting for the real one
            if response[2] & 0x02:  # TC: the answer did not fit in a datagram
                full = _tcp_exchange(host, port, query, timeout)
                if full is None:
                    return None, "DNS answer truncated and not available over TCP"
                return full, None
            return response, None
    except OSError as exc:
        return None, f"DNS query failed: {exc}"
    finally:
        sock.close()
    return None, "DNS query failed: no matching answer"
