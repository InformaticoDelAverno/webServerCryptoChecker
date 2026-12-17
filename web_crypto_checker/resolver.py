"""A minimal iterative DNS resolver: answers from the authoritative servers directly.

For DNSSEC validation the recursive resolver is only a transport -- every signature is
checked in code against the root key, so a lying resolver just fails the chain. But an
auditor may not want to route reconnaissance queries through a public recursive resolver
at all. This walks the delegation itself, from the IANA root hints down through referrals
(honouring glue, and resolving a nameserver's address when glue is absent), so the DANE
DNSSEC lookups depend on no third-party resolver.

Queries carry the Checking Disabled bit and no recursion-desired bit: authoritative
servers return their own raw records, which the DNSSEC layer then judges.
"""

from __future__ import annotations

import os
import socket
import struct
import time
from typing import Callable, Dict, List, Optional, Tuple

from . import dnswire

# A record fetcher: given an owner name and RR type, the raw DNS response, or None.
Fetch = Callable[[str, int], Optional[bytes]]

# The IANA root servers (IPv4). A resolution starts here and follows referrals down.
ROOT_HINTS = [
    "198.41.0.4", "199.9.14.201", "192.33.4.12", "199.7.91.13", "192.203.230.10",
    "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30",
    "193.0.14.129", "199.7.83.42", "202.12.27.33",
]
_TYPE_A = 1
_TYPE_NS = 2
_TYPE_OPT = 41
_MAX_REFERRALS = 16
_MAX_GLUELESS_DEPTH = 4
#: How many query timeouts one resolution may spend in all, referrals and glueless
#: nameserver lookups included. Without a total, a delegation that keeps referring (or a
#: path where every root hint times out) costs referrals x servers x timeout -- hours.
RESOLVE_BUDGET = 12

Query = Callable[[str, str, int, float], Optional[bytes]]


def _read_name(message: bytes, offset: int) -> Tuple[List[bytes], int]:
    """Read a name, following compression pointers into the whole message."""
    labels: List[bytes] = []
    jumped = False
    start = offset
    for _ in range(128):
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if not jumped:
                start = offset + 2
            offset = struct.unpack(">H", message[offset : offset + 2])[0] & 0x3FFF
            jumped = True
            continue
        if length == 0:
            return labels, (start if jumped else offset + 1)
        labels.append(message[offset + 1 : offset + 1 + length])
        offset += 1 + length
    raise ValueError("name too long")


class _Rec:
    __slots__ = ("owner", "rdata", "rdata_offset", "rtype", "section")

    def __init__(
        self, section: str, owner: List[bytes], rtype: int, rdata: bytes, rdata_offset: int
    ) -> None:
        self.section = section
        self.owner = owner
        self.rtype = rtype
        self.rdata = rdata
        self.rdata_offset = rdata_offset


def _parse(message: bytes) -> List[_Rec]:
    """Every record (answer, authority, additional) with its owner and rdata offset."""
    questions, answers, authority, additional = struct.unpack(">HHHH", message[4:12])
    offset = 12
    for _ in range(questions):
        _, offset = _read_name(message, offset)
        offset += 4
    records: List[_Rec] = []
    for section, count in (("an", answers), ("ns", authority), ("ar", additional)):
        for _ in range(count):
            owner, offset = _read_name(message, offset)
            rtype, _cls, _ttl, rdlength = struct.unpack(">HHIH", message[offset : offset + 10])
            offset += 10
            records.append(_Rec(section, owner, rtype, message[offset : offset + rdlength], offset))
            offset += rdlength
    return records


def _has_answer(records: List[_Rec], rtype: int) -> bool:
    return any(r.section == "an" and r.rtype == rtype for r in records)


def _referral(message: bytes, records: List[_Rec]) -> Tuple[List[str], List[str]]:
    """A referral's next hops: ``(glue_ips, nameserver_names_without_glue)``."""
    glue: Dict[str, str] = {}
    for record in records:
        if record.section == "ar" and record.rtype == _TYPE_A and len(record.rdata) == 4:
            glue[b".".join(record.owner).lower().decode("latin1")] = socket.inet_ntoa(record.rdata)
    ns_names = [
        ".".join(part.decode("latin1") for part in _read_name(message, record.rdata_offset)[0])
        for record in records
        if record.section == "ns" and record.rtype == _TYPE_NS
    ]
    glue_ips = [glue[name.lower()] for name in ns_names if name.lower() in glue]
    return glue_ips, ns_names


def _transaction_id() -> bytes:
    """A fresh, unpredictable 16-bit DNS query ID (RFC 5452 4.4), to resist off-path forgery."""
    return os.urandom(2)


def _query(server: str, name: str, rtype: int, timeout: float) -> Optional[bytes]:
    """One non-recursive, DNSSEC-OK, checking-disabled query to ``server``.

    The servers after the root are the ones a referral named -- chosen by whoever
    runs the domain -- so a deployment that refuses internal addresses refuses
    them here as well (no answer, as for a server that does not reply). The reply
    must echo the query's transaction ID and question (RFC 5452 4.3, checked by
    ``dnswire.exchange``, which also fetches a truncated answer over TCP).
    """
    try:
        question = dnswire.encode_name(name) + struct.pack(">HH", rtype, 1)
    except dnswire.DnsNameError:
        return None
    header = _transaction_id() + struct.pack(">H", 0x0010) + struct.pack(">HHHH", 1, 0, 0, 1)
    opt = b"\x00" + struct.pack(">HHIH", _TYPE_OPT, 4096, 0x00008000, 0)
    response, _error = dnswire.exchange(
        (server, dnswire.DNS_PORT), header + question + opt, timeout, vet=True
    )
    # SERVFAIL, REFUSED, ...: this server could not answer, which is not a negative answer
    # about the name. The next server is asked; none left, nothing was learnt.
    return response if response is None or dnswire.rcode_error(response) is None else None


#: Servers that let a query run out its whole timeout, and until when they are asked
#: last. A root hint that is unreachable from here (blackholed, or routed into a network
#: that drops it) otherwise costs one full timeout in every resolution of the scan, and a
#: DANE check makes dozens of them.
_UNRESPONSIVE: Dict[str, float] = {}
UNRESPONSIVE_FOR = 300.0


def forget_unresponsive() -> None:
    """Ask every server first again (a test's reset; a new process starts clean anyway)."""
    _UNRESPONSIVE.clear()


def _in_order(servers: List[str]) -> List[str]:
    now = time.monotonic()
    quiet = {server for server, until in list(_UNRESPONSIVE.items()) if until > now}
    return [s for s in servers if s not in quiet] + [s for s in servers if s in quiet]


def _first_response(servers: List[str], name: str, rtype: int, timeout: float,
                    query: Query, deadline: float) -> Optional[bytes]:
    for server in _in_order(servers):
        left = deadline - time.monotonic()
        if left <= 0:
            return None  # the resolution's budget is spent
        wait = min(timeout, left)
        asked = time.monotonic()
        response = query(server, name, rtype, wait)
        if response is not None:
            _UNRESPONSIVE.pop(server, None)
            return response
        if time.monotonic() - asked >= wait * 0.9:
            # It said nothing for the whole wait: ask the others first for a while.
            _UNRESPONSIVE[server] = time.monotonic() + UNRESPONSIVE_FOR
    return None


def resolve(
    name: str, rtype: int, timeout: float, query: Query = _query, _depth: int = 0,
    _deadline: Optional[float] = None,
) -> Optional[bytes]:
    """Resolve ``name``/``rtype`` iteratively from the root, returning the authoritative
    response (whatever it is -- an answer or an authenticated negative), or ``None`` if the
    delegation cannot be followed or the resolution ran out of its budget
    (``RESOLVE_BUDGET`` query timeouts, glueless nameserver lookups included)."""
    deadline = (
        _deadline if _deadline is not None
        else time.monotonic() + max(timeout, 0.1) * RESOLVE_BUDGET
    )
    servers = ROOT_HINTS
    for _ in range(_MAX_REFERRALS):
        response = _first_response(servers, name, rtype, timeout, query, deadline)
        if response is None:
            return None
        try:
            records = _parse(response)
        except (IndexError, struct.error, ValueError):
            return None
        if _has_answer(records, rtype):
            return response
        try:
            glue_ips, ns_names = _referral(response, records)
        except (IndexError, struct.error, ValueError):
            return None
        if glue_ips:
            servers = glue_ips
            continue
        if ns_names and _depth < _MAX_GLUELESS_DEPTH:
            address = _resolve_nameserver(ns_names[0], timeout, query, _depth, deadline)
            if address is None:
                return response  # cannot find the nameserver's address: give up here
            servers = [address]
            continue
        return response  # a final negative (NODATA / NXDOMAIN), or nothing to follow
    return None


def _resolve_nameserver(
    name: str, timeout: float, query: Query, depth: int, deadline: float
) -> Optional[str]:
    """The IPv4 address of a nameserver that a referral named without glue, from the
    same budget as the resolution that needs it."""
    response = resolve(name, _TYPE_A, timeout, query, depth + 1, deadline)
    if response is None:
        return None
    for record in _parse(response):
        if record.section == "an" and record.rtype == _TYPE_A and len(record.rdata) == 4:
            return socket.inet_ntoa(record.rdata)
    return None


def iterative_fetch(timeout: float) -> Callable[[str, int], Optional[bytes]]:
    """A record fetcher that resolves iteratively from the root -- no recursive resolver."""
    def fetch(name: str, rtype: int) -> Optional[bytes]:
        return resolve(name, rtype, timeout)

    return fetch


def fetch_with_fallback(
    primary: Callable[[str, int], Optional[bytes]],
    fallback: Callable[[str, int], Optional[bytes]],
) -> Callable[[str, int], Optional[bytes]]:
    """A fetcher that tries ``primary`` and, only if it returns nothing, ``fallback``."""
    def fetch(name: str, rtype: int) -> Optional[bytes]:
        return primary(name, rtype) or fallback(name, rtype)

    return fetch
