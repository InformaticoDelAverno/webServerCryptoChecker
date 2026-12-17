"""Which addresses a scan may contact, when the deployment restricts it.

A scan does not only dial the target. It follows the names the target hands it:
the OCSP responder, the CRL distribution point and the issuer URL (AIA) the
certificate names, and the nameservers a domain delegates to on the way to its
DANE records. All of those are chosen by whoever runs the scanned server. On a
command line that is the operator's business; behind the web front end, open to
whoever reaches it, it is a way to make the scanner knock on the deployment's
internal network -- a certificate whose OCSP URL is ``http://169.254.169.254/``
is enough.

So the web front end can switch on a restriction (its ``BLOCK_PRIVATE``
variable): while a scan runs with it, every one of those hosts is resolved and
refused when it is not a globally reachable address (private, loopback,
link-local, shared CGNAT space, reserved...), and the connection goes to the
address that was checked, not to a second lookup of the name. It is per thread,
set by ``scan()`` on the threads it runs, so one scan's restriction never decides
for another running beside it. The DNS servers the request named are pinned to
the addresses checked and refused here too when internal (``dnswire``); only the
system resolver is exempt, being the deployment's own.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
from typing import Optional, Tuple

__all__ = ["internal", "refused", "restrict", "restricted", "vet"]

_LOCAL = threading.local()


#: Ranges that are not globally reachable but that ``ipaddress`` does not flag as
#: such in every Python version: IPv6 site-local (fec0::/10, deprecated by RFC 3879
#: but still routed inside some networks).
#: How a refusal of an internal destination ends (webclient tells it from an answer by it).
REFUSAL_SUFFIX = "which this deployment refuses to contact"
_ALSO_INTERNAL = (ipaddress.ip_network("fec0::/10"),)
#: The well-known NAT64 prefix (RFC 6052): the last 32 bits are an IPv4 address.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def internal(address: str) -> bool:
    """Whether ``address`` is one a public scanner has no business reaching.

    Anything that is not globally reachable (``not is_global``): private, loopback,
    link-local, multicast, reserved, unspecified, shared address space (RFC 6598,
    100.64.0.0/10 -- carrier-grade NAT, Tailscale, some cloud metadata services
    such as 100.100.100.200), documentation and benchmarking ranges, IPv6
    site-local; an IPv4-mapped IPv6 address is judged by its IPv4 address.
    Something that is not an IP address at all is not internal: it is a name, and
    the caller resolves it first.
    """
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        # An address that embeds an IPv4 one reaches that IPv4 address: judge it too.
        embedded = [ip.ipv4_mapped, ip.sixtofour, *(ip.teredo or ())]
        if ip in _NAT64:
            embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if any(inner is not None and internal(str(inner)) for inner in embedded):
            return True
        if any(ip in network for network in _ALSO_INTERNAL):
            return True
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def restrict(enabled: bool) -> None:
    """Switch the restriction on or off for the calling thread."""
    _LOCAL.enabled = enabled


def restricted() -> bool:
    """Whether the calling thread is under the restriction."""
    return bool(getattr(_LOCAL, "enabled", False))


def refused(address: str) -> bool:
    """Whether the calling thread may not contact ``address`` (an IP literal)."""
    return restricted() and internal(address)


def vet(host: str, port: int) -> Tuple[Optional[str], Optional[str]]:
    """Where to connect for ``host``: ``(address, None)``, or ``(None, why_not)``.

    Unrestricted, the name itself comes back and the connection resolves it as it
    always did. Restricted, the name is resolved here; any internal address among
    the answers refuses the lot (a name that resolves to one public and one
    private address would otherwise be a coin toss), and the first answer is the
    one to dial, so a second lookup cannot change what was checked.
    """
    if not restricted():
        return host, None
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        # A name from the scanned server's certificate that IDNA cannot encode is that
        # server's bad data: refused with its reason, never a traceback.
        return None, f"cannot resolve {host}: {exc}"
    addresses = [str(info[4][0]) for info in infos]
    for address in addresses:
        if internal(address):
            return None, f"{host} resolves to a private or reserved address, " + REFUSAL_SUFFIX
    return addresses[0], None
