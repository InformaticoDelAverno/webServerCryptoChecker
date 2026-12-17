"""Bounded network I/O: every probe connection has a deadline and a byte budget.

A per-``recv`` timeout is not a limit on a hostile server: one byte every few
seconds renews it for ever, and a server that sends an endless stream of empty
records, warning alerts or headers never makes ``recv`` wait at all. So every
TCP connection a probe opens goes through :func:`connect`, which returns a
:class:`BoundedSocket`:

* a **deadline** for the whole connection (a multiple of the timeout), after which
  ``recv`` raises :class:`DeadlineError` -- a ``socket.timeout``, which every reader
  already treats as "the server stopped answering";
* a **byte budget** for everything read on it, after which ``recv`` raises
  :class:`ReadLimitError` -- an ``OSError``, which every probe already turns into
  an error result instead of a traceback.

Both deadlines -- the connection's and the address's -- count the time spent
**waiting for the server** (blocked dialling, sending or reading), not the clock on
the wall. What a hostile server can stretch is the waiting: a byte at a time, a
handshake that never ends. What it cannot stretch is this process's own work --
parsing, the pure-Python cryptography, and the wait for a CPU or the GIL when many
targets are scanned at once on a loaded machine. Counting the clock instead cut
the last probes of a healthy server scanned on a busy CI runner and reported it
incomplete; counting the waits still ends a dripping server on time.

The same module keeps the **journal** of one scanned address (thread-local, set
by the scanner): the address's waiting budget and the scan's cancellation, which
:func:`connect` honours before dialling, and the network failures probes run
into. :func:`attempt` retries a probe that failed on the network (with a pause
and a cap) and, when it keeps failing, asks a *control* question -- does the
server still answer a ClientHello it accepted before? -- to tell a server that
closes the connection on purpose (an answer) from one that stopped answering
(a rate limit, a ban, a broken path). Only the second is "not measured", and the
scanner turns what was not measured into ``incomplete`` instead of a refusal.
"""

from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

__all__ = [
    "BoundedDatagramSocket",
    "BoundedSocket",
    "CancelledError",
    "DeadlineError",
    "Journal",
    "ReadLimitError",
    "attempt",
    "begin",
    "charge",
    "connect",
    "current",
    "datagram",
    "end",
    "lost",
    "note_failure",
    "set_cancel",
]

#: The most a single probe connection may read. The largest legitimate answer the
#: scanner reads is one HTTP response (capped at 512 KiB by the HTTP layer) or one
#: certificate flight; a megabyte leaves room for both and ends a flood.
MAX_CONNECTION_BYTES = 1 << 20
#: The waiting a connection may do in all, as a multiple of the per-read timeout: a
#: handshake and one request are a handful of round trips, so four timeouts is generous.
CONNECTION_DEADLINE_FACTOR = 4.0
#: The pauses between retries of a probe that failed on the network: two retries.
RETRY_PAUSES: Tuple[float, ...] = (0.25, 1.0)

T = TypeVar("T")

_LOCAL = threading.local()


class DeadlineError(socket.timeout):
    """The connection, the target or the scan ran out of time."""


class ReadLimitError(OSError):
    """The server sent more than this connection is allowed to read."""


class CancelledError(DeadlineError):
    """The scan was cancelled (the web front end's job deadline, or its owner)."""


@dataclass
class Journal:
    """What one scanned address's probes ran into, and the limits they run under."""

    budget: Optional[float] = None
    """Seconds this address may spend waiting for the server, in all its connections and
    DNS queries; once spent, no new connection is opened (``None``: no limit)."""
    waited: float = 0.0
    """Seconds spent so far waiting for the server (see :func:`charge`)."""
    cancel: Optional[threading.Event] = None
    failures: int = 0
    """Network failures seen while a probe was being measured."""
    deadlines: int = 0
    """How many of those failures were this scanner's own limits -- the connection's or the
    address's time running out, or a cancellation -- rather than anything the server did."""
    measuring: int = 0
    control: Optional[Callable[[], bool]] = None
    """Asks the server a question it answered before: ``True`` if it still answers."""
    answered: bool = False
    """Whether the server has sent anything at all on any connection."""
    foreign: bool = False
    """Whether the server answered a TLS (or SSL 2.0) hello with something that is not a
    TLS or SSL record -- an HTTP reply, an SSH or SMTP banner, bytes of no protocol.
    It does not speak TLS: what the probes then miss is its answer, not a lost one."""
    fetches: int = 0
    """How many HTTP fetches (caIssuers, OCSP, CRL) this address has made."""
    unmeasured: List[str] = field(default_factory=list)
    details: Dict[str, str] = field(default_factory=dict)
    """Why a label was not measured, when there is more to say than "no answer"."""

    def expired(self) -> bool:
        if self.cancel is not None and self.cancel.is_set():
            return True
        return self.budget is not None and self.waited >= self.budget

    def lost(self, label: str) -> None:
        if label not in self.unmeasured:
            self.unmeasured.append(label)


def set_cancel(event: Optional[threading.Event]) -> None:
    """The cancellation the calling thread's scans honour (``None``: none)."""
    _LOCAL.cancel = event


def begin(budget: Optional[float] = None) -> Journal:
    """Start the journal of one address on the calling thread, with ``budget`` seconds of
    waiting for the server (``None``: no limit)."""
    journal = Journal(budget=budget, cancel=getattr(_LOCAL, "cancel", None))
    _LOCAL.journal = journal
    return journal


def end() -> None:
    """Close the calling thread's journal."""
    _LOCAL.journal = None


def current() -> Optional[Journal]:
    """The calling thread's journal, or ``None`` outside a scan."""
    journal: Optional[Journal] = getattr(_LOCAL, "journal", None)
    return journal


def lost(label: str, detail: str = "") -> None:
    """Record ``label`` as not measured in the calling thread's journal, if any, with why
    when there is more to say than "no answer"."""
    journal = current()
    if journal is not None:
        journal.lost(label)
        if detail:
            journal.details[label] = detail


def note_failure(deadline: bool = False) -> None:
    """Record that the probe being measured hit a network failure; ``deadline`` when it
    was one of this scanner's own limits that stopped it (R4-B-01)."""
    journal = current()
    if journal is not None and journal.measuring:
        journal.failures += 1
        journal.deadlines += deadline


def remaining() -> Optional[float]:
    """Seconds of waiting left in the calling thread's address budget (0 once it is spent or
    the scan was cancelled), or ``None`` outside a journal or without a budget. Probes that do
    not open a :class:`BoundedSocket` -- the DNS lookups -- bound their waits with it and
    :func:`charge` what they waited."""
    journal = current()
    if journal is None:
        return None
    if journal.expired():
        return 0.0
    if journal.budget is None:
        return None
    return max(0.0, journal.budget - journal.waited)


def charge(seconds: float) -> None:
    """Count ``seconds`` spent waiting for the server against the calling thread's address."""
    journal = current()
    if journal is not None:
        journal.waited += max(0.0, seconds)


def _waiting(started: float) -> float:
    """The seconds since ``started`` (a ``time.monotonic()``), charged to the address."""
    spent = time.monotonic() - started
    charge(spent)
    return spent


def _refuse_when_stopped() -> None:
    """Raise, and note a network failure, once the address's budget is spent or the scan was
    cancelled: no new connection or socket from then on."""
    stop = _limits_stop()
    if stop is not None:
        note_failure(deadline=True)
        raise stop


def _limits_stop() -> Optional[DeadlineError]:
    journal = current()
    if journal is None:
        # Outside an address's journal a cancelled scan still stops: no probe may dial for
        # a job the web front end has given up on (N-05).
        cancel: Optional[threading.Event] = getattr(_LOCAL, "cancel", None)
        return CancelledError("the scan was cancelled") if cancel and cancel.is_set() else None
    if not journal.expired():
        return None
    if journal.cancel is not None and journal.cancel.is_set():
        return CancelledError("the scan was cancelled")
    return DeadlineError("the time allowed for this target ran out")


def _speaks_tls(first_byte: int) -> bool:
    """Whether a byte can open a TLS record (content types 20-24, RFC 8446 5.1) or an
    SSL 2.0 one (a two-byte length with the high bit set)."""
    return 20 <= first_byte <= 24 or bool(first_byte & 0x80)


class BoundedSocket:
    """A socket whose reads are bounded in total time and total bytes."""

    def __init__(self, sock: socket.socket, timeout: float, max_bytes: int, allowance: float):
        self._sock = sock
        self._timeout: Optional[float] = timeout
        self._max_bytes = max_bytes
        self._allowance = allowance
        """Seconds this connection may spend waiting for the server, in all."""
        self.waited = 0.0
        self.received = 0
        self._sent_hello = False

    def _left(self) -> float:
        """The waiting this connection has left: its own allowance, and the address's."""
        left = self._allowance - self.waited
        address = remaining()
        return left if address is None else min(left, address)

    def settimeout(self, value: Optional[float]) -> None:
        self._timeout = value

    def _refuse_when_spent(self) -> None:
        """Raise, noting a network failure, once this connection's waiting allowance or the
        address's budget is spent (or the scan was cancelled)."""
        stop = _limits_stop()
        if stop is not None or self._left() <= 0:
            note_failure(deadline=True)
            raise stop or DeadlineError("the connection ran out of time")

    def recv(self, count: int, *flags: int) -> bytes:
        self._refuse_when_spent()
        left = self._left()
        wait = left if self._timeout is None else min(self._timeout, left)
        self._sock.settimeout(wait)
        allowance = self._max_bytes - self.received
        started = time.monotonic()
        try:
            chunk = self._sock.recv(max(1, min(count, allowance + 1)), *flags)
        except socket.timeout:
            # Whether the allowance runs out during this wait or between two reads depends on
            # when the server's next byte lands; either way it is the same refusal.
            self.waited += _waiting(started)
            self._refuse_when_spent()
            raise
        except OSError:
            self.waited += _waiting(started)
            note_failure()
            raise
        self.waited += _waiting(started)
        first = self.received == 0
        self.received += len(chunk)
        journal = current()
        if chunk and journal is not None:
            journal.answered = True
            if first and self._sent_hello and not _speaks_tls(chunk[0]):
                journal.foreign = True
        if self.received > self._max_bytes:
            note_failure()
            raise ReadLimitError(f"the server sent more than {self._max_bytes} bytes")
        return chunk

    def sendall(self, data: bytes, *flags: int) -> None:
        if self.received == 0 and data[:1] and _speaks_tls(data[0]):
            self._sent_hello = True  # a TLS record or an SSL 2.0 hello opened the talk
        started = time.monotonic()
        try:
            self._sock.sendall(data, *flags)
        except OSError:
            note_failure()  # a reset before the server read the hello is a lost answer too
            raise
        finally:
            self.waited += _waiting(started)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def connect(
    address: Tuple[str, int], timeout: float, max_bytes: int = MAX_CONNECTION_BYTES
) -> Any:
    """Open a TCP connection whose reads are bounded (see :class:`BoundedSocket`).

    Refuses to dial once the address's waiting budget is spent or the scan was cancelled,
    and waits for the connection no longer than what is left of it. The shape is
    ``socket.create_connection``'s, so it is the probes' default opener.
    """
    _refuse_when_stopped()
    left = remaining()
    dial = timeout if left is None else min(timeout, left)
    started = time.monotonic()
    try:
        sock = socket.create_connection(address, dial)
    except OSError:
        note_failure()
        raise
    finally:
        dialled = _waiting(started)
    bounded = BoundedSocket(sock, timeout, max_bytes,
                            max(timeout, 0.1) * CONNECTION_DEADLINE_FACTOR)
    bounded.waited = dialled
    return bounded


class BoundedDatagramSocket:
    """A connected UDP socket under the same limits as :class:`BoundedSocket`: it refuses to
    wait once the address's budget is spent or the scan was cancelled, never waits longer
    than what is left of that budget, and charges each wait to it. The QUIC probes use it."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._timeout: Optional[float] = None

    def settimeout(self, value: Optional[float]) -> None:
        self._timeout = value

    def connect(self, address: Tuple[str, int]) -> None:
        self._sock.connect(address)

    def send(self, data: bytes) -> int:
        return self._sock.send(data)

    def recv(self, count: int) -> bytes:
        _refuse_when_stopped()
        left = remaining()
        wait = self._timeout if left is None else (
            left if self._timeout is None else min(self._timeout, left))
        self._sock.settimeout(wait)
        started = time.monotonic()
        try:
            return self._sock.recv(count)
        finally:
            _waiting(started)

    def close(self) -> None:
        self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def datagram(host: str) -> BoundedDatagramSocket:
    """A UDP socket of the address family ``host`` (an IP literal) belongs to, bounded like
    :func:`connect`; refuses once the address's budget is spent or the scan was cancelled."""
    _refuse_when_stopped()
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    return BoundedDatagramSocket(socket.socket(family, socket.SOCK_DGRAM))


def attempt(call: Callable[[], T]) -> Tuple[T, bool]:
    """Run one probe, retrying it while it fails on the network; ``(value, lost)``.

    ``lost`` is ``True`` when the probe kept failing AND the server no longer
    answers the control question (or there is none to ask yet): what the probe
    measures could not be measured. When the server still answers, the failure
    is the server's answer to this probe (it closes on hellos it dislikes), and
    the probe's own result stands -- unless the last try was stopped by one of this
    scanner's own limits (the connection's or the address's time, a cancellation):
    that is not an answer from the server, whatever the control says, and the
    measurement is lost (R4-B-01). Outside a scan's journal the probe simply runs
    once, as it always did.
    """
    journal = current()
    if journal is None:
        return call(), False
    pauses = list(RETRY_PAUSES)
    while True:
        journal.measuring += 1
        mark, cut_mark = journal.failures, journal.deadlines
        try:
            value = call()
        finally:
            journal.measuring -= 1
        if journal.failures == mark:
            return value, False
        cut = journal.deadlines != cut_mark
        if journal.control is None and journal.foreign and not journal.expired() and not cut:
            # It answers, in another protocol: the probe's failure is its "no".
            return value, False
        if journal.expired() or (journal.control is None and not journal.answered):
            # Out of time, or a server that has never said a word: retrying an
            # endpoint that is simply down would only multiply the wait.
            return value, True
        if not pauses:
            break
        time.sleep(pauses.pop(0))
    if cut or journal.control is None:
        return value, True
    return value, not journal.control()
