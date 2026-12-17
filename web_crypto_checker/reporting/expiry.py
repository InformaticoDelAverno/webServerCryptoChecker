"""The expiry calendar: what runs out inside a window, soonest first.

A finding answers "is this certificate valid?", which is a question about one
endpoint and about today. The person running a fleet asks a different one --
"what expires on me in the next ninety days?" -- and no per-endpoint section can
answer it, because the answer is a single list drawn from every endpoint at
once, ordered by date rather than by severity. That list is built here, and the
console, the text report, the HTML and the JSON all render this one calendar, so
they cannot come to disagree about what is about to run out.

Two decisions are worth stating plainly.

The days are counted **from the instant each observation was taken**, never from
today. A report judged again from a file (``--reanalyse``) measures a
certificate's validity at the moment it was *seen*, so the calendar has to count
from the same reference or the two halves of one report would contradict each
other: a certificate declared valid where it was observed, and listed as a month
overdue three lines above. :func:`~web_crypto_checker.models.observed_at` is
that reference, and the fallback when a result carries no timestamp is exactly
the one the assessment uses, so the two can never diverge.

And an expiry already past is not dropped for being late: it sorts to the front
and is marked. A calendar that showed only the future would quietly hide the one
thing that is already costing somebody an outage.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Iterator, List, Tuple

from ..i18n import Translator
from ..models import CertificateChain, ScanReport, observed_at
from .labels import sentence_start
from .priorities import counted

__all__ = ["ExpiringItem", "expiring", "item_fields", "window_phrase"]

#: A day, in seconds: the unit the calendar counts in.
_DAY = 86400

#: The role a certificate plays, as ``(leaf, intermediate)`` per chain. The
#: alternate chain gets its own pair because a dual-certificate deployment whose
#: second leaf expires next week has a real problem, and calling it just "the
#: certificate" would put it on the calendar as though it were the first.
_MAIN_ROLES = ("leaf", "intermediate")
_ALTERNATE_ROLES = ("alternate", "alternate-intermediate")

#: Role -> the message key that names it, which takes the subject as ``{subject}``.
#: The role travels as a code and the prose is looked up only at the moment of
#: rendering, so the JSON groups by something stable whatever language the human
#: reports were written in.
_ROLE_KEYS: Dict[str, str] = {
    "leaf": "rep.cal.what_leaf",
    "intermediate": "rep.cal.what_intermediate",
    "alternate": "rep.cal.what_alternate",
    "alternate-intermediate": "rep.cal.what_alternate_intermediate",
}


@dataclass(frozen=True)
class ExpiringItem:
    """One thing that expires: what it is, where it was seen and when it runs out."""

    what: str
    """The role the certificate plays, as a stable code: ``leaf``, ``intermediate``,
    ``alternate`` or ``alternate-intermediate``."""
    subject: str
    """The certificate's subject, as the certificate itself spells it."""
    target: str
    """The endpoint it was observed on, as the reports name it."""
    not_after: int
    """When it expires, as Unix time. The calendar is ordered by this."""
    days: int
    """Whole days from the observation to the expiry; negative once it is past."""
    expired: bool
    """Whether it had already expired when it was observed."""

    @property
    def date(self) -> str:
        """The expiry as a plain UTC date, which is the granularity a calendar reads at."""
        return datetime.fromtimestamp(self.not_after, timezone.utc).date().isoformat()

    @property
    def overdue(self) -> int:
        """How many days it has been past its date; meaningless unless ``expired``."""
        return -self.days


def _chain_items(
    chain: CertificateChain,
    roles: Tuple[str, str],
    target: str,
    moment: float,
    window_days: int,
) -> Iterator[ExpiringItem]:
    """Every certificate of one chain that is inside the window at ``moment``.

    Leaf first in the chain, so position 0 takes the leaf's role and everything
    behind it is an intermediate. A certificate this build could not date is not
    on the calendar at all: a row with no date would be a row nobody can act on.
    """
    for position, certificate in enumerate(chain.certificates):
        not_after = certificate.not_after
        if not_after is None:
            continue
        # The same whole-day count as CertificateInfo.days_until_expiry, taken
        # here from the observation instant rather than from the clock.
        days = int((not_after - moment) // _DAY)
        if days > window_days:
            continue
        yield ExpiringItem(
            what=roles[0] if position == 0 else roles[1],
            subject=certificate.subject,
            target=target,
            not_after=not_after,
            days=days,
            expired=certificate.is_expired(moment),
        )


def expiring(report: ScanReport, window_days: int) -> List[ExpiringItem]:
    """Everything in ``report`` that expires within ``window_days``, soonest first.

    Both certificate chains of every endpoint -- the one the server leads with and
    the alternate leaf of a dual-certificate deployment -- leaf and intermediates
    alike. Anything already expired is inside the window whatever the window says,
    and sorts ahead of everything still to come simply by being earlier.

    The order is total and stable: the expiry instant, then the endpoint, then the
    subject, so the same report always produces the same calendar.
    """
    items: List[ExpiringItem] = []
    for result in report.results:
        # The reference the assessment used for this very result, so the calendar
        # and the findings are counted from one instant and cannot disagree.
        observed = observed_at(result)
        moment = observed if observed is not None else time.time()
        for chain, roles in (
            (result.certificate, _MAIN_ROLES),
            (result.alternate_certificate, _ALTERNATE_ROLES),
        ):
            if chain is None:
                continue
            items.extend(
                _chain_items(chain, roles, result.target.display_name, moment, window_days)
            )
    items.sort(key=lambda item: (item.not_after, item.target, item.subject))
    return items


def unchecked(report: ScanReport) -> List[str]:
    """The endpoints that speak TLS but whose certificate was not read (a cut scan, an
    unparseable chain): the calendar cannot say their certificate does not expire, so it
    says it did not look (R3-A-06). In report order, each name once."""
    names: List[str] = []
    for result in report.results:
        speaks_tls = result.ok and not result.not_tls and any(
            protocol.supported for protocol in result.protocols
        )
        read = result.certificate is not None and result.certificate.leaf is not None
        name = result.target.display_name
        if speaks_tls and not read and name not in names:
            names.append(name)
    return names


def window_phrase(t: Translator, window_days: int) -> str:
    """The window as a phrase, so the sentence around it agrees with the number.

    "90 días" and "1 día" are not the same word, and neither are the article and
    the adjective in front of them, which is why the window travels into
    ``rep.cal.window`` already written out instead of as a bare integer.
    """
    return counted(t, "rep.cal.days", window_days)


def item_fields(item: ExpiringItem, t: Translator) -> Dict[str, str]:
    """The four things one calendar entry says, in the reader's language.

    What expires, where it was seen, when it runs out, and how long that leaves --
    handed over separately rather than as a finished line, because the HTML has to
    escape each of them before the sentence is assembled around them.
    """
    if item.expired:
        remaining = counted(t, "rep.cal.ago", item.overdue)
    else:
        remaining = counted(t, "rep.cal.left", item.days)
    return {
        "what": sentence_start(
            t(_ROLE_KEYS[item.what], subject=item.subject or t("rep.cal.unnamed"))
        ),
        "where": item.target,
        "when": item.date,
        "remaining": remaining,
    }
