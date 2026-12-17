"""Fetching a CRL and checking whether the certificate's serial is on it, trusting the
list only when it is authentic.

The OCSP fallback: where OCSP asks about one certificate, a CRL is the whole list of
serials a CA has revoked. This GETs the DER CRL the certificate's distribution point
names and looks for the leaf's serial -- but only after checking the CRL is signed by
the certificate's issuer, is that issuer's CRL, and is current. An unauthenticated,
wrong-issuer, or stale CRL yields an error, never a ``good`` an attacker could serve to
hide a revocation.

An authentic list is still only an answer for what it covers (RFC 5280 5.2, 6.3.3): a
list scoped by its IssuingDistributionPoint to CA certificates, to other reasons or to
another distribution point, a delta that lists only changes, one with a critical
extension this does not process -- none of them says "not revoked", and a list this
cannot read says nothing at all (R5-A-02).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .. import webclient
from ..crypto import asn1
from ..crypto.asn1 import Asn1Error, Node
from ..models import ALL_REASONS
from ..tls.probe import DEFAULT_TIMEOUT
from .certificates import (
    _context,
    _general_name_uri,
    _oid,
    _pss_parameters,
    _signed_cert,
    _split_certificate,
    _time,
    reason_flags,
    verify_signature,
)

_TIME_TAGS = (0x17, 0x18)  # UTCTime, GeneralizedTime
_SEQUENCE = 0x30
_INTEGER = 0x02
_RSA_PSS_OID = "1.2.840.113549.1.1.10"


def _tbs_offset(tbs: Node) -> int:
    """The index of the signature AlgorithmIdentifier in a TBSCertList (0, or 1 when the
    optional version INTEGER precedes it)."""
    return 1 if tbs.children[0].tag == _INTEGER else 0


class CrlError(ValueError):
    """A CRL this cannot read, or one it must not use to say a certificate is good."""


_OID_IDP = "2.5.29.28"
_OID_DELTA = "2.5.29.27"
#: CRL extensions read or harmless to ignore (RFC 5280 5.2): the authority key identifier,
#: the issuer's alternative name, the CRL number, the issuing distribution point, the
#: freshest CRL (where a delta could be found) and the authority information access.
_CRL_EXTENSIONS = {"2.5.29.35", "2.5.29.18", "2.5.29.20", _OID_IDP, _OID_DELTA, "2.5.29.46",
                   "1.3.6.1.5.5.7.1.1"}
#: Entry extensions (5.3): the reason code, the hold instruction, the invalidity date. The
#: certificate issuer entry belongs to an indirect CRL, which this does not use.
_ENTRY_EXTENSIONS = {"2.5.29.21", "2.5.29.23", "2.5.29.24"}
_REMOVE_FROM_CRL = 8  # CRLReason removeFromCRL: a delta taking an entry back


@dataclass
class CrlContents:
    """What a CertificateList says and what it is a list of."""

    revoked: Dict[int, Optional[int]] = field(default_factory=dict)
    """Revoked serial -> its CRLReason code, ``None`` when the entry names none."""
    point_urls: List[str] = field(default_factory=list)
    """The URLs the IssuingDistributionPoint names; empty when it names none."""
    point_named: bool = False
    """Whether the IssuingDistributionPoint names its point at all -- by URI or by any other
    GeneralName (a directoryName): a named point that is not the certificate's is another
    list (RFC 5280 6.3.3 b.2.i), whatever form the name takes (R6-A-02)."""
    only_user: bool = False
    only_ca: bool = False
    only_attribute: bool = False
    reasons: int = ALL_REASONS
    indirect: bool = False
    delta: bool = False


def _extensions(node: Node) -> List[Tuple[str, bool, bytes]]:
    """``(oid, critical, value)`` of each Extension in an Extensions SEQUENCE."""
    found = []
    for extension in node.children:
        critical = len(extension.children) == 3 and extension.children[1].content != b"\x00"
        found.append((_oid(extension.children[0]), critical, extension.children[-1].content))
    return found


def _flag(node: Node, number: int) -> bool:
    child = _context(node, number)
    return child is not None and child.content not in (b"", b"\x00")


def _issuing_point(value: bytes, contents: CrlContents) -> None:
    """The IssuingDistributionPoint (RFC 5280 5.2.5): which list of the issuer's this is."""
    point = asn1.parse(value)
    name = _context(point, 0)
    full = _context(name, 0) if name is not None else None
    if name is not None and full is None:
        raise CrlError("the CRL names its distribution point relative to its issuer")
    contents.point_named = full is not None
    contents.point_urls = [url for url in map(_general_name_uri, full.children if full
                                              is not None else []) if url]
    contents.only_user = _flag(point, 1)
    contents.only_ca = _flag(point, 2)
    some = _context(point, 3)
    if some is not None:
        contents.reasons = reason_flags(some.content)
    contents.indirect = _flag(point, 4)
    contents.only_attribute = _flag(point, 5)


def read_crl(der: bytes) -> CrlContents:
    """Everything a DER CertificateList says, or :class:`CrlError` when any of it cannot
    be read or processed: an entry this does not understand, a critical extension it does
    not know (RFC 5280 5.2: such a list MUST NOT be used). Never an empty list for a list
    that could not be read."""
    try:
        tbs = asn1.parse(der).children[0]
        position = _tbs_offset(tbs) + 3  # past signature, issuer and thisUpdate
        children = tbs.children
        if position < len(children) and children[position].tag in _TIME_TAGS:
            position += 1  # past the optional nextUpdate
        contents = CrlContents()
        if position < len(children) and children[position].tag == _SEQUENCE:
            for entry in children[position].children:
                reason = None
                if len(entry.children) > 2:
                    for oid, critical, value in _extensions(entry.children[2]):
                        if oid == "2.5.29.21":
                            reason = asn1.parse(value).integer()
                        elif critical and oid not in _ENTRY_EXTENSIONS:
                            # RFC 5280 5.3: a critical entry extension this cannot process
                            # makes the list unusable; an unknown non-critical one is
                            # ignored (R6-BC-08).
                            raise CrlError(f"the CRL entry has an extension it cannot use: {oid}")
                contents.revoked[entry.children[0].integer()] = reason
            position += 1
        if position < len(children):
            wrapper = children[position]
            if wrapper.tag_class != asn1.CLASS_CONTEXT or wrapper.tag_number != 0:
                raise CrlError("the CRL has an unexpected field")
            for oid, critical, value in _extensions(wrapper.children[0]):
                if oid == _OID_IDP:
                    _issuing_point(value, contents)
                elif oid == _OID_DELTA:
                    contents.delta = True
                elif critical and oid not in _CRL_EXTENSIONS:
                    raise CrlError(f"the CRL has a critical extension it cannot process: {oid}")
        return contents
    except (Asn1Error, IndexError) as exc:
        raise CrlError(f"the CRL could not be read: {exc}") from exc


def coverage(
    contents: CrlContents, url: str, point_urls: Sequence[str], is_ca: bool, reasons: int
) -> Tuple[int, Optional[str]]:
    """The revocation reasons, of the ``reasons`` a distribution point asks for, this list
    answers for a certificate (RFC 5280 6.3.3 b, d) -- with why it answers none."""
    if contents.delta:
        return 0, "the CRL is a delta CRL, which lists only changes"
    if contents.indirect:
        return 0, "the CRL is an indirect CRL, which is not used"
    if contents.only_attribute or (contents.only_user and is_ca) \
            or (contents.only_ca and not is_ca):
        return 0, "the CRL does not cover this kind of certificate"
    if contents.point_named and not set(contents.point_urls) & set(point_urls or [url]):
        return 0, "the CRL is the list of another distribution point"
    covered = reasons & contents.reasons
    if not covered:
        return 0, "the CRL covers none of the revocation reasons asked for"
    return covered, None


def _serial(leaf_der: bytes) -> Optional[int]:
    try:
        certificate, index = _split_certificate(leaf_der)
        return certificate.children[0].children[index].integer()
    except (Asn1Error, IndexError):
        return None


def _crl_is_authentic(der: bytes, issuer_der: bytes, now: float) -> bool:
    """Whether the CRL is signed by ``issuer_der``, names it as the issuer, and is
    current (RFC 5280 5): every precondition for trusting its revoked-serial list."""
    issuer = _signed_cert(issuer_der)
    if issuer is None:
        return False
    try:
        crl = asn1.parse(der)
        tbs = crl.children[0]
        start = _tbs_offset(tbs)
        # The cheap structural checks first, so a wrong-issuer or stale CRL is rejected
        # without an expensive signature verification; the signature still gates the True.
        if tbs.children[start + 1].raw != issuer.subject:  # the CRL's issuer Name
            return False
        if _time(tbs.children[start + 2]) > now:  # thisUpdate is in the future
            return False
        next_update = tbs.children[start + 3] if start + 3 < len(tbs.children) else None
        if next_update is not None and next_update.tag in _TIME_TAGS and _time(next_update) < now:
            return False  # the CRL has expired
        oid = _oid(crl.children[1].children[0])
        signature = crl.children[2].content[1:]  # BIT STRING, drop the unused-bits byte
        pss = _pss_parameters(crl.children[1]) if oid == _RSA_PSS_OID else None
        return verify_signature(tbs.raw, oid, signature, issuer, pss) is True
    except (Asn1Error, IndexError, ValueError):
        return False


def check_crl_point(
    leaf_der: bytes, issuer_der: bytes, url: str, timeout: float = DEFAULT_TIMEOUT,
    now: Optional[float] = None, *, point_urls: Sequence[str] = (),
    reasons: int = ALL_REASONS, is_ca: bool = False,
) -> Tuple[str, Optional[str], int]:
    """Fetch the CRL at ``url`` (one of a distribution point's ``point_urls``) and say
    whether the certificate's serial is on it: ``(status, error, covered)``. ``revoked``
    when an authentic, current list from the issuer names the serial; ``good`` when it
    does not and the list covers this certificate, with ``covered`` the reasons, of the
    ``reasons`` the point asks for, it answers for; otherwise an error and nothing
    covered."""
    serial = _serial(leaf_der)
    if serial is None:
        return "", "could not read the certificate serial", 0
    body, error = webclient.http_request(url, "GET", timeout)
    if error is not None:
        return "", error, 0
    assert body is not None  # a body comes back whenever there is no error
    if not _crl_is_authentic(body, issuer_der, now if now is not None else time.time()):
        return "", "CRL is not an authentic, current list from the issuer", 0
    try:
        contents = read_crl(body)
    except CrlError as exc:
        return "", str(exc), 0
    if serial in contents.revoked and contents.revoked[serial] != _REMOVE_FROM_CRL:
        # The issuer's own signed word that this serial is revoked, whatever list it is in.
        return "revoked", None, 0
    covered, why = coverage(contents, url, point_urls, is_ca, reasons)
    return ("good" if covered else ""), why, covered

