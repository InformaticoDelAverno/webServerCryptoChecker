"""TLS protocol constants: versions, cipher suites, groups, extensions, alerts.

The cipher-suite and group tables are deliberately curated rather than
exhaustive: every entry that matters to a security verdict is here -- the modern
AEAD suites, and the CBC, 3DES, RC4, DES, export, anon and NULL suites a finding
is written about -- and an id the table does not know is reported by its hex
code rather than guessed at.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

# --------------------------------------------------------------------------- #
# Record and handshake framing
# --------------------------------------------------------------------------- #

CONTENT_TYPE_CHANGE_CIPHER_SPEC = 20
CONTENT_TYPE_ALERT = 21
CONTENT_TYPE_HANDSHAKE = 22

# RFC 7507: a client retrying at a lower version puts this signalling value in its
# cipher list; a server that knows it could do better answers inappropriate_fallback.
TLS_FALLBACK_SCSV = 0x5600
ALERT_INAPPROPRIATE_FALLBACK = 86
CONTENT_TYPE_APPLICATION_DATA = 23
CONTENT_TYPE_HEARTBEAT = 24

HANDSHAKE_TYPE_CLIENT_HELLO = 1
HANDSHAKE_TYPE_SERVER_HELLO = 2
HANDSHAKE_TYPE_CERTIFICATE = 11
HANDSHAKE_TYPE_SERVER_HELLO_DONE = 14

#: The magic ServerHello.random that marks a HelloRetryRequest (RFC 8446 4.1.3).
HELLO_RETRY_REQUEST_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

# --------------------------------------------------------------------------- #
# Protocol versions
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ProtocolVersionSpec:
    """One negotiable protocol version."""

    name: str
    id: str
    code: int
    is_tls13: bool = False


#: Best to worst, which is the order they are probed and reported in. SSL 2.0 is
#: absent: its ClientHello is a different format, so DROWN gets its own probe.
PROTOCOL_VERSIONS: List[ProtocolVersionSpec] = [
    ProtocolVersionSpec("TLS 1.3", "tls1_3", 0x0304, is_tls13=True),
    ProtocolVersionSpec("TLS 1.2", "tls1_2", 0x0303),
    ProtocolVersionSpec("TLS 1.1", "tls1_1", 0x0302),
    ProtocolVersionSpec("TLS 1.0", "tls1_0", 0x0301),
    ProtocolVersionSpec("SSL 3.0", "ssl3", 0x0300),
]

_VERSION_BY_CODE: Dict[int, ProtocolVersionSpec] = {v.code: v for v in PROTOCOL_VERSIONS}


def version_name(code: int) -> str:
    spec = _VERSION_BY_CODE.get(code)
    return spec.name if spec is not None else f"0x{code:04X}"


# --------------------------------------------------------------------------- #
# Extensions
# --------------------------------------------------------------------------- #

EXT_SERVER_NAME = 0
EXT_STATUS_REQUEST = 5
EXT_SUPPORTED_GROUPS = 10
EXT_EC_POINT_FORMATS = 11
EXT_SIGNATURE_ALGORITHMS = 13
EXT_HEARTBEAT = 15
EXT_ALPN = 16
EXT_ENCRYPT_THEN_MAC = 22
EXT_EXTENDED_MASTER_SECRET = 23
EXT_SESSION_TICKET = 35
EXT_SUPPORTED_VERSIONS = 43
EXT_KEY_SHARE = 51
EXT_QUIC_TRANSPORT_PARAMETERS = 57
EXT_RENEGOTIATION_INFO = 0xFF01

# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #

ALERT_DESCRIPTIONS: Dict[int, str] = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    50: "decode_error",
    51: "decrypt_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    109: "missing_extension",
    112: "unrecognized_name",
}


def alert_description(code: int) -> str:
    return ALERT_DESCRIPTIONS.get(code, f"alert-{code}")


# --------------------------------------------------------------------------- #
# Named groups (curves and finite-field groups)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class NamedGroup:
    name: str
    code: int
    bits: Optional[int] = None
    """Approximate security strength in bits, for the strength calculation."""
    post_quantum: bool = False


NAMED_GROUPS: List[NamedGroup] = [
    NamedGroup("secp256r1", 0x0017, 128),
    NamedGroup("secp384r1", 0x0018, 192),
    NamedGroup("secp521r1", 0x0019, 256),
    NamedGroup("x25519", 0x001D, 128),
    NamedGroup("x448", 0x001E, 224),
    NamedGroup("ffdhe2048", 0x0100, 112),
    NamedGroup("ffdhe3072", 0x0101, 128),
    NamedGroup("ffdhe4096", 0x0102, 152),
    NamedGroup("ffdhe6144", 0x0103, 176),
    NamedGroup("ffdhe8192", 0x0104, 200),
    # Brainpool (RFC 7027; RFC 8734 for their TLS 1.3 code points): BSI TR-02102-2 names
    # them beside the NIST curves, so a server configured to it may offer nothing else.
    NamedGroup("brainpoolP256r1", 0x001A, 128),
    NamedGroup("brainpoolP384r1", 0x001B, 192),
    NamedGroup("brainpoolP512r1", 0x001C, 256),
    NamedGroup("brainpoolP256r1tls13", 0x001F, 128),
    NamedGroup("brainpoolP384r1tls13", 0x0020, 192),
    NamedGroup("brainpoolP512r1tls13", 0x0021, 256),
    # Deprecated small/attack-prone curves, kept so offering them is a finding.
    NamedGroup("secp192r1", 0x0013, 96),
    NamedGroup("secp224r1", 0x0015, 112),
    # Post-quantum hybrids.
    NamedGroup("X25519MLKEM768", 0x11EC, 128, post_quantum=True),
    NamedGroup("SecP256r1MLKEM768", 0x11EB, 128, post_quantum=True),
    NamedGroup("X25519Kyber768Draft00", 0x6399, 128, post_quantum=True),
]

#: Every group a TLS 1.2 hello may offer, so a curve is never the reason a server refuses
#: a hello whose answer is all that is read (the enumeration, the active probes): the
#: common ones first, the deprecated and the Brainpool curves last (R6-BC-01/02).
OFFERED_GROUP_CODES: List[int] = [
    0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
    0x0015, 0x0013, 0x001A, 0x001B, 0x001C,
]



#: Why a handshake could not be completed when the server's only group is one this client
#: offers but cannot compute (ffdhe in TLS 1.3, Brainpool): this client's limit, said as
#: such -- the measurement is lost, never "the server refused" (R7-W-03).
GROUP_UNCOMPUTABLE = "the server takes only a key-exchange group this client cannot compute"


def offered_groups(first: List[int]) -> List[int]:
    """``first``, then every other group of :data:`OFFERED_GROUP_CODES`: each probe keeps
    its own order (a server -- and the laboratory -- tells the probes apart by it) and
    still offers every group, so none is refused for a curve alone."""
    return first + [code for code in OFFERED_GROUP_CODES if code not in first]


_GROUP_BY_CODE: Dict[int, NamedGroup] = {g.code: g for g in NAMED_GROUPS}
_GROUP_BY_NAME: Dict[str, NamedGroup] = {g.name: g for g in NAMED_GROUPS}


def named_group(code: int) -> Optional[NamedGroup]:
    return _GROUP_BY_CODE.get(code)


def group_by_name(name: str) -> Optional[NamedGroup]:
    return _GROUP_BY_NAME.get(name)


# --------------------------------------------------------------------------- #
# Signature schemes
# --------------------------------------------------------------------------- #

SIGNATURE_SCHEMES: Dict[int, str] = {
    0x0401: "rsa_pkcs1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519",
    0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256",
    0x080A: "rsa_pss_pss_sha384",
    0x080B: "rsa_pss_pss_sha512",
    # Legacy, SHA-1 and MD5: kept so accepting them is a finding.
    0x0201: "rsa_pkcs1_sha1",
    0x0203: "ecdsa_sha1",
    0x0101: "rsa_pkcs1_md5",
}


def signature_scheme_name(code: int) -> str:
    return SIGNATURE_SCHEMES.get(code, f"0x{code:04X}")


# --------------------------------------------------------------------------- #
# Cipher suites
# --------------------------------------------------------------------------- #

#: TLS 1.3 suites, named separately because they are offered on the 1.3 probe
#: only and negotiate no key exchange or authentication in the name itself.
TLS13_CIPHER_SUITES: Dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
}

#: Pre-1.3 suites. Not exhaustive; every category that changes a verdict is here.
LEGACY_CIPHER_SUITES: Dict[int, str] = {
    # ECDHE, AEAD.
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    # DHE, AEAD.
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    # ECDHE, CBC.
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    # DHE, CBC.
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    # RSA, AEAD.
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    # RSA, CBC (no forward secrecy).
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    # 3DES (Sweet32).
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    # RC4 (biased keystream).
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    # Single DES.
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
    # Export grade (FREAK / Logjam).
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
    # Anonymous (no authentication).
    0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
    0x006C: "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
    0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
    # NULL (no encryption).
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
}

#: IANA suite name -> the OpenSSL name that nginx's ``ssl_ciphers`` and Apache's
#: ``SSLCipherSuite`` take. Deliberately only the well-known forward-secret AEAD
#: suites: a suggested configuration must never name a suite this table has not
#: verified, so anything missing here is reported in a comment, never emitted.
#: TLS 1.3 suites are absent on purpose -- neither server restricts them through
#: these directives.
OPENSSL_CIPHER_NAMES: Dict[str, str] = {
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": "ECDHE-ECDSA-AES128-GCM-SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": "ECDHE-ECDSA-AES256-GCM-SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "ECDHE-RSA-AES128-GCM-SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": "ECDHE-RSA-AES256-GCM-SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": "ECDHE-ECDSA-CHACHA20-POLY1305",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": "ECDHE-RSA-CHACHA20-POLY1305",
    "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256": "DHE-RSA-AES128-GCM-SHA256",
    "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384": "DHE-RSA-AES256-GCM-SHA384",
    "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256": "DHE-RSA-CHACHA20-POLY1305",
}

#: Key-exchange group name as enumerated -> the name OpenSSL's group list takes
#: (``ssl_ecdh_curve`` / ``SSLOpenSSLConfCmd Curves``). A group not listed keeps
#: its enumerated name, which OpenSSL 3 accepts for the RFC 7919 and hybrid groups.
OPENSSL_GROUP_NAMES: Dict[str, str] = {
    "x25519": "X25519",
    "x448": "X448",
    "secp256r1": "prime256v1",
}

#: Signalling suite values, which are never negotiated as a real suite.
SIGNALLING_SUITES: Dict[int, str] = {
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    0x5600: "TLS_FALLBACK_SCSV",
}

def _named_block(start: int, kexes: List[str], cipher: str, macs: List[str]) -> Dict[int, str]:
    """Consecutive IANA code points pairing each key exchange with a 128- and a 256-bit
    variant, the way the Camellia, ARIA and SEED blocks are laid out (RFC 5932, 6209,
    4162). ``macs`` gives the suffix of each of the two."""
    names: Dict[int, str] = {}
    code = start
    for kex in kexes:
        for bits, mac in zip(("128", "256"), macs):
            names[code] = f"TLS_{kex}_WITH_{cipher}_{bits}_{mac}"
            code += 1
    return names


def _single_block(start: int, kexes: List[str], suite: str) -> Dict[int, str]:
    """Consecutive code points, one per key exchange, of the same cipher and MAC."""
    return {start + offset: f"TLS_{kex}_WITH_{suite}" for offset, kex in enumerate(kexes)}


_DH_FAMILY = ["RSA", "DH_DSS", "DH_RSA", "DHE_DSS", "DHE_RSA", "DH_anon"]
_ECC_FAMILY = ["ECDHE_ECDSA", "ECDH_ECDSA", "ECDHE_RSA", "ECDH_RSA"]
_GCM_FAMILY = ["RSA", "DHE_RSA", "DH_RSA", "DHE_DSS", "DH_DSS", "DH_anon", *_ECC_FAMILY]

#: The rest of the IANA TLS cipher-suite registry a server can still be found
#: negotiating: static and anonymous (EC)DH, NULL, export, IDEA, SEED, Camellia, ARIA
#: and CCM. Offered after the main list, in batches (see ``tls.enumerate``), so a server
#: that accepts only these is still seen -- and an anonymous or NULL suite outside the
#: main list is not invisible. PSK, SRP, Kerberos and GOST suites need a credential this
#: tool does not have; their code points are offered too, and one chosen is reported by
#: its code as unrecognised.
EXTRA_CIPHER_SUITES: Dict[int, str] = {
    0x0007: "TLS_RSA_WITH_IDEA_CBC_SHA",
    0x000B: "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x000C: "TLS_DH_DSS_WITH_DES_CBC_SHA",
    0x000D: "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
    0x000E: "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x000F: "TLS_DH_RSA_WITH_DES_CBC_SHA",
    0x0010: "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
    0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
    0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
    0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
    0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",
    0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
    **_single_block(0x0030, _DH_FAMILY[1:], "AES_128_CBC_SHA"),
    **_single_block(0x0036, _DH_FAMILY[1:], "AES_256_CBC_SHA"),
    **_single_block(0x003E, ["DH_DSS", "DH_RSA", "DHE_DSS"], "AES_128_CBC_SHA256"),
    **_single_block(0x0068, ["DH_DSS", "DH_RSA", "DHE_DSS"], "AES_256_CBC_SHA256"),
    0x006D: "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
    **_named_block(0x00A0, ["DH_RSA", "DHE_DSS", "DH_DSS", "DH_anon"], "AES",
                   ["GCM_SHA256", "GCM_SHA384"]),
    **_single_block(0x0041, _DH_FAMILY, "CAMELLIA_128_CBC_SHA"),
    **_single_block(0x0084, _DH_FAMILY, "CAMELLIA_256_CBC_SHA"),
    **_single_block(0x0096, _DH_FAMILY, "SEED_CBC_SHA"),
    **_single_block(0x00BA, _DH_FAMILY, "CAMELLIA_128_CBC_SHA256"),
    **_single_block(0x00C0, _DH_FAMILY, "CAMELLIA_256_CBC_SHA256"),
    0xC001: "TLS_ECDH_ECDSA_WITH_NULL_SHA",
    0xC002: "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
    0xC003: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC004: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
    0xC005: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
    0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
    0xC00B: "TLS_ECDH_RSA_WITH_NULL_SHA",
    0xC00C: "TLS_ECDH_RSA_WITH_RC4_128_SHA",
    0xC00D: "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC00E: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
    0xC00F: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
    0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
    0xC015: "TLS_ECDH_anon_WITH_NULL_SHA",
    0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
    0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
    0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
    0xC025: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC026: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC029: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
    0xC02A: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
    0xC02D: "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02E: "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC031: "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
    0xC032: "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
    **_named_block(0xC03C, [*_DH_FAMILY, *_ECC_FAMILY], "ARIA", ["CBC_SHA256", "CBC_SHA384"]),
    **_named_block(0xC050, _GCM_FAMILY, "ARIA", ["GCM_SHA256", "GCM_SHA384"]),
    **_named_block(0xC072, _ECC_FAMILY, "CAMELLIA", ["CBC_SHA256", "CBC_SHA384"]),
    **_named_block(0xC07A, _GCM_FAMILY, "CAMELLIA", ["GCM_SHA256", "GCM_SHA384"]),
    0xC09C: "TLS_RSA_WITH_AES_128_CCM",
    0xC09D: "TLS_RSA_WITH_AES_256_CCM",
    0xC09E: "TLS_DHE_RSA_WITH_AES_128_CCM",
    0xC09F: "TLS_DHE_RSA_WITH_AES_256_CCM",
    0xC0A0: "TLS_RSA_WITH_AES_128_CCM_8",
    0xC0A1: "TLS_RSA_WITH_AES_256_CCM_8",
    0xC0A2: "TLS_DHE_RSA_WITH_AES_128_CCM_8",
    0xC0A3: "TLS_DHE_RSA_WITH_AES_256_CCM_8",
    0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
    0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    0xC0AE: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
    0xC0AF: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
}

#: Every pre-1.3 code point the registry assigns or reserves in the ranges suites live
#: in, minus the main list, the signalling values and NULL_WITH_NULL_NULL: what the
#: second pass of the enumeration offers.
EXTRA_CIPHER_CODES: List[int] = [
    code
    for code in [*range(0x0001, 0x0100), *range(0xC001, 0xC100), *range(0xCCA8, 0xCCAF)]
    if code not in LEGACY_CIPHER_SUITES and code not in SIGNALLING_SUITES
]


_ALL_CIPHER_SUITES: Dict[int, str] = {
    **TLS13_CIPHER_SUITES,
    **LEGACY_CIPHER_SUITES,
    **EXTRA_CIPHER_SUITES,
    **SIGNALLING_SUITES,
}


def cipher_suite_name(code: int) -> str:
    return _ALL_CIPHER_SUITES.get(code, f"UNKNOWN-0x{code:04X}")


def cipher_suite_tags(name: str) -> List[str]:
    """The shape-tags of a cipher suite, read from its standardised name.

    The policy maps these tags to a category, so a rule written about ``cbc`` or
    ``rc4`` keeps working for a suite nobody has catalogued yet. Deriving them
    from the name is mechanical -- the names are structured on purpose -- which
    is why it lives here rather than as a hand-kept table.
    """
    upper = name.upper()
    is_tls13 = upper.startswith("TLS_AES_") or upper.startswith("TLS_CHACHA20")
    forward_secret = is_tls13 or "DHE" in upper or "EDH" in upper
    aead = is_tls13 or "GCM" in upper or "CCM" in upper or "POLY1305" in upper

    tags: List[str] = []
    if "NULL" in upper:
        tags.append("null")
    if "ANON" in upper:
        tags.append("anon")
    if "EXPORT" in upper:
        tags.append("export")
    if "RC4" in upper:
        tags.append("rc4")
    if "IDEA" in upper:
        tags.append("idea")
    if "3DES" in upper:
        tags.append("3des")
    elif "DES_CBC" in upper or "WITH_DES" in upper:
        tags.append("des")
    if "MD5" in upper:
        tags.append("md5")
    # A 64-bit block (3DES, single DES and DES40, IDEA, RC2, GOST 28147-89, Magma): past a few
    # GiB under one key, a birthday collision of ciphertext blocks leaks plaintext (Sweet32,
    # CVE-2016-2183). Informational: each cipher scores through its own tag.
    if any(cipher in upper for cipher in ("3DES", "_DES", "IDEA", "RC2", "28147", "MAGMA")):
        tags.append("block-64")
    if "CBC" in upper:
        tags.append("cbc")
    if aead:
        tags.append("aead")
    # CCM with an 8-byte tag. RFC 8447 section 8: "CCM_8 cipher suites are not marked as
    # 'Recommended'", for their "significantly truncated authentication tag" (the IANA
    # registry has every one at N, TLS_AES_128_CCM_8_SHA256 included); NIST SP 800-52r2
    # 3.3.1.1 lists them as acceptable but says "Prefer CCM over CCM_8". So: acceptable.
    if "CCM_8" in upper:
        tags.append("ccm8")
    # Static finite-field DH (DH_RSA, DH_DSS): the same DH secret in every connection,
    # the precondition of Raccoon. Informational, like pfs; it scores through
    # no-forward-secrecy.
    if "_DH_RSA_" in upper or "_DH_DSS_" in upper:
        tags.append("static-dh")
    # Static RSA key transport: the client encrypts the premaster secret with PKCS#1 v1.5
    # under the server's certificate key (RFC 5246 7.4.7.1). SP 800-131A Rev. 2 Table 5:
    # "After December 31, 2023, the use of PKCS1-v 1_5 padding scheme is disallowed".
    # Informational, like static-dh: it scores through no-forward-secrecy.
    if upper.startswith(("TLS_RSA_WITH_", "TLS_RSA_EXPORT", "TLS_RSA_PSK_")):
        tags.append("rsa-kx")
    tags.append("pfs" if forward_secret else "no-forward-secrecy")
    # A trailing "_SHA" (not _SHA256/384/512) is an HMAC-SHA1 MAC.
    if upper.endswith("_SHA") and not is_tls13:
        tags.append("sha1")
    return tags
