# Conformance profiles

Back to the [manual](README.md) · related: [plugins](plugins.md) ·
[document provenance](../estandares/README.md) · [Español](../es/politica-normativas.md).

A standard is not code of this tool: it is a document someone else maintains and
revises on their own calendar. That is why **each standard is a directory** under
[`web_crypto_checker/data/profiles/`](../../web_crypto_checker/data/profiles/README.md)
and **each file inside it is an edition**; it is **evaluated**, not compiled.
Adding next year's edition is adding a file; last year's stays and can still be
measured against. With more than one edition, exactly one carries
`"current": true`; the loader refuses if none or several do.

## How it is evaluated

Profiles are selected with `--profile <id>` (the edition **in force**) or with
`--profile <id>@<edition>` for a specific edition (repeatable), and listed with
`--list-profiles`. The standard's identifier is the directory name; the
edition's, its file name without `.json`.

```bash
web-crypto-checker example.com --profile mozilla-intermediate --profile pci-dss-4
web-crypto-checker --list-profiles
```

A profile produces, per endpoint, one of three results:

- **`pass`** (`pass` in the CSV's `status` column) — everything the profile requires was checkable and was met.
- **`fail`** (`fail`) — there is at least one violation (it is a test, and it settles the
  question).
- **`not assessed`** (`not-assessed`) — no violations, but some requirement **could not be
  checked** (the scan did not see enough). It is not a pass: a check that could
  not run was not passed, it was skipped, and reporting the two the same would
  certify a server that was never understood.

## What a profile can require

A profile file is JSON with these sections (all optional):

| Key | Meaning |
|---|---|
| `name`, `authority`, `edition`, `reference`, `url`, `summary`, `notes` | Metadata and the exact **citation** of the document. `name` is the standard's official name, with no tail, and is never translated. |
| `summaries` | The description (`summary`) in other languages, `{"es": "…"}`: the report uses the one of the requested language. |
| `references` | The passage encoded (`reference`) in other languages, `{"es": "…"}`: the document's own titles and section numbers stay as they are; the tool's words around them, those of each location too («tabla 2», «apéndice G», «anexo A», «recomendación 7.4»), are translated. `--list-profiles`, `--explain` and the JSON use the one of the requested language. |
| `authorities` | The authority in other languages when it names a country, `{"es": "ANSSI (Francia)"}`. |
| `editions` | The edition in other languages when it carries the tool's own words, `{"es": "FIPS 140-3, anexo A; …"}`; figures and dates are neutral data and stay. |
| `translated_notes` | The notes (`notes`) in other languages, `{"es": "…"}`: a Spanish report carries them translated, with the document's words between quotation marks as published. |
| `kind` | `algorithm-strength` (default: measure what the server offers against the document's rules) or `policy-conformance` (measure against the categories of the tool's own policy, for a document that does not name algorithms). |
| `protocols.allow` / `protocols.disallow` | TLS versions allowed or forbidden. |
| `cipher_tags.disallow` | Suite shapes forbidden by **tag** (e.g. `rc4`, `3des`, `cbc`). |
| `cipher_suites.allow` | **Allowlist** of exact IANA suites (for a document that publishes its table of authorised suites: BSI, CCN-STIC-807, CNSA, FIPS). |
| `groups.allow` / `groups.disallow` | Key-exchange groups. |
| `groups.min_order_bits` | Minimum order, in bits, of the ECDHE key exchange's curve (about twice its strength: P-256 and X25519, 256; P-224, 224). An `ffdhe` group is judged by `dh.min_bits` and an ML-KEM hybrid by neither. ANSSI (250, RègleCourbeElliptiqueGFp) and Mozilla (256, `ecdh_param_size`). |
| `signature_algorithms.allow` / `.disallow` | Signature schemes. |
| `certificate.min_rsa_bits` / `min_ec_bits` / `disallow_sha1` | Minimum key and signature strength of the certificate, on **the whole path**: every leaf a client can be handed (the default and the alternate) and their non-anchor intermediates. "SHA-1" includes MD5, MD4 and MD2. A key whose type or size cannot be recognised is **not assessed**, never "pass". |
| `certificate.allowed_key_types` / `allowed_signatures` | Allowlists of key type (`ecdsa`, `rsa`…) and signature algorithm for each leaf (Mozilla: modern allows ECDSA only). |
| `certificate.required_key_types` | Key types **at least one** leaf must have (NIST SP 800-52r2: "at a minimum" an RSA or ECDSA certificate; a DSA or EdDSA one passes only next to one of those). |
| `certificate.require_valid` | The certificate must validate: trusted, within its dates, for this name, not revoked and with a usage that allows TLS server authentication. Without a trust store, not assessed; and, like every rule, not assessed when an input it reads was not measured: the revocation of a chain that names a responder or a list, without `--active` (unless the leaf's authentic OCSP staple settles it and no intermediate names one), or asked and not settled, for the leaf or an intermediate (R5-A-01). |
| `dh.min_bits` | Minimum size of the DH prime a DHE suite negotiates, and of a TLS 1.3 `ffdhe` group. |
| `compression.forbid` | Forbids TLS compression. |
| `renegotiation.require_secure` | Requires RFC 5746 secure renegotiation on a TLS 1.2-or-older server. |
| `vulnerabilities.forbid` | Severities (`critical`, `high`…) of a **confirmed** vulnerability (on the wire or by an active probe) that break the profile. Version-based and undetermined ones do not count. Heartbleed, CCS injection and ROBOT are confirmed by the active probes only, so on a TLS 1.2-or-older endpoint scanned without `--active` (or a report that does not say) the profile is **not assessed**, with that reason, never "pass". |
| `minimum_security_strength` | Minimum effective security strength in bits (NIST SP 800-57). `null` when the document publishes no figure (ANSSI, on purpose). |
| `hsts.require` / `hsts.min_age` | Require HSTS (and a minimum `max-age`). |
| `ocsp_stapling.require` | Require the server to **staple** OCSP. |
| `forbid_local_categories` | For `policy-conformance`: the local categories (`weak`, `insecure`) that any offered algorithm must not carry. |

What the bundled profiles carry today:

- `ssl2` disallowed in NIST SP 800-52r2, PCI DSS v4.0.1 and CIS IIS 10, and outside the
  permitted versions of those with `protocols.allow`. On top of that, **the SSL 2.0
  ciphers go through the suite rules**: every one carries MD5 (SSL 2.0's MAC and key
  derivation), so a profile that forbids `md5` (SP 800-131A, ANSSI, SP 800-52r2,
  PCI, CIS NGINX) or `export` (with export ciphers) fails it, and so does one with a
  suite allowlist (BSI, CNSA, ENS, FIPS, Mozilla), because none names an SSL 2.0
  cipher.
- `cipher_suites.allow` in NIST SP 800-52r2: the 60 suites of §3.3.1.1-§3.3.1.2 and
  the 24 pre-shared-key ones of Appendix C (no ChaCha20). The RSA key-transport
  suites of Appendix D are left out: they were a transition SP 800-131A closed in
  2023.
- `rsa-kx` (RSA PKCS#1 v1.5 key transport, `TLS_RSA_WITH_*`) disallowed in SP
  800-131A (Table 5, p. 21: disallowed after 31 December 2023), and outside the
  FIPS 140-3 allowlist.
- `certificate.required_key_types` `[rsa, ecdsa]` in NIST SP 800-52r2.
- `certificate.require_valid` in PCI DSS v4.0.1, NIST SP 800-52r2, Mozilla (both), ENS,
  CIS Apache and CIS NGINX. CIS IIS 10 has no recommendation on the certificate.
  SP 800-131A, ANSSI, BSI, CNSA and FIPS judge the strength of the algorithms and
  keys (on the whole path), not validity: the profile's notes say so, and validity
  is in the grade (`certificate_invalid` caps it at F) and in the
  secure-configuration profiles.
- `dh.min_bits` in Mozilla intermediate (2048), NIST SP 800-52r2 (2048), PCI DSS v4.0.1
  (2048), BSI TR-02102-2 (3000), CNSA 1.0 (3072) and ANSSI (2048,
  RègleLogDiscretGFp.1, p. 28).
- `groups.min_order_bits` in ANSSI (250, RègleCourbeElliptiqueGFp.1, p. 29) and Mozilla
  intermediate and modern (256, `ecdh_param_size`). Both rules are of the
  discrete-logarithm problem: they bind the key exchange as much as the certificate
  key.
- `compression.forbid` and `renegotiation.require_secure` in NIST SP 800-52r2 and
  PCI DSS v4.0.1 (4.2.1: "only secure versions or configurations"; CRIME and
  CVE-2009-3555 are published attacks). Mozilla 5.7 has no field for either, so its
  profile does not rule on them (the grade caps both at C).
- `vulnerabilities.forbid` `[critical, high]` in every profile of a document that
  requires a secure configuration: PCI DSS v4.0.1, NIST SP 800-52r2 (§3.8, patches kept
  up to date), Mozilla (both), ENS (op.exp.4, mp.com.3.2), the three CIS ones
  (patches kept up to date) and ISO 27002. The algorithm-strength ones (SP 800-131A,
  FIPS 140-3, CNSA, ANSSI, BSI) do not carry it, because those documents do not rule
  on implementation flaws, and their notes say so: a pass there does not say the
  implementation is sound.
- Mozilla's key type and signature lists.

ISO 27002 judges the certificate by its class, so an invalid one is `insecure`
however good its key. The citations, with their PDF page, are in
`docs/estandares/CITATION_MAP.md`.

**Tags versus allowlists.** A document that publishes a table of authorised
suites is encoded with `cipher_suites.allow` (exact IANA names), because a tag
does not tell AES from ChaCha20 and these documents turn on exactly that (BSI and
FIPS exclude ChaCha20; ENS authorises it). A document that forbids weak *shapes*
is encoded with `cipher_tags.disallow`. Both mechanisms exist and each profile
uses the one its document really is.

## Citing the sources

**Every rule refers back to an exact section or table of a real document**, cited
in `reference`/`notes`. The source documents (URL, date and SHA-256, and which
profile each one feeds) are in [`docs/estandares/`](../estandares/README.md). Not
all of them may be redistributed (PCI DSS and ISO/IEC are paid; NIST is public
domain; CIS is CC BY-NC-SA), so they are **cited** and obtained from their
publisher. The full profile table is in the
[`data/profiles/` README](../../web_crypto_checker/data/profiles/README.md).

`docs/estandares/CITATION_MAP.md` goes one step further: encoded rule by encoded
rule, it carries the exact section and the **verbatim text** that justifies it.
Its text is what `--explain` reproduces, quoted and attributed, when you ask
about an identifier:

```bash
web-crypto-checker --explain tls1_0     # what it is, how it is judged, who says so and what they say
web-crypto-checker --explain pci-dss-4  # every rule of one standard, with its quotes
```

The `CITATION_MAP` is documentation and **does not travel in the distribution**
-- it reproduces the standards at length and not all of them are ours to
redistribute -- so its rows are **generated** into the package data file
`web_crypto_checker/data/citations.json`, which does travel: that is what keeps
the quotes in an installed copy. The map stays the source and the JSON is
derived, so it is never edited by hand:

```bash
python3 tools/citations.py            # check that the data still follows the map
python3 tools/citations.py --update   # regenerate it after editing the map
```

`tests/test_citations.py` regenerates and compares inside the suite, so a map
edited without regenerating turns it red and says which standard and which row
moved.

## Writing your own

Create a `data/profiles/<id>/` directory with a `<edition>.json` file inside it
(copying the closest profile), adjust the keys and cite the source in
`reference`/`notes`. The directory name is the standard's identifier; the file
name, the edition (lowercase letters, digits, dots and hyphens). With a single
edition it is the one in force; with several, mark one with `"current": true`.
Like everything else in this tool: **data, not code**.
