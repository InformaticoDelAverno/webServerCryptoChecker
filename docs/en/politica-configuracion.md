# Policy manual — configuration checks

Back to the [manual](README.md) · related:
[algorithms](politica-algoritmos.md) ·
[vulnerabilities](politica-vulnerabilidades.md) ·
[conformance profiles](politica-normativas.md) · [Español](../es/politica-configuracion.md).

These checks look at **how the service is set up**, not which algorithms it
offers: what the site tells a browser about its own security, how the TLS behaves
beyond the list of suites, and what the certificate says apart from its key's
strength. They are the web equivalent of what, in other auditors, would be a
daemon's configuration directives.

> **There is no configuration file to audit here.** There is no effective-configuration
> dump to read, and the tool does not authenticate to the machine or inspect its
> files. Everything in this manual is observed **from the outside**, on the
> same scan connection. And so, unlike the algorithm or vulnerability policy,
> **these checks are code, not JSON data**: they live in
> [`http_layer.py`](../../web_crypto_checker/http_layer.py),
> [`assessment.py`](../../web_crypto_checker/assessment.py),
> [`pki/certificates.py`](../../web_crypto_checker/pki/certificates.py),
> [`mixed_content.py`](../../web_crypto_checker/mixed_content.py) and
> [`subresource_integrity.py`](../../web_crypto_checker/subresource_integrity.py).
> Adding one is editing one of these functions, not a list.

---

## The shape of a finding

They all produce the same object, a `Finding` with id, severity, title,
description, remediation and, where it applies, the concrete `items` (the cookies,
the URLs, the origins) that fired it:

```python
Finding(
    "HTTP-NO-HSTS",
    Severity.MEDIUM,
    t("find.http_no_hsts.title"),
    t("find.http_no_hsts.desc"),
    remediation=t("find.http_no_hsts.rem"),
)
```

The severity is **fixed in code** (there is no configurable expectation like
`expect`), and the prose is translated by its message key. The condition that
decides whether the finding is produced is Python, not a policy comparator.

---

## The HTTP layer

Over an established HTTPS connection, the tool sends **one** `GET`, reads the
response headers and a bounded slice of the body, and from that draws what the site
tells a browser. It lives in
[`http_layer.py`](../../web_crypto_checker/http_layer.py).

### HSTS (`Strict-Transport-Security`)

| id | Severity | When |
|---|---|---|
| `HTTP-NO-HSTS` | medium | No HSTS header, or one without a valid `max-age` or with a repeated directive (RFC 6797 6.1: a browser ignores it whole). |
| `HTTP-WEAK-HSTS` | low | `max-age` below 180 days. |
| `HTTP-HSTS-NO-SUBDOMAINS` | low | HSTS without `includeSubDomains`. |
| `HTTP-HSTS-PRELOAD-INELIGIBLE` | low | Asks for `preload` but does not meet its requirements (a one-year `max-age` **and** `includeSubDomains`). |

Only the **first** HSTS header of a response counts, as in a browser (RFC 6797
8.1): a second one cannot lengthen or harden what the first says.

### Port-80 redirect

`HTTP-NO-HTTPS-REDIRECT` (medium) fires when port 80 serves cleartext HTTP or
redirects to another `http://` URL without upgrading to HTTPS. A browser's first,
un-cached visit arrives in cleartext; if nothing bounces it to `https://`, that
request travels exposed. Judged only on a standard HTTPS target (443).

### `Content-Security-Policy`, parsed

The CSP is not merely recorded: it is **parsed** (`_csp_findings`). Over the
sources that govern scripts (`script-src`, or `default-src` as a fallback):

| id | Severity | When |
|---|---|---|
| `HTTP-CSP-UNSAFE-INLINE` | medium | `'unsafe-inline'` without a nonce, hash or `'strict-dynamic'` neutralising it. |
| `HTTP-CSP-UNSAFE-EVAL` | low | `'unsafe-eval'`. |
| `HTTP-CSP-BROAD-SCRIPT-SRC` | medium | A wildcard source (`*`, `http:`, `https:`, `data:`). |
| `HTTP-CSP-NO-SCRIPT-POLICY` | medium | The CSP carries no `script-src`, `script-src-elem` or `default-src` (for example, only `upgrade-insecure-requests`): it does not restrict scripts. |
| `HTTP-FRAME-ANCESTORS-OPEN` | medium | `frame-ancestors` admits anyone (`*`, a bare scheme, a wildcard host): it does not protect against clickjacking. |

### Other security headers

`x-content-type-options`, `x-frame-options` and `referrer-policy` are checked by
absence (findings `HTTP-NO-XCTO`, `HTTP-NO-XFO`, `HTTP-NO-REFERRER-POLICY`, all
low, defined as data in `_MISSING_HEADER_FINDINGS`) and also by ineffective
presence. A missing `x-frame-options` does not count when the CSP carries a
`frame-ancestors` that really restricts, which supersedes it (CSP Level 2,
7.7.3); an open one gives `HTTP-FRAME-ANCESTORS-OPEN` and does not suppress
`HTTP-NO-XFO`:

- `HTTP-XCTO-INEFFECTIVE` (low): the header is there but its value is not
  `nosniff`.
- `HTTP-XFO-INEFFECTIVE` (low): the value is neither `DENY` nor `SAMEORIGIN`
  —**and** the CSP carries no restrictive `frame-ancestors`, which would cover
  clickjacking anyway.

### Cookies

From each `Set-Cookie`:

| id | Severity | When |
|---|---|---|
| `HTTP-INSECURE-COOKIE` | medium | No `Secure`. |
| `HTTP-COOKIE-NO-HTTPONLY` | low | No `HttpOnly`. |
| `HTTP-COOKIE-WEAK-SAMESITE` | low | No `SameSite`, or `SameSite=None` without `Secure`. |
| `HTTP-COOKIE-PREFIX-INVALID` | medium | Breaks its `__Secure-`/`__Host-` name-prefix contract (RFC 6265bis). |

### CORS

An `Origin` no real site would use (`…​.invalid`) is sent to see how the server
responds. If the server reflects it in `Access-Control-Allow-Origin`:

- `HTTP-CORS-CREDENTIALED` (high): reflects the origin **and** allows credentials
  —the worst case.
- `HTTP-CORS-OPEN` (low): reflects any origin, or answers `*`, without
  credentials.

### Mixed content and Subresource Integrity

From the (bounded) page body, two HTML scanners built on the standard library.
The request accepts compression as a browser does (`Accept-Encoding: gzip,
deflate`), and the body is put back together from its chunks (`chunked`) and
decoded (`gzip`, `deflate`) before it is read; a body that cannot be decoded
(`br`) leaves both checks **not measured**, not clean:

- **Mixed content**
  ([`mixed_content.py`](../../web_crypto_checker/mixed_content.py)): an explicit
  `http://` subresource on an HTTPS page. `HTTP-MIXED-ACTIVE` (high) for what runs
  code —`<script>`, stylesheet, `<iframe>`, `<object>`, `<embed>`, a form's
  `action`, `formaction`, a `<link rel=preload>`, `modulepreload` or
  `prefetch`—, which the browser **blocks**; `HTTP-MIXED-PASSIVE` (low) for image
  (also the `srcset` candidates and an `<input type=image>`), audio or video,
  which it **warns** about. A relative or protocol-relative URL inherits the
  page's `https` and does not count, unless an earlier `<base href="http://…">`
  makes it `http://`.
- **SRI**
  ([`subresource_integrity.py`](../../web_crypto_checker/subresource_integrity.py)):
  `HTTP-SUBRESOURCE-NO-SRI` (low) for a `<script>` or stylesheet **from another
  origin** with no `integrity` attribute. A same-origin resource does not need it.

### Cleartext HTTP

If **no** TLS could be established and the server answers HTTP over a plain socket,
`HTTP-CLEARTEXT` (**critical**): the traffic goes unencrypted. A server whose
handshake neither completes nor answers in the clear is reported as **not
measured**, never as "no problem found".

---

## TLS behaviour

Beyond the list of suites, how the server negotiates. These findings come from
`_feature_findings` (and `TLS-NOTHING-NEGOTIATED`, from
`_nothing_negotiated_findings`) in [`assessment.py`](../../web_crypto_checker/assessment.py); most are gathered by the
extended probe that `--active` enables. Secure renegotiation, EMS,
Encrypt-then-MAC, resumption, the sentinel and compression are measured with the
enumerated suites, and also on a server that only speaks TLS 1.0 or 1.1:

| id | Severity | What |
|---|---|---|
| `TLS-0RTT-ENABLED` | low | TLS 1.3 with early data (0-RTT), which an attacker can replay. |
| `TLS-NOTHING-NEGOTIATED` | high | The server answers TLS but refuses every version and suite offered: it was not evaluated. |
| `NOT-TLS` | high | The port answers TLS hellos in another protocol (an SSH banner or an SMTP one without STARTTLS, bytes of no protocol): it does not speak TLS. If it answers cleartext HTTP, `HTTP-CLEARTEXT` says so and neither of the two is raised. |
| `TLS-INSECURE-RENEGOTIATION` | medium | No secure renegotiation (RFC 5746). Caps the grade at **C** (`no_secure_renegotiation`). |
| `TLS-NO-EXTENDED-MASTER-SECRET` | low | No extended master secret. |
| `SIGNATURE-SHA1-FALLBACK` | low | Under TLS 1.2 it signs with SHA-256 or stronger when offered, but still signs with SHA-1 for a client that offers only SHA-1 (SLOTH, CVE-2015-7575). It does not cap the grade: no current client asks for it. It is low only when it signs with SHA-1 **solely** when that is all it is offered, on every certificate it signs with: one that picks it over a current client's list, or over a current client's list without RSA-PSS (OpenSSL 1.0.2 and its kind), or on the RSA path of a dual-certificate server whose ECDSA path signs with SHA-256, is `SIGNATURE-INSECURE` (`insecure`, F). The suggested configuration leaves SHA-1 out (`SignatureAlgorithms`). |
| `TLS-NO-ENCRYPT-THEN-MAC` | low | No encrypt-then-MAC. |
| `TLS-NO-FALLBACK-SCSV` / `TLS-NO-DOWNGRADE-SENTINEL` | low | No anti-downgrade protection. |
| `TLS-NO-CIPHER-PREFERENCE` | low | The server does not enforce its suite order. |
| `TLS-GREASE-INTOLERANT` | low | Does not tolerate GREASE values. |
| `TLS-WEAK-DH-PARAMS` | medium/high | Diffie-Hellman prime < 2048 bits (high if < 1024). The `DHE <bits>-bit` group is also `insecure` and caps the grade at **F** (`any_insecure_offered`). |
| `TLS-COMPRESSION` | high | TLS compression enabled (the CRIME surface). Caps the grade at **C** (`tls_compression`). |
| `SSLV2-EXPORT-CIPHERS` | high | SSL 2.0 offering export ciphers (makes DROWN practical). |

---

## The certificate, beyond the key

The certificate's key strength and signature algorithm **are** a scored algorithm
class (see [`politica-algoritmos.md`](politica-algoritmos.md)). Everything else
about the certificate —validity, chain, trust, hygiene— is these checks, in
[`assessment.py`](../../web_crypto_checker/assessment.py) and
[`pki/certificates.py`](../../web_crypto_checker/pki/certificates.py):

- **Validity and matching:** `CERT-EXPIRED`, `CERT-NOT-YET-VALID`,
  `CERT-HOSTNAME-MISMATCH`, `CERT-CHAIN-EXPIRED` (an intermediate outside its
  validity breaks the path even if the leaf is fine).
- **Name:** only the `subjectAltName` counts (RFC 9525; the subject's CN is not
  read). A target that is an IP address only matches the SAN's `iPAddress`
  entries; a wildcard covers exactly one label and only with two labels under it
  (`*.example.com` yes, `*.com` no).
- **Purpose and shape:** `CERT-EKU-NO-SERVER-AUTH` (not usable to authenticate a
  server), `CERT-KEY-USAGE` (the KeyUsage forbids what the server does with the
  key: `digitalSignature` for a signing key exchange, `keyEncipherment` for static
  RSA; it invalidates the certificate), `CERT-ANY-EKU` (low: the EKU allows
  `anyExtendedKeyUsage`), `CERT-NO-SAN` (medium), `CERT-VALIDITY-TOO-LONG`
  (medium: validity above the Baseline Requirements maximum **on its issue
  date** —825 days before 2020-09-01, 398 from then, 200 from 2026-03-15, 100
  from 2027-03-15 and 47 from 2029-03-15, per CA/Browser Forum ballot SC-081—),
  `CERT-LEAF-IS-CA` (medium).
- **Trust and chain:** `CERT-UNTRUSTED` (does not chain to a root of the store;
  also a self-signed leaf that is not in it), `CERT-SELF-SIGNED` (medium),
  `CERT-CHAIN-INCOMPLETE` (low, had to be completed via AIA),
  `CERT-CHAIN-CONTAINS-ANCHOR` (low, the root travels in the chain),
  `CERT-CHAIN-ORDER` (low, the chain is out of order or carries extra
  certificates), `CERT-BAD-SIGNATURE` (an internal signature on the path does not
  verify). The path is built by name and signature among the presented
  certificates, in any order and without the extras (RFC 8446 4.4.2); an
  intermediate whose EKU does not allow `serverAuth` is not valid for it. A
  NameConstraints exclusion with a leading dot (`.example.com`) excludes the
  domain and all its subdomains.
- **Transparency:** `CERT-NO-CT` (medium): a certificate that chains to the
  system's public store without any embedded SCT that verifies; Chrome and Safari
  reject it. SCTs sent in the TLS extension or the OCSP staple are not read.
- **Reading:** `CERT-NOT-RETRIEVED` (high): the server speaks TLS but its
  certificate could not be read, so it was not evaluated.
- **Weaknesses:** `CERT-ROCA` (CVE-2017-15361), `CERT-RSA-EXPONENT` (an invalid RSA
  exponent, below 3 or even: forgeable signatures, F), `CERT-RSA-SMALL-EXPONENT` (low:
  between 3 and 2^16), `CERT-WEAK-KEY`,
  `CERT-WEAK-SIGNATURE`, `CERT-CHAIN-WEAK-KEY` (an intermediate with a weak key),
  `CERT-CHAIN-WEAK-SIGNATURE` (an intermediate with an insecure signature).
- **Revocation and stapling:** `CERT-REVOKED`, `OCSP-STAPLE-INVALID`,
  `OCSP-MUST-STAPLE-VIOLATED` (high: the certificate requires stapling and the
  server does not do it). The staple is always read; the OCSP responder and the
  CRL are only asked with `--active`. The OCSP request names the certificate with
  a SHA-1 CertID, as RFC 5019 §2.1.1 requires of a client (that hash only
  identifies the certificate; the response's signature is what protects it), and
  a response — a staple above all — that names it with SHA-256, SHA-384 or SHA-512
  matches too.
- **Alternate certificate:** a server may hold a second certificate (an RSA hidden
  behind an ECDSA); it is assessed the same way, it enters the certificate class
  and its problems surface as `CERT-ALTERNATE-INVALID` / `CERT-ALTERNATE-WEAK` so
  they are not hidden behind the valid default certificate; when it only has low
  notices (an unsettled revocation, an expiry ahead), as `CERT-ALTERNATE-NOTICE`, low.

### The ones that do move the grade

Unlike everything above, a few certificate findings **force a grade cap**, because
a browser would reject the certificate outright:

- Anything that marks the certificate invalid —the list is closed:
  `CERT-EXPIRED`, `CERT-NOT-YET-VALID`, `CERT-HOSTNAME-MISMATCH`,
  `CERT-CHAIN-EXPIRED`, `CERT-EKU-NO-SERVER-AUTH`, `CERT-KEY-USAGE`,
  `CERT-UNTRUSTED`, `CERT-REVOKED`, `CERT-BAD-SIGNATURE`, `CERT-ROCA` and `CERT-RSA-EXPONENT`, on the
  default certificate, or `CERT-ALTERNATE-INVALID` if it is the alternate that has
  one of them— activates the `certificate_invalid` cap → **F**. The certificate
  class also becomes `insecure` (0 points), which fires `any_insecure_offered`
  too, and the verdict stays at `insecure`; the same holds for the alternate.
- `CERT-SELF-SIGNED`, on the default certificate or the alternate, activates
  `self_signed` → **C**. With the system's public store a self-signed leaf is also
  `CERT-UNTRUSTED` (**F**); the `self_signed` cap is what decides when the
  self-signed certificate is in your `--ca-bundle` or with `--no-trust`.
- `CERT-NOT-RETRIEVED` activates `certificate_not_retrieved` → **C**, and the
  verdict cannot be `secure` or `acceptable` (`unknown`).
- `CERT-WEAK-KEY`, `CERT-WEAK-SIGNATURE`, `CERT-CHAIN-WEAK-KEY` and
  `CERT-CHAIN-WEAK-SIGNATURE` mirror the certificate's category, which scores and
  counts the leaf, every intermediate that is not an anchor and the alternate: an
  EC P-224 key or a DSA key of 2048 bits or more leaves the class at `weak` (40,
  and `any_weak_offered` → **C**); an RSA or DSA key under 2048 (NIST SP 800-131A
  Rev. 2 has disallowed it for signatures since 2013), an EC key under 224 or an
  MD2/MD4/MD5/SHA-1 signature, at `insecure` (0, and `any_insecure_offered` →
  **F**).

The named caps live in `scoring.grade_caps` of
[`algorithms.json`](../../web_crypto_checker/data/algorithms.json) and are applied
in `_apply_caps`.

---

## What these checks do **not** do

- **They are not configured in the JSON policy.** Their severity and condition are
  in code; `algorithms.json` only holds the `grade_caps` a few of them activate.
  That is the difference from the algorithm classes and the vulnerabilities, which
  are data.
- **The HTTP layer and almost all TLS behaviour do not move the letter.** They
  produce findings with their severity —which count toward `--fail-on` and the
  report—, but the grade is set by the five classes that score (protocol,
  cipher, group, signature and certificate) and the named caps. The exceptions:
  TLS compression (`tls_compression` → **C**), the lack of secure renegotiation
  on a TLS 1.2-or-older server (`no_secure_renegotiation` → **C**) and a target
  that only serves **cleartext HTTP**, which is judged with 0, `F` and
  `insecure`.
- **They do not invent what they did not see.** If `--active` did not run, the
  behaviour checks that depend on it are not evaluated to "fine": they simply do
  not appear, and the report distinguishes "not measured" from "no problem found".
</content>
