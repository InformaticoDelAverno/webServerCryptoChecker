# Policy manual — vulnerabilities

Back to the [manual](README.md) · related:
[algorithms](politica-algoritmos.md) · [configuration](politica-configuracion.md) ·
[conformance profiles](politica-normativas.md) · [Español](../es/politica-vulnerabilidades.md).

A known vulnerability is written entirely as data in the `vulnerabilities` list of
[`algorithms.json`](../../web_crypto_checker/data/algorithms.json). No programming
is needed: [`vulnerabilities.py`](../../web_crypto_checker/vulnerabilities.py) only
evaluates the tree of conditions already in the file. That is why it is the place
for everything detectable **from what a server offers on the wire**, and also for
the vulnerabilities read from the **version** the `Server` header announces.

---

## The shape of an entry

```json
{
  "id": "SWEET32",
  "name": "Sweet32 (64-bit block cipher)",
  "severity": "medium",
  "description": "What happens and why it matters, for somebody meeting it cold.",
  "remediation": "Exactly what to do. An order, not advice.",
  "references": ["CVE-2016-2183"],
  "detection": { "cipher_tag": "3des" }
}
```

| Field | Required | Notes |
|---|---|---|
| `id` | **yes** | The stable report title and the translation key. |
| `name` | **yes** | Readable name. |
| `severity` | **yes** | `critical`, `high`, `medium`, `low`, `info`. Validated on load. |
| `description` | yes in practice | Write it for the person who reads it at two in the morning. |
| `remediation` | yes in practice | Without it, this is a complaint. |
| `references` | yes in practice | **Without a reference it is an opinion.** A version rule links the project's official advisory. |
| `detection` | **yes** | The condition. Everything else in this manual. |
| `affects` | no | `server` (the default) or `client`: one that only affects the client is reported and never weighs against the server. |

---

## The detection grammar

A condition is an object with **one** key that defines it. There are four
conditions that look at something and three that combine others.
[`_validate_detection`](../../web_crypto_checker/policy.py) walks the tree **on
load**: a node with zero or two keys, a badly written combination or a version
rule that cannot be read gives an error with the vulnerability's id instead of a
rule that never matches and nobody notices.

### `protocol` — a version is supported

```json
"detection": { "protocol": "ssl2" }
```

Matches if the server **supports** that version. The identifier is the same as in
the `protocols` class (`ssl2`, `ssl3`, `tls1_0`, `tls1_1`, `tls1_2`, `tls1_3`).
This is how DROWN (`ssl2`) and POODLE (`ssl3`) are detected: the presence of a
broken version is the vulnerability, and no suite configuration fixes it.

### `cipher_tag` — an offered suite carries a tag

```json
"detection": { "cipher_tag": "3des" }
```

Matches if **any** of the suites the server offers carries that shape-tag. The
tags are the same ones that classify the suites, derived from the name by
[`cipher_suite_tags`](../../web_crypto_checker/tls/constants.py) —see
[`politica-algoritmos.md`](politica-algoritmos.md).

With `"protocols": [...]` the suite has to be negotiated in one of those
versions:

```json
"detection": { "cipher_tag": "cbc", "protocols": ["ssl3", "tls1_0"] }
```

That is how BEAST is detected: a CBC suite negotiated in SSL 3.0 or TLS 1.0, with
the chained, predictable IV it exploits. TLS 1.1 and later carry an explicit IV
and are not affected, so a CBC suite only TLS 1.2 offers does not fire it.

> **Detecting by tag is what keeps the rule from ageing.** `{"cipher_tag": "cbc"}`
> still holds when a CBC suite that does not exist today appears; a list of names
> does not. It is also what leaves the evidence ready: the report names the
> concrete suites that fired the finding.

### `observed` — something the scan measured

```json
"detection": { "observed": "http_compression" }
```

Matches if the scan **measured** that on the wire. The names are a closed list
(`OBSERVATIONS` in
[`vulnerabilities.py`](../../web_crypto_checker/vulnerabilities.py)), and one that
is not in it is an error when the policy loads, not a rule that never matches:

| Observation | What was measured |
|---|---|
| `http_compression` | The HTTP response over TLS comes with a `Content-Encoding` that compresses (`gzip`, `deflate`, `br`…). The request sends `Accept-Encoding: gzip, deflate`, as a browser does. |
| `http_compression_reflected` | The compressed page returns in its body, once decoded, a random marker a second GET sends it in the query string (`wcc-reflection-check=`). |
| `dhe_key_reuse` | Two TLS 1.2 DHE handshakes received the same server public value (`dh_Ys`): the server keeps its DH secret across connections. |

The evidence says what showed it (`Content-Encoding: gzip`, the echoed marker, the
same DHE value in two handshakes). What could not be measured does not match: a
server that negotiates no DHE has no secret to reuse, and the reflection is only
tried when the page comes back compressed.

### `version` — the version the `Server` header announces

```json
"detection": { "version": {
  "product": "nginx",
  "affected": [
    {"introduced": "1.9.5", "fixed": "1.16.1"},
    {"introduced": "1.17.0", "fixed": "1.17.3"}
  ]
}}
```

Matches if the product the `Server` header names (`nginx`, `Apache`, `OpenSSL`)
has a version inside some window `introduced ≤ version < fixed` (`fixed` empty: no
fixed release). The windows are those of each project's **official advisory**
(nginx.org, httpd.apache.org, openssl-library.org), which the entry links in
`references`. A version **is not a measurement**, so the result says so:

- a header from a build without a distribution (`nginx/1.20.0`) gives a
  **version-based** match (`version_based`): the version is in the window, read
  from the header;
- a header that names a distribution (`nginx/1.18.0 (Ubuntu)`,
  `Apache/2.4.38 (Debian)`), which backports fixes without changing the number, or
  that hides the version (`server_tokens off`), gives an **undetermined** match
  (`undetermined`), with what would settle it (`needs`).

Neither is confirmed, so it **does not move the grade** (see below).

Two optional keys of the rule narrow **which server the advisory is about**,
because some advisories do not touch an HTTPS server however well its version
falls in the window:

- `"platform": "windows"` — the flaw exists only in Windows builds. It matches
  only when a comment of the header names Windows (`(Win32)`, `(Win64)`); when it
  names another platform (`(Unix)`, a distribution, a BSD) it does not match, and
  when it names none (`nginx/1.2.0`, which never says) the match is
  **undetermined**, with `needs` = the server platform.
- `"transport": "dtls"` — the flaw is in the DTLS code, which an HTTPS server does
  not run: this tool scans TLS over TCP, so it **never matches** (not even as
  undetermined: no better header could settle it). The entry stays in the
  catalogue and in `--list-vulnerabilities`.

Any other value in those two keys is refused when the policy loads, because it
would be a scope nobody checks. An advisory that only affects the **client** (the
library's client code: DANE, CMP, the HTTP client, the temporary RSA key a client
accepts) carries `"affects": "client"`: it is reported, and does not count in the
grade, the verdict, the conformance, "Fix first" or `--fail-on`.

### `all`, `any`, `not` — for combining

```json
"detection": {
  "all": [
    { "protocol": "tls1_2" },
    { "cipher_tag": "3des" }
  ]
}
```

`all` matches if every branch matches; `any`, if any does; `not`, if its branch
does not. They nest without limit. The evidence of an `all`/`any` is the union of
what matched below.

---

## What is observed on the wire and what is read from the version

Thirteen entries are detected **by looking at what the server actually offers
and does**: [`evaluate`](../../web_crypto_checker/vulnerabilities.py) builds the
set of supported protocols, the tags of every offered suite, with the versions it
was negotiated in, and what the scan measured (`observed`), and evaluates each
tree against them. They are **confirmed**
matches.

| id | Detection |
|---|---|
| `CVE-2016-0800` — DROWN | `protocol: ssl2` |
| `CVE-2014-3566` — POODLE | `protocol: ssl3` |
| `SWEET32` — 64-bit block | `cipher_tag: block-64` |
| `RC4` — keystream bias | `cipher_tag: rc4` |
| `FREAK-LOGJAM` — export grade | `cipher_tag: export` |
| `NULL-CIPHER` — no encryption | `cipher_tag: null` |
| `ANON-CIPHER` — no authentication | `cipher_tag: anon` |
| `DES` — single DES | `cipher_tag: des` |
| `CVE-2011-3389` — BEAST | `cipher_tag: cbc` in `ssl3` or `tls1_0` |
| `NO-FORWARD-SECRECY` — no PFS | `cipher_tag: no-forward-secrecy` (cites RFC 9325 §4.1) |
| `BREACH` — HTTP compression that echoes the request (medium) | `observed: http_compression` and `observed: http_compression_reflected` (CVE-2013-3587) |
| `HTTP-COMPRESSION` — HTTP compression with no reflection observed (low) | `observed: http_compression` and not `http_compression_reflected` |
| `RACCOON` — reused DH secret (low) | `cipher_tag: static-dh` (DH_RSA, DH_DSS) or `observed: dhe_key_reuse` |

`BREACH` measures the compression and the reflection, not whether the page also
carries a secret (a CSRF token, a session value): that cannot be seen from
outside, and the description says so.

The rest are read from the **version** in the `Server` header against the
vendor's own advisories:

- **nginx**: every one on nginx.org except CVE-2009-4487, which no release fixes.
  nginx.org gives no severity, so an nginx entry's comes from the kind of flaw its
  title names: `high` when it writes or frees memory it should not (an overflow,
  overwrite or underflow, a use-after-free, a memory corruption) and `medium` for
  everything else, a read past a buffer included (an overread, a memory
  disclosure), a NULL or invalid pointer dereference, CPU or memory exhaustion, a
  directory traversal, an injection or a bypass. A test walks the 78 entries and
  checks each severity is the one this rule gives.
- **Apache httpd**: every one on the security pages of the 2.2 and 2.4 branches,
  with their severity (`critical` → `critical`, `important` → `high`, `moderate`
  → `medium`, `low` → `low`).
- **OpenSSL**: the advisories affecting the 1.0.1, 1.1.1 and 3.5 branches, each
  with the windows the advisory gives for every branch and with OpenSSL's
  severity (Heartbleed and CCS injection by version, whose confirmation is the
  active probe, among them).

About 510 vulnerabilities in total. It does **not** cover software other than
nginx, Apache httpd and OpenSSL, nor the OpenSSL advisories that affect none of
those three branches. `--list-vulnerabilities` shows them all, with how each is
detected (`observed` shows as "what the scan measured on the wire"), and says what
is **not** checked: padding oracles that only show in response timing, whether a
compressed page also carries a secret, and advisories for software other than
nginx, Apache httpd and OpenSSL.

### What is detected here and what is detected elsewhere

This list covers the **passive** part: what is visible from negotiating and
requesting the page, without `--active`.
Three related detections live outside, on purpose, because they are not a tree of
conditions:

- **DROWN / SSL 2.0.** The SSL 2.0 ClientHello has a different format, so it is
  not a TLS record: it is probed separately and surfaced as the `ssl2` protocol,
  which is what the condition above matches. That it also offers export ciphers
  (what makes DROWN practical, not merely possible) is its own finding,
  `SSLV2-EXPORT-CIPHERS`.
- **ROBOT / Bleichenbacher.** The surface is here, flagged passively: a suite
  without forward secrecy uses static RSA, which is exactly ROBOT's padding
  oracle. Confirming a **live** oracle is a separate active probe
  ([`tls/robot.py`](../../web_crypto_checker/tls/robot.py), behind `--active`),
  like Heartbleed, CCS injection and insecure renegotiation. The probes speak the
  server's version and suites: Heartbleed and CCS are tried in each version
  ≤ TLS 1.2 it accepts, with its suites, the best first; ROBOT offers every
  `TLS_RSA_*` suite enumerated in its version and also tries the "shortened"
  flow, without ChangeCipherSpec or Finished. They run **before** the grade, so
  what they confirm already counts in it.
- The other TLS-behaviour checks (renegotiation, CRIME compression, downgrade…)
  are findings, not vulnerabilities in this list; they are in
  [`politica-configuracion.md`](politica-configuracion.md).

> **Not looking is not the same as looking and finding nothing.** A detection that
> needs `--active` is not silently evaluated to "not vulnerable" when it was not
> asked for: the active probe simply did not run, and the report says so.
> Reporting a server as unaffected because nobody asked the question is the one
> failure mode this module cannot have.

---

## From detection to report

When a tree matches, [`evaluate`](../../web_crypto_checker/vulnerabilities.py)
produces a `VulnerabilityMatch` with the id, name, severity, description,
remediation, references and the **evidence**: the sorted list of the concrete
protocols, suites or versions that fired the rule, and whether it is
version-based (`version_based`), undetermined (`undetermined`, with `needs`) or a
client issue (`affects`). They sit alongside the certificate, behaviour and
HTTP-layer findings in the same report, and the server's critical and high ones
appear in "Fix first" (confirmed ones before version-based ones; never the
undetermined or client ones).

**Only confirmed ones move the grade**, those seen on the wire or confirmed by a
probe, and only the server's:

| Confirmed match | Cap | Verdict |
|---|---|---|
| Critical (`NULL-CIPHER`, `ANON-CIPHER`, confirmed Heartbleed…) | `critical_vulnerability` → **F** | `insecure` |
| High (DROWN, POODLE, `FREAK-LOGJAM`, `DES`, confirmed CCS…) | `high_vulnerability` → **C** | `weak` at best |
| `HEARTBLEED`, `CCS-INJECTION`, `ROBOT` or `INSECURE-RENEGOTIATION` confirmed by a probe | `active_vulnerability_confirmed` → **F** | `insecure` |

The version-based, undetermined and client ones are reported and do not cap. Nor
do the medium and low ones: what punishes Sweet32 or RC4 is the category of the
suite that makes them possible (an RC4 suite is `insecure`, and
`any_insecure_offered` drops the grade to F). See
[`politica-puntuacion.md`](politica-puntuacion.md).

---

## Writing a new one, step by step

1. **Find the reference first.** The CVE, the advisory, the commit. If you cannot
   find it, do not write it.
2. **Decide what actually detects it, and that it is observable on the wire.** Is
   it a supported version? Is it a tag of an offered suite? Is it something the
   scan already measures (`observed`)? Several at once? Write the
   narrowest condition that is correct. A `version` rule only when there is no
   way to see it on the wire, with the windows copied from the official advisory
   and the advisory in `references`.
3. **Prefer `cipher_tag` over names.** If the tag you need does not exist yet, it
   is added in [`cipher_suite_tags`](../../web_crypto_checker/tls/constants.py),
   not in this list: that way classification and detection share the same truth.
4. **Write `remediation` as an order.** "Disable 3DES suites", not "consider
   reviewing".
5. **Test it both ways**: that it fires on a server with the defect and that it
   does **not** fire on a modern one.

```bash
web-crypto-checker --config my-policy.json vulnerable-example.test
web-crypto-checker --config my-policy.json example.com   # must not appear
```

---

## The three mistakes people make

**Detecting by name what should be detected by property.** If you write out the
list of the CBC suites you know today, your rule ages. Use `cipher_tag`.

**Putting here what needs an active probe.** This grammar only sees what is
offered, what the scan already measures (`observed`) and what the header
announces; a new observation is added in the code, not in the policy. A live oracle, Heartbleed or CCS injection
are confirmed with `--active`, not with a `cipher_tag`; a `version` rule only says
where to look.

**Forgetting the remediation.** A report with ten findings and no instructions
changes nothing on any server.
</content>
