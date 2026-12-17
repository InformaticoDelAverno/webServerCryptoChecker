# How the grade is calculated

Back to the [manual](README.md) · related: [scoring and caps](politica-puntuacion.md) ·
[policy file](politicas.md) · [Español](../es/como-se-calcula-la-nota.md).

This document is **the complete, public scoring system**. Nothing is hidden:
every number comes from the policy file
[`web_crypto_checker/data/algorithms.json`](../../web_crypto_checker/data/algorithms.json),
which can be read and changed, and the whole computation lives in
[`assessment.py`](../../web_crypto_checker/assessment.py) (`assess`, `_score`,
`_apply_caps`) and [`policy.py`](../../web_crypto_checker/policy.py). Every figure on
this page is that of the policy bundled with the tool; with a policy of your own
(see [A policy of your own](#a-policy-of-your-own-which-numbers-it-changes)) they
change.

If what you want is to **change** those numbers, go to
[`politica-puntuacion.md`](politica-puntuacion.md). This explains **how it
works** and **why**, which is what someone needs when a C has just landed on
them and they want to know whether it is fair.

## Where these numbers come from (and where they do not)

Two things are worth separating, because they have different origins:

- **Which algorithm is good or bad** — that TLS 1.0 is *weak* or that an AEAD
  cipher is *recommended* — **comes from documents**: Mozilla Server Side TLS,
  NIST SP 800-52 Rev. 2, IETF BCP 195 (RFC 9325), the retirement of TLS 1.0/1.1
  by RFC 8996, POODLE for SSL 3.0, DROWN for SSL 2.0. Each protocol, group or
  signature says so in its `note` inside the file, and the `metadata` block
  cites the policy's references.
- **How those judgements become a letter** — the points per category, the
  per-class weights, the grade scale (A+…F, with an E in between) and the caps —
  **is this tool's own judgement**, not taken from any external document. It is
  a methodology: legitimate, but a **choice**. That is why it is written out in
  full here and justified, so it can be debated or changed, not mistaken for a
  documented requirement.

The only scoring figure that **does** come from a document is the **strength
bands in bits**: they are those of NIST SP 800-57 Part 1 Rev. 5. The **names**
of those bands (broken, legacy, transitional, acceptable, strong, top) are our
own presentation, and strength **plays no part in the grade**.

---

## The computation in one line

```
active probes (with --active) → each algorithm's category → worst category per class
→ that category's points → rounded weighted mean (the score, 0–100)
→ letter from the scale → caps, which can only lower the letter
→ verdict floor → cleartext HTTP, which overrides everything
```

**There is no modifier phase** adding or subtracting loose points for isolated
facts. What a server loses for a serious fact is decided by the caps, and the
caps **lower the letter, not the score** (`score`).

The **active probes** (`--active`: Heartbleed, CCS injection, ROBOT, insecure
renegotiation) run **before** the grade, so what they confirm already counts in
it. Without `--active` they are not sent, and every human-readable format says so
at the top: what only they detect is **not checked**, not clean.

---

## Two answers, not one

The tool gives **two different things** about each server and they are worth
not confusing:

| | What it is | What it is for |
|---|---|---|
| **The score** (`score`, 0–100) and **the grade** (`grade`, `A+` … `F`) | A number and its letter, with the caps applied to the letter. | Comparing, tracking over time, putting on a dashboard. |
| **The verdict** (`secure`, `acceptable`, `weak`, `insecure`, `unknown`) | A judgement about the state. | Deciding whether to act. |

They are computed along different paths on purpose: **a high average does not
erase something broken**. The grade is a weighted mean with ceilings; the verdict
is the worst category the server offers, without averaging, with a floor set by
the grade and the confirmed vulnerabilities.

At the worst end they always agree: offering something `insecure` leaves that
class in the `insecure` category, which **at the same time** sets the verdict to
`insecure` and triggers the `any_insecure_offered` cap, which lowers the grade to
`F`. And the other way round: an `F` is **always** `insecure` (step 6). With the
default policy, `F` and `insecure` go together. Outside that they **can differ**,
and that is intentional: an EC P-224 certificate leaves the grade at `C` with a
`weak` verdict (the `any_weak_offered` cap holds it back), a self-signed one
that is in your `--ca-bundle` leaves `C` with an `acceptable` verdict (a cap holds
it back, not a category) and a server whose certificate could not be read gets
`C` with an `unknown` verdict.

### The verdict table

The verdict comes from the worst category across **all** the scored classes
(protocol, cipher, group, signature and certificate), and then the floor of
step 6 is applied to it:

| Verdict | When |
|---|---|
| `secure` | The worst it offers is `recommended`. |
| `acceptable` | The worst is `acceptable`: nothing weak or insecure, but something to improve. The informational finding `ALGORITHM-ACCEPTABLE` names what holds it there (for example `group: ffdhe2048`), so the reason is in every format, not only in the reasons line of the console and the HTML. |
| `weak` | The worst is `weak` or `unknown` (something the policy does not recognise), or it has a **confirmed high** vulnerability. |
| `insecure` | It offers something in the `insecure` category (an invalid certificate, default or alternate, counts as such), its grade is `F`, it has a **confirmed critical** vulnerability or an attack confirmed by a probe, or it serves cleartext HTTP. |
| `unknown` | The server was reached but no class has points (nothing scorable was negotiated), its certificate could not be read, or the scan could not measure everything. The last two only replace `secure` or `acceptable`: they do not hide something worse. |
| `error` | It could not be scanned: the name did not resolve, or it answers neither over TLS nor over cleartext HTTP. |

On `unknown` without points: if no class produces a category with points, the
tool **does not invent a grade**. It returns `score`, `grade` and
`score_breakdown` as `null` and marks the verdict as `unknown`. Giving an `F`
would suggest the server is insecure, and an `A` that it is fine; neither is
backed by the evidence. A server that answers TLS and refuses every version and
suite it is offered also gets the `TLS-NOTHING-NEGOTIATED` finding (high): it was
not evaluated, and a "nothing critical" summary about it would be false.

---

## The steps

### 1. Every algorithm gets a category

From the lists in the policy file (`categories`). Each category is worth some
points:

| Category | Points |
|---|---|
| `recommended` | 100 |
| `acceptable` | 80 |
| `unknown` | 40 |
| `weak` | 40 |
| `insecure` | 0 |
| `informational` | *unscored* |

**Nothing unknown scores as good.** `unknown` is what the policy does not
recognise: a suite the tool cannot name (shown as `UNKNOWN-0x....`), a group or a
signature scheme that is not in the lists, a certificate curve, key type or
signature OID nobody catalogued. It is worth the same as `weak` (40), ranks
between `acceptable` and `weak` and gives the `weak` verdict: nobody can vouch for
what nobody named. It shows in the report with the `ALGORITHM-UNRECOGNISED`
finding so somebody looks at it. Unlike `weak`, it does **not** trigger the
`any_weak_offered` cap: it only takes its points away. `informational`, and any
category whose `score` is `null`, is unscored.

### 2. What is scored: five classes

The grade weighs **five classes**. Everything else the tool measures shows in
the report, and some of it sets caps (step 5), but it does not form a class:

| Class (`key`) | What goes in | How each element is classified |
|---|---|---|
| Protocol (`protocol`) | Each version the server **accepts**: TLS 1.3, 1.2, 1.1, 1.0, SSL 3.0 and SSL 2.0 (the latter with its own probe). | The policy's `protocols` list (`tls1_3` recommended, `tls1_2` acceptable, `tls1_1` and `tls1_0` weak, `ssl3` and `ssl2` insecure). |
| Cipher (`cipher`) | Each accepted cipher suite, also those only the second pass of the enumeration finds (see below). | By its **shape tags** derived from the name (`cipher_tag_categories`): it keeps the worst mapped tag. A suite without a name (`UNKNOWN-0x....`) is `unknown`. |
| Group (`group`) | The named key-exchange groups the server accepts, in TLS 1.3 and below it too (the ECDHE curves of TLS 1.0-1.2, even when it offers TLS 1.3: a weak curve it keeps for old clients is one it serves), plus the DH group of a TLS 1.2 DHE suite, which goes in as `DHE <bits>-bit`. | The policy's `groups` list; the DHE by the size of its prime: < 2048 bits `insecure` (NIST SP 800-131A Rev. 2 disallows it for key agreement), 2048 to 3071 `acceptable`, ≥ 3072 `recommended`. |
| Signature (`signature`) | The signature schemes the server accepts in TLS 1.3, plus the one a TLS 1.2 server picks when offered a current client's list (SHA-1 last), **on every certificate it signs with** (ECDSA, RSA and DSA apart: a dual-certificate server may sign differently on each path), and the SHA-1 it picks over a current client's list without RSA-PSS (OpenSSL 1.0.2). The DSA path (`DHE_DSS`) is never actually measured: neither a current client's list nor the SHA-1-only one carries a DSA scheme, since no current client negotiates DSA, so a DSA path that signed with SHA-1 is not seen. Still signing with SHA-1 when the client offers only SHA-1 is not part of the class: it is the low finding `SIGNATURE-SHA1-FALLBACK`, with no cap. | The policy's `signatures` list. |
| Certificate (`certificate`) | The default **leaf** certificate, **every intermediate** that is not an anchor and the **alternate certificate** (a second certificate of another key type), if there is one. | The worst category between the key and the signature of each (next table), and `insecure` if the default or the alternate certificate is invalid. |

**Groups and signatures only subtract.** A group or signature class in which
everything is `recommended` **does not enter the mean**: measuring two more
classes cannot lift a server above what its versions, suites and certificate
earn. If anything in them is `acceptable` or worse, it enters with its weight and
lowers the score.

A suite's tags and their category in the default policy: `null`, `anon`,
`export`, `rc4`, `des`, `md5` → `insecure`; `3des`, `idea` (64-bit block) and
`sha1` (the suite ends in `_SHA`, i.e. HMAC-SHA1, outside TLS 1.3) → `weak`;
`cbc`, `no-forward-secrecy` and `ccm8` (CCM with an 8-byte tag, which RFC 8447
§8 does not mark "Recommended") → `acceptable`; `aead` → `recommended`; `pfs`,
`static-dh`, `block-64` and `rsa-kx` are not mapped and do not count. The tags are read from the suite's IANA name.
That is why `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` (`cbc`, `sha1`) is `weak`,
`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` (`cbc`) is `acceptable` and
`TLS_RSA_WITH_AES_128_GCM_SHA256` (`aead`, `no-forward-secrecy`) is also
`acceptable`, and so is `TLS_AES_128_CCM_8_SHA256` (`aead`, `ccm8`, `pfs`).

The suite enumeration has **two passes**: first the main list and then, in
batches of 100, the rest of the IANA registry's code points, with names for the
anonymous, NULL, export, static DH/ECDH, Camellia, ARIA, SEED, CCM and IDEA
suites. That way a suite outside the main list is not invisible, and a server
that only accepts those does not look as if it did not speak the version.

The certificate, with rules that live in code (not in the JSON). They apply to
the leaf, to every intermediate that is not an anchor and to the alternate:

| Trait | Category |
|---|---|
| RSA or DSA key < 2048 bits (under the 112 bits of NIST SP 800-57 Table 2; SP 800-131A Rev. 2 has disallowed it for signatures since 2013) | `insecure` |
| DSA key ≥ 2048 bits (TLS 1.3 removed it and no browser accepts it) | `weak` |
| RSA key ≥ 2048 bits | `recommended` |
| EC key < 224 bits (P-192) | `insecure` |
| EC key of 224 to 255 bits (P-224) | `weak` |
| EC key ≥ 256 bits (P-256, P-384, P-521) | `recommended` |
| Ed25519 or Ed448 key | `recommended` |
| Key of an unrecognised type or size | `unknown` (40) |
| Signature with MD2, MD4, MD5 or SHA-1 (also RSASSA-PSS with SHA-1) | `insecure` |
| Signature with SHA-224 (RSA or ECDSA) | `acceptable` |
| DSA signature with SHA-224 or SHA-256 | `weak` |
| RSA PKCS#1 or ECDSA signature with SHA-256/384/512, RSASSA-PSS, Ed25519, Ed448 | `recommended` |
| Signature with an OID the tool does not know | `unknown` (40) |
| Invalid certificate (any finding in the `certificate_invalid` list, below), default or alternate | `insecure`, whatever the key |

An intermediate with a weak key also gives the `CERT-CHAIN-WEAK-KEY` finding, and
one signed with a broken hash, `CERT-CHAIN-WEAK-SIGNATURE`: whoever factors a
512-bit intermediate issues certificates for any name.

**They do not form a class**, although they are measured and reported:

- **The HTTP layer** (HSTS, CSP, cookies, redirect to HTTPS…), **DNS** (CAA,
  DANE, HTTPS record), most of the **TLS behaviour** (Extended Master Secret,
  Encrypt-then-MAC, 0-RTT…), the vulnerabilities **by version**, the
  **undetermined** ones and the **client-only** ones, and **plugin** findings:
  they produce findings with their severity — which count for `--fail-on`, except
  the client-only ones, which are not about the server — but they do not move the
  grade. A Windows-only advisory does not count against a `(Unix)` header and a
  DTLS-only one never counts (see [vulnerabilities](politica-vulnerabilidades.md)).
- **What does set a cap without forming a class**: TLS compression, the lack of
  secure renegotiation (RFC 5746), **confirmed** critical or high
  vulnerabilities, attacks confirmed by a probe, a certificate that could not be
  read and cleartext HTTP. They are in steps 5 and 7.

### 3. Each class is scored by **its worst member**

```
class score = points of the worst scored category among what it offers
```

It is not the average, and this is what surprises most. The reason is the
protocol itself: **the client chooses the algorithm**, among those the server
offers. A server with twelve excellent ciphers and one broken one can be steered
to the broken one by any misconfigured client — or by whoever is in the middle.
Offering it is allowing it.

`informational` does not enter "the worst". `unknown` does, and ranks between
`acceptable` and `weak`. A class in which **nothing** has a category with points
has no score and **drops out of the computation**, just like a group or signature
class that is all `recommended`.

### 4. The classes are combined with their weights

```json
"class_weights": { "protocol": 3, "cipher": 3, "certificate": 3, "group": 2, "signature": 1 }
```

```
score = round( Σ (class score × weight) / Σ weights of the classes with a score )
```

- The weights do not have to add up to anything in particular: they are
  normalised by dividing by the sum of the weights **of the classes that
  scored**. A class without a score (groups and signatures all recommended)
  leaves both the dividend and the divisor: it neither adds nor subtracts. A
  **certificate that could not be read** is different: the class exists and was
  not measured, so it enters the mean at the best score a class can have (100)
  and shows as `null` in the breakdown. What was not measured cannot lower the
  grade: without it, the mean of what was measured would fall below the complete
  scan's and the missing certificate alone would make an `F`. The
  `certificate_not_retrieved` and `scan_incomplete` caps keep it at `C` at best,
  and the verdict comes from what was measured (`unknown`, or the worst of what
  was measured). A server with flawless TLS 1.3 whose certificate could not be
  read scores 100, but the cap leaves it at `C` (step 5); one with only TLS
  1.0-1.2 and a CBC-SHA suite (protocol and suites `weak`) scores 60, `D`, with a
  `weak` verdict, the grade of the complete scan, not an "insecure" `F` nothing
  measured justifies.
- A class whose `key` is not in `class_weights` weighs 0.
- The rounding is Python's `round()`: to the nearest integer and, on an exact
  .5 tie, to the **even** one (92.5 → 92; 93.5 → 94). With the default policy
  there is never a tie: the points are multiples of 20 and the sum of weights is
  9, 10, 11 or 12, so the quotient is an integer or has decimals that are not .5.
  Only a policy of your own can reach a .5.
- With the default points (0–100) the score is always between **0 and 100**. The
  code does not clamp it: if a policy of your own puts a category at 120, the
  score can go above 100.
- If **no** class has a score (weight sum 0), there is no score and no grade:
  verdict `unknown`.

With the default weights, and only the three weight-3 classes present, each is
worth a third of the grade. What each category costs in **one** of them, starting
from 100:

| Worst category of the class | Class points | What it takes off the score |
|---|---|---|
| `recommended` | 100 | 0 |
| `acceptable` | 80 | 20 × 3 / 9 = 6.67 |
| `weak` or `unknown` | 40 | 60 × 3 / 9 = 20 (and `weak` also caps at `C`) |
| `insecure` | 0 | 100 × 3 / 9 = 33.33 (and also caps at `F`) |

A group or signature class that enters also changes the divisor: an
`acceptable` group (weight 2) with the other three at 100 gives
(300 + 300 + 300 + 80×2) / 11 = 96.4 → 96; an `acceptable` signature (weight 1),
(900 + 80) / 10 = 98. The deductions add up across classes and the rounding
happens once, at the end.

### 5. The number becomes a letter, and then the caps come down

```json
"grades": [
  {"min": 95, "grade": "A+"}, {"min": 90, "grade": "A"}, {"min": 80, "grade": "B"},
  {"min": 70, "grade": "C"}, {"min": 60, "grade": "D"}, {"min": 50, "grade": "E"},
  {"min": 0, "grade": "F"}
]
```

| Grade | Score |
|---|---|
| `A+` | 95–100 |
| `A` | 90–94 |
| `B` | 80–89 |
| `C` | 70–79 |
| `D` | 60–69 |
| `E` | 50–59 |
| `F` | 0–49 |

The scale goes from the best grade to the worst and the last one starts at 0
(the loader refuses anything else). The first entry whose `min` the score reaches
wins (`score ≥ min`). A grade is only its threshold: there are no extra
conditions to meet for an `A+`.

And then, **the caps**: conditions that set a ceiling whatever happens to the
number. All are checked; the final grade is the **worst** of the score's letter
and the ceiling of each active cap, by its position on the scale.

| Cap (key in `grade_caps`) | Fires when… | Ceiling |
|---|---|---|
| `any_insecure_offered` | Some scored class ends up `insecure`: a protocol (SSL 2.0/3.0), a suite (NULL, anonymous, EXPORT, RC4, DES, MD5), a group (`secp192r1`, DHE < 2048), a signature (SHA-1, MD5), an RSA or DSA key < 2048 or EC < 224, an MD5/SHA-1 signature in the certificate path, or an invalid certificate. | `F` |
| `any_weak_offered` | Some scored class ends up `weak`: TLS 1.0/1.1, a 3DES, IDEA or CBC-SHA suite, a weak group (`secp224r1`), an EC P-224 key or a DSA key of 2048 bits or more. | `C` |
| `sslv2_supported` | It accepts SSL 2.0. | `F` |
| `sslv3_supported` | It accepts SSL 3.0. | `F` |
| `no_tls12_or_higher` | It accepts neither TLS 1.2 nor TLS 1.3. | `F` |
| `weak_protocol_supported` | It accepts TLS 1.0 or TLS 1.1. | `C` |
| `certificate_invalid` | The default certificate, or the alternate, has any of these findings: `CERT-EXPIRED` (expired), `CERT-NOT-YET-VALID` (not yet valid), `CERT-HOSTNAME-MISMATCH` (the name does not match), `CERT-CHAIN-EXPIRED` (an intermediate outside its validity), `CERT-EKU-NO-SERVER-AUTH` (the purpose does not allow `serverAuth`), `CERT-KEY-USAGE` (the KeyUsage forbids what the server does with the key), `CERT-UNTRUSTED`, `CERT-UNPARSEABLE` (the chain does not reach a trusted root; also a self-signed leaf that is not in the store), `CERT-REVOKED` (revoked by OCSP, CRL or OCSP staple), `CERT-BAD-SIGNATURE` (a signature in the chain does not verify) `CERT-ROCA` (key vulnerable to ROCA) or `CERT-RSA-EXPONENT` (invalid RSA exponent: forgeable signatures). On the alternate it shows as `CERT-ALTERNATE-INVALID`. | `F` |
| `self_signed` | The default leaf certificate, or the alternate, is self-signed (`CERT-SELF-SIGNED`). | `C` |
| `certificate_not_retrieved` | The server speaks TLS but its certificate could not be read (`CERT-NOT-RETRIEVED`, high). | `C` |
| `critical_vulnerability` | A **confirmed critical** vulnerability of the server. | `F` |
| `high_vulnerability` | A **confirmed high** vulnerability of the server. | `C` |
| `active_vulnerability_confirmed` | An active probe confirmed an attack: `HEARTBLEED`, `CCS-INJECTION`, `ROBOT` or `INSECURE-RENEGOTIATION`. | `F` |
| `tls_compression` | The server accepts TLS compression (CRIME; NIST SP 800-52r2 §3.7 only allows the null method). | `C` |
| `no_secure_renegotiation` | A TLS 1.2-or-older server without secure renegotiation (RFC 5746; NIST SP 800-52r2 §3.4.1.1). | `C` |
| `scan_incomplete` | The scan could not measure everything (`SCAN-INCOMPLETE`): a probe the network cut, an active one of `--active` included, or an HTTP layer a server that showed its certificate gave no reply on. The grade is marked incomplete. | `C` |

Details worth knowing:

- **The caps lower the letter, not the score.** `score` and
  `score_breakdown.base_score` are always the weighted mean; a self-signed server
  from your `--ca-bundle` can come out with `score` 93 and `grade` `C`.
  `score_breakdown.final_score` is that score **held to the top of its grade's
  band** (79 for a `C`, 49 for an `F`): the figure that stands for the capped
  grade, and the one the fleet average uses (below).
- **An invalid certificate costs twice**: the certificate class drops to
  `insecure` (0 points, the score falls 33 points) and `certificate_invalid` and
  `any_insecure_offered` fire together. It is the same for the default
  certificate and for the **alternate**.
- **A self-signed leaf**: with the system's public store (the usual case) it
  reaches no root, `CERT-UNTRUSTED` comes out and the grade is `F` through
  `certificate_invalid`. If the self-signed certificate is in your `--ca-bundle`,
  or with `--no-trust` (chains not validated), only `self_signed` remains: `C`.
- **Only confirmed vulnerabilities cap**: those seen on the wire or confirmed by
  an active probe. A vulnerability read from the version in the `Server` header
  (`version_based`), an undetermined one (the header names a distribution that
  backports fixes, or hides the version) and one that only affects the client
  are reported and do **not** cap.
- **`applied_caps` lists every active cap** that has a key in `grade_caps`, even
  those that lowered nothing because the letter was already below (for example,
  `weak_protocol_supported` with a score of 60, which is already `D`). The
  "grade X because: …" line of the human-readable reports comes from that list,
  with the reasons joined by "; ".
- **What does not cap**: missing HSTS, a vulnerability by version or
  undetermined, an `unknown` suite, group or signature (they take their 40 points
  off, but do not trigger `any_weak_offered`) or an HTTP-layer finding do not
  lower the letter.

### 6. The verdict, and its floor

After the grade, the verdict from the table above is corrected so that it does
not read better than the grade and the confirmed vulnerabilities:

- An `F` (the last grade of the scale) is always `insecure`.
- A confirmed critical vulnerability or an attack confirmed by a probe
  (`HEARTBLEED`, `CCS-INJECTION`, `ROBOT`, `INSECURE-RENEGOTIATION`) give
  `insecure`, even if a policy of your own drops the cap.
- A confirmed high vulnerability leaves the verdict at `weak` at best.
- A certificate that could not be read, or a scan that could not measure
  everything, cannot give `secure` or `acceptable`: they become `unknown`.
- An invalid alternate certificate leaves the verdict at `insecure`.

### 7. The case that overrides everything: cleartext HTTP

If the target does not speak TLS but does serve unencrypted HTTP, it is not
discarded: it is judged with `score` 0, `grade` `F` and verdict `insecure`,
without further arithmetic. Its `score_breakdown` carries no classes and records
`cleartext_http` in `applied_caps`.

---

## Complete examples, actually calculated

Each example is checked by running the tool's `assess()` on those observations,
and the ones marked "corpus" are saved reports in
`tests/policy-corpus/` that can be reproduced without
scanning anything:

```bash
python3 -m web_crypto_checker --reanalyse tests/policy-corpus/modern.json --format json
```

In all of them the certificate is valid, trusted and has the right name, and the
groups and signatures are all `recommended` (so those two classes do not enter),
unless stated otherwise.

### A. Modern server, TLS 1.3 only

TLS 1.3 only; suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
`TLS_CHACHA20_POLY1305_SHA256`; groups `X25519MLKEM768`, `x25519`, `secp384r1`;
ECDSA P-256 certificate signed with `ecdsa-with-SHA384`.

```
protocol:    tls1_3 recommended                       → 100
cipher:      the three suites, aead tag               → 100
group:       all recommended                          → does not enter
signature:   all recommended                          → does not enter
certificate: EC 256 recommended, signature recommended → 100

score = (100×3 + 100×3 + 100×3) / 9 = 900 / 9 = 100
100 ≥ 95 → A+          caps: none
grade: A+     score: 100     verdict: secure
```

### B. TLS 1.2 and 1.3, all AEAD (corpus `modern.json`)

The same as A, but it also accepts TLS 1.2 with an ECDHE-GCM suite.

```
protocol:    tls1_2 acceptable, tls1_3 recommended → worst: acceptable → 80
cipher:      all aead                                                 → 100
certificate: recommended                                              → 100

score = (80×3 + 100×3 + 100×3) / 9 = 840 / 9 = 93.33 → 93
93 ≥ 90 → A            caps: none
grade: A      score: 93      verdict: acceptable
```

Accepting TLS 1.2 costs the `A+` (6.67 points) and leaves the verdict at
`acceptable`, not `secure`: TLS 1.2 is acceptable, not recommended.

### C. The same server, but also accepting TLS 1.0 → capped at C

```
protocol:    tls1_0 weak, tls1_2 acceptable, tls1_3 recommended → worst: weak → 40
cipher:      all aead                                                      → 100
certificate: recommended                                                   → 100

score = (40×3 + 100×3 + 100×3) / 9 = 720 / 9 = 80
80 ≥ 80 → B
caps: any_weak_offered → C; weak_protocol_supported → C;  worst(B, C) = C
grade: C      score: 80      verdict: weak      final_score: 79
applied_caps: ["any_weak_offered", "weak_protocol_supported"]
```

Here the cap **does** bite: the mean gives B and the cap lowers it to C. The
score in the report is still 80; `final_score`, 79.

### D. TLS 1.0 and SHA-1 signatures (corpus `weak.json`) → F

TLS 1.0, 1.1 and 1.2; `…_CBC_SHA` and 3DES suites (the worst `weak`); groups
`secp256r1` and `secp224r1` (`weak`); signatures `rsa_pkcs1_sha256` and
`rsa_pkcs1_sha1` (`insecure`); RSA 2048 certificate with SHA-256.

```
protocol:    worst weak     → 40 × 3
cipher:      worst weak     → 40 × 3
group:       worst weak     → 40 × 2
signature:   worst insecure →  0 × 1
certificate: recommended    → 100 × 3

score = (120 + 120 + 80 + 0 + 300) / 12 = 620 / 12 = 51.67 → 52
52 ≥ 50 → E
caps: any_insecure_offered → F; any_weak_offered → C; weak_protocol_supported → C
grade: F      score: 52      verdict: insecure      final_score: 49
```

The SHA-1 signature weighs only 1, but that is enough: it is `insecure`, and
that is `F`.

### E. Expired certificate → F

Server A, with the certificate expired (`CERT-EXPIRED`).

```
protocol:    100
cipher:      100
certificate: the key and the signature are recommended, but the certificate is invalid
             → the class drops to insecure → 0

score = (100×3 + 100×3 + 0×3) / 9 = 600 / 9 = 66.67 → 67
67 ≥ 60 → D
caps: any_insecure_offered → F; certificate_invalid → F;  worst(D, F) = F
grade: F      score: 67      verdict: insecure      final_score: 49
applied_caps: ["any_insecure_offered", "certificate_invalid"]
```

The same with any other finding in the `certificate_invalid` list
(`CERT-UNTRUSTED`, `CERT-HOSTNAME-MISMATCH`…), and with an expired **alternate**
certificate: 67 and `F`.

### F. Self-signed certificate → F with the public store, C if it is yours

Server B with a self-signed leaf certificate (`CERT-SELF-SIGNED`). With the
system's public store the leaf reaches no root (`CERT-UNTRUSTED`):

```
protocol 80, cipher 100, certificate 0 (invalid: not trusted)
score = (240 + 300 + 0) / 9 = 60 → D
caps: any_insecure_offered → F; certificate_invalid → F; self_signed → C
grade: F      score: 60      verdict: insecure
```

If that self-signed certificate is in the `--ca-bundle` you pass (or with
`--no-trust`), the chain is not rejected and only the `self_signed` cap remains:

```
protocol 80, cipher 100, certificate 100
score = 840 / 9 = 93.33 → 93 → A
caps: self_signed → C;  worst(A, C) = C
grade: C      score: 93      verdict: acceptable      final_score: 79
```

### G. TLS 1.2 only with a 3DES suite

TLS 1.2 only; suites `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` and
`TLS_RSA_WITH_3DES_EDE_CBC_SHA`; RSA 2048-bit certificate signed with SHA-256.

```
protocol:    tls1_2 acceptable                               → 80
cipher:      the 3DES suite (3des, cbc, no-forward-secrecy, sha1) → worst weak → 40
certificate: RSA 2048 recommended                            → 100

score = (80×3 + 40×3 + 100×3) / 9 = 660 / 9 = 73.33 → 73
73 ≥ 70 → C            caps: any_weak_offered → C (it was already C)
grade: C      score: 73      verdict: weak
```

**The 3DES suite is worth 40 and drags the whole cipher class down to 40**, even
though the server also offers perfect AEAD ciphers. That is step 3. And even if
the mean gave more, the `any_weak_offered` cap would not let it past C. If the
same server **also** spoke TLS 1.0, the protocol class would drop to 40, the
score to (40×3 + 40×3 + 100×3) / 9 = 60, and the grade to **D**: the C caps would
fire, but the mean would already be below. If instead of 3DES it offered an
**RC4 or NULL** suite, the cipher class would be `insecure` (0), the score
(80×3 + 0 + 100×3) / 9 = 60, `any_insecure_offered` would lower the grade to `F`
and the verdict would be `insecure`.

### H. A 1024-bit DH group, a weak group and an acceptable signature

Server B with a TLS 1.2 DHE suite whose prime is 1024 bits: the group goes in as
`DHE 1024-bit`, `insecure`, because it is under the 112 bits NIST SP 800-131A
Rev. 2 requires, which disallows finite-field DH below 2048 bits for key
agreement (`GROUP-INSECURE` and `TLS-WEAK-DH-PARAMS` come out, the latter of
medium severity; high below 1024).

```
protocol 80×3, cipher 100×3, group 0×2, certificate 100×3
score = (240 + 300 + 0 + 300) / 11 = 840 / 11 = 76.36 → 76 → C
caps: any_insecure_offered → F
grade: F      score: 76      verdict: insecure      final_score: 49
```

A named `weak` group, such as `secp224r1`, goes in with 40: (240 + 300 + 80 +
300) / 11 = 920 / 11 = 83.64 → 84, `B`; the `any_weak_offered` cap leaves it at
`C` with a `weak` verdict (`GROUP-WEAK` comes out, and `final_score` is 79). With
a 2048-bit prime the group is `acceptable`: (240 + 300 + 160 + 300) / 11 =
90.9 → 91, `A`, `acceptable`; with 3072 it is `recommended`, does not enter, and
B's 93 comes back. In the same way, if server B also signs with
`rsa_pkcs1_sha256` (`acceptable`), the signature enters with weight 1:
(240 + 300 + 80 + 300) / 10 = 92, `A`. If it signs with `rsa_pkcs1_sha1`, the
class is `insecure` and the grade `F`.

### I. A confirmed vulnerability

Server B scanned with `--active`, where the Heartbleed probe confirms the server
leaks memory:

```
score = 93 (the classes do not change) → A
caps: critical_vulnerability → F; active_vulnerability_confirmed → F
grade: F      score: 93      verdict: insecure      final_score: 49
```

If the same `Server` header announces an OpenSSL version Heartbleed affects but
the probe was not sent, the match is by version: it is reported and does not cap
(93, `A`).

### J. More cases, in a table

| Case | Scored classes | Score | Letter | Active caps | Grade | Verdict |
|---|---|---|---|---|---|---|
| TLS 1.0 only, CBC-SHA suite | protocol 40, cipher 40, certificate 100 | 60 | D | `any_weak_offered`, `no_tls12_or_higher`, `weak_protocol_supported` | **F** | `insecure` |
| Server A with a 1024-bit RSA key | 100 / 100 / 0 | 67 | D | `any_insecure_offered` | **F** | `insecure` |
| Server A with an EC P-224 key | 100 / 100 / 40 | 80 | B | `any_weak_offered` | **C** | `weak` |
| Server A with an expired RSA alternate certificate | 100 / 100 / 0 | 67 | D | `any_insecure_offered`, `certificate_invalid` | **F** | `insecure` |
| Server A with a self-signed alternate certificate from your `--ca-bundle` | 100 / 100 / 100 | 100 | A+ | `self_signed` | **C** | `secure` |
| Server A with no certificate read | 100 / 100 / — | 100 | A+ | `certificate_not_retrieved` | **C** | `unknown` |
| Server B with TLS compression | 80 / 100 / 100 | 93 | A | `tls_compression` | **C** | `acceptable` |
| Server B without RFC 5746 | 80 / 100 / 100 | 93 | A | `no_secure_renegotiation` | **C** | `acceptable` |
| Server B with an unnamed suite (`UNKNOWN-0x....`) | 80 / 40 / 100 | 73 | C | — | **C** | `weak` |
| Cleartext HTTP only | — | 0 | F | `cleartext_http` | **F** | `insecure` |
| Many failures at once (corpus `broken.json`) | protocol 0, cipher 0, group 0, signature 0, certificate 0 | 0 | F | `any_insecure_offered`, `sslv3_supported`, `weak_protocol_supported`, `certificate_invalid`, `self_signed`, `critical_vulnerability`, `high_vulnerability`, `active_vulnerability_confirmed`, `tls_compression`, `no_secure_renegotiation` | **F** | `insecure` |
| Does not answer (corpus `unreachable.json`) | — | `null` | — | — | `null` | `error` |

---

## The fleet view: average and worst grade

When several targets are scanned, the summary (`summary` in the JSON,
[`_summarise`](../../web_crypto_checker/scanner.py)) adds aggregates:

- **Average score** (`summary.average_score`): the arithmetic mean of each graded
  result's score **held to the top of its grade's band** (`effective_score`: an
  `F` counts at most 49, a `C` 79), rounded to **one decimal**
  (`round(mean, 1)`). That way the average cannot climb back above the caps that
  were applied. **Left out**: unreachable targets (`error`) and `unknown` ones
  without a grade. **Included**: cleartext HTTP ones (with 0). If no result has a
  grade, it is `null` (the console and text reports omit it, the HTML shows "-").
  It is the value the console, text, HTML, web interface and the OpenMetrics
  `…_scan_average_score` metric show.
- **Count per grade** (`summary.by_grade`) and **per verdict**
  (`summary.by_verdict`), the latter including `error` and `unknown`. The text
  report lists the grades in the order of the scale (`A+` first).
- **Worst grade**: given by the web interface (`worst_grade`, in
  `web_crypto_checker/web/server.py`). It is the lowest
  grade among the **reachable targets that have a grade**, ordered by the scale of
  the policy in use (`A+` best, `F` worst). An unreachable target has no grade, so
  it does not worsen it: it is shown apart, on its unreachable card. The console,
  text and HTML reports do not compute a "worst grade"; they show the average
  and, the text report, the count per grade. The HTML "need attention" card adds
  up the `weak`, `insecure`, `unknown` and `error` verdicts.

Fleet example, checked with `_summarise` and the web interface's summary:
servers A (100, `A+`), B (93, `A`) and C (80, `C`, which counts 79) and a fourth
that does not answer.

```
average     = (100 + 93 + 79) / 3 = 90.7        (the unreachable one does not count)
worst grade = C                                 (among A+, A and C)
reachable 3, unreachable 1
```

Another: A (100), A with an expired alternate (67, `F`, which counts 49) and one
in cleartext only (0) give an average of (100 + 49 + 0) / 3 = **49.7** and a
worst grade of **F**.

---

## Reproducing and checking it

```bash
web-crypto-checker example.com --format json -o report.json
web-crypto-checker --reanalyse report.json --format json   # judge again without scanning
web-crypto-checker --show-policy                           # the scale and caps in use
```

The `score_breakdown` object of each result carries the per-class scores
(`class_scores`), the weights of the classes that scored (`class_weights`),
their sum (`total_weight`), the score (`base_score`), that score held to the top
of the grade's band (`final_score`) and the active caps (`applied_caps`). With that and the scale the grade can be
rebuilt by hand. **There is no arithmetic the tool does not show.** Those same
caps are what the "grade X because: …" line of the human-readable reports puts
into words.

Each result also carries `recommendations` (the suggested configuration block,
directive by directive with its comment and with `closes`, the findings each line
settles), and the `summary.by_finding` counter says on how many targets each
finding appears. Beside `report`, the document carries `remediation_plan`: the
same work grouped by the change that closes it -- the change, its comment, whose
comment it is (`caveat_target`) and whether it differs between servers
(`caveat_varies`), the count per severity and every endpoint it applies to -- so
nobody has to rebuild it from the per-target recommendations. The key is always
there; it is an empty list when there is no plan (a single target, or
`--no-config-suggestions`). Adding it took the document's `schema_version` to
`1.1`: a new key, nothing renamed or removed, so a reader of `1.0` still parses
this document. Next to it is also `not_checked`, the list of what the scan did not
check (`active_probes`, `revocation`, `chain_trust`, `incomplete_targets`, `profiles`), empty
when everything was checked; with it the `schema_version` went to `1.3`. `1.4` adds
`expiry_unchecked`, the endpoints that speak TLS but whose certificate was not read:
the calendar (`expiring`) says nothing about them, and the human formats say so ("Not
checked") instead of "Nothing expires in this window". `1.5` adds each certificate's
RSA exponent (`rsa_exponent`) and an invalid target's text (`target.spec`); reanalysing
an older report with RSA certificates declares the exponent not reassessed and the scan
incomplete. `1.6` says every `error` and the certificate's signature note
(`signature_note`) in the report's language, in the same words as the other formats,
and keeps beside them what the scan recorded (`error_detail`, and `signature_note_code`:
`all-verify`, `mismatch`, `no-link`, `unparsed`, `unverified-algorithm`), which is what a
reanalysis reads; `level_label` is lower case (`transitional`). `1.7` names the note's
code `signature_note_id` (as `level_id` names a level's; a reanalysis also reads a `1.6`
document's `signature_note_code`), opens `error` and `signature_note` with a capital, as
every sentence, and each standard's notes (`notes`) travel translated in a Spanish
report rather than being left out.

---

## A policy of your own: which numbers it changes

The numbers are not sacred: they are a file. The tool uses the policy named by
`--config FILE`; if none is named, the first that exists of this list:
`$WEB_CRYPTO_CHECKER_CONFIG`, `./web-crypto-checker.json`,
`~/.config/web-crypto-checker/algorithms.json`,
`/etc/web-crypto-checker/algorithms.json` and, last, the one bundled with the
package. The web interface and `--reanalyse` use the same one. In it:

| Key | What it changes |
|---|---|
| `categories.<category>.score` | Each category's points (step 1). `null` makes it unscored. |
| `protocols`, `cipher_tag_categories` | The category of each protocol or suite tag (step 2), and with it the verdict and the `any_insecure_offered` and `any_weak_offered` caps. |
| `groups`, `signatures` | The category of each named group and signature scheme (step 2): the grade, the verdict, the strength and the profiles. The threshold for a DHE by its prime lives in code. |
| `scoring.class_weights` | The weight of `protocol`, `cipher`, `certificate`, `group` and `signature` (step 4). Groups and signatures only enter when something in them is not `recommended`. |
| `scoring.grades` | The scale (step 5): from the best grade to the worst and the last with `min: 0`; the loader refuses anything else. |
| `scoring.grade_caps` | Each cap's ceiling; deleting a key disables that cap. The loader refuses a key that is not a condition of the tool and a ceiling that is not a grade **on the scale**. |

The caps' conditions, the certificate rules, the verdict floor (step 6) and
cleartext HTTP (step 7) live in code, not in the file. The floor does not depend
on the caps: dropping `active_vulnerability_confirmed` lifts the grade, but a
confirmed Heartbleed still gives `insecure`. For instance, with
`"weak_protocol_supported": "D"` and `"any_weak_offered": "D"` server C gets D
instead of C, and with `weak` at 60 points its score rises to 87 (still C because
of the caps).

If your organization believes TLS 1.1 should not stop at C, or that the protocol
should weigh more than the certificate, change it and document why. The only
thing you should not do is change it halfway through a historical series without
rescanning the fleet: the grades would stop being comparable with one another.
How to edit it, with which rules and what the loader checks, is in
[`politica-puntuacion.md`](politica-puntuacion.md) and [`politicas.md`](politicas.md).
