# Policy manual — scoring, grades, and caps

Back to the [manual](README.md) · related: [how the grade is calculated](como-se-calcula-la-nota.md) ·
[policy file](politicas.md) · [Español](../es/politica-puntuacion.md).

> Before this, read [`politicas.md`](politicas.md).

This is where **the grade a server gets** is decided. It is the part of the file
with the most consequences: changing one weight changes every report.

---

## How it is calculated, in order

1. **Each class earns a score** —the `categories` points of the worst category
   the server offers in it—. The classes that score are five: **protocol**,
   **cipher suites**, **certificate**, **groups** and **signatures**; the last
   two only subtract (one that is all `recommended` does not enter).
2. **The scores are combined using the weights** in `class_weights` into a
   weighted average, rounded to an integer (Python's `round()`). That is the
   **score** (`score`), 0–100 with the default policy.
3. **The score becomes a grade** using the `grades` scale.
4. **The caps are applied**: a `grade_caps` condition can lower the **grade**
   however much the number says otherwise. The score does not change.
5. **The verdict gets a floor**: an `F` is `insecure`, a confirmed critical
   vulnerability or an attack confirmed by a probe give `insecure`, a confirmed
   high one leaves `weak` at best, and an unread certificate or an incomplete
   scan cannot be `secure` or `acceptable` (`unknown`).
6. **Cleartext HTTP overrides everything**: 0, `F`, `insecure`.

There is no **modifier** step: this policy does not add or subtract stray points
for isolated facts. What a server loses for something serious is decided by the
caps. The verdict (`secure`, `acceptable`, `weak`, `insecure`, `unknown`) is
decided **separately** from the number, from the worst category offered and the
floor of step 5. The step-by-step
computation, with verified examples, is in
[`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md).

This page is about the file bundled with the package. To use another one without
touching it, `--config FILE` or the `WEB_CRYPTO_CHECKER_CONFIG` variable (full
search order in [`politicas.md`](politicas.md)); `--show-policy` shows the
weights, scale and caps in use and which file they come from.

---

## The weights

```json
"class_weights": { "protocol": 3, "cipher": 3, "certificate": 3, "group": 2, "signature": 1 }
```

```
score = round( Σ (class points × weight) / Σ weights of the classes that score )
```

They do not have to add up to 100; they are normalized by dividing by the sum of
the weights of the classes that actually score. A class with no scored category
(no certificate was obtained, nothing classifiable) leaves both the dividend and
the divisor. A class with no weight in the file weighs 0.

All five classes move the grade: **protocol**, **cipher suites** and
**certificate** (weight 3), key-exchange **groups** (weight 2: the accepted named
groups plus the TLS 1.2 DHE by its prime) and **signatures** (weight 1: the TLS
1.3 schemes plus the one a TLS 1.2 server picks from a current client's list).
Groups and signatures **only subtract**: one of those classes in which
everything is `recommended` does not enter the mean, so measuring them lifts
nobody's grade.

With the default weights and only the three weight-3 classes present, each is
worth a third: an `acceptable` class takes 6.67 points off; a `weak` or `unknown`
one, 20 (and `weak` also caps at `C`); an `insecure` one, 33.33 (and forces `F`
through a cap as well). An `acceptable` group takes less off (96 instead of 100)
and an `acceptable` signature, less still (98).

---

## The grade scale

```json
"grades": [
  {"min": 95, "grade": "A+"},
  {"min": 90, "grade": "A"},
  {"min": 80, "grade": "B"},
  {"min": 70, "grade": "C"},
  {"min": 60, "grade": "D"},
  {"min": 50, "grade": "E"},
  {"min":  0, "grade": "F"}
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

It is walked **in the written order** and the first entry whose `min` is reached
wins (`score ≥ min`). The list has to go from highest to lowest `min`, each
entry with a numeric `min`, and end at `min: 0`; the loader checks it and refuses
anything else with `the grade scale must go from the best grade to the worst,
each with a numeric 'min'` or `the lowest grade of the scale must start at 0, not
at …`. The list **cannot be empty**: without a scale there is no grade, and the
loader rejects it with `policy has no grade scale`. Unlike some tools,
here a grade is just its threshold: there are no extra conditions to meet for an
`A+`. The order of the scale is also what the web interface uses to decide a
fleet's **worst grade**.

---

## The grade caps

A cap says: **whatever happens with the number, the grade cannot rise above this
point.** It is a dictionary of condition → maximum grade:

```json
"grade_caps": {
  "any_insecure_offered": "F",
  "any_weak_offered": "C",
  "sslv2_supported": "F",
  "sslv3_supported": "F",
  "no_tls12_or_higher": "F",
  "weak_protocol_supported": "C",
  "certificate_invalid": "F",
  "self_signed": "C",
  "certificate_not_retrieved": "C",
  "critical_vulnerability": "F",
  "high_vulnerability": "C",
  "active_vulnerability_confirmed": "F",
  "tls_compression": "C",
  "no_secure_renegotiation": "C"
}
```

They exist because an average lies. A server with many excellent things and one
broken one has a very good average and a very serious problem. The cap cuts
through that arithmetic.

### The conditions

| Condition | It holds when |
|---|---|
| `any_insecure_offered` | Some scored class (protocol, cipher, group, signature or certificate) ends up in category `insecure`. An invalid certificate, default or alternate, counts: its class becomes `insecure`. |
| `any_weak_offered` | Some scored class ends up in category `weak` (TLS 1.0/1.1, 3DES, IDEA, CBC-SHA, a weak group, an EC P-224 or DSA key…). An `unknown` algorithm does not fire it. |
| `sslv2_supported` | The server accepts SSL 2.0. |
| `sslv3_supported` | The server accepts SSL 3.0. |
| `no_tls12_or_higher` | It accepts neither TLS 1.2 nor TLS 1.3. |
| `weak_protocol_supported` | It accepts TLS 1.0 or TLS 1.1. |
| `certificate_invalid` | The default certificate has any of these findings: `CERT-EXPIRED`, `CERT-NOT-YET-VALID`, `CERT-HOSTNAME-MISMATCH`, `CERT-CHAIN-EXPIRED`, `CERT-EKU-NO-SERVER-AUTH`, `CERT-KEY-USAGE`, `CERT-UNTRUSTED`, `CERT-UNPARSEABLE`, `CERT-REVOKED`, `CERT-BAD-SIGNATURE`, `CERT-ROCA` or `CERT-RSA-EXPONENT`; or the alternate certificate has one of them (`CERT-ALTERNATE-INVALID`). A self-signed leaf that is not in the trust store is `CERT-UNTRUSTED`. |
| `self_signed` | The default leaf certificate, or the alternate, is self-signed (`CERT-SELF-SIGNED`). It only decides the grade when the self-signed certificate is trusted (it is in your `--ca-bundle`) or with `--no-trust`; otherwise `certificate_invalid` already leaves it at `F`. |
| `certificate_not_retrieved` | The server speaks TLS but its certificate could not be read (`CERT-NOT-RETRIEVED`). The verdict also becomes `unknown`. |
| `critical_vulnerability` | A **confirmed** critical vulnerability of the server (on the wire or by an active probe). |
| `high_vulnerability` | A **confirmed** high vulnerability of the server. |
| `active_vulnerability_confirmed` | An active probe confirmed `HEARTBLEED`, `CCS-INJECTION`, `ROBOT` or `INSECURE-RENEGOTIATION`: an attack that works against this server, whatever the severity of its CVE. |
| `tls_compression` | The server accepts TLS compression (CRIME). |
| `no_secure_renegotiation` | A TLS 1.2-or-older server does not support RFC 5746 secure renegotiation. |
| `scan_incomplete` | The scan could not measure everything (`SCAN-INCOMPLETE`); the grade is marked incomplete and the verdict cannot be better than `unknown`. |

The conditions live in code
([`_apply_caps`](../../web_crypto_checker/assessment.py)); the file only decides
the ceiling. A condition only bites if its key is in `grade_caps` with a maximum
grade. Changing a ceiling is changing its value; deleting the key disables the
cap. The loader **refuses** a key the code does not know (`grade cap '…' is not
a condition the tool evaluates`), because a cap with a typo in its name would
never fire, and a value that is not a **grade on the scale** (`grade cap '…'
caps at '…', which is not a grade of the scale`).

The caps all apply at once and the lowest wins. **They only lower the letter**:
`score` and `score_breakdown.base_score` stay the weighted average;
`score_breakdown.final_score` is that average held to the top of the grade's band
(49 for an `F`), and it is what counts in the fleet average.
`score_breakdown.applied_caps` lists every active cap, including those that
lowered nothing because the average was already below their ceiling; a cleartext
HTTP result carries `cleartext_http`.

**Only confirmed vulnerabilities cap.** Those read from the version in the
`Server` header, the undetermined ones and those that only affect the client are
reported as findings, but they do not lower the grade. Nor do HTTP-layer findings
(HSTS included) or the rest of the TLS behaviour (EMS, Encrypt-then-MAC…) have a
cap.

Dropping a vulnerability cap lifts the grade, but not the verdict: a confirmed
critical vulnerability or an attack confirmed by a probe give `insecure` whether
the policy says so or not, and a confirmed high one leaves `weak` at best.

---

## Effective security strength

Besides the grade, the tool reports **how many effective bits of security** the
connection has: the weakest link in the chain, the minimum across the classes
that carry bits (cipher, group, signature and the certificate key). Protocol and
compression carry no bits and do not take part.

```json
"security_strength": {
  "reference": "NIST SP 800-57 Part 1 Rev. 5",
  "symmetric": [ ["AES_256", 256], ["AES_128", 128], ["CHACHA20", 256], ["3DES", 112], ["RC4", 38], ["DES", 56], ["NULL", 0] ],
  "hash":      [ ["sha512", 256], ["sha384", 192], ["sha256", 128], ["sha224", 112], ["ed25519", 128], ["ed448", 224], ["sha1", 80], ["md5", 0] ],
  "asymmetric": {
    "rsa_thresholds": [[0, 0], [1024, 80], [2048, 112], [3072, 128], [7680, 192], [15360, 256]],
    "ec_divisor": 2,
    "named": {"Ed25519": 128, "Ed448": 224}
  },
  "levels": [ ... ]
}
```

- **`symmetric`** and **`hash`** are `keyword → bits` pairs scanned in order (most
  specific first) against the suite name and the signature scheme. The first one
  that appears wins.
- **`asymmetric`** maps the certificate key to bits: a named curve (`named`), an
  EC field divided by `ec_divisor`, or an RSA/DH modulus by the largest
  `rsa_thresholds` entry that does not exceed it.
- **`levels`** are the bands the result is labeled with; the highest one whose
  `min_bits` is reached wins.

| Band | From | What it means |
|---|---|---|
| `broken` | 0 | No meaningful protection at all. |
| `legacy` | 80 | Disallowed by NIST since 2013. |
| `transitional` | 112 | Acceptable through 2030 under NIST SP 800-57; plan the migration now. |
| `acceptable` | 128 | The modern baseline. |
| `strong` | 192 | Above the baseline; suitable where confidentiality must hold for decades. |
| `top` | 256 | The strongest level these algorithms reach. |

Re-tuning any of these numbers re-tunes the report without touching code.

---

## Before you touch any of this

Changing the weights or the caps changes **every** report you produce, and the
historical ones will stop being comparable. If you maintain a time series:

1. Change the policy in
   [`web_crypto_checker/data/algorithms.json`](../../web_crypto_checker/data/algorithms.json),
   or better in a copy you pass with `--config`.
2. Rescan the entire fleet with the new one.
3. Start the series from there, and write down why.

And check it by scanning: a file that does not add up fails at load, and one that
does already reflects the new criterion.

```bash
web-crypto-checker example.com --format json -o test.json
```
