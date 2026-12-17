# Policy file manual — overview

Back to the [manual](README.md) · related: [how the grade is calculated](como-se-calcula-la-nota.md) ·
[scoring and caps](politica-puntuacion.md) · [conformance profiles](politica-normativas.md) ·
[Español](../es/politicas.md).

The policy file is **the tool's judgement written as data**. Which TLS version is
good, which cipher is weak, which vulnerability exists, how much each class weighs
in the grade: all of that is edited without touching Python.

The reason is practical. What is secure today may not be tomorrow, and updating
the criterion must mean **editing a JSON file**, not deploying a new release. It
is the principle of the whole tool: data, not code.

---

## Where it lives and how it loads

The package ships **one** policy:
[`web_crypto_checker/data/algorithms.json`](../../web_crypto_checker/data/algorithms.json).
Changing the criterion does not mean touching it: export a copy
(`--export-policy my-policy.json`), edit it and use it. The command line looks
for the policy in this order and uses **the first file that exists**:

1. the one `--config FILE` names;
2. the one the `WEB_CRYPTO_CHECKER_CONFIG` environment variable names;
3. `./web-crypto-checker.json`, in the current directory;
4. `~/.config/web-crypto-checker/algorithms.json`;
5. `/etc/web-crypto-checker/algorithms.json`;
6. the copy bundled with the package.

It is the same order as its sibling tools', and it lets a machine keep its policy
for every run without repeating `--config` on each command line. `--show-policy`
says which file the policy in use was read from and prints the search order with
a `*` next to the one chosen.

The format is **JSON**. The loader accepts neither TOML nor YAML: the policy is
read as JSON or it is not read.

### Languages: prose overlays

The translatable prose (category labels, the names and descriptions of the
strength bands, and each vulnerability's name, description and remediation) can
arrive in another language from
[`web_crypto_checker/data/i18n/`](../../web_crypto_checker/data/i18n/), in an
`algorithms.<language>.json` file. `--lang` selects which one is overlaid,
matching each entry **by its identifier**. Only prose is translated: identifiers,
enum codes and algorithm names never change, and a missing, unreadable or partial
overlay silently falls back to English.

---

## What is inside

| Key | What it defines | Manual |
|---|---|---|
| `categories` | What each category means (`recommended`, `acceptable`, `weak`, `insecure`, `informational`, `unknown`) and how many points it is worth. | [`politica-puntuacion.md`](politica-puntuacion.md) |
| `scoring` | Per-class weights (`class_weights`), the grade scale (`grades`) and **grade caps** (`grade_caps`). | [`politica-puntuacion.md`](politica-puntuacion.md) |
| `protocols` | Each TLS/SSL version and its category. | [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md) |
| `cipher_tag_categories` | How each **shape tag** of a suite (`3des`, `cbc`, `rc4`, `aead`…) maps to a category. | [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md) |
| `groups` | The key-exchange groups (curves, finite-field groups and post-quantum hybrids) and their category. | [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md) |
| `signatures` | The signature schemes and their category. | [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md) |
| `security_strength` | The strength bits per algorithm and the level bands (NIST SP 800-57). | [`politica-puntuacion.md`](politica-puntuacion.md) |
| `vulnerabilities` | The known vulnerabilities and their detection tree. | (in this same file) |

Also: `schema_version` (starts with `1.`) and `metadata` (the file's name,
version, description and references). Beside it, two directories: the conformance
**profiles** in
[`data/profiles/`](../../web_crypto_checker/data/profiles/README.md) (see
[`politica-normativas.md`](politica-normativas.md)) and the translations in
[`data/i18n/`](../../web_crypto_checker/data/i18n/).

---

## Vulnerabilities and their detection

Each `vulnerabilities` entry carries an `id`, `name`, `severity`
(`critical`/`high`/`medium`/`low`/`info`), a description, a remediation and
references. What makes it detectable is its `detection`: a **tree of conditions**
the tool evaluates against what the server offers on the wire (or against the
version its `Server` header announces). Each node is
exactly **one** of these keys:

| Key | It holds when |
|---|---|
| `protocol` | The server supports that version (e.g. `{"protocol": "ssl2"}` → DROWN). |
| `cipher_tag` | Some offered suite carries that shape tag (e.g. `{"cipher_tag": "3des"}` → Sweet32); with `"protocols": [...]`, negotiated in one of those versions. |
| `observed` | The scan measured that on the wire: `http_compression` (the HTTP response over TLS comes compressed), `http_compression_reflected` (it also echoes a marker from the query string) or `dhe_key_reuse` (two DHE handshakes received the same public value). That is how BREACH and Raccoon are detected. |
| `version` | The product the `Server` header names has a version inside an affected window of the official advisory (e.g. nginx, Apache httpd, OpenSSL). It is a version-based or undetermined match, never a confirmed one. |
| `all` | Every child condition holds. |
| `any` | Some child holds. |
| `not` | The child condition does not hold. |

So BEAST is `{"cipher_tag": "cbc", "protocols": ["ssl3", "tls1_0"]}`: a CBC suite
negotiated in SSL 3.0 or TLS 1.0 (TLS 1.1 carries an explicit IV). Adding a
vulnerability is adding an entry with its tree, not touching the code.

---

## How what you write is checked

**The loader is strict on purpose.** A file that does not add up does not run
half-way; it fails at load, with the reason:

- **An invalid category is rejected.** If a protocol, group or signature declares
  a category that does not exist, the message says which, and which entry used it
  (`protocol 'x': 'y' is not a valid category`).
- **The grade scale cannot be empty** (`policy has no grade scale`): without a
  scale there is no grade. It has to go from the best grade to the worst and the
  last one has to start at 0.
- **Every `grade_caps` cap has to be a condition the tool evaluates**, with a
  ceiling that is a grade of the scale: a name with a typo would never fire, and
  it is rejected.
- **A vulnerability's severity must be valid**, one of the five.
- **Each detection node needs exactly one** of `protocol`, `cipher_tag`,
  `version`, `observed`, `all`, `any` or `not`; not zero, not two. A `version` rule
  without a product or with a window that cannot be read is rejected, and so is an
  `observed` that is not one of the observations the scan makes.
- An **algorithm the policy does not know** is not an error: servers offer names
  nobody has catalogued. It comes out as *unknown* (`ALGORITHM-UNRECOGNISED`), and
  it never scores as good: it is worth the same as a weak one.

**The messages come out in your language.** The loader does not compose the
complaint: it raises an error carrying a catalogue key and the data that fills it
(the path, the identifier, the value you wrote), and whoever prints it translates
it. `--lang en` gives `policy has no grade scale`; `--lang es` gives the Spanish
sentence. The same holds for how targets are read: what `-p` rejects, an
unbalanced `[`, a port out of range. If you use the package as a library and
never build a translator, `str(exc)` still gives the English text, and `exc.key`
lets you tell one refusal from another without matching prose.

The way to test what you edit is to scan with it: if the file does not add up, the
error fires at startup; if it does, the report already reflects the new criterion.

```bash
web-crypto-checker example.com --format json -o test.json
```

---

## The rule you should not break

**Do not invent content.** If you add a vulnerability, put in the real reference
(its CVE, its advisory). If you change a category, back it with a document. A
policy file with invented entries produces reports that someone is going to
believe, and whoever wrote them is not the one who pays for the damage.
