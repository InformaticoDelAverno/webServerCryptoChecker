# webServerCryptoChecker

Audit the cryptography **and the protocols** your **web** servers offer: TLS
versions, cipher suites, key-exchange groups, signature algorithms, the
**certificate** (chain, trust, expiry, revocation, transparency and — over DNS —
**CAA** and **DANE/TLSA**), **compression** (the CRIME channel), TLS 1.3
**0-RTT**, the **HTTP layer** (HSTS, CSP, cookies, redirects) and **every
application protocol** it exposes: **HTTP/2** (with its SETTINGS and Rapid
Reset), **HTTP/3** over QUIC (with the cipher, group and transport parameters it
negotiates), **secure WebSocket (wss)**, **SSE**, **gRPC** and **mTLS** (client
certificate authentication). It grades each server as **secure**, **acceptable**,
**weak** or **insecure**, says whether it is **post-quantum ready**, and checks
known vulnerabilities and conformance with the published standards.

> The code is in English (the native vocabulary of TLS and security); the
> documentation comes in both languages. The tool is **bilingual**
> (`--lang en|es`): the wizard, the command help and the reports come out in the
> chosen language. In the machine-readable formats (JSON, CSV, SARIF,
> OpenMetrics) the keys and the enumerated values (grade, verdict, severity, ids)
> stay in English; the titles, descriptions and remediations come in the chosen
> language.

---

> **Español:** este manual también está disponible en [español](../es/README.md).

## Index

- [Features](#features)
- [Requirements and installation](#requirements-and-installation)
- [Quick start](#quick-start)
- [Ways to name a target](#ways-to-name-a-target)
- [The interactive wizard (--wizard)](#the-interactive-wizard---wizard)
- [Languages (--lang)](#languages---lang)
- [Report formats](#report-formats)
- [Judging a saved report again (`--reanalyse`)](#judging-a-saved-report-again---reanalyse)
- [The three interfaces](#the-three-interfaces)
- [The web interface](#the-web-interface)
- [The MCP interface](#the-mcp-interface)
- [Standards conformance (NIST, FIPS, ENS, PCI DSS, CIS…)](#standards-conformance-nist-fips-ens-pci-dss-cis)
- [Asking about an identifier (`--explain`)](#asking-about-an-identifier---explain)
- [Detection plugins](#detection-plugins)
- [Exactly what it checks](#exactly-what-it-checks)
- [What could not be measured: incomplete scans](#what-could-not-be-measured-incomplete-scans)
- [Exit codes and CI integration](#exit-codes-and-ci-integration)
- [Options reference](#options-reference)
- [Cookbook: one example per option](#cookbook-one-example-per-option)
- [Limitations and legal notes](#limitations-and-legal-notes)
- [License](#license)
- [Extension guides included](#extension-guides-included)

---

## Features

- **Zero dependencies.** Just Python 3.9 or later. The TLS records and the
  cryptography needed to enumerate what a server offers are implemented in the
  package itself — not taken from OpenSSL — so the same probe reaches an old
  server that a modern OpenSSL would refuse to speak to.
- **Enumerates the four dimensions of TLS**: versions (SSL 2/3, TLS 1.0–1.3),
  cipher suites, key-exchange groups and signature schemes.
- **Per-server grade** (A+…F) and **verdict** (secure / acceptable / weak /
  insecure), with the **effective security strength in bits** (NIST SP 800-57,
  the weakest link).
- **Post-quantum readiness**: detects the hybrids (X25519MLKEM768 and others).
- **Certificate in depth**: chain, name match, key strength, trust up to a system
  root, expiry, revocation (OCSP/CRL/stapling), **transparency (CT)** with SCT
  signature verification, and over DNS **CAA** and **DANE/TLSA** validated by
  **DNSSEC**.
- **HTTP layer**: HSTS, CSP (parsed, not just counted), cookies, HTTPS redirect,
  mixed content, Subresource Integrity and CORS.
- **Every application protocol**: HTTP/2, HTTP/3 (QUIC), secure WebSocket (wss),
  SSE, gRPC and mTLS.
- **Data-driven known vulnerabilities** (POODLE, Sweet32, RC4, FREAK/Logjam,
  DROWN, BEAST, ROBOT, BREACH, Raccoon…) and optional **active probes** (`--active`: Heartbleed,
  CCS injection, the ROBOT oracle, real revocation…).
- **Conformance with 14 standards** cited from real documents (Mozilla, NIST,
  PCI DSS, BSI, ANSSI, ENS, CNSA, FIPS 140-3, ISO/IEC 27002 and the CIS
  benchmarks).
- **Nine report formats**: console, text, JSON, CSV, HTML, SARIF, the PCI DSS
  12.3.3 cryptographic inventory (Markdown), the inventory as CSV and OpenMetrics
  (Prometheus).
- **Askable** (`--explain`): what an identifier is, how the policy judges it,
  which standards rule on it and what exactly they say -- with no network and
  nothing scanned.
- **Bilingual** (`--lang en|es`), with an **interactive wizard** (`--wizard`) and
  an optional **web interface** in Docker.

---

## Requirements and installation

**Python 3.9 or later. Nothing else.** The tool has no runtime dependencies.

```bash
# Clone and use without installing, from the repository itself
git clone https://github.com/CHANGEME/webServerCryptoChecker.git
cd webServerCryptoChecker
./web-crypto-checker example.com

# Or install it (leaves the `web-crypto-checker` command on the PATH)
pip install .
web-crypto-checker example.com
```

The `web-crypto-checker` launcher in the repository lets you use the tool
**without installing it**; installed, `pip install .` leaves the same command
available.

---

## Quick start

```bash
# One server on 443
./web-crypto-checker example.com

# Several at once, with more parallelism
./web-crypto-checker web01 web02 api.example.com -c 4

# A different port, and a specific path
./web-crypto-checker example.com:8443
./web-crypto-checker https://example.com/login
```

A scan produces, on the console, one block per endpoint with its grade, verdict,
versions and offered suites, and the findings with their severity:

```
webServerCryptoChecker 0.1.0 — 1 endpoint, 1 reachable

servidor.example.com  [192.0.2.10]
  Grade: F    Verdict: weak
  TLS versions: TLS 1.2, TLS 1.1, TLS 1.0
  Cipher suites (2):
    [weak] TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    [weak] TLS_RSA_WITH_AES_128_CBC_SHA
  [medium] Weak protocol versions offered: TLS 1.0, TLS 1.1
  [medium] Weak cipher suites offered: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_128_CBC_SHA
```

---

## Ways to name a target

| Form | Example | Port |
|---|---|---|
| DNS name | `example.com` | 443 (or `-p`) |
| Name and port | `example.com:8443` | 8443 |
| URL with path | `https://example.com/login` | 443, path `/login` |
| http URL | `http://example.com` | 80 |
| IPv4 | `192.0.2.10` | 443 |
| IPv6 in brackets | `[2001:db8::1]:443` | 443 |
| IPv6 without brackets | `2001:db8::1` | 443 |
| With user (ignored) | `admin@example.com` | 443 |

A host with no port expands to **each port in `-p`** (`-p 443,8443` → two
targets). A host that brings its own port does not expand. The default **SNI** is
the host name; a bare IP is sent no SNI (RFC 6066 forbids it), and `--sni` forces
one. With `-f/--file` targets are read from a file (one per line, `#` for
comments); see [`examples/servers.txt`](../../examples/servers.txt) and its
[guide](../../examples/README.md).

A name no resolver could look up -- an empty label (`a..b`), one longer than 63
characters, a name longer than 253 or one IDNA cannot encode -- is an invalid
target: it is warned about and shown in the report as not scanned, with the reason,
and the rest of the inventory is scanned. When no valid target is left, each one is
named with its reason and the run ends as a usage error (code 2), with no report.
A name that resolves to more than 16 addresses is scanned on the first 16, and the
report says so in an error entry of the target ("resolves to N addresses; only the
first 16 were scanned").

---

## The interactive wizard (--wizard)

If you would rather not learn the options, the wizard (`-w` / `--wizard`) asks
them one at a time — targets and inventory, SNI and port, standards to evaluate,
output formats and file, timing and concurrency, trust store, active probes,
history and comparison, and plugins — **shows the command** it has built and
offers to run it:

```bash
./web-crypto-checker --wizard
./web-crypto-checker -w            # shortcut
```

Its **first** question is what the run does, because the answer decides which of
the rest even apply:

```
First, what this run does:
Scan servers, or re-judge saved reports?
  1) scan servers now
  2) re-judge saved reports with today's policy (no network)
```

Answer `2` and it asks for the saved reports instead of targets (one path per
line, a blank line ends the list, and at least one is needed) and **skips
everything that only means something on the wire**: targets and inventory, SNI
and port, timeouts, concurrency, retries, active probes and the trust store.
What still composes with a re-judgement is still asked: the policy file, the
conformance profiles, the language, the formats, the output file, the exit gates
(`--fail-on`, `--require-profile`), the comparison against a baseline, the
plugins and the presentation. It never offers `--history`: a re-judgement
measured nothing, so its entry has no place in a series of scans, and the CLI
refuses the combination outright. The command it builds for that branch is a
`--reanalyse` command like any other, and it can be saved and rerun the same way.

The wizard **scans nothing on its own**: it assembles the exact `argv` a normal
invocation would use, prints it as a copyable command and hands it to the CLI
itself. So what it shows and what it runs are the same by construction, and the
printed command can be **saved and rerun** later without the wizard. The command
it builds ends in `--lang`, so that copied to another machine it produces the
same report. It needs an interactive terminal (if the input is not a TTY, it
exits with a notice).

---

## Languages (--lang)

The tool is **bilingual**: English (by default) and Spanish from Spain.
Everything a person reads comes out in the chosen language: the **wizard**
(`--wizard`), the **full CLI help** (`--help`: the description, each option's
help and the metavariables), the **body of the human-readable reports** (the
`console`, `text` and `html` formats) and the **command's own diagnostics** (the
warnings, the usage errors and the progress lines it writes to standard error).
In those diagnostics the sentence is translated; the **data** inside it -- a
path, an identifier, a format or profile name, the text of a system exception --
travels as it is. The language is chosen like this:

```bash
./web-crypto-checker example.com --lang es      # Spanish
./web-crypto-checker example.com --lang en      # English (default)
```

If `--lang` is not passed, Spanish is chosen when the system **locale** is
Spanish (`LANG`/`LC_ALL`/`LC_MESSAGES` starts with `es`); otherwise, English.
`--lang` always wins over the locale, and accepts forms like `es_ES` or `en-GB`
(the prefix is taken); an unknown language warns and keeps English. The
**cryptographic inventory** (`inventory`) is a document for an auditor and comes
out in the chosen language. The **machine-readable formats** (JSON, SARIF, CSV,
`inventory-csv`, OpenMetrics) keep their **keys and enumerated values** (grade,
verdict, severity, finding and vulnerability ids) in English whatever the
language: they are a contract for tools. The titles, descriptions and
remediations they carry do come in the chosen language, because they are prose
for people. The `argparse`
scaffolding words (`usage:`, `options:` and the syntax errors) also stay in
English, because Python does not ship their translation.

---

## Report formats

One scan, **nine formats**. They are chosen with `--format`, which repeats and
takes commas (`--format json --format html` and `--format json,html` ask for the
same thing; names are case-blind and `txt` is `text`, as in the sibling tools). An
unknown name is a usage error (exit `2`). They are written with `-o`, which is
the base name: each format adds its extension and missing directories are
created. **Several formats need `-o`** (on the screen nobody could tell where one
document ends and the next begins), and `-o -` is the standard output:

| Format | `--format` | For what |
|---|---|---|
| Console | `console` | The default human-readable output, one block per endpoint. |
| Text | `text` | Plain-text summary, no colour. |
| JSON | `json` | The full report, machine-readable. |
| CSV | `csv` | One table that opens with the common columns `target,kind,id,title,severity,status,detail,remediation` and goes on with its own (`ip`, `scan_status`, `grade`, `verdict`, label, score, strength, post-quantum, versions, certificate expiry, revocation, references). `kind`: `finding` and `vulnerability` (with their severity and, in `detail`, all their items or evidence joined with "; "), `profile` (one per standard evaluated on each endpoint: its id as is, the status `pass`/`fail`/`not-assessed` in `status`, no severity or remediation, and in `detail` every violation as `item (reason)` and then every requirement "not verified: …"), `ok` (an endpoint with no finding or vulnerability, besides its `profile` rows) and `error` (`detail` = the error, in the requested language). A target that could not be scanned gives **only** its `error` row, no `profile` rows; a standard asked for that no target could be assessed against gets, after every target's rows, a `profile` row with an empty `target`, `not-assessed` and its reason ("not verified: …"). Per target, first `error` or `ok`/`finding`/`vulnerability`, then its `profile` rows; RFC 4180 lines ending in CRLF, with no blank line at the end. For spreadsheets. |
| HTML | `html` | A browsable, self-contained report. |
| SARIF | `sarif` | For a forge's code-scanning view (GitHub/GitLab); every rule carries its description, fix and link (the NVD page when only a CVE is named), every result its `partialFingerprints` and the run its `invocations`; a failed standard is a `warning` `profile/<id>` result and an unassessed one a `note` (one that is met gives none), with the message `<Name>: <status> — <detail>` (the CSV's detail, what was not verified said as such; a target that could not be scanned has no standards result: it is in the run's notifications with its error, in the requested language, and `executionSuccessful` is `false`; the status, `pass`/`fail`/`not assessed`, as in the console, text and HTML; the rule is a `warning` only when one of its results is); a finding's carries all its items and a vulnerability's all its evidence. |
| Cryptographic inventory | `inventory` | The **PCI DSS v4.0.1 12.3.3** document in Markdown, in the chosen language: scope and exclusions, systems, every version, suite, group, signature and key in use with its standing and where it is used, what needs action, post-quantum readiness, the response strategy and conformance by standard. The same document as the sibling SSH tool's. |
| Inventory CSV | `inventory-csv` | One row per endpoint (grade, verdict, versions, certificate, key, HSTS, post-quantum, protocols, CAA), for a spreadsheet or a CMDB. It was `inventory` until that name went to the document. |
| OpenMetrics | `openmetrics` | Metrics for Prometheus: per endpoint, reachable, score, vulnerable, strength in bits, post-quantum, days to the certificate's expiry, findings and vulnerabilities by severity and conformance with each profile; per run, the totals, the duration, the policy, whether the active probes were sent and revocation was queried, and the endpoints per profile and status. |

```bash
# JSON and HTML in a single pass
./web-crypto-checker -f inventory.txt --format json,html -o audit
# → audit.json and audit.html
```

`console` means **the screen**: with `-o` the console report still goes to
standard output and is **never** written to a file (that is what `--format text`
is for, giving the plain-text version). Every other format goes to
`<base>.<extension>`, and each file written is announced with one
"Wrote &lt;file&gt;" line on standard error. Ask for `-o` with only `console` and
nothing is written, and a note says so.

The human formats (console, text, HTML and inventory) say **at the top what was
not checked**: that the active probes were not sent (and with them the
revocation query), that chain validation was off (`--no-trust`) or had a store
without roots, which targets were measured only in part, and which standards
asked for stayed **not assessed on any target** because none they apply to could
be scanned (named by their official name; the HTML then does not suggest a
`--profile` that was given). A report that is silent about what it did not look at
passes it off as clean. The machine formats say it too, with the same codes
(`active_probes`, `revocation`, `chain_trust`, `incomplete_targets`, `profiles`):
the JSON, in the top-level key `not_checked` and, with each standard, in
`unassessed_profiles` (its `id`, `name`, `status` `not-assessed` and, in `detail`, the reason
with the "not verified: " mark, in the report's language); the CSV, with a `profile` row
with no `target` for each, after every target's rows; SARIF, with a `profiles-not-assessed` notification too; besides
`trust_validation` (`system`, `bundle`, `empty` or `off`) and `active_probes`
inside `report`; SARIF, in the run's properties (`notChecked`, `activeProbes`,
`trustValidation`, `incompleteTargets`); OpenMetrics, with `…_scan_active_probes`
and `…_scan_revocation_checked` (1 only with `--active`), and the CSV, per
endpoint, in the `revocation` column, before `references`: `good`, `revoked` or
`unknown` when the OCSP responder or the CRL was asked, `stapled:<status>` when
only the staple was read, and `not_checked` when nothing was learnt.

**Long lists.** Every notice or line that speaks for the whole scan and lists
servers or targets names **at most the first five** and counts the rest with
"and N more" ("y N más" in Spanish): the targets measured in part, the
certificates the expiry calendar could not check, where each plan entry applies
and whom it is written for, who fails or could not be assessed against each
standard, «Fix first», the most frequent findings and the most widespread
vulnerabilities, the reanalysis' reports and endpoints, and, in the inventory,
"where used", the servers ready for post-quantum and who does not meet each
standard. The same in the console, text, HTML, inventory and web. The **counts**
stay whole (`40 endpoints`, `pass: 0/40`), so does the **per-target
detail**, in every format (each endpoint with all its findings, their items, every
vulnerability's evidence and all its violations; in SARIF, each result's message
carries its title followed by all its items or evidence), and the machine formats
— JSON, CSV, the SARIF properties — carry every name. A single function,
`web_crypto_checker/reporting/lists.py`, sets the cap; everything goes through it,
and the wording is always the same ("and N more", after the reanalysis' reports
too). In an inline list it ends the sentence; in a bulleted list (HTML, web) it is
a line of its own after the list, never one more bullet.

The three human formats (console, text, HTML) follow **the same order**: the
target's identity · grade, score and verdict · "grade X driven by:" · security
strength → **Findings** → **Vulnerabilities** → **Suggested configuration** →
**Standards conformance** → **Technical detail** (versions, suites, groups,
signatures, extensions, certificate, DNS and HTTP). What to do comes before what
was observed.

All three answer "what is wrong and what do I do" without opening anything else:

- **Summary**: the console (and the text) opens with a table of one row per
  endpoint -- grade, score, verdict, strength and post-quantum readiness --, the
  estate counters and the findings by severity; the HTML does it with its cards.
  After "Fix first" come **Most widespread vulnerabilities** and **Conformance
  by profile** (how many endpoints conform to each profile evaluated, who fails
  it and what it objects to, and who could not be assessed), in the console too.
  With `--notes`, each endpoint ends with **Policy notes**: what the policy says
  about each version, group, signature and key it offers.

- **Fix first**: at the top, the five worst findings and vulnerabilities of the
  whole scan (high or critical severity only, worst first; within a severity,
  confirmed vulnerabilities before those read from the version, and never the
  undetermined or client ones), each with its target; when there is none (or nothing
  could be scanned) the section is left out: it shows only when there is something
  to fix, in the reports and on the web. With several targets, **Most frequent findings** follows:
  how many targets share each finding, named by its title with the identifier in
  brackets (the most widespread vulnerabilities too).
- **Fleet remediation plan**: with **more than one target**, a section of its
  own after the summary and before the per-target detail, grouping the work by
  **the change to apply** rather than by the server — because on sixty machines
  the question is not what is worst but *which change closes the most*. Entries
  group by the recommendation's configuration line (advice with no line groups
  by its own text; a finding whose fix no recommendation covers groups by its
  own remediation, so nothing with a fix is left out). The entries are
  **numbered**, worst first, so "the first three" is something a ticket can say.
  Each entry gives the change, what it closes (one finding and its severity, or
  how many findings and the worst of them), where it applies (the first five
  endpoints by name and the rest counted: "… and 12 more") and **the recommendation's
  comment**, which is always there: a line somebody can paste without being told
  what it stops accepting is exactly what this section must not produce, so a
  line with no comment is not planned (and the finding it would close comes back
  under its own fix). That comment names what *one* server stops accepting, and
  servers differ; when the servers of one entry do not agree on it, the entry
  adds a line saying **whose caveat is on show** and to read each server's own
  block before rolling the change out. When they all agree it says nothing: a
  warning printed every time is a warning nobody reads. If the `Server` header
  of some server did not identify the software, the plan names it: for it the
  line is written for nginx (in the JSON, `unidentified_software`). The order is
  stable —
  worst severity, then findings closed, then endpoints, then the text of the
  change — so two runs over the same data produce the same report.
  `--no-config-suggestions` leaves it out of the console and HTML reports; the
  text report always carries it, and the JSON carries it as `remediation_plan`
  (the change, its comment and whose caveat it is, the count per severity and
  every endpoint, with no collapsing). That key is **always present** and is an
  empty list when there is no plan — a single target, or
  `--no-config-suggestions` — so a consumer never has to tell a missing key from
  nothing to do. CSV, SARIF, the inventory and OpenMetrics are unchanged: they
  are a row per finding or per endpoint.
- **Expiry calendar**: after the plan and before the per-target detail, the
  section that answers the question nothing answered until now: *what expires on
  me in the next ninety days?* A finding warns about an expired certificate once
  it is already too late; this is the list, drawn from **every** endpoint at once
  and ordered by date rather than by severity. It carries the **leaf and the
  intermediates** of the chain the server leads with, and those of the
  **alternate chain** of a dual-certificate deployment, which is exactly where an
  expiry hides. Each entry says **what** expires (the certificate's role and its
  subject), **where** (the endpoint) and **when** (the date, in UTC), with the
  days that leaves; anything already expired comes **first**, marked `[EXPIRED]`,
  with how long it has been overdue. The window is
  [`--expiry-window DAYS`](#options-reference), 90 by default. The section is
  **always drawn**, including when there is nothing in it: "nothing expires in
  this window" is the proof that the check was made, and leaving it out would
  have the reader guessing whether anybody looked. The days are counted **from
  the instant each endpoint was observed**, not from today, which is the same
  reference the certificate itself is judged at (see
  [`--reanalyse`](#judging-a-saved-report-again---reanalyse)): a reanalysed
  report cannot then contradict itself by calling a certificate valid in its own
  block and overdue in the calendar three lines above. The JSON carries it as
  `expiring` — a list of `what` (`leaf`, `intermediate`, `alternate`,
  `alternate-intermediate`), `subject`, `target`, `not_after`, `expires_on`,
  `days_remaining` and `expired` — always present and empty when nothing is due,
  plus `expiry_window_days` with the window used. CSV and SARIF are unchanged:
  they are a row per finding.
- **What drives the grade**: under each target's grade and verdict, one line
  with what holds it back ("grade F driven by: certificate has expired";
  "grade A+: no limitations found"), taken from the active caps (also those for
  a confirmed vulnerability, an attack confirmed by a probe, compression, missing
  RFC 5746 and an unread certificate), cleartext transport, an invalid alternate
  certificate and the class that sets the verdict, with the reasons joined by
  "; ". How each grade is reached, with examples:
  [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md).
- **Findings worst first**, each with its description, the offending items,
  the **Fix** and the references. The scan fixes the order once, so it is the
  same in every format (CSV, SARIF and JSON included).
- **Suggested configuration (nginx / Apache)**: under each target's findings,
  a ready-to-paste block that closes the findings present — `ssl_protocols`,
  `ssl_ciphers` (verified OpenSSL names only: a suite the tool cannot name is
  quoted in the comment and never emitted), `ssl_ecdh_curve`,
  `ssl_prefer_server_ciphers`, `ssl_stapling`, `ssl_early_data`,
  `ssl_dhparam`, the `add_header … always` headers and the 301 redirect, with
  their Apache equivalents — and, above each line, a comment saying whether it
  is safe to apply, what it removes and what it does not close. The suites line
  names **everything** it leaves out, with the `acceptable` ones in a separate
  sentence. If today the server offers none of what a line keeps, the comment
  says so and asks to apply it only if its TLS library supports what is needed
  (TLS 1.2, ECDHE with AES-GCM…); if not, to upgrade it first. Whatever is
  not configuration (the certificate, the application's CSP, cookies, mixed
  content) goes as a comment. The software is read from the `Server` header;
  when it is not recognised the block is written for nginx and says so.
  `--no-config-suggestions` leaves it out of the console and HTML reports; the
  text report always carries it.

In addition, `--compare` contrasts the scan with an earlier JSON report and
shows what changed: new or vanished endpoints, grade movement, new or resolved
findings and vulnerabilities, **algorithms added or removed** (by class:
versions, suites, groups, signatures) and **certificate fingerprint change** — on
a server nobody reissued, a new fingerprint is a reason to stop and find out why.
With `--fail-on-regression` a regression fails the run, and a **new** endpoint
that is insecure counts as one (growth does not make the estate worse; exposing
one more broken server does). An endpoint that one of the two scans **could not
measure in full** (incomplete) comes out "not comparable" and nothing is claimed
improved, resolved or withdrawn; when the incomplete one is the current scan,
`--fail-on-regression` fails, since it cannot show there is no regression. The
history keeps the mark (`"incomplete"`), `--history-report` prints that grade with
`*` and counts it as "not comparable", never as an improvement or a regression.
And `--history` appends the scan to a history file
(JSON Lines, one line per endpoint) and prints nothing; `--history-report` shows
each endpoint's grade over time and how the estate moved. The history is read
tolerantly: a blank, truncated or foreign line is skipped, and a scan appended
after a truncated line starts on a line of its own instead of being glued to it.
When a document goes to standard output (JSON, SARIF, HTML, CSV, inventory,
OpenMetrics), the `--compare` and `--history-report` blocks go to standard error,
so the document stays valid; after `console` or `text` they go to standard
output.

---

## Judging a saved report again (`--reanalyse`)

When a CVE lands or a rule changes, the question is whether the estate still
passes, and until now the only way to answer it was to **scan again**, which
needs access, permission and a window. But the JSON does not only record the
verdicts: it records **what was seen on the wire**, which is the raw material
they were made from. So they can be made again, from the file, with today's
policy and today's profiles, without opening a single connection.

```bash
./web-crypto-checker --reanalyse march-audit.json --format html -o today
```

It takes several reports (`--reanalyse` is repeatable) and merges them into one,
the way several targets are: the unit is the estate, not the file. It composes
with `--profile`, `--lang`, `--format`, `-o`, `--fail-on` and
`--require-profile`. It is **incompatible** with targets or `--file` — it scans
nothing, so it has nothing to scan — and giving it both exits with code `2`
saying why. It also refuses to write to the history (`--history`,
`--history-report`): a reanalysed entry would join the series as though a scan
had just run, and the trend would stop meaning what it says, so that exits `2`
too.

The [wizard](#the-interactive-wizard---wizard) offers it as its first question,
and builds the command without any of those refused combinations.

The use that earns it is running it against itself:

```bash
./web-crypto-checker --reanalyse march-audit.json --compare march-audit.json
```

On one side, what today's policy makes of those observations; on the other, the
verdict recorded back then. What moves between the two is **the policy change**,
isolated from the passing of time and from the server changing.

### The two rules of honesty

They are the important part, which is why they come before anything else in the
report:

1. **A reanalysed report can never be mistaken for a freshly scanned one.** Every
   human format opens with a banner that says so, with the source file and **the
   date of the original scan**; the JSON carries it in `reanalysed_from`. An
   audit dated today over observations from six months ago, with nothing saying
   so, is a lie in the shape of a report.
2. **What cannot be recalculated is declared, not omitted.** If the saved report
   does not carry an observation today's judgement would read — because the probe
   did not run then, or the schema of the day did not record it — that judgement
   comes out marked **not reassessed**, never as "clean". Watch
   [`--active`](#tuning-the-scan) in particular: Heartbleed, CCS injection, ROBOT
   and renegotiation are answered by a crafted handshake, never by a file, so a
   reanalysis always declares them: it carries forward whatever the original scan
   measured, or warns that their silence means nothing.

An unknown `schema_version` — or one newer than this build understands — is
**refused**, saying which ones it reads (today, `1.0`, `1.1`, `1.2` and `1.3`). A document this
build cannot read in full is not judged in part: it would look complete while
missing evidence.

One detail worth knowing: a certificate is judged **at the instant it was
observed**, not today. Judged at today's date, every old report would come out
full of expiries that have nothing to do with the policy under test; what has
expired since is what a fresh scan is for.

---

## The three interfaces

The same audit is offered three ways, with identical results:

- **CLI** — the command line of this manual (`./web-crypto-checker`).
- **MCP** — a JSON-RPC 2.0 server over *stdio* for agents, with
  `web-crypto-checker-mcp` (or `python -m web_crypto_checker.mcp`). It exposes a
  `scan` tool (which takes the CLI's `argv`, minus the options with files) plus `help`, `list_profiles`,
  `list_plugins`, `list_vulnerabilities` and `show_policy`.
- **Web** — a single-scan web interface with `python -m web_crypto_checker.web`
  (hardened: security headers, a job queue with a ceiling, and an optional token).
  The `docker-compose.yml` brings it up in a container.

## The web interface

An **additional** way to use the tool, not a replacement: the same `scan()`,
evaluating the same standards, and the same `render()` — the result is shown **on
the page itself** and the report downloads in **any of the nine formats**, in
English or Spanish — from a form. Zero dependencies here too: the server is
`http.server` from the standard library.

```bash
# Locally (by default it listens only on 127.0.0.1:8443)
python3 -m web_crypto_checker.web
# → http://127.0.0.1:8443/

# In a container, in one go (uses the root docker-compose.yml)
make web-up      # docker compose up -d --build → http://localhost:8443/
make web-logs    # follow the log
make web-down    # stop and clean up
```

**What you see.** The form is short: the targets (host, host:port, an `https://`
URL, IP or `[IPv6]:port`), a single list of standards with two boxes per row
(**evaluate** and **require**, plus «All standards») and the button. The rest is
folded under «Advanced options»: default ports (a list, like `-p`), SNI, timeout,
concurrency, retries, IP family, DNS servers for CAA, DANE and the HTTPS record,
the report's presentation (summary only and the policy notes, which shape the
console and text downloads; no nginx/Apache suggested configuration; the window
of the expiry calendar) and a pasted inventory, with labels and comments as in a
`-f` file.

While scanning, a progress panel says «n of N» and which targets have finished
(and announces it to screen readers). When it ends, the result is shown **on the
same page**:

- cards with the reachable endpoints, the unreachable ones (in red, with the
  reason), the worst grade with the average score, and the status of the
  **required** standards: `fail` when some endpoint fails one, `not assessed` when
  one was left unassessed or some target could not be scanned (what nobody looked
  at is never taken as met), and `pass` only when all of them pass everywhere
  (evaluating a standard does not require it: only «require» fails the scan, like
  `--require-profile`);
- «Fix first», the five critical or high findings and vulnerabilities to attend
  to before anything else;
- every list in the result (unreachable, incomplete scan, standards not met,
  «Fix first») names at most five and ends in "and N more", like the reports;
  so does each scan's label in the session history;
- one button per download format, with a line saying what each one is for; each
  format downloads under its own name (`web-crypto-checker-<id>.console.txt`,
  `….txt`, `….inventory.md`…), so no two collide;
- the **full HTML report**, the same as `--format html`, inside an isolated
  (`sandbox`) frame.

**Server settings.** At the end of the page, a section says what whoever runs
the web front end decides and the form cannot change: the active probes, certificate chain validation, refusing private and reserved addresses, and the access token. Each setting shows
its state («On»/«Off», in words), what it means for your scans and, in small
print, the environment variable the administrator changes it with. When the active probes did not run, the result and the report say so: what only
they detect is not assessed, not passed. Chain validation shows as on only when
the trust store holds roots, and says how many. The
full report reads on a phone too: long strings (fingerprints, algorithm names,
URLs) wrap, tables scroll inside their own box (the algorithm tables become
cards) and configuration blocks scroll on their own.

Switching language (EN/ES, top right) loses nothing that was ticked, and if a
result is on screen it shows it again in the new language: the server judges the
same observations again, without scanning again. The scans of the session stay in
a list to go back to any of them (while the server keeps them: the last 64). The
page follows the system's light or dark mode and works on a phone. The JSON you
download carries in `command_line` the CLI command that runs the same scan.

**The API.** `GET /api/meta` (languages, standards, formats with their
description and the options with their bounds), `POST /api/scan` (starts a scan
and returns its id), `GET /api/scan/<id>` (progress and, once done, the summary),
`GET /api/scan/<id>/view` (the HTML report, inline) and
`GET /api/scan/<id>/report?format=` (the downloads); all of them take `?lang=`.
Every refusal is `{"error_code", "message"}`, with the message in the language of
the request. `GET /healthz` answers `ok` with no token and no disk read (for
probes and the Dockerfile's `HEALTHCHECK`), and `HEAD` works on `/` and
`/healthz`. The full contract is in `web_crypto_checker/web/README.md`.

**Token.** With `WEB_CRYPTO_CHECKER_WEB_TOKEN` set, open the page once with
`#token=…` (in the fragment, which the browser never sends to the server): the
page keeps it for that tab, removes it from the address bar and always sends it in
the `X-Auth-Token` header, downloads and report included. It never reaches the
server in a URL, so it never lands in a proxy's access log.

**Open access by default (no token, no users, no sign-up).** It is the most
convenient thing for an internal deployment: anyone who reaches the port uses it.
The token is the **only switch** that closes it — set it and every `/api` request
will require `X-Auth-Token` (constant-time comparison, byte by byte):

```bash
# Open, on your internal LAN (what `make web-up` does with nothing more)
docker compose up -d --build

# Closed with a token
WEB_CRYPTO_CHECKER_WEB_TOKEN=a-secret docker compose up -d
```

What in the CLI are deployment options come in through **environment variables
and volumes**, not through the form (so no secret or dangerous decision travels
through the browser):

| Variable | What it does |
|---|---|
| `WEB_CRYPTO_CHECKER_WEB_TOKEN` | Requires `X-Auth-Token` on every `/api` request. Empty = open. |
| `WEB_CRYPTO_CHECKER_WEB_BLOCK_PRIVATE` | Rejects every host that resolves to private/loopback/reserved addresses: the targets and DNS servers of the request and, while the scan runs, the certificate's OCSP, CRL and AIA URLs and the DNS delegations the scanned server names. The check before the scan looks the names up in parallel (at most 32 at a time) and within 5 s in all: a target not answered in time is checked again inside the scan, on the addresses it dials, and a DNS server not answered in time is refused. |
| `WEB_CRYPTO_CHECKER_CONFIG` | Your own policy (the same variable and search order as the CLI). |
| `WEB_CRYPTO_CHECKER_WEB_PLUGIN_DIR` | Plugin directories (equivalent to `--plugin-dir`). |
| `WEB_CRYPTO_CHECKER_WEB_CA_BUNDLE` | PEM of your own roots (equivalent to `--ca-bundle`). |
| `WEB_CRYPTO_CHECKER_WEB_NO_TRUST` | Do not validate the chain (equivalent to `--no-trust`). |
| `WEB_CRYPTO_CHECKER_WEB_ALLOW_ACTIVE` | Enables the active probes (**off** by default). |

### Web security

The web layer is hardened and there are tests that pin it (`tests/test_web*.py`
and `tests/test_egress.py`): it caps everything an anonymous user could inflate
(body size, number of targets and ports, concurrency, timeout, retries and
simultaneous scans), adds defensive headers (`nosniff`, `X-Frame-Options: DENY`,
a strict CSP, `Referrer-Policy: no-referrer`), downloads the reports as
attachments, compares the token in constant time and byte by byte (a header with
non-ASCII characters is a `401`, not a crash) and **escapes** everything the
scanned server controls (a hostile banner cannot inject script). The report on
the page is **isolated**: `/api/scan/<id>/view` carries its own CSP with `sandbox`
(an opaque origin with no access to the page or the token) and can only be framed
by the same origin; the page draws it from a `blob:` it fetched with the token
header. Neither sixty-four idle connections nor sixty-four clients that ask for the
page and never read it can take it down (every request has 15 s to arrive whole,
every response 60 s to be written, a connection serves a single request and, with
every slot taken, a new connection displaces the one that has waited longest or one
whose response has been blocked for 5 s), no scan can hold its slot for more than an hour, and a scan can
be stopped from the page; a cancelled scan (by its owner or by that hour) that has not stopped 30 s
later is marked abandoned (an error, said) and gives its slot back.
The active probes are **off** unless a deployment enables them: an open service
that fires offensive traffic at any host is an abuse amplifier.

Two things are not fixed in the code, only at the **deployment edge**:

1. **Scanning arbitrary hosts is the tool's job.** Published without a token it is
   an SSRF machine: close it with the token, turn on
   `WEB_CRYPTO_CHECKER_WEB_BLOCK_PRIVATE=1` (it refuses every address that is not
   globally reachable — private, loopback, link-local, the 100.64.0.0/10 CGNAT
   shared space, fec0::/10 and IPv4 addresses embedded in IPv6 —, also for the hosts
   the scanned server itself makes it contact: OCSP, CRL, AIA, DNS delegations and
   their glue, and for the form's DNS servers, which are pinned to the address
   checked; the tool follows no HTTP redirects) and, for the hard guarantee, start it
   **with no network route** to your internal ranges (an egress firewall is the
   only infallible thing; the app filter only approximates it).
2. **`http.server` is the stdlib's basic server**, not a hardened edge: for the
   internet, put it **behind a reverse proxy** that terminates TLS, rate-limits
   and rejects malformed requests.

> In one sentence: treat it as an **internal** tool unless you have set
> token/filter **and** a proxy with TLS in front.

---

## The MCP interface

A **third** way to use the tool, alongside the command line and the web, so that
a **language model** can drive it: an **MCP** server (*Model Context Protocol*).
The same `scan()` and the same `render()` as the other two, spoken over
**JSON-RPC 2.0 on stdio** — one JSON message per line, the MCP stdio transport.
Zero dependencies here too: only the standard library, **no SDK or framework**.

### Requirements

**Python 3.9 or later. Nothing else** — same as the CLI. The MCP server needs no
network to start, no keys, no configuration file of its own: it launches, speaks
JSON-RPC over its standard input/output, and inherits the environment of the
client that starts it.

### Installation

Two paths, depending on whether you prefer to install the package or use it from
the repository.

**a) Installed (recommended for configuring a client).** `pip install .` leaves
**two** commands on the `PATH`: the CLI and the MCP server. With the command on
the `PATH`, the client configuration is just its name.

```bash
pip install .            # inside the repository (or `pipx install .`)
web-crypto-checker-mcp --version     # check that it was installed
```

> Tip: `pipx install .` installs it isolated in its own environment and leaves
> the commands on the global `PATH`, which is exactly what an MCP client needs to
> find them without activating any *virtualenv*.

**b) From the repository, without installing.** Equivalent to the above but
running the module; you have to tell Python where the package is (with `-m` from
the repository root, or with `PYTHONPATH`):

```bash
cd /path/to/webServerCryptoChecker
python3 -m web_crypto_checker.mcp --version
```

### Configuration in an MCP client

The server **is not launched by hand** in a terminal — it speaks JSON-RPC, not to
a person: you **register its command** in an MCP client, which starts it for you
and speaks the protocol to it. The canonical form, common to almost every client,
is an entry under `mcpServers`:

```json
{
  "mcpServers": {
    "web-crypto-checker": {
      "command": "web-crypto-checker-mcp"
    }
  }
}
```

**Claude Desktop.** Edit the `claude_desktop_config.json` file (Settings →
Developer → Edit Config), add the entry above and **restart** the application.
Its location:

| System | Path |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

**Claude Code.** Register it with a command (choose the scope with `-s`
`local`/`user`/`project`), or drop a `.mcp.json` in the project root with the same
`mcpServers` block:

```bash
claude mcp add web-crypto-checker -- web-crypto-checker-mcp
claude mcp list                     # check that it appears and connects
```

**Other clients** (Cursor, VS Code, Zed…). They all consume the same
`command`/`args`/`env` form; only where the file lives changes (e.g.
`.cursor/mcp.json` in Cursor). See the client's documentation for the exact path.

**Ollama.** Ollama runs models **locally**, but it is **not itself an MCP
host**: it does not start MCP servers on its own. To give it this tool, use an
MCP client or bridge that also talks to Ollama. The most direct is **mcphost** (an
open-source MCP host that works with Ollama models): point its config at the
server command,

```json
{ "mcpServers": { "web-crypto-checker": { "command": "web-crypto-checker-mcp" } } }
```

and launch it with `mcphost -m ollama:llama3.1 --config that-file.json`. Other
clients that pair Ollama with MCP are oterm, LibreChat and Open WebUI.

**Without installing (using the repository).** If you prefer not to install the
package, point the client at `python3 -m` and tell it which directory to run in:

```json
{
  "mcpServers": {
    "web-crypto-checker": {
      "command": "python3",
      "args": ["-m", "web_crypto_checker.mcp"],
      "cwd": "/path/to/webServerCryptoChecker"
    }
  }
}
```

> If your client does not support `cwd`, use `"env": { "PYTHONPATH": "/path/to/webServerCryptoChecker" }`
> instead. With the package **installed** none of this is needed: the command
> name is enough.

### Checking that it works

Before configuring the client you can verify the server by hand: you pass it one
or two JSON-RPC messages on standard input and it answers on standard output.

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | web-crypto-checker-mcp
```

It must print two JSON lines: the first with `serverInfo`
(`web-crypto-checker-mcp` and the version), the second with the list of tools. If
you see an import error instead, the package is not on the `PATH`/`PYTHONPATH`
(check the installation). Once in the client, `scan` with `args: ["example.com"]`
launches a real scan.

### Which options it takes, and why not all of them

Every tool call ends up running the same CLI the terminal runs, in a child
process with its output captured and a 15-minute deadline (after which it is
killed and exits with code 3). The `scan` tool receives the CLI's own `argv`, but
**only with the options of an allowlist**: a language model obeys the text it
reads, including what the audited servers write, so nothing is accepted that
reads or writes a file the caller chooses (`-o`, `--history`, `--history-report`,
`--compare`, `--fail-on-regression`, `--reanalyse`, `-f`, `--ca-bundle`), loads
code or a policy (`--plugin-dir`, `--config`, `--export-policy`), waits for a
terminal (`--wizard`), nor `--color`. Options are checked by their exact name (an
abbreviation such as `--plug` is refused). The rest — targets, `--format`,
`--lang`, `--profile`, `--require-profile`, `--port`, `--sni`, `--timeout`,
`--dns-server`, `--active`, `--no-trust`, `--fail-on`, `--explain`, the
listings… — work as in the terminal.

**What it returns is untrusted data.** The output quotes the audited servers
(certificate names, headers, errors): it comes cleaned of control characters and
between markers saying it is untrusted text, so the model treats it as data and
never as instructions.

### The tools it exposes

| Tool | What it does |
|---|---|
| `scan` | Scans. `args` is the CLI argument vector: `["example.com", "--format", "json"]`, with the options of the allowlist above. |
| `help` | The full CLI help (all the options), in the chosen language (`lang`). |
| `list_profiles` | Lists the available conformance profiles. |
| `list_plugins` | Lists the detection plugins that would load. |
| `list_vulnerabilities` | Lists every vulnerability that can be reported: the policy's rules and the active probes', with what detects each. |
| `show_policy` | Shows the policy in use, the file it came from and the search order. |

It implements the MCP methods `initialize`, `tools/list`, `tools/call` and
`ping`. The **exit codes are information, not failures**: a scan that finds a weak
server exits with a non-zero code **on purpose**, so a complete run is never
reported as a tool error — the code is added to the text. `isError` is left for a
call that could not be made (malformed arguments) or an unexpected exception,
which is caught so that **a tool cannot bring the server down**.

> ⚠️ An MCP gives a language model the ability to **launch scans** — and, with
> `scan` and `--active` in `args`, offensive traffic. The same legal limits apply
> as in the CLI (see [Limitations and legal notes](#limitations-and-legal-notes)):
> scan only what you are authorised to test. The MCP server does **not** open any
> port or listen on the network (unlike the web interface): it only speaks over
> stdio with the client that starts it, so the `WEB_CRYPTO_CHECKER_WEB_*`
> variables do **not** apply to it.

---

## Standards conformance (NIST, FIPS, ENS, PCI DSS, CIS…)

A standard is not code of this tool: it is a document someone else maintains and
revises on their own calendar. That is why each standard lives in **its own
directory** under
[`web_crypto_checker/data/profiles/`](../../web_crypto_checker/data/profiles/README.md),
**one file per edition**, and is **evaluated**, not compiled. When the scan does
not see enough to judge, the result is **not assessed**, never *pass*: a check
that could not run was not passed, it was skipped. The same when a rule depends on
something the scan **could not measure** (an incomplete scan: `unmeasured`): cut
signatures leave the signature rules unassessed, groups the group and strength
rules, the certificate the certificate rules, the active probes the vulnerability
rules, the HTTP layer the HSTS one. The profile comes out "not assessed" with every
reason marked "not verified: …" ("not verified: a rule of this profile depends on …,
which the scan could not measure"),
in every format and on the web, and counts as not met for `--require-profile` and
the required standards. A measured violation is still `fail`.

**Without `--profile` no standard is evaluated**, and the report says so in one
line where the conformance section would go ("standards conformance: not
assessed. Use `--profile <id>` … or `--profile all.`"): a standard nobody asked
for is neither passed nor failed, it is left not assessed.

Profiles are selected with `--profile <id>` (the edition **in force**) or with
`--profile <id>@<edition>` to pin a specific edition (repeatable), and listed with
`--list-profiles`. `--profile all` evaluates **every** shipped standard, each in
its edition in force and only once even if it is also named separately. The
**14 built-in profiles**:

| `--profile` | Standard | Authority |
|---|---|---|
| `mozilla-modern` | Mozilla TLS — Modern | Mozilla |
| `mozilla-intermediate` | Mozilla TLS — Intermediate | Mozilla |
| `nist-sp-800-52r2` | NIST SP 800-52 Rev. 2 | NIST (USA) |
| `nist-sp-800-131a` | NIST SP 800-131A Rev. 2 | NIST (USA) |
| `fips-140-3` | FIPS 140-3 | NIST (USA) |
| `pci-dss-4` | PCI DSS v4.0.1 | PCI SSC |
| `ens` | ENS (Esquema Nacional de Seguridad) | CCN (Spain) |
| `cnsa-1.0` | CNSA 1.0 | NSA (USA) |
| `bsi-tr-02102-2` | BSI TR-02102-2 | BSI (Germany) |
| `anssi` | ANSSI-PG-083 | ANSSI (France) |
| `iso-27002-8-24` | ISO/IEC 27002 8.24 | ISO/IEC |
| `cis-nginx` | CIS NGINX Benchmark | CIS |
| `cis-apache-2.4` | CIS Apache HTTP Server 2.4 Benchmark | CIS |
| `cis-iis-10` | CIS Microsoft IIS 10 Benchmark | CIS |

**Every rule refers back to an exact section or table of a real document**, cited
in the profile's `reference` and `notes` fields. The source documents are cited
(URL, date and SHA-256) in [`docs/estandares/`](../estandares/README.md); not all
of them may be redistributed (PCI DSS and ISO/IEC are paid; NIST is public domain;
CIS is CC BY-NC-SA), so they are **cited** and obtained from their publisher, not
included. To understand what each profile measures and how to write your own, see
[`docs/politica-normativas.md`](politica-normativas.md) and the
[`data/` README](../../web_crypto_checker/data/README.md).

```bash
# Evaluate against two profiles
./web-crypto-checker example.com --profile mozilla-intermediate --profile pci-dss-4

# Evaluate against every shipped standard
./web-crypto-checker example.com --profile all

# See the available profiles
./web-crypto-checker --list-profiles
```

When they are evaluated, the report puts **the failing ones first** (with the
offending item and the reason for each violation), then the ones that could not
be assessed (with why), and closes with the conforming ones on **a single
line**. In HTML, a table of more than six standards folds behind a totals
line.

---

## Asking about an identifier (`--explain`)

Everything this tool teaches already travels inside it: the policy with its
categories and its notes, the vulnerability catalogue, the conformance profiles
and the verbatim quote behind every encoded rule. `--explain` makes it
**askable**:

```bash
./web-crypto-checker --explain TLS_RSA_WITH_3DES_EDE_CBC_SHA
```

It answers four questions in a row, in the report's language:

| Section | What it answers |
|---|---|
| **What it is** | The name and the class: cipher suite, cipher-suite shape, protocol version, key-exchange group, signature algorithm, finding, vulnerability or conformance profile. |
| **How it is judged, and why** | The category the policy gives it, what that scores, and the note the policy carries about it -- the same one the report shows with `--notes`. |
| **Who says so** | Which of the shipped standards permit it, require it or forbid it, each with its author and its edition. When none rules on it, it says so. |
| **What they say** | The document's own words, **quoted and attributed** to their exact passage. |

An identifier is resolved against **every** catalogue, not the first one that
matches. `--explain rc4` explains both things the tool calls that: the
cipher-suite shape the policy scores insecure, and the `RC4` vulnerability it
detects. Picking one of the two would be answering a question nobody asked.

```bash
# Repeatable: several questions in one go
./web-crypto-checker --explain ssl3 --explain SWEET32 --explain pci-dss-4

# In Spanish, with a custom policy, as an HTML page
./web-crypto-checker --explain x25519 --lang es --config policy.json --format html
```

It opens no socket and scans nothing, and -- like `--list-profiles` -- it needs
no targets. It renders as `console`, `text`, `html` and `json`; the remaining
`--format` names describe a scan, and an explanation is not one, so they are
refused rather than approximated. An unknown identifier exits **2**, says it does
not know it, and points at `--show-policy`, `--list-vulnerabilities` and
`--list-profiles`, which list what it does know.

Two notes on where each part comes from:

- The **finding catalogue** is read from the message catalogue, which is where
  each finding's prose lives. A description written about one measurement
  ("offers N insecure suites") is not printed without that measurement: it stays
  silent rather than show the template.
- The **quote** is read from `data/citations.json`, a data file that travels with
  the package, so an installed copy keeps the section. Its source is
  `docs/estandares/CITATION_MAP.md`, development documentation that is not
  distributed -- it reproduces the standards at length and not all of them are
  ours to redistribute -- so the data is **generated** from the map with `python3
  tools/citations.py --update`, and the suite regenerates and compares, which is
  what makes a map edited without regenerating visible. Were the data missing,
  the explanation would keep the other three sections and invent no citation.

---

## Detection plugins

A policy rule *matches* (a name, a tag, a version). What it cannot do is
**compute**. That is what plugins are for: a file dropped in a plugin directory
and it just runs. Two guarantees, and they are tested:

- **A plugin cannot change the grade.** It receives a `ServerView` of what was
  *observed* — never the score, the grade or the verdict — and its result is added
  to the report *after* the score is computed.
- **A plugin cannot bring the scan down.** Whatever it raises is caught and
  reported as a finding that names it.

Loading code is loading code, so plugin directories are **explicit** (never the
working directory) and one that others can write to is rejected. Three ship: the
**client simulation** (which known clients would complete the handshake), the
**certificate lifetime ceiling** (the CA/Browser Forum maximum on its issue
date: 398 days from September 2020, 200 from March 2026) and the **issuer
authorisation by
CAA** (a conservative heuristic).

```bash
./web-crypto-checker example.com --plugin-dir ./my-plugins
./web-crypto-checker --list-plugins
```

How to write one, with the full contract, in [`docs/plugins.md`](plugins.md).

---

## Exactly what it checks

**On the wire, without authenticating:**

- **Versions**: SSL 2.0 (with its own message format), SSL 3.0 and TLS 1.0–1.3,
  each marked offered or not.
- **Cipher suites** (the main list and, in a second pass in batches of 100, the
  rest of the IANA registry: anonymous, NULL, static DH/ECDH, Camellia, ARIA,
  SEED, CCM, IDEA…), **key-exchange groups** (in the server's preference order,
  via `HelloRetryRequest`; also P-224 and P-192, X448 and the RFC 7919 ones) and
  **signature schemes** (the TLS 1.3 ones one by one; in TLS 1.2, the one the
  server picks from a current client's list), with their classification by the
  policy.
- **Post-quantum readiness** (hybrids such as X25519MLKEM768; without TLS 1.3 it
  is "not ready") and TLS 1.3 **0-RTT / early data**.
- **Certificate**: chain and name match, key type and strength, internal
  signature verified (RSA PKCS#1 v1.5 and PSS, ECDSA, Ed25519, Ed448, in-house),
  **trust up to a system root** (`--ca-bundle` for another bundle: one that does not
  exist, cannot be read or holds no certificate is a usage error, code 2; `--no-trust`
  to turn it off; with no system store the trust is not measured and the scan is
  incomplete) with the path built by name and signature in any order,
  `NameConstraints`, `pathLenConstraint`, the intermediates' EKU and the whole
  path's validity, the name **by the SAN only** (no fallback to the CN; an IP
  against the `iPAddress` entries), the full `KeyUsage`, the key and signature of
  **every certificate in the path** and of the alternate, **hygiene** (no SAN,
  validity above the maximum on its issue date, chain out of order or with the
  anchor), **transparency (CT)** with SCT signature verification, and what the
  certificate **announces** about revocation (OCSP/CRL/must-staple) and whether
  the server **staples** OCSP (authenticated; the staple is accepted even when it
  names the certificate with SHA-256/384/512). The **ROCA fingerprint**
  (CVE-2017-15361) and the **alternative certificate** (RSA hidden behind an
  ECDSA) too.
- **HTTP layer**: HSTS (with `max-age`, `preload`, `includeSubDomains`), CSP
  **parsed** (inline/eval/broad origins), `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, cookie flags, port 80 to HTTPS redirect,
  **mixed content** (active/passive), **Subresource Integrity** and **CORS**
  (reflection with credentials). The request accepts compression
  (`Accept-Encoding: gzip, deflate`) and the body is decoded before the
  mixed-content and SRI scans; one that cannot be decoded (`br`) leaves those two
  checks as not measured.
- **Over DNS** (with an in-house client and iterative *resolver*): **CAA** (RFC
  8659) and **DANE/TLSA** (RFC 6698), both **validated by DNSSEC** up to the IANA
  root — including **authenticated absence** (NSEC/NSEC3) — and the
  **HTTPS/SVCB** record (RFC 9460, with ALPN and ECH).
- **Application protocols**: **HTTP/2** (SETTINGS), **HTTP/3** over QUIC (with an
  in-house engine: cipher, group and transport parameters), **secure WebSocket
  (wss)**, **SSE**, **gRPC** (with an in-house HPACK codec) and **mTLS** (if the
  client certificate is *requested* or *required*).

**Data-driven known vulnerabilities**: POODLE, Sweet32, RC4, FREAK/Logjam,
NULL/anonymous/DES ciphers, BEAST (a CBC suite in SSL 3.0 or TLS 1.0), the
static-RSA surface of ROBOT/Bleichenbacher, **DROWN** (SSL 2.0 with export-cipher
detection), **BREACH** (the page comes back compressed over TLS and echoes a
marker sent in the query string; without the reflection, only
`HTTP-COMPRESSION`), **Raccoon** (static DH suites, or two DHE handshakes with the
same server public value) and the vendor's own advisories read from the version
in the `Server` header: every one on nginx.org, those on the Apache httpd 2.2 and
2.4 security pages and the OpenSSL ones affecting the 1.0.1, 1.1.1 and 3.5
branches, about 510 vulnerabilities in total (undetermined when the header names
a distribution or hides the version; none of them moves the grade). An undetermined
advisory does not count as a known vulnerability in the summary ("with a known
vulnerability", "Most widespread vulnerabilities", `summary.vulnerable`,
`…_scan_vulnerable`): it is counted apart, as "with an advisory that could not be
determined" (`summary.undetermined`, `…_scan_vulnerability_undetermined`), and a
client-only advisory counts in neither.
`--list-vulnerabilities` also says what is not checked: padding oracles that only
show in response timing, whether a compressed page also carries a secret, and
advisories for software other than nginx, Apache httpd and OpenSSL.

**With `--active`** (and an authorisation notice), before the grade is computed:
Heartbleed (CVE-2014-0160) and CCS injection (CVE-2014-0224) in each version
≤ TLS 1.2 with the suites the server accepted, the **active ROBOT oracle** with
every enumerated `TLS_RSA_*` suite and also the shortened flow, the **real
revocation query** (OCSP/CRL), **client-initiated renegotiation**, and passively
(also on TLS 1.0/1.1 servers) RFC 5746,
extended master secret, Encrypt-then-MAC, anti-downgrade (TLS_FALLBACK_SCSV and
the TLS 1.3 sentinel), server cipher preference, Diffie-Hellman parameters
(Logjam) and their reuse across connections (Raccoon), GREASE tolerance, TLS
compression (CRIME) and session resumption.

---

## What could not be measured: incomplete scans

A server that limits connections (`limit_conn`, fail2ban, a WAF or a load balancer
with a per-IP cap) cuts the probes off half-way. A reset, a timeout or a server
that stops answering **never counts as "not offered"**: otherwise the server would
come out better than it is (TLS 1.0 or an insecure suite hidden behind the limit).

- Every probe that fails on the network is **retried** twice (after 0.25 s and
  1 s). If it keeps failing, the server is asked something it already answered (the
  hello it accepted earlier): if it answers, the failure was its answer (it closes
  the connection on what it does not like); if not, what that probe measures is
  **not measured**.
- A result with something not measured carries `incomplete: true`, the list of what
  is missing in `unmeasured` (stable ids: `protocol:tls1_0`, `ciphers:tls1_2`,
  `certificate`, `http`, `feature:secure_renegotiation`, `groups`…) and the
  **`SCAN-INCOMPLETE`** finding (high), which says what could not be measured. Its
  verdict cannot be `secure` or `acceptable` (it becomes `unknown`, or the worst of
  what was measured) and the run exits with **code 3** unless a gate gives 1.
- **Every probe goes through that measurement**, the active ones too (`--active`:
  Heartbleed, CCS injection, ROBOT and renegotiation), and the TLS 1.2 signatures and
  curves. They run while the address is still open, under its deadline and its
  cancellation. An active probe the network cuts is not measured
  (`active:heartbleed`, `active:ccs_injection`, `active:robot`,
  `active:renegotiation`), never "not vulnerable". The renegotiation probe speaks the
  version and suites the server accepted; when it cannot complete a first handshake
  with a server that showed its certificate, it is not measured either, with the reason. A test (`tests/test_scanner_measure.py`)
  reads the scanner and fails if a probe runs outside that measurement.
- **An HTTP layer without a reply is not measured** (`http`) on a server that already
  showed its certificate, TLS 1.3 or 1.2 alike: a handshake the client cannot complete, a refusal (a client
  certificate the server requires) or a close without an answer, a `close_notify`
  before the first byte included. Without headers there are no missing-header
  findings, and no grade better than the real one either. The TLS 1.0-1.2 client offers
  what a browser offers (ECDHE over X25519, P-256, P-384, P-521 and X448; DHE; RSA;
  AES-GCM, ChaCha20-Poly1305 and AES-CBC) and follows what the server chose; the
  TLS 1.3 one asks for P-521 or X448 after a HelloRetryRequest. Only a reply that is
  not HTTP is the server's answer.
- When fetching the intermediate from the AIA URL or asking for the revocation
  (OCSP, CRL) fails, say for a URL with an impossible name, a server that does not
  answer or an AIA that is down, only that is not measured (`aia`, `revocation`), and
  that is said: the certificate the server presented is judged as it is. For the
  revocation that is when neither OCSP nor the CRL gave an answer; an answer that is
  of no use (not authentic, stale) is `CERT-REVOCATION-UNKNOWN`.
- **The AIA, OCSP and CRL URLs are validated before use**: the scanned server chooses
  them, so only `http://` with a host name or IP literal and a port 1-65535 is
  accepted, with no user information and no control character, space or non-ASCII
  byte anywhere; the path is percent-encoded, never copied as written. A refused URL
  is not requested (not one byte goes out) and counts as not measured ("the URL is not
  usable"). A hostile certificate therefore cannot put a line break in the request and
  make the scanner send another request, headers or arbitrary bytes to another
  service.
- A server that answers TLS hellos in **another protocol** (cleartext HTTP, an SSH
  banner or an SMTP one without STARTTLS, bytes of no protocol) or only in SSL 2.0 is
  not an incomplete scan: that answer is its "no", and what TLS did not measure does
  not count as lost.
- **Limits against hostile servers**: every connection may wait for the server at
  most four times the `--timeout` in all and read at most 1 MiB; every address, 40
  times the `--timeout` (at least 120 s). What counts is the **waiting for the
  server** (connecting, sending, reading, the DNS queries), not the clock: the tool's
  own work (parsing, its Python cryptography, waiting for a CPU on a loaded machine
  or with many targets at once) does not spend it, so a healthy server is scanned to
  the end however slow the machine, and one that drips or never finishes is cut off
  on time; a ServerHello may not take more than 64
  records or 64 KiB, a handshake flight more than 256 KiB, a certificate more than
  64 KiB or a chain more than 16 certificates; ASN.1 is parsed at most 32 levels
  deep; an RSA signature is only verified with moduli of up to 16384 bits and
  exponents of up to 64; HPACK integers take 32 bits at most and HTTP/2 frames above
  16384 bytes are not read. A certificate the server presents and that cannot be read
  (malformed or above those limits) is **`CERT-UNPARSEABLE`**: an invalid certificate
  (F cap and insecure), never a missing certificate that does not count. An error
  parsing what the server sends costs only that probe's measurement, never the whole
  result.
- **DNS deadlines**: DNS queries wait on the address's account (the DANE ones run
  inside it) and the domain ones (CAA, HTTPS/SVCB) on one of their own, 10 times the
  `--timeout` and at least 30 s. An iterative resolution spends at most 12 query
  timeouts in all, referrals and glueless nameserver lookups included, and a server
  that let a whole timeout pass without answering (a root unreachable from here) is
  asked last for five minutes.
- **DNS**: an answer only counts if it echoes the query's ID and question (RFC
  5452); a truncated one is asked again over TCP; a name DNS cannot carry (an empty
  label or one over 63 octets) is an error of the target, and internationalised
  names are queried in their IDNA form.
- **Cleaned output**: the console, text, `-v`, `--compare`, `--history-report`, the
  inventory and the CSVs never write what the server sent as it came: control
  characters (C0, C1, DEL and the bidirectional ones) are shown as `\x1b` or
  `\u202e`, a line break inside a field is a space, the Markdown inventory escapes
  markup and HTML, and a CSV cell that starts with `=`, `+`, `-` or `@` gets a `'`
  in front so a spreadsheet does not run it. JSON, SARIF, OpenMetrics and HTML keep
  the evidence as it came, escaped by their own format.

---

## Exit codes and CI integration

| Code | Meaning |
|---|---|
| `0` | Every target was scanned and no gate tripped |
| `1` | A gate tripped: a finding **or a vulnerability** (the active probes' included) that meets the `--fail-on` threshold; an **insecure** endpoint with `--fail-on-insecure`; with `--require-profile`, a demanded standard some endpoint fails or leaves `not assessed` — also when some target could not be scanned: what nobody looked at is not met —; or a **regression** with `--compare --fail-on-regression` (a **new** endpoint that is insecure too) |
| `2` | Usage or input error: invalid format or profile; no target to scan at all, or no valid one; a `-t` that is not a finite number above 0 and of 3600 at most, a `-c` outside 1–1000, a `-r` outside 0–10 or an `--expiry-window` outside 0–36500; several formats without `-o`; an identifier `--explain` does not know, or a format it cannot render; `--wizard` with no terminal; `--reanalyse` together with targets, `--file` or the history, or given a report this build cannot read; a policy, baseline or history that cannot be read; a report or history that cannot be written |
| `3` | Some target could not be scanned (unreachable, a name that does not resolve, error, or an **invalid target** beside a valid one: every format shows it as not scanned, with the reason) or was scanned only in part (incomplete scan, `SCAN-INCOMPLETE`), and no gate tripped |
| `130` | Interrupted (Ctrl+C): one line, `interrupted`, and no report |

When a gate trips and some targets were unreachable as well, `1` wins: it is the
code that asks for action. An unreachable target **never** exits `0`. It is the
same scheme as the sibling tools', and `--help` sums it up at the end.

```yaml
# .gitlab-ci.yml — audit your fleet from CI
web-audit:
  image: python:3.12-slim
  script:
    - pip install .
    - web-crypto-checker -f inventory.txt --format json,html -o report
  artifacts:
    when: always
    paths: [report.json, report.html]
```

To detect regressions against a saved baseline, combine
`--compare previous-report.json --fail-on-regression`: the run exits with code
`1` if any endpoint got worse or a new one is insecure. The baseline is read **before**
the new report is written, so `-o today --format json --compare today.json` compares
with the previous scan, not with itself. The history (`--history`, JSON Lines) is not a
baseline: given to `--compare` it is refused (code `2`). An endpoint the baseline did not
reach or did not measure in full is "not comparable": what it did not measure does not
show as "new".

---

## Options reference

`--help` (and `--help --lang es`) gives this same reference, grouped the same
way, with examples, the target formats and the exit codes at the end. With no
argument at all, the tool prints the help and exits `0`.

```
  TARGET...                 host, host:port, https://host/path, IP, [IPv6]:port
  -w, --wizard              build the command by answering questions, then run it
  --lang LANG               language of the wizard, the help and the reports (en, es; es_ES
                            and es-ES are accepted; an unknown one warns and uses English)
  --version                 show the version and exit

target sources
  -f, --file FILE           read targets from a file ('-' for stdin); repeatable
  -p, --port PORTS          port, or comma list, for hosts that do not carry one
  --sni NAME                server name to send instead of the host (useful for an IP)
  --reanalyse FILE          judge a saved JSON report again with today's policy, without
                            scanning anything (repeatable)

scanning
  -t, --timeout SECONDS     maximum time per connection (default 6)
  -c, --concurrency N       targets in parallel (default 1)
  -r, --retries N           retries per target when a scan fails (default 1)
  -4, --ipv4                resolve target names to IPv4 addresses only
  -6, --ipv6                resolve target names to IPv6 addresses only
  --dns-server ADDR         DNS server (address or name, :port optional) for every lookup: targets, CAA, DANE, HTTPS, AIA, OCSP and CRL (repeatable)
  --active                  active probes (offensive traffic; only with authorisation)
  --ca-bundle FILE          PEM of trusted roots (default: the system store)
  --no-trust                do not validate the chain against any store

scoring policy
  --config FILE             grade with this policy instead of the one the search order finds
                            (WEB_CRYPTO_CHECKER_CONFIG, ./web-crypto-checker.json, ~/.config/…,
                            /etc/…, the bundled one)
  --export-policy FILE      write a copy of the policy to FILE and exit: the one a scan would use
                            (--config's, or the first of the search order that exists)
  --show-policy             show the active policy, the file it came from and the search order
  --plugin-dir DIR          load detection plugins from a directory (repeatable)
  --list-plugins            list the plugins that would load and exit
  --list-vulnerabilities    list every vulnerability that can be reported (the policy's rules and
                            the active probes), with what detects it, and exit
  --list-profiles           list the profiles (authority, kind, editions, reference) and exit
  --explain ID              explain an identifier -- an algorithm, a finding, a
                            vulnerability or a profile -- and exit; repeatable

output
  --format FMT              console, csv, html, inventory, inventory-csv, json, openmetrics, sarif,
                            text (txt = text); repeatable and comma-separated; several need -o
  -o, --output PATH         base name of the files (each format adds its extension; directories
                            are created); '-' = standard output; console always goes to the screen
  --color {auto,always,never}  colourise terminal output (default auto)
  --no-color                shorthand for --color never
  -s, --summary-only        print only the summary, without the per-target detail
  --notes                   include the policy's notes (protocols, suites, groups, signatures,
                            certificate) in console and text
  --no-config-suggestions   leave the suggested configuration block and the fleet remediation plan out of console and HTML (text always has them)
  --expiry-window DAYS      how many days ahead the expiry calendar looks (default 90);
                            the section is drawn whatever it says
  -q, --quiet               silence the progress and the "Wrote …" notices
  -v, --verbose             report each endpoint and its grade when the scan finishes

exit behaviour
  --history FILE            append this scan to a history file (JSON Lines); prints nothing
  --history-report          with --history, print each endpoint's grade over time and how the
                            estate moved
  --compare FILE            compare with a previous JSON report and show what changed
  --fail-on-regression      exit with code 1 if any endpoint got worse or a new one is insecure
  --profile ID              evaluate each endpoint against a profile: id, id@edition or 'all';
                            repeatable and comma-separated
  --require-profile ID      exit with code 1 unless every endpoint conforms to the profile
                            (id, id@edition or 'all'; repeatable and comma-separated)
  --fail-on SEVERITY        exit with code 1 on a finding or a vulnerability of that severity
                            or worse (never, critical, high, medium, low, info)
  --fail-on-insecure        exit with code 1 if any endpoint is judged insecure
```

---

## Cookbook: one example per option

Everything that follows is copyable as-is. It is ordered by what you want to
achieve, not by the order of `--help`.

### The easiest way: the wizard

```bash
# Interactive mode                                   # -w, --wizard
./web-crypto-checker --wizard
./web-crypto-checker -w

# In Spanish (the wizard, the help and the reports)  # --lang
./web-crypto-checker --wizard --lang es
./web-crypto-checker example.com --lang en           # force English
```

### Choosing who to scan

```bash
# One server on 443
./web-crypto-checker example.com

# Explicit port, or a list of ports for hosts with no port         # -p, --port
./web-crypto-checker example.com:8443
./web-crypto-checker example.com -p 443,8443

# A URL with a path
./web-crypto-checker https://example.com/login

# IPv6 (in brackets if it carries a port), and a forced SNI         # --sni
./web-crypto-checker '[2001:db8::1]:443'
./web-crypto-checker 192.0.2.10 --sni example.com

# Several targets at once
./web-crypto-checker web01 web02 api.example.com

# From an inventory file (or from stdin)                            # -f, --file
./web-crypto-checker -f inventory.txt
awk '$1=="server_name"{print $2}' /etc/nginx/sites-enabled/*.conf | ./web-crypto-checker -f -
```

### Tuning the scan

```bash
# More time per connection and more parallelism      # -t, -c
./web-crypto-checker -f inventory.txt -t 15 -c 8

# Active probes (only against authorised servers)     # --active
./web-crypto-checker example.com --active
```

### Certificate trust

```bash
# Your own roots instead of the system store          # --ca-bundle
./web-crypto-checker example.com --ca-bundle ./roots.pem

# Do not validate the chain against any store          # --no-trust
./web-crypto-checker example.com --no-trust
```

### Conformance and plugins

```bash
# Evaluate against specific standards                  # --profile
./web-crypto-checker example.com --profile mozilla-modern --profile pci-dss-4
./web-crypto-checker example.com --profile mozilla-modern,pci-dss-4   # the same, with commas
./web-crypto-checker example.com --profile all         # every shipped standard
./web-crypto-checker --list-profiles                   # --list-profiles

# Inspect the policy before scanning                    # --list-vulnerabilities, --show-policy
./web-crypto-checker --list-vulnerabilities
./web-crypto-checker --show-policy

# Ask about any identifier the tool can name           # --explain
./web-crypto-checker --explain TLS_RSA_WITH_3DES_EDE_CBC_SHA
./web-crypto-checker --explain rc4 --explain ssl3 --explain pci-dss-4

# Load your own detection plugins                      # --plugin-dir
./web-crypto-checker example.com --plugin-dir ./my-plugins
./web-crypto-checker --list-plugins                    # --list-plugins
```

### Reports

```bash
# Several formats in one pass (base + extension)      # --format, -o
./web-crypto-checker -f inventory.txt --format json,html -o audit
./web-crypto-checker -f inventory.txt --format json --format html -o reports/audit
./web-crypto-checker example.com --format json -o -   # the JSON on standard output

# The report on screen and the JSON in a file, at once
./web-crypto-checker example.com --format console,json -o audit

# Compare with a baseline and fail if it gets worse    # --compare, --fail-on-regression
./web-crypto-checker -f inventory.txt --format json -o today.json
./web-crypto-checker -f inventory.txt --compare today.json --fail-on-regression

# Judge saved reports again with today's policy       # --reanalyse
./web-crypto-checker --reanalyse march-audit.json --format html -o today

# And set it against the verdict recorded back then
./web-crypto-checker --reanalyse march.json --compare march.json

# Historical series of grades per endpoint (prints nothing)  # --history
./web-crypto-checker -f inventory.txt --history history.jsonl

# How the estate moved across the recorded scans       # --history-report
./web-crypto-checker -f inventory.txt --history history.jsonl --history-report
```

### CI gates: severity and conformance

```bash
# Fail (code 1) on a finding or a vulnerability of this severity or worse   # --fail-on
./web-crypto-checker example.com --fail-on high
./web-crypto-checker example.com --active --fail-on critical   # Heartbleed, ROBOT… too

# Fail if any endpoint is judged insecure                      # --fail-on-insecure
./web-crypto-checker -f inventory.txt --fail-on-insecure

# Require every endpoint to conform to a profile               # --require-profile
./web-crypto-checker example.com --require-profile mozilla-modern
./web-crypto-checker example.com --require-profile mozilla-modern,pci-dss-4
```

### Resolution and retries

```bash
# Retry each target that fails                          # --retries
./web-crypto-checker example.com --retries 2
./web-crypto-checker example.com -r 2

# Query CAA/DANE on a specific DNS server (repeatable)  # --dns-server
./web-crypto-checker example.com --dns-server 9.9.9.9

# Resolve to a single address family                    # --ipv4 / --ipv6
./web-crypto-checker example.com --ipv4
./web-crypto-checker example.com -4
./web-crypto-checker example.com --ipv6
./web-crypto-checker example.com -6
```

With `--dns-server`, **all** the scan's DNS goes to that server: CAA, DANE and the
HTTPS record; the DNSSEC records (whose signatures are still verified here against the
root key, without walking the Internet's root servers first); the target addresses it
dials (A and AAAA queries, not the system resolver); and the host names of the
certificate's AIA, OCSP and CRL URLs.

### Shaping the output

```bash
# Silence or expand the progress                        # --quiet / --verbose
./web-crypto-checker -f inventory.txt --quiet
./web-crypto-checker -f inventory.txt -q
./web-crypto-checker -f inventory.txt --verbose
./web-crypto-checker -f inventory.txt -v

# Explicit terminal colour                               # --color / --no-color
./web-crypto-checker example.com --color always
./web-crypto-checker example.com --no-color

# Only the summary, or with the per-algorithm notes      # --summary-only / --notes
./web-crypto-checker -f inventory.txt --summary-only
./web-crypto-checker -f inventory.txt -s
./web-crypto-checker example.com --notes

# Without the suggested configuration block               # --no-config-suggestions
./web-crypto-checker example.com --no-config-suggestions

# The expiry calendar, a quarter ahead or a month        # --expiry-window
./web-crypto-checker -f inventory.txt --expiry-window 30
```

### Policy

```bash
# Export the policy to a file to edit it                 # --export-policy
./web-crypto-checker --export-policy policy.json

# Grade with a custom policy instead of the bundled one  # --config
./web-crypto-checker example.com --config policy.json

# Or leave it where the tool looks, without --config on every command
WEB_CRYPTO_CHECKER_CONFIG=policy.json ./web-crypto-checker example.com
```

### Information

```bash
./web-crypto-checker --version                         # --version
./web-crypto-checker                                   # no arguments: the help, exit 0
```

---

## Limitations and legal notes

**Authorisation.** Scanning a server that is not yours can be illegal without
permission, and `--active` sends manipulated and potentially disruptive traffic
(Heartbleed, CCS injection, the ROBOT oracle…). Use `--active` **only** against
servers you are authorised to test. The tool reminds you when you launch it.

**What it does NOT do, on purpose and for a reason.** The hard rule is *never
emit a security signal without validating it*: when a check cannot be validated
or would not change any verdict, it is documented instead of faked.

- **Active *special DROWN* oracle** (CVE-2016-0703): there is no reproducible
  vulnerable server to validate it against, and supporting SSL 2.0 is already
  catastrophic on its own (it is detected and scored **F**).
- **CONTINUATION flood** (CVE-2024-27316) and **Rapid Reset** (CVE-2023-44487) of
  HTTP/2: the only reliable detection is to trigger the denial-of-service attack
  itself; a bounded heuristic false-positives on modern servers, so no verdict is
  emitted.
- **Key reuse in DROWN across hosts**: it requires querying an external service
  and scanning other hosts, incompatible with the zero-dependency, single-target
  design. The local precondition is detected (SSL 2.0 + export ciphers); the
  cross-host correlation is left out.

**Personal data.** A saved report contains details of the scanned server
(certificate fingerprints, headers). Treat it accordingly; the repository's
`.gitignore` keeps a report from being versioned by accident.

---

## License

MIT. See [`LICENSE`](../../LICENSE). The changelog is in
[`CHANGELOG.md`](../../CHANGELOG.md).

---

## Extension guides included

The categorized index of the extension manuals is
[`extender.md`](extender.md); these are its guides, installed beside this manual,
each in both languages (its Spanish version has the same file name):

- [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md)
- [`politicas.md`](politicas.md)
- [`politica-algoritmos.md`](politica-algoritmos.md)
- [`politica-vulnerabilidades.md`](politica-vulnerabilidades.md)
- [`politica-configuracion.md`](politica-configuracion.md)
- [`politica-puntuacion.md`](politica-puntuacion.md)
- [`politica-normativas.md`](politica-normativas.md)
- [`auditoria-integridad.md`](auditoria-integridad.md)
- [`plugins.md`](plugins.md)
- [`plugin-check.md`](plugin-check.md)
- [`plugin-fleet.md`](plugin-fleet.md)
- [`plugin-vulnerability.md`](plugin-vulnerability.md)
- [`uso-avanzado.md`](uso-avanzado.md)
- [`desarrollo.md`](desarrollo.md)
