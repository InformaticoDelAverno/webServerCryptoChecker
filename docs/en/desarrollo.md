# Development manual

Back to the [manual](README.md) · related: [advanced usage](uso-avanzado.md) ·
[plugins](plugins.md) · [conformance profiles](politica-normativas.md) ·
[Español](../es/desarrollo.md).

> The repository map and the user guides are in the [README](README.md); each
> directory also has its own `README.md`.

## Structure

```
web_crypto_checker/
├── cli.py             Command line and exit codes
├── wizard.py          The interactive wizard (--wizard)
├── targets.py         Target parsing (host:port, IPv6, URL, files)
├── scanner.py         Orchestration: resolve, enumerate, assemble the report
├── assessment.py      Grade (A+…F), verdict and findings
├── strength.py        Effective security strength in bits (NIST SP 800-57)
├── policy.py          Loading and querying the editable policy
├── vulnerabilities.py Engine of the declarative vulnerability rules
├── compliance.py      Evaluation against the standards in data/profiles/
├── compare.py         Compare against an earlier report (--compare)
├── history.py         Grade history series (--history)
├── dns.py             DNS client: CAA, DANE/TLSA, HTTPS/SVCB
├── dnssec.py          DNSSEC validation up to the IANA root
├── resolver.py        Own iterative DNS resolver (root hints)
├── http_layer.py      The HTTP layer: HSTS, CSP, cookies, redirect
├── mixed_content.py   Active/passive mixed content
├── subresource_integrity.py   Missing Subresource Integrity
├── webclient.py       Cleartext HTTP/1.1 client (OCSP and CRL share it)
├── models.py          Shared dataclasses and JSON serialization with redaction
├── i18n.py / messages.py   The translator and the bilingual catalogue
├── tls/               The by-hand TLS engine (codec, probe, enumeration, active probes)
├── quic/              The by-hand QUIC / HTTP-3 engine (RFC 9000/9001)
├── pki/               Certificates, chain, ROCA, CT, OCSP, CRL
├── crypto/            Own primitives (AES, GCM, ChaCha, ECDSA, Ed25519, RSA, X25519, DER…)
├── application/       Application protocols: HTTP/2, HPACK, gRPC, wss, SSE, mTLS
├── reporting/         One renderer per format (eight)
├── plugins/           Checks that need code (not a rule)
├── web/               The web interface (http.server, no dependencies)
├── mcp/               The MCP interface (JSON-RPC over stdio, no dependencies)
└── data/
    ├── algorithms.json  The default policy (algorithms, rules, thresholds)
    ├── profiles/        The standards, one directory each, one file per edition
    ├── ct_logs.json     The known Certificate Transparency logs
    └── i18n/            The translatable overlay of the policy
```

Data flow:

```
targets.py  ->  scanner.py  ->  tls/ · quic/ · pki/ · dns/ · application/   (network)
                     |
                     v
     assessment.py + strength.py + vulnerabilities.py + compliance.py       (judgement)
                     |            (+ policy.py, data/algorithms.json)
                     v
                 models.py                                            (TargetResult)
                     |
                     v
                reporting/*                                            (presentation)
```

Design rules worth respecting:

- **Zero runtime dependencies.** Only the Python 3.9+ standard library. The TLS
  records, the QUIC engine, the DNS client and all the cryptography needed to
  enumerate what a server offers are in the package itself — not taken from OpenSSL —
  so the same probe reaches an old server a modern OpenSSL would refuse to speak to.
- **Data, not code.** The algorithms, the vulnerabilities, the scoring, the caps and
  the standards live in editable JSON. If you are writing an algorithm's name inside a
  `.py`, it probably belongs in `algorithms.json`. What has to be **computed** — and
  only that — is a plugin.
- **Renderers do not judge.** They receive an already-analyzed `TargetResult` and
  only present it. All the grade-and-verdict logic lives in `assessment.py`.
- **The errors of one target do not abort the scan.** `scan_target` captures its own
  exceptions and returns a result with `status=error`, with the reason, rather than
  bringing the run down. A hostile or broken endpoint does not take the rest of the
  fleet with it.

## Coverage: two gates that do not fall

**Two things are measured separately, and they answer different questions.**

| Measurement | How | What it answers | Figure |
|---|---|---|---|
| Combined (unit + lab) | `.coveragerc`, `fail_under = 100` | How much of the code *some* test runs | **100 %** |
| The lab e2e alone | `tools/e2e_floor.py` | How much runs **against real TLS servers** | **~98 %** (a per-module ratchet) |
| What the policy decides | `tools/policy_corpus.py` | Which **verdicts** `data/algorithms.json` produces over complete servers | One record per endpoint, which only changes on purpose |

### The first: 100 %, without a single exclusion

`.coveragerc` measures with `--branch` and requires
`fail_under = 100`: **100 % of statements and 100 % of branches**, with no
`exclude_also` and no `exclude_lines`. There is nothing in that file that tells
coverage to look the other way. An exclusion is a piece of code nobody has ever run,
wearing a note that says not to worry; there are none here, and that is the goal. A
change that stops exercising a path fails **at once**, not a year later; lowering the
threshold demands an explanation in the commit message.

`source` in `.coveragerc` includes **two** trees: the `web_crypto_checker` package
and `lab/` (the lab runner, `lab/audit.py`, which is code and
is tested with the network mocked in `tests/test_lab_audit.py`). Both at 100 %.

```bash
pip install coverage        # the only development dependency; the tool has none
python3 -m coverage run --branch --source=web_crypto_checker -m unittest discover -s tests -t .
python3 -m coverage report -m
```

The unit suite reaches that 100 % **on its own**, with no Docker and no network:
`tests/fake_tls_server.py` brings up a minimal, scriptable TLS server on `127.0.0.1`
— it reads a `ClientHello` and answers with whatever it is told: a `ServerHello`, an
alert, a certificate or garbage — to drive the probe through all of its branches
without a real TLS stack.

### The second: the e2e alone, a floor that does not fall

The combined figure blends the unit tests (against doubles and vectors) with the run
of the *tool instrumented inside the lab*, and `lab/coverage.sh` **merges** them with
`coverage combine` into one figure — `.coveragerc`'s `relative_files = True` is what
lets a run on the host and one inside the container (where the tree is at `/src`)
produce identical names and merge.

But a combined percentage does not protect against the lab quietly stopping
exercising a path: the unit tests would mask it and the 100 % would not move. So
there is a **second, independent gate** on the lab e2e **alone**
(`tools/e2e_floor.py` +
`tests/e2e-coverage-floor.json`). It is a
**per-module ratchet**: it records how many items (statements + branches) the e2e run
leaves **uncovered** today, and fails if any module exercises **less** than before.

```bash
( cd lab && docker compose up -d )   # the lab must be up
./lab/e2e-gate.sh                     # sweep, merge with coverage combine, enforce the floor
./lab/e2e-gate.sh --update            # re-baseline the floor (only for genuinely unit-only code)
```

The ratchet only **tightens** on its own (a run that covers more) or is **raised by
hand**, and raising it wants a reason in the commit, exactly like lowering
`fail_under`. Adding code no scan can reach (import surface, error branches that are
only simulated) legitimately raises a module's uncovered count; when that happens, it
is re-baselined with `--update` and the reason is stated.

**The e2e does not reach 100 %, and cannot.** There are branches **no real server
produces**: signature verification with Ed25519/RSA-PSS/ECDSA vectors, `CERT-ROCA`,
DANE/DNSSEC validated up to the IANA root (the root key cannot be forged), SCT
verification against known CT logs, the positive ROBOT oracle, the ASN.1/wire parse
error paths, and the ciphers this OpenSSL no longer ships (RC4, 3DES, export, SSLv2).
That is exactly what the unit tests cover; that is why the 100 % is the **combined**
one.

### The lab

`lab/` is a set of web servers with **known postures** in
Docker, to test end to end against real servers rather than doubles. It has two
halves:

- **Protocol servers** (`lab/docker-compose.yml`): a Caddy (TLS 1.2/1.3, HTTP/2,
  HTTP/3, wss and SSE), an nginx (TLS 1.2/1.3, no HTTP/3), a WebSocket echo backend
  and a `grpcbin` (gRPC over TLS). Scanned with SNI `localhost`.
- **Audit lab** (good vs bad): nginx serving each scenario on its own port — valid,
  expired, wrong host, self-signed, untrusted, SHA-1 signature, bad HTTP headers,
  cleartext HTTP — with certificates generated on the fly by its own lab CA.
  `lab/audit.py` scans each one and **checks the expected
  verdict and findings**, printing PASS/FAIL and exiting non-zero if anything is off.
  It is the best hunt for false positives and negatives.

`lab/e2e.sh` is the full sweep that feeds the second gate: it exercises the CLI for
**each report format** and **each profile**, `--compare`/`--history`/`-f`/`-p`, URLs,
`--active` probes, and stands up the infrastructure the network paths need — a DNS
leg with `bind9` for CAA/TLSA/HTTPS, pre-signed OCSP/CRL responses and AIA chain
completion, hostile and malformed endpoints for the error handling, a QUIC responder
built with the tool's own crypto, captured DNSSEC fixtures. The detail of each piece
is in the lab README.

The legs that run the tool inside the lab networks (DNS, DNSSEC, fake root) use the image
`lab/e2e-python/`: `python:3.12-slim` with `coverage==7.15.3` installed inside, so that it loads its
C tracer. Before the first scan the sweep checks that the host and the image both have that tracer
(`coverage debug sys` says "CTracer: available") and fails if not: the pure-Python one is five to
six times slower and once took the job past its three hours. In CI the sweep runs in seven parallel
parts (`coverage:lab`, matrix `PARTE`; `E2E_PARTE=K/N` and `E2E_CORTES` in `lab/e2e.sh`), each
uploads `cobertura/.coverage.barrido-K` and `coverage:lab-gates` requires all of them before it
measures.

The integration tests (`tests/test_lab.py`) are **skipped** if the lab is not up, so
the usual CI gate (no Docker) is unaffected.

#### The scenario catalogue

On top of that, `lab/catalogo.json` catalogues about a hundred **real scenarios**
(`lab/escenarios/`): servers (nginx, Apache httpd, Caddy, HAProxy, Traefik, Envoy,
Tomcat, Node, Go, Python, lighttpd), TLS libraries (OpenSSL 1.0.1f to 3.5, LibreSSL,
GnuTLS, wolfSSL, Mbed TLS, Botan, rustls), the Mozilla profiles, certificate, chain
and header variants, retired protocols and suites, and old versions with their real
`Server` header. Each scenario says why it exists and carries its **expected** result,
checked against the scan; `lab/CATALOGO.md` is generated from it
(`tools/lab_catalogo.py --escribir`) and explains why each grade comes out.
`tests/test_lab_catalogo.py` always ties catalogue, compose, CI and manual together,
and with the scenarios up scans each one and compares. Those marked `pendiente_motor`
carry the correct result the engine does not give yet and count as expected failures.
In CI each group is a job (`lab:escenarios`, in parallel) and `coverage:lab-gates`
merges their coverage with the sweep's before both floors.

## That a line runs does not mean anyone is watching it

Coverage records that the interpreter went through a line, not that anyone would
notice if that line did something else. A 100 % built out of lines like that protects
nothing, so there is a second question and a tool that answers it
(`tools/mutation_gate.py`; its per-file cousin, for
quick manual passes, is `tools/mutants.py`):

```bash
python3 tools/mutation_gate.py            # check against the baseline
python3 tools/mutation_gate.py --update   # record what survives now
python3 tools/mutation_gate.py --only policy   # one module, while you work
```

It breaks the code on purpose, one small change at a time, and runs the tests. What
makes a test fail is **dead**: someone was watching. What nobody notices **survives**,
and it is a line the suite visits without looking.

| The change | And it is a real bug |
|---|---|
| `<` becomes `<=` | an off-by-one at a boundary |
| `==` becomes `!=` | an inverted condition |
| `and` becomes `or` | a widened guard |
| `0` becomes `1` | a changed default |
| `+` becomes `-` | an arithmetic slip |
| **a `raise` disappears** | a swallowed error: bad input accepted, broken policy loaded, malformed record read as if it made sense |
| **a `return` returns `None`** | a forgotten answer: whoever uses it finds out, whoever ignores it never used it |

Three decisions worth knowing about, all learned by getting them wrong:

- **There is no source-file-to-test-module map.** Each mutant faces the **whole
  suite**. A map is an optimisation that fails in the flattering direction: a
  cipher's vectors need not live in the module named after it, so a mutant in that
  cipher would be judged by tests that do not touch it and reported as unnoticed.
  Parallelism buys the speed the map was trying to buy.
- **The sandbox compiles with `-B`.** A sandbox is reused between mutants, and on a
  filesystem with coarse mtime a same-size edit (`==`↔`!=`, `+0`↔`-0`, `and`↔`or`,
  one digit for another) leaves date and size intact, so CPython would run the old
  `.pyc` and the mutation **would never execute**. `-B` forces a fresh compile every
  time.
- **A survivor is confirmed with the machine quiet**, and the lab has the last word:
  a candidate — something the unit suite did not kill — is handed to
  `LabIntegrationTests` before being written into the list, so that "survivor" means
  "nothing catches it", not "the fast half does not catch it".

The survivors are listed in
`tests/mutation-baseline.json`; the list **may
only get shorter**, and the gate fails the moment a new one appears or one on the list
becomes killed (the list would no longer be true). Each survivor is additionally
pinned by a real assertion in the `tests/test_mut_*.py`, each verified by applying the
exact mutation with fresh bytecode.

## The policy is code too: the corpus

There is a third question neither coverage nor mutation answers.
`web_crypto_checker/data/algorithms.json` is the tool's **opinion** -- what is
recommended, what is weak, what caps a grade -- and it is a data file, so it is
neither executed nor mutated. Until now it could be edited and **nothing checked
the consequence**: a threshold moved by one line could flip dozens of verdicts
across a whole estate with the entire suite green, because no test held an
opinion about a complete server.

`tests/policy-corpus/` holds one. It keeps
real JSON reports -- a modern server, a weak one, a broken one, an unreachable
one and one written by an older schema -- and `expected.json` records, per file
and per endpoint, the score, the grade, the verdict, the findings, the
vulnerabilities, the conformance of every profile and what the reanalysis
declared it could not reassess. `tools/policy_corpus.py` judges them again with
the product's own `--reanalyse` -- not a copy -- and, when the policy no longer
decides what is on record, it says **which verdict moved and in which case**:

```bash
python3 tools/policy_corpus.py            # check; exit 1 if something moved
python3 tools/policy_corpus.py --update   # accept what the policy says now
```

```
The policy no longer decides what is on record:
  modern.json / modern.example:443@203.0.113.10: grade 'A' -> 'B'
  weak.json / weak.example:443@203.0.113.11: new finding CIPHER-INSECURE
```

It is a ratchet like the other two: the **reports** are never regenerated (they
are dated evidence; regenerating them with today's code would make them track the
code), only the record is re-pinned, and with a reason in the commit message.
`tests/test_policy_corpus.py` runs the same check inside the suite, so it does not
depend on anybody remembering.

## Lookups: proven absent or not measured

Every DNS, HTTP or TLS lookup whose result feeds a finding, a profile, the grade,
`--compare` or the formats, and how it tells "proven absent" from "could not tell". The
second is never absence: it is not measured (the `unmeasured` label, said in every format)
and the scan incomplete. `tests/test_query_table.py` walks this table: every function
exists, every label has its text, and every label the scanner can leave unmeasured is here.

| Lookup | Function | Feeds | Proven absent | Could not tell | Not measured |
|---|---|---|---|---|---|
| TLS versions | `tls.enumerate.enumerate_endpoint` | grade, profiles, compare | an alert, or a close while the control question still answers | the server stopped answering, a deadline, a cancellation | `protocol` |
| Cipher suites | `tls.enumerate.enumerate_endpoint` | grade, profiles, vulnerabilities | as for the versions | as for the versions | `ciphers` |
| SSL 2.0 | `tls.sslv2.probe_sslv2` | DROWN, grade | the server does not speak SSL 2.0 | a cut or a deadline | `sslv2` |
| Certificate | `scanner._retrieve_certificate` | certificate class, CERT-* | — | it did not arrive, a chain or extension this tool could not read (R4-01), or a server whose only group this client cannot compute (ffdhe in TLS 1.3) | `certificate` |
| Alternate certificate | `scanner._retrieve_alternate_chain` | CERT-ALTERNATE-* | the server has no other key type | a cut or a deadline | `alternate_certificate` |
| Key-exchange groups | `tls.groups.enumerate_groups` | grade, GROUP-*, profiles | a refusal while the control question answers | a cut or a deadline | `groups` |
| Signatures | `tls.signatures.enumerate_signature_algorithms` | grade, SIGNATURE-*, profiles | a refusal while the control question answers | a cut or a deadline | `signatures` |
| TLS features (renegotiation, EMS, stapled OCSP…) | `scanner._probe_address` | TLS-* findings, profiles | the server's answer | a cut or a deadline, or a hello refused when the enumeration's were accepted (R7-W-01) | `feature` |
| TLS compression | `tls.features.detect_tls_compression` | CRIME, cap, profiles | the server picks null | a cut or a deadline, or a hello refused when the enumeration's were accepted | `compression` |
| Active probes | `scanner._run_active_probes` | Heartbleed, CCS, ROBOT, renegotiation | the server's answer to the probe | a cut or any deadline (the address's, the connection's, a cancellation): R4-B-01 | `active` |
| HTTP layer | `http_layer.check_http` | HTTP-*, profiles with HSTS | an HTTP response | no response (also a server whose only group is one this client cannot compute, such as Brainpool; one that prefers Brainpool but has another is asked again without it), or one that is not HTTP | `http` |
| WebSocket | `application.websocket.check_websocket` | WS-* | the upgrade's answer | a cut or a deadline | `websocket` |
| SSE | `application.sse.check_sse` | SSE-* | the answer | a cut or a deadline | `sse` |
| HTTP/2 | `application.http2.check_http2` | HTTP2-* | ALPN without h2 | a cut or a deadline | `http2` |
| gRPC | `application.grpc.check_grpc` | gRPC | an answer that is not gRPC | a cut or a deadline | `grpc` |
| mTLS | `application.mtls.check_mtls` | mTLS | the server asks for no certificate | a cut or a deadline | `mtls` |
| HTTP/3 (QUIC) | `quic.reachability.probe_http3` | HTTP/3 | no QUIC answer to a packet that was sent | the packet could not be sent | `http3` |
| CAA | `dns.check_caa` | CAA, CAA-NOT-DNSSEC, inventory | NOERROR with no CAA, or NXDOMAIN | SERVFAIL, REFUSED, a timeout, a malformed answer; or a DNSSEC proof that got no answer | `caa` |
| HTTPS/SVCB | `dns.check_https` | advertised ALPN and ECH | NOERROR with no record, or NXDOMAIN | as for CAA | `https_record` |
| TLSA (DANE) | `dns.check_dane` | DANE-* | NOERROR with no TLSA, or NXDOMAIN (and its DNSSEC denial) | as for CAA | `dane` |
| Negotiation | `scanner._scan_address` | grade, TLS-NOTHING-NEGOTIATED | the server does not speak TLS (NOT-TLS) | it answered in TLS and refused every hello offered: never "not supported" alone (R6-BC-02) | `negotiation` |
| Trust store | `scanner._build_and_complete_chain` | CERT-UNTRUSTED, grade | — | the store has no usable root (no system store; a named `--ca-bundle` that cannot be used is a usage error) | `trust` |
| Intermediate by AIA | `scanner._fetch_issuer` | CERT-UNTRUSTED | one of the caIssuers URLs answered (2xx) | no usable URL answered (ldap://, an HTTP error, a malformed chunked body, the network), or the URLs past the first 4 were skipped | `aia` |
| Revocation (OCSP, CRL) | `scanner._ask_revocation` | CERT-REVOKED, CERT-REVOCATION-UNKNOWN (leaf or intermediate, of the default chain and of the alternate: CERT-ALTERNATE-*) | an authentic answer: "good" only when the lists cover every reason (RFC 5280 6.3.3); a stale, forged or out-of-scope one is CERT-REVOCATION-UNKNOWN and the next URL is tried | no URL of the leaf or of an intermediate could be fetched (the first 4 per kind, 24 fetches per address) | `revocation` |
| Addresses with --dns-server | `dns.lookup_addresses` | the targets | NOERROR with no address (a target error) | an A or AAAA query that failed: an error entry "some addresses could not be looked up" | — |
| Iterative resolver | `resolver._query` | the DNSSEC proof | NOERROR or NXDOMAIN | SERVFAIL or REFUSED: the next server is asked | — |
| DNSSEC proof | `dnssec.validate_records` | *-NOT-DNSSEC | a broken chain: `False` | a record with no answer: `None`, and its lookup (caa, https_record, dane) not measured | — |
| Port 80 redirect | `http_layer.check_cleartext_redirect` | HTTP-NO-HTTPS-REDIRECT | port 80 answers HTTP without redirecting | nothing answers on 80: nothing is claimed (no finding); a closed or filtered port is "no cleartext service" | — |

## Running the tests

```bash
python3 -m unittest discover -s tests -t .     # everything
python3 -m unittest tests.test_assessment -v   # one module
python3 -m unittest tests.test_crypto.CurveTests.test_generator_is_on_the_curve
```

No dependencies and no network are needed. The inventory of what each file tests is in
`tests/README.md`; two deserve a mention:

- **`tests/test_crypto.py`** compares the constants of the curves and the primes not
  against a copy of themselves — that would detect nothing — but against their
  **mathematical properties**: that the generator is on the curve, that `n·G` is the
  point at infinity, that the moduli are prime. A typo in any digit makes the test
  fail.
- **`tests/test_coverage_gates.py`** is this chapter's warden: it checks that
  `.coveragerc` still has no exclusions and keeps branches on, that the e2e floor and
  the mutation baseline still hold, and that there are no duplicate tests.

## Where each thing lives

| | |
|---|---|
| `scanner.py` | The **orchestrator**: what is probed, in what order, and what is assembled. It decides no grade |
| `assessment.py` | The **grade model**: it classifies, computes the letter, the verdict and the findings, with caps by named conditions. **Not extensible by plugins** |
| `strength.py` | The **effective strength in bits**: the weakest link among the classes the server would use |
| `policy.py` + `data/algorithms.json` | The **algorithms, the rules and the thresholds**: classify a version, a suite, a group or a signature |
| `vulnerabilities.py` | The **engine** of the declarative vulnerability rules (`all`/`any`/`not`) |
| `compliance.py` + `data/profiles/` | The **conformance** with each standard, one edition per file |
| `plugins/__init__.py` | What a plugin **is**: metadata, return types, the read-only `ServerView` it receives |
| `plugins/runner.py` | How a plugin's answer becomes a result |
| `plugins/builtin/` | The built-in checks, one per subject |

## Adding a check

A check lives in one of two places, and choosing well is half the work.

- **If it is decided by comparing something the server announces** — an algorithm
  name, a suite tag, a version — it is a **declarative rule** in the JSON, no code:
  the algorithms and their tags in `data/algorithms.json`, and the vulnerabilities as
  a tree of conditions (`all`/`any`/`not`) in the same file. A standard is a profile
  in `data/profiles/`; see [conformance profiles](politica-normativas.md).
- **If it has to *compute* something** — factor a modulus, subtract two dates,
  correlate two observations — it is a **plugin**: see [plugins](plugins.md), where
  the full contract separates what `check(server)` sees from what the runner does with
  its answer.

When in doubt, try a rule first: it runs no code, can be edited by a non-programmer
and cannot break a scan. Both forms are tested against the lab.

## The house rules

Four things the system guarantees, with a test that fails if you break them:

1. **A broken plugin does not break a scan.** Whatever it raises is caught and
   reported as a finding that names it.
2. **No plugin changes the grade.** It receives a read-only `ServerView` of what was
   *observed* — never the score, the grade or the verdict — and its result is added
   **after** scoring. A test scans with all the plugins and with none and requires
   `score`, `grade` and `verdict` to match.
3. **Not looking is not not finding.** If a check could not be done, it is said
   (*not assessed*); it is never reported as "not affected" nor as *pass*.
4. **No vulnerability gets special treatment.** Renaming one changes neither the
   analysis nor any of the eight reports, and no policy field belongs to a single
   entry (`tests/test_no_privileged_vulnerability.py`).

## Adding an output format

Create `reporting/my_format.py` with a `render` function and register it in `FORMATS`
and `EXTENSIONS` of
[`reporting/__init__.py`](../../web_crypto_checker/reporting/__init__.py). There are
two signatures on purpose: the **human** formats (`console`, `text`, `html` and the
`inventory` document) take `(report, translator)` and render in the scanner's
language; the **machine** formats (`json`, `csv`, `sarif`, `inventory-csv`,
`openmetrics`) take `(report)` and keep their keys and enumerated values (grade,
verdict, severity, ids) in English, because they are a contract for other tools. The
titles, descriptions and remediations they carry come already translated in the
model (the assessment writes them in the requested language), so they come out in
that language in these formats too. The contract tests in `tests/test_reporting.py` pick the new format up
automatically and require that none says anything different about the same scan.

## Raising an error that can be translated

A library module -- the target parser, the policy loader -- **does not compose the
complaint in prose**. It does not know who will read it, or in what language, or
whether anybody will; and a sentence built there also ends up being the only handle
a caller has on the error, which forces it to match text. So it raises a
`TranslatableError` (in [`i18n.py`](../../web_crypto_checker/i18n.py)) carrying **a
catalogue key and the data** that fills it:

```python
raise TargetError(
    "err.target.port_range", f"port out of range in '{spec}': {port}", spec=spec, port=port
)
```

- `key` is the error's stable identity: `except TargetError as exc: if exc.key ==
  "err.target.port_range": ...`, without looking at the sentence.
- `fields` is the data (called that, not `args`, because `BaseException` owns that
  name and coerces whatever is assigned to it into a tuple).
- The second argument is the English text, kept as a fallback: `str(exc)` returns
  it, so somebody using the package as a library without building a translator
  still reads a sentence, and so does a traceback.

Whoever prints it picks the language with `translator.error(exc)`, which looks the
key up in the catalogue and, failing that (or for an exception from somewhere
else), returns `str(exc)`. The new key goes in
[`messages.py`](../../web_crypto_checker/messages.py) under the `err.` prefix, in
both languages; `tests/test_i18n.py` requires it, and `tests/test_targets.py` and
`tests/test_policy.py` walk every raise site to check that the key exists and fills
the same way in both.

## Style

```bash
pip install -e '.[dev]'
ruff check . && ruff format --check .
mypy web_crypto_checker
```

100-column lines, type annotations on all public functions,
`from __future__ import annotations` in all modules (compatibility with Python 3.9,
the oldest interpreter it claims to support and that `tests/test_portability.py`
genuinely checks).

## Continuous integration

`.gitlab-ci.yml` has three stages — `test`, `lint`, `package`
— and nine jobs:

| Job | What it does |
|---|---|
| `tests` | The full suite, with no coverage measurement |
| `tests:python3.9` | The same suite on the oldest supported interpreter |
| `coverage:gates` | The ratchets: `.coveragerc` with no exclusions, the e2e floor and the mutation baseline, and the gate itself. It costs seconds and runs **on every push** |
| `coverage:unit` | The figure for the **unit tests alone**, with no lab, against `fail_under = 100`. It is the only job that fails when the unit suite stops exercising a path: the combined figure from `coverage:lab` stays at 100 because the lab covers it. Runs **on every push**; locally, `make coverage-unit` |
| `coverage:mutation` | The whole-package mutation testing against its baseline |
| `coverage:lab` | Brings up the lab and runs the e2e sweep in **seven parallel parts** (matrix `PARTE`, at most an hour each); each part leaves its `.coverage.barrido-K` for `coverage:lab-gates`, which measures the combined 100 % and the e2e floor. It is many containers, so it runs by hand or on a schedule. It shares its script with `make ci-lab` via `lab/ci-lab.sh` (without `E2E_PARTE`, the whole sweep and the combined figure in one job) |
| `lint` | `ruff` + `mypy` |
| `package` | Builds the wheel and sdist and checks the console script |
| `release:dist` | The public distribution, packaged by `tools/release.py`, which is **outside** the covered code (so it does not enter the 100 % gate) |
