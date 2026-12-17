# Manual de desarrollo

Volver al [manual](README.md) · relacionado: [uso avanzado](uso-avanzado.md) ·
[plugins](plugins.md) · [política de conformidad](politica-normativas.md) ·
[English](../en/desarrollo.md).

> El mapa del repositorio y las guías de usuario están en el [README](README.md);
> cada directorio tiene además su propio `README.md`.

## Estructura

```
web_crypto_checker/
├── cli.py             Línea de órdenes y códigos de salida
├── wizard.py          El asistente interactivo (--wizard)
├── targets.py         Análisis de objetivos (host:puerto, IPv6, URL, ficheros)
├── scanner.py         Orquestación: resuelve, enumera y monta el informe
├── assessment.py      Nota (A+…F), veredicto y hallazgos
├── strength.py        Fuerza de seguridad efectiva en bits (NIST SP 800-57)
├── policy.py          Carga y consulta de la política editable
├── vulnerabilities.py Motor de las reglas declarativas de vulnerabilidades
├── compliance.py      Evaluación contra las normativas de data/profiles/
├── compare.py         Comparar contra un informe anterior (--compare)
├── history.py         Serie histórica de notas (--history)
├── dns.py             Cliente DNS: CAA, DANE/TLSA, HTTPS/SVCB
├── dnssec.py          Validación DNSSEC hasta la raíz IANA
├── resolver.py        Resolver DNS iterativo propio (root hints)
├── http_layer.py      La capa HTTP: HSTS, CSP, cookies, redirección
├── mixed_content.py   Contenido mixto activo/pasivo
├── subresource_integrity.py   Subresource Integrity ausente
├── webclient.py       Cliente HTTP/1.1 en claro (OCSP y CRL lo comparten)
├── models.py          Dataclasses compartidas y serialización a JSON con redacción
├── i18n.py / messages.py   El traductor y el catálogo bilingüe
├── tls/               El motor TLS a mano (códec, sonda, enumeración, sondas activas)
├── quic/              El motor QUIC / HTTP-3 a mano (RFC 9000/9001)
├── pki/               Certificados, cadena, ROCA, CT, OCSP, CRL
├── crypto/            Primitivas propias (AES, GCM, ChaCha, ECDSA, Ed25519, RSA, X25519, DER…)
├── application/       Protocolos de aplicación: HTTP/2, HPACK, gRPC, wss, SSE, mTLS
├── reporting/         Un renderizador por formato (ocho)
├── plugins/           Comprobaciones que necesitan código (no una regla)
├── web/               La interfaz web (http.server, sin dependencias)
├── mcp/               La interfaz MCP (JSON-RPC sobre stdio, sin dependencias)
└── data/
    ├── algorithms.json  La política por defecto (algoritmos, reglas, umbrales)
    ├── profiles/        Las normativas, una por directorio, un fichero por edición
    ├── ct_logs.json     Los logs de Certificate Transparency conocidos
    └── i18n/            La superposición traducible de la política
```

Flujo de datos:

```
targets.py  ->  scanner.py  ->  tls/ · quic/ · pki/ · dns/ · application/   (red)
                     |
                     v
     assessment.py + strength.py + vulnerabilities.py + compliance.py       (juicio)
                     |            (+ policy.py, data/algorithms.json)
                     v
                 models.py                                            (TargetResult)
                     |
                     v
                reporting/*                                            (presentación)
```

Reglas de diseño que conviene respetar:

- **Cero dependencias en tiempo de ejecución.** Solo la biblioteca estándar de
  Python 3.9+. Los registros TLS, el motor QUIC, el cliente DNS y toda la
  criptografía necesaria para enumerar lo que un servidor ofrece están en el propio
  paquete —no salen de OpenSSL—, así que la misma sonda alcanza a un servidor viejo
  con el que un OpenSSL moderno se negaría a hablar.
- **Datos, no código.** Los algoritmos, las vulnerabilidades, la puntuación, los
  topes y las normativas viven en JSON editable. Si estás escribiendo el nombre de un
  algoritmo dentro de un `.py`, probablemente debería estar en `algorithms.json`. Lo
  que hay que **calcular** —y solo eso— es un plugin.
- **Los renderizadores no juzgan.** Reciben un `TargetResult` ya analizado y solo lo
  presentan. Toda la lógica de nota y veredicto vive en `assessment.py`.
- **Los errores de un objetivo no abortan el escaneo.** `scan_target` captura sus
  propias excepciones y devuelve un resultado con `status=error`, con el motivo, en
  vez de tumbar la ejecución. Un endpoint hostil o roto no se lleva por delante el
  resto del parque.

## Cobertura: dos puertas que no bajan

**Se miden dos cosas por separado, y responden a preguntas distintas.**

| Medición | Cómo | Qué responde | Cifra |
|---|---|---|---|
| Combinada (unit + lab) | `.coveragerc`, `fail_under = 100` | Cuánto del código ejecuta *algún* test | **100 %** |
| Solo el e2e del lab | `tools/e2e_floor.py` | Cuánto se ejecuta **contra servidores TLS de verdad** | **~98 %** (un trinquete por módulo) |
| Lo que decide la política | `tools/policy_corpus.py` | Qué **veredictos** produce `data/algorithms.json` sobre servidores completos | Un registro por extremo, que solo cambia a propósito |

### La primera: 100 %, sin una sola exclusión

`.coveragerc` mide con `--branch` y exige `fail_under = 100`:
**100 % de sentencias y 100 % de ramas**, sin `exclude_also` ni `exclude_lines`. No
hay nada en ese fichero que le diga a coverage que mire hacia otro lado. Una
exclusión es un trozo de código que nadie ha ejecutado nunca, con una nota al lado
que dice que no hay que preocuparse; aquí no las hay, y ese es el objetivo. Un cambio
que deje de ejercitar un camino falla **al momento**, no un año después; bajar el
umbral pide una explicación en el mensaje del commit.

`source` en `.coveragerc` incluye **dos** árboles: el paquete `web_crypto_checker` y
`lab/` (el *runner* del laboratorio, `lab/audit.py`, que es código
y se prueba con la red *mockeada* en `tests/test_lab_audit.py`). Ambos al 100 %.

```bash
pip install coverage        # la única dependencia de desarrollo; la herramienta no tiene ninguna
python3 -m coverage run --branch --source=web_crypto_checker -m unittest discover -s tests -t .
python3 -m coverage report -m
```

La suite unitaria alcanza ese 100 % **sola**, sin Docker ni red:
`tests/fake_tls_server.py` levanta un servidor TLS mínimo y guionizable en
`127.0.0.1` —lee un `ClientHello` y responde con lo que se le diga: un `ServerHello`,
una alerta, un certificado o basura—, para llevar la sonda por todas sus ramas sin
una pila TLS de verdad.

### La segunda: el e2e a solas, un suelo que no baja

La cifra combinada mezcla los tests unitarios (contra dobles y vectores) con la
ejecución del *tool instrumentado dentro del laboratorio*, y `lab/coverage.sh` las
**funde** con `coverage combine` en una sola cifra —el `relative_files = True` de
`.coveragerc` es lo que permite que una corrida en el host y una dentro del
contenedor (donde el árbol vive en `/src`) produzcan los mismos nombres y se
fundan—.

Pero un porcentaje combinado no protege de que el laboratorio deje de ejercitar un
camino: los unitarios lo taparían y el 100 % no se movería. Por eso hay una
**segunda puerta independiente** sobre el e2e del lab **a solas**
(`tools/e2e_floor.py` +
`tests/e2e-coverage-floor.json`). Es un
**trinquete por módulo**: guarda cuántos ítems (sentencias + ramas) deja **sin
cubrir** el e2e hoy, y falla si algún módulo ejerce **menos** que antes.

```bash
( cd lab && docker compose up -d )   # el lab debe estar en pie
./lab/e2e-gate.sh                     # barre, funde con coverage combine, y exige el suelo
./lab/e2e-gate.sh --update            # re-fija el suelo (solo para código genuinamente unit-only)
```

El trinquete solo se **aprieta** solo (una corrida que cubra más) o se **sube a
mano**, y subirlo pide una razón en el commit, exactamente como bajar `fail_under`.
Añadir código que ningún escaneo puede alcanzar (superficie de importación, ramas de
error que solo se simulan) sube legítimamente el conteo sin cubrir de un módulo;
cuando pasa, se re-fija con `--update` y se dice por qué.

**El e2e no llega al 100 %, y no puede.** Hay ramas que **ningún servidor real
produce**: la verificación de firmas con vectores Ed25519/RSA-PSS/ECDSA, `CERT-ROCA`,
DANE/DNSSEC validado hasta la raíz IANA (no se puede forjar la clave de la raíz), la
verificación de SCT contra logs CT conocidos, el oráculo ROBOT positivo, los caminos
de error del parseo ASN.1/wire, y los cifrados que este OpenSSL ya no trae (RC4,
3DES, export, SSLv2). Eso es justo lo que cubren los unitarios; por eso el 100 % es
la **combinada**.

### El laboratorio

`lab/` es un conjunto de servidores web con **posturas conocidas**
en Docker, para probar de punta a punta contra servidores de verdad y no contra
dobles. Tiene dos mitades:

- **Servidores de protocolo** (`lab/docker-compose.yml`): un Caddy (TLS 1.2/1.3,
  HTTP/2, HTTP/3, wss y SSE), un nginx (TLS 1.2/1.3, sin HTTP/3), un backend de eco
  WebSocket y un `grpcbin` (gRPC sobre TLS). Se escanean con SNI `localhost`.
- **Laboratorio de auditoría** (bueno vs. malo): nginx sirviendo cada escenario en su
  puerto —válido, caducado, host equivocado, autofirmado, no confiable, firma SHA-1,
  cabeceras HTTP malas, HTTP en claro— con certificados generados solos por su propia
  CA de laboratorio. `lab/audit.py` escanea cada uno y **comprueba
  el veredicto y los hallazgos esperados**, imprimiendo PASS/FAIL y saliendo con
  código ≠ 0 si algo no cuadra. Es la mejor caza de falsos positivos y negativos.

`lab/e2e.sh` es el barrido completo que alimenta la segunda puerta: ejercita la CLI
por **cada formato** de informe y **cada perfil**, `--compare`/`--history`/`-f`/`-p`,
URLs, sondas `--active`, y monta la infraestructura que los caminos de red necesitan
—una pata DNS con `bind9` para CAA/TLSA/HTTPS, respuestas OCSP/CRL pre-firmadas y
cadena por AIA, endpoints hostiles y malformados para el manejo de error, un
responder QUIC construido con la propia cripto del tool, fixtures DNSSEC
capturados—. El detalle de cada pieza está en el README del lab.

Las pasadas que corren la herramienta dentro de las redes del lab (DNS, DNSSEC, raíz falsa) usan
la imagen `lab/e2e-python/`: `python:3.12-slim` con `coverage==7.15.3` instalado dentro, para que
cargue su trazador en C. El barrido comprueba antes del primer escaneo que el anfitrión y la imagen
tienen ese trazador (`coverage debug sys` dice «CTracer: available») y falla si no: el de Python
puro es cinco o seis veces más lento y llegó a llevar el job más allá de sus tres horas. En la CI
el barrido va en siete partes paralelas (`coverage:lab`, matriz `PARTE`; `E2E_PARTE=K/N` y
`E2E_CORTES` en `lab/e2e.sh`), cada una sube `cobertura/.coverage.barrido-K` y
`coverage:lab-gates` exige todas antes de medir.

Los tests de integración (`tests/test_lab.py`) **se saltan** si el laboratorio no
está en pie, de modo que la puerta habitual de CI (sin Docker) no se ve afectada.

#### El catálogo de escenarios

Además, `lab/catalogo.json` cataloga un centenar de **escenarios reales**
(`lab/escenarios/`): servidores (nginx, Apache httpd, Caddy, HAProxy, Traefik, Envoy,
Tomcat, Node, Go, Python, lighttpd), bibliotecas TLS (OpenSSL 1.0.1f a 3.5, LibreSSL,
GnuTLS, wolfSSL, Mbed TLS, Botan, rustls), los perfiles de Mozilla, variantes de
certificado, de cadena y de cabeceras, protocolos y suites retirados y versiones
antiguas con su cabecera `Server` real. Cada escenario lleva por qué existe y su
resultado **esperado**, comprobado contra el escaneo; `lab/CATALOGO.md` se genera de
él (`tools/lab_catalogo.py --escribir`) y explica por qué sale cada nota.
`tests/test_lab_catalogo.py` liga catálogo, compose, CI y manual siempre, y con los
escenarios en pie escanea cada uno y lo compara. Los marcados `pendiente_motor`
llevan el resultado correcto que el motor aún no da y cuentan como fallo esperado.
En la CI cada grupo es un job (`lab:escenarios`, en paralelo) y `coverage:lab-gates`
funde su cobertura con la del barrido antes de los dos suelos.

## Que una línea se ejecute no quiere decir que alguien la mire

Coverage registra que el intérprete pasó por una línea, no que nadie se enteraría si
esa línea hiciera otra cosa. Un 100 % construido con líneas así no protege de nada,
así que hay una segunda pregunta y una herramienta que la responde
(`tools/mutation_gate.py`; su primo por fichero, para
pasadas rápidas a mano, es `tools/mutants.py`):

```bash
python3 tools/mutation_gate.py            # comprobar contra la línea base
python3 tools/mutation_gate.py --update   # anotar lo que sobrevive ahora
python3 tools/mutation_gate.py --only policy   # un módulo, mientras trabajas
```

Rompe el código a propósito, un cambio pequeño cada vez, y ejecuta los tests. Lo que
hace fallar a un test está **muerto**: alguien vigilaba. Lo que nadie nota
**sobrevive**, y es una línea que la suite visita sin mirar.

| El cambio | Y es un fallo de verdad |
|---|---|
| `<` pasa a `<=` | un error de uno en un límite |
| `==` pasa a `!=` | una condición invertida |
| `and` pasa a `or` | una guarda ensanchada |
| `0` pasa a `1` | un valor por defecto cambiado |
| `+` pasa a `-` | un desliz aritmético |
| **desaparece un `raise`** | un error tragado: entrada mala aceptada, política rota cargada, registro malformado leído como si tuviera sentido |
| **un `return` devuelve `None`** | una respuesta olvidada: quien la use se entera, quien la ignore nunca la usó |

Tres decisiones que conviene conocer, todas aprendidas equivocándose:

- **No hay mapa de fichero fuente a módulo de tests.** Cada mutante se enfrenta a la
  **suite entera**. Un mapa es una optimización que falla en la dirección que
  halaga: los vectores de una cifra no tienen por qué vivir en el módulo que lleva su
  nombre, así que un mutante de esa cifra lo juzgarían tests que no la tocan y saldría
  como «no notado». El paralelismo compra la velocidad que el mapa intentaba comprar.
- **El sandbox se compila con `-B`.** Un sandbox se reutiliza entre mutantes, y en un
  sistema de ficheros de *mtime* grueso una edición del mismo tamaño (`==`↔`!=`,
  `+0`↔`-0`, `and`↔`or`, un dígito por otro) deja intactos fecha y tamaño, así que
  CPython correría el `.pyc` viejo y la mutación **nunca se ejecutaría**. `-B` fuerza
  una compilación fresca cada vez.
- **Un superviviente se confirma con la máquina tranquila**, y el laboratorio tiene
  la última palabra: un candidato —algo que la suite unitaria no mató— se le pasa a
  `LabIntegrationTests` antes de escribirlo en la lista, para que «superviviente»
  signifique «no lo caza nada», no «no lo caza la mitad rápida».

Los supervivientes están listados en
`tests/mutation-baseline.json`; la lista **solo
puede encoger**, y el cierre falla en cuanto aparece uno nuevo o en cuanto uno de la
lista pasa a estar cazado (la lista ya no sería cierta). Cada superviviente está
además fijado por una aserción real en los `tests/test_mut_*.py`, cada una verificada
aplicando la mutación exacta con bytecode fresco.

## La política también es código: el corpus

Hay una tercera pregunta que ni la cobertura ni la mutación contestan.
`web_crypto_checker/data/algorithms.json` es la **opinión** de la herramienta —qué
es recomendado, qué es débil, qué limita una nota— y es un fichero de datos, así
que ni se ejecuta ni se muta. Hasta ahora se podía editar y **nada comprobaba la
consecuencia**: un umbral movido una línea podía voltear decenas de veredictos en
un parque entero con la suite entera en verde, porque ningún test tenía una
opinión sobre un servidor completo.

`tests/policy-corpus/` la tiene. Guarda
informes JSON reales —un servidor moderno, uno débil, uno roto, uno inalcanzable
y uno escrito por un esquema anterior— y `expected.json` registra, por fichero y
por extremo, la puntuación, la nota, el veredicto, los hallazgos, las
vulnerabilidades, la conformidad de cada perfil y lo que el reanálisis declaró que
no podía reevaluar. `tools/policy_corpus.py` los vuelve a juzgar con el
`--reanalyse` del producto —no con una copia— y, si la política ya no decide lo
registrado, dice **qué veredicto se ha movido y en qué caso**:

```bash
python3 tools/policy_corpus.py            # comprobar; sale 1 si algo se movió
python3 tools/policy_corpus.py --update   # aceptar lo que la política dice ahora
```

```
La política ya no decide lo que está registrado:
  modern.json / modern.example:443@203.0.113.10: grade 'A' -> 'B'
  weak.json / weak.example:443@203.0.113.11: new finding CIPHER-INSECURE
```

Es un trinquete como los otros dos: los **informes** no se regeneran nunca (son
evidencia fechada; regenerarlos con el código de hoy los haría seguir al código),
solo se re-fija el registro, y con una razón en el mensaje del commit.
`tests/test_policy_corpus.py` corre la misma comprobación dentro de la suite, así
que no depende de que alguien se acuerde.

## Consultas: ausencia demostrada o sin medir

Cada consulta de DNS, HTTP o TLS cuyo resultado alimenta un hallazgo, un perfil, la nota,
`--compare` o los formatos, y cómo separa «no existe, demostrado» de «no se pudo saber».
Lo segundo nunca es ausencia: queda sin medir (la etiqueta de `unmeasured`, dicha en todos
los formatos) y el escaneo, incompleto. `tests/test_query_table.py` recorre esta tabla:
cada función existe, cada etiqueta tiene su texto, y cada etiqueta que el escáner puede
dejar sin medir está aquí.

| Consulta | Función | Alimenta | «No existe» demostrado | «No se pudo saber» | Sin medir |
|---|---|---|---|---|---|
| Versiones de TLS | `tls.enumerate.enumerate_endpoint` | nota, perfiles, compare | una alerta, o un cierre mientras la pregunta de control sigue contestando | el servidor dejó de contestar, plazo agotado, cancelación | `protocol` |
| Suites de cifrado | `tls.enumerate.enumerate_endpoint` | nota, perfiles, vulnerabilidades | igual que las versiones | igual que las versiones | `ciphers` |
| SSL 2.0 | `tls.sslv2.probe_sslv2` | DROWN, nota | el servidor no habla SSL 2.0 | corte o plazo | `sslv2` |
| Certificado | `scanner._retrieve_certificate` | clase del certificado, CERT-* | — | no llegó, una cadena o extensión que esta herramienta no pudo leer (R4-01), o un servidor cuyo único grupo este cliente no sabe calcular (ffdhe en TLS 1.3) | `certificate` |
| Certificado alternativo | `scanner._retrieve_alternate_chain` | CERT-ALTERNATE-* | el servidor no tiene otro tipo de clave | corte o plazo | `alternate_certificate` |
| Grupos de intercambio | `tls.groups.enumerate_groups` | nota, GROUP-*, perfiles | rechazo con la pregunta de control contestando | corte o plazo | `groups` |
| Firmas | `tls.signatures.enumerate_signature_algorithms` | nota, SIGNATURE-*, perfiles | rechazo con la pregunta de control contestando | corte o plazo | `signatures` |
| Funciones de TLS (renegociación, EMS, OCSP grapado…) | `scanner._probe_address` | hallazgos TLS-*, perfiles | la respuesta del servidor | corte o plazo, o un saludo rechazado cuando la enumeración aceptó los suyos (R7-W-01) | `feature` |
| Compresión TLS | `tls.features.detect_tls_compression` | CRIME, tope, perfiles | el servidor elige «null» | corte o plazo, o un saludo rechazado cuando la enumeración aceptó los suyos | `compression` |
| Sondas activas | `scanner._run_active_probes` | Heartbleed, CCS, ROBOT, renegociación | la respuesta del servidor a la sonda | corte o cualquier plazo (de la dirección, de la conexión, cancelación): R4-B-01 | `active` |
| Capa HTTP | `http_layer.check_http` | HTTP-*, perfiles con HSTS | una respuesta HTTP | ninguna respuesta (también un servidor cuyo único grupo es uno que este cliente no sabe calcular, como Brainpool; si prefiere Brainpool pero tiene otro, se le vuelve a preguntar sin él), o una que no es HTTP | `http` |
| WebSocket | `application.websocket.check_websocket` | WS-* | la respuesta de la actualización | corte o plazo | `websocket` |
| SSE | `application.sse.check_sse` | SSE-* | la respuesta | corte o plazo | `sse` |
| HTTP/2 | `application.http2.check_http2` | HTTP2-* | ALPN sin h2 | corte o plazo | `http2` |
| gRPC | `application.grpc.check_grpc` | gRPC | una respuesta que no es gRPC | corte o plazo | `grpc` |
| mTLS | `application.mtls.check_mtls` | mTLS | el servidor no pide certificado | corte o plazo | `mtls` |
| HTTP/3 (QUIC) | `quic.reachability.probe_http3` | HTTP/3 | ninguna respuesta QUIC a un paquete enviado | el paquete no se pudo enviar | `http3` |
| CAA | `dns.check_caa` | CAA, CAA-NOT-DNSSEC, inventario | NOERROR sin CAA, o NXDOMAIN | SERVFAIL, REFUSED, plazo, respuesta mal formada; o la prueba DNSSEC sin respuesta | `caa` |
| HTTPS/SVCB | `dns.check_https` | ALPN y ECH anunciados | NOERROR sin registro, o NXDOMAIN | igual que CAA | `https_record` |
| TLSA (DANE) | `dns.check_dane` | DANE-* | NOERROR sin TLSA, o NXDOMAIN (y su negación DNSSEC) | igual que CAA | `dane` |
| Negociación | `scanner._scan_address` | nota, TLS-NOTHING-NEGOTIATED | el servidor no habla TLS (NOT-TLS) | contestó en TLS y rechazó todos los saludos ofrecidos: no se dice «no soportado» sin más (R6-BC-02) | `negotiation` |
| Almacén de confianza | `scanner._build_and_complete_chain` | CERT-UNTRUSTED, nota | — | el almacén no tiene ninguna raíz utilizable (no hay almacén del sistema; un `--ca-bundle` indicado que no sirve es un error de uso) | `trust` |
| Intermedio por AIA | `scanner._fetch_issuer` | CERT-UNTRUSTED | una de las URL caIssuers contestó (2xx) | ninguna URL utilizable contestó (ldap://, error HTTP, cuerpo troceado mal formado, red), o se saltaron las URL pasadas las 4 primeras | `aia` |
| Revocación (OCSP, CRL) | `scanner._ask_revocation` | CERT-REVOKED, CERT-REVOCATION-UNKNOWN (hoja o intermedio, de la cadena por defecto y de la alternativa: CERT-ALTERNATE-*) | una respuesta auténtica: «good» solo si las listas cubren todos los motivos (RFC 5280 6.3.3); una caducada, falsa o de otro ámbito es CERT-REVOCATION-UNKNOWN y se prueba la URL siguiente | no se pudo descargar ninguna URL de la hoja o de un intermedio (las 4 primeras de cada tipo, 24 descargas por dirección) | `revocation` |
| Direcciones con --dns-server | `dns.lookup_addresses` | los objetivos | NOERROR sin direcciones (error del objetivo) | una consulta A o AAAA fallida: entrada de error «no se pudieron consultar algunas direcciones» | — |
| Resolutor iterativo | `resolver._query` | la prueba DNSSEC | NOERROR o NXDOMAIN | SERVFAIL o REFUSED: se pregunta al siguiente servidor | — |
| Prueba DNSSEC | `dnssec.validate_records` | *-NOT-DNSSEC | una cadena rota: `False` | un registro sin respuesta: `None`, y su consulta (caa, https_record, dane) sin medir | — |
| Redirección del puerto 80 | `http_layer.check_cleartext_redirect` | HTTP-NO-HTTPS-REDIRECT | el puerto 80 contesta HTTP sin redirigir | nada contesta en el 80: no se afirma nada (sin hallazgo); un puerto cerrado o filtrado es «sin servicio en claro» | — |

## Ejecutar los tests

```bash
python3 -m unittest discover -s tests -t .     # todo
python3 -m unittest tests.test_assessment -v   # un módulo
python3 -m unittest tests.test_crypto.CurveTests.test_generator_is_on_the_curve
```

No hacen falta dependencias ni red. El inventario de qué prueba cada fichero está en
`tests/README.md`; dos merecen mención:

- **`tests/test_crypto.py`** compara las constantes de las curvas y los primos no
  contra una copia de sí mismas —eso no detectaría nada— sino contra sus **propiedades
  matemáticas**: que el generador está en la curva, que `n·G` es el punto del
  infinito, que los módulos son primos. Una errata en cualquier dígito hace fallar el
  test.
- **`tests/test_coverage_gates.py`** es el guardián de este capítulo: comprueba que
  `.coveragerc` sigue sin exclusiones y con ramas, que el suelo e2e y la base de
  mutación siguen vigentes, y que no hay tests duplicados.

## Dónde vive cada cosa

| | |
|---|---|
| `scanner.py` | El **orquestador**: qué se sondea, en qué orden, y qué se junta. No decide una nota |
| `assessment.py` | El **modelo de nota**: clasifica, calcula la letra, el veredicto y los hallazgos, con topes por condiciones nombradas. **No es ampliable por plugins** |
| `strength.py` | La **fuerza efectiva en bits**: el eslabón más débil entre las clases que el servidor usaría |
| `policy.py` + `data/algorithms.json` | Los **algoritmos, las reglas y los umbrales**: clasifica una versión, una suite, un grupo o una firma |
| `vulnerabilities.py` | El **motor** de las reglas declarativas de vulnerabilidades (`all`/`any`/`not`) |
| `compliance.py` + `data/profiles/` | La **conformidad** con cada normativa, una edición por fichero |
| `plugins/__init__.py` | Qué **es** un plugin: metadatos, tipos de retorno, la `ServerView` de solo lectura que recibe |
| `plugins/runner.py` | Cómo la respuesta de un plugin se convierte en resultado |
| `plugins/builtin/` | Las comprobaciones de serie, una por sujeto |

## Añadir una comprobación

Una comprobación vive en uno de dos sitios, y elegir bien es la mitad del trabajo.

- **Si se decide comparando algo que el servidor anuncia** —un nombre de algoritmo,
  una etiqueta de suite, una versión— es una **regla declarativa** en el JSON, sin
  código: los algoritmos y sus etiquetas en `data/algorithms.json`, y las
  vulnerabilidades como un árbol de condiciones (`all`/`any`/`not`) en el mismo
  fichero. Una normativa es un perfil en `data/profiles/`; ver
  [política de conformidad](politica-normativas.md).
- **Si tiene que *calcular* algo** —factorizar un módulo, restar dos fechas,
  correlacionar dos observaciones— es un **plugin**: ver [plugins](plugins.md), donde
  el contrato completo distingue lo que ve `check(server)` de lo que el *runner* hace
  con su respuesta.

Si dudas, prueba primero con una regla: no ejecuta código, la puede editar quien no
programa y no puede romper un escaneo. Las dos formas se prueban contra el
laboratorio.

## Las reglas de la casa

Cuatro cosas que el sistema garantiza, con un test que falla si se rompen:

1. **Un plugin roto no rompe un escaneo.** Lo que lance se captura y se informa como
   un hallazgo que lo nombra.
2. **Ningún plugin cambia la nota.** Recibe una `ServerView` de solo lectura de lo
   *observado* —nunca la puntuación, la nota ni el veredicto— y su resultado se añade
   **después** de puntuar. Un test escanea con todos los plugins y sin ninguno y
   exige que `score`, `grade` y `verdict` coincidan.
3. **No mirar no es no encontrar.** Si una comprobación no se pudo hacer, se dice
   (*sin evaluar*); nunca se informa como «no afectado» ni como *pass*.
4. **Ninguna vulnerabilidad tiene trato de favor.** Renombrar una no cambia el
   análisis ni ninguno de los ocho informes, y ningún campo de la política pertenece
   a una sola entrada (`tests/test_no_privileged_vulnerability.py`).

## Añadir un formato de salida

Crear `reporting/mi_formato.py` con una función `render` y registrarlo en `FORMATS` y
`EXTENSIONS` de [`reporting/__init__.py`](../../web_crypto_checker/reporting/__init__.py).
Hay dos firmas a propósito: los formatos **humanos** (`console`, `text`, `html` y
el documento `inventory`) reciben `(report, translator)` y se traducen al idioma del
que escanea; los formatos **máquina** (`json`, `csv`, `sarif`, `inventory-csv`,
`openmetrics`) reciben `(report)` y mantienen sus claves y sus valores enumerados
(nota, veredicto, severidad, identificadores) en inglés, porque son un contrato para
otras herramientas. Los títulos, las descripciones y las remediaciones que llevan ya
vienen traducidos en el modelo (la evaluación los escribe en el idioma pedido), así
que salen en ese idioma también en estos formatos. Los tests de contrato en
`tests/test_reporting.py` recogen el formato nuevo automáticamente y exigen que
ninguno diga algo distinto del mismo escaneo.

## Levantar un error que se pueda traducir

Un módulo de biblioteca —el intérprete de objetivos, el cargador de la política—
**no compone la queja en prosa**. No sabe quién la va a leer, ni en qué idioma, ni
siquiera si alguien la va a leer; y una frase compuesta ahí acaba siendo además la
única forma que tiene quien llama de distinguir un rechazo de otro, lo que obliga
a comparar textos. Así que levanta un `TranslatableError` (en
[`i18n.py`](../../web_crypto_checker/i18n.py)) con **una clave del catálogo y los
datos** que la rellenan:

```python
raise TargetError(
    "err.target.port_range", f"port out of range in '{spec}': {port}", spec=spec, port=port
)
```

- `key` es la identidad estable del error: `except TargetError as exc: if
  exc.key == "err.target.port_range": ...`, sin mirar la frase.
- `fields` son los datos (se llama así, y no `args`, porque `BaseException` ya usa
  ese nombre y convierte a tupla lo que se le asigne).
- El segundo argumento es el texto en inglés, que queda como respaldo: `str(exc)`
  lo devuelve, de modo que quien use el paquete como biblioteca sin montar un
  traductor sigue leyendo una frase, y una traza también.

Quien lo imprime elige el idioma con `translator.error(exc)`, que busca la clave en
el catálogo y, si no la encuentra (o si la excepción viene de otro sitio), devuelve
`str(exc)`. La clave nueva va a [`messages.py`](../../web_crypto_checker/messages.py)
con el prefijo `err.`, en los dos idiomas; `tests/test_i18n.py` lo exige, y
`tests/test_targets.py` y `tests/test_policy.py` recorren todos los puntos donde se
levanta un error para comprobar que la clave existe y que rellena igual en ambos.

## Estilo

```bash
pip install -e '.[dev]'
ruff check . && ruff format --check .
mypy web_crypto_checker
```

Líneas de 100 columnas, anotaciones de tipo en todas las funciones públicas,
`from __future__ import annotations` en todos los módulos (compatibilidad con Python
3.9, el intérprete más viejo que se declara admitir y que `tests/test_portability.py`
comprueba de verdad).

## La integración continua

`.gitlab-ci.yml` tiene tres etapas —`test`, `lint`, `package`— y
nueve trabajos:

| Trabajo | Qué hace |
|---|---|
| `tests` | La suite completa, sin medir cobertura |
| `tests:python3.9` | La misma suite en el intérprete más viejo admitido |
| `coverage:gates` | Los trinquetes: `.coveragerc` sin exclusiones, el suelo e2e y la base de mutación, y el propio cierre. Cuesta segundos, corre **en cada push** |
| `coverage:unit` | La cifra de los **tests unitarios solos**, sin laboratorio, contra `fail_under = 100`. Es lo único que falla cuando la suite unitaria deja de recorrer un camino: la combinada de `coverage:lab` sigue en 100 porque el laboratorio lo tapa. Corre **en cada push**; en local, `make coverage-unit` |
| `coverage:mutation` | El testing de mutación del paquete entero contra su base |
| `coverage:lab` | Levanta el laboratorio y corre el barrido e2e en **siete partes paralelas** (matriz `PARTE`, una hora como mucho cada una); cada parte deja su `.coverage.barrido-K` para `coverage:lab-gates`, que mide la combinada al 100 % y el suelo e2e. Son muchos contenedores, así que corre a mano o por planificación. Comparte guión con `make ci-lab` vía `lab/ci-lab.sh` (sin `E2E_PARTE`, el barrido entero y la combinada en el mismo job) |
| `lint` | `ruff` + `mypy` |
| `package` | Construye *wheel* y *sdist* y comprueba el *console script* |
| `release:dist` | La distribución pública, empaquetada por `tools/release.py`, que queda **fuera** del código cubierto (por eso no entra en la puerta del 100 %) |
