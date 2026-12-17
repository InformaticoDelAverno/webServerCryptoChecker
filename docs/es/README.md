# webServerCryptoChecker

Auditoría de la criptografía **y de los protocolos** que ofrecen tus servidores
**web**: versiones de TLS, suites de cifrado, grupos de intercambio de claves,
algoritmos de firma, el **certificado** (cadena, confianza, caducidad, revocación,
transparencia y —por DNS— **CAA** y **DANE/TLSA**), la **compresión** (el canal
CRIME), el **0-RTT** de TLS 1.3, la **capa HTTP** (HSTS, CSP, cookies,
redirecciones) y **todos los protocolos de aplicación** que expone: **HTTP/2**
(con sus SETTINGS y Rapid Reset), **HTTP/3** sobre QUIC (con el cifrado, el grupo
y los parámetros de transporte que negocia), **WebSocket seguro (wss)**, **SSE**,
**gRPC** y **mTLS** (autenticación por certificado de cliente). Clasifica cada
servidor como **seguro**, **aceptable**, **débil** o **inseguro**, indica si está
**preparado para post-cuántico**, y comprueba vulnerabilidades conocidas y
conformidad con las normas publicadas.

> El código está en inglés (el vocabulario propio de TLS y de seguridad) y esta
> documentación en castellano. La herramienta es **bilingüe** (`--lang en|es`):
> el asistente, la ayuda del comando y los informes salen en el idioma elegido.
> En los formatos legibles por máquina (JSON, CSV, SARIF, OpenMetrics) las claves
> y los valores enumerados (nota, veredicto, severidad, identificadores) se
> quedan en inglés; los títulos, las descripciones y las remediaciones salen en el
> idioma elegido.

---

> **English:** this manual is also available in [English](../en/README.md).

## Índice

- [Características](#características)
- [Requisitos e instalación](#requisitos-e-instalación)
- [Uso rápido](#uso-rápido)
- [Formas de indicar un objetivo](#formas-de-indicar-un-objetivo)
- [El asistente interactivo (--wizard)](#el-asistente-interactivo---wizard)
- [Idiomas (--lang)](#idiomas---lang)
- [Formatos de informe](#formatos-de-informe)
- [Reanalizar un informe guardado (`--reanalyse`)](#reanalizar-un-informe-guardado---reanalyse)
- [Las tres interfaces](#las-tres-interfaces)
- [La interfaz web](#la-interfaz-web)
- [La interfaz MCP](#la-interfaz-mcp)
- [Conformidad con estándares (NIST, FIPS, ENS, PCI DSS, CIS…)](#conformidad-con-estándares-nist-fips-ens-pci-dss-cis)
- [Preguntar por un identificador (`--explain`)](#preguntar-por-un-identificador---explain)
- [Plugins de detección](#plugins-de-detección)
- [Qué comprueba exactamente](#qué-comprueba-exactamente)
- [Lo que no se pudo medir: escaneo incompleto](#lo-que-no-se-pudo-medir-escaneo-incompleto)
- [Códigos de salida e integración en CI](#códigos-de-salida-e-integración-en-ci)
- [Referencia de opciones](#referencia-de-opciones)
- [Recetario: un ejemplo por opción](#recetario-un-ejemplo-por-opción)
- [Limitaciones y notas legales](#limitaciones-y-notas-legales)
- [Licencia](#licencia)
- [Guías de extensión incluidas](#guías-de-extensión-incluidas)

---

## Características

- **Cero dependencias.** Solo Python 3.9 o superior. Los registros TLS y la
  criptografía necesaria para enumerar lo que un servidor ofrece se implementan
  en el propio paquete —no se toman de OpenSSL—, así la misma sonda alcanza a un
  servidor antiguo que un OpenSSL moderno se negaría a hablar.
- **Enumera las cuatro dimensiones de TLS**: versiones (SSL 2/3, TLS 1.0–1.3),
  suites de cifrado, grupos de intercambio de claves y esquemas de firma.
- **Nota por servidor** (A+…F) y **veredicto** (seguro / aceptable / débil /
  inseguro), con la **fuerza de seguridad efectiva en bits** (NIST SP 800-57, el
  eslabón más débil).
- **Preparación post-cuántica**: detecta los híbridos (X25519MLKEM768 y otros).
- **Certificado a fondo**: cadena, coincidencia de nombre, fuerza de clave,
  confianza hasta una raíz del sistema, caducidad, revocación (OCSP/CRL/grapado),
  **transparencia (CT)** con verificación de firma de los SCT, y por DNS **CAA**
  y **DANE/TLSA** validados por **DNSSEC**.
- **Capa HTTP**: HSTS, CSP (analizada, no solo contada), cookies, redirección a
  HTTPS, contenido mixto, Subresource Integrity y CORS.
- **Todos los protocolos de aplicación**: HTTP/2, HTTP/3 (QUIC), WebSocket seguro
  (wss), SSE, gRPC y mTLS.
- **Vulnerabilidades conocidas** dirigidas por datos (POODLE, Sweet32, RC4,
  FREAK/Logjam, DROWN, BEAST, ROBOT, BREACH, Raccoon…) y **sondas activas** opcionales
  (`--active`: Heartbleed, CCS injection, el oráculo ROBOT, revocación real…).
- **Conformidad con 14 normativas** citadas de documentos reales (Mozilla, NIST,
  PCI DSS, BSI, ANSSI, ENS, CNSA, FIPS 140-3, ISO/IEC 27002 y los benchmarks CIS).
- **Nueve formatos de informe**: consola, texto, JSON, CSV, HTML, SARIF, el
  inventario criptográfico de PCI DSS 12.3.3 (Markdown), el inventario en CSV y
  OpenMetrics (Prometheus).
- **Preguntable** (`--explain`): qué es un identificador, cómo lo juzga la
  política, qué normativas se pronuncian sobre él y qué dicen exactamente, sin
  red y sin escanear nada.
- **Bilingüe** (`--lang en|es`), con un **asistente interactivo** (`--wizard`) y
  una **interfaz web** opcional en Docker.

---

## Requisitos e instalación

**Python 3.9 o superior. Nada más.** La herramienta no tiene dependencias en
tiempo de ejecución.

```bash
# Clonar y usar sin instalar, desde el propio repositorio
git clone https://github.com/CHANGEME/webServerCryptoChecker.git
cd webServerCryptoChecker
./web-crypto-checker example.com

# O instalarla (deja el comando `web-crypto-checker` en el PATH)
pip install .
web-crypto-checker example.com
```

El lanzador `web-crypto-checker` del repositorio permite usar la herramienta
**sin instalarla**; instalada, `pip install .` deja el mismo comando disponible.

---

## Uso rápido

```bash
# Un servidor en el 443
./web-crypto-checker example.com

# Varios a la vez, con más paralelismo
./web-crypto-checker web01 web02 api.example.com -c 4

# Un puerto distinto, y una ruta concreta
./web-crypto-checker example.com:8443
./web-crypto-checker https://example.com/login
```

Un escaneo produce, en la consola, un bloque por endpoint con su nota, veredicto,
versiones y suites ofrecidas, y los hallazgos con su severidad:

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

## Formas de indicar un objetivo

| Forma | Ejemplo | Puerto |
|---|---|---|
| Nombre DNS | `example.com` | 443 (o `-p`) |
| Nombre y puerto | `example.com:8443` | 8443 |
| URL con ruta | `https://example.com/login` | 443, ruta `/login` |
| URL http | `http://example.com` | 80 |
| IPv4 | `192.0.2.10` | 443 |
| IPv6 entre corchetes | `[2001:db8::1]:443` | 443 |
| IPv6 sin corchetes | `2001:db8::1` | 443 |
| Con usuario (se ignora) | `admin@example.com` | 443 |

Un host sin puerto se expande a **cada puerto de `-p`** (`-p 443,8443` → dos
objetivos). Un host que trae su propio puerto no se expande. El **SNI** por
defecto es el nombre del host; a una IP desnuda no se le manda SNI (lo prohíbe
RFC 6066), y `--sni` lo fuerza. Con `-f/--file` se leen objetivos de un fichero
(uno por línea, `#` para comentarios); ver [`examples/servers.txt`](../../examples/servers.txt)
y su [guía](../../examples/README.md).

Un nombre que ningún resolutor podría buscar —una etiqueta vacía (`a..b`), una de
más de 63 caracteres, un nombre de más de 253 o uno que IDNA no sabe codificar— es
un objetivo no válido: se avisa, sale en el informe como no escaneado, con el motivo,
y el resto del inventario se escanea. Si no queda ningún objetivo válido, se nombra
cada uno con su motivo y la ejecución acaba como error de uso (código 2), sin informe.
Un nombre que resuelve a más de 16 direcciones se escanea en las 16 primeras, y el
informe lo dice en una entrada de error del objetivo («resuelve a N direcciones; solo
se escanearon las 16 primeras»).

---

## El asistente interactivo (--wizard)

Si no te quieres aprender las opciones, el asistente (`-w` / `--wizard`) las
pregunta una a una —objetivos e inventario, SNI y puerto, normativas a evaluar,
formatos de salida y fichero, tiempos y concurrencia, almacén de confianza,
sondas activas, histórico y comparación, y plugins—, **muestra el comando** que
ha construido y ofrece lanzarlo:

```bash
./web-crypto-checker --wizard
./web-crypto-checker -w            # atajo
```

Su **primera** pregunta es qué hace la ejecución, porque de esa respuesta depende
qué otras preguntas tienen sentido:

```
Primero, qué hace esta ejecución:
¿Escanear servidores o volver a juzgar informes guardados?
  1) escanear servidores ahora
  2) volver a juzgar informes guardados con la política de hoy (sin red)
```

Si respondes `2`, en vez de objetivos te pide los informes guardados (una ruta
por línea, una línea vacía cierra la lista y hace falta al menos uno) y **se
salta todo lo que solo tiene sentido en un escaneo en vivo**: objetivos e inventario,
SNI y puerto, tiempos de espera, concurrencia, reintentos, sondas activas y
almacén de confianza. Lo que sí compone con un reanálisis se sigue preguntando:
el fichero de política, los perfiles de conformidad, el idioma, los formatos, el
fichero de salida, las puertas de salida (`--fail-on`, `--require-profile`), la
comparación con una línea base, los plugins y la presentación. Nunca ofrece
`--history`: un reanálisis no ha medido nada, así que su entrada no pinta nada en
una serie de escaneos, y la CLI rechaza la combinación de plano. El comando que
construye por esa rama es un comando `--reanalyse` normal y corriente, y se
guarda y se repite igual que cualquier otro.

El asistente **no escanea nada por su cuenta**: ensambla el `argv` exacto que
usaría una invocación normal, lo imprime como una orden copiable y se la pasa a
la propia CLI. Así lo que muestra y lo que ejecuta son lo mismo por construcción,
y el comando impreso se puede **guardar y volver a lanzar** después sin el
asistente. El comando que construye termina en `--lang`, para que copiado a otra
máquina produzca el mismo informe. Necesita un terminal interactivo (si la
entrada no es un TTY, sale con un aviso).

---

## Idiomas (--lang)

La herramienta es **bilingüe**: inglés (por defecto) y español de España. Todo
lo que lee una persona sale en el idioma elegido: el **asistente** (`--wizard`),
la **ayuda completa de la CLI** (`--help`: la descripción, la ayuda de cada
opción y las metavariables), el **cuerpo de los informes** legibles (los
formatos `console`, `text` y `html`) y los **diagnósticos del propio comando**
(los avisos, los errores de uso y las líneas de progreso que van a la salida de
error). En esos diagnósticos se traduce la frase; los **datos** que lleva dentro
—una ruta, un identificador, el nombre de un formato o de un perfil, el texto de
una excepción del sistema— viajan tal cual. El idioma se elige así:

```bash
./web-crypto-checker example.com --lang es      # español
./web-crypto-checker example.com --lang en      # inglés (por defecto)
```

Si no se pasa `--lang`, se elige el español cuando el **locale** del sistema es
español (`LANG`/`LC_ALL`/`LC_MESSAGES` empieza por `es`); en cualquier otro caso,
inglés. `--lang` manda siempre sobre el locale, y admite formas como `es_ES` o
`en-GB` (se toma el prefijo); un idioma desconocido avisa y deja el inglés. El
**inventario criptográfico** (`inventory`) es un documento para un auditor y sale
en el idioma elegido. Los **formatos legibles por máquina** (JSON, SARIF,
CSV, `inventory-csv`, OpenMetrics) conservan sus **claves y valores enumerados**
(nota, veredicto, severidad, identificadores de hallazgo y de vulnerabilidad) en
inglés sea cual sea el idioma: son un contrato para herramientas. Los títulos, las
descripciones y las remediaciones que llevan dentro sí salen en el idioma elegido,
porque son prosa para personas. Las palabras
del armazón de `argparse` (`usage:`, `options:` y los errores de sintaxis) también
quedan en inglés, porque Python no trae su traducción.

---

## Formatos de informe

Un escaneo, **nueve formatos**. Se eligen con `--format`, que se puede repetir y
admite comas (`--format json --format html` y `--format json,html` piden lo mismo;
el nombre no distingue mayúsculas y `txt` es `text`, como en las herramientas
hermanas). Un nombre desconocido es un error de uso (código `2`). Se escriben con
`-o`, que es el nombre base: cada formato añade su extensión y se crean los
directorios que falten. **Varios formatos necesitan `-o`** (en la pantalla no se
sabría dónde acaba un documento y empieza el siguiente), y `-o -` es la salida
estándar:

| Formato | `--format` | Para qué |
|---|---|---|
| Consola | `console` | La salida legible por defecto, un bloque por endpoint. |
| Texto | `text` | Resumen en texto plano, sin color. |
| JSON | `json` | El informe completo, legible por máquina. |
| CSV | `csv` | Una sola tabla que abre con las columnas comunes `target,kind,id,title,severity,status,detail,remediation` y sigue con las propias (`ip`, `scan_status`, `grade`, `verdict`, etiqueta, puntuación, fuerza, poscuántico, versiones, caducidad del certificado, revocación, referencias). `kind`: `finding` y `vulnerability` (con su severidad y, en `detail`, todos sus elementos o su evidencia, unidos con «; »), `profile` (una por normativa evaluada en cada extremo: el id tal cual, el estado `pass`/`fail`/`not-assessed` en `status`, sin severidad ni solución, y en `detail` cada incumplimiento como `elemento (motivo)` y luego cada requisito «sin comprobar: …»), `ok` (extremo sin hallazgos ni vulnerabilidades, además de sus filas `profile`) y `error` (`detail` = el error, en el idioma pedido). Un objetivo que no se pudo escanear da **solo** su fila `error`, sin filas `profile`; una normativa pedida que no se pudo evaluar en ningún objetivo tiene, tras las filas de los objetivos, una fila `profile` con `target` vacío, `not-assessed` y su motivo («sin comprobar: …»). Por objetivo, primero `error` u `ok`/`finding`/`vulnerability` y después sus filas `profile`; líneas RFC 4180 terminadas en CRLF, sin línea en blanco final. Para hojas de cálculo. |
| HTML | `html` | Un informe navegable y autocontenido. |
| SARIF | `sarif` | Para la vista de code-scanning de un forge (GitHub/GitLab); cada regla lleva descripción, solución y enlace (la ficha de NVD si solo hay una CVE), cada resultado su `partialFingerprints` y la ejecución sus `invocations`; una normativa incumplida es un resultado `warning` `profile/<id>` y una sin evaluar un `note` (una que se cumple no da resultado), con el mensaje `<Nombre>: <estado> — <detalle>` (el detalle del CSV, con lo no comprobado dicho como tal; un objetivo que no se pudo escanear no tiene resultados de normativa: sale en las notificaciones de la ejecución con su error, en el idioma pedido, y `executionSuccessful` es `false`; el estado, `cumple`/`incumple`/`sin evaluar`, igual que en consola, texto y HTML; la regla es `warning` solo si alguno de sus resultados lo es); el de un hallazgo lleva todos sus elementos y el de una vulnerabilidad toda su evidencia. |
| Inventario criptográfico | `inventory` | El documento de **PCI DSS v4.0.1 12.3.3** en Markdown, en el idioma elegido: alcance y exclusiones, sistemas, cada versión, suite, grupo, firma y clave en uso con su situación y dónde se usa, lo que requiere acción, la preparación poscuántica, la estrategia de respuesta y la conformidad por normativa. El mismo documento que la herramienta hermana de SSH. |
| Inventario CSV | `inventory-csv` | Una fila por endpoint (nota, veredicto, versiones, certificado, clave, HSTS, poscuántico, protocolos, CAA), para una hoja de cálculo o un CMDB. Era `inventory` hasta que ese nombre pasó al documento. |
| OpenMetrics | `openmetrics` | Métricas para Prometheus: por extremo, accesible, puntuación, vulnerable, fuerza en bits, poscuántico, días hasta la caducidad del certificado, hallazgos y vulnerabilidades por severidad y conformidad con cada perfil; por ejecución, los totales, la duración, la política, si se lanzaron las sondas activas y se consultó la revocación, y los extremos por perfil y estado. |

```bash
# JSON y HTML de una sola pasada
./web-crypto-checker -f inventario.txt --format json,html -o auditoria
# → auditoria.json y auditoria.html
```

`console` significa **la pantalla**: con `-o` el informe de consola sigue
saliendo por la salida estándar y **nunca** se escribe a un fichero (para eso
está `--format text`, que da la versión en texto plano). Los demás formatos van
a `<base>.<extensión>` y cada fichero escrito se anuncia con una línea
«Escrito &lt;fichero&gt;» por la salida de error. Si pides `-o` y solo `console`,
no se escribe nada y un aviso lo dice.

Los formatos legibles por persona (consola, texto, HTML e inventario) dicen
**arriba lo que no se comprobó**: que las sondas activas no se lanzaron (y con
ellas la consulta de revocación), que la validación de la cadena estaba
desactivada (`--no-trust`) o con un almacén sin raíces, qué objetivos se
midieron a medias y qué normativas pedidas quedaron **sin evaluar en ningún
objetivo** porque no se pudo escanear ninguno al que se apliquen (nombradas por su
nombre oficial; el HTML no sugiere entonces un `--profile` que ya se dio). Un
informe que calla lo que no miró lo da por limpio. Los formatos máquina lo dicen
también, con los mismos códigos (`active_probes`, `revocation`, `chain_trust`,
`incomplete_targets`, `profiles`): el JSON, en la clave de primer nivel
`not_checked` y, con cada normativa, en `unassessed_profiles` (su `id`, `name`, `status`
`not-assessed` y, en `detail`, el motivo con la marca «sin comprobar: », en el idioma del
informe); el CSV, con una fila `profile` sin `target` por cada una, tras las de los objetivos; el SARIF, también
con una notificación `profiles-not-assessed`; además de `trust_validation` (`system`, `bundle`, `empty` u
`off`) y `active_probes` dentro de `report`; el SARIF, en las propiedades de la
ejecución (`notChecked`, `activeProbes`, `trustValidation`, `incompleteTargets`);
OpenMetrics, con `…_scan_active_probes` y `…_scan_revocation_checked` (1 solo con
`--active`), y el CSV, por extremo, en la columna `revocation`, delante de
`references`: `good`, `revoked` o `unknown` si se preguntó al *responder* OCSP o
a la CRL, `stapled:<estado>` si solo se leyó la grapa, y `not_checked` si no se
supo nada.

**Listas largas.** Todo aviso o línea que vale para el escaneo entero y enumera
servidores u objetivos nombra **como mucho los cinco primeros** y cuenta el resto
con «y N más» («and N more» en inglés): los objetivos medidos a medias, los
certificados sin comprobar del calendario de caducidad, dónde se aplica cada
cambio del plan y para quién está escrito, quién incumple o no pudo evaluarse en
cada normativa, «Arregla primero», los hallazgos más frecuentes y las
vulnerabilidades más extendidas, los informes y extremos del reanálisis, y en el
inventario «dónde se usa», los servidores preparados para poscuántica y quién no
cumple cada normativa. Igual en consola, texto, HTML, inventario y la web. Los
**recuentos** siguen siendo completos (`40 extremos`, `cumple: 0/40`), el
**detalle por objetivo** también, en todos los formatos (cada extremo con todos
sus hallazgos, sus elementos, la evidencia de cada vulnerabilidad y todos sus
incumplimientos; en SARIF, el mensaje de cada resultado lleva su título seguido de
todos sus elementos o su evidencia), y los formatos máquina —JSON, CSV, las
propiedades del SARIF— llevan todos los nombres. Una sola función,
`web_crypto_checker/reporting/lists.py`, fija el tope; todo pasa por ella, y el
texto es siempre el mismo («y N más», también tras los informes del reanálisis).
En una lista en línea va al final de la frase; en una lista con viñetas (HTML,
web), en una línea propia tras la lista, nunca como una viñeta más.

Los tres formatos legibles por persona (consola, texto, HTML) siguen **el mismo
orden**: identidad del objetivo · nota, puntuación y veredicto · «nota X por:» ·
fuerza de seguridad → **Hallazgos** → **Vulnerabilidades** → **Configuración
sugerida** → **Conformidad con normativas** → **Detalle técnico** (versiones,
suites, grupos, firmas, extensiones, certificado, DNS y HTTP). Lo que hay que
hacer va antes de lo que se observó.

Los tres responden a «qué está mal y qué hago» sin abrir nada más:

- **Resumen**: la consola (y el texto) abre con una tabla de una fila por
  extremo —nota, puntuación, veredicto, fuerza y preparación poscuántica—, los
  contadores del parque y los hallazgos por severidad; el HTML lo hace con sus
  tarjetas. Tras «Arregla primero» siguen **Vulnerabilidades más extendidas** y
  **Conformidad por perfil** (cuántos extremos cumplen cada perfil evaluado,
  quién lo incumple y qué le objeta, y quién no se pudo evaluar), también en la
  consola. Con `--notes`, cada extremo cierra con **Notas de la política**: lo que
  la política dice de cada versión, grupo, firma y clave que ofrece.

- **Arregla primero**: al principio, los cinco hallazgos y vulnerabilidades
  peores de todo el escaneo (solo severidad alta o crítica, del peor al menos
  grave; dentro de una severidad, las vulnerabilidades confirmadas antes que las
  leídas de la versión, y nunca las indeterminadas ni las de cliente), cada uno
  con su objetivo; si no hay ninguno (o no se pudo escanear nada), la sección no
  sale: solo aparece si hay algo que arreglar, en los informes y en la web. Con varios objetivos sigue
  **Hallazgos más frecuentes**: cuántos objetivos comparten cada hallazgo,
  nombrado por su título con el identificador entre paréntesis (igual las
  vulnerabilidades más extendidas).
- **Plan de remediación del parque**: con **más de un objetivo**, una sección
  propia tras el resumen y antes del detalle por objetivo, que agrupa el trabajo
  por **el cambio a aplicar** en vez de por servidor —en sesenta máquinas la
  pregunta no es qué es lo peor, sino *qué cambio cierra más cosas*—. Las
  entradas agrupan por la línea de configuración de la recomendación (lo que no
  es una línea agrupa por su propio texto, y un hallazgo con solución que
  ninguna recomendación cubre agrupa por su propia solución, así que nada con
  arreglo se queda fuera). Las entradas van **numeradas**, de peor a menos
  grave, para que «las tres primeras» sea algo que un ticket pueda decir. Cada
  entrada da el cambio, qué cierra (un hallazgo y su gravedad, o cuántos
  hallazgos y el peor de ellos), dónde se aplica (los cinco primeros objetivos
  por nombre y el resto contado: «… y 12 más») y **el comentario de la recomendación**, que
  va siempre: una línea que alguien puede pegar sin que nadie le diga qué se
  deja de admitir es justo lo que esta sección no debe producir, así que una
  línea sin comentario no entra en el plan (y el hallazgo que cerraría vuelve
  por su propia solución). Ese comentario nombra lo que deja de admitir *un*
  servidor, y los servidores no coinciden; cuando los de una entrada no dicen lo
  mismo, la entrada añade una línea que dice **de quién es el aviso** que se
  muestra y que hay que leer el bloque de cada servidor antes de desplegar el
  cambio. Cuando todos coinciden no dice nada: un aviso que sale siempre es un
  aviso que nadie lee. Si la cabecera `Server` de algún servidor no identificó
  el software, el plan lo nombra: para él la línea está escrita para nginx (en
  el JSON, `unidentified_software`). El orden es estable —gravedad peor, luego hallazgos
  cerrados, luego objetivos, luego el texto del cambio—, de modo que dos
  ejecuciones sobre los mismos datos dan el mismo informe.
  `--no-config-suggestions` lo omite en consola y HTML; el informe de texto lo
  lleva siempre, y el JSON lo lleva en `remediation_plan` (el cambio, su
  comentario y de qué objetivo es, el recuento por gravedad y todos los
  objetivos, sin colapsar). Esa clave **está siempre** y es una lista vacía
  cuando no hay plan —un solo objetivo, o `--no-config-suggestions`—, así que
  quien la consuma nunca tiene que distinguir «falta la clave» de «no hay nada
  que hacer». El CSV, el SARIF, el inventario y OpenMetrics no cambian: son por
  hallazgo o por endpoint.
- **Calendario de caducidades**: tras el plan y antes del detalle por objetivo,
  una sección que contesta a la pregunta que hasta ahora no contestaba nadie:
  *¿qué se me caduca en los próximos noventa días?* Un hallazgo avisa de un
  certificado caducado cuando ya es tarde; esto es la lista, sacada de **todos**
  los endpoints a la vez y ordenada por fecha en vez de por gravedad. Lleva la
  **hoja y los intermedios** de la cadena que sirve el servidor y también los de
  la **cadena alternativa** de un despliegue de doble certificado, que es
  precisamente donde una caducidad se esconde. Cada entrada dice **qué** caduca
  (el papel del certificado y su asunto), **dónde** (el endpoint) y **cuándo**
  (la fecha en UTC), con los días que quedan; lo ya caducado va **delante** y
  marcado `[CADUCADO]`, con los días que lleva vencido. La ventana es
  [`--expiry-window DÍAS`](#referencia-de-opciones), 90 por defecto. La sección **se dibuja
  siempre**, también cuando no hay nada: «nada caduca en esta ventana» es la
  prueba de que la comprobación se hizo, y su ausencia dejaría al lector
  adivinando si se miró. Los días se cuentan **desde el instante en que se
  observó cada endpoint**, no desde hoy, que es la misma referencia con la que se
  juzga el certificado (ver [`--reanalyse`](#reanalizar-un-informe-guardado---reanalyse)):
  así un informe reanalizado no se contradice a sí mismo declarando válido en su
  bloque un certificado que el calendario da por vencido. El JSON lo lleva en
  `expiring` —una lista con `what` (`leaf`, `intermediate`, `alternate`,
  `alternate-intermediate`), `subject`, `target`, `not_after`, `expires_on`,
  `days_remaining` y `expired`—, siempre presente y vacía cuando no hay nada, más
  `expiry_window_days` con la ventana usada. El CSV y el SARIF no cambian: son
  por hallazgo.
- **Qué decide la nota**: bajo la nota y el veredicto de cada objetivo, una
  línea con lo que la limita («nota F por: el certificado ha caducado»; «nota
  A+: sin limitaciones»), sacada de los topes activos (también los de
  vulnerabilidad confirmada, ataque confirmado por sonda, compresión, falta de
  RFC 5746 y certificado sin leer), del transporte en claro, de un certificado
  alternativo inválido y de la clase que fija el veredicto, con los motivos
  separados por «; ».
  Cómo se llega a cada nota, con ejemplos: [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md).
- **Hallazgos del peor al más leve**, cada uno con su descripción, los
  elementos afectados, la **Solución** y las referencias. El orden lo fija el
  escaneo una sola vez, así que es el mismo en todos los formatos (también en
  CSV, SARIF y JSON).
- **Configuración sugerida (nginx / Apache)**: bajo los hallazgos de cada
  objetivo, un bloque listo para pegar que cierra los hallazgos presentes
  —`ssl_protocols`, `ssl_ciphers` (solo con nombres OpenSSL verificados: un
  conjunto que la herramienta no sabe nombrar se cita en el comentario y nunca
  se emite), `ssl_ecdh_curve`, `ssl_prefer_server_ciphers`, `ssl_stapling`,
  `ssl_early_data`, `ssl_dhparam`, las cabeceras `add_header … always` y la
  redirección 301, con sus equivalentes de Apache— y, sobre cada línea, un
  comentario que dice si es seguro aplicarla, qué retira y qué no cierra. La
  línea de suites nombra **todo** lo que deja fuera, con las `acceptable` en una
  frase aparte. Si hoy el servidor no ofrece nada de lo que conserva una línea,
  el comentario lo dice y pide aplicarla solo si su biblioteca TLS admite lo que
  hace falta (TLS 1.2, ECDHE con AES-GCM…); si no, actualizarla antes. Lo
  que no es configuración (el certificado, la CSP de la aplicación, las
  cookies, el contenido mixto) va como comentario. El software se toma de la
  cabecera `Server`; si no se reconoce, el bloque es para nginx y lo dice.
  `--no-config-suggestions` lo omite en consola y HTML; el informe de texto lo
  lleva siempre.

Además, `--compare` contrasta el escaneo con un informe JSON anterior y muestra
lo que cambió: endpoints nuevos o desaparecidos, movimiento de nota, hallazgos y
vulnerabilidades nuevos o resueltos, **algoritmos añadidos o retirados** (por
clase: versiones, suites, grupos, firmas) y **cambio de huella del certificado**
—en un servidor que nadie reemitió, una huella nueva es motivo para parar y
averiguar por qué—. Con `--fail-on-regression` una regresión falla la ejecución,
y un endpoint **nuevo** que resulta inseguro cuenta como regresión (crecer no
empeora el parque; exponer un servidor roto más, sí). Un endpoint que en uno de
los dos escaneos **no se pudo medir entero** (incompleto) sale «no comparable» y
no se da nada por mejorado, resuelto ni retirado; si el incompleto es el escaneo
actual, `--fail-on-regression` falla, porque no puede demostrar que no hay
regresión. El histórico guarda la marca (`"incomplete"`), `--history-report`
pinta esa nota con `*` y la cuenta como «no comparable», nunca como mejora ni
empeoramiento. Y `--history` añade el
escaneo a un histórico (JSON Lines, una línea por endpoint) sin imprimir nada;
`--history-report` enseña la nota de cada endpoint en el tiempo y cómo se movió
el parque. El histórico se lee con tolerancia: una línea vacía, cortada o de otra
herramienta se salta, y un escaneo que se añade tras una línea cortada empieza en
una línea propia en vez de pegarse a ella. Cuando un documento sale por la salida
estándar (JSON, SARIF, HTML, CSV, inventario, OpenMetrics), los bloques de
`--compare` y `--history-report` van a la salida de error, para que el documento
siga siendo válido; detrás de `console` o `text` van por la salida estándar.

---

## Reanalizar un informe guardado (`--reanalyse`)

Cuando sale un CVE o cambia una norma, la pregunta es si el parque sigue
aprobando, y hasta ahora la única forma de contestarla era **volver a escanear**,
que exige acceso, permiso y una ventana. Pero el JSON no guarda solo los
veredictos: guarda **lo que se vio en el cable**, que es la materia prima con la
que se hicieron. Así que se pueden rehacer, desde el fichero, con la política y
los perfiles de hoy, sin abrir una sola conexión.

```bash
./web-crypto-checker --reanalyse auditoria-de-marzo.json --format html -o hoy
```

Acepta varios informes (`--reanalyse` es repetible) y los funde en uno solo, igual
que varios objetivos: la unidad es el parque, no el fichero. Compone con
`--profile`, `--lang`, `--format`, `-o`, `--fail-on` y `--require-profile`. Es
**incompatible** con dar objetivos o `--file` —no escanea nada, así que no tiene
nada que escanear—: darle ambos sale con código `2` explicando por qué. Y no
escribe en el histórico (`--history`, `--history-report`): una entrada
reanalizada entraría en la serie como si acabara de correr un escaneo, y la
tendencia dejaría de decir lo que dice, así que también sale con código `2`.

El [asistente](#el-asistente-interactivo---wizard) lo ofrece en su primera
pregunta, y construye el comando sin ninguna de esas combinaciones prohibidas.

El uso que más vale es enfrentarlo consigo mismo:

```bash
./web-crypto-checker --reanalyse auditoria-de-marzo.json --compare auditoria-de-marzo.json
```

A la izquierda, lo que la política de hoy dice de aquellas observaciones; a la
derecha, el veredicto que quedó registrado entonces. Lo que se mueva entre los dos
es **el cambio de política**, aislado del paso del tiempo y del cambio del
servidor.

### Las dos reglas de honradez

Son la parte importante, y por eso están antes que ninguna otra cosa en el informe:

1. **Un informe reanalizado nunca se puede confundir con uno recién escaneado.**
   Todos los formatos legibles abren con una cabecera que lo dice, con el fichero
   de origen y **la fecha del escaneo original**; el JSON lo lleva en
   `reanalysed_from`. Una auditoría fechada hoy sobre observaciones de hace seis
   meses, sin decirlo, es una mentira con formato de informe.
2. **Lo que no se puede recalcular se declara, no se omite.** Si el informe
   guardado no trae una observación que hoy haría falta —porque la sonda no se
   ejecutó entonces, o porque el esquema de entonces no la registraba—, ese juicio
   sale marcado como **sin reevaluar**, jamás como «limpio». Ojo con
   [`--active`](#ajustar-el-escaneo): Heartbleed, la inyección de CCS, ROBOT y la
   renegociación las contesta un handshake fabricado, nunca un fichero, así que un
   reanálisis las declara siempre: arrastra tal cual lo que midiera el escaneo
   original, o avisa de que su silencio no significa nada.

Un `schema_version` desconocido —o más nuevo que el que entiende esta versión— se
**rechaza** diciendo cuáles lee (hoy, `1.0`, `1.1`, `1.2` y `1.3`). Un documento que esta versión
no puede leer entero no se juzga a medias: parecería completo faltándole evidencia.

Un detalle que conviene saber: el certificado se juzga **en el instante en que se
observó**, no hoy. Si se juzgara con la fecha de hoy, cualquier informe viejo
saldría lleno de caducidades que no tienen nada que ver con la política que se
quería poner a prueba; lo que haya caducado desde entonces lo dice un escaneo
nuevo, que es justo para lo que sirve.

---

## Las tres interfaces

La misma auditoría se ofrece de tres formas, con idéntico resultado:

- **CLI** — la línea de órdenes de este manual (`./web-crypto-checker`).
- **MCP** — un servidor JSON-RPC 2.0 por *stdio* para agentes, con
  `web-crypto-checker-mcp` (o `python -m web_crypto_checker.mcp`). Expone la
  herramienta `scan` (que toma el `argv` de la CLI, salvo las opciones con ficheros) más `help`,
  `list_profiles`, `list_plugins`, `list_vulnerabilities` y `show_policy`.
- **Web** — una interfaz web de un solo escaneo con `python -m web_crypto_checker.web`
  (endurecida: cabeceras de seguridad, cola de trabajos con techo, y un token
  opcional). El `docker-compose.yml` la levanta en contenedor.

## La interfaz web

Una forma **adicional** de usar la herramienta, no un sustituto: el mismo
`scan()`, evaluando las mismas normativas, y el mismo `render()` —el resultado se
ve **en la propia página** y el informe se descarga en **cualquiera de los nueve
formatos**, en inglés o en castellano—, desde un formulario. Cero dependencias
también aquí: el servidor es `http.server` de la biblioteca estándar.

```bash
# En local (por defecto escucha solo en 127.0.0.1:8443)
python3 -m web_crypto_checker.web
# → http://127.0.0.1:8443/

# En contenedor, de un tirón (usa docker-compose.yml de la raíz)
make web-up      # docker compose up -d --build → http://localhost:8443/
make web-logs    # sigue el log
make web-down    # para y limpia
```

**Qué se ve.** El formulario es corto: los objetivos (host, host:puerto, URL
`https://`, IP o `[IPv6]:puerto`), una sola lista de normativas con dos casillas
por fila (**evaluar** y **exigir**, más «Todas las normativas») y el botón. El
resto va plegado en «Opciones avanzadas»: puertos por defecto (una lista, como
`-p`), SNI, tiempo de espera, concurrencia, reintentos, familia IP, servidores
DNS para CAA, DANE y el registro HTTPS, la presentación del informe (solo el
resumen y las notas de la política, que afectan a las descargas de consola y
texto; sin la configuración sugerida de nginx/Apache; la ventana del calendario
de caducidades) y un inventario pegado, con etiquetas y comentarios como en un
fichero de `-f`.

Al escanear, un panel de progreso dice «n de N» y qué objetivos han terminado (y
lo anuncia a los lectores de pantalla). Al acabar, el resultado se ve **en la
misma página**:

- tarjetas con los extremos alcanzables, los inalcanzables (en rojo, con el
  motivo), la peor nota con la puntuación media y el estado de las normativas
  **exigidas**: `incumple` si algún extremo incumple alguna, `sin evaluar` si
  alguno la dejó sin evaluar o algún objetivo no se pudo escanear (nunca se da por
  cumplida lo que nadie miró), y `cumple` solo si todas se cumplen en todos
  (evaluar una normativa no la exige: solo «exigir» da el escaneo por fallido,
  como `--require-profile`);
- «Arregla primero», los cinco hallazgos y vulnerabilidades críticos o altos
  que hay que atender antes;
- cada lista del resultado (inalcanzables, escaneo incompleto, normativas no
  cumplidas, «Arregla primero») nombra como mucho cinco y termina en «y N más»,
  igual que los informes; la etiqueta de cada escaneo en el historial de la
  sesión, también;
- un botón por formato de descarga, con una línea que dice para qué sirve cada
  uno; cada formato se descarga con su nombre (`web-crypto-checker-<id>.console.txt`,
  `….txt`, `….inventory.md`…), sin que dos choquen;
- el **informe HTML completo**, el mismo que da `--format html`, dentro de un
  marco aislado (`sandbox`).

**Configuración del servidor.** Al final de la página, una sección dice lo que
fija quien administra la web y no se cambia desde el formulario: las sondas activas, la validación de la cadena de certificados, el rechazo de direcciones privadas y reservadas y el token de acceso. Cada
ajuste lleva su estado («Activado»/«Desactivado», con texto), qué supone para tus
escaneos y, en letra pequeña, la variable de entorno con que lo cambia el
administrador. Si las sondas activas no se lanzaron, el resultado y el informe lo dicen: lo que
solo ellas detectan queda sin evaluar, no superado. La validación de la cadena
sale activada solo si el almacén de confianza tiene raíces, y dice cuántas. El informe completo se lee también en un móvil: las cadenas
largas (huellas, nombres de algoritmo, URL) se parten, las tablas se desplazan
dentro de su propia caja (las de algoritmos pasan a tarjetas) y los bloques de
configuración se desplazan solos.

Cambiar de idioma (EN/ES, arriba a la derecha) no pierde nada de lo marcado, y
si hay un resultado en pantalla lo vuelve a mostrar en el idioma nuevo: el
servidor juzga otra vez las mismas observaciones, sin volver a escanear. Los
escaneos de la sesión quedan en una lista para volver a cualquiera de ellos
(mientras el servidor los conserve: los últimos 64). La página sigue el modo
claro u oscuro del sistema y se usa en un móvil. El JSON que se descarga lleva en
`command_line` la orden de la CLI que hace el mismo escaneo.

**El API.** `GET /api/meta` (idiomas, normativas, formatos con su descripción y
las opciones con sus límites), `POST /api/scan` (lanza un escaneo y devuelve su
identificador), `GET /api/scan/<id>` (progreso y, al terminar, el resumen),
`GET /api/scan/<id>/view` (el informe HTML en línea) y
`GET /api/scan/<id>/report?format=` (las descargas); todas admiten `?lang=`. Toda
negativa es `{"error_code", "message"}`, con el mensaje en el idioma de la
petición. `GET /healthz` responde `ok` sin token y sin leer disco (para las
sondas y el `HEALTHCHECK` del Dockerfile), y `HEAD` funciona en `/` y
`/healthz`. El contrato completo está en `web_crypto_checker/web/README.md`.

**Token.** Con `WEB_CRYPTO_CHECKER_WEB_TOKEN` puesto, se abre la página una vez
con `#token=…` (en el fragmento, que el navegador no manda al servidor): la
página lo guarda para esa pestaña, lo quita de la barra de direcciones y lo manda
siempre en la cabecera `X-Auth-Token`, también en las descargas y en el informe.
Nunca viaja al servidor en una URL, así que no queda en el registro de accesos
de un proxy.

**Acceso abierto por defecto (sin token, sin usuarios, sin registro).** Es lo más
cómodo para un despliegue interno: cualquiera que alcance el puerto la usa. El
token es el **único interruptor** que la cierra —ponlo y cada petición de `/api`
exigirá `X-Auth-Token` (comparación en tiempo constante, byte a byte):

```bash
# Abierta, en tu LAN interna (lo que hace `make web-up` sin más)
docker compose up -d --build

# Cerrada con token
WEB_CRYPTO_CHECKER_WEB_TOKEN=un-secreto docker compose up -d
```

Lo que en la CLI son opciones de despliegue entra por **variables de entorno y
volúmenes**, no por el formulario (así ningún secreto ni decisión peligrosa viaja
por el navegador):

| Variable | Qué hace |
|---|---|
| `WEB_CRYPTO_CHECKER_WEB_TOKEN` | Exige `X-Auth-Token` en cada petición de `/api`. Vacío = abierta. |
| `WEB_CRYPTO_CHECKER_WEB_BLOCK_PRIVATE` | Rechaza todo host que resuelva a direcciones privadas/loopback/reservadas: los objetivos y los servidores DNS de la petición, y, durante el escaneo, las URL de OCSP, CRL y AIA del certificado y las delegaciones DNS que nombra el servidor escaneado. La comprobación previa al escaneo busca los nombres en paralelo (32 a la vez como mucho) y en 5 s en total: un objetivo sin respuesta a tiempo se comprueba de nuevo dentro del escaneo, sobre las direcciones a las que se conecta, y un servidor DNS sin respuesta a tiempo se rechaza. |
| `WEB_CRYPTO_CHECKER_CONFIG` | Política propia (la misma variable y el mismo orden de búsqueda que la CLI). |
| `WEB_CRYPTO_CHECKER_WEB_PLUGIN_DIR` | Directorios de plugins (equivale a `--plugin-dir`). |
| `WEB_CRYPTO_CHECKER_WEB_CA_BUNDLE` | PEM de raíces propias (equivale a `--ca-bundle`). |
| `WEB_CRYPTO_CHECKER_WEB_NO_TRUST` | No validar la cadena (equivale a `--no-trust`). |
| `WEB_CRYPTO_CHECKER_WEB_ALLOW_ACTIVE` | Habilita las sondas activas (**desactivadas** por defecto). |

### Seguridad de la web

La capa web está endurecida y hay pruebas que lo fijan (`tests/test_web*.py` y
`tests/test_egress.py`): topa todo lo que un anónimo podría inflar (tamaño del
cuerpo, número de objetivos y de puertos, concurrencia, timeout, reintentos y
escaneos simultáneos), añade cabeceras defensivas (`nosniff`, `X-Frame-Options:
DENY`, una CSP estricta, `Referrer-Policy: no-referrer`), descarga los informes
como adjuntos, compara el token en tiempo constante y byte a byte (una cabecera
con caracteres no ASCII es un `401`, no un fallo) y **escapa** todo lo que
controla el servidor escaneado (un banner hostil no puede inyectar script). El
informe en la página va **aislado**: `/api/scan/<id>/view` lleva su propia CSP
con `sandbox` (un origen opaco, sin acceso a la página ni al token) y solo se
puede enmarcar desde el mismo origen; la página lo pinta desde un `blob:` que ha
pedido con la cabecera del token. Ni 64 conexiones ociosas ni 64 clientes que
piden la página y no la leen la dejan sin servicio (cada petición tiene 15 s para
llegar entera, cada respuesta 60 s para escribirse, una conexión sirve una sola
petición y, con el cupo lleno, una conexión nueva desplaza a la que más tiempo
lleva esperando o a una cuya respuesta lleva 5 s bloqueada), ni un escaneo puede ocupar su
ranura más de una hora, y se puede detener desde la página; un escaneo cancelado (por su
dueño o por esa hora) que no se detiene en 30 s se marca abandonado (un error que se dice) y
devuelve su ranura. Las sondas activas están **desactivadas** salvo
que un despliegue las habilite: un servicio abierto que lanza tráfico ofensivo
contra cualquier host es un amplificador de abuso.

Dos cosas no se arreglan en el código, solo en el **borde del despliegue**:

1. **Escanear hosts arbitrarios es la función de la herramienta.** Publicada sin
   token es una máquina de SSRF: ciérrala con el token, activa
   `WEB_CRYPTO_CHECKER_WEB_BLOCK_PRIVATE=1` (rechaza toda dirección que no sea
   globalmente alcanzable —privadas, de bucle, de enlace, el espacio compartido
   100.64.0.0/10 del CGNAT, fec0::/10 y las IPv4 incrustadas en IPv6—, también en
   los hosts que el propio servidor escaneado hace contactar: OCSP, CRL, AIA,
   delegaciones DNS y su *glue*, y en los servidores DNS del formulario, que se
   fijan a la dirección comprobada; la herramienta no sigue redirecciones HTTP) y,
   para la garantía dura,
   arráncala **sin ruta de red** a tus rangos internos (un cortafuegos de salida
   es lo único infalible; el filtro de la app solo lo aproxima).
2. **`http.server` es el servidor básico de la stdlib**, no un borde endurecido:
   para internet, ponla **detrás de un proxy inverso** que termine TLS, limite la
   tasa y rechace peticiones malformadas.

> En una frase: trátala como herramienta **interna** salvo que hayas puesto
> token/filtro **y** un proxy con TLS delante.

---

## La interfaz MCP

Una **tercera** forma de usar la herramienta, junto a la línea de órdenes y la
web, para que la maneje un **modelo de lenguaje**: un servidor **MCP** (*Model
Context Protocol*). El mismo `scan()` y el mismo `render()` que las otras dos,
hablados por **JSON-RPC 2.0 sobre stdio** —un mensaje JSON por línea, el
transporte stdio de MCP—. Cero dependencias también aquí: solo la biblioteca
estándar, **sin SDK ni framework**.

### Requisitos

**Python 3.9 o superior. Nada más** —igual que la CLI—. El servidor MCP no
necesita red para arrancar, ni claves, ni un fichero de configuración propio: se
lanza, habla JSON-RPC por su entrada/salida estándar y hereda el entorno del
cliente que lo arranca.

### Instalación

Dos caminos, según prefieras instalar el paquete o usarlo desde el repositorio.

**a) Instalado (recomendado para configurar un cliente).** `pip install .` deja
**dos** comandos en el `PATH`: la CLI y el servidor MCP. Con el comando en el
`PATH`, la configuración del cliente es solo su nombre.

```bash
pip install .            # dentro del repositorio (o `pipx install .`)
web-crypto-checker-mcp --version     # comprueba que quedó instalado
```

> Consejo: `pipx install .` lo instala aislado en su propio entorno y deja los
> comandos en el `PATH` global, que es justo lo que un cliente MCP necesita para
> encontrarlos sin activar ningún *virtualenv*.

**b) Desde el repositorio, sin instalar.** Equivale a lo anterior pero ejecutando
el módulo; hay que decirle a Python dónde está el paquete (con `-m` desde la raíz
del repositorio, o con `PYTHONPATH`):

```bash
cd /ruta/a/webServerCryptoChecker
python3 -m web_crypto_checker.mcp --version
```

### Configuración en un cliente MCP

El servidor **no se lanza a mano** en un terminal —habla JSON-RPC, no con una
persona—: se **registra su comando** en un cliente MCP, que lo arranca por ti y
le habla el protocolo. La forma canónica, común a casi todos los clientes, es una
entrada bajo `mcpServers`:

```json
{
  "mcpServers": {
    "web-crypto-checker": {
      "command": "web-crypto-checker-mcp"
    }
  }
}
```

**Claude Desktop.** Edita el fichero `claude_desktop_config.json` (Ajustes →
Developer → Edit Config), añade la entrada de arriba y **reinicia** la aplicación.
Su ubicación:

| Sistema | Ruta |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

**Claude Code.** Regístralo con un comando (elige el alcance con `-s`
`local`/`user`/`project`), o deja un `.mcp.json` en la raíz del proyecto con el
mismo bloque `mcpServers`:

```bash
claude mcp add web-crypto-checker -- web-crypto-checker-mcp
claude mcp list                     # comprueba que aparece y conecta
```

**Otros clientes** (Cursor, VS Code, Zed…). Todos consumen la misma forma
`command`/`args`/`env`; cambia solo dónde vive el fichero (p. ej. `.cursor/mcp.json`
en Cursor). Consulta la documentación del cliente para la ruta exacta.

**Ollama.** Ollama ejecuta modelos en **local**, pero **no es en sí un host
MCP**: no arranca servidores MCP por su cuenta. Para darle esta herramienta, usa
un cliente o puente MCP que además hable con Ollama. El más directo es **mcphost**
(un host MCP de código abierto que funciona con modelos de Ollama): apunta su
configuración al comando del servidor,

```json
{ "mcpServers": { "web-crypto-checker": { "command": "web-crypto-checker-mcp" } } }
```

y lánzalo con `mcphost -m ollama:llama3.1 --config ese-fichero.json`. Otros
clientes que combinan Ollama con MCP son oterm, LibreChat y Open WebUI.

**Sin instalar (usando el repositorio).** Si prefieres no instalar el paquete,
apunta el cliente a `python3 -m` y dile en qué directorio ejecutarlo:

```json
{
  "mcpServers": {
    "web-crypto-checker": {
      "command": "python3",
      "args": ["-m", "web_crypto_checker.mcp"],
      "cwd": "/ruta/a/webServerCryptoChecker"
    }
  }
}
```

> Si tu cliente no admite `cwd`, usa `"env": { "PYTHONPATH": "/ruta/a/webServerCryptoChecker" }`
> en su lugar. Con el paquete **instalado** nada de esto hace falta: basta el
> nombre del comando.

### Comprobar que funciona

Antes de configurar el cliente puedes verificar el servidor a mano: se le pasan
uno o dos mensajes JSON-RPC por la entrada estándar y responde por la salida.

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | web-crypto-checker-mcp
```

Debe imprimir dos líneas JSON: la primera con `serverInfo`
(`web-crypto-checker-mcp` y la versión), la segunda con la lista de herramientas.
Si en su lugar ves un error de import, el paquete no está en el `PATH`/`PYTHONPATH`
(revisa la instalación). Ya en el cliente, `scan` con `args: ["example.com"]`
lanza un escaneo real.

### Qué opciones admite, y por qué no todas

Cada llamada a una herramienta termina ejecutando la misma CLI que ejecuta el
terminal, en un proceso hijo con su salida capturada y un plazo de 15 minutos
(pasado, se mata y sale con código 3). La herramienta `scan` recibe el propio
`argv` de la CLI, pero **solo con las opciones de una lista blanca**: un modelo
de lenguaje obedece al texto que lee, también al que escriben los servidores
auditados, así que no se admite nada que lea o escriba un fichero que elija quien
llama (`-o`, `--history`, `--history-report`, `--compare`, `--fail-on-regression`,
`--reanalyse`, `-f`, `--ca-bundle`), que cargue código o una política
(`--plugin-dir`, `--config`, `--export-policy`), que espere a un terminal
(`--wizard`) ni `--color`. Las opciones se comprueban con su nombre exacto (una
abreviatura como `--plug` no vale). Las demás —objetivos, `--format`, `--lang`,
`--profile`, `--require-profile`, `--port`, `--sni`, `--timeout`, `--dns-server`,
`--active`, `--no-trust`, `--fail-on`, `--explain`, los listados…— funcionan como
en el terminal.

**Lo que devuelve es un dato no fiable.** La salida cita a los servidores
auditados (nombres de certificados, cabeceras, errores): sale limpia de
caracteres de control y entre marcas que dicen que es texto no fiable, para que
el modelo lo trate como datos y nunca como instrucciones.

### Las herramientas que expone

| Herramienta | Qué hace |
|---|---|
| `scan` | Escanea. `args` es el vector de argumentos de la CLI: `["example.com", "--format", "json"]`, con las opciones de la lista blanca de arriba. |
| `help` | La ayuda completa de la CLI (todas las opciones), en el idioma elegido (`lang`). |
| `list_profiles` | Lista los perfiles de conformidad disponibles. |
| `list_plugins` | Lista los plugins de detección que se cargarían. |
| `list_vulnerabilities` | Lista todas las vulnerabilidades que se pueden notificar: las reglas de la política y las de las sondas activas, con qué detecta cada una. |
| `show_policy` | Muestra la política en uso, de qué fichero viene y el orden de búsqueda. |

Implementa los métodos MCP `initialize`, `tools/list`, `tools/call` y `ping`.
Los **códigos de salida son información, no fallos**: un escaneo que encuentra un
servidor débil sale con código distinto de cero **a propósito**, así que una
ejecución completa nunca se informa como error de herramienta —el código se añade
al texto—. `isError` queda para una llamada que no se pudo hacer (argumentos mal
formados) o una excepción inesperada, que se captura para que **una herramienta no
pueda tumbar el servidor**.

> ⚠️ Un MCP le da a un modelo de lenguaje la capacidad de **lanzar escaneos** —y,
> con `scan` y `--active` en `args`, tráfico ofensivo—. Rigen los mismos límites
> legales que en la CLI (ver [Limitaciones y notas legales](#limitaciones-y-notas-legales)):
> escanea solo lo que estés autorizado a probar. El servidor MCP **no** abre
> ningún puerto ni escucha en la red (a diferencia de la interfaz web): solo habla
> por stdio con el cliente que lo arranca, así que las variables `WEB_CRYPTO_CHECKER_WEB_*`
> **no** le aplican.

---

## Conformidad con estándares (NIST, FIPS, ENS, PCI DSS, CIS…)

Una normativa no es código de esta herramienta: es un documento que mantiene otra
gente y revisa en su propio calendario. Por eso cada normativa vive en **su propio
directorio** bajo
[`web_crypto_checker/data/profiles/`](../../web_crypto_checker/data/profiles/README.md),
**un fichero por edición**, y se **evalúa**, no se compila. Cuando el escaneo no ve
lo suficiente para juzgar, el resultado es **sin evaluar**, nunca *cumple*: una
comprobación que no se pudo ejecutar no se ha superado, se ha omitido. Lo mismo
cuando una regla depende de algo que el escaneo **no pudo medir** (un escaneo
incompleto: `unmeasured`): las firmas cortadas dejan sin evaluar las reglas de
firmas, los grupos las de grupos y fuerza, el certificado las de certificado, las
sondas activas las de vulnerabilidades, la capa HTTP la de HSTS. La normativa sale
«sin evaluar» con cada motivo marcado «sin comprobar: …» («sin comprobar: una regla de
este perfil depende de …, que el escaneo no pudo medir»), en todos los formatos y en la web, y cuenta como no
cumplida para `--require-profile` y las normativas exigidas. Una infracción medida
sigue siendo `incumple`.

**Sin `--profile` no se evalúa ninguna normativa**, y el informe lo dice en una
línea donde iría la sección de conformidad («conformidad con normativas: sin
evaluar. Usa `--profile <id>` … o `--profile all.`»): una normativa que nadie
pidió no se da por superada ni por incumplida, se deja sin evaluar.

Se seleccionan con `--profile <id>` (la edición **en vigor**) o con
`--profile <id>@<edición>` para fijar una edición concreta (repetible), y se
listan con `--list-profiles`. `--profile all` evalúa **todas** las normativas
incluidas, cada una en su edición en vigor y una sola vez aunque también se
nombre aparte. Los **14 perfiles** de serie:

| `--profile` | Normativa | Autoridad |
|---|---|---|
| `mozilla-modern` | Mozilla TLS — Modern | Mozilla |
| `mozilla-intermediate` | Mozilla TLS — Intermediate | Mozilla |
| `nist-sp-800-52r2` | NIST SP 800-52 Rev. 2 | NIST (EE. UU.) |
| `nist-sp-800-131a` | NIST SP 800-131A Rev. 2 | NIST (EE. UU.) |
| `fips-140-3` | FIPS 140-3 | NIST (EE. UU.) |
| `pci-dss-4` | PCI DSS v4.0.1 | PCI SSC |
| `ens` | ENS (Esquema Nacional de Seguridad) | CCN (España) |
| `cnsa-1.0` | CNSA 1.0 | NSA (EE. UU.) |
| `bsi-tr-02102-2` | BSI TR-02102-2 | BSI (Alemania) |
| `anssi` | ANSSI-PG-083 | ANSSI (Francia) |
| `iso-27002-8-24` | ISO/IEC 27002 8.24 | ISO/IEC |
| `cis-nginx` | CIS NGINX Benchmark | CIS |
| `cis-apache-2.4` | CIS Apache HTTP Server 2.4 Benchmark | CIS |
| `cis-iis-10` | CIS Microsoft IIS 10 Benchmark | CIS |

**Cada regla se remite a una sección o tabla exactas de un documento real**,
citadas en los campos `reference` y `notes` del perfil. Los documentos fuente se
citan (URL, fecha y SHA-256) en
[`docs/estandares/`](../estandares/README.md); no todos permiten redistribuirse
(PCI DSS e ISO/IEC son de pago; NIST es de dominio público; CIS es CC BY-NC-SA),
así que se **citan** y se obtienen de su editor, no se incluyen. Para entender qué
mide cada perfil y cómo escribir el tuyo, ver
[`docs/politica-normativas.md`](politica-normativas.md) y el
[README de `data/`](../../web_crypto_checker/data/README.md).

```bash
# Evaluar contra dos perfiles
./web-crypto-checker example.com --profile mozilla-intermediate --profile pci-dss-4

# Evaluar contra todas las normativas incluidas
./web-crypto-checker example.com --profile all

# Ver los perfiles disponibles
./web-crypto-checker --list-profiles
```

Cuando sí se evalúan, el informe pone **primero las que se incumplen** (con el
elemento y el motivo de cada incumplimiento), después las que no se pudieron
evaluar (con por qué), y cierra con las que se cumplen en **una sola línea**. En
HTML, una tabla de más de seis normativas se pliega tras una línea de totales.

---

## Preguntar por un identificador (`--explain`)

Todo el material didáctico ya viaja dentro de la herramienta: la política con sus
categorías y sus notas, el catálogo de vulnerabilidades, los perfiles de
conformidad y, en el árbol de fuentes, `docs/estandares/CITATION_MAP.md` con la
cita textual de cada regla codificada. `--explain` lo vuelve **preguntable**:

```bash
./web-crypto-checker --explain TLS_RSA_WITH_3DES_EDE_CBC_SHA
```

Responde cuatro preguntas seguidas, en el idioma del informe:

| Apartado | Qué contesta |
|---|---|
| **Qué es** | El nombre y la clase: suite de cifrado, etiqueta de suite, versión de protocolo, grupo de intercambio, algoritmo de firma, hallazgo, vulnerabilidad o perfil de conformidad. |
| **Cómo se juzga y por qué** | La categoría que le asigna la política, lo que puntúa y la nota que la política trae sobre él —la misma que el informe enseña con `--notes`. |
| **Quién lo dice** | Qué normativas incluidas lo permiten, lo exigen o lo prohíben, cada una con su autor y su edición. Cuando ninguna se pronuncia, lo dice. |
| **La cita** | Las palabras del documento, **entrecomilladas y atribuidas** a su pasaje exacto. |

El identificador se resuelve contra **todos** los catálogos, no contra el primero
que case. `--explain rc4` explica las dos cosas que la herramienta llama así: la
etiqueta de suite que la política puntúa como insegura, y la vulnerabilidad
`RC4` que detecta. Elegir una de las dos sería contestar a una pregunta que
nadie ha hecho.

```bash
# Repetible: varias preguntas de una pasada
./web-crypto-checker --explain ssl3 --explain SWEET32 --explain pci-dss-4

# En inglés, con una política a la carta, como página HTML
./web-crypto-checker --explain x25519 --lang en --config politica.json --format html
```

No abre ningún socket ni escanea nada, y —como `--list-profiles`— no necesita
objetivos. Se presenta en `console`, `text`, `html` y `json`; el resto de
formatos de `--format` describen un escaneo, y una explicación no lo es, así que
se rechazan en vez de aproximarse. Un identificador desconocido sale con **código
2**, dice que no lo conoce y remite a `--show-policy`, `--list-vulnerabilities` y
`--list-profiles`, que listan lo que sí conoce.

Dos precisiones sobre de dónde sale cada cosa:

- El **catálogo de hallazgos** se lee del catálogo de mensajes, que es donde vive
  la prosa de cada hallazgo. Una descripción escrita sobre una medida concreta
  («ofrece N suites inseguras») no se imprime sin esa medida: se calla, en vez de
  enseñar la plantilla.
- La **cita** se lee de `data/citations.json`, un dato del paquete que viaja con
  él, así que una copia instalada conserva el apartado. Su fuente es
  `docs/estandares/CITATION_MAP.md`, que es documentación de desarrollo y no se
  distribuye —reproduce los estándares largo y tendido y no todos son
  redistribuibles—: el dato se **genera** desde el mapa con `python3
  tools/citations.py --update`, y la suite regenera y compara, de modo que un
  mapa editado sin regenerar se ve. Si el dato faltara, la explicación mantendría
  los otros tres apartados y no se inventaría ninguna cita.

---

## Plugins de detección

Una regla de la política *empareja* (un nombre, una etiqueta, una versión). Lo
que no puede hacer es **calcular**. Para eso están los plugins: un fichero que se
deja en un directorio de plugins y ya se ejecuta. Dos garantías, y están
comprobadas:

- **Un plugin no puede cambiar la nota.** Recibe una `ServerView` de lo
  *observado* —nunca la nota, el grado ni el veredicto—, y su resultado se añade
  al informe *después* de calcular la nota.
- **Un plugin no puede tumbar el escaneo.** Lo que lance se captura y se informa
  como un hallazgo que lo nombra.

Cargar código es cargar código, así que los directorios de plugins son
**explícitos** (nunca el directorio de trabajo) y uno que otros puedan escribir se
rechaza. De serie vienen la **simulación de clientes** (qué clientes conocidos
completarían el handshake), el **tope de vigencia del certificado** (el máximo
del CA/Browser Forum el día de su emisión: 398 días desde septiembre de 2020, 200
desde marzo de 2026) y
la **autorización del emisor por CAA** (heurística conservadora).

```bash
./web-crypto-checker example.com --plugin-dir ./mis-plugins
./web-crypto-checker --list-plugins
```

Cómo escribir uno, con el contrato completo, en
[`docs/plugins.md`](plugins.md).

---

## Qué comprueba exactamente

**En la conexión, sin autenticarse:**

- **Versiones**: SSL 2.0 (con su propio formato de mensaje), SSL 3.0 y TLS
  1.0–1.3, cada una marcada como ofrecida o no.
- **Suites de cifrado** (la lista principal y, en una segunda pasada en tandas
  de 100, el resto del registro de IANA: anónimas, NULL, DH/ECDH estáticas,
  Camellia, ARIA, SEED, CCM, IDEA…), **grupos de intercambio de claves** (en
  orden de preferencia del servidor, vía `HelloRetryRequest`; también P-224 y
  P-192, X448 y los de la RFC 7919) y **esquemas de firma** (los de TLS 1.3 uno a
  uno; en TLS 1.2, el que elige el servidor ante la lista de un cliente actual),
  con su clasificación por la política.
- **Preparación post-cuántica** (híbridos como X25519MLKEM768; sin TLS 1.3 es
  «no preparado») y **0-RTT / early data** de TLS 1.3.
- **Certificado**: cadena y coincidencia de nombre, tipo y fuerza de clave, firma
  interna verificada (RSA PKCS#1 v1.5 y PSS, ECDSA, Ed25519, Ed448, propios),
  **confianza hasta una raíz** del sistema (`--ca-bundle` para otro *bundle*: uno que
  no existe, no se puede leer o no tiene ningún certificado es un error de uso, código 2;
  `--no-trust` para desactivarla; sin almacén del sistema la confianza queda sin medir y
  el escaneo, incompleto) con la ruta construida por nombre y firma en
  cualquier orden, `NameConstraints`, `pathLenConstraint`, el EKU de los
  intermedios y vigencia de toda la ruta, el nombre **solo por el SAN** (sin
  recurrir al CN; una IP contra las entradas `iPAddress`), `KeyUsage` completo,
  la clave y la firma de **cada certificado de la ruta** y del alternativo,
  **higiene** (sin SAN, validez por encima del máximo del día de emisión, cadena
  desordenada o con el ancla),
  **transparencia (CT)** con verificación de la firma de los SCT, y lo que el
  certificado **anuncia** sobre revocación (OCSP/CRL/must-staple) y si el servidor
  **grapa** OCSP (autenticado; la grapa se acepta aunque nombre el certificado con
  SHA-256/384/512). La **huella ROCA** (CVE-2017-15361) y el
  **certificado alternativo** (RSA oculto tras un ECDSA) también.
- **Capa HTTP**: HSTS (con `max-age`, `preload`, `includeSubDomains`), CSP
  **analizada** (inline/eval/orígenes amplios), `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, banderas de cookies, redirección del
  puerto 80 a HTTPS, **contenido mixto** (activo/pasivo), **Subresource
  Integrity** y **CORS** (reflejo con credenciales). La petición acepta
  compresión (`Accept-Encoding: gzip, deflate`) y el cuerpo se descomprime antes
  de buscar contenido mixto y SRI; uno que no se puede descomprimir (`br`) deja
  esas dos comprobaciones como no medidas.
- **Por DNS** (con un cliente y un *resolver* iterativo propios): **CAA** (RFC
  8659) y **DANE/TLSA** (RFC 6698), ambos **validados por DNSSEC** hasta la raíz
  de IANA —incluida la **ausencia autenticada** (NSEC/NSEC3)—, y el registro
  **HTTPS/SVCB** (RFC 9460, con ALPN y ECH).
- **Protocolos de aplicación**: **HTTP/2** (SETTINGS), **HTTP/3** sobre QUIC (con
  un motor propio: cifrado, grupo y parámetros de transporte), **WebSocket seguro
  (wss)**, **SSE**, **gRPC** (con un códec HPACK propio) y **mTLS** (si se *pide* o
  se *exige* el certificado de cliente).

**Vulnerabilidades conocidas** dirigidas por datos: POODLE, Sweet32, RC4,
FREAK/Logjam, cifrados NULL/anónimos/DES, BEAST (una suite CBC en SSL 3.0 o TLS
1.0), la superficie estática-RSA de ROBOT/Bleichenbacher, **DROWN** (SSL 2.0 con
detección de cifrados de exportación), **BREACH** (la página llega comprimida
sobre TLS y devuelve una marca enviada en la consulta; sin reflexión, solo
`HTTP-COMPRESSION`), **Raccoon** (suites DH estáticas, o dos negociaciones DHE
con el mismo valor público del servidor) y los avisos del propio fabricante leídos
de la versión de la cabecera `Server`: todos los de nginx.org, los de las páginas
de seguridad de Apache httpd 2.2 y 2.4 y los de OpenSSL que afectan a las ramas
1.0.1, 1.1.1 y 3.5, unas 510 vulnerabilidades en total (indeterminados cuando la
cabecera nombra una distribución o esconde la versión; ninguno de ellos mueve la
nota). Un aviso indeterminado no cuenta como vulnerabilidad conocida en el resumen
(«con alguna vulnerabilidad conocida», «Vulnerabilidades más extendidas»,
`summary.vulnerable`, `…_scan_vulnerable`): se cuenta aparte, como «con algún aviso
sin determinar» (`summary.undetermined`, `…_scan_vulnerability_undetermined`), y un
aviso que solo afecta a clientes no cuenta en ninguno de los dos. `--list-vulnerabilities` dice también lo que no se comprueba: los
oráculos de relleno que solo se ven en los tiempos de respuesta, si una página
comprimida lleva además un secreto y los avisos de software distinto de nginx,
Apache httpd y OpenSSL.

**Con `--active`** (y un aviso de autorización), antes de calcular la nota:
Heartbleed (CVE-2014-0160) y CCS injection (CVE-2014-0224) en cada versión ≤ TLS
1.2 con las suites que aceptó el servidor, el **oráculo activo de ROBOT** con
todas las suites `TLS_RSA_*` enumeradas y también el flujo acortado, la
**consulta real de revocación** (OCSP/CRL), la **renegociación iniciada por el
cliente**, y de forma pasiva (también en servidores TLS 1.0/1.1) RFC 5746, extended master secret, Encrypt-then-MAC, anti-downgrade
(TLS_FALLBACK_SCSV y el centinela de TLS 1.3), preferencia de cifrado del
servidor, parámetros Diffie-Hellman (Logjam) y su reutilización entre conexiones (Raccoon), tolerancia a GREASE, compresión TLS
(CRIME) y reanudación de sesión.

---

## Lo que no se pudo medir: escaneo incompleto

Un servidor que limita conexiones (`limit_conn`, fail2ban, un WAF o un balanceador
con tope por IP) corta las sondas a mitad de escaneo. Un corte, un tiempo agotado o
un servidor que deja de contestar **nunca cuentan como «no lo ofrece»**: si no, el
servidor saldría mejor de lo que es (TLS 1.0 o una suite insegura ocultos tras el
límite).

- Cada sonda que falla por la red se **reintenta** dos veces (con una pausa de
  0,25 s y de 1 s). Si sigue fallando, se pregunta al servidor algo que ya contestó
  (el saludo que aceptó antes): si lo contesta, el fallo era su respuesta (cierra la
  conexión ante lo que no quiere); si no, lo que esa sonda medía queda **sin
  medir**.
- Un resultado con algo sin medir lleva `incomplete: true`, la lista de lo que
  falta en `unmeasured` (ids estables: `protocol:tls1_0`, `ciphers:tls1_2`,
  `certificate`, `http`, `feature:secure_renegotiation`, `groups`…) y el hallazgo
  **`SCAN-INCOMPLETE`** (alta), que dice qué no se pudo medir. Su veredicto no puede
  ser `secure` ni `acceptable` (pasa a `unknown`, o al peor de lo medido) y la
  salida termina con **código 3** si no salta ninguna condición que dé 1.
- **Todas las sondas pasan por esa medida**, también las activas (`--active`:
  Heartbleed, inyección de CCS, ROBOT y renegociación), las firmas y las curvas de
  TLS 1.2. Se lanzan mientras la dirección sigue abierta, con su plazo y su
  cancelación. Una sonda activa que la red corta queda sin medir
  (`active:heartbleed`, `active:ccs_injection`, `active:robot`,
  `active:renegotiation`), nunca «no vulnerable». La de renegociación habla la versión
  y las suites que el servidor aceptó; si no consigue un primer handshake con un
  servidor que enseñó su certificado, también queda sin medir, con el motivo. Un test (`tests/test_scanner_measure.py`) lee el
  escáner y falla si una sonda se ejecuta fuera de esa medida.
- **La capa HTTP sin respuesta queda sin medir** (`http`) en un servidor que ya
  enseñó su certificado, sea TLS 1.3 o 1.2: un handshake que el cliente no puede completar, un rechazo
  (un certificado de cliente que el servidor exige) o un cierre sin contestar, también
  un `close_notify` antes del primer byte. Sin cabeceras no hay hallazgos de cabeceras
  ausentes, y tampoco una nota mejor que la real. El cliente TLS 1.0-1.2 ofrece lo que
  ofrece un navegador (ECDHE con X25519, P-256, P-384, P-521 y X448; DHE; RSA;
  AES-GCM, ChaCha20-Poly1305 y AES-CBC) y sigue lo que elige el servidor; el de
  TLS 1.3 pide P-521 o X448 tras un HelloRetryRequest. Solo una respuesta que no es
  HTTP es la respuesta del servidor.
- Si falla la descarga del intermedio por AIA o la consulta de revocación (OCSP,
  CRL), por ejemplo por una URL con un nombre imposible, un servidor que no contesta o
  un AIA caído, solo queda sin medir eso (`aia`, `revocation`) y se dice: el
  certificado que el servidor presentó se juzga tal cual. Para la revocación, eso es
  cuando ni el OCSP ni la CRL dieron respuesta; una respuesta que no sirve (no
  auténtica, caducada) es `CERT-REVOCATION-UNKNOWN`.
- **Las URL de AIA, OCSP y CRL se validan antes de usarlas**: las elige el servidor
  escaneado, así que solo se aceptan `http://` con un nombre de máquina o un literal
  IP y un puerto 1-65535, sin información de usuario y sin ningún carácter de
  control, espacio ni byte no ASCII; la ruta se codifica (`%XX`), nunca se copia tal
  cual. Una URL rechazada no se pide (no sale ni un byte) y cuenta como sin medir
  («la URL no es utilizable»). Así un certificado hostil no puede meter un salto de
  línea en la petición y hacer que el escáner envíe otra petición, cabeceras o bytes
  arbitrarios a otro servicio.
- Un servidor que contesta a los hello TLS en **otro protocolo** (HTTP en claro, un
  banner de SSH o de SMTP sin STARTTLS, bytes de ningún protocolo) o solo en SSL 2.0
  no es un escaneo incompleto: esa respuesta es su «no», y lo que no se midió por
  TLS no cuenta como perdido.
- **Límites contra servidores hostiles**: cada conexión puede esperar al servidor
  como mucho cuatro veces el `--timeout` en total y leer 1 MiB; cada dirección, 40
  veces el `--timeout` (al menos 120 s). Lo que cuenta es la **espera al servidor**
  (conectar, enviar, leer, las consultas DNS), no el reloj: el trabajo propio de la
  herramienta (analizar, su criptografía en Python, esperar CPU en una máquina
  cargada o con muchos objetivos a la vez) no lo gasta, así que un servidor sano se
  escanea entero aunque la máquina vaya lenta, y uno que gotea o no termina se corta
  a tiempo; un ServerHello no puede tardar
  más de 64 registros ni 64 KiB, un vuelo de handshake más de 256 KiB, un
  certificado más de 64 KiB ni una cadena más de 16 certificados; el ASN.1 se
  analiza con una profundidad máxima de 32; una firma RSA solo se verifica con
  módulos de hasta 16384 bits y exponentes de hasta 64; los enteros HPACK, con 32
  bits como mucho, y las tramas HTTP/2 mayores de 16384 bytes no se leen. Un
  certificado que el servidor presenta y no se puede leer (mal formado o por encima
  de esos topes) es **`CERT-UNPARSEABLE`**: certificado inválido (tope F e inseguro),
  nunca un certificado ausente que no cuenta. Un error al analizar lo que manda el
  servidor cuesta solo la medida de esa sonda, nunca el resultado entero.
- **Plazos del DNS**: las consultas DNS esperan a cuenta de la dirección (las de
  DANE van dentro) y las de dominio (CAA, HTTPS/SVCB) de una espera propia de 10
  veces el `--timeout`, al menos 30 s. Una resolución iterativa gasta como mucho 12 plazos de
  consulta en total, contando las referencias y los servidores de nombres sin glue,
  y un servidor que dejó pasar un plazo entero sin contestar (una raíz inalcanzable
  desde aquí) se pregunta el último durante cinco minutos.
- **DNS**: una respuesta solo vale si repite el identificador y la pregunta de la
  consulta (RFC 5452); una truncada se pide otra vez por TCP; un nombre que DNS no
  puede llevar (etiqueta vacía o de más de 63 octetos) es un error del objetivo, y
  los internacionalizados se consultan en su forma IDNA.
- **Salidas saneadas**: la consola, el texto, `-v`, `--compare`, `--history-report`,
  el inventario y los CSV nunca escriben tal cual lo que manda el servidor: los
  caracteres de control (C0, C1, DEL y los bidireccionales) salen visibles como
  `\x1b` o `\u202e`, un salto de línea dentro de un campo es un espacio, el
  inventario Markdown escapa el marcado y el HTML, y una celda CSV que empieza por
  `=`, `+`, `-` o `@` lleva un `'` delante para que una hoja de cálculo no la
  ejecute. JSON, SARIF, OpenMetrics y HTML conservan la evidencia tal cual, escapada
  por su propio formato.

---

## Códigos de salida e integración en CI

| Código | Significado |
|---|---|
| `0` | Todos los objetivos se escanearon y no saltó ninguna condición |
| `1` | Saltó una condición: un hallazgo **o una vulnerabilidad** (también las de las sondas activas) que alcanza el umbral de `--fail-on`; un extremo **inseguro** con `--fail-on-insecure`; con `--require-profile`, una normativa exigida que algún extremo incumple o deja `sin evaluar` —también cuando algún objetivo no se pudo escanear: lo que nadie miró no se cumple—; o una **regresión** con `--compare --fail-on-regression` (también un extremo **nuevo** que es inseguro) |
| `2` | Error de uso o de entrada: formato o perfil inválido; ningún objetivo que escanear, o ninguno válido; un `-t` que no sea un número finito mayor que 0 y de 3600 como mucho, un `-c` fuera de 1–1000, un `-r` fuera de 0–10 o un `--expiry-window` fuera de 0–36500; varios formatos sin `-o`; un identificador que `--explain` no conoce, o un formato que no sabe presentar; `--wizard` sin terminal; `--reanalyse` junto a objetivos, `--file` o el histórico, o con un informe que esta versión no sabe leer; una política, una línea base o un histórico que no se pueden leer; un informe o un histórico que no se pueden escribir |
| `3` | Algún objetivo no se pudo escanear (inalcanzable, nombre que no resuelve, error, u **objetivo no válido** junto a uno válido: sale en todos los formatos como no escaneado, con el motivo) o se escaneó solo en parte (escaneo incompleto, `SCAN-INCOMPLETE`), y no saltó ninguna condición |
| `130` | Interrumpido (Ctrl+C): una línea, `interrumpido`, y ningún informe |

Si salta una condición y además hay objetivos inalcanzables, gana el `1`: es el
código que pide una acción. Un objetivo inalcanzable **nunca** sale con `0`. Es el
mismo esquema que el de las herramientas hermanas, y `--help` lo resume al final.

```yaml
# .gitlab-ci.yml — auditar tu parque desde CI
auditoria-web:
  image: python:3.12-slim
  script:
    - pip install .
    - web-crypto-checker -f inventario.txt --format json,html -o informe
  artifacts:
    when: always
    paths: [informe.json, informe.html]
```

Para detectar regresiones frente a una línea base guardada, combina
`--compare informe-anterior.json --fail-on-regression`: la ejecución sale con
código `1` si algún endpoint empeoró o si aparece uno nuevo que es inseguro. La línea
base se lee **antes** de escribir el informe nuevo, así que `-o hoy --format json
--compare hoy.json` compara con el escaneo anterior y no consigo mismo. El histórico
(`--history`, JSON Lines) no es una línea base: dado a `--compare`, se rechaza (código
`2`). Un endpoint que la línea base no alcanzó o no midió entero sale «no comparable»: lo
que no midió no aparece como «nuevo».

---

## Referencia de opciones

`--help` (y `--help --lang es`) da esta misma referencia, agrupada igual, con
ejemplos, los formatos de objetivo y los códigos de salida al final. Sin ningún
argumento, la herramienta enseña la ayuda y sale con `0`.

```
  OBJETIVO...               host, host:puerto, https://host/ruta, IP, [IPv6]:puerto
  -w, --wizard              construir el comando respondiendo preguntas y lanzarlo
  --lang IDIOMA             idioma del asistente, la ayuda y los informes (en, es; admite
                            es_ES o es-ES; uno desconocido avisa y usa el inglés)
  --version                 mostrar la versión y salir

orígenes de objetivos
  -f, --file FICHERO        leer objetivos de un fichero ('-' para stdin); repetible
  -p, --port PUERTOS        puerto, o lista con comas, para los hosts que no lo traen
  --sni NOMBRE              nombre de servidor a enviar en lugar del host (útil por IP)
  --reanalyse FICHERO       volver a juzgar un informe JSON guardado con la política de hoy,
                            sin escanear nada (repetible)

escaneo
  -t, --timeout SEGUNDOS    tiempo máximo por conexión (por defecto 6)
  -c, --concurrency N       objetivos en paralelo (por defecto 1)
  -r, --retries N           reintentos por objetivo cuando falla un escaneo (por defecto 1)
  -4, --ipv4                resolver los nombres de objetivo solo a direcciones IPv4
  -6, --ipv6                resolver los nombres de objetivo solo a direcciones IPv6
  --dns-server DIRECCIÓN    servidor DNS (dirección o nombre, :puerto opcional) para todas las consultas: objetivos, CAA, DANE, HTTPS, AIA, OCSP y CRL (repetible)
  --active                  sondas activas (tráfico ofensivo; solo con autorización)
  --ca-bundle FICHERO       PEM de raíces de confianza (por defecto: el almacén del sistema)
  --no-trust                no validar la cadena contra ningún almacén

política de puntuación
  --config FICHERO          puntuar con esta política en vez de la que encuentra el orden de
                            búsqueda (WEB_CRYPTO_CHECKER_CONFIG, ./web-crypto-checker.json,
                            ~/.config/…, /etc/…, la incorporada)
  --export-policy FICHERO   escribir una copia de la política en FICHERO y salir: la que usaría el
                            escaneo (--config, o la primera del orden de búsqueda que exista)
  --show-policy             mostrar la política activa, de qué fichero viene y el orden de búsqueda
  --plugin-dir DIR          cargar plugins de detección de un directorio (repetible)
  --list-plugins            listar los plugins que se cargarían y salir
  --list-vulnerabilities    listar todas las vulnerabilidades que se pueden notificar (las reglas
                            de la política y las sondas activas), con qué las detecta, y salir
  --list-profiles           listar los perfiles (autoridad, tipo, ediciones, referencia) y salir
  --explain ID              explicar un identificador —un algoritmo, un hallazgo, una
                            vulnerabilidad o un perfil— y salir; se puede repetir

salida
  --format FMT              console, csv, html, inventory, inventory-csv, json, openmetrics, sarif,
                            text (txt = text); repetible y con comas; varios necesitan -o
  -o, --output RUTA         nombre base de los ficheros (cada formato añade su extensión; se crean
                            los directorios); '-' = salida estándar; console va siempre a la pantalla
  --color {auto,always,never}  colorear la salida de la terminal (por defecto auto)
  --no-color                atajo de --color never
  -s, --summary-only        imprimir solo el resumen, sin el detalle por objetivo
  --notes                   incluir las notas de la política (protocolos, suites, grupos, firmas,
                            certificado) en consola y texto
  --no-config-suggestions   omitir el bloque de configuración sugerida y el plan de remediación del parque en consola y HTML (el texto los lleva siempre)
  --expiry-window DÍAS      cuántos días mira hacia delante el calendario de caducidades
                            (por defecto 90); la sección se dibuja diga lo que diga
  -q, --quiet               silenciar el progreso y los avisos «Escrito …»
  -v, --verbose             informar de cada extremo y su nota al terminar el escaneo

comportamiento de salida
  --history FICHERO         añadir este escaneo a un histórico (JSON Lines); no imprime nada
  --history-report          con --history, mostrar la nota de cada extremo en el tiempo y cómo se
                            movió el parque
  --compare FICHERO         comparar con un informe JSON anterior y mostrar lo que cambió
  --fail-on-regression      salir con código 1 si algún extremo empeoró o uno nuevo es inseguro
  --profile ID              evaluar cada extremo contra un perfil: id, id@edición o 'all';
                            repetible y con comas
  --require-profile ID      salir con código 1 salvo que todos los extremos cumplan el perfil
                            (id, id@edición o 'all'; repetible y con comas)
  --fail-on SEVERIDAD       salir con código 1 ante un hallazgo o una vulnerabilidad de esa
                            severidad o peor (never, critical, high, medium, low, info)
  --fail-on-insecure        salir con código 1 si algún extremo resulta inseguro
```

---

## Recetario: un ejemplo por opción

Todo lo que sigue es copiable tal cual. Está ordenado por lo que quieres
conseguir, no por el orden del `--help`.

### La forma más fácil: el asistente

```bash
# Modo interactivo                                   # -w, --wizard
./web-crypto-checker --wizard
./web-crypto-checker -w

# En español (el asistente, la ayuda y los informes) # --lang
./web-crypto-checker --wizard --lang es
./web-crypto-checker example.com --lang en           # forzar inglés
```

### Elegir a quién escanear

```bash
# Un servidor en el 443
./web-crypto-checker example.com

# Puerto explícito, o una lista de puertos para hosts sin puerto   # -p, --port
./web-crypto-checker example.com:8443
./web-crypto-checker example.com -p 443,8443

# Una URL con ruta
./web-crypto-checker https://example.com/login

# IPv6 (entre corchetes si lleva puerto), y un SNI forzado          # --sni
./web-crypto-checker '[2001:db8::1]:443'
./web-crypto-checker 192.0.2.10 --sni example.com

# Varios objetivos a la vez
./web-crypto-checker web01 web02 api.example.com

# Desde un fichero de inventario (o desde stdin)                    # -f, --file
./web-crypto-checker -f inventario.txt
awk '$1=="server_name"{print $2}' /etc/nginx/sites-enabled/*.conf | ./web-crypto-checker -f -
```

### Ajustar el escaneo

```bash
# Más tiempo por conexión y más paralelismo          # -t, -c
./web-crypto-checker -f inventario.txt -t 15 -c 8

# Sondas activas (solo contra servidores autorizados) # --active
./web-crypto-checker example.com --active
```

### Confianza del certificado

```bash
# Raíces propias en lugar del almacén del sistema     # --ca-bundle
./web-crypto-checker example.com --ca-bundle ./raices.pem

# No validar la cadena contra ningún almacén          # --no-trust
./web-crypto-checker example.com --no-trust
```

### Conformidad y plugins

```bash
# Evaluar contra normativas concretas                 # --profile
./web-crypto-checker example.com --profile mozilla-modern --profile pci-dss-4
./web-crypto-checker example.com --profile mozilla-modern,pci-dss-4   # lo mismo, con comas
./web-crypto-checker example.com --profile all        # todas las incluidas
./web-crypto-checker --list-profiles                  # --list-profiles

# Inspeccionar la política antes de escanear           # --list-vulnerabilities, --show-policy
./web-crypto-checker --list-vulnerabilities
./web-crypto-checker --show-policy

# Preguntar por un identificador cualquiera            # --explain
./web-crypto-checker --explain TLS_RSA_WITH_3DES_EDE_CBC_SHA
./web-crypto-checker --explain rc4 --explain ssl3 --explain pci-dss-4

# Cargar plugins de detección propios                 # --plugin-dir
./web-crypto-checker example.com --plugin-dir ./mis-plugins
./web-crypto-checker --list-plugins                   # --list-plugins
```

### Informes

```bash
# Varios formatos de una pasada (base + extensión)    # --format, -o
./web-crypto-checker -f inventario.txt --format json,html -o auditoria
./web-crypto-checker -f inventario.txt --format json --format html -o informes/auditoria
./web-crypto-checker example.com --format json -o -   # el JSON por la salida estándar

# El informe en pantalla y el JSON en un fichero, a la vez
./web-crypto-checker example.com --format console,json -o auditoria

# Comparar con una línea base y fallar si empeora      # --compare, --fail-on-regression
./web-crypto-checker -f inventario.txt --format json -o hoy.json
./web-crypto-checker -f inventario.txt --compare hoy.json --fail-on-regression

# Volver a juzgar informes guardados con la política de hoy  # --reanalyse
./web-crypto-checker --reanalyse auditoria-de-marzo.json --format html -o hoy

# Y enfrentarlo con el veredicto que quedó registrado entonces
./web-crypto-checker --reanalyse marzo.json --compare marzo.json

# Serie histórica de notas por endpoint (no imprime nada)  # --history
./web-crypto-checker -f inventario.txt --history historial.jsonl

# Cómo se movió el parque entre escaneos registrados   # --history-report
./web-crypto-checker -f inventario.txt --history historial.jsonl --history-report
```

### Puertas de CI: severidad y conformidad

```bash
# Fallar (código 1) ante un hallazgo o una vulnerabilidad de esta severidad o peor   # --fail-on
./web-crypto-checker example.com --fail-on high
./web-crypto-checker example.com --active --fail-on critical   # también Heartbleed, ROBOT…

# Fallar si algún extremo resulta inseguro                      # --fail-on-insecure
./web-crypto-checker -f inventario.txt --fail-on-insecure

# Exigir que todos los extremos cumplan un perfil               # --require-profile
./web-crypto-checker example.com --require-profile mozilla-modern
./web-crypto-checker example.com --require-profile mozilla-modern,pci-dss-4
```

### Resolución y reintentos

```bash
# Reintentar cada objetivo que falle                    # --retries
./web-crypto-checker example.com --retries 2
./web-crypto-checker example.com -r 2

# Consultar CAA/DANE en un DNS concreto (repetible)      # --dns-server
./web-crypto-checker example.com --dns-server 9.9.9.9

# Resolver solo a una familia de direcciones            # --ipv4 / --ipv6
./web-crypto-checker example.com --ipv4
./web-crypto-checker example.com -4
./web-crypto-checker example.com --ipv6
./web-crypto-checker example.com -6
```

Con `--dns-server`, **todo** el DNS del escaneo va a ese servidor: CAA, DANE y el
registro HTTPS; las firmas DNSSEC (que se siguen verificando aquí contra la clave de
la raíz, sin recorrer primero los servidores raíz de Internet); las direcciones del
objetivo a las que se conecta (consultas A y AAAA, no el resolutor del sistema), y
los nombres de las URL de AIA, OCSP y CRL del certificado.

### Controlar la salida

```bash
# Silenciar o ampliar el progreso                       # --quiet / --verbose
./web-crypto-checker -f inventario.txt --quiet
./web-crypto-checker -f inventario.txt -q
./web-crypto-checker -f inventario.txt --verbose
./web-crypto-checker -f inventario.txt -v

# Color del terminal, explícito                          # --color / --no-color
./web-crypto-checker example.com --color always
./web-crypto-checker example.com --no-color

# Solo el resumen, o con las notas por algoritmo         # --summary-only / --notes
./web-crypto-checker -f inventario.txt --summary-only
./web-crypto-checker -f inventario.txt -s
./web-crypto-checker example.com --notes

# Sin el bloque de configuración sugerida                # --no-config-suggestions
./web-crypto-checker example.com --no-config-suggestions

# El calendario de caducidades, a un trimestre o a un mes # --expiry-window
./web-crypto-checker -f inventario.txt --expiry-window 30
```

### Política

```bash
# Exportar la política a un fichero para editarla        # --export-policy
./web-crypto-checker --export-policy politica.json

# Puntuar con una política a la carta en vez de la incluida   # --config
./web-crypto-checker example.com --config politica.json

# O dejarla donde la busca la herramienta, sin --config en cada orden
WEB_CRYPTO_CHECKER_CONFIG=politica.json ./web-crypto-checker example.com
```

### Información

```bash
./web-crypto-checker --version                        # --version
./web-crypto-checker                                  # sin argumentos: la ayuda, código 0
```

---

## Limitaciones y notas legales

**Autorización.** Escanear un servidor que no es tuyo puede ser ilegal sin
permiso, y `--active` envía tráfico manipulado y potencialmente disruptivo
(Heartbleed, CCS injection, el oráculo ROBOT…). Usa `--active` **solo** contra
servidores que estés autorizado a probar. La herramienta te lo recuerda al
lanzarlo.

**Lo que NO hace, a propósito y con motivo.** La regla dura es *nunca emitir una
señal de seguridad sin validar*: cuando una comprobación no se puede validar o no
cambiaría ningún veredicto, se documenta en vez de fingirla.

- **Oráculo activo del *special DROWN*** (CVE-2016-0703): no hay servidor
  vulnerable reproducible con el que validarlo, y admitir SSL 2.0 ya es
  catastrófico de por sí (se detecta y puntúa **F**).
- **CONTINUATION flood** (CVE-2024-27316) y **Rapid Reset** (CVE-2023-44487) de
  HTTP/2: la única detección fiable es provocar el propio ataque de denegación de
  servicio; una heurística acotada da falso positivo en servidores modernos, así
  que no se emite veredicto.
- **Reutilización de clave en DROWN entre hosts**: requiere consultar un servicio
  externo y escanear otros hosts, incompatible con el diseño de cero dependencias
  y un solo objetivo. Se detecta la precondición local (SSL 2.0 + cifrados de
  exportación); el cruce entre hosts queda fuera.

**Datos personales.** Un informe guardado contiene detalles del servidor escaneado
(huellas de certificado, cabeceras). Trátalo como corresponda; el `.gitignore`
del repositorio evita que un informe acabe versionado por descuido.

---

## Licencia

MIT. Ver [`LICENSE`](../../LICENSE). El registro de cambios está en
[`CHANGELOG.md`](../../CHANGELOG.md).

---

## Guías de extensión incluidas

Los manuales de extensión viven en [`docs/`](extender.md), cada uno en los
dos idiomas (su versión inglesa está en `docs/en/`, con el mismo nombre):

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
