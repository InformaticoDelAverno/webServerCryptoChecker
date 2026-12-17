# Política de conformidad: los perfiles

Volver al [manual](README.md) · relacionado: [plugins](plugins.md) ·
[procedencia de los documentos](../estandares/README.md) · [English](../en/politica-normativas.md).

Una normativa no es código de esta herramienta: es un documento que mantiene otra
gente y revisa en su propio calendario. Por eso **cada normativa es un directorio**
bajo
[`web_crypto_checker/data/profiles/`](../../web_crypto_checker/data/profiles/README.md)
y **cada fichero dentro es una edición**; se **evalúa**, no se compila. Añadir la
edición del año que viene es añadir un fichero; la del año pasado se queda y se
sigue pudiendo medir contra ella. Con más de una edición, exactamente una lleva
`"current": true`; el cargador se niega si ninguna o varias lo hacen.

## Cómo se evalúa

Se seleccionan con `--profile <id>` (la edición **en vigor**) o con
`--profile <id>@<edición>` para una edición concreta (repetible), y se listan con
`--list-profiles`. El identificador de la normativa es el nombre del directorio; el
de la edición, el nombre de su fichero sin `.json`.

```bash
web-crypto-checker example.com --profile mozilla-intermediate --profile pci-dss-4
web-crypto-checker --list-profiles
```

Un perfil produce, por endpoint, uno de tres resultados:

- **`cumple`** (`pass` en la columna `status` del CSV) — todo lo que el perfil exige era comprobable y se cumplió.
- **`incumple`** (`fail`) — hay al menos una infracción (es una prueba y zanja la cuestión).
- **`sin evaluar`** (`not-assessed`) — sin infracciones, pero alguna exigencia **no se pudo
  comprobar** (el escaneo no vio lo suficiente). No es un aprobado: una
  comprobación que no se pudo ejecutar no se ha superado, se ha omitido, y
  reportar las dos igual sería certificar un servidor que no se llegó a entender.

## Qué puede exigir un perfil

Un fichero de perfil es JSON con estas secciones (todas opcionales):

| Clave | Significado |
|---|---|
| `name`, `authority`, `edition`, `reference`, `url`, `summary`, `notes` | Metadatos y la **cita** exacta del documento. `name` es el nombre oficial de la normativa, sin coletillas, y no se traduce. |
| `summaries` | La descripción (`summary`) en otros idiomas, `{"es": "…"}`: el informe usa la del idioma pedido. |
| `references` | El pasaje codificado (`reference`) en otros idiomas, `{"es": "…"}`: los títulos del documento y los números de sus apartados se quedan como están; las palabras de la herramienta alrededor, también las de cada ubicación («tabla 2», «apéndice G», «anexo A», «recomendación 7.4»), se traducen. `--list-profiles`, `--explain` y el JSON usan el del idioma pedido. |
| `authorities` | La autoridad en otros idiomas cuando nombra un país, `{"es": "ANSSI (Francia)"}`. |
| `editions` | La edición en otros idiomas cuando lleva palabras de la herramienta, `{"es": "FIPS 140-3, anexo A; …"}`; las cifras y fechas son datos neutros y se quedan. |
| `translated_notes` | Las notas (`notes`) en otros idiomas, `{"es": "…"}`: un informe en castellano las lleva traducidas, con las palabras del documento entre comillas tal como se publicaron. |
| `kind` | `algorithm-strength` (por defecto: medir lo que ofrece el servidor contra las reglas del documento) o `policy-conformance` (medir contra las categorías de la política propia, para un documento que no nombra algoritmos). |
| `protocols.allow` / `protocols.disallow` | Versiones de TLS permitidas o prohibidas. |
| `cipher_tags.disallow` | Formas de suite prohibidas por **etiqueta** (p. ej. `rc4`, `3des`, `cbc`). |
| `cipher_suites.allow` | **Lista blanca** de suites IANA exactas (para un documento que publica su tabla de suites autorizadas: BSI, CCN-STIC-807, CNSA, FIPS). |
| `groups.allow` / `groups.disallow` | Grupos de intercambio de claves. |
| `groups.min_order_bits` | Orden mínimo, en bits, de la curva del intercambio ECDHE (unas dos veces su fuerza: P-256 y X25519, 256; P-224, 224). Un grupo `ffdhe` se juzga por `dh.min_bits` y un híbrido ML-KEM por ninguno de los dos. ANSSI (250, RègleCourbeElliptiqueGFp) y Mozilla (256, `ecdh_param_size`). |
| `signature_algorithms.allow` / `.disallow` | Esquemas de firma. |
| `certificate.min_rsa_bits` / `min_ec_bits` / `disallow_sha1` | Fuerza mínima de clave y firma del certificado, en **toda la ruta**: cada hoja que puede recibir un cliente (la por defecto y la alternativa) y sus intermedios que no son ancla. «SHA-1» incluye MD5, MD4 y MD2. Una clave de tipo o tamaño no reconocible queda **sin evaluar**, nunca «cumple». |
| `certificate.allowed_key_types` / `allowed_signatures` | Listas blancas de tipo de clave (`ecdsa`, `rsa`…) y de algoritmo de firma de cada hoja (Mozilla: el moderno solo admite ECDSA). |
| `certificate.required_key_types` | Tipos de clave de los que **al menos una** hoja tiene que ser (NIST SP 800-52r2: «como mínimo» un certificado RSA o ECDSA; uno DSA o EdDSA solo cumple junto a uno de ellos). |
| `certificate.require_valid` | El certificado tiene que validar: de confianza, en vigor, para este nombre, sin revocar y con un uso que permita autenticar un servidor TLS. Sin almacén de confianza, sin evaluar; y, como toda regla, sin evaluar cuando una entrada que lee no se midió: la revocación de una cadena que nombra un respondedor o una lista, sin `--active` (salvo que la grapa OCSP auténtica de la hoja la resuelva y ningún intermedio nombre uno), o preguntada y sin resolver, de la hoja o de un intermedio (R5-A-01). |
| `dh.min_bits` | Tamaño mínimo del primo DH de una suite DHE y de un grupo `ffdhe` de TLS 1.3. |
| `compression.forbid` | Prohíbe la compresión TLS. |
| `renegotiation.require_secure` | Exige la renegociación segura del RFC 5746 en un servidor de TLS 1.2 o anterior. |
| `vulnerabilities.forbid` | Severidades (`critical`, `high`…) de una vulnerabilidad **confirmada** (en el cable o por sonda activa) que incumplen el perfil. Las de versión y las indeterminadas no cuentan. Heartbleed, la inyección de CCS y ROBOT solo los confirman las sondas activas, así que en un extremo de TLS 1.2 o anterior escaneado sin `--active` (o en un informe que no lo dice) el perfil queda **sin evaluar**, con ese motivo, nunca «cumple». |
| `minimum_security_strength` | Fuerza de seguridad efectiva mínima en bits (NIST SP 800-57). `null` cuando el documento no publica una cifra (ANSSI, a propósito). |
| `hsts.require` / `hsts.min_age` | Exigir HSTS (y un `max-age` mínimo). |
| `ocsp_stapling.require` | Exigir que el servidor **grape** OCSP. |
| `forbid_local_categories` | Para `policy-conformance`: las categorías locales (`weak`, `insecure`) que cualquier algoritmo ofrecido no debe tener. |

Lo que traen hoy los perfiles incluidos:

- `ssl2` prohibido en NIST SP 800-52r2, PCI DSS v4.0.1 y CIS IIS 10, y fuera de las
  versiones permitidas de los que tienen `protocols.allow`. Además, **los cifrados
  SSL 2.0 pasan por las reglas de suites**: todos llevan MD5 (es el MAC y la
  derivación de claves de SSL 2.0), así que un perfil que prohíbe `md5` (SP
  800-131A, ANSSI, SP 800-52r2, PCI, CIS NGINX) o `export` (con cifrados de
  exportación) lo incumple, y uno con lista blanca de suites (BSI, CNSA, ENS, FIPS,
  Mozilla) también, porque ninguna nombra un cifrado SSL 2.0.
- `cipher_suites.allow` en NIST SP 800-52r2: las 60 suites de §3.3.1.1-§3.3.1.2 y
  las 24 de clave precompartida del apéndice C (ChaCha20 no está). Las de transporte
  de clave RSA del apéndice D quedan fuera porque eran una transición que SP
  800-131A cerró en 2023.
- `rsa-kx` (transporte de clave RSA PKCS#1 v1.5, `TLS_RSA_WITH_*`) prohibida en SP
  800-131A (tabla 5, pág. 21: prohibido desde el 31-12-2023), y fuera de la lista
  blanca de FIPS 140-3.
- `certificate.required_key_types` `[rsa, ecdsa]` en NIST SP 800-52r2.
- `certificate.require_valid` en PCI DSS v4.0.1, NIST SP 800-52r2, Mozilla (los dos),
  ENS, CIS Apache y CIS NGINX. CIS IIS 10 no tiene ninguna recomendación sobre el
  certificado. SP 800-131A, ANSSI, BSI, CNSA y FIPS juzgan la fuerza de los
  algoritmos y las claves (en toda la ruta), no la validez: la nota lo dice en el
  perfil, y la validez está en la nota (`certificate_invalid` topa en F) y en los
  perfiles de configuración segura.
- `dh.min_bits` en Mozilla intermedio (2048), NIST SP 800-52r2 (2048), PCI DSS v4.0.1
  (2048), BSI TR-02102-2 (3000), CNSA 1.0 (3072) y ANSSI (2048,
  RègleLogDiscretGFp.1, pág. 28).
- `groups.min_order_bits` en ANSSI (250, RègleCourbeElliptiqueGFp.1, pág. 29) y Mozilla
  intermedio y moderno (256, `ecdh_param_size`). Las dos reglas son del problema del
  logaritmo discreto: rigen el intercambio de claves igual que la clave del
  certificado.
- `compression.forbid` y `renegotiation.require_secure` en NIST SP 800-52r2 y PCI
  DSS 4 (4.2.1: «solo versiones o configuraciones seguras»; CRIME y CVE-2009-3555
  son ataques publicados). Mozilla 5.7 no tiene campo para ninguna de las dos, así
  que su perfil no las juzga (la nota topa las dos en C).
- `vulnerabilities.forbid` `[critical, high]` en todos los perfiles de un documento
  que exige una configuración segura: PCI DSS v4.0.1, NIST SP 800-52r2 (§3.8, parches al
  día), Mozilla (los dos), ENS (op.exp.4, mp.com.3.2), los tres de CIS (parches al
  día) e ISO 27002. Los de fuerza de algoritmos (SP 800-131A, FIPS 140-3, CNSA,
  ANSSI, BSI) no la llevan, porque esos documentos no juzgan los fallos de
  implementación, y su nota lo dice: un «cumple» ahí no dice que la implementación
  sea sana.
- Las listas de tipos de clave y firmas de Mozilla.

ISO 27002 juzga el certificado por su clase, así que uno inválido es `insecure`
por buena que sea su clave. Las citas, con su página del
PDF, están en `docs/estandares/CITATION_MAP.md`.

**Etiquetas frente a listas blancas.** Un documento que publica una tabla de
suites autorizadas se codifica con `cipher_suites.allow` (nombres IANA exactos),
porque una etiqueta no distingue AES de ChaCha20 y estos documentos giran
justamente sobre eso (BSI y FIPS excluyen ChaCha20; ENS lo autoriza). Un documento
que prohíbe *formas* débiles se codifica con `cipher_tags.disallow`. Ambos
mecanismos existen y cada perfil usa el que su documento realmente es.

## Cita de las fuentes

**Cada regla se remite a una sección o tabla exactas de un documento real**,
citadas en `reference`/`notes`. Los documentos fuente (URL, fecha y SHA-256, y
qué perfil alimenta cada uno) están en
[`docs/estandares/`](../estandares/README.md). No todos permiten redistribuirse
(PCI DSS e ISO/IEC son de pago; NIST es de dominio público; CIS es
CC BY-NC-SA), así que se **citan** y se obtienen de su editor. La tabla completa
de perfiles está en el
[README de `data/profiles/`](../../web_crypto_checker/data/profiles/README.md).

`docs/estandares/CITATION_MAP.md` va un paso más allá: lleva, regla codificada a
regla codificada, la sección exacta y el **texto literal** que la justifica. Ese
texto es el que `--explain` reproduce, entrecomillado y atribuido, cuando se
pregunta por un identificador:

```bash
web-crypto-checker --explain tls1_0     # qué es, cómo se juzga, quién lo dice y qué dice
web-crypto-checker --explain pci-dss-4  # todas las reglas de una normativa, con sus citas
```

El `CITATION_MAP` es documentación y **no viaja en la distribución** —reproduce
los estándares largo y tendido y no todos son redistribuibles—, así que sus filas
se **generan** al dato del paquete `web_crypto_checker/data/citations.json`, que
sí viaja: eso es lo que hace que una copia instalada conserve las citas. El mapa
sigue siendo la fuente y el JSON es derivado, así que no se edita a mano:

```bash
python3 tools/citations.py            # comprobar que el dato sigue al mapa
python3 tools/citations.py --update   # regenerarlo tras editar el mapa
```

`tests/test_citations.py` regenera y compara dentro de la suite, de modo que un
mapa editado sin regenerar la pone en rojo diciendo qué normativa y qué fila se
movieron.

## Escribir el tuyo

Crea un directorio `data/profiles/<id>/` con un fichero `<edición>.json` dentro
(copiando el perfil más parecido), ajusta las claves y cita la fuente en
`reference`/`notes`. El nombre del directorio es el identificador de la normativa;
el del fichero, la edición (letras minúsculas, dígitos, puntos y guiones). Con una
sola edición es la que rige; con varias, marca una con `"current": true`. Como
todo lo demás en esta herramienta: **datos, no código**.
