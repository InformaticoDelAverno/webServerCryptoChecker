# Manual de política — comprobaciones de configuración

Volver al [manual](README.md) · relacionado:
[algoritmos](politica-algoritmos.md) ·
[vulnerabilidades](politica-vulnerabilidades.md) · [normativas](politica-normativas.md) ·
[English](../en/politica-configuracion.md).

Estas comprobaciones miran **cómo está montado el servicio**, no qué algoritmos
ofrece: qué le dice la web al navegador sobre su propia seguridad, cómo se comporta
el TLS más allá de la lista de suites, y qué dice el certificado aparte de la
fuerza de su clave. Son el equivalente web de lo que en otros auditores serían las
directivas de configuración de un demonio.

> **Aquí no hay un fichero de configuración que auditar.** No hay un volcado de la
> configuración efectiva del servidor que leer, y la herramienta no se autentica en
> la máquina ni inspecciona sus ficheros. Todo lo de este manual se observa **desde
> fuera**, en la
> misma conexión del escaneo. Y por eso, a diferencia de la política de algoritmos
> o de vulnerabilidades, **estas comprobaciones son código, no datos JSON**: viven
> en [`http_layer.py`](../../web_crypto_checker/http_layer.py),
> [`assessment.py`](../../web_crypto_checker/assessment.py),
> [`pki/certificates.py`](../../web_crypto_checker/pki/certificates.py),
> [`mixed_content.py`](../../web_crypto_checker/mixed_content.py) y
> [`subresource_integrity.py`](../../web_crypto_checker/subresource_integrity.py).
> Añadir una es editar una de estas funciones, no una lista.

---

## La forma de un hallazgo

Todas producen el mismo objeto, un `Finding` con id, severidad, título,
descripción, remediación y, cuando aplica, los `items` concretos (las cookies, las
URLs, los orígenes) que lo dispararon:

```python
Finding(
    "HTTP-NO-HSTS",
    Severity.MEDIUM,
    t("find.http_no_hsts.title"),
    t("find.http_no_hsts.desc"),
    remediation=t("find.http_no_hsts.rem"),
)
```

La severidad va **fija en el código** (no hay una expectativa configurable como
`expect`), y la prosa se traduce por su clave de mensaje. La condición que decide
si el hallazgo se produce es Python, no un comparador de la política.

---

## La capa HTTP

Sobre una conexión HTTPS establecida, la herramienta pide **un** `GET`, lee las
cabeceras de la respuesta y un trozo acotado del cuerpo, y de ahí saca lo que la
web le cuenta a un navegador. Vive en
[`http_layer.py`](../../web_crypto_checker/http_layer.py).

### HSTS (`Strict-Transport-Security`)

| id | Severidad | Cuándo |
|---|---|---|
| `HTTP-NO-HSTS` | media | No hay cabecera HSTS, o la que hay no lleva un `max-age` válido o repite una directiva (RFC 6797 6.1: el navegador la ignora entera). |
| `HTTP-WEAK-HSTS` | baja | `max-age` por debajo de 180 días. |
| `HTTP-HSTS-NO-SUBDOMAINS` | baja | HSTS sin `includeSubDomains`. |
| `HTTP-HSTS-PRELOAD-INELIGIBLE` | baja | Pide `preload` pero no cumple sus requisitos (un año de `max-age` **e** `includeSubDomains`). |

Solo cuenta la **primera** cabecera HSTS de la respuesta, como en el navegador
(RFC 6797 8.1): una segunda no alarga ni endurece lo que dice la primera.

### Redirección del puerto 80

`HTTP-NO-HTTPS-REDIRECT` (media) salta cuando el puerto 80 sirve HTTP en claro o
redirige a otra URL `http://` sin subir a HTTPS. La primera visita sin caché de un
navegador llega en claro; si nadie la rebota a `https://`, esa petición viaja
expuesta. Solo se juzga en un objetivo HTTPS estándar (443).

### `Content-Security-Policy`, analizada

La CSP no solo se registra: se **analiza** (`_csp_findings`). Sobre las fuentes que
gobiernan los scripts (`script-src`, o `default-src` como respaldo):

| id | Severidad | Cuándo |
|---|---|---|
| `HTTP-CSP-UNSAFE-INLINE` | media | `'unsafe-inline'` sin un nonce, hash o `'strict-dynamic'` que lo neutralice. |
| `HTTP-CSP-UNSAFE-EVAL` | baja | `'unsafe-eval'`. |
| `HTTP-CSP-BROAD-SCRIPT-SRC` | media | Una fuente comodín (`*`, `http:`, `https:`, `data:`). |
| `HTTP-CSP-NO-SCRIPT-POLICY` | media | La CSP no lleva `script-src`, `script-src-elem` ni `default-src` (por ejemplo, solo `upgrade-insecure-requests`): no restringe los scripts. |
| `HTTP-FRAME-ANCESTORS-OPEN` | media | `frame-ancestors` admite a cualquiera (`*`, un esquema a secas, un host comodín): no protege del *clickjacking*. |

### Otras cabeceras de seguridad

`x-content-type-options`, `x-frame-options` y `referrer-policy` se comprueban por
ausencia (hallazgos `HTTP-NO-XCTO`, `HTTP-NO-XFO`, `HTTP-NO-REFERRER-POLICY`, todos
bajos, definidos como datos en `_MISSING_HEADER_FINDINGS`) y también por presencia
inútil. La falta de `x-frame-options` no cuenta si la CSP lleva un
`frame-ancestors` que restringe de verdad, que la sustituye (CSP Level 2, 7.7.3);
uno abierto da `HTTP-FRAME-ANCESTORS-OPEN` y no suprime `HTTP-NO-XFO`:

- `HTTP-XCTO-INEFFECTIVE` (baja): la cabecera está pero su valor no es `nosniff`.
- `HTTP-XFO-INEFFECTIVE` (baja): el valor no es `DENY` ni `SAMEORIGIN` —**y** la CSP
  no lleva un `frame-ancestors` restrictivo, que cubriría el *clickjacking* de
  todas formas.

### Cookies

De cada `Set-Cookie`:

| id | Severidad | Cuándo |
|---|---|---|
| `HTTP-INSECURE-COOKIE` | media | Sin `Secure`. |
| `HTTP-COOKIE-NO-HTTPONLY` | baja | Sin `HttpOnly`. |
| `HTTP-COOKIE-WEAK-SAMESITE` | baja | Sin `SameSite`, o `SameSite=None` sin `Secure`. |
| `HTTP-COOKIE-PREFIX-INVALID` | media | Incumple el contrato de su prefijo `__Secure-`/`__Host-` (RFC 6265bis). |

### CORS

Se manda un `Origin` que ningún sitio real usaría (`…​.invalid`) para ver cómo
responde. Si el servidor lo refleja en `Access-Control-Allow-Origin`:

- `HTTP-CORS-CREDENTIALED` (alta): refleja el origen **y** permite credenciales —el
  peor caso.
- `HTTP-CORS-OPEN` (baja): refleja cualquier origen, o responde `*`, sin
  credenciales.

### Contenido mixto y Subresource Integrity

Del cuerpo de la página (acotado), dos escáneres de HTML con la biblioteca estándar.
La petición acepta compresión como un navegador (`Accept-Encoding: gzip, deflate`),
y el cuerpo se recompone si llega troceado (`chunked`) y se descomprime (`gzip`,
`deflate`) antes de mirarlo; un cuerpo que no se puede descomprimir (`br`) deja
las dos comprobaciones como **no medidas**, no como limpias:

- **Contenido mixto** ([`mixed_content.py`](../../web_crypto_checker/mixed_content.py)):
  un subrecurso `http://` explícito en una página HTTPS. `HTTP-MIXED-ACTIVE` (alta)
  para lo que ejecuta código —`<script>`, hoja de estilo, `<iframe>`, `<object>`,
  `<embed>`, `action` de un formulario, `formaction`, un `<link rel=preload>`,
  `modulepreload` o `prefetch`—, que el navegador **bloquea**;
  `HTTP-MIXED-PASSIVE` (baja) para imagen (también los candidatos de `srcset` y
  un `<input type=image>`), audio o vídeo, que **avisa**. Una URL relativa o
  protocol-relative hereda el `https` de la página y no cuenta, salvo que un
  `<base href="http://…">` anterior la haga `http://`.
- **SRI** ([`subresource_integrity.py`](../../web_crypto_checker/subresource_integrity.py)):
  `HTTP-SUBRESOURCE-NO-SRI` (baja) para un `<script>` u hoja de estilo **de otro
  origen** sin atributo `integrity`. Un recurso del propio origen no lo necesita.

### HTTP en claro

Si **ningún** TLS se pudo establecer y el servidor contesta HTTP por un socket
plano, `HTTP-CLEARTEXT` (**crítica**): el tráfico va sin cifrar. Un servidor cuyo
*handshake* ni completa ni contesta en claro se informa como **no medido**, nunca
como «sin problemas».

---

## El comportamiento de TLS

Más allá de la lista de suites, cómo negocia el servidor. Estos hallazgos salen de
`_feature_findings` (y `TLS-NOTHING-NEGOTIATED`, de `_nothing_negotiated_findings`) en
[`assessment.py`](../../web_crypto_checker/assessment.py); la
mayoría se obtienen con la sonda extendida que activa `--active`. La renegociación
segura, EMS, Encrypt-then-MAC, la reanudación, el centinela y la compresión se
miden con las suites enumeradas, y también en un servidor que solo habla TLS 1.0 o
1.1:

| id | Severidad | Qué |
|---|---|---|
| `TLS-0RTT-ENABLED` | baja | TLS 1.3 con *early data* (0-RTT), que un atacante puede reenviar. |
| `TLS-NOTHING-NEGOTIATED` | alta | El servidor responde TLS pero rechaza todas las versiones y suites ofrecidas: no se evaluó. |
| `NOT-TLS` | alta | El puerto contesta a los hello TLS en otro protocolo (un banner de SSH o de SMTP sin STARTTLS, bytes de ningún protocolo): no habla TLS. Si contesta HTTP en claro, lo dice `HTTP-CLEARTEXT` y no sale ninguno de los dos. |
| `TLS-INSECURE-RENEGOTIATION` | media | Sin renegociación segura (RFC 5746). Topa la nota en **C** (`no_secure_renegotiation`). |
| `TLS-NO-EXTENDED-MASTER-SECRET` | baja | Sin extended master secret. |
| `SIGNATURE-SHA1-FALLBACK` | baja | En TLS 1.2 firma con SHA-256 o más fuerte si se le ofrece, pero aún firma con SHA-1 para un cliente que solo ofrece SHA-1 (SLOTH, CVE-2015-7575). No topa la nota: ningún cliente actual lo pide. Solo es baja si firma con SHA-1 **únicamente** cuando es lo único que se le ofrece, en cada certificado con el que firma: si lo elige frente a la lista de un cliente actual, o frente a la de un cliente actual sin RSA-PSS (OpenSSL 1.0.2 y similares), o en la vía RSA de un servidor con doble certificado aunque la ECDSA firme con SHA-256, es `SIGNATURE-INSECURE` (`insecure`, F). La configuración sugerida deja SHA-1 fuera (`SignatureAlgorithms`). |
| `TLS-NO-ENCRYPT-THEN-MAC` | baja | Sin encrypt-then-MAC. |
| `TLS-NO-FALLBACK-SCSV` / `TLS-NO-DOWNGRADE-SENTINEL` | baja | Sin protección anti-downgrade. |
| `TLS-NO-CIPHER-PREFERENCE` | baja | El servidor no impone su orden de suites. |
| `TLS-GREASE-INTOLERANT` | baja | No tolera valores GREASE. |
| `TLS-WEAK-DH-PARAMS` | media/alta | Primo Diffie-Hellman < 2048 bits (alta si < 1024). El grupo `DHE <bits>-bit` es además `insecure` y topa la nota en **F** (`any_insecure_offered`). |
| `TLS-COMPRESSION` | alta | Compresión TLS activa (superficie de CRIME). Topa la nota en **C** (`tls_compression`). |
| `SSLV2-EXPORT-CIPHERS` | alta | SSL 2.0 ofreciendo cifrados de exportación (hace DROWN práctico). |

---

## El certificado, más allá de la clave

La fuerza de la clave y el algoritmo de firma del certificado **sí** son una clase
de algoritmo con nota (ver [`politica-algoritmos.md`](politica-algoritmos.md)).
Todo lo demás del certificado —validez, cadena, confianza, higiene— son estas
comprobaciones, en [`assessment.py`](../../web_crypto_checker/assessment.py) y
[`pki/certificates.py`](../../web_crypto_checker/pki/certificates.py):

- **Validez y coincidencia:** `CERT-EXPIRED`, `CERT-NOT-YET-VALID`,
  `CERT-HOSTNAME-MISMATCH`, `CERT-CHAIN-EXPIRED` (un intermedio fuera de vigencia
  rompe la ruta aunque la hoja esté bien).
- **Nombre:** solo cuenta el `subjectAltName` (RFC 9525; el CN del asunto no se
  lee). Un objetivo que es una dirección IP casa solo con las entradas
  `iPAddress` del SAN; un comodín cubre exactamente una etiqueta y solo con dos
  etiquetas por debajo (`*.example.com` sí, `*.com` no).
- **Propósito y forma:** `CERT-EKU-NO-SERVER-AUTH` (no sirve para autenticar un
  servidor), `CERT-KEY-USAGE` (el KeyUsage prohíbe lo que el servidor hace con la
  clave: `digitalSignature` para un intercambio que firma, `keyEncipherment` para
  RSA estático; invalida el certificado), `CERT-ANY-EKU` (baja: el EKU admite
  `anyExtendedKeyUsage`), `CERT-NO-SAN` (media), `CERT-VALIDITY-TOO-LONG` (media:
  validez por encima del máximo de los Baseline Requirements **el día de su
  emisión** —825 días antes del 1-9-2020, 398 desde entonces, 200 desde el
  15-3-2026, 100 desde el 15-3-2027 y 47 desde el 15-3-2029, según la votación
  SC-081 del CA/Browser Forum—), `CERT-LEAF-IS-CA` (media).
- **Confianza y cadena:** `CERT-UNTRUSTED` (no encadena hasta una raíz del
  almacén; también una hoja autofirmada que no está en él), `CERT-SELF-SIGNED`
  (media), `CERT-CHAIN-INCOMPLETE` (baja, hubo que completar por AIA),
  `CERT-CHAIN-CONTAINS-ANCHOR` (baja, la raíz viaja en la cadena),
  `CERT-CHAIN-ORDER` (baja, la cadena no viene en orden o trae certificados de
  más), `CERT-BAD-SIGNATURE` (una firma interna de la ruta no verifica). La ruta
  se construye por nombre y firma entre los certificados presentados, en
  cualquier orden y sin los sobrantes (RFC 8446 4.4.2); un intermedio cuyo EKU no
  admite `serverAuth` no vale para ella. Una exclusión de NameConstraints con
  punto inicial (`.example.com`) excluye el dominio y todos sus subdominios.
- **Transparencia:** `CERT-NO-CT` (media): un certificado que encadena al almacén
  público del sistema sin ningún SCT incrustado que verifique; Chrome y Safari lo
  rechazan. Los SCT que llegan en la extensión TLS o en la grapa OCSP no se leen.
- **Lectura:** `CERT-NOT-RETRIEVED` (alta): el servidor habla TLS pero no se pudo
  leer su certificado, así que no se evaluó.
- **Debilidades:** `CERT-ROCA` (CVE-2017-15361), `CERT-RSA-EXPONENT` (un exponente
  RSA inválido, menor que 3 o par: firmas falsificables, F), `CERT-RSA-SMALL-EXPONENT`
  (baja: entre 3 y 2^16), `CERT-WEAK-KEY`,
  `CERT-WEAK-SIGNATURE`, `CERT-CHAIN-WEAK-KEY` (un intermedio con clave débil),
  `CERT-CHAIN-WEAK-SIGNATURE` (un intermedio con firma insegura).
- **Revocación y grapado:** `CERT-REVOKED`, `OCSP-STAPLE-INVALID`,
  `OCSP-MUST-STAPLE-VIOLATED` (alta: el certificado exige grapado y el servidor no
  lo hace). La grapa se lee siempre; al *responder* OCSP y a la CRL solo se les
  pregunta con `--active`. La petición OCSP nombra el certificado con un CertID
  SHA-1, como RFC 5019 §2.1.1 exige al cliente (ese hash solo identifica el
  certificado; lo que protege la respuesta es su firma), y una respuesta —una
  grapa, sobre todo— que lo nombra con SHA-256, SHA-384 o SHA-512 también casa.
- **Certificado alternativo:** un servidor puede tener un segundo certificado (un
  RSA escondido tras un ECDSA); se evalúa igual, entra en la clase de
  certificado y sus problemas salen como `CERT-ALTERNATE-INVALID` /
  `CERT-ALTERNATE-WEAK` para que no queden ocultos tras el certificado por
  defecto válido; si solo tiene avisos de gravedad baja (revocación sin resolver,
  caducidad próxima), como `CERT-ALTERNATE-NOTICE`, baja.

### Los que sí mueven la nota

A diferencia de todo lo anterior, unos pocos hallazgos de certificado **fuerzan un
tope de nota**, porque un navegador rechazaría directamente el certificado:

- Cualquiera que marque el certificado como inválido —la lista es cerrada:
  `CERT-EXPIRED`, `CERT-NOT-YET-VALID`, `CERT-HOSTNAME-MISMATCH`,
  `CERT-CHAIN-EXPIRED`, `CERT-EKU-NO-SERVER-AUTH`, `CERT-KEY-USAGE`,
  `CERT-UNTRUSTED`, `CERT-REVOKED`, `CERT-BAD-SIGNATURE`, `CERT-ROCA` y `CERT-RSA-EXPONENT`, en el
  certificado por defecto, o `CERT-ALTERNATE-INVALID` si es el alternativo el que
  tiene uno de ellos— activa el tope `certificate_invalid` → **F**. La clase de
  certificado pasa además a `insecure` (0 puntos), lo que también activa
  `any_insecure_offered`, y el veredicto queda en `insecure`; vale igual para el
  alternativo.
- `CERT-SELF-SIGNED`, en el certificado por defecto o en el alternativo, activa
  `self_signed` → **C**. Con el almacén público del sistema una hoja autofirmada
  es además `CERT-UNTRUSTED` (**F**); el tope `self_signed` es el que decide
  cuando la autofirmada está en tu `--ca-bundle` o con `--no-trust`.
- `CERT-NOT-RETRIEVED` activa `certificate_not_retrieved` → **C**, y el veredicto
  no puede ser `secure` ni `acceptable` (`unknown`).
- `CERT-WEAK-KEY`, `CERT-WEAK-SIGNATURE`, `CERT-CHAIN-WEAK-KEY` y
  `CERT-CHAIN-WEAK-SIGNATURE` reflejan la categoría del certificado, que puntúa y
  cuenta la hoja, cada intermedio que no es ancla y el alternativo: una clave EC
  P-224 o DSA de 2048 bits o más deja la clase en `weak` (40, y
  `any_weak_offered` → **C**); una RSA o DSA de menos de 2048 (NIST SP 800-131A
  Rev. 2 la prohíbe para firmas desde 2013), una EC de menos de 224 o una firma
  MD2/MD4/MD5/SHA-1, en `insecure` (0, y `any_insecure_offered` → **F**).

Los topes con nombre están en `scoring.grade_caps` de
[`algorithms.json`](../../web_crypto_checker/data/algorithms.json) y se aplican en
`_apply_caps`.

---

## Lo que estas comprobaciones **no** hacen

- **No se configuran en la política JSON.** Su severidad y su condición están en el
  código; `algorithms.json` solo aloja los `grade_caps` que unas pocas activan. Es
  la diferencia con las clases de algoritmo y las vulnerabilidades, que sí son
  datos.
- **La capa HTTP y casi todo el comportamiento de TLS no mueven la letra.**
  Producen hallazgos con su severidad —que cuentan para `--fail-on` y para el
  informe—, pero la nota la fijan las cinco clases que puntúan (protocolo,
  cifrado, grupo, firma y certificado) y los topes con nombre. Las excepciones:
  la compresión TLS (`tls_compression` → **C**), la falta de renegociación segura
  en un servidor de TLS 1.2 o anterior (`no_secure_renegotiation` → **C**) y un
  objetivo que solo sirve **HTTP en claro**, que se juzga con 0, `F` e
  `insecure`.
- **No inventan lo que no vieron.** Si `--active` no corrió, las comprobaciones de
  comportamiento que dependen de él no se evalúan a «bien»: sencillamente no salen,
  y el informe distingue «no medido» de «sin problemas».
</content>
