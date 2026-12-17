# Manual de política — vulnerabilidades

Volver al [manual](README.md) · relacionado:
[algoritmos](politica-algoritmos.md) · [configuración](politica-configuracion.md) ·
[normativas](politica-normativas.md) · [English](../en/politica-vulnerabilidades.md).

Una vulnerabilidad conocida se escribe entera como un dato en la lista
`vulnerabilities` de
[`algorithms.json`](../../web_crypto_checker/data/algorithms.json). No hace falta
programar: [`vulnerabilities.py`](../../web_crypto_checker/vulnerabilities.py) solo
evalúa el árbol de condiciones que ya está en el fichero. Por eso es el sitio
donde debe ir todo lo que se pueda detectar **de lo que un servidor ofrece en el
cable**, y también las vulnerabilidades que se leen de la **versión** que anuncia
la cabecera `Server`.

---

## La forma de una entrada

```json
{
  "id": "SWEET32",
  "name": "Sweet32 (64-bit block cipher)",
  "severity": "medium",
  "description": "Qué pasa y por qué importa, para quien no lo conoce.",
  "remediation": "Qué hacer exactamente. Un mandato, no un consejo.",
  "references": ["CVE-2016-2183"],
  "detection": { "cipher_tag": "3des" }
}
```

| Campo | Obligatorio | Notas |
|---|---|---|
| `id` | **sí** | El título estable en el informe y la clave de traducción. |
| `name` | **sí** | Nombre legible. |
| `severity` | **sí** | `critical`, `high`, `medium`, `low`, `info`. Se valida al cargar. |
| `description` | sí en la práctica | Escríbela para quien la lee a las dos de la mañana. |
| `remediation` | sí en la práctica | Sin esto, es una queja. |
| `references` | sí en la práctica | **Sin referencia es una opinión.** Una regla por versión enlaza el aviso oficial del proyecto. |
| `detection` | **sí** | La condición. Todo lo demás de este manual. |
| `affects` | no | `server` (por defecto) o `client`: una que solo afecta al cliente se informa y nunca pesa contra el servidor. |

---

## La gramática de detección

Una condición es un objeto con **una** clave que la define. Hay cuatro
condiciones que miran algo y tres que combinan otras.
[`_validate_detection`](../../web_crypto_checker/policy.py) recorre el árbol **al
cargar** la política: un nodo con cero o dos claves, una combinación mal
escrita o una regla de versión que no se puede leer dan un error con el id de la
vulnerabilidad en vez de una regla que no casa nunca y nadie nota.

### `protocol` — una versión está admitida

```json
"detection": { "protocol": "ssl2" }
```

Casa si el servidor **admite** esa versión. El identificador es el mismo que en
la clase `protocols` (`ssl2`, `ssl3`, `tls1_0`, `tls1_1`, `tls1_2`, `tls1_3`).
Así se detectan DROWN (`ssl2`) y POODLE (`ssl3`): la presencia de una versión
rota es la vulnerabilidad, y ninguna configuración de suites la arregla.

### `cipher_tag` — una suite ofrecida lleva una etiqueta

```json
"detection": { "cipher_tag": "3des" }
```

Casa si **alguna** de las suites que el servidor ofrece lleva esa etiqueta de
forma. Las etiquetas son las mismas que clasifican las suites, derivadas del
nombre por [`cipher_suite_tags`](../../web_crypto_checker/tls/constants.py) —ver
[`politica-algoritmos.md`](politica-algoritmos.md).

Con `"protocols": [...]` la suite tiene que negociarse en una de esas versiones:

```json
"detection": { "cipher_tag": "cbc", "protocols": ["ssl3", "tls1_0"] }
```

Así se detecta BEAST: una suite CBC negociada en SSL 3.0 o TLS 1.0, con el IV
encadenado y predecible que explota. TLS 1.1 y posteriores llevan IV explícito y
no están afectadas, así que una suite CBC que solo ofrece TLS 1.2 no la dispara.

> **Detectar por etiqueta es lo que hace que la regla no envejezca.** `{"cipher_tag":
> "cbc"}` sigue valiendo cuando aparezca una suite CBC que hoy no existe; una
> lista de nombres, no. Es también lo que deja la evidencia lista: el informe
> nombra las suites concretas que dispararon el hallazgo.

### `observed` — algo que el escaneo midió

```json
"detection": { "observed": "http_compression" }
```

Casa si el escaneo **midió** eso en la conexión. Los nombres son una lista
cerrada (`OBSERVATIONS` en
[`vulnerabilities.py`](../../web_crypto_checker/vulnerabilities.py)), y uno que no
está en ella es un error al cargar la política, no una regla que no casa nunca:

| Observación | Qué se midió |
|---|---|
| `http_compression` | La respuesta HTTP sobre TLS llega con un `Content-Encoding` que comprime (`gzip`, `deflate`, `br`…). La petición manda `Accept-Encoding: gzip, deflate`, como un navegador. |
| `http_compression_reflected` | La página comprimida devuelve en su cuerpo, ya descomprimido, una marca aleatoria que un segundo GET le manda en la consulta (`wcc-reflection-check=`). |
| `dhe_key_reuse` | Dos negociaciones DHE de TLS 1.2 recibieron el mismo valor público del servidor (`dh_Ys`): el servidor conserva su secreto DH entre conexiones. |

La evidencia dice qué lo mostró (`Content-Encoding: gzip`, la marca devuelta, el
mismo valor DHE en dos negociaciones). Lo que no se pudo medir no casa: un
servidor que no negocia DHE no tiene secreto que reutilizar, y la reflexión solo
se prueba si la página llega comprimida.

### `version` — la versión que anuncia la cabecera `Server`

```json
"detection": { "version": {
  "product": "nginx",
  "affected": [
    {"introduced": "1.9.5", "fixed": "1.16.1"},
    {"introduced": "1.17.0", "fixed": "1.17.3"}
  ]
}}
```

Casa si el producto que nombra la cabecera `Server` (`nginx`, `Apache`,
`OpenSSL`) tiene una versión dentro de alguna ventana `introduced ≤ versión <
fixed` (`fixed` vacío: sin versión corregida). Las ventanas son las del **aviso
oficial** de cada proyecto (nginx.org, httpd.apache.org, openssl-library.org), que
la entrada enlaza en `references`. Una versión **no es una medida**, así que el
resultado lo dice:

- una cabecera de un build sin distribución (`nginx/1.20.0`) da una coincidencia
  **por versión** (`version_based`): la versión está en la ventana, leída de la
  cabecera;
- una cabecera que nombra una distribución (`nginx/1.18.0 (Ubuntu)`,
  `Apache/2.4.38 (Debian)`), que retroporta arreglos sin cambiar el número, o que
  esconde la versión (`server_tokens off`), da una coincidencia
  **indeterminada** (`undetermined`), con lo que haría falta para resolverla
  (`needs`).

Ninguna de las dos está confirmada, así que **no mueve la nota** (ver más abajo).

Dos claves opcionales de la regla acotan **a qué servidor se refiere el aviso**,
porque hay avisos que no tocan a un servidor HTTPS por mucho que su versión caiga
en la ventana:

- `"platform": "windows"` — el fallo solo existe en los builds de Windows. Casa
  solo si un comentario de la cabecera nombra Windows (`(Win32)`, `(Win64)`); si
  nombra otra plataforma (`(Unix)`, una distribución, un BSD) no casa, y si no
  nombra ninguna (`nginx/1.2.0`, que nunca la dice) la coincidencia es
  **indeterminada**, con `needs` = la plataforma del servidor.
- `"transport": "dtls"` — el fallo está en el código de DTLS, que un servidor
  HTTPS no ejecuta: esta herramienta escanea TLS sobre TCP, así que **no casa
  nunca** (ni como indeterminada: no hay cabecera mejor que lo resuelva). La
  entrada sigue en el catálogo y en `--list-vulnerabilities`.

Cualquier otro valor en esas dos claves se rechaza al cargar la política, porque
sería un alcance que nadie comprueba. Un aviso que solo afecta al **cliente**
(el código de cliente de la biblioteca: DANE, CMP, el cliente HTTP, la clave RSA
temporal que acepta un cliente) lleva `"affects": "client"`: se informa, y no
cuenta en la nota, el veredicto, la conformidad, «Arregla primero» ni
`--fail-on`.

### `all`, `any`, `not` — para combinar

```json
"detection": {
  "all": [
    { "protocol": "tls1_2" },
    { "cipher_tag": "3des" }
  ]
}
```

`all` casa si todas sus ramas casan; `any`, si alguna; `not`, si su rama no casa.
Se anidan sin límite. La evidencia de un `all`/`any` es la unión de lo que casó
por debajo.

---

## Lo que se observa en el cable y lo que se lee de la versión

Trece entradas se detectan **mirando lo que el servidor ofrece y hace de
verdad**: [`evaluate`](../../web_crypto_checker/vulnerabilities.py) construye el
conjunto de protocolos admitidos, las etiquetas de cada suite ofrecida, con las
versiones en que se negoció, y lo que el escaneo midió (`observed`), y evalúa cada
árbol contra ellos. Son coincidencias
**confirmadas**.

| id | Detección |
|---|---|
| `CVE-2016-0800` — DROWN | `protocol: ssl2` |
| `CVE-2014-3566` — POODLE | `protocol: ssl3` |
| `SWEET32` — bloque de 64 bits | `cipher_tag: block-64` |
| `RC4` — sesgo del *keystream* | `cipher_tag: rc4` |
| `FREAK-LOGJAM` — exportación | `cipher_tag: export` |
| `NULL-CIPHER` — sin cifrado | `cipher_tag: null` |
| `ANON-CIPHER` — sin autenticación | `cipher_tag: anon` |
| `DES` — DES simple | `cipher_tag: des` |
| `CVE-2011-3389` — BEAST | `cipher_tag: cbc` en `ssl3` o `tls1_0` |
| `NO-FORWARD-SECRECY` — sin PFS | `cipher_tag: no-forward-secrecy` (cita RFC 9325 §4.1) |
| `BREACH` — compresión HTTP que devuelve la petición (media) | `observed: http_compression` y `observed: http_compression_reflected` (CVE-2013-3587) |
| `HTTP-COMPRESSION` — compresión HTTP sin reflexión observada (baja) | `observed: http_compression` y no `http_compression_reflected` |
| `RACCOON` — secreto DH reutilizado (baja) | `cipher_tag: static-dh` (DH_RSA, DH_DSS) o `observed: dhe_key_reuse` |

`BREACH` mide la compresión y la reflexión, no si la página lleva además un
secreto (un token CSRF, un valor de sesión): eso no se puede ver desde fuera, y la
descripción lo dice.

El resto se lee de la **versión** de la cabecera `Server` contra los avisos del
propio fabricante:

- **nginx**: todos los de nginx.org salvo CVE-2009-4487, que ninguna versión
  corrige. nginx.org no da gravedad, así que la de una entrada de nginx sale del
  tipo de fallo que nombra su título: `high` si escribe o libera memoria que no
  debe (desbordamiento —*overflow*, *overwrite*, *underflow*—, *use-after-free*,
  corrupción de memoria) y `medium` todo lo demás, también leer de más
  (*overread*, revelación de memoria), una desreferencia de puntero nulo o
  inválido, el consumo de CPU o de memoria, un recorrido de directorios, una
  inyección o un salto de una comprobación. Un test recorre las 78 entradas y
  comprueba que cada gravedad es la que da esta regla.
- **Apache httpd**: todos los de las páginas de seguridad de las ramas 2.2 y 2.4,
  con su gravedad (`critical` → `critical`, `important` → `high`, `moderate` →
  `medium`, `low` → `low`).
- **OpenSSL**: los avisos que afectan a las ramas 1.0.1, 1.1.1 y 3.5, cada uno con
  las ventanas que el aviso da para cada rama y con la gravedad de OpenSSL
  (Heartbleed y la inyección CCS por versión, cuya confirmación es la sonda
  activa, entre ellos).

En total, unas 510 vulnerabilidades. **No** cubre el software distinto de nginx,
Apache httpd y OpenSSL, ni los avisos de OpenSSL que no afectan a ninguna de esas
tres ramas. `--list-vulnerabilities` las enseña todas, con su forma de detección
(`observed` sale como «lo que el escaneo midió en la conexión»), y dice lo que
**no** se comprueba: los oráculos de relleno que solo se ven en los tiempos de
respuesta, si una página comprimida lleva además un secreto y los avisos de
software distinto de nginx, Apache httpd y OpenSSL.

### Lo que se detecta aquí y lo que se detecta en otra parte

Esta lista cubre lo **pasivo**: lo que se ve negociando y pidiendo la página, sin
`--active`. Tres detecciones
relacionadas viven fuera, a propósito, porque no son un árbol de condiciones:

- **DROWN / SSL 2.0.** El ClientHello de SSL 2.0 tiene otro formato, así que no
  es un registro TLS: se prueba aparte y se expone como el protocolo `ssl2`, que
  es lo que casa la condición de arriba. Que además ofrezca cifrados de
  exportación (lo que hace DROWN práctico, no solo posible) es un hallazgo propio,
  `SSLV2-EXPORT-CIPHERS`.
- **ROBOT / Bleichenbacher.** La superficie está aquí, marcada de forma pasiva:
  una suite sin forward secrecy usa RSA estático, que es justo el oráculo de
  relleno de ROBOT. Confirmar un oráculo **vivo** es una sonda activa aparte
  ([`tls/robot.py`](../../web_crypto_checker/tls/robot.py), tras `--active`), como
  Heartbleed, CCS injection y la renegociación insegura. Las sondas hablan la
  versión y las suites del servidor: Heartbleed y CCS se prueban en cada versión
  ≤ TLS 1.2 que acepta, con sus suites, la mejor primero; ROBOT ofrece todas las
  suites `TLS_RSA_*` enumeradas en su versión y prueba también el flujo
  «acortado», sin ChangeCipherSpec ni Finished. Corren **antes** de la nota, así
  que lo que confirman ya cuenta en ella.
- El resto de comprobaciones de comportamiento de TLS (renegociación, compresión
  CRIME, downgrade…) son hallazgos, no vulnerabilidades de esta lista; están en
  [`politica-configuracion.md`](politica-configuracion.md).

> **No mirar no es lo mismo que mirar y no encontrar nada.** Una detección que
> necesita `--active` no se evalúa a «no vulnerable» en silencio si no se pidió:
> la sonda activa sencillamente no corrió, y el informe lo dice. Informar de un
> servidor como no afectado porque nadie hizo la pregunta es el único modo de
> fallo que este módulo no puede tener.

---

## De la detección al informe

Cuando un árbol casa, [`evaluate`](../../web_crypto_checker/vulnerabilities.py)
produce un `VulnerabilityMatch` con el id, el nombre, la severidad, la
descripción, la remediación, las referencias y la **evidencia**: la lista
ordenada de protocolos, suites o versiones concretos que dispararon la regla, y
si es por versión (`version_based`), indeterminada (`undetermined`, con `needs`)
o de cliente (`affects`). Conviven con los hallazgos de certificado, de
comportamiento y de capa HTTP en el mismo informe, y las críticas y altas del
servidor salen en «Arregla primero» (las confirmadas antes que las de versión;
nunca las indeterminadas ni las de cliente).

**Solo las confirmadas mueven la nota**, las que se ven en el cable o confirma
una sonda, y solo las del servidor:

| Coincidencia confirmada | Tope | Veredicto |
|---|---|---|
| Crítica (`NULL-CIPHER`, `ANON-CIPHER`, Heartbleed confirmado…) | `critical_vulnerability` → **F** | `insecure` |
| Alta (DROWN, POODLE, `FREAK-LOGJAM`, `DES`, CCS confirmado…) | `high_vulnerability` → **C** | como mucho `weak` |
| `HEARTBLEED`, `CCS-INJECTION`, `ROBOT` o `INSECURE-RENEGOTIATION` confirmados por sonda | `active_vulnerability_confirmed` → **F** | `insecure` |

Las de versión, las indeterminadas y las de cliente se informan y no topan. Las
medias y bajas tampoco: lo que castiga a Sweet32 o a RC4 es la categoría de la
suite que las hace posibles (una suite RC4 es `insecure`, y
`any_insecure_offered` baja la nota a F). Ver
[`politica-puntuacion.md`](politica-puntuacion.md).

---

## Escribir una nueva, paso a paso

1. **Busca la referencia primero.** El CVE, el aviso, el commit. Si no la
   encuentras, no la escribas.
2. **Decide qué la detecta de verdad, y que sea observable en el cable.** ¿Es una
   versión admitida? ¿Es una etiqueta de una suite ofrecida? ¿Es algo que el
   escaneo ya mide (`observed`)? ¿Varias a la vez? Escribe
   la condición más estrecha que sea correcta. Una regla `version` solo cuando
   no hay forma de verlo en el cable, con las ventanas copiadas del aviso oficial
   y el aviso en `references`.
3. **Prefiere `cipher_tag` a nombres.** Si la etiqueta que necesitas no existe
   todavía, se añade en
   [`cipher_suite_tags`](../../web_crypto_checker/tls/constants.py), no en esta
   lista: así la clasificación y la detección comparten la misma verdad.
4. **Escribe `remediation` como una orden.** «Desactiva las suites 3DES», no
   «considere revisar».
5. **Pruébala en los dos sentidos**: que salta en un servidor con el defecto y que
   **no** salta en uno moderno.

```bash
web-crypto-checker --config mi-politica.json ejemplo-vulnerable.test
web-crypto-checker --config mi-politica.json example.com   # no debe aparecer
```

---

## Los tres errores que se cometen

**Detectar por nombre lo que se debería detectar por propiedad.** Si escribes la
lista de las suites CBC que conoces hoy, tu regla envejece. Usa `cipher_tag`.

**Meter aquí lo que necesita una sonda activa.** Esta gramática solo ve lo que se
ofrece, lo que el escaneo ya mide (`observed`) y lo que anuncia la cabecera; una
observación nueva se añade en el código, no en la política. Un oráculo vivo, Heartbleed o CCS injection
se confirman con `--active`, no con un `cipher_tag`; una regla `version` solo dice
dónde mirar.

**Olvidar la remediación.** Un informe con diez hallazgos y ninguna instrucción
no cambia nada en ningún servidor.
</content>
