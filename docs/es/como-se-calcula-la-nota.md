# Cómo se calcula la nota

Volver al [manual](README.md) · relacionado: [puntuación y topes](politica-puntuacion.md) ·
[fichero de política](politicas.md) · [English](../en/como-se-calcula-la-nota.md).

Este documento es **el sistema de puntuación completo y público**. No hay nada
oculto: todos los números salen del fichero de política
[`web_crypto_checker/data/algorithms.json`](../../web_crypto_checker/data/algorithms.json),
que se puede leer y cambiar, y el cálculo entero está en
[`assessment.py`](../../web_crypto_checker/assessment.py) (`assess`, `_score`,
`_apply_caps`) y [`policy.py`](../../web_crypto_checker/policy.py). Todas las cifras
de esta página son las de la política que trae la herramienta; con una política
propia (ver [Política propia](#política-propia-qué-números-cambia)) cambian.

Si lo que quieres es **cambiar** esos números, ve a
[`politica-puntuacion.md`](politica-puntuacion.md). Esto explica **cómo
funciona** y **por qué**, que es lo que necesita alguien a quien le acaba de
llegar una C y quiere saber si es justa.

## De dónde salen estos números (y de dónde no)

Conviene separar dos cosas, porque tienen orígenes distintos:

- **Qué algoritmo es bueno o malo** —que TLS 1.0 sea *weak* o que un cifrado
  AEAD sea *recommended*— **sale de documentos**: Mozilla Server Side TLS,
  NIST SP 800-52 Rev. 2, IETF BCP 195 (RFC 9325), la retirada de TLS 1.0/1.1
  por el RFC 8996, POODLE para SSL 3.0, DROWN para SSL 2.0. Cada protocolo,
  grupo o firma lo dice en su `note` dentro del fichero, y el bloque `metadata`
  cita las referencias de la política.
- **Cómo esos juicios se convierten en una letra** —los puntos por categoría,
  los pesos por clase, la escala de notas (A+…F, con una E entre medias) y los
  topes— **es criterio propio de esta herramienta**, no está tomado de ningún
  documento externo. Es una metodología: legítima, pero una **elección**. Por
  eso está escrita entera aquí y justificada, para poder discutirla o cambiarla,
  no para confundirla con un requisito documentado.

La única cifra de puntuación que **sí** sale de un documento son las **bandas de
fuerza en bits**: son las de NIST SP 800-57 Part 1 Rev. 5. Los **nombres** de
esas bandas (rota, heredada, transitoria, aceptable, fuerte, máxima) son
presentación propia, y la fuerza **no interviene en la nota**.

---

## El cálculo en una línea

```
sondas activas (con --active) → categoría de cada algoritmo → peor categoría por clase
→ puntos de esa categoría → media ponderada redondeada (la puntuación, 0–100)
→ letra según la escala → topes, que solo pueden bajar la letra
→ suelo del veredicto → HTTP en claro, que lo fuerza todo
```

**No hay una fase de modificadores** que sume o reste puntos sueltos por hechos
aislados. Lo que un servidor pierde por un hecho grave lo deciden los topes, y
los topes **bajan la letra, no la puntuación** (`score`).

Las **sondas activas** (`--active`: Heartbleed, inyección CCS, ROBOT,
renegociación insegura) corren **antes** de la nota, así que lo que confirman ya
cuenta en ella. Sin `--active` no se lanzan, y todos los formatos legibles lo
dicen arriba: lo que solo ellas detectan queda **sin comprobar**, no limpio.

---

## Dos respuestas, no una

La herramienta da **dos cosas distintas** sobre cada servidor y conviene no
confundirlas:

| | Qué es | Para qué sirve |
|---|---|---|
| **La puntuación** (`score`, 0–100) y **la nota** (`grade`, `A+` … `F`) | Un número y su letra, con los topes aplicados a la letra. | Comparar, seguir en el tiempo, poner en un panel. |
| **El veredicto** (`secure`, `acceptable`, `weak`, `insecure`, `unknown`) | Un juicio sobre el estado. | Decidir si hay que actuar. |

Se calculan por caminos distintos a propósito: **un promedio alto no borra una
cosa rota**. La nota es una media ponderada con techos; el veredicto es la peor
categoría que el servidor ofrece, sin promediar, con un suelo que le ponen la
nota y las vulnerabilidades confirmadas.

En lo peor coinciden siempre: ofrecer algo `insecure` deja esa clase en la
categoría `insecure`, lo que **a la vez** fija el veredicto en `insecure` y
dispara el tope `any_insecure_offered`, que baja la nota a `F`. Y al revés: una
`F` es **siempre** `insecure` (paso 6). Con la política por defecto, `F` e
`insecure` van juntas. Fuera de ahí **pueden diferir**, y es intencionado: un
certificado EC P-224 deja la nota en `C` con veredicto `weak` (lo frena el tope
`any_weak_offered`), uno autofirmado que está en tu `--ca-bundle` deja
`C` con veredicto `acceptable` (lo frena un tope, no una categoría) y un
servidor del que no se pudo leer el certificado saca `C` con veredicto `unknown`.

### La tabla de veredictos

El veredicto sale de la peor categoría entre **todas** las clases puntuadas
(protocolo, cifrado, grupo, firma y certificado), y después se le aplica el
suelo del paso 6:

| Veredicto | Cuándo |
|---|---|
| `secure` | Lo peor que ofrece es `recommended`. |
| `acceptable` | Lo peor es `acceptable`: nada débil ni inseguro, pero algo mejorable. El hallazgo informativo `ALGORITHM-ACCEPTABLE` nombra lo que lo deja ahí (por ejemplo `group: ffdhe2048`), para que la razón esté en todos los formatos y no solo en la línea de motivos de la consola y el HTML. |
| `weak` | Lo peor es `weak` o `unknown` (algo que la política no reconoce), o tiene una vulnerabilidad **alta confirmada**. |
| `insecure` | Ofrece algo de categoría `insecure` (un certificado inválido, el por defecto o el alternativo, cuenta como tal), su nota es `F`, tiene una vulnerabilidad **crítica confirmada** o un ataque confirmado por sonda, o sirve HTTP en claro. |
| `unknown` | Se alcanzó el servidor pero ninguna clase tiene puntos (no se negoció nada que puntuar), no se pudo leer su certificado, o el escaneo no pudo medirlo todo. Los dos últimos solo sustituyen a `secure` o `acceptable`: no tapan algo peor. |
| `error` | No se pudo escanear: no se resolvió el nombre, o no responde ni por TLS ni por HTTP en claro. |

Sobre `unknown` sin puntos: si ninguna clase produce una categoría con puntos,
la herramienta **no inventa una nota**. Devuelve `score`, `grade` y
`score_breakdown` a `null` y marca el veredicto como `unknown`. Dar una `F`
haría pensar que el servidor es inseguro, y una `A` que es correcto; ninguna
está respaldada por la evidencia. Un servidor que responde TLS y rechaza todas
las versiones y suites que se le ofrecen da además el hallazgo
`TLS-NOTHING-NEGOTIATED` (alta): no se evaluó, y un resumen de «nada crítico»
sobre él sería falso.

---

## Los pasos

### 1. Cada algoritmo recibe una categoría

De las listas del fichero de política (`categories`). Cada categoría vale unos
puntos:

| Categoría | Puntos |
|---|---|
| `recommended` | 100 |
| `acceptable` | 80 |
| `unknown` | 40 |
| `weak` | 40 |
| `insecure` | 0 |
| `informational` | *no puntúa* |

**Nada desconocido puntúa como bueno.** `unknown` es lo que la política no
reconoce: una suite que la herramienta no sabe nombrar (sale como
`UNKNOWN-0x....`), un grupo o un esquema de firma que no está en las listas, una
curva, un tipo de clave o un OID de firma del certificado desconocidos. Vale lo
mismo que `weak` (40), se ordena entre `acceptable` y `weak` y da el veredicto
`weak`: nadie puede responder de lo que nadie ha nombrado. Sale en el informe con
el hallazgo `ALGORITHM-UNRECOGNISED` para que alguien lo mire. A diferencia de
`weak`, **no** activa el tope `any_weak_offered`: solo resta sus puntos.
`informational`, y cualquier categoría cuyo `score` sea `null`, no puntúa.

### 2. Qué se puntúa: cinco clases

La nota pondera **cinco clases**. Todo lo demás que mide la herramienta sale en
el informe, y algunas cosas ponen topes (paso 5), pero no forman clase:

| Clase (`key`) | Qué entra | Cómo se clasifica cada elemento |
|---|---|---|
| Protocolo (`protocol`) | Cada versión que el servidor **acepta**: TLS 1.3, 1.2, 1.1, 1.0, SSL 3.0 y SSL 2.0 (este con su propia sonda). | Lista `protocols` de la política (`tls1_3` recommended, `tls1_2` acceptable, `tls1_1` y `tls1_0` weak, `ssl3` y `ssl2` insecure). |
| Cifrado (`cipher`) | Cada suite de cifrado aceptada, también las que solo salen en la segunda pasada de la enumeración (ver más abajo). | Por sus **etiquetas de forma** derivadas del nombre (`cipher_tag_categories`): se queda con la peor etiqueta mapeada. Una suite sin nombre (`UNKNOWN-0x....`) es `unknown`. |
| Grupo (`group`) | Los grupos de intercambio de claves con nombre que el servidor acepta, en TLS 1.3 y también por debajo (las curvas ECDHE de TLS 1.0-1.2, aunque ofrezca TLS 1.3: una curva débil que guarda para clientes viejos también la sirve), más el grupo DH de una suite DHE de TLS 1.2, que entra como `DHE <bits>-bit`. | Lista `groups` de la política; el DHE, por el tamaño de su primo: < 2048 bits `insecure` (NIST SP 800-131A Rev. 2 lo prohíbe para el acuerdo de claves), de 2048 a 3071 `acceptable`, ≥ 3072 `recommended`. |
| Firma (`signature`) | Los esquemas de firma que el servidor acepta en TLS 1.3, más el que elige un servidor TLS 1.2 cuando se le ofrece la lista de un cliente actual (SHA-1 al final), **en cada certificado con el que firma** (ECDSA, RSA y DSA por separado: un servidor con doble certificado puede firmar distinto en cada vía), y el SHA-1 que elija frente a la lista de un cliente actual sin RSA-PSS (OpenSSL 1.0.2). La vía DSA (`DHE_DSS`) no se llega a medir: ni la lista de un cliente actual ni la de solo SHA-1 llevan esquemas DSA, porque ningún cliente actual negocia DSA, así que una vía DSA que firmase con SHA-1 no se ve. Que aún firme con SHA-1 si el cliente solo ofrece SHA-1 no entra en la clase: es el hallazgo bajo `SIGNATURE-SHA1-FALLBACK`, sin tope. | Lista `signatures` de la política. |
| Certificado (`certificate`) | El certificado **hoja** por defecto, **cada intermedio** que no es ancla y el **certificado alternativo** (un segundo certificado de otro tipo de clave), si lo hay. | La peor categoría entre la clave y la firma de cada uno (tabla siguiente), y `insecure` si el certificado por defecto o el alternativo es inválido. |

**Los grupos y las firmas solo restan.** Una clase de grupos o de firmas en la
que todo es `recommended` **no entra en la media**: medir dos clases más no puede
subir la nota de un servidor por encima de lo que le dan sus versiones, sus
suites y su certificado. Si algo de ellas es `acceptable` o peor, entra con su
peso y baja la puntuación.

Las etiquetas de una suite y su categoría en la política por defecto:
`null`, `anon`, `export`, `rc4`, `des`, `md5` → `insecure`; `3des`, `idea`
(bloque de 64 bits) y `sha1` (la suite acaba en `_SHA`, es decir, HMAC-SHA1,
fuera de TLS 1.3) → `weak`; `cbc`, `no-forward-secrecy` y `ccm8` (CCM con
etiqueta de 8 bytes, que RFC 8447 §8 no marca «Recommended») → `acceptable`;
`aead` → `recommended`; `pfs`, `static-dh`, `block-64` y `rsa-kx` no están mapeadas y no cuentan. Las etiquetas se leen del
nombre IANA de la suite. Por eso `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` (`cbc`,
`sha1`) es `weak`, `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` (`cbc`) es
`acceptable`, `TLS_RSA_WITH_AES_128_GCM_SHA256` (`aead`, `no-forward-secrecy`)
también es `acceptable` y `TLS_AES_128_CCM_8_SHA256` (`aead`, `ccm8`, `pfs`), lo mismo.

La enumeración de suites tiene **dos pasadas**: primero la lista principal y
después, en tandas de 100, el resto de códigos del registro de IANA, con nombre
para las suites anónimas, NULL, export, DH/ECDH estáticas, Camellia, ARIA, SEED,
CCM e IDEA. Así una suite fuera de la lista principal no es invisible, y un
servidor que solo acepta esas no parece no hablar la versión.

El certificado, con reglas que están en el código (no en el JSON). Se aplican a
la hoja, a cada intermedio que no es ancla y al alternativo:

| Rasgo | Categoría |
|---|---|
| Clave RSA o DSA < 2048 bits (por debajo de los 112 bits de NIST SP 800-57 Tabla 2; SP 800-131A Rev. 2 la prohíbe para firmas desde 2013) | `insecure` |
| Clave DSA ≥ 2048 bits (TLS 1.3 la retiró y ningún navegador la acepta) | `weak` |
| Clave RSA ≥ 2048 bits | `recommended` |
| Clave EC < 224 bits (P-192) | `insecure` |
| Clave EC de 224 a 255 bits (P-224) | `weak` |
| Clave EC ≥ 256 bits (P-256, P-384, P-521) | `recommended` |
| Clave Ed25519 o Ed448 | `recommended` |
| Clave de tipo o tamaño no reconocido | `unknown` (40) |
| Firma con MD2, MD4, MD5 o SHA-1 (también RSASSA-PSS con SHA-1) | `insecure` |
| Firma con SHA-224 (RSA o ECDSA) | `acceptable` |
| Firma DSA con SHA-224 o SHA-256 | `weak` |
| Firma RSA PKCS#1 o ECDSA con SHA-256/384/512, RSASSA-PSS, Ed25519, Ed448 | `recommended` |
| Firma con un OID que la herramienta no conoce | `unknown` (40) |
| Certificado inválido (cualquier hallazgo de la lista de `certificate_invalid`, más abajo), por defecto o alternativo | `insecure`, sea cual sea la clave |

Un intermedio con una clave débil da además el hallazgo `CERT-CHAIN-WEAK-KEY`, y
uno firmado con un hash roto, `CERT-CHAIN-WEAK-SIGNATURE`: quien factorice un
intermedio de 512 bits emite certificados para cualquier nombre.

**No forman clase**, aunque se midan y se informen:

- **La capa HTTP** (HSTS, CSP, cookies, redirección a HTTPS…), **DNS** (CAA,
  DANE, registro HTTPS), la mayoría del **comportamiento de TLS** (Extended
  Master Secret, Encrypt-then-MAC, 0-RTT…), las vulnerabilidades **por versión**,
  las **indeterminadas** y las **de cliente**, y los hallazgos de **plugins**:
  producen hallazgos con su severidad —que cuentan para `--fail-on`, salvo las de
  cliente, que no son del servidor—, pero no mueven la nota. Un aviso solo de
  Windows no cuenta contra una cabecera `(Unix)` y uno solo de DTLS no cuenta
  nunca (ver [vulnerabilidades](politica-vulnerabilidades.md)).
- **Lo que sí pone tope sin formar clase**: la compresión TLS, la falta de
  renegociación segura (RFC 5746), las vulnerabilidades críticas o altas
  **confirmadas**, los ataques confirmados por sonda, un certificado que no se
  pudo leer y el HTTP en claro. Están en los pasos 5 y 7.

### 3. Cada clase se puntúa por **su peor miembro**

```
puntuación de la clase = puntos de la peor categoría con puntos entre lo que ofrece
```

No es la media, y esto es lo que más sorprende. La razón es el propio protocolo:
**quien elige el algoritmo es el cliente**, entre los que el servidor ofrece. Un
servidor con doce cifrados excelentes y uno roto puede ser llevado al roto por
cualquier cliente mal configurado —o por quien esté en medio—. Ofrecerlo es
permitirlo.

`informational` no entra en «la peor». `unknown` sí, y se ordena entre
`acceptable` y `weak`. Una clase en la que **nada** tiene categoría con puntos no
tiene puntuación y **sale del cálculo**, igual que una clase de grupos o de firmas
toda `recommended`.

### 4. Las clases se combinan con sus pesos

```json
"class_weights": { "protocol": 3, "cipher": 3, "certificate": 3, "group": 2, "signature": 1 }
```

```
puntuación = redondeo( Σ (puntuación de la clase × peso) / Σ pesos de las clases con puntuación )
```

- Los pesos no tienen que sumar nada en concreto: se normalizan dividiendo por
  la suma de los pesos **de las clases que han puntuado**. Una clase sin
  puntuación (grupos y firmas todos recomendados) sale del dividendo y del
  divisor: ni suma ni resta. Un **certificado que no se pudo leer** es distinto:
  la clase existe y no se midió, así que entra en la media con la mejor
  puntuación que puede tener una clase (100) y en el desglose sale como `null`.
  Lo no medido no puede bajar la nota: sin él, la media de lo medido caería por
  debajo de la del escaneo completo y la falta del certificado haría sola una
  `F`. Los topes `certificate_not_retrieved` y `scan_incomplete` la dejan como
  mucho en `C`, y el veredicto sale de lo medido (`unknown` o el peor de lo
  medido). Un servidor con TLS 1.3 impecable del que no se pudo leer el
  certificado saca 100, pero el tope lo deja en `C` (paso 5); uno con solo
  TLS 1.0-1.2 y una suite CBC-SHA (protocolo y suites `weak`) saca 60, `D`, con
  veredicto `weak`, la misma nota que el escaneo completo, y no una `F`
  «insegura» que nada de lo medido justifica.
- Una clase cuyo `key` no figure en `class_weights` pesa 0.
- El redondeo es el `round()` de Python: al entero más cercano y, en un empate
  exacto en ,5, al **par** (92,5 → 92; 93,5 → 94). Con la política por defecto
  nunca hay empate: los puntos son múltiplos de 20 y la suma de pesos es 9, 10,
  11 o 12, así que el cociente es entero o tiene decimales que no son ,5. Solo
  una política propia puede llegar a un ,5.
- Con los puntos por defecto (0–100) la puntuación está siempre entre **0 y
  100**. El código no la recorta: si una política propia pone una categoría en
  120, la puntuación puede pasar de 100.
- Si **ninguna** clase tiene puntuación (suma de pesos 0), no hay puntuación ni
  nota: veredicto `unknown`.

Con los pesos por defecto, y solo las tres clases de peso 3 presentes, cada una
vale un tercio de la nota. Lo que cuesta cada categoría en **una** de ellas,
partiendo de 100:

| Peor categoría de la clase | Puntos de la clase | Lo que resta a la puntuación |
|---|---|---|
| `recommended` | 100 | 0 |
| `acceptable` | 80 | 20 × 3 / 9 = 6,67 |
| `weak` o `unknown` | 40 | 60 × 3 / 9 = 20 (y `weak` además tope `C`) |
| `insecure` | 0 | 100 × 3 / 9 = 33,33 (y además tope `F`) |

Una clase de grupos o de firmas que entra cambia también el divisor: un grupo
`acceptable` (peso 2) con las otras tres en 100 da (300 + 300 + 300 + 80×2) / 11
= 96,4 → 96; una firma `acceptable` (peso 1), (900 + 80) / 10 = 98. Las restas
se suman entre clases y el redondeo se hace una sola vez, al final.

### 5. El número se convierte en letra, y luego bajan los topes

```json
"grades": [
  {"min": 95, "grade": "A+"}, {"min": 90, "grade": "A"}, {"min": 80, "grade": "B"},
  {"min": 70, "grade": "C"}, {"min": 60, "grade": "D"}, {"min": 50, "grade": "E"},
  {"min": 0, "grade": "F"}
]
```

| Nota | Puntuación |
|---|---|
| `A+` | 95–100 |
| `A` | 90–94 |
| `B` | 80–89 |
| `C` | 70–79 |
| `D` | 60–69 |
| `E` | 50–59 |
| `F` | 0–49 |

La escala va de la mejor nota a la peor y la última empieza en 0 (el cargador
rechaza otra cosa). Gana la primera entrada cuyo `min` la puntuación alcanza
(`puntuación ≥ min`). Una nota es solo su umbral: no hay condiciones extra que
cumplir para un `A+`.

Y después, **los topes**: condiciones que ponen un techo pase lo que pase con el
número. Se comprueban todas; la nota final es la **peor** entre la letra de la
puntuación y el techo de cada tope activo, según su posición en la escala.

| Tope (clave en `grade_caps`) | Se activa cuando… | Techo |
|---|---|---|
| `any_insecure_offered` | Alguna clase puntuada queda en `insecure`: un protocolo (SSL 2.0/3.0), una suite (NULL, anónima, EXPORT, RC4, DES, MD5), un grupo (`secp192r1`, DHE < 2048), una firma (SHA-1, MD5), una clave RSA o DSA < 2048 o EC < 224, una firma MD5/SHA-1 en la ruta del certificado, o un certificado inválido. | `F` |
| `any_weak_offered` | Alguna clase puntuada queda en `weak`: TLS 1.0/1.1, una suite 3DES, IDEA o CBC-SHA, un grupo débil (`secp224r1`), una clave EC P-224 o DSA de 2048 bits o más. | `C` |
| `sslv2_supported` | Acepta SSL 2.0. | `F` |
| `sslv3_supported` | Acepta SSL 3.0. | `F` |
| `no_tls12_or_higher` | No acepta ni TLS 1.2 ni TLS 1.3. | `F` |
| `weak_protocol_supported` | Acepta TLS 1.0 o TLS 1.1. | `C` |
| `certificate_invalid` | El certificado por defecto, o el alternativo, tiene alguno de estos hallazgos: `CERT-EXPIRED` (caducado), `CERT-NOT-YET-VALID` (aún no válido), `CERT-HOSTNAME-MISMATCH` (el nombre no coincide), `CERT-CHAIN-EXPIRED` (un intermedio fuera de su validez), `CERT-EKU-NO-SERVER-AUTH` (el propósito no autoriza `serverAuth`), `CERT-KEY-USAGE` (el KeyUsage prohíbe lo que el servidor hace con la clave), `CERT-UNTRUSTED`, `CERT-UNPARSEABLE` (la cadena no llega a una raíz de confianza; también una hoja autofirmada que no está en el almacén), `CERT-REVOKED` (revocado por OCSP, CRL o grapa OCSP), `CERT-BAD-SIGNATURE` (una firma de la cadena no verifica) `CERT-ROCA` (clave vulnerable a ROCA) o `CERT-RSA-EXPONENT` (exponente RSA inválido: firmas falsificables). En el alternativo sale como `CERT-ALTERNATE-INVALID`. | `F` |
| `self_signed` | El certificado hoja por defecto, o el alternativo, es autofirmado (`CERT-SELF-SIGNED`). | `C` |
| `certificate_not_retrieved` | El servidor habla TLS pero no se pudo leer su certificado (`CERT-NOT-RETRIEVED`, alta). | `C` |
| `critical_vulnerability` | Una vulnerabilidad **crítica confirmada** del servidor. | `F` |
| `high_vulnerability` | Una vulnerabilidad **alta confirmada** del servidor. | `C` |
| `active_vulnerability_confirmed` | Una sonda activa confirmó un ataque: `HEARTBLEED`, `CCS-INJECTION`, `ROBOT` o `INSECURE-RENEGOTIATION`. | `F` |
| `tls_compression` | El servidor acepta compresión TLS (CRIME; NIST SP 800-52r2 §3.7 solo admite el método nulo). | `C` |
| `no_secure_renegotiation` | Un servidor de TLS 1.2 o anterior sin renegociación segura (RFC 5746; NIST SP 800-52r2 §3.4.1.1). | `C` |
| `scan_incomplete` | El escaneo no pudo medirlo todo (`SCAN-INCOMPLETE`): una sonda que la red cortó, también una activa de `--active`, o una capa HTTP sin respuesta de un servidor que enseñó su certificado. La nota sale marcada «incompleta». | `C` |

Detalles que conviene saber:

- **Los topes bajan la letra, no la puntuación.** `score` y
  `score_breakdown.base_score` son siempre la media ponderada; un autofirmado de
  tu `--ca-bundle` puede salir con `score` 93 y `grade` `C`.
  `score_breakdown.final_score` es esa puntuación **limitada al techo de la banda
  de su nota** (79 para una `C`, 49 para una `F`): la cifra que representa la nota
  ya topada, y la que usa la media del parque (más abajo).
- **Un certificado inválido cuesta dos veces**: la clase de certificado pasa a
  `insecure` (0 puntos, la puntuación baja 33 puntos) y se activan a la vez
  `certificate_invalid` y `any_insecure_offered`. Vale igual para el certificado
  por defecto y para el **alternativo**.
- **Una hoja autofirmada**: con el almacén público del sistema (lo normal) no
  llega a ninguna raíz, sale `CERT-UNTRUSTED` y la nota es `F` por
  `certificate_invalid`. Si la autofirmada está en tu `--ca-bundle`, o con
  `--no-trust` (sin validar cadenas), solo queda `self_signed`: `C`.
- **Solo topan las vulnerabilidades confirmadas**: las que se ven en el cable o
  las que confirma una sonda activa. Una vulnerabilidad leída de la versión de la
  cabecera `Server` (`version_based`), una indeterminada (la cabecera nombra una
  distribución que retroporta arreglos, o esconde la versión) y una que solo
  afecta al cliente se informan y **no** topan.
- **`applied_caps` lista todos los topes activos** que tienen clave en
  `grade_caps`, aunque no hayan bajado nada porque la letra ya estaba por debajo
  (por ejemplo, `weak_protocol_supported` con una puntuación de 60, que ya es
  `D`). La línea «nota X por: …» de los informes legibles sale de esa lista, con
  los motivos separados por «; ».
- **Lo que no pone tope**: HSTS ausente, una vulnerabilidad por versión o
  indeterminada, una suite, un grupo o una firma `unknown` (restan sus 40 puntos,
  pero no activan `any_weak_offered`) o un hallazgo de capa HTTP no bajan la
  letra.

### 6. El veredicto, y su suelo

Después de la nota, el veredicto de la tabla de arriba se corrige para que no
diga algo mejor que la nota y las vulnerabilidades confirmadas:

- Una nota `F` (la última de la escala) es siempre `insecure`.
- Una vulnerabilidad crítica confirmada o un ataque confirmado por sonda
  (`HEARTBLEED`, `CCS-INJECTION`, `ROBOT`, `INSECURE-RENEGOTIATION`) dan
  `insecure`, aunque una política propia quite el tope.
- Una vulnerabilidad alta confirmada deja el veredicto como mucho en `weak`.
- Un certificado que no se pudo leer, o un escaneo que no pudo medirlo todo, no
  pueden dar `secure` ni `acceptable`: pasan a `unknown`.
- Un certificado alternativo inválido deja el veredicto en `insecure`.

### 7. El caso que lo fuerza todo: HTTP en claro

Si el objetivo no habla TLS pero sí sirve HTTP sin cifrar, no se descarta: se
juzga con `score` 0, `grade` `F` y veredicto `insecure`, sin más aritmética. Su
`score_breakdown` no trae clases y registra `cleartext_http` en `applied_caps`.

---

## Ejemplos completos, calculados de verdad

Cada ejemplo está comprobado ejecutando `assess()` de la herramienta sobre esas
observaciones, y los marcados con «corpus» son informes guardados de
`tests/policy-corpus/` que se pueden reproducir sin
escanear nada:

```bash
python3 -m web_crypto_checker --reanalyse tests/policy-corpus/modern.json --format json
```

En todos, el certificado es válido, de confianza y con el nombre correcto, y los
grupos y las firmas son todos `recommended` (así que esas dos clases no entran),
salvo que se diga otra cosa.

### A. Servidor moderno, solo TLS 1.3

TLS 1.3 únicamente; suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
`TLS_CHACHA20_POLY1305_SHA256`; grupos `X25519MLKEM768`, `x25519`, `secp384r1`;
certificado ECDSA P-256 firmado con `ecdsa-with-SHA384`.

```
protocolo:   tls1_3 recommended                       → 100
cifrado:     las tres suites, etiqueta aead           → 100
grupo:       todo recommended                         → no entra
firma:       todo recommended                         → no entra
certificado: EC 256 recommended, firma recommended    → 100

puntuación = (100×3 + 100×3 + 100×3) / 9 = 900 / 9 = 100
100 ≥ 95 → A+          topes: ninguno
nota: A+      puntuación: 100      veredicto: secure
```

### B. TLS 1.2 y 1.3, todo AEAD (corpus `modern.json`)

Lo mismo que A, pero acepta también TLS 1.2 con una suite ECDHE-GCM.

```
protocolo:   tls1_2 acceptable, tls1_3 recommended → peor: acceptable → 80
cifrado:     todo aead                                               → 100
certificado: recommended                                             → 100

puntuación = (80×3 + 100×3 + 100×3) / 9 = 840 / 9 = 93,33 → 93
93 ≥ 90 → A            topes: ninguno
nota: A       puntuación: 93       veredicto: acceptable
```

Aceptar TLS 1.2 cuesta el `A+` (6,67 puntos) y deja el veredicto en
`acceptable`, no en `secure`: TLS 1.2 es aceptable, no recomendado.

### C. El mismo servidor, pero aceptando también TLS 1.0 → tope en C

```
protocolo:   tls1_0 weak, tls1_2 acceptable, tls1_3 recommended → peor: weak → 40
cifrado:     todo aead                                                     → 100
certificado: recommended                                                   → 100

puntuación = (40×3 + 100×3 + 100×3) / 9 = 720 / 9 = 80
80 ≥ 80 → B
topes: any_weak_offered → C; weak_protocol_supported → C;  peor(B, C) = C
nota: C       puntuación: 80       veredicto: weak      final_score: 79
applied_caps: ["any_weak_offered", "weak_protocol_supported"]
```

Aquí el tope **sí** muerde: la media da B y el tope la baja a C. La puntuación
que sale en el informe sigue siendo 80; `final_score`, 79.

### D. TLS 1.0 y firmas SHA-1 (corpus `weak.json`) → F

TLS 1.0, 1.1 y 1.2; suites `…_CBC_SHA` y 3DES (la peor `weak`); grupos
`secp256r1` y `secp224r1` (`weak`); firmas `rsa_pkcs1_sha256` y
`rsa_pkcs1_sha1` (`insecure`); certificado RSA 2048 con SHA-256.

```
protocolo:   peor weak     → 40 × 3
cifrado:     peor weak     → 40 × 3
grupo:       peor weak     → 40 × 2
firma:       peor insecure →  0 × 1
certificado: recommended   → 100 × 3

puntuación = (120 + 120 + 80 + 0 + 300) / 12 = 620 / 12 = 51,67 → 52
52 ≥ 50 → E
topes: any_insecure_offered → F; any_weak_offered → C; weak_protocol_supported → C
nota: F       puntuación: 52       veredicto: insecure      final_score: 49
```

La firma SHA-1 pesa solo 1, pero basta: es `insecure`, y eso es `F`.

### E. Certificado caducado → F

El servidor A, con el certificado caducado (`CERT-EXPIRED`).

```
protocolo:   100
cifrado:     100
certificado: la clave y la firma son recommended, pero el certificado es inválido
             → la clase pasa a insecure → 0

puntuación = (100×3 + 100×3 + 0×3) / 9 = 600 / 9 = 66,67 → 67
67 ≥ 60 → D
topes: any_insecure_offered → F; certificate_invalid → F;  peor(D, F) = F
nota: F       puntuación: 67       veredicto: insecure      final_score: 49
applied_caps: ["any_insecure_offered", "certificate_invalid"]
```

Igual con cualquier otro hallazgo de la lista de `certificate_invalid`
(`CERT-UNTRUSTED`, `CERT-HOSTNAME-MISMATCH`…), y con un certificado
**alternativo** caducado: 67 y `F`.

### F. Certificado autofirmado → F con el almacén público, C si es tuyo

El servidor B con un certificado hoja autofirmado (`CERT-SELF-SIGNED`). Con el
almacén público del sistema la hoja no llega a ninguna raíz (`CERT-UNTRUSTED`):

```
protocolo 80, cifrado 100, certificado 0 (inválido: no es de confianza)
puntuación = (240 + 300 + 0) / 9 = 60 → D
topes: any_insecure_offered → F; certificate_invalid → F; self_signed → C
nota: F       puntuación: 60       veredicto: insecure
```

Si esa autofirmada está en el `--ca-bundle` que pasas (o con `--no-trust`), la
cadena no se rechaza y solo queda el tope `self_signed`:

```
protocolo 80, cifrado 100, certificado 100
puntuación = 840 / 9 = 93,33 → 93 → A
topes: self_signed → C;  peor(A, C) = C
nota: C       puntuación: 93       veredicto: acceptable      final_score: 79
```

### G. Solo TLS 1.2 con una suite 3DES

Solo TLS 1.2; suites `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` y
`TLS_RSA_WITH_3DES_EDE_CBC_SHA`; certificado RSA de 2048 bits firmado con SHA-256.

```
protocolo:   tls1_2 acceptable                               → 80
cifrado:     la suite 3DES (3des, cbc, no-forward-secrecy, sha1) → peor weak → 40
certificado: RSA 2048 recommended                            → 100

puntuación = (80×3 + 40×3 + 100×3) / 9 = 660 / 9 = 73,33 → 73
73 ≥ 70 → C            topes: any_weak_offered → C (ya estaba en C)
nota: C       puntuación: 73       veredicto: weak
```

**La suite 3DES vale 40 y arrastra toda la clase de cifrado a 40**, aunque el
servidor ofrezca además cifrados AEAD perfectos. Ese es el paso 3. Y aunque la
media diera más, el tope `any_weak_offered` no la dejaría pasar de C. Si el mismo
servidor **también** hablara TLS 1.0, la clase de protocolo bajaría a 40, la
puntuación a (40×3 + 40×3 + 100×3) / 9 = 60, y la nota a **D**: los topes de C se
activarían, pero la media ya estaría por debajo. Si en vez de 3DES ofreciera una
suite **RC4 o NULL**, la clase de cifrado sería `insecure` (0), la puntuación
(80×3 + 0 + 100×3) / 9 = 60, `any_insecure_offered` bajaría la nota a `F` y el
veredicto sería `insecure`.

### H. Un grupo DH de 1024 bits, un grupo débil y una firma aceptable

El servidor B con una suite DHE de TLS 1.2 cuyo primo es de 1024 bits: el grupo
entra como `DHE 1024-bit`, `insecure`, porque queda por debajo de los 112 bits
que exige NIST SP 800-131A Rev. 2, que prohíbe para el acuerdo de claves el DH de
cuerpo finito de menos de 2048 bits (sale `GROUP-INSECURE` y `TLS-WEAK-DH-PARAMS`,
este de gravedad media; alta por debajo de 1024).

```
protocolo 80×3, cifrado 100×3, grupo 0×2, certificado 100×3
puntuación = (240 + 300 + 0 + 300) / 11 = 840 / 11 = 76,36 → 76 → C
topes: any_insecure_offered → F
nota: F       puntuación: 76       veredicto: insecure      final_score: 49
```

Un grupo con nombre `weak`, como `secp224r1`, entra con 40: (240 + 300 + 80 +
300) / 11 = 920 / 11 = 83,64 → 84, `B`; el tope `any_weak_offered` lo deja en `C`
con veredicto `weak` (sale `GROUP-WEAK`, y `final_score` es 79). Con un primo de
2048 bits el grupo es `acceptable`: (240 + 300 + 160 + 300) / 11
= 90,9 → 91, `A`, `acceptable`; con 3072 es `recommended`, no entra, y vuelve el
93 de B. Del mismo modo, si el servidor B firma también con `rsa_pkcs1_sha256`
(`acceptable`), la firma entra con peso 1: (240 + 300 + 80 + 300) / 10 = 92, `A`.
Si firma con `rsa_pkcs1_sha1`, la clase es `insecure` y la nota `F`.

### I. Una vulnerabilidad confirmada

El servidor B escaneado con `--active`, donde la sonda de Heartbleed confirma que
el servidor filtra memoria:

```
puntuación = 93 (las clases no cambian) → A
topes: critical_vulnerability → F; active_vulnerability_confirmed → F
nota: F       puntuación: 93       veredicto: insecure      final_score: 49
```

Si la misma cabecera `Server` anuncia una versión de OpenSSL afectada por
Heartbleed pero no se lanzó la sonda, la coincidencia es por versión: se informa
y no topa (93, `A`).

### J. Más casos, en una tabla

| Caso | Clases puntuadas | Puntuación | Letra | Topes activos | Nota | Veredicto |
|---|---|---|---|---|---|---|
| Solo TLS 1.0, suite CBC-SHA | protocolo 40, cifrado 40, certificado 100 | 60 | D | `any_weak_offered`, `no_tls12_or_higher`, `weak_protocol_supported` | **F** | `insecure` |
| Servidor A con RSA de 1024 bits | 100 / 100 / 0 | 67 | D | `any_insecure_offered` | **F** | `insecure` |
| Servidor A con EC P-224 | 100 / 100 / 40 | 80 | B | `any_weak_offered` | **C** | `weak` |
| Servidor A con certificado alternativo RSA caducado | 100 / 100 / 0 | 67 | D | `any_insecure_offered`, `certificate_invalid` | **F** | `insecure` |
| Servidor A con certificado alternativo autofirmado de tu `--ca-bundle` | 100 / 100 / 100 | 100 | A+ | `self_signed` | **C** | `secure` |
| Servidor A sin certificado leído | 100 / 100 / — | 100 | A+ | `certificate_not_retrieved` | **C** | `unknown` |
| Servidor B con compresión TLS | 80 / 100 / 100 | 93 | A | `tls_compression` | **C** | `acceptable` |
| Servidor B sin RFC 5746 | 80 / 100 / 100 | 93 | A | `no_secure_renegotiation` | **C** | `acceptable` |
| Servidor B con una suite sin nombre (`UNKNOWN-0x....`) | 80 / 40 / 100 | 73 | C | — | **C** | `weak` |
| Solo HTTP en claro | — | 0 | F | `cleartext_http` | **F** | `insecure` |
| Muchos fallos a la vez (corpus `broken.json`) | protocolo 0, cifrado 0, grupo 0, firma 0, certificado 0 | 0 | F | `any_insecure_offered`, `sslv3_supported`, `weak_protocol_supported`, `certificate_invalid`, `self_signed`, `critical_vulnerability`, `high_vulnerability`, `active_vulnerability_confirmed`, `tls_compression`, `no_secure_renegotiation` | **F** | `insecure` |
| No responde (corpus `unreachable.json`) | — | `null` | — | — | `null` | `error` |

---

## La vista de parque: media y peor nota

Cuando se escanean varios objetivos, el resumen (`summary` en el JSON,
[`_summarise`](../../web_crypto_checker/scanner.py)) añade agregados:

- **Puntuación media** (`summary.average_score`): la media aritmética de la
  puntuación de cada resultado con nota **limitada al techo de la banda de su
  nota** (`effective_score`: una `F` cuenta como mucho 49, una `C` 79),
  redondeada a **un decimal** (`round(media, 1)`). Así la media no puede volver a
  subir por encima de los topes aplicados. Quedan **fuera** los objetivos
  inalcanzables (`error`) y los `unknown` sin nota; quedan **dentro** los de HTTP
  en claro (con 0). Si ningún resultado tiene nota, es `null` (la consola y el
  texto la omiten, el HTML enseña «-»). Es el valor que muestran la consola, el
  texto, el HTML, la interfaz web y la métrica `…_scan_average_score` de
  OpenMetrics.
- **Recuento por nota** (`summary.by_grade`) y **por veredicto**
  (`summary.by_verdict`), este con `error` y `unknown` incluidos. El texto lista
  las notas en el orden de la escala (`A+` primero).
- **Peor nota**: la da la interfaz web (`worst_grade`, en
  `web_crypto_checker/web/server.py`). Es la nota más baja
  entre los objetivos **alcanzables con nota**, ordenadas por la escala de la
  política en uso (`A+` la mejor, `F` la peor). Un inalcanzable no tiene nota,
  así que no la empeora: sale aparte, en su tarjeta de inalcanzables. La consola,
  el texto y el HTML no calculan una «peor nota»; enseñan la media y, el texto,
  el recuento por nota. La tarjeta «necesitan atención» del HTML suma los
  veredictos `weak`, `insecure`, `unknown` y `error`.

Ejemplo de parque, comprobado con `_summarise` y el resumen de la interfaz web:
los servidores A (100, `A+`), B (93, `A`) y C (80, `C`, que cuenta 79) y un
cuarto que no responde.

```
media     = (100 + 93 + 79) / 3 = 90,7        (el inalcanzable no cuenta)
peor nota = C                                 (entre A+, A y C)
alcanzables 3, inalcanzables 1
```

Otro: A (100), A con alternativo caducado (67, `F`, que cuenta 49) y uno solo en
claro (0) dan media (100 + 49 + 0) / 3 = **49,7** y peor nota **F**.

---

## Reproducirlo y comprobarlo

```bash
web-crypto-checker example.com --format json -o informe.json
web-crypto-checker --reanalyse informe.json --format json   # rejuzgar sin escanear
web-crypto-checker --show-policy                            # la escala y los topes en uso
```

El objeto `score_breakdown` de cada resultado trae las puntuaciones por clase
(`class_scores`), los pesos de las clases que puntuaron (`class_weights`), su
suma (`total_weight`), la puntuación (`base_score`), esa puntuación limitada al
techo de la banda de la nota (`final_score`) y los topes activos (`applied_caps`). Con eso y la escala se rehace la nota a mano.
**No hay aritmética que la herramienta no enseñe.** Esos mismos topes son los
que la línea «nota X por: …» de los informes legibles traduce a palabras.

Cada resultado lleva además `recommendations` (el bloque de configuración
sugerida, directiva a directiva con su comentario y con `closes`, los hallazgos
que cierra cada línea) y el resumen `summary.by_finding` cuenta en cuántos
objetivos aparece cada hallazgo. Junto a `report`, el documento trae
`remediation_plan`: el mismo trabajo agrupado por el cambio que lo cierra —el
cambio, su comentario, de qué objetivo es ese comentario (`caveat_target`) y si
cambia entre servidores (`caveat_varies`), el recuento por gravedad y todos los
objetivos donde se aplica—, para no tener que reconstruirlo desde las
recomendaciones. La clave está siempre; es una lista vacía cuando no hay plan
(un solo objetivo, o `--no-config-suggestions`). Añadirla subió el
`schema_version` del documento a `1.1`: es una clave nueva, no se ha renombrado
ni quitado nada, así que quien leía `1.0` sigue leyendo este documento. A su
lado está también `not_checked`, la lista de lo que el escaneo no comprobó
(`active_probes`, `revocation`, `chain_trust`, `incomplete_targets`, `profiles`), vacía cuando
se comprobó todo; con ella el `schema_version` pasó a `1.3`. El `1.4` añade
`expiry_unchecked`, los extremos que hablan TLS pero cuyo certificado no se leyó: el
calendario (`expiring`) no dice nada de ellos, y los formatos para personas lo dicen
(«Sin comprobar») en vez de «Nada caduca en esta ventana». El `1.5` añade el
exponente RSA de cada certificado (`rsa_exponent`) y el texto de un objetivo no válido
(`target.spec`); al reanalizar un informe anterior con certificados RSA, el exponente
se declara sin reevaluar y el escaneo queda incompleto. El `1.6` dice cada `error` y la
nota de firmas del certificado (`signature_note`) en el idioma del informe, con las
mismas palabras que los demás formatos, y guarda al lado lo que registró el escaneo
(`error_detail`, y `signature_note_code`: `all-verify`, `mismatch`, `no-link`,
`unparsed`, `unverified-algorithm`), que es lo que lee el reanálisis; `level_label` va
en minúscula (`transitorio`). El `1.7` llama `signature_note_id` al código de la nota (como
`level_id` al de un nivel; el reanálisis lee también el `signature_note_code` de un `1.6`),
abre `error` y `signature_note` con mayúscula, como toda frase, y las notas de cada
normativa (`notes`) viajan traducidas en un informe en castellano, no se quitan.

---

## Política propia: qué números cambia

Los números no son sagrados: son un fichero. La herramienta usa la política que
indique `--config FICHERO`; si no se indica, la primera que exista de esta
lista: `$WEB_CRYPTO_CHECKER_CONFIG`, `./web-crypto-checker.json`,
`~/.config/web-crypto-checker/algorithms.json`,
`/etc/web-crypto-checker/algorithms.json` y, por último, la que trae el paquete.
La interfaz web y `--reanalyse` usan la misma. En ella:

| Clave | Qué cambia |
|---|---|
| `categories.<categoría>.score` | Los puntos de cada categoría (paso 1). `null` hace que no puntúe. |
| `protocols`, `cipher_tag_categories` | La categoría de cada protocolo o etiqueta de suite (paso 2), y con ello el veredicto y los topes `any_insecure_offered` y `any_weak_offered`. |
| `groups`, `signatures` | La categoría de cada grupo y esquema de firma con nombre (paso 2): la nota, el veredicto, la fuerza y las normativas. El umbral del DHE por su primo está en el código. |
| `scoring.class_weights` | El peso de `protocol`, `cipher`, `certificate`, `group` y `signature` (paso 4). Grupos y firmas solo entran cuando algo de ellos no es `recommended`. |
| `scoring.grades` | La escala (paso 5): de la mejor nota a la peor y la última con `min: 0`; el cargador rechaza otra cosa. |
| `scoring.grade_caps` | El techo de cada tope; borrar una clave desactiva ese tope. El cargador rechaza una clave que no sea una condición de la herramienta y un techo que no sea una nota **de la escala**. |

Las condiciones de los topes, las reglas del certificado, el suelo del veredicto
(paso 6) y el HTTP en claro (paso 7) están en el código, no en el fichero. El
suelo no depende de los topes: quitar `active_vulnerability_confirmed` sube la
nota, pero un Heartbleed confirmado sigue dando `insecure`. Por ejemplo, con
`"weak_protocol_supported": "D"` y `"any_weak_offered": "D"` el servidor C saca D
en vez de C, y con `weak` a 60 puntos su puntuación sube a 87 (sigue en C por los
topes).

Si tu organización considera que TLS 1.1 no debería quedarse en C, o que el
protocolo debería pesar más que el certificado, cámbialo y documenta por qué. Lo
único que no conviene es cambiarlo a mitad de una serie histórica sin volver a
escanear el parque: las notas dejarían de ser comparables entre sí. El cómo se
edita, con qué reglas y qué comprueba el cargador está en
[`politica-puntuacion.md`](politica-puntuacion.md) y [`politicas.md`](politicas.md).
