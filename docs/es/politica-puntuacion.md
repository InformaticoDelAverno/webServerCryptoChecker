# Manual de política — puntuación, notas y topes

Volver al [manual](README.md) · relacionado: [cómo se calcula la nota](como-se-calcula-la-nota.md) ·
[fichero de política](politicas.md) · [English](../en/politica-puntuacion.md).

> Antes de esto, lee [`politicas.md`](politicas.md).

Aquí se decide **qué nota saca un servidor**. Es la parte con más consecuencias
del fichero: cambiar un peso cambia todos los informes.

---

## Cómo se calcula, en orden

1. **Cada clase saca una puntuación** —los puntos de `categories` de la peor
   categoría que el servidor ofrece en ella—. Las clases que puntúan son cinco:
   **protocolo**, **suites de cifrado**, **certificado**, **grupos** y
   **firmas**; las dos últimas solo restan (una toda `recommended` no entra).
2. **Se combinan con los pesos** de `class_weights` en una media ponderada,
   redondeada al entero (`round()` de Python). Esa es la **puntuación**
   (`score`), 0–100 con la política por defecto.
3. **La puntuación se convierte en nota** con la escala de `grades`.
4. **Se aplican los topes**: una condición de `grade_caps` puede bajar la
   **nota** por mucho que el número diga otra cosa. La puntuación no cambia.
5. **El veredicto recibe un suelo**: una `F` es `insecure`, una vulnerabilidad
   crítica confirmada o un ataque confirmado por sonda dan `insecure`, una alta
   confirmada deja como mucho `weak`, y un certificado sin leer o un escaneo
   incompleto no pueden ser `secure` ni `acceptable` (`unknown`).
6. **HTTP en claro lo sobrescribe todo**: 0, `F`, `insecure`.

No hay un paso de **modificadores**: esta política no suma ni resta puntos
sueltos por hechos aislados. Lo que un servidor pierde por algo grave lo deciden
los topes. El veredicto (`secure`, `acceptable`, `weak`, `insecure`, `unknown`)
se decide **aparte** del número, a partir de la peor categoría ofrecida y del
suelo del paso 5. El cálculo paso a
paso, con ejemplos verificados, está en
[`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md).

Esta página habla del fichero que trae el paquete. Para usar otro sin tocarlo,
`--config FICHERO` o la variable `WEB_CRYPTO_CHECKER_CONFIG` (orden de búsqueda
completo en [`politicas.md`](politicas.md)); `--show-policy` enseña los pesos,
la escala y los topes que se están usando y de qué fichero salen.

---

## Los pesos

```json
"class_weights": { "protocol": 3, "cipher": 3, "certificate": 3, "group": 2, "signature": 1 }
```

```
puntuación = round( Σ (puntos de la clase × peso) / Σ pesos de las clases que puntúan )
```

No tienen que sumar 100; se normalizan dividiendo por la suma de los pesos de las
clases que realmente puntúan. Una clase sin categoría puntuable (no se obtuvo
certificado, nada clasificable) sale del dividendo y del divisor. Una clase sin
peso en el fichero pesa 0.

Las cinco clases mueven la nota: **protocolo**, **suites de cifrado** y
**certificado** (peso 3), **grupos** de intercambio (peso 2: los grupos con
nombre aceptados más el DHE de TLS 1.2 por su primo) y **firmas** (peso 1: los
esquemas de TLS 1.3 más el que elige un servidor TLS 1.2 ante la lista de un
cliente actual). Los grupos y las firmas **solo restan**: una de esas clases en
la que todo es `recommended` no entra en la media, así que medirlas no sube la
nota de nadie.

Con los pesos por defecto y solo las tres clases de peso 3 presentes, cada una
vale un tercio: una clase `acceptable` resta 6,67 puntos; una `weak` o `unknown`,
20 (y `weak` además topa en `C`); una `insecure`, 33,33 (y además fuerza `F` por
tope). Un grupo `acceptable` resta menos (96 en vez de 100) y una firma
`acceptable`, menos aún (98).

---

## La escala de notas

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

| Nota | Puntuación |
|---|---|
| `A+` | 95–100 |
| `A` | 90–94 |
| `B` | 80–89 |
| `C` | 70–79 |
| `D` | 60–69 |
| `E` | 50–59 |
| `F` | 0–49 |

Se recorre **en el orden escrito** y gana la primera cuyo `min` se alcanza
(`puntuación ≥ min`). La lista tiene que ir de mayor a menor `min`, cada entrada
con un `min` numérico, y acabar en `min: 0`; el cargador lo comprueba y rechaza
otra cosa con `la escala de notas tiene que ir de la mejor a la peor, cada una
con un «min» numérico` o `la nota más baja de la escala tiene que empezar en 0,
no en …`. La lista **no puede estar vacía**: sin escala no hay nota, y el
cargador lo rechaza con `la política no trae escala de notas` (`policy has no
grade scale` con `--lang en`). A diferencia de otras herramientas, aquí una nota
es solo su umbral: no hay condiciones extra que cumplir para un `A+`. El orden
de la escala es también el que usa la interfaz web para decidir la **peor nota**
de un parque.

---

## Los topes de nota

Un tope dice: **pase lo que pase con el número, esta nota no puede subir de ahí.**
Es un diccionario de condición → nota máxima:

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

Existen porque un promedio miente. Un servidor con muchas cosas excelentes y una
rota tiene un promedio muy bueno y un problema muy grave. El tope corta esa
aritmética.

### Las condiciones

| Condición | Se cumple cuando |
|---|---|
| `any_insecure_offered` | Alguna clase puntuada (protocolo, cifrado, grupo, firma o certificado) queda en categoría `insecure`. Un certificado inválido, por defecto o alternativo, cuenta: su clase pasa a `insecure`. |
| `any_weak_offered` | Alguna clase puntuada queda en categoría `weak` (TLS 1.0/1.1, 3DES, IDEA, CBC-SHA, un grupo débil, una clave EC P-224 o DSA…). Un algoritmo `unknown` no lo activa. |
| `sslv2_supported` | El servidor acepta SSL 2.0. |
| `sslv3_supported` | El servidor acepta SSL 3.0. |
| `no_tls12_or_higher` | No acepta ni TLS 1.2 ni TLS 1.3. |
| `weak_protocol_supported` | Acepta TLS 1.0 o TLS 1.1. |
| `certificate_invalid` | El certificado por defecto tiene alguno de estos hallazgos: `CERT-EXPIRED`, `CERT-NOT-YET-VALID`, `CERT-HOSTNAME-MISMATCH`, `CERT-CHAIN-EXPIRED`, `CERT-EKU-NO-SERVER-AUTH`, `CERT-KEY-USAGE`, `CERT-UNTRUSTED`, `CERT-UNPARSEABLE`, `CERT-REVOKED`, `CERT-BAD-SIGNATURE`, `CERT-ROCA` o `CERT-RSA-EXPONENT`; o el certificado alternativo tiene alguno de ellos (`CERT-ALTERNATE-INVALID`). Una hoja autofirmada que no está en el almacén de confianza es `CERT-UNTRUSTED`. |
| `self_signed` | El certificado hoja por defecto, o el alternativo, es autofirmado (`CERT-SELF-SIGNED`). Solo decide la nota cuando la autofirmada es de confianza (está en tu `--ca-bundle`) o con `--no-trust`; si no, ya la deja en `F` `certificate_invalid`. |
| `certificate_not_retrieved` | El servidor habla TLS pero no se pudo leer su certificado (`CERT-NOT-RETRIEVED`). El veredicto pasa además a `unknown`. |
| `critical_vulnerability` | Una vulnerabilidad crítica **confirmada** del servidor (en el cable o por sonda activa). |
| `high_vulnerability` | Una vulnerabilidad alta **confirmada** del servidor. |
| `active_vulnerability_confirmed` | Una sonda activa confirmó `HEARTBLEED`, `CCS-INJECTION`, `ROBOT` o `INSECURE-RENEGOTIATION`: un ataque que funciona contra este servidor, sea cual sea la severidad de su CVE. |
| `tls_compression` | El servidor acepta compresión TLS (CRIME). |
| `no_secure_renegotiation` | Un servidor de TLS 1.2 o anterior no admite la renegociación segura del RFC 5746. |
| `scan_incomplete` | El escaneo no pudo medirlo todo (`SCAN-INCOMPLETE`); la nota sale marcada «incompleta» y el veredicto no puede ser mejor que `unknown`. |

Las condiciones están en el código
([`_apply_caps`](../../web_crypto_checker/assessment.py)); el fichero solo decide
el techo. Cada condición solo muerde si su clave está en `grade_caps` con una
nota máxima. Cambiar el techo de una es cambiar su valor; borrar la clave es
desactivar el tope. El cargador **rechaza** una clave que el código no conoce
(`el tope «…» no es una condición que la herramienta evalúe`), porque un tope con
una errata en el nombre no saltaría nunca, y un valor que no sea una **nota de la
escala** (`el tope «…» limita a «…», que no es una nota de la escala`).

Los topes se aplican todos a la vez y gana el más bajo. **Solo bajan la letra**:
`score` y `score_breakdown.base_score` siguen siendo la media ponderada;
`score_breakdown.final_score` es esa media limitada al techo de la banda de la
nota (49 para una `F`), y es lo que cuenta en la media del parque. En
`score_breakdown.applied_caps` salen todos los topes activos, también los que no
bajaron nada porque la media ya estaba por debajo de su techo; un resultado de
HTTP en claro lleva `cleartext_http`.

**Solo topan las vulnerabilidades confirmadas.** Las que se leen de la versión
de la cabecera `Server`, las indeterminadas y las que solo afectan al cliente se
informan como hallazgos, pero no bajan la nota. Tampoco tienen tope los
hallazgos de la capa HTTP (HSTS incluido) ni el resto del comportamiento de TLS
(EMS, Encrypt-then-MAC…).

Quitar un tope de vulnerabilidad sube la nota, pero no el veredicto: una
vulnerabilidad crítica confirmada o un ataque confirmado por sonda dan
`insecure` lo diga o no la política, y una alta confirmada deja como mucho
`weak`.

---

## Fuerza de seguridad efectiva

Aparte de la nota, la herramienta informa de **cuántos bits de seguridad
efectivos** tiene la conexión: el eslabón más débil de la cadena, el mínimo entre
las clases que llevan bits (cifrado, grupo, firma y clave del certificado). El
protocolo y la compresión no llevan bits y no entran.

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

- **`symmetric`** y **`hash`** son pares `palabra → bits` que se buscan en orden
  (lo más específico primero) dentro del nombre de la suite y del esquema de
  firma. El primero que aparece manda.
- **`asymmetric`** traduce la clave del certificado a bits: una curva con nombre
  (`named`), un campo EC dividido por `ec_divisor`, o un módulo RSA/DH por el
  mayor umbral de `rsa_thresholds` que no lo supere.
- **`levels`** son las bandas con las que se etiqueta el resultado; gana la más
  alta cuyo `min_bits` se alcanza.

| Banda | Desde | Qué significa |
|---|---|---|
| `broken` (rota) | 0 | Sin protección real alguna. |
| `legacy` (heredada) | 80 | NIST la prohíbe desde 2013. |
| `transitional` (transitoria) | 112 | Aceptable hasta 2030 según NIST SP 800-57; planifica ya la migración. |
| `acceptable` (aceptable) | 128 | La referencia moderna. |
| `strong` (fuerte) | 192 | Por encima de la base; adecuada cuando la confidencialidad debe aguantar décadas. |
| `top` (máxima) | 256 | El nivel más alto al que llegan estos algoritmos. |

Volver a ajustar cualquiera de estos números vuelve a ajustar el informe sin
tocar código.

---

## Antes de tocar nada de esto

Cambiar los pesos o los topes cambia **todos** los informes que produzcas, y los
históricos dejarán de ser comparables. Si mantienes una serie temporal:

1. Cambia la política en
   [`web_crypto_checker/data/algorithms.json`](../../web_crypto_checker/data/algorithms.json),
   o mejor en una copia que pases con `--config`.
2. Vuelve a escanear el parque entero con la nueva.
3. Empieza la serie desde ahí, y anota por qué.

Y compruébalo escaneando: un fichero que no cuadra falla al cargar, y uno que
cuadra refleja ya el criterio nuevo.

```bash
web-crypto-checker example.com --format json -o prueba.json
```
