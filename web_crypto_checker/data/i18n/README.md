# `web_crypto_checker/data/i18n/` — traducciones de la política

Volver a [`data/`](../README.md).

La prosa traducible de la política, superpuesta por idioma sobre
[`data/algorithms.json`](../algorithms.json) y **casada por identificador estable**
(clave de categoría, id de nivel, id de vulnerabilidad, id de protocolo, nombre de
grupo o de firma): etiquetas, descripciones, remediaciones y la **nota por
algoritmo** («Obsoleto según el RFC 8996.», «Firma SHA-1.»), que se imprime al lado
del algoritmo en el informe. Nunca se traducen ids, códigos de enum ni nombres de
algoritmo, y un fichero ausente o parcial cae en silencio al inglés.

## Ficheros

| Fichero | Qué es |
|---|---|
| `algorithms.es.json` | La superposición en español de la prosa de la política. |
| `citations.es.json` | Las filas de [`data/citations.json`](../citations.json) en español y en el mismo orden, para «La cita» de `--explain`: la regla, la ubicación y las lecturas propias traducidas («tabla 2», «apéndice G», «Curvas R: … y superiores»); las palabras de cada documento, entre comillas, tal como se publicaron. `source_rule` es la regla inglesa de la fila, que la ata a su origen; `tests/test_citations.py` comprueba que las dos listas casen. |
