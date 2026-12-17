"""Message catalogs for the user interface, English and Spanish of Spain.

``MESSAGES[key] = {"en": ..., "es": ...}``. Keys are grouped by a dotted prefix
(``cli.`` for the command line, ``rep.`` for reports, ``ui.``/``wiz.`` for the
interactive wizard). Every key must carry both languages; ``tests/test_i18n.py``
enforces it, and enforces that the ``{placeholders}`` match across languages so
either renders with the same arguments.

Machine-readable report formats (json, csv, sarif, openmetrics) keep their
English enum values so downstream parsers are unaffected; only human-facing
prose is translated.
"""

from __future__ import annotations

from typing import Dict

MESSAGES: Dict[str, Dict[str, str]] = {
    # -- command line -------------------------------------------------------
    "cli.desc": {
        "en": "Audit the cryptography offered by web servers (TLS + the HTTP layer).",
        "es": "Audita la criptografía que ofrecen los servidores web (TLS + la capa HTTP).",
    },
    "cli.epilog": {
        "en": (
            "examples:\n"
            "  %(prog)s example.com\n"
            "      Scan one host on port 443 and print the report to the terminal.\n"
            "\n"
            "  %(prog)s example.com:8443 https://example.com/login [2001:db8::1]:443\n"
            "      Scan several endpoints at once. IPv6 addresses need brackets when a port is\n"
            "      given.\n"
            "\n"
            "  %(prog)s -f inventory.txt --format html -o audit.html\n"
            "      Scan every endpoint listed in a file and write a shareable HTML report.\n"
            "\n"
            "  %(prog)s -f inventory.txt --format json --format html -o reports/audit\n"
            "      Write reports/audit.json and reports/audit.html in the same run.\n"
            "\n"
            "  %(prog)s -f inventory.txt --format json -o out.json --fail-on high -q\n"
            "      Typical CI usage: silent, machine readable, exit 1 on a serious finding or\n"
            "      vulnerability.\n"
            "\n"
            "  %(prog)s -f inventory.txt --require-profile mozilla-intermediate\n"
            "      Fail the run unless every endpoint conforms to Mozilla's intermediate\n"
            "      configuration.\n"
            "\n"
            "  %(prog)s --history scans.jsonl --history-report example.com\n"
            "      Record this scan and show how each endpoint's grade has moved.\n"
            "\n"
            "  %(prog)s --reanalyse old-report.json\n"
            "      Judge a saved JSON report again with today's policy, without scanning.\n"
            "\n"
            "  %(prog)s --explain tls1_0\n"
            "      Explain an identifier: what it is, how it is judged and who says so.\n"
            "\n"
            "target formats:\n"
            "  example.com, example.com:8443, https://example.com/path, http://example.com,\n"
            "  192.0.2.10, 192.0.2.10:8443, [2001:db8::1]:443, 2001:db8::1\n"
            "  A host without a port is scanned on every port of -p (default 443).\n"
            "\n"
            "target file format:\n"
            "  One target per line. '#' starts a comment. Anything after the first\n"
            "  whitespace-separated token becomes a label shown in the report:\n"
            "\n"
            "      # production\n"
            "      www.example.com           public site\n"
            "      192.0.2.10:8443           admin console\n"
            "      [2001:db8::1]:443         edge proxy\n"
            "\n"
            "exit codes:\n"
            "  0  success            1  a gate tripped (--fail-on, --fail-on-insecure,\n"
            "                           --require-profile, --fail-on-regression)\n"
            "  2  usage error        3  a target could not be scanned, or only in part\n"
        ),
        "es": (
            "ejemplos:\n"
            "  %(prog)s example.com\n"
            "      Escanear un servidor en el puerto 443 e imprimir el informe en la terminal.\n"
            "\n"
            "  %(prog)s example.com:8443 https://example.com/login [2001:db8::1]:443\n"
            "      Escanear varios extremos a la vez. Las IPv6 necesitan corchetes si llevan\n"
            "      puerto.\n"
            "\n"
            "  %(prog)s -f inventario.txt --format html -o auditoria.html\n"
            "      Escanear cada extremo de un fichero y escribir un informe HTML para compartir.\n"
            "\n"
            "  %(prog)s -f inventario.txt --format json --format html -o informes/auditoria\n"
            "      Escribir informes/auditoria.json e informes/auditoria.html en la misma pasada.\n"
            "\n"
            "  %(prog)s -f inventario.txt --format json -o salida.json --fail-on high -q\n"
            "      Uso típico en CI: silencioso, legible por máquina, código 1 ante un hallazgo\n"
            "      o una vulnerabilidad graves.\n"
            "\n"
            "  %(prog)s -f inventario.txt --require-profile mozilla-intermediate\n"
            "      Hacer fallar la pasada salvo que cada extremo cumpla la configuración\n"
            "      intermedia de Mozilla.\n"
            "\n"
            "  %(prog)s --history escaneos.jsonl --history-report example.com\n"
            "      Registrar este escaneo y mostrar cómo ha evolucionado la nota de cada extremo.\n"
            "\n"
            "  %(prog)s --reanalyse informe-antiguo.json\n"
            "      Volver a juzgar un informe JSON guardado con la política de hoy, sin escanear.\n"
            "\n"
            "  %(prog)s --explain tls1_0\n"
            "      Explicar un identificador: qué es, cómo se juzga y quién lo dice.\n"
            "\n"
            "formatos de objetivo:\n"
            "  example.com, example.com:8443, https://example.com/ruta, http://example.com,\n"
            "  192.0.2.10, 192.0.2.10:8443, [2001:db8::1]:443, 2001:db8::1\n"
            "  Un servidor sin puerto se escanea en cada puerto de -p (por defecto 443).\n"
            "\n"
            "formato del fichero de objetivos:\n"
            "  Un objetivo por línea. '#' inicia un comentario. Todo lo que sigue al primer\n"
            "  token separado por espacios se convierte en una etiqueta que se muestra en el\n"
            "  informe:\n"
            "\n"
            "      # producción\n"
            "      www.example.com           web pública\n"
            "      192.0.2.10:8443           consola de administración\n"
            "      [2001:db8::1]:443         proxy de borde\n"
            "\n"
            "códigos de salida:\n"
            "  0  éxito               1  ha saltado una condición (--fail-on, --fail-on-insecure,\n"
            "                            --require-profile, --fail-on-regression)\n"
            "  2  error de uso        3  no se pudo escanear un objetivo, o solo en parte\n"
        ),
    },
    "cli.lang.help": {
        "en": "language for messages and reports (en, es); the default follows the system locale",
        "es": "idioma de los mensajes e informes (en, es); por defecto sigue el locale del sistema",
    },
    # -- report: verdicts (the human label for each models.Verdict value) ---
    "rep.verdict.secure": {"en": "secure", "es": "seguro"},
    "rep.verdict.acceptable": {"en": "acceptable", "es": "aceptable"},
    "rep.verdict.weak": {"en": "weak", "es": "débil"},
    "rep.verdict.insecure": {"en": "insecure", "es": "inseguro"},
    "rep.verdict.unknown": {"en": "unknown", "es": "desconocido"},
    "rep.verdict.error": {"en": "error", "es": "error"},
    "rep.verdict.not_scanned": {"en": "not scanned", "es": "sin analizar"},
    # -- report: finding severities (models.Severity values) ----------------
    "rep.severity.critical": {"en": "critical", "es": "crítico"},
    "rep.severity.high": {"en": "high", "es": "alto"},
    "rep.severity.medium": {"en": "medium", "es": "medio"},
    "rep.severity.low": {"en": "low", "es": "bajo"},
    "rep.severity.info": {"en": "info", "es": "informativo"},
    # -- report: field labels ----------------------------------------------
    "rep.field.grade": {"en": "Grade", "es": "Nota"},
    "rep.field.verdict": {"en": "Verdict", "es": "Veredicto"},
    # -- command line: the wizard flag + its errors ------------------------
    "cli.wizard.help": {
        "en": "build a scan interactively, then run it (needs a terminal)",
        "es": "construir un escaneo de forma interactiva y ejecutarlo (necesita terminal)",
    },
    "cli.err.wizard_needs_tty": {
        "en": "error: --wizard needs an interactive terminal",
        "es": "error: --wizard necesita un terminal interactivo",
    },
    # -- shared prompt primitives (the wizard's ask/emit helpers) ----------
    "ui.default_label_all": {"en": "all", "es": "todas"},
    "ui.default_label_none": {"en": "none", "es": "ninguna"},
    "ui.multi_hint": {
        "en": "  Type numbers separated by commas (e.g. 1,3), 'a' = all, 'n' = none.",
        "es": "  Escribe números separados por comas (p. ej. 1,3), 'a' = todas, 'n' = ninguna.",
    },
    "ui.multi_prompt": {
        "en": "Selection [Enter = {label}]: ",
        "es": "Selección [Enter = {label}]: ",
    },
    "ui.multi_bad_token": {
        "en": "  '{token}' is not valid; use numbers between 1 and {n}, 'a' or 'n'.",
        "es": "  '{token}' no es válido; usa números entre 1 y {n}, 'a' o 'n'.",
    },
    "ui.yes_no_default_yes": {"en": "Y/n", "es": "S/n"},
    "ui.yes_no_default_no": {"en": "y/N", "es": "s/N"},
    "ui.yes_no_retry": {"en": "  Answer y or n.", "es": "  Responde s o n."},
    "ui.int_retry": {"en": "  Type a whole number.", "es": "  Escribe un número entero."},
    "ui.choice_prompt": {
        "en": "Selection [Enter = {label}]: ",
        "es": "Selección [Enter = {label}]: ",
    },
    "ui.choice_bad": {
        "en": "  Not valid; type a number between 1 and {n}.",
        "es": "  No válido; escribe un número entre 1 y {n}.",
    },
    # -- wizard: header ----------------------------------------------------
    "wiz.title": {
        "en": "=== webServerCryptoChecker wizard ===",
        "es": "=== Asistente de webServerCryptoChecker ===",
    },
    "wiz.intro": {
        "en": "Answer a few questions; the wizard builds the command and offers to run it.",
        "es": "Responde unas preguntas; el asistente construye el comando y ofrece ejecutarlo.",
    },
    "wiz.default_hint": {
        "en": "Press Enter to accept the default shown in brackets.",
        "es": "Pulsa Intro para aceptar el valor por defecto entre corchetes.",
    },
    # -- wizard: what this run does ----------------------------------------
    # Asked FIRST, because the answer decides which questions even apply. A
    # re-judgement opens no connection, so targets, timeouts, concurrency,
    # retries, active probes and the trust store mean nothing in it -- and
    # --reanalyse together with a target, with --file or with --history is a
    # command the CLI refuses outright, which is exactly what the wizard must
    # never be able to build.
    "wiz.mode_lead": {
        "en": "First, what this run does:",
        "es": "Primero, qué hace esta ejecución:",
    },
    "wiz.mode_prompt": {
        "en": "Scan servers, or re-judge saved reports?",
        "es": "¿Escanear servidores o volver a juzgar informes guardados?",
    },
    "wiz.mode_scan": {"en": "scan servers now", "es": "escanear servidores ahora"},
    "wiz.mode_reanalyse": {
        "en": "re-judge saved reports with today's policy (no network)",
        "es": "volver a juzgar informes guardados con la política de hoy (sin red)",
    },
    # -- wizard: re-judging saved reports (--reanalyse) --------------------
    "wiz.sec_reanalyse": {
        "en": "-- Saved reports to re-judge --",
        "es": "-- Informes guardados que volver a juzgar --",
    },
    "wiz.reanalyse_prompt": {
        "en": "Saved report files (one per line, blank to finish):",
        "es": "Ficheros de informe guardados (uno por línea, vacío para terminar):",
    },
    "wiz.reanalyse_none": {
        "en": "At least one saved report is needed.",
        "es": "Hace falta al menos un informe guardado.",
    },
    # -- wizard: targets ---------------------------------------------------
    "wiz.sec_targets": {"en": "-- Targets --", "es": "-- Objetivos --"},
    "wiz.target_prompt": {
        "en": "Hosts to scan, space-separated (example.com example.com:8443)",
        "es": "Servidores a escanear, separados por espacios (example.com example.com:8443)",
    },
    "wiz.inventory_prompt": {
        "en": "Or a file with one target per line ('-' for stdin)",
        "es": "O un fichero con un objetivo por línea ('-' para la entrada estándar)",
    },
    "wiz.no_target_hint": {
        "en": "  You gave neither hosts nor a file.",
        "es": "  No indicaste ni servidores ni un fichero.",
    },
    "wiz.target_reprompt": {"en": "Hosts to scan", "es": "Servidores a escanear"},
    "wiz.cancelled_no_target": {
        "en": "  Nothing to scan; cancelled.",
        "es": "  Nada que escanear; cancelado.",
    },
    "wiz.sni_prompt": {
        "en": "SNI server name to send (blank = the host name)",
        "es": "Nombre SNI a enviar (vacío = el nombre del servidor)",
    },
    "wiz.port_prompt": {
        "en": "Default port for hosts that name none",
        "es": "Puerto por defecto para los servidores que no lo indiquen",
    },
    # -- wizard: profiles --------------------------------------------------
    "wiz.sec_profiles": {"en": "-- Compliance profiles --", "es": "-- Perfiles de conformidad --"},
    "wiz.profiles_intro": {
        "en": ("Optionally measure each server against published standards (NIST, PCI DSS, ...)."),
        "es": (
            "Opcionalmente, mide cada servidor contra estándares publicados (NIST, PCI DSS, ...)."
        ),
    },
    "wiz.evaluate_lead": {
        "en": "First, what is evaluated (shown in the report):",
        "es": "Primero, qué se evalúa (se mostrará en el informe):",
    },
    "wiz.evaluate_prompt": {
        "en": "Profiles to evaluate (default: all):",
        "es": "Perfiles a evaluar (por defecto, todos):",
    },
    "wiz.require_lead": {
        "en": "Now, what is required (of those evaluated; the only thing that fails the process):",
        "es": (
            "Ahora, qué se exige (de entre los evaluados; "
            "lo único que hace fallar el proceso):"
        ),
    },
    "wiz.require_gate": {
        "en": "Require conformance to any profile (exit 1 if a target does not meet it)?",
        "es": "¿Exigir conformidad con algún perfil (código 1 si algún objetivo no lo cumple)?",
    },
    "wiz.require_prompt": {
        "en": "Profiles to require (only from those evaluated)",
        "es": "Perfiles a exigir (solo de entre los evaluados)",
    },
    # -- wizard: output ----------------------------------------------------
    "wiz.sec_output": {"en": "-- Output --", "es": "-- Salida --"},
    "wiz.format_prompt": {
        "en": "Report formats (none = console):",
        "es": "Formatos de informe (ninguno = consola):",
    },
    "wiz.write_file_gate": {
        "en": "Write the report to a file?",
        "es": "¿Escribir el informe a un fichero?",
    },
    "wiz.output_path_prompt": {"en": "Output path", "es": "Ruta de salida"},
    "wiz.fail_on_prompt": {
        "en": "Fail (exit 1) on findings of a given severity?",
        "es": "¿Fallar (código 1) si hay hallazgos de cierta severidad?",
    },
    # -- wizard: scanning --------------------------------------------------
    "wiz.scanning_gate": {"en": "Adjust scanning options?", "es": "¿Ajustar opciones de escaneo?"},
    "wiz.sec_scanning": {"en": "-- Scanning --", "es": "-- Escaneo --"},
    "wiz.timeout_prompt": {"en": "Timeout in seconds", "es": "Tiempo de espera en segundos"},
    "wiz.concurrency_prompt": {"en": "Concurrent scans", "es": "Escaneos simultáneos"},
    "wiz.retries_prompt": {"en": "Retries per target", "es": "Reintentos por objetivo"},
    "wiz.config_prompt": {
        "en": "Custom policy file, an algorithms.json (blank = the bundled one)",
        "es": "Fichero de política a la carta, un algorithms.json (vacío = la incluida)",
    },
    # -- wizard: trust -----------------------------------------------------
    "wiz.trust_gate": {
        "en": "Change certificate trust settings?",
        "es": "¿Cambiar la confianza de certificados?",
    },
    "wiz.sec_trust": {"en": "-- Certificate trust --", "es": "-- Confianza de certificados --"},
    "wiz.no_trust_gate": {
        "en": "Skip trust verification entirely?",
        "es": "¿Omitir por completo la verificación de confianza?",
    },
    "wiz.ca_bundle_prompt": {
        "en": "CA bundle file (blank = the system store)",
        "es": "Fichero de CA de confianza (vacío = el almacén del sistema)",
    },
    # -- wizard: active probes ---------------------------------------------
    "wiz.active_warning": {
        "en": (
            "Active probes send crafted, possibly disruptive traffic; "
            "only against servers you may test."
        ),
        "es": (
            "Las sondas activas envían tráfico manipulado y posiblemente "
            "disruptivo; solo contra servidores que puedas probar."
        ),
    },
    "wiz.active_gate": {"en": "Enable active probes?", "es": "¿Activar las sondas activas?"},
    # -- wizard: history / compare -----------------------------------------
    "wiz.history_gate": {
        "en": "Track history or compare with a baseline?",
        "es": "¿Registrar histórico o comparar con una base?",
    },
    "wiz.sec_history": {"en": "-- History and compare --", "es": "-- Histórico y comparación --"},
    "wiz.history_prompt": {
        "en": "History file (blank = none)",
        "es": "Fichero de histórico (vacío = ninguno)",
    },
    "wiz.compare_prompt": {
        "en": "Baseline file to compare against (blank = none)",
        "es": "Fichero base con el que comparar (vacío = ninguno)",
    },
    "wiz.regression_gate": {
        "en": "Fail if any endpoint regressed?",
        "es": "¿Fallar si algún extremo empeoró?",
    },
    # -- wizard: plugins ---------------------------------------------------
    "wiz.plugins_gate": {"en": "Load detection plugins?", "es": "¿Cargar plugins de detección?"},
    "wiz.plugin_dir_prompt": {"en": "Plugin directory", "es": "Directorio de plugins"},
    # -- wizard: presentation ----------------------------------------------
    "wiz.presentation_gate": {
        "en": "Adjust the presentation (colour, notes, summary...)?",
        "es": "¿Ajustar la presentación (color, notas, resumen...)?",
    },
    "wiz.sec_presentation": {"en": "-- Presentation --", "es": "-- Presentación --"},
    "wiz.presentation_pick": {"en": "Pick options", "es": "Elige opciones"},
    "wiz.pres_summary_only": {"en": "summary table only", "es": "solo la tabla resumen"},
    "wiz.pres_notes": {
        "en": "include each finding's explanation",
        "es": "incluir la explicación de cada hallazgo",
    },
    "wiz.pres_no_color": {"en": "no colour", "es": "sin color"},
    "wiz.pres_verbose": {
        "en": "report each target as it finishes",
        "es": "informar de cada objetivo al terminar",
    },
    "wiz.pres_quiet": {
        "en": "silence progress messages",
        "es": "silenciar los mensajes de progreso",
    },
    "wiz.pres_no_config": {
        "en": "without the suggested configuration block",
        "es": "sin el bloque de configuración sugerida",
    },
    # -- wizard: command + launch ------------------------------------------
    "wiz.command_header": {"en": "=== Command ===", "es": "=== Comando ==="},
    "wiz.command_save": {
        "en": "Save that command to run the same scan later without the wizard.",
        "es": "Guarda ese comando para repetir el mismo escaneo más tarde sin el asistente.",
    },
    "wiz.launch_gate": {"en": "Run it now?", "es": "¿Ejecutarlo ahora?"},
    "wiz.declined": {
        "en": "Not run. The command above is ready when you are.",
        "es": "No ejecutado. El comando de arriba está listo cuando quieras.",
    },
    # -- report: algorithm categories (models.Category values) --------------
    "rep.category.recommended": {"en": "recommended", "es": "recomendado"},
    "rep.category.acceptable": {"en": "acceptable", "es": "aceptable"},
    "rep.category.weak": {"en": "weak", "es": "débil"},
    "rep.category.insecure": {"en": "insecure", "es": "inseguro"},
    "rep.category.informational": {"en": "informational", "es": "informativo"},
    "rep.category.unknown": {"en": "unknown", "es": "desconocido"},
    # -- report: post-quantum readiness (models.PostQuantumStatus values) ----
    "rep.pq.enforced": {"en": "enforced", "es": "exigido"},
    "rep.pq.ready": {"en": "ready", "es": "preparado"},
    "rep.pq.not_ready": {"en": "not ready", "es": "no preparado"},
    "rep.pq.unknown": {"en": "unknown", "es": "desconocido"},
    # -- report: certificate trust (models.TrustStatus values) --------------
    "rep.trust.trusted": {"en": "trusted", "es": "de confianza"},
    "rep.trust.untrusted": {"en": "untrusted", "es": "no confiable"},
    "rep.trust.self_signed": {"en": "self-signed", "es": "autofirmado"},
    "rep.trust.expired": {"en": "expired", "es": "caducado"},
    "rep.trust.not_yet_valid": {"en": "not-yet-valid", "es": "aún no válido"},
    "rep.trust.hostname_mismatch": {"en": "hostname-mismatch", "es": "nombre no coincide"},
    "rep.trust.incomplete": {"en": "incomplete", "es": "incompleta"},
    "rep.trust.not_checked": {"en": "not-checked", "es": "sin comprobar"},
    "rep.trust.unknown": {"en": "unknown", "es": "desconocido"},
    # -- report: compliance outcome (models.ComplianceStatus values) --------
    # A standard's status in every human format (console, text, HTML badge, SARIF message):
    # one wording; the CSV's status column keeps the machine value (pass, fail, not-assessed).
    "rep.compliance.pass": {"en": "pass", "es": "cumple"},
    "rep.compliance.fail": {"en": "fail", "es": "incumple"},
    "rep.compliance.not_assessed": {"en": "not assessed", "es": "sin evaluar"},
    # -- report: console renderer -------------------------------------------
    # Two counts in one sentence, each agreeing on its own: the header is assembled
    # from two counted phrases rather than written with "extremo(s), accesible(s)",
    # which is a calque and leaves Spanish unable to agree the adjective either.
    "rep.con.header": {
        "en": "{tool} {version} — {endpoints}, {reachable}",
        "es": "{tool} {version} — {endpoints}, {reachable}",
    },
    "rep.con.header_endpoints_one": {"en": "1 endpoint", "es": "1 extremo"},
    "rep.con.header_endpoints_many": {"en": "{n} endpoints", "es": "{n} extremos"},
    "rep.con.header_reachable_one": {"en": "1 reachable", "es": "1 accesible"},
    "rep.con.header_reachable_many": {"en": "{n} reachable", "es": "{n} accesibles"},
    "rep.con.error": {"en": "  Error: {error}", "es": "  Error: {error}"},
    "rep.con.na": {"en": "n/a", "es": "n/d"},
    "rep.con.security_strength": {
        "en": "  Security strength: {bits}-bit — {label}{description}, limited by {limiting}",
        "es": "  Fuerza de seguridad: {bits} bits — {label}{description}, limitada por {limiting}",
    },
    "rep.con.strength_description": {"en": " ({description})", "es": " ({description})"},
    # The classes that can hold the security strength down (strength.py per_class keys).
    "rep.class.protocol": {"en": "protocol version", "es": "versión de protocolo"},
    "rep.class.cipher": {"en": "cipher suite", "es": "suite de cifrado"},
    "rep.class.group": {"en": "key-exchange group", "es": "grupo de intercambio de claves"},
    "rep.class.signature": {"en": "signature algorithm", "es": "algoritmo de firma"},
    "rep.class.certificate": {"en": "certificate key", "es": "clave del certificado"},
    "rep.class.intermediate": {
        "en": "intermediate certificate key",
        "es": "clave de un certificado intermedio",
    },
    "rep.class.alternate_certificate": {
        "en": "alternate certificate key",
        "es": "clave del certificado alternativo",
    },
    "rep.class.key_exchange": {"en": "DH key exchange", "es": "intercambio de claves DH"},
    "rep.class.authentication": {
        "en": "authentication (anonymous suite)",
        "es": "autenticación (suite anónima)",
    },
    "rep.class.compression": {"en": "compression", "es": "compresión"},
    "rep.con.tls_versions": {
        "en": "  TLS versions: {versions}",
        "es": "  Versiones TLS: {versions}",
    },
    "rep.con.none": {"en": "none", "es": "ninguna"},
    "rep.con.cipher_suites": {"en": "  Cipher suites ({n}):", "es": "  Suites de cifrado ({n}):"},
    "rep.con.key_exchange_groups": {
        "en": "  Key exchange groups: {names}",
        "es": "  Grupos de intercambio de claves: {names}",
    },
    "rep.con.post_quantum": {"en": "  Post-quantum: {status}", "es": "  Poscuántico: {status}"},
    "rep.con.signature_schemes": {
        "en": "  Signature schemes: {schemes}",
        "es": "  Esquemas de firma: {schemes}",
    },
    "rep.con.secure_renegotiation": {
        "en": "  Secure renegotiation: {value}",
        "es": "  Renegociación segura: {value}",
    },
    "rep.con.extended_master_secret": {
        "en": "  Extended master secret: {value}",
        "es": "  Secreto maestro extendido: {value}",
    },
    "rep.con.downgrade_protection": {
        "en": "  Downgrade protection (SCSV): {value}",
        "es": "  Protección ante degradación (SCSV): {value}",
    },
    "rep.con.session_resumption": {
        "en": "  Session resumption: id {id}, ticket {ticket}",
        "es": "  Reanudación de sesión: id {id}, ticket {ticket}",
    },
    "rep.con.ocsp_stapling": {"en": "  OCSP stapling: {value}", "es": "  Grapado OCSP: {value}"},
    "rep.con.early_data": {
        "en": "  0-RTT (early data): {value}",
        "es": "  0-RTT (datos tempranos): {value}",
    },
    "rep.con.compression": {"en": "  Compression: {value}", "es": "  Compresión: {value}"},
    "rep.con.certificate": {"en": "  Certificate: {subject}", "es": "  Certificado: {subject}"},
    "rep.con.cert_names": {"en": "  Names: {names}", "es": "  Nombres: {names}"},
    "rep.con.certificate_not_retrieved": {
        "en": "  Certificate: not retrieved ({error})",
        "es": "  Certificado: no obtenido ({error})",
    },
    "rep.con.cert_detail": {
        "en": (
            "    Key {keydesc}, sig {sig}, trust: {trust}, hostname match: {hostname}, "
            "chain signatures: {signatures}"
        ),
        "es": (
            "    Clave {keydesc}, firma {sig}, confianza: {trust}, coincide el nombre: {hostname}, "
            "firmas de la cadena: {signatures}"
        ),
    },
    "rep.con.key_bits": {"en": "{type} {bits}-bit", "es": "{type} de {bits} bits"},
    "rep.alg.unknown_key": {"en": "unknown key", "es": "clave desconocida"},
    "rep.alg.unknown_signature": {"en": "unknown signature", "es": "firma desconocida"},
    "rep.con.revocation_summary": {
        "en": "    Revocation/CT: {detail}",
        "es": "    Revocación/CT: {detail}",
    },
    "rep.con.ct": {"en": "CT ({n} SCTs{verified})", "es": "CT ({n} SCTs{verified})"},
    "rep.con.ct_verified": {"en": ", verified: {n}", "es": ", verificados: {n}"},
    "rep.con.revocation": {"en": "    Revocation: {detail}", "es": "    Revocación: {detail}"},
    "rep.con.no_answer": {"en": "no answer", "es": "sin respuesta"},
    "rep.con.alternate_certificate": {
        "en": "  Alternate certificate: {keydesc}, sig {sig}, trust: {trust}",
        "es": "  Certificado alternativo: {keydesc}, firma {sig}, confianza: {trust}",
    },
    "rep.con.caa": {"en": "  CAA: {issuers}", "es": "  CAA: {issuers}"},
    "rep.con.caa_none": {
        "en": "  CAA: none (any CA may issue)",
        "es": "  CAA: ninguno (cualquier CA puede emitir)",
    },
    "rep.con.dane_one": {
        "en": "  DANE/TLSA: 1 record, {match}, {dnssec}",
        "es": "  DANE/TLSA: 1 registro, {match}, {dnssec}",
    },
    "rep.con.dane_many": {
        "en": "  DANE/TLSA: {n} records, {match}, {dnssec}",
        "es": "  DANE/TLSA: {n} registros, {match}, {dnssec}",
    },
    "rep.con.dane_matches": {"en": "certificate matches", "es": "el certificado coincide"},
    "rep.con.dane_mismatch": {"en": "certificate mismatch", "es": "el certificado no coincide"},
    "rep.con.dane_not_validated": {"en": "present, not validated", "es": "presente, sin validar"},
    "rep.con.dnssec_yes": {"en": "DNSSEC-authenticated", "es": "autenticado con DNSSEC"},
    "rep.con.dnssec_no": {"en": "not DNSSEC-authenticated", "es": "no autenticado con DNSSEC"},
    "rep.con.dnssec_unchecked": {"en": "DNSSEC not checked", "es": "DNSSEC sin comprobar"},
    "rep.con.dane_absent": {
        "en": "  DANE/TLSA: none published (DNSSEC-authenticated absence)",
        "es": "  DANE/TLSA: no publicado (ausencia autenticada con DNSSEC)",
    },
    "rep.con.https_rr": {"en": "  HTTPS RR: {detail}", "es": "  HTTPS RR: {detail}"},
    "rep.con.https_rr_published": {"en": "published", "es": "publicado"},
    "rep.con.https_rr_alpn": {"en": "alpn {names}", "es": "alpn {names}"},
    "rep.con.https_rr_ech": {"en": "ECH advertised", "es": "ECH anunciado"},
    "rep.con.https_rr_port": {"en": "port {port}", "es": "puerto {port}"},
    "rep.con.http_cleartext": {
        "en": "  HTTP: cleartext (no TLS), {status}, server {server}",
        "es": "  HTTP: en claro (sin TLS), {status}, servidor {server}",
    },
    "rep.con.server_hidden": {"en": "hidden", "es": "oculto"},
    "rep.con.http": {
        "en": "  HTTP: {status}, HSTS {hsts}, server {server}{http3}",
        "es": "  HTTP: {status}, HSTS {hsts}, servidor {server}{http3}",
    },
    "rep.con.hsts_absent": {"en": "absent", "es": "ausente"},
    "rep.con.http3_advertised": {"en": ", HTTP/3 advertised", "es": ", HTTP/3 anunciado"},
    "rep.con.mixed_content": {
        "en": ", mixed content {active} active/{passive} passive",
        "es": ", contenido mixto {active} activo/{passive} pasivo",
    },
    "rep.con.http_not_measured": {
        "en": "  HTTP: not measured ({error})",
        "es": "  HTTP: sin medir ({error})",
    },
    "rep.con.http3_label": {"en": "  HTTP/3: {value}", "es": "  HTTP/3: {value}"},
    "rep.con.http3_reachable": {"en": "reachable", "es": "accesible"},
    "rep.con.http3_not_reachable": {"en": "not reachable", "es": "no accesible"},
    "rep.con.http3_unchecked": {
        "en": "not checked (the QUIC probe could not be sent)",
        "es": "sin comprobar (la sonda QUIC no se pudo enviar)",
    },
    "rep.con.http3_port": {"en": " on UDP port {port}", "es": " en el puerto UDP {port}"},
    "rep.con.quic_parameters": {
        "en": "  QUIC parameters: {detail}",
        "es": "  Parámetros QUIC: {detail}",
    },
    "rep.con.quic_idle": {"en": "idle {ms} ms", "es": "inactividad {ms} ms"},
    "rep.con.quic_bidi": {"en": "bidi streams: {n}", "es": "flujos bidi: {n}"},
    "rep.con.quic_cid": {"en": "CID limit {n}", "es": "límite de CID {n}"},
    "rep.con.quic_migration_disabled": {"en": "migration disabled", "es": "migración desactivada"},
    "rep.con.quic_versions": {
        "en": "  QUIC versions: {detail}",
        "es": "  Versiones QUIC: {detail}",
    },
    "rep.con.none_recognised": {"en": "none recognised", "es": "ninguna reconocida"},
    "rep.con.none_advertised": {"en": "none advertised", "es": "ninguno anunciado"},
    "rep.con.websocket": {"en": "  WebSocket: {detail}", "es": "  WebSocket: {detail}"},
    "rep.con.supported": {"en": "supported", "es": "admitido"},
    "rep.con.ws_subprotocol": {"en": ", subprotocol {name}", "es": ", subprotocolo {name}"},
    "rep.con.ws_origin_enforced": {"en": ", Origin enforced", "es": ", Origin validado"},
    "rep.con.ws_origin_not_enforced": {
        "en": ", Origin not enforced (CSWSH)",
        "es": ", Origin sin validar (CSWSH)",
    },
    "rep.con.sse": {"en": "  SSE: {detail}", "es": "  SSE: {detail}"},
    "rep.con.sse_cross_origin": {"en": ", open cross-origin", "es": ", origen cruzado abierto"},
    "rep.con.sse_same_origin": {"en": ", same-origin", "es": ", mismo origen"},
    "rep.con.http2": {"en": "  HTTP/2: {detail}", "es": "  HTTP/2: {detail}"},
    "rep.con.http2_max_streams": {"en": ", max streams {n}", "es": ", máx flujos {n}"},
    "rep.con.mtls": {
        "en": "  Client-certificate auth: {enforcement} (mTLS)",
        "es": "  Autenticación con certificado de cliente: {enforcement} (mTLS)",
    },
    "rep.con.mtls_required": {"en": "required", "es": "requerida"},
    "rep.con.mtls_requested": {"en": "requested", "es": "solicitada"},
    "rep.con.grpc": {"en": "  gRPC: {value}", "es": "  gRPC: {value}"},
    "rep.con.finding": {
        "en": "  [{severity}] {title}",
        "es": "  [{severity}] {title}",
    },
    "rep.con.finding_item": {"en": "      - {item}", "es": "      - {item}"},
    "rep.con.fix": {"en": "      Fix: {text}", "es": "      Solución: {text}"},
    "rep.con.see": {"en": "      See: {refs}", "es": "      Ver: {refs}"},
    "rep.con.vuln": {
        "en": "  Vulnerability [{severity}] {id}: {name}",
        "es": "  Vulnerabilidad [{severity}] {id}: {name}",
    },
    # what drives the grade (per target, right under grade/verdict)
    "rep.con.grade_driver": {
        "en": "  Grade {grade} driven by: {reasons}.",
        "es": "  Nota {grade} por: {reasons}.",
    },
    "rep.con.grade_uncapped": {
        "en": "  Grade {grade}: no limitations found.",
        "es": "  Nota {grade}: sin limitaciones.",
    },
    "rep.list.and": {"en": "{head} and {last}", "es": "{head} y {last}"},
    "rep.cap.any_insecure_offered": {
        "en": "an insecure algorithm is offered",
        "es": "se ofrece un algoritmo inseguro",
    },
    "rep.cap.any_weak_offered": {
        "en": "a weak algorithm is offered",
        "es": "se ofrece un algoritmo débil",
    },
    "rep.cap.scan_incomplete": {
        "en": "the scan could not measure everything",
        "es": "el escaneo no pudo medirlo todo",
    },
    "rep.grade.incomplete": {"en": "{grade} (incomplete)", "es": "{grade} (incompleta)"},
    "rep.cap.sslv2_supported": {"en": "SSL 2.0 is accepted", "es": "acepta SSL 2.0"},
    "rep.cap.sslv3_supported": {"en": "SSL 3.0 is accepted", "es": "acepta SSL 3.0"},
    "rep.cap.no_tls12_or_higher": {
        "en": "neither TLS 1.2 nor TLS 1.3 is offered",
        "es": "no ofrece TLS 1.2 ni TLS 1.3",
    },
    "rep.cap.weak_protocol_supported": {
        "en": "TLS 1.0 or 1.1 is still accepted",
        "es": "aún acepta TLS 1.0 o 1.1",
    },
    "rep.cap.certificate_invalid": {
        "en": "the certificate is invalid",
        "es": "el certificado no es válido",
    },
    "rep.cap.self_signed": {
        "en": "the certificate is self-signed",
        "es": "el certificado es autofirmado",
    },
    "rep.cap.cleartext": {
        "en": "the connection is unencrypted HTTP",
        "es": "la conexión es HTTP en claro",
    },
    "rep.cap.alternate_certificate": {
        "en": "the alternate certificate is invalid",
        "es": "el certificado alternativo no es válido",
    },
    "rep.cap.class_insecure": {
        "en": "{label} in the insecure category",
        "es": "{label} en categoría insegura",
    },
    "rep.cap.class_weak": {
        "en": "{label} in the weak category",
        "es": "{label} en categoría débil",
    },
    "rep.cap.class_acceptable": {
        "en": "{label} only in the acceptable category, not the recommended one",
        "es": "{label} solo en la categoría aceptable, no en la recomendada",
    },
    "rep.cap.class_unknown": {
        "en": "{label} with something the policy does not recognise",
        "es": "{label} con algo que la política no reconoce",
    },
    "rep.cap.certificate_not_retrieved": {
        "en": "the certificate could not be read",
        "es": "no se pudo leer el certificado",
    },
    "rep.cap.critical_vulnerability": {
        "en": "a critical vulnerability is confirmed",
        "es": "hay una vulnerabilidad crítica confirmada",
    },
    "rep.cap.high_vulnerability": {
        "en": "a high-severity vulnerability is confirmed",
        "es": "hay una vulnerabilidad alta confirmada",
    },
    "rep.cap.active_vulnerability_confirmed": {
        "en": "an active probe confirmed a working attack",
        "es": "una sonda activa confirmó un ataque que funciona",
    },
    "rep.cap.tls_compression": {
        "en": "TLS compression is on (CRIME)",
        "es": "la compresión TLS está activada (CRIME)",
    },
    "rep.cap.no_secure_renegotiation": {
        "en": "secure renegotiation (RFC 5746) is not supported",
        "es": "no admite la renegociación segura (RFC 5746)",
    },
    # the prioritised summary (top of the report)
    # -- console: the summary block, the fleet sections and --notes ------------
    "rep.sum.heading": {
        "en": "Summary",
        "es": "Resumen",
    },
    "rep.sum.col_grade": {
        "en": "Grade",
        "es": "Nota",
    },
    "rep.sum.col_verdict": {
        "en": "Verdict",
        "es": "Veredicto",
    },
    "rep.sum.col_strength": {
        "en": "Strength",
        "es": "Fuerza",
    },
    "rep.sum.bits": {
        "en": "{bits}-bit",
        "es": "{bits} bits",
    },
    "rep.sum.scanned_one": {
        "en": "1 endpoint scanned",
        "es": "1 extremo escaneado",
    },
    "rep.sum.scanned_many": {
        "en": "{n} endpoints scanned",
        "es": "{n} extremos escaneados",
    },
    "rep.sum.unreachable_one": {
        "en": "1 unreachable",
        "es": "1 inaccesible",
    },
    "rep.sum.not_scanned_one": {
        "en": "1 not scanned (not a valid target)",
        "es": "1 sin analizar (no es un objetivo válido)",
    },
    "rep.sum.not_scanned_many": {
        "en": "{n} not scanned (not valid targets)",
        "es": "{n} sin analizar (no son objetivos válidos)",
    },
    "rep.sum.unreachable_many": {
        "en": "{n} unreachable",
        "es": "{n} inaccesibles",
    },
    "rep.sum.average": {
        "en": "average score {score}",
        "es": "puntuación media {score}",
    },
    "rep.sum.pq_ready_one": {
        "en": "1 post-quantum ready",
        "es": "1 preparado para la era poscuántica",
    },
    "rep.sum.pq_ready_many": {
        "en": "{n} post-quantum ready",
        "es": "{n} preparados para la era poscuántica",
    },
    "rep.sum.vulnerable_one": {
        "en": "1 with a known vulnerability",
        "es": "1 con una vulnerabilidad conocida",
    },
    "rep.sum.vulnerable_many": {
        "en": "{n} with a known vulnerability",
        "es": "{n} con alguna vulnerabilidad conocida",
    },
    "rep.sum.undetermined_one": {
        "en": "1 with an advisory that could not be determined",
        "es": "1 con un aviso sin determinar",
    },
    "rep.sum.undetermined_many": {
        "en": "{n} with an advisory that could not be determined",
        "es": "{n} con algún aviso sin determinar",
    },
    # The count of findings of one severity, agreed with the number («1 alto», «4 altos»).
    "rep.sum.sev.critical_one": {"en": "1 critical", "es": "1 crítico"},
    "rep.sum.sev.critical_many": {"en": "{n} critical", "es": "{n} críticos"},
    "rep.sum.sev.high_one": {"en": "1 high", "es": "1 alto"},
    "rep.sum.sev.high_many": {"en": "{n} high", "es": "{n} altos"},
    "rep.sum.sev.medium_one": {"en": "1 medium", "es": "1 medio"},
    "rep.sum.sev.medium_many": {"en": "{n} medium", "es": "{n} medios"},
    "rep.sum.sev.low_one": {"en": "1 low", "es": "1 bajo"},
    "rep.sum.sev.low_many": {"en": "{n} low", "es": "{n} bajos"},
    "rep.sum.sev.info_one": {"en": "1 info", "es": "1 informativo"},
    "rep.sum.sev.info_many": {"en": "{n} info", "es": "{n} informativos"},
    "rep.sum.findings": {
        "en": "Findings: {counts}",
        "es": "Hallazgos: {counts}",
    },
    "rep.sum.profile_line": {
        "en": "  - {name} ({id}): pass: {passed}/{total}",
        "es": "  - {name} ({id}): cumple: {passed}/{total}",
    },
    "rep.sum.profile_fail": {"en": "Fail: {target}", "es": "Incumple: {target}"},
    "rep.sum.profile_fail_items": {
        "en": "Fail: {target}: {items}",
        "es": "Incumple: {target}: {items}",
    },
    "rep.sum.profile_not_assessed": {
        "en": "Not assessed: {targets}",
        "es": "Sin evaluar: {targets}",
    },
    "rep.notes.heading": {
        "en": "Policy notes",
        "es": "Notas de la política",
    },
    "rep.notes.item": {
        "en": "[{kind}] {name}: {note}",
        "es": "[{kind}] {name}: {note}",
    },
    "rep.notes.chain": {
        "en": "chain signatures",
        "es": "firmas de la cadena",
    },
    "rep.notes.none": {
        "en": "The policy has no note on anything this endpoint offers.",
        "es": "La política no tiene ninguna nota sobre lo que ofrece este extremo.",
    },
    "rep.sumhdr.fix_first": {"en": "Fix first", "es": "Arregla primero"},
    "rep.sumhdr.most_frequent": {
        "en": "Most frequent findings",
        "es": "Hallazgos más frecuentes",
    },
    "rep.con.fix_first_item": {
        "en": "  - {target} — {title}",
        "es": "  - {target} — {title}",
    },
    "rep.con.frequent_item": {
        "en": "  - {name}: {count} of {total}",
        "es": "  - {name}: {count} de {total}",
    },
    # -- reanalysis: the banner that stops a reanalysed report passing for a scan,
    # and the declaration of every judgement the saved evidence cannot support ----
    "rep.rea.banner": {
        "en": (
            "Reanalysis — not a fresh scan: what an earlier scan observed, judged again "
            "with today's policy. Nothing was dialled."
        ),
        "es": (
            "Reanálisis — no es un escaneo nuevo: lo que observó un escaneo anterior, "
            "vuelto a juzgar con la política de hoy. No se ha marcado ningún servidor."
        ),
    },
    # Singular and plural are two messages, not one with "extremo(s)": nobody writes
    # that, and Spanish would have to agree the noun and its adjective with it too.
    "rep.rea.source_one": {
        "en": "Source: {source} — original scan: {scanned_at} (1 endpoint, "
        "schema {schema_version})",
        "es": "Origen: {source} — escaneo original: {scanned_at} (1 extremo, "
        "esquema {schema_version})",
    },
    "rep.rea.source_many": {
        "en": "Source: {source} — original scan: {scanned_at} ({endpoints} endpoints, "
        "schema {schema_version})",
        "es": "Origen: {source} — escaneo original: {scanned_at} ({endpoints} extremos, "
        "esquema {schema_version})",
    },
    "rep.rea.not_reassessed": {
        "en": "Not reassessed — what the saved evidence cannot support is declared here, "
        "not passed off as clean:",
        "es": "Sin reevaluar — lo que la evidencia guardada no sostiene se declara aquí, "
        "no se da por limpio:",
    },
    "rep.rea.gap_targets": {"en": "Endpoints: {targets}", "es": "Extremos: {targets}"},
    "rea.gap.compliance": {
        "en": (
            "conformance: the original scan evaluated {profiles}, and this reanalysis does "
            "not; add --profile to evaluate them again"
        ),
        "es": (
            "conformidad: el escaneo de origen evaluó {profiles} y este reanálisis no; "
            "añade --profile para volver a evaluarlas"
        ),
    },
    "rea.gap.absent": {
        "en": (
            "{observation}: the saved report does not carry that observation, so the "
            "judgements that read it were not reassessed"
        ),
        "es": (
            "{observation}: el informe de origen no trae esa observación, así que los "
            "juicios que dependen de ella no se han reevaluado"
        ),
    },
    "rea.gap.active_absent": {
        "en": (
            "active probes (Heartbleed, CCS injection, ROBOT, renegotiation): they are "
            "answered by a crafted handshake, never by a file, and the saved report "
            "carries none, so their absence here does not mean the server is clean"
        ),
        "es": (
            "sondas activas (Heartbleed, inyección de CCS, ROBOT, renegociación): las "
            "contesta una negociación fabricada, nunca un fichero, y el informe de origen no "
            "trae ninguna, así que su ausencia aquí no significa que el servidor esté limpio"
        ),
    },
    "rea.gap.active_carried_one": {
        "en": (
            "active probes (Heartbleed, CCS injection, ROBOT, renegotiation): they need "
            "the server, so what the original scan measured is carried forward as it "
            "was (1 match) and nothing was probed again"
        ),
        "es": (
            "sondas activas (Heartbleed, inyección de CCS, ROBOT, renegociación): "
            "necesitan al servidor, así que se arrastra tal cual lo que midió el "
            "escaneo original (1 coincidencia) y no se ha vuelto a probar nada"
        ),
    },
    "rea.gap.active_carried_many": {
        "en": (
            "active probes (Heartbleed, CCS injection, ROBOT, renegotiation): they need "
            "the server, so what the original scan measured is carried forward as it "
            "was ({count} matches) and nothing was probed again"
        ),
        "es": (
            "sondas activas (Heartbleed, inyección de CCS, ROBOT, renegociación): "
            "necesitan al servidor, así que se arrastra tal cual lo que midió el "
            "escaneo original ({count} coincidencias) y no se ha vuelto a probar nada"
        ),
    },
    # What each observation is, so a gap reads as prose instead of as a field name.
    "rea.obs.protocols": {
        "en": "the TLS versions offered",
        "es": "las versiones de TLS ofrecidas",
    },
    "rea.obs.cipher_suites": {
        "en": "the cipher suites offered",
        "es": "las suites de cifrado ofrecidas",
    },
    "rea.obs.groups": {
        "en": "the key-exchange groups offered",
        "es": "los grupos de intercambio de claves ofrecidos",
    },
    "rea.obs.signature_algorithms": {
        "en": "the signature algorithms accepted",
        "es": "los algoritmos de firma admitidos",
    },
    "rea.obs.certificate": {
        "en": "the certificate and its chain",
        "es": "el certificado y su cadena",
    },
    "rea.obs.alternate_certificate": {
        "en": "the second certificate of a dual-certificate deployment",
        "es": "el segundo certificado de un despliegue de doble certificado",
    },
    "rea.obs.features": {
        "en": "the TLS features (renegotiation, extended master secret, tickets, stapling)",
        "es": (
            "las características de TLS (renegociación, secreto maestro extendido, "
            "tickets, grapado OCSP)"
        ),
    },
    "rea.obs.compression": {"en": "TLS compression", "es": "la compresión de TLS"},
    "rea.obs.http": {
        "en": "the HTTP layer (HSTS, CSP, headers, cookies, mixed content)",
        "es": "la capa HTTP (HSTS, CSP, cabeceras, cookies, contenido mixto)",
    },
    "rea.obs.http2": {"en": "HTTP/2", "es": "HTTP/2"},
    "rea.obs.http_compression": {
        "en": "the HTTP response's compression and reflection (BREACH)",
        "es": "la compresión y la reflexión de la respuesta HTTP (BREACH)",
    },
    "rea.obs.rsa_exponent": {
        "en": "the RSA public exponent of the certificates (CERT-RSA-EXPONENT)",
        "es": "el exponente público RSA de los certificados (CERT-RSA-EXPONENT)",
    },
    "rea.obs.dhe_key_reuse": {
        "en": "the reuse of the DHE key across connections (Raccoon)",
        "es": "la reutilización de la clave DHE entre conexiones (Raccoon)",
    },
    "rea.obs.websocket": {"en": "secure WebSocket (wss)", "es": "WebSocket seguro (wss)"},
    "rea.obs.sse": {"en": "Server-Sent Events", "es": "los Server-Sent Events"},
    "rea.obs.caa": {"en": "the CAA records", "es": "los registros CAA"},
    "rea.obs.dane": {"en": "DANE/TLSA", "es": "DANE/TLSA"},
    "rea.obs.https_record": {
        "en": "the HTTPS/SVCB record",
        "es": "el registro HTTPS/SVCB",
    },
    "rea.obs.sslv2_export_ciphers": {
        "en": "the SSL 2.0 export cipher suites",
        "es": "las suites de exportación de SSL 2.0",
    },
    # the fleet remediation plan (the same summary, grouped by change instead of
    # by server): what one directive closes, where it applies, and what it drops
    "rep.sec.remediation_plan": {
        "en": "Fleet remediation plan",
        "es": "Plan de remediación del parque",
    },
    "rep.plan.intro": {
        "en": (
            "Grouped by the change to apply rather than by server: what closes the most "
            "comes first."
        ),
        "es": (
            "Agrupado por el cambio que hay que aplicar, no por servidor: primero lo que "
            "más cierra."
        ),
    },
    "rep.plan.item": {"en": "{n}. {change}", "es": "{n}. {change}"},
    # Singular and plural are two messages, not one with "finding(s)": nobody writes
    # that, and Spanish would have to agree the verb with it as well.
    "rep.plan.closes_one": {
        "en": "Closes 1 finding ({severity}).",
        "es": "Cierra 1 hallazgo ({severity}).",
    },
    "rep.plan.closes_many": {
        "en": "Closes {n} findings; the worst is {severity}.",
        "es": "Cierra {n} hallazgos; el peor es {severity}.",
    },
    "rep.plan.targets": {"en": "Applies to: {targets}", "es": "Se aplica en: {targets}"},
    # Said only when the servers of one entry do not agree on what the change drops:
    # a warning that shows up every time is a warning nobody reads.
    "rep.plan.caveat_varies": {
        "en": (
            "The caveat above is {target}'s; what this removes differs from server to "
            "server, so read each server's own block before rolling it out."
        ),
        "es": (
            "El aviso de arriba es el de {target}; lo que retira cambia de un servidor a "
            "otro, así que lee el bloque de cada uno antes de desplegarlo."
        ),
    },
    "rep.plan.none": {
        "en": "No pending change closes a finding: there is nothing to plan.",
        "es": "Ningún cambio pendiente cierra hallazgos: no hay nada que planificar.",
    },
    # the expiry calendar: a report-level section, not a per-endpoint one, because
    # "what expires on me this quarter" is one list drawn from every endpoint at
    # once and ordered by date rather than by severity
    "rep.sec.expiring": {"en": "Expiry calendar", "es": "Calendario de caducidades"},
    "rep.cal.window": {
        "en": (
            "What expires within a window of {window}, soonest first; anything already "
            "expired comes first, marked as such."
        ),
        "es": (
            "Lo que caduca dentro de una ventana de {window}, lo más próximo primero; lo "
            "ya caducado va delante y marcado como tal."
        ),
    },
    # Drawn even when it is empty: "nothing expires" is the proof that the question
    # was asked, and its absence would leave the reader guessing.
    "rep.cal.none": {
        "en": "Nothing expires in this window.",
        "es": "Nada caduca en esta ventana.",
    },
    "rep.cal.none_read": {
        "en": "Nothing that was read expires in this window.",
        "es": "Nada de lo que se leyó caduca en esta ventana.",
    },
    "rep.cal.unchecked": {
        "en": "Not checked (the certificate was not read): {targets}.",
        "es": "Sin comprobar (no se leyó el certificado): {targets}.",
    },
    "rep.cal.item": {
        "en": "{mark}{what} — {where} — {when} ({remaining})",
        "es": "{mark}{what} — {where} — {when} ({remaining})",
    },
    "rep.cal.expired": {"en": "expired", "es": "caducado"},
    # The window, the days left and the days overdue are all counted phrases: the
    # number decides the noun, and in Spanish the verb in front of it too.
    "rep.cal.days_one": {"en": "1 day", "es": "1 día"},
    "rep.cal.days_many": {"en": "{n} days", "es": "{n} días"},
    "rep.cal.left_one": {"en": "1 day left", "es": "queda 1 día"},
    "rep.cal.left_many": {"en": "{n} days left", "es": "quedan {n} días"},
    "rep.cal.ago_one": {"en": "1 day overdue", "es": "caducó hace 1 día"},
    "rep.cal.ago_many": {"en": "{n} days overdue", "es": "caducó hace {n} días"},
    "rep.cal.what_leaf": {
        "en": "server certificate {subject}",
        "es": "certificado de servidor {subject}",
    },
    "rep.cal.what_intermediate": {
        "en": "intermediate certificate {subject}",
        "es": "certificado intermedio {subject}",
    },
    "rep.cal.what_alternate": {
        "en": "alternate server certificate {subject}",
        "es": "certificado de servidor alternativo {subject}",
    },
    "rep.cal.what_alternate_intermediate": {
        "en": "intermediate certificate of the alternate chain {subject}",
        "es": "certificado intermedio de la cadena alternativa {subject}",
    },
    "rep.cal.unnamed": {
        "en": "(no subject)",
        "es": "(sin asunto)",
    },
    # the suggested configuration block
    "rep.sec.recommendations": {
        "en": "Suggested configuration ({software})",
        "es": "Configuración sugerida ({software})",
    },
    "rep.sec.findings": {"en": "Findings", "es": "Hallazgos"},
    "rep.sec.vulnerabilities": {"en": "Vulnerabilities", "es": "Vulnerabilidades"},
    "rep.sec.conformance": {"en": "Standards conformance", "es": "Conformidad con normativas"},
    "rep.sec.technical_detail": {"en": "Technical detail", "es": "Detalle técnico"},
    "rep.con.recommendations_intro": {
        "en": "    Read the comment above each line before applying it, then reload {software}.",
        "es": (
            "    Lee el comentario sobre cada línea antes de aplicarla, y luego recarga "
            "{software}."
        ),
    },
    "rep.rec.flavour_unknown": {
        "en": (
            "The Server header did not identify the software; this block is written for "
            "{software}. Translate it if you run something else."
        ),
        "es": (
            "La cabecera Server no identificó el software; este bloque está escrito para "
            "{software}. Adáptalo si usas otro."
        ),
    },
    "rep.rec.safe_now": {
        "en": "Safe to apply now: everything this line keeps is already offered by this server.",
        "es": "Se puede aplicar ya: todo lo que conserva esta línea lo ofrece ya este servidor.",
    },
    "rep.rec.removes": {
        "en": "It removes {items}; check that no client still depends on them.",
        "es": "Retira {items}; comprueba que ningún cliente dependa aún de ellos.",
    },
    "rep.rec.also_recommended": {
        "en": "Also recommended but not available on this server: {items}.",
        "es": "También recomendado, pero no disponible en este servidor: {items}.",
    },
    "rep.rec.none_offered": {
        "en": (
            "Today the server offers none of what this line keeps. Apply it only if its TLS "
            "library supports {needs}; if it does not, upgrade the library first, or the "
            "server will be unreachable."
        ),
        "es": (
            "Hoy el servidor no ofrece nada de lo que conserva esta línea. Aplícala solo si "
            "su biblioteca TLS admite {needs}; si no, actualízala antes, o el servidor quedará "
            "inaccesible."
        ),
    },
    "rep.rec.needs_protocols": {
        "en": "TLS 1.2 (OpenSSL 1.0.1 or later)",
        "es": "TLS 1.2 (OpenSSL 1.0.1 o posterior)",
    },
    "rep.rec.needs_ciphers": {
        "en": "ECDHE with AES-GCM (OpenSSL 1.0.1 or later; ChaCha20 from 1.1.0)",
        "es": "ECDHE con AES-GCM (OpenSSL 1.0.1 o posterior; ChaCha20 desde 1.1.0)",
    },
    "rep.rec.needs_groups": {
        "en": "X25519 (OpenSSL 1.1.0 or later), P-256 and P-384",
        "es": "X25519 (OpenSSL 1.1.0 o posterior), P-256 y P-384",
    },
    "rep.rec.header_safe": {
        "en": "Breaks nothing on the server: it only tells the browser how to treat the response.",
        "es": "No rompe nada en el servidor: solo indica al navegador cómo tratar la respuesta.",
    },
    "rep.rec.also_removes": {
        "en": "It also removes, though acceptable: {items}.",
        "es": "También retira, aunque sean aceptables: {items}.",
    },
    "rep.plan.unidentified": {
        "en": (
            "Written for nginx: the Server header did not identify the software on {targets}; "
            "translate it there."
        ),
        "es": (
            "Escrito para nginx: la cabecera Server no identificó el software en {targets}; "
            "adáptalo allí."
        ),
    },
    "rep.rec.not_every_finding": {
        "en": (
            "This line does not close every finding: it keeps {items}. Read those findings "
            "for what does close them -- usually an upgrade."
        ),
        "es": (
            "Esta línea no cierra todos los hallazgos: conserva {items}. Lee esos hallazgos "
            "para ver qué los cierra; normalmente, actualizar."
        ),
    },
    "rep.rec.unmapped": {
        "en": (
            "Offered and recommended, but with no OpenSSL name in this tool's table, so not "
            "listed: {items}."
        ),
        "es": (
            "Ofrecidos y recomendados, pero sin nombre OpenSSL en la tabla de esta "
            "herramienta, así que no se listan: {items}."
        ),
    },
    "rep.rec.unnamed_only": {
        "en": (
            "The recommended suites the server offers ({items}) have no OpenSSL name in this "
            "tool's table, so the list below is the standard modern set: confirm the server "
            "supports it before applying."
        ),
        "es": (
            "Los conjuntos recomendados que ofrece el servidor ({items}) no tienen nombre "
            "OpenSSL en la tabla de esta herramienta, así que la lista de abajo es el juego "
            "moderno habitual: confirma que el servidor lo admite antes de aplicarla."
        ),
    },
    "rep.rec.tls13_suites": {
        "en": "TLS 1.3 suites are not governed by this line and stay as they are.",
        "es": "Los conjuntos de TLS 1.3 no dependen de esta línea y quedan como están.",
    },
    "rep.rec.prefer_order": {
        "en": (
            "Makes the server's own suite order win, so a client cannot steer the "
            "negotiation to a weaker suite it also lists."
        ),
        "es": (
            "Hace que mande el orden de conjuntos del servidor, para que un cliente no "
            "lleve la negociación a uno más débil que también liste."
        ),
    },
    "rep.rec.stapling": {
        "en": (
            "The certificate names an OCSP responder but the server staples no response; "
            "stapling spares the client a lookup and keeps revocation checking working. "
            "On Apache, SSLStaplingCache goes outside the VirtualHost."
        ),
        "es": (
            "El certificado nombra un respondedor OCSP, pero el servidor no grapa ninguna "
            "respuesta; el grapado ahorra al cliente una consulta y mantiene operativa la "
            "comprobación de revocación. En Apache, SSLStaplingCache va fuera del VirtualHost."
        ),
    },
    "rep.rec.early_data": {
        "en": (
            "Disables 0-RTT: early data can be replayed, and only an application that "
            "tolerates replays should accept it."
        ),
        "es": (
            "Desactiva 0-RTT: los datos tempranos se pueden reproducir, y solo una aplicación "
            "que tolere repeticiones debería aceptarlos."
        ),
    },
    "rep.rec.early_data_apache": {
        "en": (
            "0-RTT is not an Apache directive: disable early data on the TLS terminator or "
            "proxy that enables it."
        ),
        "es": (
            "0-RTT no es una directiva de Apache: desactiva los datos tempranos en el "
            "terminador TLS o el proxy que los habilita."
        ),
    },
    "rep.rec.dhparam": {
        "en": (
            "Point it at a 2048-bit or larger group: openssl dhparam -out dhparam.pem 2048, "
            "or the RFC 7919 ffdhe2048 group."
        ),
        "es": (
            "Apúntala a un grupo de 2048 bits o más: openssl dhparam -out dhparam.pem 2048, "
            "o el grupo ffdhe2048 de la RFC 7919."
        ),
    },
    "rep.rec.hsts": {
        "en": (
            "One year, subdomains included; add 'preload' only once every subdomain serves "
            "HTTPS."
        ),
        "es": (
            "Un año, subdominios incluidos; añade 'preload' solo cuando todos los subdominios "
            "sirvan HTTPS."
        ),
    },
    "rep.rec.csp_adjust": {
        "en": (
            "A starting policy: adjust it to what the site loads (scripts, styles, images, "
            "frames) before deploying it."
        ),
        "es": (
            "Una política de partida: ajústala a lo que carga el sitio (scripts, estilos, "
            "imágenes, marcos) antes de desplegarla."
        ),
    },
    "rep.rec.xfo": {
        "en": "DENY, or SAMEORIGIN if the site frames its own pages.",
        "es": "DENY, o SAMEORIGIN si el sitio enmarca sus propias páginas.",
    },
    "rep.rec.csp_unsafe": {
        "en": (
            "Not a server line: remove 'unsafe-inline', 'unsafe-eval' and the broad script "
            "sources from the Content-Security-Policy, using nonces or hashes for the inline "
            "scripts the application needs."
        ),
        "es": (
            "No es una línea del servidor: quita 'unsafe-inline', 'unsafe-eval' y los "
            "orígenes de script amplios de la Content-Security-Policy, usando nonces o hashes "
            "para los scripts en línea que la aplicación necesite."
        ),
    },
    "rep.rec.cors": {
        "en": (
            "Not a server line: never reflect an arbitrary Origin in "
            "Access-Control-Allow-Origin, and never together with "
            "Access-Control-Allow-Credentials; list the allowed origins explicitly in the "
            "application."
        ),
        "es": (
            "No es una línea del servidor: nunca devuelvas un Origin arbitrario en "
            "Access-Control-Allow-Origin, y nunca junto a Access-Control-Allow-Credentials; "
            "enumera los orígenes permitidos de forma explícita en la aplicación."
        ),
    },
    "rep.rec.mixed": {
        "en": (
            "Not a server line: change the http:// subresources in the page to https://; "
            "only the content fixes mixed content."
        ),
        "es": (
            "No es una línea del servidor: cambia los subrecursos http:// de la página a "
            "https://; el contenido mixto solo se arregla en el contenido."
        ),
    },
    "rep.rec.cookies": {
        "en": (
            "Not a server line: set Secure, HttpOnly and SameSite on the session cookies in "
            "the application, and use the __Host- prefix only with its full requirements."
        ),
        "es": (
            "No es una línea del servidor: pon Secure, HttpOnly y SameSite a las cookies de "
            "sesión en la aplicación, y usa el prefijo __Host- solo con todos sus requisitos."
        ),
    },
    "rep.rec.redirect": {
        "en": (
            "Inside the server block (Apache: VirtualHost) that listens on port 80, so every "
            "cleartext request is upgraded to HTTPS."
        ),
        "es": (
            "Dentro del bloque server (Apache: VirtualHost) que escucha en el puerto 80, para "
            "que toda petición en claro pase a HTTPS."
        ),
    },
    "rep.rec.not_config": {
        "en": (
            "The certificate findings ({items}) are not fixed by configuration: renew or "
            "reissue the certificate as each one's fix says."
        ),
        "es": (
            "Los hallazgos de certificado ({items}) no se arreglan con configuración: renueva "
            "o reemite el certificado como indica la solución de cada uno."
        ),
    },
    "rep.con.compliance": {
        "en": "  Compliance {name} ({id}): {status}",
        "es": "  Conformidad {name} ({id}): {status}",
    },
    "rep.con.violation": {"en": "    - {subject} ({reason})", "es": "    - {subject} ({reason})"},
    "rep.con.unverified": {"en": "    - {reason}", "es": "    - {reason}"},
    # a requirement a profile could not test, in a profile's detail (CSV, SARIF, HTML)
    "rep.cmp.unverified_item": {"en": "not verified: {reason}", "es": "sin comprobar: {reason}"},
    "rep.con.compliance_passing": {"en": "  Pass: {ids}", "es": "  Cumple: {ids}"},
    "rep.con.conformance_not_evaluated": {
        "en": (
            "  Standards conformance: not assessed. Use --profile <id> (--list-profiles shows "
            "the ids) or --profile all."
        ),
        "es": (
            "  Conformidad con normativas: sin evaluar. Usa --profile <id> (--list-profiles "
            "muestra los ids) o --profile all."
        ),
    },
    "rep.con.yes": {"en": "yes", "es": "sí"},
    "rep.con.no": {"en": "no", "es": "no"},
    "rep.con.unknown": {"en": "unknown", "es": "desconocido"},
    "rep.con.sig_verified": {"en": "verified", "es": "verificadas"},
    "rep.con.sig_invalid": {"en": "invalid", "es": "inválidas"},
    "rep.con.sig_unchecked": {"en": "unchecked", "es": "sin comprobar"},
    "rep.con.sig_unverified": {"en": "not verified ({why})", "es": "no verificadas ({why})"},
    # verify_chain_signatures notes (pki.certificates.SIGNATURE_NOTE_*), for the human formats
    "rep.con.signote.unparsed": {
        "en": "a certificate could not be parsed to verify its signature",
        "es": "un certificado no se pudo analizar para verificar su firma",
    },
    "rep.con.signote.no_link": {
        "en": "the presented chain offers no link to verify without its root",
        "es": "la cadena presentada no ofrece ningún eslabón verificable sin su raíz",
    },
    "rep.con.signote.mismatch": {
        "en": "a certificate signature did not verify against its issuer",
        "es": "la firma de un certificado no se verifica con la clave de su emisor",
    },
    "rep.con.signote.unverified_algorithm": {
        "en": "a chain signature uses an algorithm not verified here",
        "es": "una firma de la cadena usa un algoritmo que aquí no se verifica",
    },
    "rep.con.signote.ok": {
        "en": "every presented certificate signature verifies",
        "es": "todas las firmas de certificado presentadas se verifican",
    },
    "rep.con.no_reneg": {
        "en": "no (RFC 5746 unsupported)",
        "es": "no (RFC 5746 no admitida)",
    },
    "rep.con.no_ems": {"en": "no (RFC 7627 unsupported)", "es": "no (RFC 7627 no admitida)"},
    "rep.con.no_scsv": {"en": "no (RFC 7507 unsupported)", "es": "no (RFC 7507 no admitida)"},
    "rep.con.compression_disabled": {"en": "disabled", "es": "desactivada"},
    "rep.con.compression_enabled": {"en": "enabled (CRIME)", "es": "activada (CRIME)"},
    # -- report: plain text summary footer ----------------------------------
    "rep.txt.summary": {"en": "Summary", "es": "Resumen"},
    "rep.txt.counts": {
        "en": "  Endpoints: {total}  reachable: {reachable}  failed: {failed}",
        "es": "  Extremos: {total}  accesibles: {reachable}  fallidos: {failed}",
    },
    "rep.txt.average_score": {
        "en": "  Average score: {score}",
        "es": "  Puntuación media: {score}",
    },
    "rep.txt.grades": {"en": "  Grades: {grades}", "es": "  Notas: {grades}"},
    "rep.txt.vulnerable": {
        "en": "  Vulnerable endpoints: {n}",
        "es": "  Extremos vulnerables: {n}",
    },
    "rep.txt.undetermined": {
        "en": "  Endpoints with undetermined advisories: {n}",
        "es": "  Extremos con avisos sin determinar: {n}",
    },
    # -- report: HTML renderer ----------------------------------------------
    "rep.html.doc_title": {"en": "{tool} report", "es": "Informe de {tool}"},
    "rep.html.audit_title": {"en": "TLS audit report", "es": "Informe de auditoría TLS"},
    "rep.html.generated": {"en": "Generated {when}", "es": "Generado {when}"},
    "rep.html.targets_count_one": {"en": "1 target", "es": "1 objetivo"},
    "rep.html.targets_count_many": {"en": "{n} targets", "es": "{n} objetivos"},
    "rep.html.policy": {"en": "Policy {name}", "es": "Política {name}"},
    # summary: stat cards
    "rep.html.stat_targets": {"en": "targets", "es": "objetivos"},
    "rep.html.stat_secure": {"en": "secure", "es": "seguros"},
    "rep.html.stat_acceptable": {"en": "acceptable", "es": "aceptables"},
    "rep.html.stat_need_action": {"en": "need action", "es": "requieren acción"},
    "rep.html.stat_pq_ready": {"en": "post-quantum ready", "es": "preparados post-cuántico"},
    "rep.html.stat_cve": {
        "en": "with known vulnerabilities",
        "es": "con vulnerabilidades conocidas",
    },
    "rep.html.stat_undetermined": {
        "en": "with undetermined advisories",
        "es": "con avisos sin determinar",
    },
    "rep.html.stat_avg_score": {"en": "average score", "es": "puntuación media"},
    "rep.html.stat_unreachable": {"en": "unreachable", "es": "inalcanzables"},
    "rep.html.stat_not_scanned": {"en": "not scanned", "es": "sin analizar"},
    # summary: widespread vulnerabilities
    "rep.html.widespread_heading": {
        "en": "Most widespread vulnerabilities",
        "es": "Vulnerabilidades más extendidas",
    },
    "rep.html.col_finding": {"en": "Finding", "es": "Hallazgo"},
    "rep.html.col_vulnerability": {"en": "Vulnerability", "es": "Vulnerabilidad"},
    "rep.html.col_targets": {"en": "Targets", "es": "Objetivos"},
    "rep.html.count_of": {"en": "{count} of {total}", "es": "{count} de {total}"},
    # summary: conformance by profile
    "rep.html.conformance_heading": {
        "en": "Conformance by profile",
        "es": "Conformidad por perfil",
    },
    "rep.html.conformance_intro": {
        "en": "How the whole run looks to each published standard.",
        "es": "Cómo se ve toda la ejecución para cada estándar publicado.",
    },
    "rep.html.conf_summary": {"en": "pass: {passed}/{total}", "es": "cumple: {passed}/{total}"},
    "rep.html.conformance_not_evaluated": {
        "en": (
            "Standards conformance: not assessed. Use --profile <id> (--list-profiles "
            "shows the ids) or --profile all."
        ),
        "es": (
            "Conformidad con normativas: sin evaluar. Usa --profile <id> "
            "(--list-profiles muestra los ids) o --profile all."
        ),
    },
    "rep.html.conformance_rows": {
        "en": "{total} profiles evaluated; pass: {passed}",
        "es": "{total} perfiles evaluados; cumple: {passed}",
    },
    # summary: all-targets table
    "rep.html.all_targets": {"en": "All targets", "es": "Todos los objetivos"},
    "rep.html.col_target": {"en": "Target", "es": "Objetivo"},
    "rep.html.col_score": {"en": "Score", "es": "Puntuación"},
    "rep.html.col_post_quantum": {"en": "Post-quantum", "es": "Post-cuántico"},
    "rep.html.col_trust": {"en": "Trust", "es": "Confianza"},
    # details section
    "rep.html.details_heading": {"en": "Targets", "es": "Objetivos"},
    "rep.html.expand_all": {"en": "Expand all", "es": "Expandir todo"},
    "rep.html.collapse_all": {"en": "Collapse all", "es": "Contraer todo"},
    "rep.html.finding_note_one": {
        "en": "1 critical/high finding",
        "es": "1 hallazgo crítico o alto",
    },
    "rep.html.finding_note_many": {
        "en": "{n} critical/high findings",
        "es": "{n} hallazgos críticos o altos",
    },
    "rep.html.scan_failed": {"en": "Scan failed: {error}", "es": "Escaneo fallido: {error}"},
    "rep.html.unknown_error": {"en": "unknown error", "es": "error desconocido"},
    # per-target overview
    "rep.html.address": {"en": "Address", "es": "Dirección"},
    "rep.html.security_strength": {"en": "Security strength", "es": "Fuerza de seguridad"},
    "rep.html.n_bit": {"en": "{bits}-bit", "es": "{bits} bits"},
    "rep.html.post_quantum": {"en": "Post-quantum", "es": "Post-cuántico"},
    "rep.html.compression": {"en": "TLS compression", "es": "Compresión TLS"},
    "rep.html.compression_disabled": {"en": "disabled", "es": "desactivada"},
    "rep.html.compression_enabled": {"en": "enabled", "es": "activada"},
    "rep.html.compression_unknown": {"en": "unknown", "es": "desconocida"},
    "rep.html.scanned_at": {"en": "Scanned at", "es": "Escaneado el"},
    "rep.html.duration": {"en": "Duration", "es": "Duración"},
    # per-target certificate
    "rep.html.certificate_heading": {"en": "Certificate", "es": "Certificado"},
    "rep.html.certificate_not_retrieved": {
        "en": "Not retrieved ({error})",
        "es": "No obtenido ({error})",
    },
    "rep.html.cert_subject": {"en": "Subject", "es": "Sujeto"},
    "rep.html.cert_key": {"en": "Key", "es": "Clave"},
    "rep.html.cert_signature": {"en": "Signature", "es": "Firma"},
    "rep.html.cert_trust": {"en": "Trust", "es": "Confianza"},
    "rep.html.cert_sans": {"en": "Names", "es": "Nombres"},
    # per-target algorithm classes
    "rep.html.class_protocol": {"en": "Protocol versions", "es": "Versiones de protocolo"},
    "rep.html.class_cipher": {"en": "Cipher suites", "es": "Conjuntos de cifrado"},
    "rep.html.class_group": {"en": "Key-exchange groups", "es": "Grupos de intercambio de claves"},
    "rep.html.class_signature": {"en": "Signature algorithms", "es": "Algoritmos de firma"},
    "rep.html.class_certificate": {"en": "Certificate", "es": "Certificado"},
    "rep.html.class_compression": {"en": "Compression", "es": "Compresión"},
    "rep.html.col_rating": {"en": "Rating", "es": "Valoración"},
    "rep.html.col_algorithm": {"en": "Algorithm", "es": "Algoritmo"},
    "rep.html.col_properties": {"en": "Properties", "es": "Propiedades"},
    "rep.html.col_notes": {"en": "Notes", "es": "Notas"},
    # per-target offered protocols
    "rep.html.protocols_offered": {"en": "Protocols offered", "es": "Protocolos ofrecidos"},
    # per-target conformance
    "rep.html.conformance_section": {"en": "Standards conformance", "es": "Conformidad normativa"},
    "rep.html.held_down_by": {"en": "Held down by {items}.", "es": "Limitada por {items}."},
    "rep.html.source": {"en": "Source: {ref}", "es": "Fuente: {ref}"},
    "rep.html.col_result": {"en": "Result", "es": "Resultado"},
    "rep.html.col_standard": {"en": "Standard", "es": "Estándar"},
    "rep.html.col_detail": {"en": "Detail", "es": "Detalle"},
    # SARIF rule help when a rule carries no remediation, and the label before one
    "rep.sarif.no_remediation": {
        "en": "No remediation recorded.",
        "es": "Sin solución registrada.",
    },
    "rep.sarif.fix": {"en": "Fix", "es": "Solución"},
    # what a run-wide list leaves out after naming the first five (reporting/lists.py)
    "rep.list.more": {"en": "and {n} more", "es": "y {n} más"},
    # per-target vulnerabilities and findings
    "rep.html.vulnerabilities_section": {"en": "Vulnerabilities", "es": "Vulnerabilidades"},
    "rep.html.findings_section": {"en": "Findings", "es": "Hallazgos"},
    "rep.html.no_issue": {
        "en": "No configuration issues found.",
        "es": "Sin problemas de configuración.",
    },
    "rep.html.fix_label": {"en": "Fix:", "es": "Solución:"},
    "rep.html.see_label": {"en": "See:", "es": "Véase:"},
    "rep.html.grade_driver": {"en": "Grade driven by", "es": "Qué decide la nota"},
    "rep.html.no_limitations": {"en": "no limitations found", "es": "sin limitaciones"},
    "rep.html.config_intro": {
        "en": "Read the comment above each line before applying it, then reload {software}.",
        "es": (
            "Lee el comentario sobre cada línea antes de aplicarla, y luego recarga {software}."
        ),
    },
    # legend and footer
    "rep.html.legend_heading": {"en": "Rating legend", "es": "Leyenda de valoración"},
    "rep.html.legend_recommended": {
        "en": "Modern, no known weakness.",
        "es": "Moderno, sin debilidad conocida.",
    },
    "rep.html.legend_acceptable": {
        "en": "Safe today, being phased out.",
        "es": "Seguro hoy, en retirada.",
    },
    "rep.html.legend_weak": {
        "en": "Outdated; plan to replace it.",
        "es": "Obsoleto; planifica su reemplazo.",
    },
    "rep.html.legend_insecure": {
        "en": "Broken; remove it now.",
        "es": "Roto; elimínalo ya.",
    },
    "rep.html.scoring": {
        "en": "The grade weighs every class; the worst offender caps it.",
        "es": "La nota pondera cada clase; el peor caso la limita.",
    },
    "rep.html.footer_generated_by": {
        "en": "Generated by {tool} {version}.",
        "es": "Generado por {tool} {version}.",
    },
    "rep.html.footer_command": {"en": "Command:", "es": "Comando:"},
    "rep.html.footer_reflects": {
        "en": "It reflects the servers as they answered at scan time.",
        "es": "Refleja los servidores tal y como respondieron al escanear.",
    },
    # -- command line: option help (--help) ---------------------------------
    "cli.h.targets": {
        "en": (
            "hosts to scan: example.com, example.com:8443, https://example.com/path, "
            "192.0.2.10, [2001:db8::1]:443"
        ),
        "es": (
            "servidores a escanear: example.com, example.com:8443, https://example.com/path, "
            "192.0.2.10, [2001:db8::1]:443"
        ),
    },
    "cli.h.port": {
        "en": "port, or comma-separated list, applied to hosts that name none (e.g. 443,8443)",
        "es": (
            "puerto, o lista separada por comas, para los servidores que no lo "
            "indiquen (p. ej. 443,8443)"
        ),
    },
    "cli.h.file": {
        "en": "read targets from a file, one per line ('-' for stdin); repeatable",
        "es": (
            "leer objetivos de un fichero, uno por línea ('-' para la entrada estándar); repetible"
        ),
    },
    "cli.h.sni": {
        "en": "server name to send instead of the host (useful when scanning by IP)",
        "es": "nombre de servidor a enviar en lugar del host (útil al escanear por IP)",
    },
    "cli.h.timeout": {
        "en": "per-connection timeout in seconds (default {default})",
        "es": "tiempo de espera por conexión en segundos (por defecto {default})",
    },
    "cli.h.concurrency": {
        "en": "how many targets to scan at once (default 1)",
        "es": "cuántos objetivos escanear a la vez (por defecto 1)",
    },
    "cli.h.format": {
        "en": (
            "report format: {formats} (txt is text); repeatable and comma-separated, several need "
            "-o"
        ),
        "es": (
            "formato del informe: {formats} (txt es text); repetible y separado por comas, varios "
            "necesitan -o"
        ),
    },
    "cli.h.output": {
        "en": (
            "write the reports to files (a base name: each format adds its extension; missing "
            "directories are created); '-' is the standard output; the console format always goes "
            "to the screen"
        ),
        "es": (
            "escribir los informes en ficheros (un nombre base: cada formato añade su extensión; se"
            " crean los directorios que falten); '-' es la salida estándar; el formato console va "
            "siempre a la pantalla"
        ),
    },
    "cli.h.profile": {
        "en": (
            "evaluate each endpoint against a compliance profile: an id, id@edition or 'all'; "
            "repeatable and comma-separated"
        ),
        "es": (
            "evaluar cada extremo contra un perfil de conformidad: un id, id@edición o 'all'; "
            "repetible y separado por comas"
        ),
    },
    "cli.msg.wrote": {"en": "Wrote {path}", "es": "Escrito {path}"},
    # -- command line: what it says while it works, and when it refuses -----
    # Everything the CLI prints for a person goes through here. The rule is the
    # one the reports already follow: the SENTENCE is translated, the DATA -- a
    # path, an identifier, a format or profile name, the text of a system
    # exception raised elsewhere -- travels as an argument and is never touched.
    # Anything counted is two messages picked by the count (``_one``/``_many``),
    # never "target(s)": that parenthesis cannot be made to work in Spanish,
    # where the article, the adjective and the verb agree with the number too.
    "cli.err.generic": {"en": "error: {exc}", "es": "error: {exc}"},
    "cli.err.unknown_format": {
        "en": "error: unknown format '{name}' (choose from {valid})",
        "es": "error: formato desconocido '{name}' (elige entre {valid})",
    },
    "cli.err.unknown_profile": {
        "en": "error: unknown profile '{name}' (see --list-profiles)",
        "es": "error: perfil desconocido '{name}' (consulta --list-profiles)",
    },
    # A number option the tool cannot use (R21-02, R22): said after "prog: error:", in
    # argparse's form. A time limit has to be one -- zero, a negative number, inf or nan
    # would fail every connection with Python's own words, or never end.
    "cli.err.bad_timeout": {
        "en": "-t must be a finite number greater than 0",
        "es": "-t debe ser un número finito mayor que 0",
    },
    "cli.err.timeout_too_long": {
        "en": "-t cannot exceed {max} seconds",
        "es": "-t no puede pasar de {max} segundos",
    },
    "cli.err.bad_concurrency": {
        "en": "-c must be a whole number from 1 to {max}",
        "es": "-c tiene que ser un número entero de 1 a {max}",
    },
    "cli.err.bad_retries": {
        "en": "-r must be a whole number from 0 to {max}",
        "es": "-r tiene que ser un número entero de 0 a {max}",
    },
    "cli.err.bad_expiry_window": {
        "en": "--expiry-window must be a whole number from 0 to {max}",
        "es": "--expiry-window tiene que ser un número entero de 0 a {max}",
    },
    "pol.default_name": {"en": "{name} (default)", "es": "{name} (por defecto)"},
    "cli.err.interrupted": {"en": "interrupted", "es": "interrumpido"},
    "cli.err.no_targets": {
        "en": "error: no targets to scan",
        "es": "error: no hay ningún objetivo que escanear",
    },
    "cli.err.no_valid_targets": {
        "en": "error: no valid target to scan",
        "es": "error: no hay ningún objetivo válido que escanear",
    },
    "cli.err.export_exists": {
        "en": "error: {path} already exists; not overwriting it",
        "es": "error: {path} ya existe; no se sobrescribe",
    },
    "cli.err.could_not_write": {
        "en": "error: could not write {path}: {reason}",
        "es": "error: no se pudo escribir {path}: {reason}",
    },
    # Why a plugin was not loaded (norm 59): the same sentences as the sibling tools.
    "err.plugin.cannot_check": {
        "en": "cannot check whether {path} is safe: {reason}",
        "es": "no se puede comprobar si {path} es seguro: {reason}",
    },
    "err.plugin.other_owner": {
        "en": ("{path} is not safe: {entry} belongs to another user (uid {uid}), who could "
               "replace the code that runs as whoever runs the scan"),
        "es": ("{path} no es seguro: {entry} pertenece a otro usuario (uid {uid}), que podría "
               "cambiar el código que se ejecuta como quien lanza el escaneo"),
    },
    "err.plugin.writable": {
        "en": ("{path} is not safe: {entry} is writable by group or others, so anyone in that "
               "group could run code as whoever runs the scan; fix it with 'chmod go-w {entry}'"),
        "es": ("{path} no es seguro: {entry} es escribible por el grupo u otros, así que "
               "cualquiera de ese grupo podría ejecutar código como quien lanza el escaneo; "
               "corrígelo con 'chmod go-w {entry}'"),
    },
    "err.plugin.not_a_file": {
        "en": "{path}: is not a file, so it is not a plugin",
        "es": "{path}: no es un fichero, así que no es un plugin",
    },
    "err.plugin.import": {
        "en": "{path}: cannot be imported ({detail})",
        "es": "{path}: no se puede importar ({detail})",
    },
    "err.plugin.missing_one": {"en": "{path}: missing {fields}", "es": "{path}: falta {fields}"},
    "err.plugin.missing_many": {"en": "{path}: missing {fields}", "es": "{path}: faltan {fields}"},
    "err.plugin.no_check": {
        "en": "{path}: has no check(server) function",
        "es": "{path}: no tiene la función check(server)",
    },
    "err.plugin.severity": {
        "en": "{path}: SEVERITY {value} is not one of {valid}",
        "es": "{path}: SEVERITY {value} no es uno de {valid}",
    },
    "err.plugin.kind": {
        "en": "{path}: KIND must be one of {valid}, not {value}",
        "es": "{path}: KIND debe ser uno de {valid}, no {value}",
    },
    "err.plugin.duplicate_id": {
        "en": ("{path}: id '{id}' is already defined by {previous}, so it was not loaded; two "
               "detections with one identifier cannot both be reported"),
        "es": ("{path}: el id '{id}' ya lo define {previous}, así que no se ha cargado; dos "
               "detecciones con un mismo identificador no pueden informarse a la vez"),
    },
    "cli.warn.plugin_not_loaded": {
        "en": "warning: plugin not loaded: {problem}",
        "es": "aviso: plugin no cargado: {problem}",
    },
    # A target that is not one (R23), when no valid target is left: said, and the run
    # ends with cli.err.no_valid_targets.
    "cli.warn.skipped_target": {
        "en": "warning: {problem}",
        "es": "aviso: {problem}",
    },
    # Beside a valid one: it is in the report as a target not scanned.
    "cli.warn.reported_target": {
        "en": "warning: {problem}; reported as not scanned",
        "es": "aviso: {problem}; se informa como sin analizar",
    },
    "cli.warn.active": {
        "en": (
            "warning: --active sends crafted, possibly disruptive probes; "
            "run it only against servers you are authorised to test"
        ),
        "es": (
            "aviso: --active manda sondas fabricadas que pueden ser disruptivas; "
            "lánzalo solo contra servidores que tengas autorización para probar"
        ),
    },
    "cli.msg.scan_start_one": {
        "en": "Scanning 1 target...",
        "es": "Escaneando 1 objetivo...",
    },
    "cli.msg.scan_start_many": {
        "en": "Scanning {n} targets...",
        "es": "Escaneando {n} objetivos...",
    },
    "cli.msg.scanning": {
        "en": "[{done}/{total}] scanning...",
        "es": "[{done}/{total}] escaneando...",
    },
    "cli.msg.unreachable": {"en": "unreachable", "es": "inaccesible"},
    "cli.msg.vuln_references": {"en": "  See: {references}", "es": "  Ver: {references}"},
    # -- what changed since the baseline (compare.py) ----------------------
    # One message per kind of movement. The endpoint, the finding and vulnerability
    # identifiers, the grades and the algorithm names are DATA and travel as they
    # are; only the sentence around them is translated. The algorithm class is said
    # by its name ("cipher suite") and not by its internal key ("cipher"), through
    # the rep.class.* labels the reports already use.
    "cmp.new_endpoint": {
        "en": "{endpoint}: new endpoint",
        "es": "{endpoint}: extremo nuevo",
    },
    "cmp.new_insecure_endpoint": {
        "en": "{endpoint}: new endpoint, and it is insecure",
        "es": "{endpoint}: extremo nuevo, y es inseguro",
    },
    "cmp.no_grade": {"en": "no grade", "es": "sin nota"},
    "cmp.invalid_target": {
        "en": "{target}: invalid target, not scanned",
        "es": "{target}: objetivo no válido, no escaneado",
    },
    "cmp.gone": {
        "en": "{endpoint}: gone from the scan",
        "es": "{endpoint}: ya no aparece en el escaneo",
    },
    "cmp.regressed": {
        "en": "{endpoint}: regressed, grade {before} -> {after}",
        "es": "{endpoint}: ha empeorado, nota {before} -> {after}",
    },
    "cmp.not_comparable_now": {
        "en": "{endpoint}: not comparable, this scan could not measure everything (grade "
              "{before} -> {after}); nothing is claimed improved or resolved",
        "es": "{endpoint}: no comparable, este escaneo no pudo medirlo todo (nota {before} -> "
              "{after}); no se da nada por mejorado ni resuelto",
    },
    "cmp.not_comparable_before": {
        "en": "{endpoint}: not comparable, the baseline could not measure everything (grade "
              "{before} -> {after}); nothing is claimed improved or resolved",
        "es": "{endpoint}: no comparable, la referencia no pudo medirlo todo (nota {before} -> "
              "{after}); no se da nada por mejorado ni resuelto",
    },
    "cmp.improved": {
        "en": "{endpoint}: improved, grade {before} -> {after}",
        "es": "{endpoint}: ha mejorado, nota {before} -> {after}",
    },
    "cmp.profile_failed": {
        "en": "{endpoint}: no longer meets {profile}",
        "es": "{endpoint}: ya no cumple {profile}",
    },
    "cmp.profile_passed": {
        "en": "{endpoint}: now meets {profile}",
        "es": "{endpoint}: ahora cumple {profile}",
    },
    "cmp.profile_not_evaluated": {
        "en": "{endpoint}: {profile} was evaluated in the baseline and not now",
        "es": "{endpoint}: {profile} se evaluó en la línea base y ahora no",
    },
    "cmp.new_finding": {
        "en": "{endpoint}: new finding {name}",
        "es": "{endpoint}: hallazgo nuevo {name}",
    },
    "cmp.resolved_finding": {
        "en": "{endpoint}: resolved finding {name}",
        "es": "{endpoint}: hallazgo resuelto {name}",
    },
    "cmp.new_vulnerability": {
        "en": "{endpoint}: new vulnerability {name}",
        "es": "{endpoint}: vulnerabilidad nueva {name}",
    },
    "cmp.resolved_vulnerability": {
        "en": "{endpoint}: resolved vulnerability {name}",
        "es": "{endpoint}: vulnerabilidad resuelta {name}",
    },
    "cmp.now_offers": {
        "en": "{endpoint}: now offers {kind} {name}",
        "es": "{endpoint}: ahora ofrece {kind} {name}",
    },
    "cmp.no_longer_offers": {
        "en": "{endpoint}: no longer offers {kind} {name}",
        "es": "{endpoint}: ya no ofrece {kind} {name}",
    },
    "cmp.certificate_changed": {
        "en": "{endpoint}: certificate changed {before} -> {after}",
        "es": "{endpoint}: ha cambiado el certificado {before} -> {after}",
    },
    # -- how the estate moved across the recorded scans (history.py) --------
    "hist.move_improved": {"en": "improved +{delta}", "es": "ha mejorado +{delta}"},
    "hist.move_regressed": {"en": "regressed {delta}", "es": "ha empeorado {delta}"},
    "hist.move_steady": {"en": "no change", "es": "sin cambios"},
    "hist.move_not_comparable": {
        "en": "not comparable: a scan that could not measure everything",
        "es": "no comparable: un escaneo que no pudo medirlo todo",
    },
    # Singular and plural, not "scan(s)".
    "hist.line_one": {
        "en": "{endpoint} [{ip}]: {before} -> {after} ({move}, 1 scan)",
        "es": "{endpoint} [{ip}]: {before} -> {after} ({move}, 1 escaneo)",
    },
    "hist.line_many": {
        "en": "{endpoint} [{ip}]: {before} -> {after} ({move}, {n} scans)",
        "es": "{endpoint} [{ip}]: {before} -> {after} ({move}, {n} escaneos)",
    },
    "hist.estate": {
        "en": "Estate: {improved} improved, {regressed} regressed, {steady} unchanged, "
              "{unknown} not comparable",
        "es": "Parque: {improved} han mejorado, {regressed} han empeorado, {steady} sin "
              "cambios, {unknown} no comparables",
    },
    # -- the headings the command line puts over those two blocks -----------
    "cli.msg.grade_history": {"en": "Grade history:", "es": "Histórico de notas:"},
    "cli.msg.estate_movement": {"en": "Estate movement:", "es": "Movimiento del parque:"},
    "cli.err.history_report_needs_history": {
        "en": "warning: --history-report needs --history",
        "es": "aviso: --history-report necesita --history",
    },
    # The two headings of the --compare block. The changes under them are
    # built by compare.py and are still English; these are what a reader parses.
    "cli.msg.compare_changes": {
        "en": "Changes since the baseline:",
        "es": "Cambios desde la línea base:",
    },
    "cli.msg.compare_none": {
        "en": "No changes since the baseline.",
        "es": "Sin cambios desde la línea base.",
    },
    "cli.msg.console_is_screen": {
        "en": (
            "note: the console report goes to the screen, so -o wrote nothing; ask for "
            "--format text (or json, html...) to write a file"
        ),
        "es": (
            "aviso: el informe de consola va a la pantalla, así que -o no ha escrito nada; "
            "pide --format text (o json, html...) para escribir un fichero"
        ),
    },
    "cli.h.list_profiles": {
        "en": "list the compliance profiles (authority, editions, reference) and exit",
        "es": "listar los perfiles de conformidad (autoridad, ediciones, referencia) y salir",
    },
    "cli.h.list_vulnerabilities": {
        "en": (
            "list every vulnerability the tool can report -- the policy's rules and the active "
            "probes -- with what detects each, and exit"
        ),
        "es": (
            "listar todas las vulnerabilidades que la herramienta puede notificar -- las reglas de "
            "la política y las sondas activas -- con lo que detecta cada una, y salir"
        ),
    },
    "cli.h.show_policy": {
        "en": (
            "show the active scoring policy (where it was read from, categories, weights, grade "
            "scale) and exit"
        ),
        "es": (
            "mostrar la política de puntuación activa (de dónde se ha leído, categorías, pesos, "
            "escala de notas) y salir"
        ),
    },
    "cli.h.explain": {
        "en": (
            "explain an identifier -- an algorithm, a finding, a vulnerability or a "
            "profile -- and exit; repeatable"
        ),
        "es": (
            "explicar un identificador -- un algoritmo, un hallazgo, una vulnerabilidad "
            "o un perfil -- y salir; se puede repetir"
        ),
    },
    "cli.h.config": {
        "en": (
            "grade with this policy file instead of the one the search order finds (${env_var}, "
            "./web-crypto-checker.json, ~/.config/web-crypto-checker/algorithms.json, "
            "/etc/web-crypto-checker/algorithms.json, then the bundled one)"
        ),
        "es": (
            "puntuar con este fichero de política en vez del que encuentra el orden de búsqueda "
            "(${env_var}, ./web-crypto-checker.json, ~/.config/web-crypto-checker/algorithms.json, "
            "/etc/web-crypto-checker/algorithms.json y, por último, el incorporado)"
        ),
    },
    "cli.h.plugin_dir": {
        "en": "load detection plugins from a directory (repeatable)",
        "es": "cargar plugins de detección de un directorio (repetible)",
    },
    "cli.h.list_plugins": {
        "en": "list the plugins that would load, and exit",
        "es": "listar los plugins que se cargarían, y salir",
    },
    "cli.h.compare": {
        "en": "compare the scan against an earlier JSON report and show what changed",
        "es": "comparar el escaneo con un informe JSON anterior y mostrar qué ha cambiado",
    },
    "cli.h.reanalyse": {
        "en": (
            "judge a saved JSON report again with today's policy, without scanning "
            "anything (repeatable)"
        ),
        "es": (
            "volver a juzgar un informe JSON guardado con la política de hoy, sin "
            "escanear nada (repetible)"
        ),
    },
    "cli.err.reanalyse_conflicts": {
        "en": (
            "error: --reanalyse judges reports that are already on disk and opens no "
            "connection, so it takes neither targets nor --file; drop one or the other"
        ),
        "es": (
            "error: --reanalyse vuelve a juzgar informes ya guardados y no abre ninguna "
            "conexión, así que no admite ni objetivos ni --file; quita unos u otro"
        ),
    },
    "cli.err.reanalyse_active": {
        "en": (
            "error: --reanalyse sends no probes, so --active would change nothing: the "
            "active probes count as sent only if the saved report says they were"
        ),
        "es": (
            "error: --reanalyse no lanza sondas, así que --active no cambiaría nada: las "
            "sondas activas cuentan como lanzadas solo si lo dice el informe guardado"
        ),
    },
    "cli.err.reanalyse_history": {
        "en": (
            "error: --reanalyse cannot write to a history file: its entry would join the "
            "series as though a scan had just run, and the trend would stop meaning what "
            "it says. Compare it against the saved report instead (--compare)"
        ),
        "es": (
            "error: --reanalyse no puede escribir en un fichero de histórico: su entrada "
            "entraría en la serie como si acabara de correr un escaneo, y la tendencia "
            "dejaría de decir lo que dice. Compáralo con el informe guardado (--compare)"
        ),
    },
    "cli.h.history": {
        "en": (
            "append this scan to a history file (JSON Lines, one record per endpoint); "
            "--history-report reads it back"
        ),
        "es": (
            "añadir este escaneo a un fichero de histórico (JSON Lines, un registro por extremo); "
            "--history-report lo lee"
        ),
    },
    "cli.h.fail_on_regression": {
        "en": (
            "exit with code 1 if any endpoint regressed against the baseline, or a new one is "
            "insecure (with --compare)"
        ),
        "es": (
            "salir con código 1 si algún extremo ha empeorado respecto a la línea base, o uno nuevo"
            " es inseguro (con --compare)"
        ),
    },
    "cli.h.active": {
        "en": (
            "run active probes that send crafted, possibly disruptive traffic "
            "(e.g. Heartbleed) -- only against servers you are authorised to test"
        ),
        "es": (
            "ejecutar sondas activas que envían tráfico manipulado y posiblemente "
            "disruptivo (p. ej. Heartbleed) -- solo contra servidores que estés "
            "autorizado a probar"
        ),
    },
    "cli.h.ca_bundle": {
        "en": "PEM file of trusted roots for chain validation (default: the system store)",
        "es": (
            "fichero PEM de raíces de confianza para validar la cadena (por defecto: "
            "el almacén del sistema)"
        ),
    },
    "cli.h.no_trust": {
        "en": "do not validate the certificate chain against any trust store",
        "es": "no validar la cadena de certificados contra ningún almacén de confianza",
    },
    "cli.h.version": {"en": "print the version and exit", "es": "imprimir la versión y salir"},
    "cli.h.fail_on": {
        "en": (
            "exit with code 1 when a finding or a vulnerability (active probes included) of this "
            "severity or worse is reported (default: never)"
        ),
        "es": (
            "salir con código 1 cuando se informe de un hallazgo o una vulnerabilidad (sondas "
            "activas incluidas) de esta severidad o peor (por defecto: never)"
        ),
    },
    "cli.h.require_profile": {
        "en": (
            "exit with code 1 unless every endpoint conforms to this profile (id, id@edition or "
            "'all'; see --list-profiles); repeatable and comma-separated"
        ),
        "es": (
            "salir con código 1 salvo que todos los extremos cumplan este perfil (id, id@edición o "
            "'all'; ver --list-profiles); repetible y separado por comas"
        ),
    },
    "cli.h.quiet": {
        "en": "suppress the per-target progress on standard error",
        "es": "silenciar el progreso por objetivo en la salida de error estándar",
    },
    "cli.h.verbose": {
        "en": "report each endpoint and its grade when the scan finishes",
        "es": "informar de cada extremo y su nota al terminar el escaneo",
    },
    "cli.h.color": {
        "en": "colourise terminal output (default: auto)",
        "es": "colorear la salida de la terminal (por defecto: auto)",
    },
    "cli.h.no_color": {
        "en": "shorthand for --color never",
        "es": "atajo de --color never",
    },
    "cli.h.summary_only": {
        "en": "print only the summary, without the per-target detail",
        "es": "imprimir solo el resumen, sin el detalle por objetivo",
    },
    "cli.h.notes": {
        "en": (
            "include the policy's notes on the protocols, cipher suites, groups, signatures and "
            "certificate in the console and text reports"
        ),
        "es": (
            "incluir en los informes de consola y texto las notas de la política sobre protocolos, "
            "suites, grupos, firmas y certificado"
        ),
    },
    "cli.h.no_config_suggestions": {
        "en": (
            "leave the suggested configuration block and the fleet remediation plan out of "
            "the console and HTML reports (the text report always carries them)"
        ),
        "es": (
            "omitir el bloque de configuración sugerida y el plan de remediación del parque "
            "en los informes de consola y HTML (el informe de texto los lleva siempre)"
        ),
    },
    "cli.h.expiry_window": {
        "en": (
            "how many days ahead the expiry calendar looks (default {default}); the "
            "section is drawn whatever it says"
        ),
        "es": (
            "cuántos días mira hacia delante el calendario de caducidades (por defecto "
            "{default}); la sección se dibuja diga lo que diga"
        ),
    },
    "cli.h.history_report": {
        "en": "with --history, print each endpoint's grade over time and how the estate moved",
        "es": (
            "con --history, mostrar la nota de cada extremo a lo largo del tiempo y cómo ha "
            "evolucionado el parque"
        ),
    },
    "cli.h.export_policy": {
        "en": "write a copy of the policy to FILE, to edit it, and exit: the one a scan would "
              "use (--config's; without it, the first of the search order that exists; at "
              "last, the bundled one)",
        "es": "escribir una copia de la política en FICHERO, para editarla, y salir: la que "
              "usaría el escaneo (la de --config; sin él, la primera del orden de búsqueda "
              "que exista; por último, la incorporada)",
    },
    "cli.h.retries": {
        "en": "retries per target when a scan fails (default 1)",
        "es": "reintentos por objetivo cuando falla un escaneo (por defecto 1)",
    },
    "cli.h.dns_server": {
        "en": (
            "DNS server (an address or name, optional :port) for every lookup: the"
            " targets, CAA, DANE, HTTPS and the "
            "AIA, OCSP and CRL URLs (repeatable; default: the system resolver)"
        ),
        "es": (
            "servidor DNS (dirección o nombre, :puerto opcional) para todas las"
            " consultas: los objetivos, CAA, DANE,"
            " HTTPS y las URL de AIA, OCSP y CRL (repetible; por defecto, el del sistema)"
        ),
    },
    "cli.err.dns_server": {
        "en": (
            "error: --dns-server names no usable DNS server (an address or a name"
            " that resolves, with an optional :port): '{value}'"
        ),
        "es": (
            "error: --dns-server no nombra un servidor DNS utilizable (una"
            " dirección o un nombre que resuelva, con :puerto opcional): «{value}»"
        ),
    },
    "cli.h.ipv4": {
        "en": "resolve target names to IPv4 addresses only",
        "es": "resolver los nombres de objetivo solo a direcciones IPv4",
    },
    "cli.h.ipv6": {
        "en": "resolve target names to IPv6 addresses only",
        "es": "resolver los nombres de objetivo solo a direcciones IPv6",
    },
    # -- command line: metavars ---------------------------------------------
    "cli.mv.lang": {"en": "LANG", "es": "IDIOMA"},
    "cli.mv.path": {"en": "PATH", "es": "RUTA"},
    "cli.mv.seconds": {"en": "SECONDS", "es": "SEGUNDOS"},
    "cli.mv.n": {"en": "N", "es": "N"},
    "cli.mv.names": {"en": "NAMES", "es": "NOMBRES"},
    "cli.mv.id": {"en": "ID", "es": "ID"},
    "cli.mv.dir": {"en": "DIR", "es": "DIR"},
    "cli.mv.file": {"en": "FILE", "es": "FICHERO"},
    "cli.mv.host": {"en": "HOST", "es": "HOST"},
    "cli.mv.baseline": {"en": "BASELINE", "es": "BASE"},
    "cli.mv.port": {"en": "PORT", "es": "PUERTO"},
    "cli.mv.days": {
        "en": "DAYS",
        "es": "DÍAS",
    },
    # -- command line: groups, new options, list-and-exit cards ---------------
    "cli.h.fail_on_insecure": {
        "en": "exit with code 1 if any endpoint is judged insecure",
        "es": "salir con código 1 si algún extremo resulta inseguro",
    },
    "cli.err.output_required": {
        "en": (
            "error: several formats need -o: a base name, each format adds its extension (or '-' "
            "for the standard output)"
        ),
        "es": (
            "error: varios formatos necesitan -o: un nombre base al que cada formato añade su "
            "extensión (o '-' para la salida estándar)"
        ),
    },
    "cli.warn.unknown_language": {
        "en": "warning: unknown language '{name}'; using English (en, es)",
        "es": "aviso: idioma desconocido '{name}'; se usa el inglés (en, es)",
    },
    "cli.msg.export_hint": {
        "en": "Edit it, then pass it with --config {path} or set {var}={path}",
        "es": "Edítala y úsala con --config {path} o con {var}={path}",
    },
    # argparse's own words (norms 27 and 34): the usage line, the section titles, the
    # help option and the errors it raises, in the run's language.
    "cli.ap.usage": {"en": "usage: ", "es": "uso: "},
    "cli.ap.positionals": {"en": "positional arguments", "es": "argumentos posicionales"},
    "cli.ap.options": {"en": "options", "es": "opciones"},
    "cli.h.help": {"en": "show this help message and exit", "es": "muestra esta ayuda y termina"},
    "cli.ap.error": {"en": "{prog}: error: {message}", "es": "{prog}: error: {message}"},
    "cli.ap.unrecognized": {
        "en": "unrecognized arguments: {a}", "es": "argumentos no reconocidos: {a}",
    },
    "cli.ap.required": {
        "en": "the following arguments are required: {a}",
        "es": "faltan estos argumentos obligatorios: {a}",
    },
    "cli.ap.one_value": {
        "en": "argument {a}: expected a value", "es": "argumento {a}: falta su valor",
    },
    "cli.ap.number_too_long": {
        "en": "argument {a}: the number is too long",
        "es": "argumento {a}: el número es demasiado largo",
    },
    "cli.ap.invalid_value": {
        "en": "argument {a}: invalid value: {b}", "es": "argumento {a}: valor no válido: {b}",
    },
    "cli.ap.invalid_choice": {
        "en": "argument {a}: invalid choice: {b} (choose from {c})",
        "es": "argumento {a}: opción no válida: {b} (elige entre {c})",
    },
    "cli.ap.no_value": {
        "en": "argument {a}: takes no value, got {b}",
        "es": "argumento {a}: no lleva valor, y se dio {b}",
    },
    "cli.ap.not_with": {
        "en": "argument {a}: not allowed with argument {b}",
        "es": "argumento {a}: no se admite junto con el argumento {b}",
    },
    "cli.ap.ambiguous": {
        "en": "ambiguous option: {a} could be {b}", "es": "opción ambigua: {a} puede ser {b}",
    },
    "cli.ap.other": {"en": "{a}", "es": "{a}"},
    "cli.grp.sources": {
        "en": "target sources",
        "es": "orígenes de objetivos",
    },
    "cli.grp.scanning": {
        "en": "scanning",
        "es": "escaneo",
    },
    "cli.grp.policy": {
        "en": "scoring policy",
        "es": "política de puntuación",
    },
    "cli.grp.output": {
        "en": "output",
        "es": "salida",
    },
    "cli.grp.behaviour": {
        "en": "exit behaviour",
        "es": "comportamiento de salida",
    },
    "cli.mv.target": {
        "en": "TARGET",
        "es": "OBJETIVO",
    },
    "cli.mv.ports": {
        "en": "PORTS",
        "es": "PUERTOS",
    },
    "cli.mv.name": {
        "en": "NAME",
        "es": "NOMBRE",
    },
    "cli.mv.addr": {
        "en": "ADDR",
        "es": "DIRECCIÓN",
    },
    "cli.mv.fmt": {
        "en": "FMT",
        "es": "FMT",
    },
    "pol.desc.name": {
        "en": "Policy: {name}",
        "es": "Política: {name}",
    },
    "pol.desc.source": {
        "en": "Source: {path}",
        "es": "Fuente: {path}",
    },
    "pol.desc.schema": {
        "en": "Schema: {version}",
        "es": "Esquema: {version}",
    },
    "pol.desc.categories": {
        "en": "Categories: {scores}",
        "es": "Categorías: {scores}",
    },
    "pol.desc.weights": {
        "en": "Class weights: {weights}",
        "es": "Pesos por clase: {weights}",
    },
    "pol.desc.scale": {
        "en": "Grade scale: {scale}",
        "es": "Escala de notas: {scale}",
    },
    "pol.desc.caps": {
        "en": "Grade caps: {caps}",
        "es": "Topes de nota: {caps}",
    },
    "pol.desc.none": {
        "en": "(none)",
        "es": "(ninguno)",
    },
    "pol.desc.protocols": {
        "en": "Protocols: {n} ({breakdown})",
        "es": "Protocolos: {n} ({breakdown})",
    },
    "pol.desc.groups": {
        "en": "Key exchange groups: {n} ({breakdown})",
        "es": "Grupos de intercambio de claves: {n} ({breakdown})",
    },
    "pol.desc.signatures": {
        "en": "Signature schemes: {n} ({breakdown})",
        "es": "Esquemas de firma: {n} ({breakdown})",
    },
    "pol.desc.cipher_tags": {
        "en": "Cipher-suite tags: {n} ({breakdown})",
        "es": "Etiquetas de suites: {n} ({breakdown})",
    },
    # --show-policy: how many entries of a table fall in each category, the adjective
    # agreeing with the number and with the table's noun (m: protocolos, grupos,
    # esquemas; f: etiquetas).
    "pol.desc.count.m.recommended_one": {"en": "1 recommended", "es": "1 recomendado"},
    "pol.desc.count.m.recommended_many": {"en": "{n} recommended", "es": "{n} recomendados"},
    "pol.desc.count.m.acceptable_one": {"en": "1 acceptable", "es": "1 aceptable"},
    "pol.desc.count.m.acceptable_many": {"en": "{n} acceptable", "es": "{n} aceptables"},
    "pol.desc.count.m.weak_one": {"en": "1 weak", "es": "1 débil"},
    "pol.desc.count.m.weak_many": {"en": "{n} weak", "es": "{n} débiles"},
    "pol.desc.count.m.insecure_one": {"en": "1 insecure", "es": "1 inseguro"},
    "pol.desc.count.m.insecure_many": {"en": "{n} insecure", "es": "{n} inseguros"},
    "pol.desc.count.m.informational_one": {"en": "1 informational", "es": "1 informativo"},
    "pol.desc.count.m.informational_many": {"en": "{n} informational", "es": "{n} informativos"},
    "pol.desc.count.m.unknown_one": {"en": "1 unknown", "es": "1 desconocido"},
    "pol.desc.count.m.unknown_many": {"en": "{n} unknown", "es": "{n} desconocidos"},
    "pol.desc.count.f.recommended_one": {"en": "1 recommended", "es": "1 recomendada"},
    "pol.desc.count.f.recommended_many": {"en": "{n} recommended", "es": "{n} recomendadas"},
    "pol.desc.count.f.acceptable_one": {"en": "1 acceptable", "es": "1 aceptable"},
    "pol.desc.count.f.acceptable_many": {"en": "{n} acceptable", "es": "{n} aceptables"},
    "pol.desc.count.f.weak_one": {"en": "1 weak", "es": "1 débil"},
    "pol.desc.count.f.weak_many": {"en": "{n} weak", "es": "{n} débiles"},
    "pol.desc.count.f.insecure_one": {"en": "1 insecure", "es": "1 insegura"},
    "pol.desc.count.f.insecure_many": {"en": "{n} insecure", "es": "{n} inseguras"},
    "pol.desc.count.f.informational_one": {"en": "1 informational", "es": "1 informativa"},
    "pol.desc.count.f.informational_many": {"en": "{n} informational", "es": "{n} informativas"},
    "pol.desc.count.f.unknown_one": {"en": "1 unknown", "es": "1 desconocida"},
    "pol.desc.count.f.unknown_many": {"en": "{n} unknown", "es": "{n} desconocidas"},
    "pol.desc.vulnerabilities": {
        "en": "Vulnerabilities tracked: {n}",
        "es": "Vulnerabilidades vigiladas: {n}",
    },
    "cli.sp.search_order": {
        "en": "Search order (the first file found is used; * marks this one):",
        "es": "Orden de búsqueda (se usa el primer fichero encontrado; * marca este):",
    },
    "cli.sp.missing": {
        "en": "  (not found)",
        "es": "  (no existe)",
    },
    "cli.lp.header": {
        "en": "{profiles}, {editions} in all",
        "es": "{profiles}, {editions} en total",
    },
    "cli.lp.profiles_one": {
        "en": "1 compliance profile",
        "es": "1 perfil de conformidad",
    },
    "cli.lp.profiles_many": {
        "en": "{n} compliance profiles",
        "es": "{n} perfiles de conformidad",
    },
    "cli.lp.editions_one": {
        "en": "1 edition",
        "es": "1 edición",
    },
    "cli.lp.editions_many": {
        "en": "{n} editions",
        "es": "{n} ediciones",
    },
    "cli.lp.lbl_authority": {
        "en": "Authority",
        "es": "Autoridad",
    },
    "cli.lp.lbl_kind": {
        "en": "Kind",
        "es": "Tipo",
    },
    "cli.lp.lbl_edition": {
        "en": "Edition",
        "es": "Edición",
    },
    "cli.lp.lbl_reference": {
        "en": "Reference",
        "es": "Referencia",
    },
    "cli.lp.lbl_url": {
        "en": "URL",
        "es": "URL",
    },
    "cli.lp.lbl_editions": {
        "en": "Editions",
        "es": "Ediciones",
    },
    "cli.lp.lbl_minimum": {
        "en": "Minimum",
        "es": "Mínimo",
    },
    "cli.lp.lbl_summary": {
        "en": "Summary",
        "es": "Resumen",
    },
    "cli.lp.kind.algorithm-strength": {
        "en": "algorithms the document permits",
        "es": "algoritmos que permite el documento",
    },
    "cli.lp.kind.policy-conformance": {
        "en": "this tool's policy categories",
        "es": "categorías de la política de esta herramienta",
    },
    "cli.lp.in_force": {
        "en": "{selector} (in force)",
        "es": "{selector} (en vigor)",
    },
    "cli.lp.minimum_value": {
        "en": "{bits}-bit security strength",
        "es": "fuerza de seguridad de {bits} bits",
    },
    "cli.lp.footer": {
        "en": (
            "Evaluate one with --profile ID (or ID@EDITION, or all); make it a gate with "
            "--require-profile; --explain ID says what it checks and who says so."
        ),
        "es": (
            "Evalúa uno con --profile ID (o ID@EDICIÓN, o all); conviértelo en una condición con "
            "--require-profile; --explain ID cuenta qué comprueba y quién lo dice."
        ),
    },
    "cli.lv.header": {
        "en": "{count} (policy: {source})",
        "es": "{count} (política: {source})",
    },
    "cli.lv.known_one": {
        "en": "1 known vulnerability",
        "es": "1 vulnerabilidad conocida",
    },
    "cli.lv.known_many": {
        "en": "{n} known vulnerabilities",
        "es": "{n} vulnerabilidades conocidas",
    },
    "cli.lv.lbl_detected": {
        "en": "Detected by",
        "es": "Se detecta por",
    },
    "cli.lv.lbl_references": {
        "en": "References",
        "es": "Referencias",
    },
    # --list-plugins: what kind of plugin each one is
    "cli.pl.kind.vulnerability": {"en": "vulnerability", "es": "vulnerabilidad"},
    "cli.pl.kind.check": {"en": "check", "es": "comprobación"},
    "cli.pl.kind.fleet": {"en": "fleet check", "es": "comprobación de parque"},
    "cli.lv.footer": {
        "en": (
            "The policy's rules are read off every handshake; the active probes run only with "
            "--active, against servers you are authorised to test."
        ),
        "es": (
            "Las reglas de la política se leen de cada negociación; las sondas activas solo se "
            "lanzan con --active, contra servidores que tengas autorización para probar."
        ),
    },
    "cli.lv.not_covered": {
        "en": (
            "Not checked: padding oracles that only show in response timing, whether a "
            "compressed page also carries a secret (BREACH is reported on the compression and "
            "the reflection it measures), and advisories for software other than nginx, "
            "Apache httpd and OpenSSL."
        ),
        "es": (
            "No se comprueban: los oráculos de relleno que solo se ven en los tiempos de "
            "respuesta, si una página comprimida lleva además un secreto (BREACH se informa por "
            "la compresión y la reflexión que sí mide), ni los avisos de software distinto de "
            "nginx, Apache httpd y OpenSSL."
        ),
    },
    "cli.det.protocol": {
        "en": "the protocol versions offered",
        "es": "las versiones de protocolo ofrecidas",
    },
    "cli.det.cipher_tag": {
        "en": "the shape of the cipher suites offered",
        "es": "la forma de las suites ofrecidas",
    },
    "cli.det.version": {
        "en": "the software version the Server header names (not a measurement: a backported fix "
        "does not change it)",
        "es": "la versión de software que nombra la cabecera Server (no es una medida: un arreglo "
        "retroportado no la cambia)",
    },
    "cli.det.observed": {
        "en": "what the scan measured on the wire (the HTTP response's compression, a second "
        "request, two handshakes)",
        "es": "lo que el escaneo midió en la conexión (la compresión de la respuesta HTTP, una "
        "segunda petición, dos negociaciones)",
    },
    "cli.det.always": {
        "en": "always matches",
        "es": "coincide siempre",
    },
    "cli.det.active": {
        "en": "an active probe (needs --active)",
        "es": "una sonda activa (necesita --active)",
    },
    # -- the cryptographic inventory (reporting/inventory.py, PCI DSS 12.3.3) --
    "inv.title": {
        "en": "Cryptographic inventory: web servers (TLS)",
        "es": "Inventario criptográfico: servidores web (TLS)",
    },
    "inv.intro": {
        "en": (
            "Evidence for PCI DSS v4.0.1 requirement 12.3.3 (inventory of the cryptographic cipher "
            "suites and protocols in use, reviewed at least every 12 months)."
        ),
        "es": (
            "Evidencia para el requisito 12.3.3 de PCI DSS v4.0.1 (inventario de las suites de "
            "cifrado y los protocolos criptográficos en uso, revisado al menos cada 12 meses)."
        ),
    },
    "inv.col_field": {
        "en": "Field",
        "es": "Campo",
    },
    "inv.col_value": {
        "en": "Value",
        "es": "Valor",
    },
    "inv.scope": {
        "en": "Scope",
        "es": "Alcance",
    },
    "inv.scope_value": {
        "en": "TLS servers reachable from the scanning host",
        "es": "Servidores TLS alcanzables desde el equipo que escanea",
    },
    "inv.inventoried": {
        "en": "Servers inventoried",
        "es": "Servidores inventariados",
    },
    "inv.unreachable": {
        "en": "Servers unreachable",
        "es": "Servidores inaccesibles",
    },
    "inv.compiled": {
        "en": "Compiled",
        "es": "Elaborado",
    },
    "inv.method": {
        "en": "Method",
        "es": "Método",
    },
    "inv.method_value": {
        "en": "Automated TLS negotiation; no credentials required",
        "es": "Negociación TLS automatizada; sin credenciales",
    },
    "inv.tool": {
        "en": "Tool",
        "es": "Herramienta",
    },
    "inv.policy": {
        "en": "Policy",
        "es": "Política",
    },
    "inv.next_review": {
        "en": "Next review due",
        "es": "Próxima revisión",
    },
    "inv.next_review_value": {
        "en": "Within 12 months of the date above",
        "es": "Antes de 12 meses desde la fecha de arriba",
    },
    "inv.unknown": {
        "en": "unknown",
        "es": "desconocido",
    },
    "inv.exclusions": {
        "en": "Scope exclusions",
        "es": "Exclusiones del alcance",
    },
    "inv.exclusions_intro": {
        "en": (
            "These servers were in scope and could not be inventoried. Each one is a gap in this "
            "evidence and needs either a successful scan or a documented reason for being out of "
            "scope."
        ),
        "es": (
            "Estos servidores estaban en el alcance y no se pudieron inventariar. Cada uno es un "
            "hueco en esta evidencia y necesita un escaneo correcto o un motivo documentado para "
            "quedar fuera."
        ),
    },
    "inv.col_server": {
        "en": "Server",
        "es": "Servidor",
    },
    "inv.col_label": {
        "en": "Label",
        "es": "Etiqueta",
    },
    "inv.col_why": {
        "en": "Why it could not be inventoried",
        "es": "Por qué no se pudo inventariar",
    },
    "inv.systems": {
        "en": "Systems in scope",
        "es": "Sistemas en el alcance",
    },
    "inv.systems_intro": {
        "en": (
            "The servers this inventory covers and the implementation each one announces. The "
            "implementation decides which algorithms can be offered at all, and it is what has to "
            "be upgraded when one of them loses its standing."
        ),
        "es": (
            "Los servidores que cubre este inventario y la implementación que anuncia cada uno. La "
            "implementación decide qué algoritmos se pueden ofrecer siquiera, y es lo que hay que "
            "actualizar cuando uno pierde su vigencia."
        ),
    },
    "inv.col_implementation": {
        "en": "Implementation",
        "es": "Implementación",
    },
    "inv.col_grade": {
        "en": "Grade",
        "es": "Nota",
    },
    "inv.col_pq": {
        "en": "Post-quantum",
        "es": "Poscuántico",
    },
    "inv.col_expires": {
        "en": "Certificate expires",
        "es": "Caduca el certificado",
    },
    "inv.yes": {
        "en": "yes",
        "es": "sí",
    },
    "inv.no": {
        "en": "no",
        "es": "no",
    },
    "inv.in_use": {
        "en": "Cipher suites and protocols in use",
        "es": "Suites de cifrado y protocolos en uso",
    },
    "inv.in_use_intro": {
        "en": (
            "Every algorithm each server offers, its purpose, and its standing under the policy "
            "above. An algorithm appears once, with the servers that offer it."
        ),
        "es": (
            "Cada algoritmo que ofrece cada servidor, para qué sirve y su situación según la "
            "política de arriba. Un algoritmo aparece una vez, con los servidores que lo ofrecen."
        ),
    },
    "inv.nothing": {
        "en": "No server could be inventoried; there is nothing to report.",
        "es": "No se pudo inventariar ningún servidor; no hay nada que informar.",
    },
    "inv.class.protocol": {
        "en": "Protocol versions",
        "es": "Versiones de protocolo",
    },
    "inv.class.cipher": {
        "en": "Cipher suites",
        "es": "Suites de cifrado",
    },
    "inv.class.group": {
        "en": "Key-exchange groups",
        "es": "Grupos de intercambio de claves",
    },
    "inv.class.signature": {
        "en": "Signature schemes",
        "es": "Esquemas de firma",
    },
    "inv.class.certificate": {
        "en": "Certificate keys",
        "es": "Claves de certificado",
    },
    "inv.purpose.protocol": {
        "en": "Transport: the TLS and SSL versions a client can negotiate.",
        "es": "Transporte: las versiones de TLS y SSL que puede negociar un cliente.",
    },
    "inv.purpose.cipher": {
        "en": "Confidentiality and integrity: encrypts and authenticates the session traffic.",
        "es": "Confidencialidad e integridad: cifra y autentica el tráfico de la sesión.",
    },
    "inv.purpose.group": {
        "en": "Key establishment: agrees the session keys.",
        "es": "Establecimiento de claves: acuerda las claves de la sesión.",
    },
    "inv.purpose.signature": {
        "en": "Server authentication: the signatures the server makes in the handshake.",
        "es": "Autenticación del servidor: las firmas que hace el servidor en la negociación.",
    },
    "inv.purpose.certificate": {
        "en": "Server identity: the certificate key and the signature on it.",
        "es": "Identidad del servidor: la clave del certificado y la firma que lo respalda.",
    },
    "inv.col_algorithm": {
        "en": "Algorithm",
        "es": "Algoritmo",
    },
    "inv.col_standing": {
        "en": "Standing",
        "es": "Situación",
    },
    "inv.col_where": {
        "en": "Where used",
        "es": "Dónde se usa",
    },
    "inv.col_class": {
        "en": "Class",
        "es": "Clase",
    },
    "inv.col_reason": {
        "en": "Reason",
        "es": "Motivo",
    },
    "inv.standing.recommended": {
        "en": "Approved",
        "es": "Aprobado",
    },
    "inv.standing.acceptable": {
        "en": "Permitted, migration recommended",
        "es": "Permitido, se recomienda migrar",
    },
    "inv.standing.weak": {
        "en": "Deprecated, replace",
        "es": "Obsoleto, sustituir",
    },
    "inv.standing.insecure": {
        "en": "Prohibited, remove",
        "es": "Prohibido, retirar",
    },
    "inv.standing.informational": {
        "en": "No security claim",
        "es": "Sin valor de seguridad",
    },
    "inv.standing.unknown": {
        "en": "Not in the policy, review by hand",
        "es": "No está en la política, revisar a mano",
    },
    "inv.where_all_one": {
        "en": "the only server",
        "es": "el único servidor",
    },
    "inv.where_all_many": {
        "en": "all {n} servers",
        "es": "los {n} servidores",
    },
    "inv.action": {
        "en": "Algorithms requiring action",
        "es": "Algoritmos que requieren acción",
    },
    "inv.action_none": {
        "en": "No algorithm in use is deprecated or prohibited under this policy.",
        "es": "Ningún algoritmo en uso está obsoleto ni prohibido según esta política.",
    },
    "inv.pq": {
        "en": "Post-quantum readiness",
        "es": "Preparación poscuántica",
    },
    "inv.pq_intro": {
        "en": (
            "Store-now-decrypt-later means traffic recorded today can be read once a "
            "cryptographically relevant quantum computer exists. A server is counted as ready when "
            "it offers a hybrid post-quantum key exchange, so the session key survives even if the "
            "classical half is broken retrospectively."
        ),
        "es": (
            "«Guardar ahora, descifrar después»: el tráfico grabado hoy se podrá leer cuando exista"
            " un ordenador cuántico criptográficamente relevante. Un servidor cuenta como preparado"
            " cuando ofrece un intercambio de claves híbrido poscuántico, de modo que la clave de "
            "sesión sobrevive aunque la mitad clásica se rompa más adelante."
        ),
    },
    "inv.pq_ready": {
        "en": "Ready: {n} of {total}",
        "es": "Preparados: {n} de {total}",
    },
    "inv.pq_not_ready": {
        "en": "Not ready: {n} of {total}",
        "es": "No preparados: {n} de {total}",
    },
    "inv.pq_list": {
        "en": "Ready: {servers}",
        "es": "Preparados: {servers}",
    },
    "inv.strategy": {
        "en": "Response strategy",
        "es": "Estrategia de respuesta",
    },
    "inv.strategy_intro": {
        "en": "The documented plan for responding to changes in the standing of an algorithm.",
        "es": "El plan documentado para responder a los cambios en la situación de un algoritmo.",
    },
    "inv.strategy_1": {
        "en": (
            "The algorithm standings live in a single policy file, versioned with this tool. "
            "Changing an algorithm's standing is a change to that file, reviewed like any other "
            "change."
        ),
        "es": (
            "La situación de cada algoritmo vive en un único fichero de política, versionado con "
            "esta herramienta. Cambiarla es un cambio en ese fichero, revisado como cualquier otro."
        ),
    },
    "inv.strategy_2": {
        "en": (
            "Scans run automatically and fail the pipeline when a server offers something the "
            "policy prohibits, so a regression is caught when it is introduced rather than at the "
            "next annual review."
        ),
        "es": (
            "Los escaneos corren solos y hacen fallar el pipeline cuando un servidor ofrece algo "
            "que la política prohíbe, así que una regresión se detecta al introducirse y no en la "
            "siguiente revisión anual."
        ),
    },
    "inv.strategy_3": {
        "en": (
            "Reports are compared against the previous scan, so an algorithm appearing or "
            "disappearing after a package upgrade is visible without reading the whole report."
        ),
        "es": (
            "Los informes se comparan con el escaneo anterior, así que un algoritmo que aparece o "
            "desaparece tras actualizar un paquete se ve sin leer el informe entero."
        ),
    },
    "inv.strategy_4": {
        "en": (
            "Hybrid post-quantum key exchange is deployed where the software supports it; the "
            "servers that are not ready are listed above."
        ),
        "es": (
            "El intercambio de claves híbrido poscuántico se despliega donde el software lo admite;"
            " los servidores que no están preparados se listan arriba."
        ),
    },
    "inv.outstanding": {
        "en": "Outstanding actions from this scan",
        "es": "Acciones pendientes de este escaneo",
    },
    "inv.col_action": {
        "en": "Action",
        "es": "Acción",
    },
    "inv.col_servers": {
        "en": "Servers",
        "es": "Servidores",
    },
    "inv.conformance": {
        "en": "Conformance by standard",
        "es": "Conformidad por normativa",
    },
    "inv.col_profile": {
        "en": "Profile",
        "es": "Perfil",
    },
    "inv.col_authority": {
        "en": "Authority",
        "es": "Autoridad",
    },
    "inv.col_conform": {"en": "pass", "es": "cumple"},
    "inv.col_fail": {"en": "fail", "es": "incumple"},
    "inv.col_not_assessed": {"en": "not assessed", "es": "sin evaluar"},
    "inv.not_met_by": {"en": "**{name}**, fail:", "es": "**{name}**, incumple:"},
    "inv.footer": {
        "en": (
            "Generated by {tool} {version}. This inventory records what the servers offer, which is"
            " what a client can negotiate. It is not a statement about what any particular session "
            "used."
        ),
        "es": (
            "Generado por {tool} {version}. Este inventario recoge lo que ofrecen los servidores, "
            "que es lo que puede negociar un cliente. No dice nada de lo que usó una sesión "
            "concreta."
        ),
    },
    # -- report: code-generated findings (title/desc/remediation) ------------
    # The finding id and Severity stay English (structural); only this prose is
    # translated, and it is built at scan time so every renderer -- machine ones
    # included -- carries it. Placeholders must match across languages.
    #
    # Certificate findings (assessment.py)
    "find.cert_expired.title": {
        "en": "Certificate has expired",
        "es": "El certificado ha caducado",
    },
    "find.cert_expired.desc": {
        "en": "The leaf certificate's validity period has ended.",
        "es": "El periodo de validez del certificado de entidad final ha terminado.",
    },
    "find.cert_not_yet_valid.title": {
        "en": "Certificate is not yet valid",
        "es": "El certificado aún no es válido",
    },
    "find.cert_not_yet_valid.desc": {
        "en": "The leaf certificate's validity period has not started.",
        "es": "El periodo de validez del certificado de entidad final aún no ha comenzado.",
    },
    "find.cert_hostname_mismatch.title": {
        "en": "Certificate name does not match the host",
        "es": "El nombre del certificado no coincide con el host",
    },
    "find.cert_hostname_mismatch.desc": {
        "en": "None of the certificate's names cover {host}.",
        "es": "Ninguno de los nombres del certificado cubre {host}.",
    },
    "find.cert_chain_expired.title": {
        "en": "A chain certificate is outside its validity",
        "es": "Un certificado de la cadena está fuera de su validez",
    },
    "find.cert_chain_expired.desc": {
        "en": (
            "The chain reaches a trusted root, but an intermediate certificate in the path "
            "is expired or not yet valid, so path validation fails."
        ),
        "es": (
            "La cadena llega a una raíz de confianza, pero un certificado intermedio de la ruta "
            "está caducado o aún no es válido, de modo que la validación de la ruta falla."
        ),
    },
    "find.cert_eku_no_server_auth.title": {
        "en": "Certificate is not issued for TLS server authentication",
        "es": "El certificado no está emitido para autenticación de servidor TLS",
    },
    "find.cert_eku_no_server_auth.desc": {
        "en": (
            "The certificate's ExtendedKeyUsage names other purposes and omits serverAuth, "
            "so browsers reject it for a TLS server."
        ),
        "es": (
            "El ExtendedKeyUsage del certificado nombra otros propósitos y omite serverAuth, "
            "así que los navegadores lo rechazan para un servidor TLS."
        ),
    },
    "find.cert_no_san.title": {
        "en": "Certificate has no Subject Alternative Name",
        "es": "El certificado no tiene Subject Alternative Name",
    },
    "find.cert_no_san.desc": {
        "en": (
            "The certificate carries no SAN, only a subject Common Name; modern browsers "
            "require a SAN and reject a certificate without one."
        ),
        "es": (
            "El certificado no lleva SAN, solo un Common Name en el sujeto; los navegadores "
            "modernos exigen un SAN y rechazan un certificado que no lo tenga."
        ),
    },
    "find.cert_validity_too_long.title": {
        "en": "Certificate validity period is too long",
        "es": "El periodo de validez del certificado es demasiado largo",
    },
    "find.cert_validity_too_long.desc": {
        "en": (
            "The certificate is valid for {days} days; on the day it was issued the CA/Browser "
            "Forum allowed at most {max_days} for a TLS certificate (398 since 2020, 200 since "
            "15 March 2026, 100 from 15 March 2027), and browsers reject longer ones."
        ),
        "es": (
            "El certificado es válido durante {days} días; el día en que se emitió el CA/Browser "
            "Forum permitía como máximo {max_days} para un certificado TLS (398 desde 2020, 200 "
            "desde el 15 de marzo de 2026, 100 a partir del 15 de marzo de 2027), y los "
            "navegadores rechazan los más largos."
        ),
    },
    "find.cert_untrusted.title": {
        "en": "Certificate does not chain to a trusted root",
        "es": "El certificado no encadena con una raíz de confianza",
    },
    "find.cert_untrusted.desc": {
        "en": (
            "The presented chain does not build to any certificate in the trust store, so a "
            "browser would refuse this server's identity."
        ),
        "es": (
            "La cadena presentada no construye hasta ningún certificado del almacén de confianza, "
            "así que un navegador rechazaría la identidad de este servidor."
        ),
    },
    "find.cert_revoked.title": {
        "en": "Certificate has been revoked",
        "es": "El certificado ha sido revocado",
    },
    "find.cert_revoked.desc": {
        "en": (
            "An OCSP responder or CRL reports this certificate as revoked, so no client "
            "should trust it -- whatever the strength of its key and cipher suites."
        ),
        "es": (
            "Un respondedor OCSP o una CRL informan de que este certificado está revocado, "
            "así que ningún cliente debería confiar en él, por muy fuertes que sean su clave "
            "y sus cifrados."
        ),
    },
    "find.ocsp_staple_invalid.title": {
        "en": "Stapled OCSP response is not trustworthy",
        "es": "La respuesta OCSP grapada no es de fiar",
    },
    "find.ocsp_staple_invalid.desc": {
        "en": (
            "The server stapled an OCSP response, but it is not authentic or is stale, so a "
            "client that relies on stapling cannot confirm the certificate's status."
        ),
        "es": (
            "El servidor grapó una respuesta OCSP, pero no es auténtica o está caducada, así que "
            "un cliente que confíe en el grapado no puede confirmar el estado del certificado."
        ),
    },
    "find.cert_chain_incomplete.title": {
        "en": "Server sent an incomplete certificate chain",
        "es": "El servidor envió una cadena de certificados incompleta",
    },
    "find.cert_chain_incomplete.desc": {
        "en": (
            "The server did not send an intermediate CA certificate; it was retrievable from "
            "the AIA caIssuers URL, but clients that do not perform that fetch (many, including "
            "some TLS libraries) will fail to build a trusted path."
        ),
        "es": (
            "El servidor no envió un certificado de CA intermedia; se pudo obtener de la URL "
            "caIssuers de AIA, pero los clientes que no hacen esa descarga (muchos, incluidas "
            "algunas bibliotecas TLS) no lograrán construir una ruta de confianza."
        ),
    },
    "find.cert_chain_contains_anchor.title": {
        "en": "Chain includes the root CA",
        "es": "La cadena incluye la CA raíz",
    },
    "find.cert_chain_contains_anchor.desc": {
        "en": (
            "The server sends the self-signed root certificate; clients already hold their "
            "trust anchors and ignore it, so it only wastes handshake bytes."
        ),
        "es": (
            "El servidor envía el certificado raíz autofirmado; los clientes ya tienen sus "
            "anclas de confianza y lo ignoran, así que solo malgasta bytes de la negociación."
        ),
    },
    "find.scan_incomplete.title": {
        "en": "Scan incomplete: part of the server could not be measured",
        "es": "Escaneo incompleto: parte del servidor no se pudo medir",
    },
    "find.scan_incomplete.desc": {
        "en": (
            "Some probes kept failing on the network (connection resets, timeouts, a server "
            "that stopped answering: a rate limit, a ban, a firewall) or ran out of time, "
            "even after retrying. What they would have seen is unknown, not absent: a "
            "version, suite or setting listed here may well be offered. The grade only "
            "covers what was measured, so the verdict cannot be better than unknown."
        ),
        "es": (
            "Algunas sondas siguieron fallando por la red (conexiones cortadas, tiempos "
            "agotados, un servidor que dejó de contestar: un límite de conexiones, un "
            "bloqueo, un cortafuegos) o se quedaron sin tiempo, incluso tras reintentarlas. "
            "Lo que habrían visto es desconocido, no ausente: una versión, suite o ajuste "
            "de esta lista bien puede estar ofrecido. La nota solo cubre lo medido, así que "
            "el veredicto no puede ser mejor que desconocido."
        ),
    },
    "find.scan_incomplete.rem": {
        "en": (
            "Scan again from an address the server does not limit (allow it in the rate "
            "limit, fail2ban or WAF), with a longer --timeout or fewer targets at once, "
            "until nothing is listed here."
        ),
        "es": (
            "Vuelve a escanear desde una dirección que el servidor no limite (permítela en "
            "el límite de conexiones, fail2ban o el WAF), con un tiempo de espera mayor o menos "
            "objetivos a la vez, hasta que esta lista quede vacía."
        ),
    },
    "unmeasured.protocol": {
        "en": "whether {version} is offered",
        "es": "si se ofrece {version}",
    },
    "unmeasured.ciphers": {
        "en": "the rest of the {version} cipher suites",
        "es": "el resto de suites de {version}",
    },
    "unmeasured.sslv2": {
        "en": "whether SSL 2.0 is offered",
        "es": "si se ofrece SSL 2.0",
    },
    "unmeasured.certificate.rsa_exponent": {
        "en": "the RSA public exponent (the saved report predates it)",
        "es": "el exponente público RSA (el informe guardado es anterior)",
    },
    "unmeasured.certificate": {
        "en": "the certificate",
        "es": "el certificado",
    },
    "unmeasured.alternate_certificate": {
        "en": "a second certificate of the other key type",
        "es": "un segundo certificado del otro tipo de clave",
    },
    "unmeasured.dane": {
        "en": "the DANE records",
        "es": "los registros DANE",
    },
    "unmeasured.http": {
        "en": "the HTTP layer (security headers, HSTS)",
        "es": "la capa HTTP (cabeceras de seguridad, HSTS)",
    },
    "unmeasured.websocket": {
        "en": "WebSocket",
        "es": "WebSocket",
    },
    "unmeasured.sse": {
        "en": "server-sent events",
        "es": "los eventos del servidor (SSE)",
    },
    "unmeasured.http2": {
        "en": "HTTP/2",
        "es": "HTTP/2",
    },
    "unmeasured.mtls": {
        "en": "client-certificate authentication",
        "es": "la autenticación con certificado de cliente",
    },
    "unmeasured.grpc": {
        "en": "gRPC",
        "es": "gRPC",
    },
    "unmeasured.http3": {
        "en": "HTTP/3",
        "es": "HTTP/3",
    },
    "unmeasured.compression": {
        "en": "TLS compression (CRIME)",
        "es": "la compresión TLS (CRIME)",
    },
    "unmeasured.groups": {
        "en": "the key-exchange groups",
        "es": "los grupos de intercambio de claves",
    },
    "unmeasured.signatures": {
        "en": "the signature algorithms",
        "es": "los algoritmos de firma",
    },
    "unmeasured.groups.tls1_2": {
        "en": "the elliptic curves accepted below TLS 1.3",
        "es": "las curvas elípticas aceptadas por debajo de TLS 1.3",
    },
    "unmeasured.signatures.tls1_2": {
        "en": "the signature algorithm of the TLS 1.2 key exchange",
        "es": "el algoritmo de firma del intercambio de claves de TLS 1.2",
    },
    "unmeasured.aia": {
        "en": "the completion of the chain from its AIA URL",
        "es": "la compleción de la cadena desde su URL AIA",
    },
    "unmeasured.negotiation": {
        "en": "what the server negotiates (it refused every hello this scanner offers)",
        "es": "qué negocia el servidor (rechazó todos los saludos que ofrece este escáner)",
    },
    "unmeasured.trust": {
        "en": "whether the chain reaches a trusted root (the trust store has no usable root)",
        "es": "si la cadena llega a una raíz de confianza (el almacén no tiene ninguna raíz "
              "utilizable)",
    },
    "unmeasured.caa": {
        "en": "the CAA records",
        "es": "los registros CAA",
    },
    "unmeasured.https_record": {
        "en": "the HTTPS/SVCB record",
        "es": "el registro HTTPS/SVCB",
    },
    "unmeasured.revocation": {
        "en": "the revocation of the certificate (OCSP, CRL)",
        "es": "la revocación del certificado (OCSP, CRL)",
    },
    "unmeasured.active.heartbleed": {
        "en": "the active Heartbleed probe",
        "es": "la sonda activa de Heartbleed",
    },
    "unmeasured.active.ccs_injection": {
        "en": "the active CCS injection probe",
        "es": "la sonda activa de inyección de CCS",
    },
    "unmeasured.active.robot": {
        "en": "the active ROBOT probe",
        "es": "la sonda activa de ROBOT",
    },
    "unmeasured.active.renegotiation": {
        "en": "the active client-renegotiation probe",
        "es": "la sonda activa de renegociación iniciada por el cliente",
    },
    "unmeasured.feature.session_resumption": {
        "en": "session resumption",
        "es": "la reanudación de sesión",
    },
    "unmeasured.feature.ocsp_stapling": {
        "en": "OCSP stapling",
        "es": "la grapa OCSP",
    },
    "unmeasured.feature.early_data": {
        "en": "0-RTT early data",
        "es": "los datos tempranos 0-RTT",
    },
    "unmeasured.feature.secure_renegotiation": {
        "en": "secure renegotiation",
        "es": "la renegociación segura",
    },
    "unmeasured.feature.extended_master_secret": {
        "en": "the extended master secret",
        "es": "el secreto maestro extendido",
    },
    "unmeasured.feature.encrypt_then_mac": {
        "en": "Encrypt-then-MAC",
        "es": "Encrypt-then-MAC",
    },
    "unmeasured.feature.fallback_scsv": {
        "en": "downgrade protection (TLS_FALLBACK_SCSV)",
        "es": "la protección contra degradación (TLS_FALLBACK_SCSV)",
    },
    "unmeasured.feature.downgrade_sentinel": {
        "en": "the TLS 1.3 downgrade sentinel",
        "es": "el centinela de degradación de TLS 1.3",
    },
    "unmeasured.feature.enforces_cipher_preference": {
        "en": "the server's cipher preference",
        "es": "la preferencia de suites del servidor",
    },
    "unmeasured.feature.dh_prime_bits": {
        "en": "the DH parameters",
        "es": "los parámetros DH",
    },
    "unmeasured.feature.dhe_key_reused": {
        "en": "the reuse of the DHE key across connections",
        "es": "la reutilización de la clave DHE entre conexiones",
    },
    "unmeasured.feature.grease_tolerant": {
        "en": "GREASE tolerance",
        "es": "la tolerancia a GREASE",
    },
    "find.cert_unparseable.title": {
        "en": "The presented certificate cannot be read",
        "es": "El certificado presentado no se puede leer",
    },
    "find.cert_unparseable.desc": {
        "en": (
            "The server presented a certificate chain that cannot be parsed: malformed, "
            "larger than any real certificate or longer than any real chain. No client can "
            "validate it, so it counts as an invalid certificate."
        ),
        "es": (
            "El servidor presentó una cadena de certificados que no se puede analizar: mal "
            "formada, más grande que cualquier certificado real o más larga que cualquier "
            "cadena real. Ningún cliente puede validarla, así que cuenta como un certificado "
            "inválido."
        ),
    },
    "find.cert_unparseable.rem": {
        "en": (
            "Serve a well-formed certificate issued by a trusted CA, with its intermediates "
            "and nothing else."
        ),
        "es": (
            "Sirve un certificado bien formado emitido por una CA de confianza, con sus "
            "intermedios y nada más."
        ),
    },
    "find.cert_self_signed.title": {
        "en": "Certificate is self-signed",
        "es": "El certificado es autofirmado",
    },
    "find.cert_self_signed.desc": {
        "en": "The certificate is its own issuer, so no authority vouches for it.",
        "es": "El certificado es su propio emisor, así que ninguna autoridad responde por él.",
    },
    "find.cert_bad_signature.title": {
        "en": "Certificate chain signature does not verify",
        "es": "La firma de la cadena de certificados no verifica",
    },
    "find.cert_bad_signature.desc": {
        "en": (
            "A presented certificate is not validly signed by the next in the chain, so the "
            "chain was tampered with or mis-assembled."
        ),
        "es": (
            "Un certificado presentado no está válidamente firmado por el siguiente de la cadena, "
            "así que la cadena se manipuló o se ensambló mal."
        ),
    },
    "find.cert_rsa_exponent.title": {
        "en": "An RSA key of the chain has an invalid public exponent",
        "es": "Una clave RSA de la cadena tiene un exponente público inválido",
    },
    "find.cert_rsa_exponent.desc": {
        "en": (
            "The RSA public exponent is below 3, even or beyond 2^256 (FIPS 186-5 A.1.1, CA/B "
            "Forum BR 6.1.6). With e = 1 the signature of a message is the message itself: "
            "anyone can forge what this key signs and pass for the server."
        ),
        "es": (
            "El exponente público RSA es menor que 3, par o mayor que 2^256 (FIPS 186-5 A.1.1, "
            "BR 6.1.6 del CA/B Forum). Con e = 1 la firma de un mensaje es el propio mensaje: "
            "cualquiera puede falsificar lo que firma esta clave y hacerse pasar por el servidor."
        ),
    },
    "find.cert_rsa_small_exponent.title": {
        "en": "An RSA key of the chain has a small public exponent",
        "es": "Una clave RSA de la cadena tiene un exponente público pequeño",
    },
    "find.cert_rsa_small_exponent.desc": {
        "en": (
            "The RSA public exponent is between 3 and 2^16; FIPS 186-5 A.1.1 asks for one "
            "above 2^16 (65537 is the usual choice). Small exponents have broken weak padding "
            "implementations before."
        ),
        "es": (
            "El exponente público RSA está entre 3 y 2^16; FIPS 186-5 A.1.1 pide uno mayor que "
            "2^16 (lo habitual es 65537). Los exponentes pequeños ya han roto implementaciones "
            "de relleno débiles."
        ),
    },
    "find.cert_roca.title": {
        "en": "Certificate key is ROCA-vulnerable",
        "es": "La clave del certificado es vulnerable a ROCA",
    },
    "find.cert_roca.desc": {
        "en": (
            "The RSA key bears the ROCA fingerprint (CVE-2017-15361, the Infineon RSALib "
            "flaw), so its private key can be recovered by factoring -- the certificate is "
            "effectively compromised."
        ),
        "es": (
            "La clave RSA lleva la huella de ROCA (CVE-2017-15361, el fallo de la RSALib de "
            "Infineon), así que su clave privada se puede recuperar factorizando: el certificado "
            "está comprometido a efectos prácticos."
        ),
    },
    "find.cert_weak_key.title": {
        "en": "Certificate uses a weak key",
        "es": "El certificado usa una clave débil",
    },
    "find.cert_weak_key.desc": {
        "en": "The {key_type} key is below current strength requirements.",
        "es": "La clave {key_type} está por debajo de los requisitos de fuerza actuales.",
    },
    "find.cert_weak_signature.title": {
        "en": "Certificate uses a weak signature",
        "es": "El certificado usa una firma débil",
    },
    "find.cert_weak_signature.desc": {
        "en": "The certificate is signed with {algorithm}.",
        "es": "El certificado está firmado con {algorithm}.",
    },
    "find.cert_chain_weak_signature.title": {
        "en": "A chain certificate uses a weak signature",
        "es": "Un certificado de la cadena usa una firma débil",
    },
    "find.cert_chain_weak_signature.desc": {
        "en": (
            "An intermediate CA in the chain is signed with a weak algorithm (MD5/SHA-1), which "
            "browsers reject -- the whole path is only as strong as its weakest signature."
        ),
        "es": (
            "Una CA intermedia de la cadena está firmada con un algoritmo débil (MD5/SHA-1), que "
            "los navegadores rechazan: la ruta entera es tan fuerte como su firma más débil."
        ),
    },
    "find.cert_leaf_is_ca.title": {
        "en": "Leaf certificate is marked as a CA",
        "es": "El certificado de entidad final está marcado como CA",
    },
    "find.cert_leaf_is_ca.desc": {
        "en": (
            "The end-entity certificate has BasicConstraints CA:TRUE, so it is a CA certificate "
            "being served as a leaf -- a misconfiguration browsers may reject."
        ),
        "es": (
            "El certificado de entidad final tiene BasicConstraints CA:TRUE, así que es un "
            "certificado de CA servido como hoja: una mala configuración que los navegadores "
            "pueden rechazar."
        ),
    },
    "find.cert_alternate_invalid.title": {
        "en": "A second (alternate) certificate is invalid",
        "es": "Un segundo certificado (alternativo) no es válido",
    },
    "find.cert_alternate_invalid.desc": {
        "en": (
            "The server also serves a {key_type} certificate that a browser would reject "
            "({reasons}); a client that negotiates that key type gets an insecure connection "
            "even though the default certificate is valid."
        ),
        "es": (
            "El servidor sirve también un certificado {key_type} que un navegador rechazaría "
            "({reasons}); un cliente que negocie ese tipo de clave obtiene una conexión insegura "
            "aunque el certificado por defecto sea válido."
        ),
    },
    "find.cert_alternate_notice.title": {
        "en": "A second (alternate) certificate has notices",
        "es": "Un segundo certificado (alternativo) tiene avisos",
    },
    "find.cert_alternate_notice.desc": {
        "en": (
            "The server also serves a {key_type} certificate, to the clients that negotiate "
            "that key type, with these notices: {reasons}."
        ),
        "es": (
            "El servidor sirve también un certificado {key_type}, a los clientes que negocian "
            "ese tipo de clave, con estos avisos: {reasons}."
        ),
    },
    "find.cert_alternate_weak.title": {
        "en": "A second (alternate) certificate is weak",
        "es": "Un segundo certificado (alternativo) es débil",
    },
    "find.cert_alternate_weak.desc": {
        "en": (
            "The server also serves a {key_type} certificate with weaknesses ({reasons}); a "
            "client that negotiates that key type gets the weaker certificate."
        ),
        "es": (
            "El servidor sirve también un certificado {key_type} con debilidades ({reasons}); un "
            "cliente que negocie ese tipo de clave obtiene el certificado más débil."
        ),
    },
    # Certificate remediations: what to do, one per finding (none is a server
    # directive -- the suggested configuration block says so).
    "find.cert_expired.rem": {
        "en": (
            "Renew the certificate now and install the new chain; then automate renewal "
            "(ACME) so it cannot lapse again."
        ),
        "es": (
            "Renueva el certificado ya e instala la nueva cadena; después automatiza la "
            "renovación (ACME) para que no vuelva a caducar."
        ),
    },
    "find.cert_not_yet_valid.rem": {
        "en": (
            "Check the server clock; if it is right, keep the previous certificate installed "
            "until this one's notBefore date, or reissue it with a validity starting now."
        ),
        "es": (
            "Comprueba el reloj del servidor; si está bien, mantén instalado el certificado "
            "anterior hasta la fecha notBefore de este, o reemítelo con validez desde ahora."
        ),
    },
    "find.cert_hostname_mismatch.rem": {
        "en": (
            "Reissue the certificate with the host name (and every alias clients use) in its "
            "Subject Alternative Name, or serve the right certificate for this name via SNI."
        ),
        "es": (
            "Reemite el certificado con el nombre del host (y todos los alias que usan los "
            "clientes) en su Subject Alternative Name, o sirve el certificado correcto para "
            "este nombre mediante SNI."
        ),
    },
    "find.cert_chain_expired.rem": {
        "en": (
            "Replace the expired intermediate with the CA's current one in the chain file "
            "the server sends (the CA publishes it); the leaf itself needs no change."
        ),
        "es": (
            "Sustituye la intermedia caducada por la vigente de la CA en el fichero de cadena "
            "que envía el servidor (la CA la publica); la hoja no necesita cambios."
        ),
    },
    "find.cert_eku_no_server_auth.rem": {
        "en": (
            "Reissue the certificate with the serverAuth extended key usage (a TLS server "
            "profile at the CA); a client or code-signing certificate cannot serve HTTPS."
        ),
        "es": (
            "Reemite el certificado con el uso extendido serverAuth (un perfil de servidor "
            "TLS en la CA); un certificado de cliente o de firma de código no puede servir "
            "HTTPS."
        ),
    },
    "find.cert_no_san.rem": {
        "en": (
            "Reissue the certificate with a Subject Alternative Name listing every host name "
            "it serves; the Common Name alone is ignored by modern browsers."
        ),
        "es": (
            "Reemite el certificado con un Subject Alternative Name que liste todos los "
            "nombres de host que sirve; los navegadores modernos ignoran el Common Name a "
            "secas."
        ),
    },
    "find.cert_validity_too_long.rem": {
        "en": (
            "Reissue it within today's maximum (200 days, 100 from 15 March 2027); 90 days "
            "with automated ACME renewal is the usual choice."
        ),
        "es": (
            "Reemítelo dentro del máximo actual (200 días, 100 a partir del 15 de marzo de "
            "2027); 90 días con renovación ACME automatizada es lo habitual."
        ),
    },
    "find.cert_untrusted.rem": {
        "en": (
            "Send the full chain of intermediates the CA provided, in order, after the leaf; "
            "if the certificate comes from a private or unknown CA, replace it with one from "
            "a publicly trusted CA."
        ),
        "es": (
            "Envía la cadena completa de intermedias que dio la CA, en orden, tras la hoja; "
            "si el certificado es de una CA privada o desconocida, sustitúyelo por uno de una "
            "CA de confianza pública."
        ),
    },
    "find.cert_revoked.rem": {
        "en": (
            "Replace the certificate immediately with a newly issued one on a new key pair; "
            "a revoked certificate is rejected whatever else is configured."
        ),
        "es": (
            "Sustituye el certificado de inmediato por uno recién emitido sobre un par de "
            "claves nuevo; un certificado revocado se rechaza se configure lo que se "
            "configure."
        ),
    },
    "find.ocsp_staple_invalid.rem": {
        "en": (
            "Fix the stapling cache: let the server fetch a fresh response from the OCSP "
            "responder (ssl_stapling_verify on with a reachable responder and a trusted "
            "chain file), then check the stapled response is current."
        ),
        "es": (
            "Arregla la caché de grapado: deja que el servidor obtenga una respuesta fresca "
            "del respondedor OCSP (ssl_stapling_verify on con el respondedor accesible y un "
            "fichero de cadena de confianza) y comprueba después que la respuesta grapada "
            "esté vigente."
        ),
    },
    "find.cert_chain_incomplete.rem": {
        "en": (
            "Append the missing intermediate certificates to the chain file the server sends "
            "(after the leaf, in order); the CA provides them with the certificate."
        ),
        "es": (
            "Añade el o los certificados intermedios al fichero de cadena que envía el "
            "servidor (tras la hoja, en orden); la CA los entrega con el certificado."
        ),
    },
    "find.cert_chain_contains_anchor.rem": {
        "en": (
            "Remove the root certificate from the chain file: send the leaf and the "
            "intermediates only."
        ),
        "es": (
            "Quita el certificado raíz del fichero de cadena: envía solo la hoja y las "
            "intermedias."
        ),
    },
    "find.cert_self_signed.rem": {
        "en": (
            "Replace it with a certificate issued by a publicly trusted CA (ACME issues one "
            "for free); keep a self-signed certificate only for a closed test environment "
            "whose clients pin it."
        ),
        "es": (
            "Sustitúyelo por un certificado emitido por una CA de confianza pública (ACME "
            "emite uno gratis); deja un certificado autofirmado solo para un entorno de "
            "pruebas cerrado cuyos clientes lo fijen."
        ),
    },
    "find.cert_bad_signature.rem": {
        "en": (
            "Rebuild the chain file from the certificates the CA actually issued (leaf, then "
            "its intermediates, in order); a mismatched or edited chain never verifies."
        ),
        "es": (
            "Reconstruye el fichero de cadena con los certificados que la CA emitió de verdad "
            "(hoja y luego sus intermedias, en orden); una cadena mezclada o editada nunca "
            "verifica."
        ),
    },
    "find.cert_rsa_exponent.rem": {
        "en": (
            "Generate a new RSA key with e = 65537 (any current OpenSSL does), reissue the "
            "certificate on it and revoke the current one."
        ),
        "es": (
            "Genera una clave RSA nueva con e = 65537 (cualquier OpenSSL actual lo hace), "
            "reemite el certificado sobre ella y revoca el actual."
        ),
    },
    "find.cert_rsa_small_exponent.rem": {
        "en": "Reissue the certificate on a new RSA key with e = 65537.",
        "es": "Reemite el certificado sobre una clave RSA nueva con e = 65537.",
    },
    "find.cert_roca.rem": {
        "en": (
            "Generate a new key pair with software (OpenSSL) or a patched device, reissue the "
            "certificate on it and revoke the current one: the private key is recoverable."
        ),
        "es": (
            "Genera un par de claves nuevo con software (OpenSSL) o un dispositivo "
            "parcheado, reemite el certificado sobre él y revoca el actual: la clave privada "
            "es recuperable."
        ),
    },
    "find.cert_weak_key.rem": {
        "en": (
            "Generate a new key of at least RSA 2048 bits (or an EC P-256 key) and reissue "
            "the certificate on it."
        ),
        "es": (
            "Genera una clave nueva de al menos RSA 2048 bits (o una clave EC P-256) y "
            "reemite el certificado sobre ella."
        ),
    },
    "find.cert_weak_signature.rem": {
        "en": (
            "Reissue the certificate signed with SHA-256 or stronger; every public CA does "
            "so by default."
        ),
        "es": (
            "Reemite el certificado firmado con SHA-256 o más fuerte; toda CA pública lo "
            "hace por defecto."
        ),
    },
    "find.cert_chain_weak_signature.rem": {
        "en": (
            "Replace the SHA-1 intermediate with the CA's current SHA-256 one in the chain "
            "file; if the CA no longer offers one, reissue from a CA that does."
        ),
        "es": (
            "Sustituye la intermedia con SHA-1 por la actual con SHA-256 de la CA en el "
            "fichero de cadena; si la CA ya no la ofrece, reemite en una CA que sí."
        ),
    },
    "find.cert_leaf_is_ca.rem": {
        "en": (
            "Serve an end-entity certificate (BasicConstraints CA:FALSE) issued for this "
            "host; never install a CA certificate as the server certificate."
        ),
        "es": (
            "Sirve un certificado de entidad final (BasicConstraints CA:FALSE) emitido para "
            "este host; nunca instales un certificado de CA como certificado del servidor."
        ),
    },
    "find.cert_alternate_invalid.rem": {
        "en": (
            "Renew or reissue the alternate certificate the same way as a default one (the "
            "listed reasons say what is wrong), or stop serving that key type."
        ),
        "es": (
            "Renueva o reemite el certificado alternativo igual que uno principal (las "
            "razones listadas dicen qué falla), o deja de servir ese tipo de clave."
        ),
    },
    "find.cert_alternate_notice.rem": {
        "en": "Look at each notice as you would on the default certificate.",
        "es": "Atiende cada aviso como lo harías en el certificado por defecto.",
    },
    "find.cert_alternate_weak.rem": {
        "en": (
            "Reissue the alternate certificate without the listed weaknesses (key size, "
            "signature, chain), or stop serving that key type."
        ),
        "es": (
            "Reemite el certificado alternativo sin las debilidades listadas (tamaño de "
            "clave, firma, cadena), o deja de servir ese tipo de clave."
        ),
    },
    # Negotiation class findings (protocol/cipher x insecure/weak)
    "find.class.group.insecure.title": {
        "en": "Insecure key-exchange groups accepted",
        "es": "Grupos de intercambio de claves inseguros aceptados",
    },

    "find.class.group.insecure.rem": {
        "en": (
            "Use X25519, P-256 or P-384 (ssl_ecdh_curve; Apache: SSLOpenSSLConfCmd Curves) and, "
            "if DHE stays, a 2048-bit or larger group (ssl_dhparam; Apache: SSLOpenSSLConfCmd "
            "DHParameters)."
        ),
        "es": (
            "Usa X25519, P-256 o P-384 (ssl_ecdh_curve; Apache: SSLOpenSSLConfCmd Curves) y, si "
            "se mantiene DHE, un grupo de 2048 bits o más (ssl_dhparam; Apache: SSLOpenSSLConfCmd "
            "DHParameters)."
        ),
    },
    "find.class.group.weak.title": {
        "en": "Weak key-exchange groups accepted",
        "es": "Grupos de intercambio de claves débiles aceptados",
    },

    "find.class.group.weak.rem": {
        "en": (
            "Generate a 2048-bit or larger DH group (or drop DHE) and keep to X25519, P-256 and "
            "P-384."
        ),
        "es": (
            "Genera un grupo DH de 2048 bits o más (o retira DHE) y quédate con X25519, P-256 y "
            "P-384."
        ),
    },
    "find.class.signature.insecure.title": {
        "en": "Insecure handshake signatures accepted",
        "es": "Firmas de la negociación inseguras aceptadas",
    },

    "find.class.signature.insecure.rem": {
        "en": (
            "Restrict the signature algorithms to SHA-256 or stronger (OpenSSL: "
            "SignatureAlgorithms / ssl_conf_command SignatureAlgorithms)."
        ),
        "es": (
            "Limita los algoritmos de firma a SHA-256 o más fuerte (OpenSSL: SignatureAlgorithms "
            "/ ssl_conf_command SignatureAlgorithms)."
        ),
    },
    "find.class.signature.weak.title": {
        "en": "Weak handshake signatures accepted",
        "es": "Firmas de la negociación débiles aceptadas",
    },

    "find.class.signature.weak.rem": {
        "en": "Restrict the signature algorithms to SHA-256 or stronger.",
        "es": "Limita los algoritmos de firma a SHA-256 o más fuerte.",
    },
    "find.acceptable.title": {
        "en": "Acceptable, not recommended, algorithms keep the verdict at acceptable",
        "es": "Algoritmos aceptables, no recomendados, dejan el veredicto en aceptable",
    },
    "find.acceptable.desc": {
        "en": (
            "Nothing offered is weak, and the grade does not move for these; but the policy "
            "rates them acceptable rather than recommended, and the verdict is the worst "
            "category on offer, so it is acceptable and not secure."
        ),
        "es": (
            "Nada de lo ofrecido es débil y la nota no se mueve por estos; pero la política "
            "los califica de aceptables y no de recomendados, y el veredicto es la peor "
            "categoría ofrecida, así que queda en aceptable y no en seguro."
        ),
    },
    "find.acceptable.rem": {
        "en": (
            "Where every client allows it, offer only the recommended ones (the suggested "
            "server configuration says what to change)."
        ),
        "es": (
            "Donde todos los clientes lo permitan, ofrece solo los recomendados (la "
            "configuración sugerida del servidor dice qué cambiar)."
        ),
    },
    "find.unrecognised.title": {
        "en": "Algorithms the policy does not recognise",
        "es": "Algoritmos que la política no reconoce",
    },
    "find.unrecognised.desc": {
        "en": (
            "The server offers or presents algorithms this tool cannot classify. Their strength "
            "cannot be vouched for, so each counts as weak in the grade, never as good."
        ),
        "es": (
            "El servidor ofrece o presenta algoritmos que esta herramienta no sabe clasificar. Su "
            "fortaleza no se puede garantizar, así que cada uno cuenta como débil en la nota, "
            "nunca como bueno."
        ),
    },
    "find.unrecognised.rem": {
        "en": (
            "Check what each one is; if it is sound, classify it in the policy file "
            "(algorithms.json), otherwise disable it."
        ),
        "es": (
            "Comprueba qué es cada uno; si es sólido, clasifícalo en el fichero de política "
            "(algorithms.json) y, si no, desactívalo."
        ),
    },
    "find.not_tls.title": {
        "en": "The port answers in another protocol, not TLS",
        "es": "El puerto contesta en otro protocolo, no en TLS",
    },
    "find.not_tls.desc": {
        "en": (
            "Every TLS hello was answered with something that is not TLS (a banner such as "
            "SSH's or SMTP's, or bytes of no protocol): this port does not speak TLS, so "
            "nothing here is encrypted by it and there is nothing TLS to grade."
        ),
        "es": (
            "Cada hello TLS recibió algo que no es TLS (un banner como el de SSH o el de SMTP, o "
            "bytes de ningún protocolo): este puerto no habla TLS, así que nada de lo que pasa "
            "por él lo cifra TLS y no hay TLS que calificar."
        ),
    },
    "find.not_tls.rem": {
        "en": (
            "Check that this is the port meant to serve TLS. A mail server that only upgrades "
            "with STARTTLS offers no TLS on connect, and this tool does not speak STARTTLS; a "
            "service that should be encrypted needs TLS in front of it."
        ),
        "es": (
            "Comprueba que es el puerto que debe servir TLS. Un servidor de correo que solo "
            "pasa a TLS con STARTTLS no ofrece TLS al conectar, y esta herramienta no habla "
            "STARTTLS; un servicio que deba ir cifrado necesita TLS delante."
        ),
    },
    "find.nothing_negotiated.title": {
        "en": "The server answered TLS but negotiated nothing it was offered",
        "es": "El servidor respondió en TLS pero no negoció nada de lo ofrecido",
    },
    "find.nothing_negotiated.desc": {
        "en": (
            "Every version and every suite this tool offered was refused, so nothing about this "
            "server could be evaluated: no grade, and no conclusion that it is safe."
        ),
        "es": (
            "Rechazó todas las versiones y todos los conjuntos que ofreció esta herramienta, así "
            "que no se pudo evaluar nada de este servidor: sin nota y sin conclusión de que sea "
            "seguro."
        ),
    },
    "find.nothing_negotiated.rem": {
        "en": (
            "Check that the port really serves TLS and with which versions and suites (for "
            "example with openssl s_client); a server that only accepts what no client offers is "
            "broken."
        ),
        "es": (
            "Comprueba que el puerto sirve TLS de verdad y con qué versiones y conjuntos (por "
            "ejemplo con openssl s_client); un servidor que solo acepta lo que ningún cliente "
            "ofrece está roto."
        ),
    },
    "find.cert_not_retrieved.title": {
        "en": "The certificate could not be read",
        "es": "No se pudo leer el certificado",
    },
    "find.cert_not_retrieved.desc": {
        "en": (
            "The handshake that reads the certificate failed, so its key, signature, dates, name "
            "and trust were not evaluated: the grade stands on the protocol and suites alone and "
            "is capped, and the verdict cannot be secure."
        ),
        "es": (
            "Falló la negociación que lee el certificado, así que no se evaluaron su clave, "
            "su firma, sus fechas, su nombre ni su confianza: la nota descansa solo en el "
            "protocolo y los conjuntos y queda limitada, y el veredicto no puede ser seguro."
        ),
    },
    "find.cert_not_retrieved.rem": {
        "en": (
            "Read the certificate by hand (openssl s_client -showcerts) and check it, or report "
            "the handshake this tool could not complete."
        ),
        "es": (
            "Lee el certificado a mano (openssl s_client -showcerts) y revísalo, o informa de"
            " la negociación que esta herramienta no pudo completar."
        ),
    },
    "find.cert_chain_weak_key.title": {
        "en": "An intermediate certificate has a weak key",
        "es": "Un certificado intermedio tiene una clave débil",
    },
    "find.cert_chain_weak_key.desc": {
        "en": (
            "A certificate in the path has a key below 112 bits (NIST SP 800-52r2 3.3.2 requires "
            "it of every certificate in the path). Whoever factors it can issue certificates for "
            "any name."
        ),
        "es": (
            "Un certificado de la ruta tiene una clave de menos de 112 bits (NIST SP 800-52r2 "
            "3.3.2 lo exige a todos los certificados de la ruta). Quien la factorice puede emitir "
            "certificados para cualquier nombre."
        ),
    },
    "find.cert_chain_weak_key.rem": {
        "en": "Replace the intermediate with one with an RSA 2048-bit or P-256 key or stronger.",
        "es": (
            "Sustituye el intermedio por uno con una clave RSA de 2048 bits o P-256 o más "
            "fuerte."
        ),
    },
    "find.cert_key_usage.title": {
        "en": "The certificate's key usage forbids how the server uses it",
        "es": "El uso de clave del certificado prohíbe el uso que hace el servidor",
    },
    "find.cert_key_usage.desc": {
        "en": (
            "The KeyUsage extension lacks {missing}, which this server's handshakes need (RFC "
            "8446 4.4.2.2, RFC 5246 7.4.2): browsers reject the certificate."
        ),
        "es": (
            "A la extensión KeyUsage le falta {missing}, que necesitan las negociaciones de "
            "este servidor (RFC 8446 4.4.2.2, RFC 5246 7.4.2): los navegadores rechazan el "
            "certificado."
        ),
    },
    "find.cert_key_usage.rem": {
        "en": (
            "Reissue the certificate with digitalSignature (and keyEncipherment if static RSA "
            "stays) in KeyUsage."
        ),
        "es": (
            "Reemite el certificado con digitalSignature (y keyEncipherment si se mantiene RSA "
            "estático) en KeyUsage."
        ),
    },
    "find.cert_any_eku.title": {
        "en": "The certificate allows any extended key usage",
        "es": "El certificado admite cualquier uso extendido de clave",
    },
    "find.cert_any_eku.desc": {
        "en": (
            "The leaf carries anyExtendedKeyUsage, which NIST SP 800-52r2 forbids in a server "
            "certificate: the key is authorised for every purpose, not just TLS server "
            "authentication."
        ),
        "es": (
            "La hoja lleva anyExtendedKeyUsage, que NIST SP 800-52r2 prohíbe en un certificado de "
            "servidor: la clave queda autorizada para cualquier uso, no solo para autenticar un "
            "servidor TLS."
        ),
    },
    "find.cert_any_eku.rem": {
        "en": "Reissue the certificate with serverAuth as its extended key usage.",
        "es": "Reemite el certificado con serverAuth como uso extendido de clave.",
    },
    "find.cert_chain_order.title": {
        "en": "The chain is out of order or carries extra certificates",
        "es": "La cadena va desordenada o lleva certificados de más",
    },
    "find.cert_chain_order.desc": {
        "en": (
            "The certificates are not sent leaf first and then each issuer (RFC 5246 7.4.2), or "
            "some do not belong to the path. Current browsers build the path anyway (RFC 8446 "
            "4.4.2), older clients may fail."
        ),
        "es": (
            "Los certificados no se envían con la hoja primero y luego cada emisor (RFC 5246 "
            "7.4.2), o algunos no pertenecen a la ruta. Los navegadores actuales construyen la "
            "ruta igualmente (RFC 8446 4.4.2); los clientes antiguos pueden fallar."
        ),
    },
    "find.cert_chain_order.rem": {
        "en": "Serve the leaf followed by its intermediates in order, and nothing else.",
        "es": "Sirve la hoja seguida de sus intermedios en orden, y nada más.",
    },
    "find.cert_no_ct.title": {
        "en": "No verifiable Certificate Transparency proof",
        "es": "Sin prueba verificable de Certificate Transparency",
    },
    "find.cert_no_ct.desc": {
        "en": (
            "The certificate chains to the public CA store but carries no embedded SCT that "
            "verifies ({count} embedded). Chrome and Safari reject a public certificate without "
            "CT, unless the SCTs come in the TLS extension or the OCSP staple, which this tool "
            "does not read."
        ),
        "es": (
            "El certificado encadena con el almacén público de CA pero no lleva ningún SCT "
            "incrustado que se verifique ({count} incrustados). Chrome y Safari rechazan un "
            "certificado público sin CT, salvo que los SCT lleguen en la extensión TLS o en la "
            "grapa OCSP, que esta herramienta no lee."
        ),
    },
    "find.cert_no_ct.rem": {
        "en": (
            "Reissue the certificate from a CA that logs it to Certificate Transparency (every "
            "public CA does by default)."
        ),
        "es": (
            "Reemite el certificado con una CA que lo registre en Certificate Transparency (todas "
            "las CA públicas lo hacen por defecto)."
        ),
    },
    "rep.cert.alternate_item": {
        "en": "alternate: {item}",
        "es": "alternativo: {item}",
    },
    "find.class.group.insecure.desc": {
        "en": (
            "Key-exchange groups an attacker can break are accepted ({n} listed): a finite-field "
            "group below 1024 bits (Logjam) or a curve below 112 bits."
        ),
        "es": (
            "Se aceptan grupos de intercambio de claves que un atacante puede romper ({n} en la "
            "lista): un grupo de campo finito de menos de 1024 bits (Logjam) o una curva de menos "
            "de 112 bits."
        ),
    },
    "find.class.group.weak.desc": {
        "en": (
            "Key-exchange groups below the 112 bits NIST SP 800-131A requires are accepted ({n} "
            "listed): a finite-field group under 2048 bits, P-224."
        ),
        "es": (
            "Se aceptan grupos de intercambio de claves por debajo de los 112 bits que exige NIST "
            "SP 800-131A ({n} en la lista): un grupo de campo finito de menos de 2048 bits, "
            "P-224."
        ),
    },
    "find.class.signature.insecure.desc": {
        "en": (
            "The server signs the handshake with insecure schemes ({n} listed: SHA-1 or MD5), "
            "which a forged handshake can exploit (SLOTH)."
        ),
        "es": (
            "El servidor firma la negociación con esquemas inseguros ({n} en la lista: SHA-1 "
            "o MD5), que una negociación falsificada puede aprovechar (SLOTH)."
        ),
    },
    "find.class.signature.weak.desc": {
        "en": "The server signs the handshake with weak schemes ({n} listed).",
        "es": "El servidor firma la negociación con esquemas débiles ({n} en la lista).",
    },
    "find.http_csp_no_script_policy.title": {
        "en": "The Content-Security-Policy does not restrict scripts",
        "es": "La Content-Security-Policy no restringe los scripts",
    },
    "find.http_csp_no_script_policy.desc": {
        "en": (
            "The policy has neither script-src, script-src-elem nor default-src, so it places no "
            "limit on where scripts come from: it is no protection against cross-site scripting."
        ),
        "es": (
            "La política no tiene script-src, script-src-elem ni default-src, así que no pone "
            "ningún límite al origen de los scripts: no protege frente al cross-site scripting."
        ),
    },
    "find.http_csp_no_script_policy.rem": {
        "en": (
            "Add a default-src (or script-src) directive, for example default-src 'self', and "
            "tighten it to what the page loads."
        ),
        "es": (
            "Añade una directiva default-src (o script-src), por ejemplo default-src 'self', y "
            "ajústala a lo que carga la página."
        ),
    },
    "find.http_frame_ancestors_open.title": {
        "en": "frame-ancestors lets any site frame the page",
        "es": "frame-ancestors deja que cualquier sitio enmarque la página",
    },
    "find.http_frame_ancestors_open.desc": {
        "en": (
            "The CSP frame-ancestors directive names a source that admits any framer (*, a bare "
            "scheme or a wildcard host). Browsers obey it over X-Frame-Options, so the page can "
            "be clickjacked."
        ),
        "es": (
            "La directiva frame-ancestors de la CSP nombra un origen que admite a cualquiera (*, "
            "un esquema a secas o un host comodín). Los navegadores la obedecen antes que "
            "X-Frame-Options, así que la página se puede usar para clickjacking."
        ),
    },
    "find.http_frame_ancestors_open.rem": {
        "en": (
            "Use frame-ancestors 'none' (or 'self', or the exact origins that may frame the "
            "page)."
        ),
        "es": (
            "Usa frame-ancestors 'none' (o 'self', o los orígenes exactos que pueden enmarcar la "
            "página)."
        ),
    },
    "find.tls_no_cipher_preference.desc": {
        "en": (
            "Under TLS 1.2 the server takes the client's cipher preference instead of imposing "
            "its own, so an attacker who can steer the client's ClientHello can pull the "
            "connection onto the weakest cipher suite both sides support."
        ),
        "es": (
            "En TLS 1.2, el servidor toma la preferencia de cifrado del cliente en vez de imponer "
            "la suya, así que un atacante capaz de dirigir el ClientHello del cliente puede "
            "llevar la conexión al conjunto de cifrado más débil que ambos admiten."
        ),
    },
    "find.signature_sha1_fallback.title": {
        "en": "SHA-1 signature for a client that offers only SHA-1",
        "es": "Firma SHA-1 para un cliente que solo ofrece SHA-1",
    },
    "find.signature_sha1_fallback.desc": {
        "en": (
            "Under TLS 1.2 the server signs its key exchange with SHA-256 or stronger when the "
            "client offers it, but still signs with SHA-1 for a client that offers only SHA-1, "
            "as RFC 5246 allows. No current client asks for that; it is the transcript-collision "
            "surface of SLOTH (CVE-2015-7575) for the client that can be steered there."
        ),
        "es": (
            "En TLS 1.2, el servidor firma su intercambio de claves con SHA-256 o más fuerte si "
            "el cliente lo ofrece, pero sigue firmando con SHA-1 para un cliente que solo ofrece "
            "SHA-1, como permite RFC 5246. Ningún cliente actual lo pide; es la superficie de "
            "colisión del transcript de SLOTH (CVE-2015-7575) para el cliente al que se pueda "
            "llevar ahí."
        ),
    },
    "find.signature_sha1_fallback.rem": {
        "en": (
            "Leave SHA-1 out of the signature algorithms the server accepts (OpenSSL: "
            "SignatureAlgorithms; nginx 1.19.4 or later: ssl_conf_command; Apache: "
            "SSLOpenSSLConfCmd)."
        ),
        "es": (
            "Quita SHA-1 de los algoritmos de firma que acepta el servidor (OpenSSL: "
            "SignatureAlgorithms; nginx 1.19.4 o posterior: ssl_conf_command; Apache: "
            "SSLOpenSSLConfCmd)."
        ),
    },
    "unmeasured.feature.sha1_signature_fallback": {
        "en": "whether TLS 1.2 still signs with SHA-1 for a SHA-1-only client",
        "es": "si TLS 1.2 aún firma con SHA-1 para un cliente que solo ofrece SHA-1",
    },
    "rep.rec.signature_algorithms": {
        "en": (
            "Signatures with SHA-256 or stronger only: no client from the last decade needs "
            "SHA-1. In nginx it needs 1.19.4 or later built with OpenSSL 1.1.1 or later."
        ),
        "es": (
            "Solo firmas con SHA-256 o más fuerte: ningún cliente de la última década necesita "
            "SHA-1. En nginx necesita la 1.19.4 o posterior, compilada con OpenSSL 1.1.1 o "
            "posterior."
        ),
    },
    "find.tls_no_extended_master_secret.desc": {
        "en": (
            "Under TLS 1.2 the server does not support the extended master secret (RFC 7627), "
            "which binds the master secret to the handshake and closes the Triple Handshake "
            "attack."
        ),
        "es": (
            "En TLS 1.2, el servidor no admite el secreto maestro extendido (RFC 7627), que "
            "ata el secreto maestro a la negociación y cierra el ataque Triple Handshake."
        ),
    },
    "find.tls_no_encrypt_then_mac.desc": {
        "en": (
            "Under TLS 1.2 the server negotiates CBC cipher suites but does not support "
            "Encrypt-then-MAC (RFC 7366), so those records use MAC-then-encrypt -- the "
            "construction the Lucky13 and related padding-oracle attacks target."
        ),
        "es": (
            "En TLS 1.2, el servidor negocia conjuntos de cifrado CBC pero no admite "
            "Encrypt-then-MAC (RFC 7366), así que esos registros usan MAC-then-encrypt: la "
            "construcción a la que apuntan Lucky13 y los ataques de oráculo de relleno afines."
        ),
    },
    "find.cert_revocation_unknown.title": {
        "en": "Revocation status could not be established",
        "es": "No se pudo establecer el estado de revocación",
    },
    "find.cert_revocation_unknown.desc": {
        "en": (
            "The OCSP responder and CRLs of a certificate in the chain (the leaf, or the "
            "intermediate named) were asked and gave no usable answer (unknown, an error, a list "
            "that is stale, not authentic or does not cover it): whether it is revoked is not "
            "known, which is not the same as not revoked."
        ),
        "es": (
            "Se preguntó al respondedor OCSP y a las CRL de un certificado de la cadena (la hoja "
            "o el intermedio indicado) y no dieron una respuesta utilizable (desconocido, un "
            "error, una lista caducada, no auténtica o que no lo cubre): no se sabe si está "
            "revocado, que no es lo mismo que no estarlo."
        ),
    },
    "find.cert_revocation_unknown.rem": {
        "en": (
            "Check the CA's OCSP responder and CRL are reachable and current, and staple an OCSP "
            "response so clients do not have to ask."
        ),
        "es": (
            "Comprueba que el respondedor OCSP y la CRL de la CA responden y están al día, y "
            "grapa una respuesta OCSP para que los clientes no tengan que preguntar."
        ),
    },
    "rep.cond.revocation_off": {
        "en": (
            "Revocation: not checked. The OCSP responders and CRLs of the certificates are only "
            "asked with --active; without it a revoked certificate is not detected unless the "
            "server staples the answer."
        ),
        "es": (
            "Revocación: sin comprobar. A los respondedores OCSP y las CRL de los certificados "
            "solo se les pregunta con --active; sin esa opción un certificado revocado no se "
            "detecta, salvo que el servidor grape la respuesta."
        ),
    },
    "rep.err.alert": {
        "en": "the server answered with the alert {detail}",
        "es": "el servidor respondió con la alerta {detail}",
    },
    "rep.err.closed_before_certificate": {
        "en": "the server closed the connection before sending its certificate",
        "es": "el servidor cerró la conexión antes de enviar su certificado",
    },
    "rep.err.closed_handshake": {
        "en": "the connection closed during the handshake",
        "es": "la conexión se cerró durante la negociación",
    },
    "rep.err.no_certificate": {
        "en": "the server sent no certificate",
        "es": "el servidor no envió ningún certificado",
    },
    "rep.err.no_ecdhe": {
        "en": "the server offered no usable ECDHE parameters",
        "es": "el servidor no ofreció parámetros ECDHE utilizables",
    },
    "rep.err.no_server_hello": {
        "en": "the server sent no usable ServerHello",
        "es": "el servidor no envió un ServerHello utilizable",
    },
    # what the operating system says when a connection fails (reporting/labels.py)
    "rep.err.os_other": {"en": "connection error ({detail})", "es": "error de conexión ({detail})"},
    "rep.err.os_refused": {
        "en": "connection refused: nothing listens on that port, or a firewall rejects it",
        "es": "conexión rechazada: nada escucha en ese puerto o un cortafuegos la rechaza",
    },
    "rep.err.os_timeout": {
        "en": "no answer in time: the host is down, or a firewall drops the traffic",
        "es": "sin respuesta a tiempo: el equipo está apagado o un cortafuegos descarta el tráfico",
    },
    "rep.err.os_unresolved": {
        "en": "the name does not resolve in DNS",
        "es": "el nombre no se resuelve en el DNS",
    },
    "rep.err.os_unroutable": {
        "en": "no route to the host",
        "es": "no hay ruta hasta el equipo",
    },
    "rep.err.os_reset": {
        "en": "the server cut the connection",
        "es": "el servidor cortó la conexión",
    },
    "rep.err.connection_failed": {
        "en": "the connection failed ({detail})",
        "es": "falló la conexión ({detail})",
    },
    "rep.err.network": {
        "en": "network error ({detail})",
        "es": "error de red ({detail})",
    },
    "rep.err.alert_before_reply": {
        "en": "the server sent the alert {alert} before replying",
        "es": "el servidor envió la alerta {alert} antes de responder",
    },
    "rep.err.no_server_hello_after": {
        "en": "no ServerHello after {count} records",
        "es": "ningún ServerHello tras {count} registros",
    },
    "rep.err.too_many_bytes": {
        "en": "the server sent more than {count} bytes",
        "es": "el servidor envió más de {count} bytes",
    },
    "rep.err.asn1_too_deep": {
        "en": "nested deeper than {count} levels",
        "es": "anidado a más de {count} niveles",
    },
    "rep.err.unparseable_certificate": {
        "en": "the certificate cannot be parsed ({detail})",
        "es": "no se puede analizar el certificado ({detail})",
    },
    "rep.err.dns_not_sent": {
        "en": "DNS query not sent ({detail})",
        "es": "consulta DNS no enviada ({detail})",
    },
    "rep.err.no_http_response": {
        "en": "no HTTP response after the TLS handshake",
        "es": "ninguna respuesta HTTP tras la negociación TLS",
    },
    "rep.err.not_http": {
        "en": "the reply is not an HTTP response",
        "es": "la respuesta no es una respuesta HTTP",
    },
    "rep.err.too_many_addresses": {
        "en": "{host} resolves to {count} addresses; only the first {cap} were scanned",
        "es": "{host} resuelve a {count} direcciones; solo se escanearon las {cap} primeras",
    },
    "rep.err.first_handshake": {
        "en": "the first handshake did not complete ({detail})",
        "es": "la primera negociación no se completó ({detail})",
    },
    "rep.err.closed_silently": {
        "en": "the server closed the connection without responding",
        "es": "el servidor cerró la conexión sin responder",
    },
    "rep.err.no_server_hello_64k": {
        "en": "the server sent no ServerHello in the first 64 KiB",
        "es": "el servidor no envió ningún ServerHello en los primeros 64 KiB",
    },
    "rep.err.truncated_record": {
        "en": "truncated TLS record",
        "es": "registro TLS truncado",
    },
    "rep.err.target_deadline": {
        "en": "the time allowed for this target ran out",
        "es": "se agotó el tiempo permitido para este objetivo",
    },
    "rep.err.connection_deadline": {
        "en": "the connection ran out of time",
        "es": "se agotó el tiempo de la conexión",
    },
    "rep.err.cancelled_before": {
        "en": "not scanned: the scan was stopped before reaching it",
        "es": "sin escanear: el escaneo se detuvo antes de llegar a él",
    },
    "rep.err.cancelled": {
        "en": "the scan was cancelled",
        "es": "se canceló el escaneo",
    },
    "rep.err.flight_too_large": {
        "en": "the server's flight exceeds the size this tool reads",
        "es": "el vuelo del servidor supera el tamaño que lee esta herramienta",
    },
    "rep.err.unusable_url": {
        "en": "the URL is not usable ({detail})",
        "es": "la URL no es utilizable ({detail})",
    },
    "rep.err.cannot_resolve": {
        "en": "cannot resolve {host} ({detail})",
        "es": "no se puede resolver {host} ({detail})",
    },
    "rep.err.egress_refused": {
        "en": (
            "{host} resolves to a private or reserved address, which this deployment refuses "
            "to contact"
        ),
        "es": (
            "{host} resuelve a una dirección privada o reservada, que este despliegue no "
            "contacta"
        ),
    },
    "rep.err.unexpected_record": {
        "en": "unexpected TLS record type {count}",
        "es": "tipo de registro TLS inesperado {count}",
    },
    "rep.err.unexpected_message": {
        "en": "unexpected handshake message {count}",
        "es": "mensaje de negociación inesperado {count}",
    },
    "rep.err.malformed": {
        "en": "malformed {what} ({detail})",
        "es": "{what} mal formado ({detail})",
    },
    "rep.err.read_failed": {
        "en": "the read failed ({detail})",
        "es": "falló la lectura ({detail})",
    },
    "rep.err.scan_failed": {
        "en": "the scan failed ({detail})",
        "es": "falló el escaneo ({detail})",
    },
    # An exception of this tool's own while scanning one target: what it was stays in
    # error_detail, never in the sentence a reader sees.
    "rep.err.internal": {
        "en": "internal error while scanning {target}",
        "es": "error interno al escanear {target}",
    },
    "rep.err.invalid_dns_name": {
        "en": "invalid DNS name ({detail})",
        "es": "nombre DNS no válido ({detail})",
    },
    "rep.err.hello_retry": {
        "en": "the server asked to retry with group {count}",
        "es": "el servidor pidió repetir con el grupo {count}",
    },
    "rep.err.too_many_certificates": {
        "en": "the server presented {count} certificates, more than the {cap} this tool reads",
        "es": (
            "el servidor presentó {count} certificados, más de los {cap} que lee esta "
            "herramienta"
        ),
    },
    "rep.err.malformed_http_detail": {
        "en": "malformed HTTP response: {detail}",
        "es": "respuesta HTTP mal formada: {detail}",
    },
    "rep.err.malformed_chunked": {
        "en": "malformed chunked body: {detail}",
        "es": "cuerpo troceado mal formado: {detail}",
    },
    "rep.err.hello_refused": {
        "en": "the server refused the probe's hello",
        "es": "el servidor rechazó el saludo de la sonda",
    },
    "rep.err.hello_refused_detail": {
        "en": "the server refused the probe's hello: {detail}",
        "es": "el servidor rechazó el saludo de la sonda: {detail}",
    },
    "rep.err.no_rsa_kex": {
        "en": "the server does not offer RSA key exchange",
        "es": "el servidor no ofrece intercambio de claves RSA",
    },
    "rep.err.urls_not_tried": {
        "en": "{count} URLs not tried, beyond the first {cap}",
        "es": "{count} URL sin probar, pasadas las {cap} primeras",
    },
    "rep.sarif.not_scanned": {"en": "{target}: {reason}", "es": "{target}: {reason}"},
    "rep.sarif.scanned_in_part": {
        "en": "{target} was scanned in part; not measured: {missing}",
        "es": "{target} se escaneó solo en parte; sin medir: {missing}",
    },
    "rep.err.invalid_target": {
        "en": "invalid target: {detail}",
        "es": "objetivo no válido: {detail}",
    },
    "rep.err.rsa_unusable": {
        "en": "the RSA key is too small or malformed to carry a premaster",
        "es": "la clave RSA es demasiado pequeña o está mal formada para llevar un premaster",
    },
    "rep.err.group_uncomputable": {
        "en": "the server takes only a key-exchange group this client cannot compute",
        "es": (
            "el servidor solo acepta un grupo de intercambio de claves que este cliente no"
            " sabe calcular"
        ),
    },
    "rep.err.feature_refused": {
        "en": "the server refused this scanner's hello for it, the enumeration's being accepted",
        "es": "el servidor rechazó el saludo de esta comprobación, y aceptó los de la enumeración",
    },
    "rep.err.nothing_accepted": {
        "en": "the server refused every hello this scanner offers",
        "es": "el servidor rechazó todos los saludos que ofrece este escáner",
    },
    "rep.err.no_trusted_roots": {
        "en": "the trust store has no usable root",
        "es": "el almacén de confianza no tiene ninguna raíz utilizable",
    },
    "rep.err.fetch_budget": {
        "en": "the fetches allowed for this address are spent",
        "es": "se agotaron las descargas permitidas para esta dirección",
    },
    "rep.err.chunk_line": {
        "en": "a chunk-size line that does not end",
        "es": "una línea de tamaño de trozo que no termina",
    },
    "rep.err.chunk_size": {
        "en": "a chunk size that is not hex digits",
        "es": "un tamaño de trozo que no son solo dígitos hexadecimales",
    },
    "rep.err.chunk_too_large": {
        "en": "a chunked body larger than this reads",
        "es": "un cuerpo troceado mayor de lo que se lee",
    },
    "rep.err.chunk_no_crlf": {
        "en": "a chunk not followed by its CRLF",
        "es": "un trozo sin su CRLF detrás",
    },
    "rep.err.chunk_too_many": {
        "en": "more chunks than this reads",
        "es": "más trozos de los que se leen",
    },
    "rep.err.rev_no_serial": {
        "en": "could not read the certificate serial",
        "es": "no se pudo leer el número de serie del certificado",
    },
    "rep.err.crl_not_authentic": {
        "en": "CRL is not an authentic, current list from the issuer",
        "es": "la CRL no es una lista auténtica y vigente del emisor",
    },
    "rep.err.crls_some_reasons": {
        "en": "the CRLs answered for only some revocation reasons",
        "es": "las CRL solo respondieron por algunos motivos de revocación",
    },
    "rep.err.crl_relative_name": {
        "en": "the CRL names its distribution point relative to its issuer",
        "es": "la CRL nombra su punto de distribución de forma relativa a su emisor",
    },
    "rep.err.crl_unexpected_field": {
        "en": "the CRL has an unexpected field",
        "es": "la CRL tiene un campo inesperado",
    },
    "rep.err.crl_delta": {
        "en": "the CRL is a delta CRL, which lists only changes",
        "es": "la CRL es una CRL delta, que solo lista cambios",
    },
    "rep.err.crl_indirect": {
        "en": "the CRL is an indirect CRL, which is not used",
        "es": "la CRL es una CRL indirecta, que no se usa",
    },
    "rep.err.crl_other_kind": {
        "en": "the CRL does not cover this kind of certificate",
        "es": "la CRL no cubre este tipo de certificado",
    },
    "rep.err.crl_other_point": {
        "en": "the CRL is the list of another distribution point",
        "es": "la CRL es la lista de otro punto de distribución",
    },
    "rep.err.crl_no_reasons": {
        "en": "the CRL covers none of the revocation reasons asked for",
        "es": "la CRL no cubre ninguno de los motivos de revocación pedidos",
    },
    "rep.err.ocsp_error_status": {
        "en": "OCSP responder returned an error status",
        "es": "el respondedor OCSP devolvió un estado de error",
    },
    "rep.err.ocsp_bad_signature": {
        "en": "OCSP response signature did not verify",
        "es": "la firma de la respuesta OCSP no se verificó",
    },
    "rep.err.ocsp_malformed": {
        "en": "malformed OCSP response",
        "es": "respuesta OCSP mal formada",
    },
    "rep.err.ocsp_stale": {
        "en": "OCSP response does not cover this certificate, or is stale",
        "es": "la respuesta OCSP no cubre este certificado o está caducada",
    },
    "rep.err.ocsp_no_request": {
        "en": "could not build the OCSP request",
        "es": "no se pudo construir la petición OCSP",
    },
    "rep.err.crl_entry_extension": {
        "en": "the CRL entry has an extension it cannot use: {detail}",
        "es": "la entrada de la CRL tiene una extensión que no se puede usar: {detail}",
    },
    "rep.err.crl_critical_extension": {
        "en": "the CRL has a critical extension it cannot process: {detail}",
        "es": "la CRL tiene una extensión crítica que no se puede procesar: {detail}",
    },
    "rep.err.crl_unreadable": {
        "en": "the CRL could not be read: {detail}",
        "es": "no se pudo leer la CRL: {detail}",
    },
    "rep.err.http_status": {
        "en": "the server answered HTTP status {detail}",
        "es": "el servidor contestó con el estado HTTP {detail}",
    },
    "rep.rev.good": {"en": "good", "es": "vigente"},
    "rep.rev.revoked": {"en": "revoked", "es": "revocado"},
    "rep.rev.unknown": {"en": "unknown", "es": "desconocido"},
    "rep.err.extension_unread": {
        "en": "a certificate extension this tool could not read: {detail}",
        "es": "una extensión del certificado que esta herramienta no pudo leer: {detail}",
    },
    "rep.err.resolver_answered": {
        "en": "the resolver answered {code}",
        "es": "el resolutor contestó {code}",
    },
    "rep.err.dns_failed": {
        "en": "the DNS query failed ({detail})",
        "es": "falló la consulta DNS ({detail})",
    },
    "rep.err.partial_resolution": {
        "en": "{host}: some addresses could not be looked up ({detail}); only those found "
              "were scanned",
        "es": "{host}: no se pudieron consultar algunas direcciones ({detail}); solo se "
              "escanearon las encontradas",
    },
    "rep.err.no_response": {
        "en": "no response to the ClientHello",
        "es": "ninguna respuesta al ClientHello",
    },
    "rep.err.truncated_server_hello": {
        "en": "truncated ServerHello",
        "es": "ServerHello truncado",
    },
    "rep.err.expected_server_hello": {
        "en": "expected a ServerHello",
        "es": "se esperaba un ServerHello",
    },
    "rep.err.no_server_key_exchange": {
        "en": "the server sent no ServerKeyExchange",
        "es": "el servidor no envió ServerKeyExchange",
    },
    "rep.err.not_tls13": {
        "en": "the server did not negotiate TLS 1.3",
        "es": "el servidor no negoció TLS 1.3",
    },
    "rep.err.group_not_offered": {
        "en": "the server selected a key-exchange group the client did not offer",
        "es": "el servidor eligió un grupo de intercambio de claves que el cliente no ofreció",
    },
    "rep.err.group_unusable": {
        "en": "the server asked for a key-exchange group the client cannot use",
        "es": "el servidor pidió un grupo de intercambio de claves que el cliente no puede usar",
    },
    "rep.err.bad_key_share": {
        "en": "the server's key share is not a valid point for the selected group",
        "es": "la clave del servidor no es un punto válido del grupo elegido",
    },
    "rep.err.no_key_share": {
        "en": "the ServerHello carried no usable key share",
        "es": "el ServerHello no traía una clave utilizable",
    },
    "rep.err.suite_not_offered": {
        "en": "the server did not select an offered cipher suite",
        "es": "el servidor no eligió ninguna de las suites ofrecidas",
    },
    "rep.err.version_not_offered": {
        "en": "the server chose a version this client did not offer",
        "es": "el servidor eligió una versión que este cliente no ofreció",
    },
    "rep.err.undecryptable": {
        "en": "could not decrypt the server's handshake",
        "es": "no se pudo descifrar la negociación del servidor",
    },
    "rep.err.closed_tls13": {
        "en": "connection closed or truncated during the TLS 1.3 handshake",
        "es": "conexión cerrada o truncada durante la negociación TLS 1.3",
    },
    "rep.err.unreadable_certificate": {
        "en": "could not read the certificate",
        "es": "no se pudo leer el certificado",
    },
    "rep.err.url_not_http": {
        "en": "the URL is not plain HTTP",
        "es": "la URL no es HTTP en claro",
    },
    "rep.err.malformed_http": {
        "en": "malformed HTTP response",
        "es": "respuesta HTTP mal formada",
    },
    "rep.err.malformed_dns": {
        "en": "malformed DNS response",
        "es": "respuesta DNS mal formada",
    },
    "rep.err.dnssec_unfetched": {
        "en": "the DNSSEC proof of the records could not be fetched",
        "es": "no se pudo obtener la prueba DNSSEC de los registros",
    },
    "rep.err.no_resolver": {
        "en": "no DNS resolver configured",
        "es": "no hay ningún resolutor DNS configurado",
    },
    "rep.err.not_measured": {
        "en": "not measured",
        "es": "sin medir",
    },
    "rep.err.url_bad_byte": {
        "en": "a control character, a space or a non-ASCII byte",
        "es": "un carácter de control, un espacio o un byte no ASCII",
    },
    "rep.err.url_userinfo": {
        "en": "user information in the authority",
        "es": "información de usuario en la autoridad",
    },
    "rep.err.url_bad_host": {
        "en": "a bad host",
        "es": "un host no válido",
    },
    "rep.err.url_bad_port": {
        "en": "a bad port",
        "es": "un puerto no válido",
    },
    "rep.html.http_layer": {
        "en": "HTTP layer",
        "es": "Capa HTTP",
    },
    "rep.html.http_not_measured": {
        "en": "not measured: {reason}. The HTTP headers (HSTS, CSP, cookies…) were not checked.",
        "es": "sin medir: {reason}. No se comprobaron las cabeceras HTTP (HSTS, CSP, cookies…).",
    },
    "rep.html.http_summary": {
        "en": "Status {status}, HSTS {hsts}, Server: {server}",
        "es": "Estado {status}, HSTS {hsts}, Server: {server}",
    },
    "rep.html.http2_label": {
        "en": "HTTP/2",
        "es": "HTTP/2",
    },
    "rep.html.http3_label": {
        "en": "HTTP/3",
        "es": "HTTP/3",
    },
    "rep.html.http2_yes": {
        "en": "offered (ALPN h2)",
        "es": "ofrecido (ALPN h2)",
    },
    "rep.html.http2_no": {
        "en": "not offered",
        "es": "no ofrecido",
    },
    "rep.cond.revocation_off_web": {
        "en": (
            "Revocation: not checked. The OCSP responders and CRLs of the certificates are only "
            "asked when the active probes are on, which whoever runs this web front end decides; "
            "a revoked certificate is not detected unless the server staples the answer."
        ),
        "es": (
            "Revocación: sin comprobar. A los respondedores OCSP y las CRL de los certificados "
            "solo se les pregunta con las sondas activas, que decide quien administra esta web; "
            "un certificado revocado no se detecta, salvo que el servidor grape la respuesta."
        ),
    },
    "find.class.protocol.insecure.title": {
        "en": "Insecure protocol versions offered",
        "es": "Versiones de protocolo inseguras ofrecidas",
    },
    "find.class.protocol.insecure.desc": {
        "en": "The server offers insecure protocol versions ({n} listed).",
        "es": "El servidor ofrece versiones de protocolo inseguras ({n} en la lista).",
    },
    "find.class.protocol.insecure.rem": {
        "en": (
            "Remove the listed versions from ssl_protocols (Apache: SSLProtocol) and keep "
            "TLS 1.2 and 1.3 only; the suggested configuration block has the exact line."
        ),
        "es": (
            "Retira las versiones listadas de ssl_protocols (Apache: SSLProtocol) y deja solo "
            "TLS 1.2 y 1.3; el bloque de configuración sugerida trae la línea exacta."
        ),
    },
    "find.class.protocol.weak.title": {
        "en": "Weak protocol versions offered",
        "es": "Versiones de protocolo débiles ofrecidas",
    },
    "find.class.protocol.weak.desc": {
        "en": "The server offers weak protocol versions ({n} listed).",
        "es": "El servidor ofrece versiones de protocolo débiles ({n} en la lista).",
    },
    "find.class.protocol.weak.rem": {
        "en": (
            "Drop TLS 1.0 and 1.1 from ssl_protocols (Apache: SSLProtocol) once no client "
            "still needs them; the suggested configuration block has the exact line."
        ),
        "es": (
            "Quita TLS 1.0 y 1.1 de ssl_protocols (Apache: SSLProtocol) en cuanto ningún "
            "cliente las necesite; el bloque de configuración sugerida trae la línea exacta."
        ),
    },
    "find.class.cipher.insecure.title": {
        "en": "Insecure cipher suites offered",
        "es": "Conjuntos de cifrado inseguros ofrecidos",
    },
    "find.class.cipher.insecure.desc": {
        "en": "The server offers insecure cipher suites ({n} listed).",
        "es": "El servidor ofrece conjuntos de cifrado inseguros ({n} en la lista).",
    },
    "find.class.cipher.insecure.rem": {
        "en": (
            "Remove the listed suites from ssl_ciphers (Apache: SSLCipherSuite) and keep "
            "only forward-secret AEAD suites; the suggested configuration block has the "
            "exact line."
        ),
        "es": (
            "Retira los conjuntos listados de ssl_ciphers (Apache: SSLCipherSuite) y deja "
            "solo conjuntos AEAD con secreto hacia delante; el bloque de configuración "
            "sugerida trae la línea exacta."
        ),
    },
    "find.class.cipher.weak.title": {
        "en": "Weak cipher suites offered",
        "es": "Conjuntos de cifrado débiles ofrecidos",
    },
    "find.class.cipher.weak.desc": {
        "en": "The server offers weak cipher suites ({n} listed).",
        "es": "El servidor ofrece conjuntos de cifrado débiles ({n} en la lista).",
    },
    "find.class.cipher.weak.rem": {
        "en": (
            "Drop the listed suites (3DES, SHA-1 MACs) from ssl_ciphers (Apache: "
            "SSLCipherSuite) once no client still needs them; the suggested configuration "
            "block has the exact line."
        ),
        "es": (
            "Quita los conjuntos listados (3DES, MAC con SHA-1) de ssl_ciphers (Apache: "
            "SSLCipherSuite) en cuanto ningún cliente los necesite; el bloque de configuración "
            "sugerida trae la línea exacta."
        ),
    },
    # DANE / CAA / HTTPS (DNS-layer) findings
    "find.dane_not_dnssec.title": {
        "en": "DANE/TLSA record is not authenticated by DNSSEC",
        "es": "El registro DANE/TLSA no está autenticado por DNSSEC",
    },
    "find.dane_not_dnssec.desc": {
        "en": (
            "The domain publishes a DANE TLSA pin, but its DNSSEC chain does not validate to the "
            "root, so an on-path attacker can forge or strip it and a DANE client ignores it -- "
            "the pin gives no real protection."
        ),
        "es": (
            "El dominio publica un anclaje DANE TLSA, pero su cadena DNSSEC no valida hasta la "
            "raíz, así que un atacante en la ruta puede falsificarlo o suprimirlo y un cliente "
            "DANE lo ignora: el anclaje no da protección real."
        ),
    },
    "find.dane_not_dnssec.rem": {
        "en": (
            "Sign the zone with DNSSEC (a full chain to the root) so the TLSA record is "
            "authenticated."
        ),
        "es": (
            "Firma la zona con DNSSEC (una cadena completa hasta la raíz) para que el registro "
            "TLSA quede autenticado."
        ),
    },
    "find.dane_mismatch.title": {
        "en": "Certificate does not match the DANE/TLSA record",
        "es": "El certificado no coincide con el registro DANE/TLSA",
    },
    "find.dane_mismatch.desc": {
        "en": (
            "The domain publishes a DNSSEC-authenticated DANE TLSA pin for an end-entity "
            "certificate, but the certificate the server presented matches none of them; a "
            "DANE-validating client would refuse the connection (RFC 6698)."
        ),
        "es": (
            "El dominio publica un anclaje DANE TLSA autenticado por DNSSEC para un certificado de "
            "entidad final, pero el certificado que presentó el servidor no coincide con ninguno; "
            "un cliente que valide DANE rechazaría la conexión (RFC 6698)."
        ),
    },
    "find.dane_mismatch.rem": {
        "en": "Republish the TLSA record for the current certificate, or serve the pinned one.",
        "es": "Vuelve a publicar el registro TLSA del certificado actual, o sirve el anclado.",
    },
    "find.caa_not_dnssec.title": {
        "en": "CAA policy is not authenticated by DNSSEC",
        "es": "La política CAA no está autenticada por DNSSEC",
    },
    "find.caa_not_dnssec.desc": {
        "en": (
            "The domain publishes a CAA policy restricting which CAs may issue for it, but its "
            "zone is not DNSSEC-signed, so an attacker able to spoof DNS toward a certificate "
            "authority can strip or alter the policy and obtain a certificate it was meant to "
            "forbid (RFC 8659 recommends DNSSEC-signing CAA)."
        ),
        "es": (
            "El dominio publica una política CAA que restringe qué CA pueden emitir para él, pero "
            "su zona no está firmada con DNSSEC, así que un atacante capaz de falsear el DNS ante "
            "una autoridad de certificación puede suprimir o alterar la política y obtener un "
            "certificado que debía prohibir (RFC 8659 recomienda firmar CAA con DNSSEC)."
        ),
    },
    "find.caa_not_dnssec.rem": {
        "en": "Sign the zone with DNSSEC so the CAA policy a CA resolves is authentic.",
        "es": (
            "Firma la zona con DNSSEC para que la política CAA que resuelve una CA sea auténtica."
        ),
    },
    "find.caa_forbids_wildcard.title": {
        "en": "Wildcard certificate served against a CAA that forbids wildcards",
        "es": "Certificado comodín servido contra una CAA que prohíbe los comodines",
    },
    "find.caa_forbids_wildcard.desc": {
        "en": (
            "The domain's DNSSEC-authenticated CAA policy authorises no CA to issue wildcard "
            "certificates, yet the server presents a wildcard certificate -- a sign of "
            "mis-issuance, or of a policy tightened after issuance."
        ),
        "es": (
            "La política CAA del dominio, autenticada por DNSSEC, no autoriza a ninguna CA a "
            "emitir certificados comodín, y sin embargo el servidor presenta uno: señal de una "
            "emisión indebida, o de una política endurecida tras la emisión."
        ),
    },
    "find.caa_forbids_wildcard.rem": {
        "en": (
            "Reconcile the certificate and the policy: re-issue a non-wildcard certificate, or "
            "authorise a CA for wildcards in CAA."
        ),
        "es": (
            "Reconcilia el certificado y la política: reemite un certificado no comodín, o "
            "autoriza a una CA para comodines en la CAA."
        ),
    },
    "find.caa_forbids_issuance.title": {
        "en": "Certificate served against a CAA that forbids all issuance",
        "es": "Certificado servido contra una CAA que prohíbe toda emisión",
    },
    "find.caa_forbids_issuance.desc": {
        "en": (
            "The domain's DNSSEC-authenticated CAA policy authorises no CA to issue for it at all "
            "(an empty issue value), yet the server presents a certificate -- a sign of "
            "mis-issuance, or of a policy tightened after issuance so the certificate cannot be "
            "renewed."
        ),
        "es": (
            "La política CAA del dominio, autenticada por DNSSEC, no autoriza a ninguna CA a "
            "emitir para él (un valor issue vacío), y sin embargo el servidor presenta un "
            "certificado: señal de una emisión indebida, o de una política endurecida tras la "
            "emisión de modo que el certificado no puede renovarse."
        ),
    },
    "find.caa_forbids_issuance.rem": {
        "en": (
            "Reconcile the certificate and the policy: authorise the issuing CA in CAA, or "
            "investigate how a certificate was issued against the prohibition."
        ),
        "es": (
            "Reconcilia el certificado y la política: autoriza en la CAA a la CA emisora, o "
            "investiga cómo se emitió un certificado contra la prohibición."
        ),
    },
    "find.https_ech_not_dnssec.title": {
        "en": "ECH configuration is not authenticated by DNSSEC",
        "es": "La configuración ECH no está autenticada por DNSSEC",
    },
    "find.https_ech_not_dnssec.desc": {
        "en": (
            "The domain advertises Encrypted Client Hello in an HTTPS/SVCB record, but the record "
            "is not DNSSEC-signed, so an on-path attacker can strip it and force the client to "
            "fall back to sending the SNI in cleartext -- the SNI-privacy the ECH config promises "
            "is not guaranteed."
        ),
        "es": (
            "El dominio anuncia Encrypted Client Hello en un registro HTTPS/SVCB, pero el registro "
            "no está firmado con DNSSEC, así que un atacante en la ruta puede suprimirlo y forzar "
            "al cliente a enviar el SNI en claro: la privacidad de SNI que promete la "
            "configuración ECH no está garantizada."
        ),
    },
    "find.https_ech_not_dnssec.rem": {
        "en": (
            "Sign the zone with DNSSEC so the HTTPS record carrying the ECH config cannot be "
            "stripped or forged undetected."
        ),
        "es": (
            "Firma la zona con DNSSEC para que el registro HTTPS que lleva la configuración ECH no "
            "pueda suprimirse ni falsificarse sin ser detectado."
        ),
    },
    # TLS feature findings
    "find.tls_insecure_renegotiation.title": {
        "en": "No secure renegotiation",
        "es": "Sin renegociación segura",
    },
    "find.tls_insecure_renegotiation.desc": {
        "en": (
            "The server does not support secure renegotiation (RFC 5746), so if it renegotiates "
            "it is open to the plaintext prefix injection of CVE-2009-3555."
        ),
        "es": (
            "El servidor no admite renegociación segura (RFC 5746), así que si renegocia queda "
            "expuesto a la inyección de prefijo en claro de CVE-2009-3555."
        ),
    },
    "find.tls_insecure_renegotiation.rem": {
        "en": "Enable RFC 5746 secure renegotiation, or disable renegotiation.",
        "es": "Habilita la renegociación segura de RFC 5746, o deshabilita la renegociación.",
    },
    "find.tls_no_extended_master_secret.title": {
        "en": "No extended master secret",
        "es": "Sin secreto maestro extendido",
    },

    "find.tls_no_extended_master_secret.rem": {
        "en": "Enable the extended master secret (RFC 7627) extension.",
        "es": "Habilita la extensión del secreto maestro extendido (RFC 7627).",
    },
    "find.tls_no_encrypt_then_mac.title": {
        "en": "CBC cipher suites without Encrypt-then-MAC",
        "es": "Conjuntos de cifrado CBC sin Encrypt-then-MAC",
    },

    "find.tls_no_encrypt_then_mac.rem": {
        "en": (
            "Prefer AEAD suites (AES-GCM, ChaCha20-Poly1305), or enable RFC 7366 Encrypt-then-MAC "
            "for the CBC suites."
        ),
        "es": (
            "Prefiere conjuntos AEAD (AES-GCM, ChaCha20-Poly1305), o habilita Encrypt-then-MAC de "
            "RFC 7366 para los conjuntos CBC."
        ),
    },
    "find.tls_no_fallback_scsv.title": {
        "en": "No downgrade protection",
        "es": "Sin protección contra degradación",
    },
    "find.tls_no_fallback_scsv.desc": {
        "en": (
            "The server accepts a downgraded handshake carrying TLS_FALLBACK_SCSV instead of "
            "refusing it (RFC 7507), so an attacker forcing a version fallback is not detected."
        ),
        "es": (
            "El servidor acepta una negociación degradada que lleva TLS_FALLBACK_SCSV en vez "
            "de rechazarlo (RFC 7507), así que un atacante que fuerce una caída de versión no"
            " se detecta."
        ),
    },
    "find.tls_no_fallback_scsv.rem": {
        "en": "Honour TLS_FALLBACK_SCSV and reject a downgraded handshake.",
        "es": "Respeta TLS_FALLBACK_SCSV y rechaza una negociación degradada.",
    },
    "find.tls_no_downgrade_sentinel.title": {
        "en": "No TLS 1.3 downgrade sentinel",
        "es": "Sin centinela de degradación de TLS 1.3",
    },
    "find.tls_no_downgrade_sentinel.desc": {
        "en": (
            "The server supports TLS 1.3 but omits the downgrade sentinel from "
            "ServerHello.random when it negotiates TLS 1.2 (RFC 8446 4.1.3), so an attacker "
            "forcing a 1.3 client down to 1.2 leaves no signal the client can reject."
        ),
        "es": (
            "El servidor admite TLS 1.3 pero omite el centinela de degradación de "
            "ServerHello.random cuando negocia TLS 1.2 (RFC 8446 4.1.3), así que un atacante que "
            "fuerce a un cliente 1.3 a bajar a 1.2 no deja ninguna señal que el cliente pueda "
            "rechazar."
        ),
    },
    "find.tls_no_downgrade_sentinel.rem": {
        "en": "Use a TLS stack that writes the RFC 8446 4.1.3 downgrade sentinel.",
        "es": "Usa una pila TLS que escriba el centinela de degradación de RFC 8446 4.1.3.",
    },
    "find.tls_no_cipher_preference.title": {
        "en": "Server honours the client's cipher order",
        "es": "El servidor respeta el orden de cifrado del cliente",
    },

    "find.tls_no_cipher_preference.rem": {
        "en": "Configure the server to enforce its own cipher order (strongest first).",
        "es": "Configura el servidor para imponer su propio orden de cifrado (el más fuerte "
        "primero).",
    },
    "find.tls_grease_intolerant.title": {
        "en": "Server is GREASE-intolerant",
        "es": "El servidor es intolerante a GREASE",
    },
    "find.tls_grease_intolerant.desc": {
        "en": (
            "The server rejects a ClientHello carrying GREASE values (RFC 8701) that it is "
            "required to ignore, so it risks breaking as new TLS ciphers, groups or extensions "
            "are introduced."
        ),
        "es": (
            "El servidor rechaza un ClientHello que lleva valores GREASE (RFC 8701) que está "
            "obligado a ignorar, así que se arriesga a romperse a medida que se introducen nuevos "
            "cifrados, grupos o extensiones de TLS."
        ),
    },
    "find.tls_grease_intolerant.rem": {
        "en": "Use a TLS stack that ignores unknown (GREASE) values as RFC 8701 requires.",
        "es": "Usa una pila TLS que ignore los valores desconocidos (GREASE) como exige RFC 8701.",
    },
    "find.tls_weak_dh_params.title": {
        "en": "Weak Diffie-Hellman parameters",
        "es": "Parámetros Diffie-Hellman débiles",
    },
    "find.tls_weak_dh_params.desc": {
        "en": (
            "The server's DHE key exchange uses a {bits}-bit finite-field prime. Primes below "
            "2048 bits are weak, and a 1024-bit or smaller (export-grade) prime is within reach "
            "of precomputation (Logjam, CVE-2015-4000)."
        ),
        "es": (
            "El intercambio de claves DHE del servidor usa un primo de campo finito de {bits} "
            "bits. Los primos por debajo de 2048 bits son débiles, y uno de 1024 bits o menos "
            "(de grado exportación) está al alcance de la precomputación (Logjam, CVE-2015-4000)."
        ),
    },
    "find.tls_weak_dh_params.rem": {
        "en": "Use a 2048-bit or larger DH group, or disable DHE and prefer ECDHE.",
        "es": "Usa un grupo DH de 2048 bits o más, o deshabilita DHE y prefiere ECDHE.",
    },
    "find.tls_0rtt_enabled.title": {
        "en": "0-RTT early data enabled",
        "es": "Datos tempranos 0-RTT habilitados",
    },
    "find.tls_0rtt_enabled.desc": {
        "en": (
            "The TLS 1.3 server offers 0-RTT early data, which a network attacker can capture and "
            "replay (RFC 8446 appendix E.5); a replayed non-idempotent request can repeat its "
            "side effect."
        ),
        "es": (
            "El servidor TLS 1.3 ofrece datos tempranos 0-RTT, que un atacante de red puede "
            "capturar y reproducir (RFC 8446 apéndice E.5); una petición no idempotente "
            "reproducida puede repetir su efecto."
        ),
    },
    "find.tls_0rtt_enabled.rem": {
        "en": "Accept 0-RTT only for idempotent requests, or disable early data.",
        "es": "Acepta 0-RTT solo para peticiones idempotentes, o deshabilita los datos tempranos.",
    },
    "find.sslv2_export_ciphers.title": {
        "en": "SSL 2.0 with export ciphers",
        "es": "SSL 2.0 con cifrados de exportación",
    },
    "find.sslv2_export_ciphers.desc": {
        "en": (
            "The server speaks SSL 2.0 and offers 40-bit export ciphers, which turns DROWN "
            "(CVE-2016-0800) from possible into practical -- an attacker can decrypt a captured "
            "TLS_RSA session in hours."
        ),
        "es": (
            "El servidor habla SSL 2.0 y ofrece cifrados de exportación de 40 bits, lo que "
            "convierte DROWN (CVE-2016-0800) de posible en práctico: un atacante puede descifrar "
            "una sesión TLS_RSA capturada en horas."
        ),
    },
    "find.sslv2_export_ciphers.rem": {
        "en": "Disable SSL 2.0 entirely.",
        "es": "Deshabilita SSL 2.0 por completo.",
    },
    "find.ocsp_must_staple_violated.title": {
        "en": "Must-staple certificate is not stapled",
        "es": "Certificado must-staple sin grapar",
    },
    "find.ocsp_must_staple_violated.desc": {
        "en": (
            "The certificate is marked OCSP must-staple (RFC 7633) but the server did not staple "
            "a response, so clients that enforce it will refuse the connection."
        ),
        "es": (
            "El certificado está marcado como OCSP must-staple (RFC 7633) pero el servidor no "
            "grapó una respuesta, así que los clientes que lo exijan rechazarán la conexión."
        ),
    },
    "find.ocsp_must_staple_violated.rem": {
        "en": "Enable OCSP stapling, or reissue the certificate without must-staple.",
        "es": "Habilita el grapado OCSP, o reemite el certificado sin must-staple.",
    },
    "find.tls_compression.title": {
        "en": "TLS compression enabled (CRIME)",
        "es": "Compresión TLS habilitada (CRIME)",
    },
    "find.tls_compression.desc": {
        "en": (
            "The server agreed to compress the TLS record layer, which leaks secrets such as "
            "session cookies through the CRIME side channel (CVE-2012-4929)."
        ),
        "es": (
            "El servidor accedió a comprimir la capa de registro TLS, lo que filtra secretos como "
            "las cookies de sesión por el canal lateral CRIME (CVE-2012-4929)."
        ),
    },
    "find.tls_compression.rem": {
        "en": "Disable TLS-level compression.",
        "es": "Deshabilita la compresión a nivel de TLS.",
    },
    # HTTP-layer findings (http_layer.py)
    "find.http_csp_unsafe_inline.title": {
        "en": "CSP allows inline scripts",
        "es": "La CSP permite scripts en línea",
    },
    "find.http_csp_unsafe_inline.desc": {
        "en": (
            "The Content-Security-Policy lets scripts run inline ('unsafe-inline') with no nonce "
            "or hash to restrict them, so an injected <script> executes -- defeating most of the "
            "XSS protection a CSP is meant to provide."
        ),
        "es": (
            "La Content-Security-Policy deja ejecutar scripts en línea ('unsafe-inline') sin un "
            "nonce ni un hash que los restrinja, así que un <script> inyectado se ejecuta y anula "
            "casi toda la protección contra XSS que una CSP debería dar."
        ),
    },
    "find.http_csp_unsafe_inline.rem": {
        "en": (
            "Drop 'unsafe-inline' and allow specific scripts with a per-response nonce or a hash."
        ),
        "es": (
            "Quita 'unsafe-inline' y permite scripts concretos con un nonce por respuesta o un "
            "hash."
        ),
    },
    "find.http_csp_unsafe_eval.title": {
        "en": "CSP allows eval()",
        "es": "La CSP permite eval()",
    },
    "find.http_csp_unsafe_eval.desc": {
        "en": (
            "The Content-Security-Policy allows 'unsafe-eval', so string-to-code paths (eval, new "
            "Function, setTimeout(string)) run -- a wider attack surface for injected script."
        ),
        "es": (
            "La Content-Security-Policy permite 'unsafe-eval', así que las vías de cadena a código "
            "(eval, new Function, setTimeout(string)) se ejecutan: una superficie de ataque mayor "
            "para el script inyectado."
        ),
    },
    "find.http_csp_unsafe_eval.rem": {
        "en": "Remove 'unsafe-eval' and refactor code that compiles strings.",
        "es": "Elimina 'unsafe-eval' y refactoriza el código que compila cadenas.",
    },
    "find.http_csp_broad_script_src.title": {
        "en": "CSP allows scripts from any host",
        "es": "La CSP permite scripts desde cualquier host",
    },
    "find.http_csp_broad_script_src.desc": {
        "en": (
            "The script sources include an over-broad value (a bare wildcard, a scheme-only "
            "source, or data:), so a script from essentially any origin is allowed and the policy "
            "does little to contain XSS."
        ),
        "es": (
            "Las fuentes de scripts incluyen un valor demasiado amplio (un comodín a secas, una "
            "fuente de solo esquema, o data:), así que se permite un script de prácticamente "
            "cualquier origen y la política apenas contiene el XSS."
        ),
    },
    "find.http_csp_broad_script_src.rem": {
        "en": "List the specific origins scripts may load from instead of a wildcard or scheme.",
        "es": "Enumera los orígenes concretos desde los que pueden cargarse scripts en vez de un "
        "comodín o un esquema.",
    },
    "find.http_cleartext.title": {
        "en": "Unencrypted HTTP (no TLS)",
        "es": "HTTP sin cifrar (sin TLS)",
    },
    "find.http_cleartext.desc": {
        "en": (
            "The server answers over plain HTTP with no TLS at all, so every request and response "
            "-- credentials, cookies, tokens, page content -- travels in cleartext, open to any "
            "eavesdropper on the path and to tampering. Anything layered on it (a WebSocket, "
            "HTTP/2) is exposed the same way."
        ),
        "es": (
            "El servidor responde por HTTP en claro sin TLS alguno, así que cada petición y "
            "respuesta -- credenciales, cookies, tokens, contenido de la página -- viaja en "
            "claro, expuesta a cualquier fisgón de la ruta y a manipulación. Todo lo que se apoye "
            "encima (un WebSocket, HTTP/2) queda expuesto igual."
        ),
    },
    "find.http_cleartext.rem": {
        "en": "Serve the site over HTTPS and redirect HTTP to it, with HSTS.",
        "es": "Sirve el sitio por HTTPS y redirige HTTP hacia él, con HSTS.",
    },
    "find.http_no_hsts.title": {
        "en": "No HSTS",
        "es": "Sin HSTS",
    },
    "find.http_no_hsts.desc": {
        "en": (
            "The endpoint does not send a Strict-Transport-Security header, so a browser will "
            "still try plaintext HTTP and can be stripped down to it."
        ),
        "es": (
            "El extremo no envía la cabecera Strict-Transport-Security, así que un navegador "
            "seguirá intentando HTTP en claro y puede ser degradado a él."
        ),
    },
    "find.http_no_hsts.rem": {
        "en": "Send Strict-Transport-Security with a max-age of at least 180 days.",
        "es": "Envía Strict-Transport-Security con un max-age de al menos 180 días.",
    },
    "find.http_weak_hsts.title": {
        "en": "Short HSTS max-age",
        "es": "max-age de HSTS demasiado corto",
    },
    "find.http_weak_hsts.desc": {
        "en": "HSTS is set but max-age={max_age} is under 180 days.",
        "es": "HSTS está puesto pero max-age={max_age} es inferior a 180 días.",
    },
    "find.http_weak_hsts.rem": {
        "en": "Raise the HSTS max-age to at least 15552000 (180 days).",
        "es": "Sube el max-age de HSTS a al menos 15552000 (180 días).",
    },
    "find.http_hsts_no_subdomains.title": {
        "en": "HSTS without includeSubDomains",
        "es": "HSTS sin includeSubDomains",
    },
    "find.http_hsts_no_subdomains.desc": {
        "en": (
            "HSTS is set but omits includeSubDomains, so subdomains are not covered by the policy "
            "(and it cannot be added to the browser preload list)."
        ),
        "es": (
            "HSTS está puesto pero omite includeSubDomains, así que los subdominios no quedan "
            "cubiertos por la política (y no puede añadirse a la lista de precarga del navegador)."
        ),
    },
    "find.http_hsts_no_subdomains.rem": {
        "en": "Add includeSubDomains to the Strict-Transport-Security header.",
        "es": "Añade includeSubDomains a la cabecera Strict-Transport-Security.",
    },
    "find.http_hsts_preload_ineligible.title": {
        "en": "HSTS preload token but the policy is ineligible",
        "es": "Token de precarga de HSTS pero la política no es elegible",
    },
    "find.http_hsts_preload_ineligible.desc": {
        "en": (
            "The HSTS header carries the preload token, but the policy does not meet the "
            "preload-list requirements (a max-age of at least one year and includeSubDomains), so "
            "the token is ignored and the site is not actually preloaded -- a false sense of "
            "protection for first, un-cached visits."
        ),
        "es": (
            "La cabecera HSTS lleva el token preload, pero la política no cumple los requisitos de "
            "la lista de precarga (un max-age de al menos un año e includeSubDomains), así que el "
            "token se ignora y el sitio no está realmente precargado: una falsa sensación de "
            "protección en las primeras visitas sin caché."
        ),
    },
    "find.http_hsts_preload_ineligible.rem": {
        "en": (
            "Set max-age to at least 31536000 and includeSubDomains, then submit the domain to the "
            "preload list."
        ),
        "es": (
            "Pon max-age a al menos 31536000 e includeSubDomains, y luego envía el dominio a la "
            "lista de precarga."
        ),
    },
    "find.http_no_https_redirect.title": {
        "en": "Cleartext HTTP is not redirected to HTTPS",
        "es": "El HTTP en claro no se redirige a HTTPS",
    },
    "find.http_no_https_redirect.desc": {
        "en": (
            "The server answers plain HTTP on port 80 without redirecting to HTTPS, so a "
            "browser's first, un-cached request travels in cleartext -- open to eavesdropping and "
            "to being kept on HTTP (SSL stripping) before HSTS can take effect."
        ),
        "es": (
            "El servidor responde por HTTP en claro en el puerto 80 sin redirigir a HTTPS, así "
            "que la primera petición sin caché de un navegador viaja en claro: expuesta a escucha "
            "y a quedarse en HTTP (SSL stripping) antes de que HSTS pueda surtir efecto."
        ),
    },
    "find.http_no_https_redirect.rem": {
        "en": (
            "Redirect all HTTP (port 80) traffic to HTTPS with a 301, and serve HSTS over the "
            "HTTPS response."
        ),
        "es": (
            "Redirige todo el tráfico HTTP (puerto 80) a HTTPS con un 301, y sirve HSTS en la "
            "respuesta HTTPS."
        ),
    },
    "find.http_subresource_no_sri.title": {
        "en": "Cross-origin subresource without Subresource Integrity",
        "es": "Subrecurso de origen cruzado sin Subresource Integrity",
    },
    "find.http_subresource_no_sri.desc": {
        "en": (
            "The page loads a script or stylesheet from another origin without an integrity "
            "attribute, so if that host (or the connection to it) is compromised its code runs in "
            "this page's origin with nothing to detect the tampering."
        ),
        "es": (
            "La página carga un script o una hoja de estilos de otro origen sin un atributo "
            "integrity, así que si ese host (o la conexión a él) se ve comprometido su código se "
            "ejecuta en el origen de esta página sin nada que detecte la manipulación."
        ),
    },
    "find.http_subresource_no_sri.rem": {
        "en": (
            'Add an integrity="sha384-..." (with crossorigin) attribute to cross-origin <script> '
            "and stylesheet <link> tags."
        ),
        "es": (
            'Añade un atributo integrity="sha384-..." (con crossorigin) a las etiquetas <script> '
            "y <link> de hojas de estilo de origen cruzado."
        ),
    },
    "find.http_cors_credentialed.title": {
        "en": "CORS reflects any origin with credentials",
        "es": "CORS refleja cualquier origen con credenciales",
    },
    "find.http_cors_credentialed.desc": {
        "en": (
            "The server echoed an arbitrary Origin in Access-Control-Allow-Origin and also sent "
            "Access-Control-Allow-Credentials: true, so any site a victim visits can read this "
            "origin's authenticated responses (their session included)."
        ),
        "es": (
            "El servidor reflejó un Origin arbitrario en Access-Control-Allow-Origin y además "
            "envió Access-Control-Allow-Credentials: true, así que cualquier sitio que visite la "
            "víctima puede leer las respuestas autenticadas de este origen (su sesión incluida)."
        ),
    },
    "find.http_cors_credentialed.rem": {
        "en": (
            "Never pair credentials with a reflected or dynamic origin; allow only a fixed list "
            "of trusted origins."
        ),
        "es": (
            "Nunca combines credenciales con un origen reflejado o dinámico; permite solo una "
            "lista fija de orígenes de confianza."
        ),
    },
    "find.http_cors_open.title": {
        "en": "CORS allows any origin to read responses",
        "es": "CORS permite a cualquier origen leer las respuestas",
    },
    "find.http_cors_open.desc": {
        "en": (
            "Access-Control-Allow-Origin is a wildcard or reflects any origin, so any site can "
            "read this endpoint's responses -- fine for genuinely public data, a leak if the "
            "responses are ever user-specific."
        ),
        "es": (
            "Access-Control-Allow-Origin es un comodín o refleja cualquier origen, así que "
            "cualquier sitio puede leer las respuestas de este extremo: bien para datos "
            "genuinamente públicos, una fuga si las respuestas son alguna vez específicas del"
            " usuario."
        ),
    },
    "find.http_cors_open.rem": {
        "en": "Restrict Access-Control-Allow-Origin to the origins that need it.",
        "es": "Restringe Access-Control-Allow-Origin a los orígenes que lo necesiten.",
    },
    "find.http_xcto_ineffective.title": {
        "en": "X-Content-Type-Options is set but not 'nosniff'",
        "es": "X-Content-Type-Options está puesto pero no es 'nosniff'",
    },
    "find.http_xcto_ineffective.desc": {
        "en": (
            "The header is present but its value is not 'nosniff', so browsers still MIME-sniff "
            "responses -- the content-type confusion the header exists to stop is not actually "
            "prevented, and the header reads as protection that is not there."
        ),
        "es": (
            "La cabecera está presente pero su valor no es 'nosniff', así que los navegadores "
            "siguen haciendo MIME-sniffing de las respuestas: la confusión de content-type que la "
            "cabecera existe para evitar no se impide en realidad, y la cabecera aparenta una "
            "protección que no está."
        ),
    },
    "find.http_xcto_ineffective.rem": {
        "en": "Set X-Content-Type-Options: nosniff (exactly that value).",
        "es": "Pon X-Content-Type-Options: nosniff (exactamente ese valor).",
    },
    "find.http_xfo_ineffective.title": {
        "en": "X-Frame-Options is set to a value modern browsers ignore",
        "es": "X-Frame-Options tiene un valor que los navegadores modernos ignoran",
    },
    "find.http_xfo_ineffective.desc": {
        "en": (
            "The value is neither DENY nor SAMEORIGIN (e.g. the deprecated ALLOW-FROM), so "
            "Chrome, Firefox and Safari ignore it and the page can still be framed -- "
            "clickjacking is not prevented, and no CSP frame-ancestors covers it either."
        ),
        "es": (
            "El valor no es DENY ni SAMEORIGIN (p. ej. el obsoleto ALLOW-FROM), así que Chrome, "
            "Firefox y Safari lo ignoran y la página aún puede enmarcarse: no se impide el "
            "clickjacking, y tampoco lo cubre ninguna frame-ancestors de CSP."
        ),
    },
    "find.http_xfo_ineffective.rem": {
        "en": "Use X-Frame-Options: DENY or SAMEORIGIN, or a CSP frame-ancestors directive.",
        "es": "Usa X-Frame-Options: DENY o SAMEORIGIN, o una directiva frame-ancestors de CSP.",
    },
    "find.http_insecure_cookie.title": {
        "en": "Cookie without the Secure flag",
        "es": "Cookie sin el atributo Secure",
    },
    "find.http_insecure_cookie.desc": {
        "en": (
            "A cookie is set without Secure, so it can ride an accidental plaintext request and "
            "leak."
        ),
        "es": (
            "Se establece una cookie sin Secure, así que puede viajar en una petición en claro "
            "accidental y filtrarse."
        ),
    },
    "find.http_insecure_cookie.rem": {
        "en": "Add the Secure flag (and HttpOnly and SameSite) to every cookie.",
        "es": "Añade el atributo Secure (y HttpOnly y SameSite) a cada cookie.",
    },
    "find.http_cookie_no_httponly.title": {
        "en": "Cookie without HttpOnly",
        "es": "Cookie sin HttpOnly",
    },
    "find.http_cookie_no_httponly.desc": {
        "en": (
            "A cookie is set without HttpOnly, so client-side script can read it -- a session "
            "cookie so exposed is stealable through cross-site scripting."
        ),
        "es": (
            "Se establece una cookie sin HttpOnly, así que el script del lado del cliente puede "
            "leerla: una cookie de sesión así expuesta se puede robar mediante cross-site "
            "scripting."
        ),
    },
    "find.http_cookie_no_httponly.rem": {
        "en": "Add HttpOnly to cookies that scripts do not need to read.",
        "es": "Añade HttpOnly a las cookies que los scripts no necesiten leer.",
    },
    "find.http_cookie_weak_samesite.title": {
        "en": "Cookie without an effective SameSite",
        "es": "Cookie sin un SameSite efectivo",
    },
    "find.http_cookie_weak_samesite.desc": {
        "en": (
            "A cookie is set without SameSite (or with SameSite=None but no Secure), so it rides "
            "cross-site requests -- a CSRF exposure."
        ),
        "es": (
            "Se establece una cookie sin SameSite (o con SameSite=None pero sin Secure), así que "
            "viaja en peticiones de sitio cruzado: una exposición a CSRF."
        ),
    },
    "find.http_cookie_weak_samesite.rem": {
        "en": "Set SameSite=Lax or Strict (SameSite=None requires Secure).",
        "es": "Pon SameSite=Lax o Strict (SameSite=None requiere Secure).",
    },
    "find.http_cookie_prefix_invalid.title": {
        "en": "Cookie name prefix guarantee not met",
        "es": "No se cumple la garantía del prefijo del nombre de la cookie",
    },
    "find.http_cookie_prefix_invalid.desc": {
        "en": (
            "A cookie uses a __Secure- or __Host- name prefix but breaks its contract, so a "
            "browser rejects it: __Secure- requires Secure; __Host- also requires Path=/ and no "
            "Domain."
        ),
        "es": (
            "Una cookie usa un prefijo de nombre __Secure- o __Host- pero rompe su contrato, así "
            "que un navegador la rechaza: __Secure- requiere Secure; __Host- requiere además "
            "Path=/ y sin Domain."
        ),
    },
    "find.http_cookie_prefix_invalid.rem": {
        "en": (
            "Honour the prefix: __Secure- needs Secure; __Host- needs Secure, Path=/ and no Domain."
        ),
        "es": (
            "Respeta el prefijo: __Secure- necesita Secure; __Host- necesita Secure, Path=/ y "
            "sin Domain."
        ),
    },
    "find.http_mixed_active.title": {
        "en": "Active mixed content over http://",
        "es": "Contenido mixto activo por http://",
    },
    "find.http_mixed_active.desc": {
        "en": (
            "The HTTPS page loads active resources (scripts, stylesheets, iframes or form "
            "targets) over plain http://. Browsers block these -- breaking the page -- and where "
            "a browser does not, an on-path attacker can inject code into the page's own origin."
        ),
        "es": (
            "La página HTTPS carga recursos activos (scripts, hojas de estilo, iframes o destinos "
            "de formulario) por http:// en claro. Los navegadores los bloquean -- rompiendo la "
            "página -- y donde un navegador no lo hace, un atacante en la ruta puede inyectar "
            "código en el propio origen de la página."
        ),
    },
    "find.http_mixed_active.rem": {
        "en": (
            "Serve every subresource over https:// (a protocol-relative or relative URL also "
            "inherits the secure scheme)."
        ),
        "es": (
            "Sirve cada subrecurso por https:// (una URL relativa al protocolo o relativa también "
            "hereda el esquema seguro)."
        ),
    },
    "find.http_mixed_passive.title": {
        "en": "Passive mixed content over http://",
        "es": "Contenido mixto pasivo por http://",
    },
    "find.http_mixed_passive.desc": {
        "en": (
            "The HTTPS page loads images or media over plain http://. Browsers warn on or upgrade "
            "these; until fixed, the resources can be watched or swapped by an on-path attacker."
        ),
        "es": (
            "La página HTTPS carga imágenes o medios por http:// en claro. Los navegadores avisan "
            "de ellos o los actualizan; hasta que se corrija, un atacante en la ruta puede "
            "observarlos o sustituirlos."
        ),
    },
    "find.http_mixed_passive.rem": {
        "en": "Serve images and media over https:// as well.",
        "es": "Sirve también las imágenes y los medios por https://.",
    },
    # Missing security-header findings: distinct title each, shared desc/rem template.
    "find.http_no_csp.title": {
        "en": "No Content-Security-Policy",
        "es": "Sin Content-Security-Policy",
    },
    "find.http_no_xcto.title": {
        "en": "No X-Content-Type-Options: nosniff",
        "es": "Sin X-Content-Type-Options: nosniff",
    },
    "find.http_no_xfo.title": {
        "en": "No X-Frame-Options",
        "es": "Sin X-Frame-Options",
    },
    "find.http_no_referrer_policy.title": {
        "en": "No Referrer-Policy",
        "es": "Sin Referrer-Policy",
    },
    "find.missing_header.desc": {
        "en": "The response has no {header} header.",
        "es": "La respuesta no lleva la cabecera {header}.",
    },
    "find.missing_header.rem": {
        "en": "Send a {header} header.",
        "es": "Envía una cabecera {header}.",
    },
    # HTTP/2, SSE, WebSocket findings
    "find.http2_high_concurrency.title": {
        "en": "HTTP/2 permits many concurrent streams",
        "es": "HTTP/2 permite muchos flujos simultáneos",
    },
    "find.http2_high_concurrency.desc": {
        "en": (
            "The server advertises {advertised} concurrent streams; an unbounded or very high "
            "limit is what the Rapid Reset attack (CVE-2023-44487) amplifies into a DoS."
        ),
        "es": (
            "El servidor anuncia {advertised} flujos simultáneos; un límite ilimitado o muy alto "
            "es lo que el ataque Rapid Reset (CVE-2023-44487) amplifica hasta una denegación de "
            "servicio."
        ),
    },
    "find.http2_high_concurrency.rem": {
        "en": "Cap SETTINGS_MAX_CONCURRENT_STREAMS (e.g. 100-250); limit resets.",
        "es": "Limita SETTINGS_MAX_CONCURRENT_STREAMS (p. ej. 100-250); limita los reinicios.",
    },
    "find.http2_high_concurrency.no_limit": {
        "en": "no limit",
        "es": "sin límite",
    },
    "find.sse_reflected_origin.title": {
        "en": "Event stream reflects an arbitrary Origin",
        "es": "El flujo de eventos refleja un Origin arbitrario",
    },
    "find.sse_reflected_origin.desc": {
        "en": (
            "The SSE endpoint echoed a foreign Origin into Access-Control-Allow-Origin, so any "
            "site can open the stream in a visitor's browser and read it -- with credentials, "
            "that leaks the events cross-site."
        ),
        "es": (
            "El extremo SSE reflejó un Origin ajeno en Access-Control-Allow-Origin, así que "
            "cualquier sitio puede abrir el flujo en el navegador de un visitante y leerlo: "
            "con credenciales, eso filtra los eventos entre sitios."
        ),
    },
    "find.sse_reflected_origin.rem": {
        "en": "Reflect Access-Control-Allow-Origin only for allow-listed origins.",
        "es": "Refleja Access-Control-Allow-Origin solo para orígenes de la lista permitida.",
    },
    "find.wss_open_origin.title": {
        "en": "WebSocket accepts a cross-site Origin",
        "es": "El WebSocket acepta un Origin de sitio cruzado",
    },
    "find.wss_open_origin.desc": {
        "en": (
            "The endpoint completed a WebSocket handshake for a foreign Origin, so a malicious "
            "page can open a socket in a victim's browser and ride their cookies -- cross-site "
            "WebSocket hijacking (CSWSH)."
        ),
        "es": (
            "El extremo completó una negociación de WebSocket para un Origin ajeno, así que "
            "una página maliciosa puede abrir un socket en el navegador de una víctima y "
            "aprovechar sus cookies: secuestro de WebSocket entre sitios (CSWSH)."
        ),
    },
    "find.wss_open_origin.rem": {
        "en": "Validate the Origin header against an allow-list before upgrading.",
        "es": "Valida la cabecera Origin contra una lista permitida antes de actualizar.",
    },
    # Active-probe vulnerabilities (scanner.py); name/description, id/severity stay English.
    "find.heartbleed.name": {
        "en": "Heartbleed",
        "es": "Heartbleed",
    },
    "find.heartbleed.desc": {
        "en": "A malformed heartbeat makes the server return its own memory (CVE-2014-0160).",
        "es": "Un latido mal formado hace que el servidor devuelva su propia memoria "
        "(CVE-2014-0160).",
    },
    # What each active probe SAW, in the report's language. The probe modules are low
    # level and translator-free, so they write these in English and scanner.py maps
    # them back through here -- otherwise the one line that proves the vulnerability
    # would be the one line of English in a Spanish audit.
    "find.heartbleed.evidence": {
        "en": "The server leaked {count} bytes of its own memory to a one-byte heartbeat",
        "es": "El servidor filtró {count} bytes de su propia memoria con un latido de un byte",
    },
    # What a passive observation SAW, the evidence of the vulnerability it matches.
    "vuln.evidence.reflects_input": {
        "en": "The page echoes the request's query string",
        "es": "La página devuelve la cadena de consulta de la petición",
    },
    "vuln.evidence.dhe_key_reuse": {
        "en": "The same DHE public value in two handshakes",
        "es": "El mismo valor público DHE en dos negociaciones",
    },
    "find.ccs_injection.evidence": {
        "en": "An early ChangeCipherSpec was accepted and the session stayed open",
        "es": "Se aceptó un ChangeCipherSpec prematuro y la sesión siguió abierta",
    },
    "find.robot.evidence": {
        "en": "The server tells valid PKCS#1 padding from invalid (a Bleichenbacher oracle)",
        "es": "El servidor distingue el relleno PKCS#1 válido del inválido "
        "(un oráculo de Bleichenbacher)",
    },
    "find.renegotiation.evidence": {
        "en": "The server began a new handshake: it takes renegotiation from the client",
        "es": "El servidor inició una negociación nueva: acepta la renegociación del cliente",
    },
    "find.ccs_injection.name": {
        "en": "OpenSSL CCS injection",
        "es": "Inyección CCS de OpenSSL",
    },
    "find.ccs_injection.desc": {
        "en": (
            "The server accepts an early ChangeCipherSpec, so a man-in-the-middle can force weak "
            "keys (CVE-2014-0224)."
        ),
        "es": (
            "El servidor acepta un ChangeCipherSpec temprano, así que un hombre en el medio puede "
            "forzar claves débiles (CVE-2014-0224)."
        ),
    },
    "find.robot.name": {
        "en": "ROBOT (Bleichenbacher oracle)",
        "es": "ROBOT (oráculo de Bleichenbacher)",
    },
    "find.robot.desc": {
        "en": (
            "The server's RSA key exchange distinguishes valid from invalid PKCS#1 padding, a "
            "Bleichenbacher oracle: a patient attacker can decrypt a recorded session or forge a "
            "signature with the server's key (ROBOT, 2017)."
        ),
        "es": (
            "El intercambio de claves RSA del servidor distingue el relleno PKCS#1 válido del "
            "inválido, un oráculo de Bleichenbacher: un atacante paciente puede descifrar una "
            "sesión grabada o falsificar una firma con la clave del servidor (ROBOT, 2017)."
        ),
    },
    "find.insecure_renegotiation.name": {
        "en": "Insecure client-initiated renegotiation",
        "es": "Renegociación insegura iniciada por el cliente",
    },
    "find.insecure_renegotiation.desc": {
        "en": (
            "The server renegotiates on client request without RFC 5746 secure renegotiation, so "
            "a man-in-the-middle can prefix chosen plaintext to the client's request "
            "(CVE-2009-3555)."
        ),
        "es": (
            "El servidor renegocia a petición del cliente sin la renegociación segura de RFC "
            "5746, así que un hombre en el medio puede anteponer texto en claro elegido a la "
            "petición del cliente (CVE-2009-3555)."
        ),
    },
    "find.client_renegotiation.name": {
        "en": "Client-initiated renegotiation allowed",
        "es": "Renegociación iniciada por el cliente permitida",
    },
    "find.client_renegotiation.desc": {
        "en": (
            "The server honours client-initiated renegotiation. It is secure (RFC 5746), but a "
            "client can force repeated expensive handshakes, an amplification surface for denial "
            "of service (CVE-2011-1473)."
        ),
        "es": (
            "El servidor atiende la renegociación iniciada por el cliente. Es segura (RFC "
            "5746), pero un cliente puede forzar negociaciones caras repetidas, una "
            "superficie de amplificación para la denegación de servicio (CVE-2011-1473)."
        ),
    },
    # -- conformance: why a rule failed, or why it could not be checked ---------
    "cmp.not_permitted": {"en": "not in the permitted set", "es": "fuera del conjunto permitido"},
    "cmp.subject.ocsp_stapling": {"en": "OCSP stapling", "es": "grapado OCSP"},
    "cmp.disallowed": {"en": "explicitly disallowed", "es": "prohibido expresamente"},
    "cmp.disallowed_tags": {"en": "disallowed: {tags}", "es": "prohibido: {tags}"},
    "cmp.not_authorised": {
        "en": "not in the authorised set",
        "es": "fuera del conjunto autorizado",
    },
    "cmp.below_bits": {
        "en": "below the required {bits} bits",
        "es": "por debajo de los {bits} bits exigidos",
    },
    "cmp.sha1": {
        "en": "SHA-1 (or weaker) signature",
        "es": "firma SHA-1 (o más débil)",
    },
    "cmp.effective_strength": {
        "en": "{bits}-bit effective security strength",
        "es": "fuerza de seguridad efectiva de {bits} bits",
    },
    "cmp.no_hsts": {"en": "HSTS header is not set", "es": "no envía la cabecera HSTS"},
    "cmp.hsts_max_age": {
        "en": "max-age {got} below the required {bits}",
        "es": "max-age {got}, por debajo del mínimo exigido de {bits}",
    },
    "cmp.no_stapling": {
        "en": "the server did not staple an OCSP response",
        "es": "el servidor no grapó ninguna respuesta OCSP",
    },
    "cmp.local_category": {
        "en": "classified {category} by the local policy",
        "es": "clasificado {category} por la política local",
    },
    "cmp.unv.active": {
        # No flag named: the same reason reaches the web report, where there is no
        # --active to type (the active-probes notice says how, for each surface).
        "en": "forbids vulnerabilities only the active probes confirm (Heartbleed, CCS "
              "injection, ROBOT), and they were not sent",
        "es": "prohíbe vulnerabilidades que solo confirman las sondas activas (Heartbleed, "
              "inyección de CCS, ROBOT), y no se lanzaron",
    },
    "cmp.unv.revocation": {
        "en": "requires a certificate that is not revoked, and the revocation of the chain "
              "was not asked (the active probes did not run)",
        "es": "exige un certificado no revocado, y no se preguntó por la revocación de la "
              "cadena (no se lanzaron las sondas activas)",
    },
    "cmp.unv.revocation_unknown": {
        "en": "requires a certificate that is not revoked, and the revocation of a "
              "certificate in the chain could not be established",
        "es": "exige un certificado no revocado, y no se pudo establecer la revocación de un "
              "certificado de la cadena",
    },
    "cmp.unv.unmeasured": {
        "en": "a rule of this profile depends on {what}, which the scan could not measure",
        "es": "una regla de este perfil depende de {what}, que el escaneo no pudo medir",
    },
    "cmp.unv.no_protocols": {
        "en": "no protocol versions were negotiated",
        "es": "no se negoció ninguna versión de protocolo",
    },
    "cmp.unv.ciphers": {
        "en": "requires specific cipher suites and none were observed",
        "es": "exige suites de cifrado concretas y no se observó ninguna",
    },
    "cmp.unv.groups": {
        "en": "requires specific key-exchange groups and none were observed",
        "es": "exige grupos de intercambio de claves concretos y no se observó ninguno",
    },
    "cmp.unv.signatures": {
        "en": "requires specific signature algorithms and none were observed",
        "es": "exige algoritmos de firma concretos y no se observó ninguno",
    },
    "cmp.unv.certificate": {
        "en": "requires certificate properties and no leaf certificate was captured",
        "es": "exige propiedades del certificado y no se capturó ningún certificado de entidad",
    },


    "cmp.unv.key_size": {
        "en": (
            "requires a minimum certificate key size and the key of {subject} is of a type or "
            "size that could not be established"
        ),
        "es": (
            "exige un tamaño mínimo de clave de certificado y la clave de {subject} es de un tipo "
            "o tamaño que no se pudo establecer"
        ),
    },
    "cmp.key_type_not_allowed": {
        "en": "key type not authorised (allowed: {allowed})",
        "es": "tipo de clave no autorizado (permitidos: {allowed})",
    },
    "cmp.key_type_required": {
        "en": "no certificate of a required key type (at least one of: {required})",
        "es": "ningún certificado de un tipo de clave exigido (al menos uno de: {required})",
    },
    "cmp.signature_not_allowed": {
        "en": "certificate signature algorithm not authorised",
        "es": "algoritmo de firma del certificado no autorizado",
    },
    "cmp.invalid_certificate": {
        "en": "the certificate does not validate",
        "es": "el certificado no es válido",
    },
    "cmp.unv.trust": {
        "en": "requires a valid certificate and its trust was not checked (no trust store)",
        "es": (
            "exige un certificado válido y no se comprobó su confianza (sin almacén de "
            "confianza)"
        ),
    },
    "cmp.unv.dh": {
        "en": (
            "requires DHE groups of at least {bits} bits and the size of the server's could not "
            "be established"
        ),
        "es": (
            "exige grupos DHE de al menos {bits} bits y no se pudo establecer el tamaño del del "
            "servidor"
        ),
    },
    "cmp.compression": {
        "en": "TLS compression enabled",
        "es": "compresión TLS activada",
    },
    "cmp.unv.compression": {
        "en": "forbids TLS compression and it could not be established",
        "es": "prohíbe la compresión TLS y no se pudo establecer",
    },
    "cmp.renegotiation": {
        "en": "no secure renegotiation (RFC 5746)",
        "es": "sin renegociación segura (RFC 5746)",
    },
    "cmp.unv.renegotiation": {
        "en": "requires secure renegotiation (RFC 5746) and it could not be established",
        "es": "exige renegociación segura (RFC 5746) y no se pudo establecer",
    },
    "cmp.vulnerability": {
        "en": "confirmed {severity} vulnerability",
        "es": "vulnerabilidad confirmada de nivel {severity}",
    },
    "cmp.unv.sha1": {
        "en": (
            "forbids SHA-1 certificate signatures and the signature algorithm could not be "
            "established"
        ),
        "es": (
            "prohíbe las firmas SHA-1 en certificados y no se pudo establecer el algoritmo de "
            "firma"
        ),
    },
    "cmp.unv.strength": {
        "en": "requires at least {bits}-bit security strength and it could not be established",
        "es": "exige una fuerza de seguridad de al menos {bits} bits y no se pudo establecer",
    },
    "cmp.unv.hsts": {
        "en": "requires HSTS and the HTTP layer was not reached",
        "es": "exige HSTS y no se alcanzó la capa HTTP",
    },
    "cmp.unv.stapling": {
        "en": "requires OCSP stapling and it could not be determined",
        "es": "exige grapado OCSP y no se pudo determinar",
    },
    "cmp.unv.local": {
        "en": "measures against the local policy and nothing was assessed",
        "es": "mide contra la política local y no se evaluó nada",
    },
    # -- plugins: the runner's own prose, and the built-in plugins' overlay --------
    # A built-in plugin keeps its English literals (so the plugin interface stays
    # literal for third parties); the runner takes plg.<id>.name/.description/
    # .remediation from here when the key exists. <id> is the plugin id in lower
    # case with '-' as '_'.
    "plg.error.title": {"en": "Plugin {id} failed", "es": "El plugin {id} ha fallado"},
    "plg.undetermined.title": {"en": "{name}: not determined", "es": "{name}: sin determinar"},
    "plg.undetermined.needs": {"en": "Needs {needs}.", "es": "Necesita {needs}."},
    "plg.undetermined.more_data": {"en": "more data", "es": "más datos"},
    "plg.caa_issuer_not_authorised.name": {
        "en": "Certificate issuer may not be authorised by CAA",
        "es": "Puede que la CAA no autorice al emisor del certificado",
    },
    "plg.caa_issuer_not_authorised.description": {
        "en": (
            "The domain's CAA policy authorises specific CAs, but the certificate was issued by "
            "a well-known CA whose identifiers are not among them -- a possible stale policy or "
            "a mis-issuance. Heuristic (matched by issuer name), reported as an observation only."
        ),
        "es": (
            "La política CAA del dominio autoriza a CA concretas, pero el certificado lo emitió "
            "una CA conocida cuyos identificadores no están entre ellas: puede ser una política "
            "desactualizada o una emisión indebida. Es una heurística (por el nombre del emisor) "
            "y se informa solo como observación."
        ),
    },
    "plg.caa_issuer_not_authorised.remediation": {
        "en": (
            "Confirm the issuing CA is intended; if so, add its CAA identifier to the "
            "issue/issuewild records, otherwise investigate how the certificate was issued."
        ),
        "es": (
            "Confirma que la CA emisora es la prevista; si lo es, añade su identificador CAA a "
            "los registros issue/issuewild; si no, investiga cómo se emitió el certificado."
        ),
    },
    "plg.caa_issuer_not_authorised.issuer": {"en": "Issuer {issuer}", "es": "Emisor {issuer}"},
    "plg.caa_issuer_not_authorised.authorises": {
        "en": "CAA authorises: {allowed}",
        "es": "La CAA autoriza: {allowed}",
    },
    "plg.client_simulation.name": {
        "en": "Client compatibility (simulated)",
        "es": "Compatibilidad con clientes (simulada)",
    },
    "plg.client_simulation.description": {
        "en": (
            "Well-known clients that could not complete a handshake with this server, from an "
            "approximate model of each client's protocol and cipher-family support. Turning "
            "away an obsolete client is often intended; this only makes the trade-off visible."
        ),
        "es": (
            "Clientes conocidos que no podrían completar un saludo TLS con este servidor, según "
            "un modelo aproximado de las versiones de protocolo y familias de cifrado que admite "
            "cada uno. Rechazar a un cliente obsoleto suele ser intencionado; esto solo hace "
            "visible el compromiso."
        ),
    },
    "plg.client_simulation.remediation": {
        "en": (
            "If a client that must be supported cannot connect, offer a protocol version and "
            "cipher family it accepts; if it is an obsolete client, no action is needed."
        ),
        "es": (
            "Si un cliente que debe seguir funcionando no puede conectar, ofrece una versión de "
            "protocolo y una familia de cifrado que acepte; si es un cliente obsoleto, no hace "
            "falta hacer nada."
        ),
    },
    "plg.client_simulation.no_shared_protocol": {
        "en": "{client}: no shared protocol version",
        "es": "{client}: ninguna versión de protocolo en común",
    },
    "plg.client_simulation.no_shared_cipher": {
        "en": "{client}: no shared cipher (needs another key type/suite)",
        "es": "{client}: ningún cifrado en común (necesita otro tipo de clave u otra suite)",
    },
    "plg.client_simulation.client_modern": {
        "en": "Modern browsers (Chrome/Firefox/Edge/Safari)",
        "es": "Navegadores modernos (Chrome/Firefox/Edge/Safari)",
    },
    "plg.client_simulation.client_openssl_102": {
        "en": "OpenSSL 1.0.2 / older curl",
        "es": "OpenSSL 1.0.2 / curl antiguo",
    },
    "plg.shared_certificate.name": {
        "en": "This certificate is shared with another scanned server",
        "es": "Este certificado lo comparte otro servidor escaneado",
    },
    "plg.shared_certificate.description": {
        "en": (
            "The same certificate (same SHA-256 fingerprint) is presented by more than one "
            "server in this scan. It is often deliberate -- one certificate on a load-balanced "
            "fleet -- but it means the private key is shared: whoever extracts it from any one "
            "of those servers can impersonate all of them."
        ),
        "es": (
            "El mismo certificado (misma huella SHA-256) lo presenta más de un servidor de este "
            "escaneo. Suele ser deliberado (un certificado para todo un parque con balanceo de "
            "carga), pero implica que la clave privada está compartida: quien la extraiga de "
            "cualquiera de esos servidores puede suplantarlos a todos."
        ),
    },
    "plg.shared_certificate.remediation": {
        "en": (
            "If the sharing is intentional (a load balancer, or one service at several "
            "addresses), nothing need change. If it is not, issue a separate certificate and "
            "key per server, so that compromising one does not compromise the rest."
        ),
        "es": (
            "Si compartirlo es intencionado (un balanceador, o un servicio en varias "
            "direcciones), no hay que cambiar nada. Si no lo es, emite un certificado y una "
            "clave distintos por servidor, de modo que comprometer uno no comprometa el resto."
        ),
    },
    "plg.shared_certificate.also_presented_by": {
        "en": "Also presented by: {peers}",
        "es": "También lo presentan: {peers}",
    },
    # -- --explain: what a thing is, how it is judged, and who says so ---------
    # Four questions and one heading each. The headings are the contract of the
    # answer, so they are named rather than composed; everything under them is
    # the tool's own catalogues, already in the reader's language.
    "exp.sec.what": {"en": "What it is", "es": "Qué es"},
    "exp.sec.judged": {"en": "How it is judged, and why", "es": "Cómo se juzga y por qué"},
    "exp.sec.who_says": {"en": "Who says so", "es": "Quién lo dice"},
    "exp.sec.quote": {"en": "What they say", "es": "La cita"},
    "exp.unknown": {
        "en": (
            "error: '{name}' is not an identifier this tool knows. What it does know is "
            "listed by --show-policy (algorithms and shapes), --list-vulnerabilities and "
            "--list-profiles."
        ),
        "es": (
            "error: '{name}' no es un identificador que esta herramienta conozca. Lo que "
            "sí conoce lo listan --show-policy (algoritmos y etiquetas), "
            "--list-vulnerabilities y --list-profiles."
        ),
    },
    "exp.none_say": {
        "en": "No profile shipped with this tool rules on it.",
        "es": "Ninguna normativa de las incluidas se pronuncia sobre esto.",
    },
    "exp.err.format": {
        "en": (
            "error: --format {name} describes a scan, and an explanation is not one; "
            "--explain renders as {valid}"
        ),
        "es": (
            "error: --format {name} describe un escaneo, y una explicación no lo es; "
            "--explain se presenta como {valid}"
        ),
    },
    "exp.heading": {"en": "{id}  [{kind}]", "es": "{id}  [{kind}]"},
    "exp.html.title": {
        "en": "Explanation of identifiers",
        "es": "Explicación de identificadores",
    },
    # The kind of thing an identifier turned out to name.
    "exp.kind.cipher_suite": {"en": "cipher suite", "es": "suite de cifrado"},
    "exp.kind.cipher_tag": {
        "en": "cipher-suite shape",
        "es": "etiqueta de suite de cifrado",
    },
    "exp.kind.protocol": {"en": "protocol version", "es": "versión de protocolo"},
    "exp.kind.group": {"en": "key-exchange group", "es": "grupo de intercambio de claves"},
    "exp.kind.signature": {"en": "signature algorithm", "es": "algoritmo de firma"},
    "exp.kind.finding": {"en": "finding", "es": "hallazgo"},
    "exp.kind.vulnerability": {"en": "vulnerability", "es": "vulnerabilidad"},
    "exp.kind.profile": {"en": "compliance profile", "es": "perfil de conformidad"},
    # "What it is": the labels of the facts each kind carries.
    "exp.fact.name": {"en": "Name", "es": "Nombre"},
    "exp.fact.openssl": {"en": "OpenSSL name", "es": "Nombre en OpenSSL"},
    "exp.fact.tags": {"en": "Shape", "es": "Forma"},
    "exp.fact.bits": {"en": "Security strength (bits)", "es": "Fortaleza (bits)"},
    "exp.fact.post_quantum": {"en": "Post-quantum", "es": "Poscuántico"},
    "exp.fact.severity": {"en": "Severity", "es": "Gravedad"},
    "exp.fact.references": {"en": "References", "es": "Referencias"},
    "exp.fact.edition": {"en": "Edition", "es": "Edición"},
    "exp.fact.profile_kind": {"en": "Measured as", "es": "Se mide como"},
    "exp.fact.reference": {"en": "Passage encoded", "es": "Pasaje codificado"},
    "exp.fact.url": {"en": "Published at", "es": "Publicado en"},
    "exp.value.yes": {"en": "yes", "es": "sí"},
    "exp.tag": {"en": "{tag} ({category})", "es": "{tag} ({category})"},
    # "How it is judged": the policy's verdict on it, and the rules it encodes.
    "exp.judged.category": {"en": "Category: {category}", "es": "Categoría: {category}"},
    "exp.judged.score": {
        "en": "Scores {score} out of 100 in its class.",
        "es": "Puntúa {score} sobre 100 en su clase.",
    },
    "exp.judged.remediation": {"en": "What to do: {text}", "es": "Qué hacer: {text}"},
    "exp.rule.detects_protocols": {
        "en": "Detected on protocol version",
        "es": "Se detecta en la versión de protocolo",
    },
    "exp.rule.detects_tags": {
        "en": "Detected on cipher-suite shape",
        "es": "Se detecta en la forma de suite",
    },
    "exp.rule.protocols_allow": {
        "en": "Protocol versions permitted",
        "es": "Versiones de protocolo permitidas",
    },
    "exp.rule.protocols_disallow": {
        "en": "Protocol versions forbidden",
        "es": "Versiones de protocolo prohibidas",
    },
    "exp.rule.cipher_suites_allow": {
        "en": "Cipher suites authorised",
        "es": "Suites de cifrado autorizadas",
    },
    "exp.rule.cipher_tags_disallow": {
        "en": "Cipher-suite shapes forbidden",
        "es": "Formas de suite prohibidas",
    },
    "exp.rule.groups_allow": {
        "en": "Key-exchange groups permitted",
        "es": "Grupos de intercambio permitidos",
    },
    "exp.rule.groups_disallow": {
        "en": "Key-exchange groups forbidden",
        "es": "Grupos de intercambio prohibidos",
    },
    "exp.rule.signatures_allow": {
        "en": "Signature algorithms permitted",
        "es": "Algoritmos de firma permitidos",
    },
    "exp.rule.signatures_disallow": {
        "en": "Signature algorithms forbidden",
        "es": "Algoritmos de firma prohibidos",
    },
    "exp.rule.min_rsa_bits": {
        "en": "Smallest RSA key accepted (bits)",
        "es": "Clave RSA mínima admitida (bits)",
    },
    "exp.rule.min_ec_bits": {
        "en": "Smallest elliptic-curve key accepted (bits)",
        "es": "Clave de curva elíptica mínima admitida (bits)",
    },
    "exp.rule.disallow_sha1": {
        "en": "Forbids a certificate in the path signed with SHA-1 or weaker",
        "es": "Prohíbe un certificado de la ruta firmado con SHA-1 o más débil",
    },
    "exp.rule.certificate_key_types": {
        "en": "Certificate key types authorised",
        "es": "Tipos de clave de certificado autorizados",
    },
    "exp.rule.certificate_required_key_types": {
        "en": "Certificate key types at least one leaf must have",
        "es": "Tipos de clave que al menos una hoja tiene que tener",
    },
    "exp.rule.certificate_signatures": {
        "en": "Certificate signature algorithms authorised",
        "es": "Algoritmos de firma de certificado autorizados",
    },
    "exp.rule.require_valid_certificate": {
        "en": "Requires a certificate that validates (trusted, current, for this name)",
        "es": "Exige un certificado válido (de confianza, vigente, para este nombre)",
    },
    "exp.rule.min_dh_bits": {
        "en": "Smallest DHE group accepted (bits)",
        "es": "Grupo DHE mínimo admitido (bits)",
    },
    "exp.rule.forbid_compression": {
        "en": "Forbids TLS compression",
        "es": "Prohíbe la compresión TLS",
    },
    "exp.rule.require_secure_renegotiation": {
        "en": "Requires secure renegotiation (RFC 5746)",
        "es": "Exige la renegociación segura (RFC 5746)",
    },
    "exp.rule.forbid_vulnerabilities": {
        "en": "Forbids a confirmed vulnerability of severity",
        "es": "Prohíbe una vulnerabilidad confirmada de gravedad",
    },
    "exp.rule.min_strength": {
        "en": "Least effective security strength accepted (bits)",
        "es": "Fortaleza efectiva mínima admitida (bits)",
    },
    "exp.rule.require_hsts": {"en": "Requires HSTS", "es": "Exige HSTS"},
    "exp.rule.hsts_min_age": {
        "en": "Shortest HSTS max-age accepted (seconds)",
        "es": "max-age de HSTS mínimo admitido (segundos)",
    },
    "exp.rule.require_ocsp_stapling": {
        "en": "Requires OCSP stapling",
        "es": "Exige el grapado OCSP",
    },
    "exp.rule.forbid_local_categories": {
        "en": "Forbids any algorithm this tool's policy places in",
        "es": "Prohíbe todo algoritmo que la política de esta herramienta clasifique como",
    },
    # "Who says so": one line per standard that rules on the subject.
    "exp.stance.allow": {"en": "Permits it", "es": "Lo permite"},
    "exp.stance.require": {"en": "Requires it", "es": "Lo exige"},
    "exp.stance.forbid": {"en": "Forbids it", "es": "Lo prohíbe"},
    "exp.stance.publish": {"en": "Published by", "es": "Lo publica"},
    "exp.who.line": {
        "en": "{stance}: {source}  [{id}]",
        "es": "{stance}: {source}  [{id}]",
    },
    # "What they say": the standard's own words, and where to find them.
    "exp.quote.source": {
        "en": "{source} — {location} (rule: {rule})",
        "es": "{source} — {location} (regla: {rule})",
    },
    "exp.quote.source_bare": {"en": "{source} — {location}", "es": "{source} — {location}"},
    "exp.quote.text": {"en": "“{text}”", "es": "«{text}»"},
    # The quotation the source itself quotes, one level in: English goes to the
    # single mark, Spanish to the double one inside its guillemets.
    "exp.quote.inner": {
        # The single curly mark IS the English inner quotation here, the glyph
        # itself and not a stand-in for an accent, so the confusable check is off.
        "en": "‘{text}’",  # noqa: RUF001
        "es": "“{text}”",
    },
    # -- errors raised by the library, named by key ------------------------
    # The target grammar (``targets.py``) and the policy loader (``policy.py``)
    # reject what they cannot understand. Neither may compose the complaint: a
    # module that validates input does not know who will read it, or in what
    # language, and a sentence built there is also the only handle a caller has
    # on the error, which makes matching text the only way to tell one refusal
    # from another. So each raises a ``TranslatableError`` naming one of these
    # keys, with the offending data as arguments, and the printer -- the command
    # line, the wizard -- renders it here. The English text stays on the
    # exception as a fallback for whoever uses the package without a translator.
    "err.target.empty": {"en": "empty target", "es": "objetivo vacío"},
    "err.target.no_ports": {
        "en": "no port numbers in '{value}'",
        "es": "no hay ningún número de puerto en '{value}'",
    },
    # A target that is not one (R23): what was typed, then why, the same form for every
    # one; the reason never repeats the target.
    "err.target.invalid": {
        "en": "'{spec}' is not a valid target ({reason})",
        "es": "'{spec}' no es un objetivo válido ({reason})",
    },
    "err.target.invalid_at": {
        "en": "'{spec}' is not a valid target ({reason}, at {source})",
        "es": "'{spec}' no es un objetivo válido ({reason}, en {source})",
    },
    "err.target.bad_ports": {
        "en": "invalid -p '{value}': {reason}",
        "es": "-p no válido '{value}': {reason}",
    },
    "err.target.path_control": {
        "en": "the path has a control character or a line break",
        "es": "la ruta tiene un carácter de control o un salto de línea",
    },
    "err.target.bad_sni": {
        "en": "invalid server name (--sni): {sni}",
        "es": "nombre de servidor no válido (--sni): {sni}",
    },
    "err.target.bad_name": {"en": "invalid host name", "es": "nombre de host no válido"},
    "err.target.unbalanced": {
        "en": "unbalanced '['",
        "es": "corchete '[' sin cerrar",
    },
    "err.target.after_bracket": {
        "en": "unexpected text after ']'",
        "es": "sobra texto tras ']'",
    },
    "err.target.no_port": {
        "en": "missing port number after ':'",
        "es": "falta el número de puerto tras ':'",
    },
    "err.target.bad_port": {
        "en": "invalid port '{port}'",
        "es": "puerto no válido '{port}'",
    },
    "err.target.port_range": {"en": "port out of range", "es": "puerto fuera de rango"},
    "err.trust.missing": {
        "en": "no such CA bundle: {path}",
        "es": "no existe el fichero de CA: {path}",
    },
    "err.trust.unreadable": {
        "en": "cannot read the CA bundle {path}: {reason}",
        "es": "no se puede leer el fichero de CA {path}: {reason}",
    },
    "err.trust.no_roots": {
        "en": "the CA bundle {path} holds no certificate to trust",
        "es": "el fichero de CA {path} no tiene ningún certificado en el que confiar",
    },
    "err.target.not_text": {
        "en": "a character is not text (a lone surrogate)",
        "es": "un carácter no es texto (un sustituto suelto)",
    },
    "err.target.not_text_any": {
        "en": "a target has a character that is not text (a lone surrogate)",
        "es": "un objetivo tiene un carácter que no es texto (un sustituto suelto)",
    },
    "err.target.file_unreadable": {
        "en": "cannot read the targets file {path}: {reason}",
        "es": "no se puede leer el fichero de objetivos {path}: {reason}",
    },
    # Why a file could not be read or written (norm 59): a common system error in
    # the reader's words, any other with the system's text in parentheses.
    "err.file.missing": {"en": "does not exist", "es": "no existe"},
    "err.file.denied": {"en": "permission denied", "es": "permiso denegado"},
    "err.file.directory": {"en": "is a directory", "es": "es un directorio"},
    "err.file.not_directory": {
        "en": "part of the path is not a directory",
        "es": "una parte de la ruta no es un directorio",
    },
    "err.file.no_space": {"en": "no space left on the device",
                          "es": "no queda espacio en el dispositivo"},
    "err.file.read_only": {"en": "the file system is read-only",
                           "es": "el sistema de ficheros es de solo lectura"},
    "err.file.name_too_long": {"en": "the name is too long", "es": "el nombre es demasiado largo"},
    "err.file.loop": {"en": "too many levels of symbolic links",
                      "es": "demasiados niveles de enlaces simbólicos"},
    "err.file.os_other": {"en": "system error ({detail})", "es": "error del sistema ({detail})"},
    "err.file.not_json": {
        "en": "is not valid JSON (line {line}, column {column})",
        "es": "no es JSON válido (línea {line}, columna {column})",
    },
    "err.file.not_json_plain": {
        "en": "is not JSON this tool can read",
        "es": "no es JSON que esta herramienta sepa leer",
    },
    "err.file.not_utf8": {"en": "is not UTF-8 text", "es": "no es texto UTF-8"},
    # A number of more digits than Python converts (R21-04): the reason, not "not JSON".
    "err.file.number_too_long": {"en": "the number is too long",
                                 "es": "el número es demasiado largo"},
    "err.file.too_deep": {"en": "nests too many levels", "es": "anida demasiados niveles"},
    "err.file.not_object": {"en": "is not a JSON object", "es": "no es un objeto JSON"},
    # A value of a type its field cannot hold, by the field's path in the document: the
    # same words for a policy, a report, a baseline and a history (R21-03).
    "err.field.type": {
        "en": "the field '{field}' holds a value of a type that is not expected",
        "es": "el campo '{field}' tiene un valor de un tipo que no se espera",
    },
    # A saved report that --compare or --reanalyse cannot use, each saying which
    # operation it is: a reanalysis has no baseline (R18-01).
    # Why a saved target is not one of this tool's (R22): said after the sentence of the
    # report it is in, the same for --compare and --reanalyse.
    "err.report.not_report": {
        "en": "does not look like a report of this tool",
        "es": "no parece un informe de esta herramienta",
    },
    "err.policy.schema": {
        "en": "unsupported schema_version {found}",
        "es": "schema_version {found} no admitida",
    },
    "err.report.schema_absent": {
        "en": "has no schema_version",
        "es": "no lleva schema_version",
    },
    "err.report.schema": {
        "en": "unsupported schema_version {found}",
        "es": "schema_version {found} no admitida",
    },
    "err.report.port_range": {
        "en": "{field}: port out of range",
        "es": "{field}: puerto fuera de rango",
    },
    "err.compare.shape_reason": {
        "en": "cannot read the reference report: {reason}",
        "es": "no se puede leer el informe de referencia: {reason}",
    },
    "err.compare.unreadable": {
        "en": "cannot read the reference report {path}: {reason}",
        "es": "no se puede leer el informe de referencia {path}: {reason}",
    },
    "err.compare.not_report": {
        "en": "cannot read the reference report {path}: does not look like a report of this tool",
        "es": (
            "no se puede leer el informe de referencia {path}: no parece un informe de esta "
            "herramienta"
        ),
    },
    # The same refusal for a baseline handed over in memory (no file to name).
    "err.reanalyse.unreadable": {
        "en": "cannot read the report to reanalyse {path}: {reason}",
        "es": "no se puede leer el informe a reanalizar {path}: {reason}",
    },
    "err.reanalyse.not_report": {
        "en": (
            "cannot read the report to reanalyse {path}: does not look like a report of this "
            "tool"
        ),
        "es": (
            "no se puede leer el informe a reanalizar {path}: no parece un informe de esta "
            "herramienta"
        ),
    },
    "err.history.read": {
        "en": "cannot read the history file {path}: {reason}",
        "es": "no se puede leer el fichero de histórico {path}: {reason}",
    },
    "err.history.field": {
        "en": (
            "cannot read the history file {path}: the field '{field}' holds a value of a type "
            "that is not expected"
        ),
        "es": (
            "no se puede leer el fichero de histórico {path}: el campo '{field}' tiene un "
            "valor de un tipo que no se espera"
        ),
    },
    "err.history.write": {
        "en": "cannot write the history file {path}: {reason}",
        "es": "no se puede escribir el fichero de histórico {path}: {reason}",
    },
    "err.policy.unreadable": {
        "en": "cannot read the policy {path}: {reason}",
        "es": "no se puede leer la política {path}: {reason}",
    },
    "err.policy.shape": {
        "en": "cannot read the policy {path}: does not have the shape of a scoring policy",
        "es": (
            "no se puede leer la política {path}: no tiene la forma de una política de "
            "puntuación"
        ),
    },
    # A member of the policy of another type: the field, by its path in the file, in
    # the words every input file of this tool uses (R21-03).
    "err.policy.type.field": {
        "en": "the field '{field}' holds a value of a type that is not expected",
        "es": "el campo '{field}' tiene un valor de un tipo que no se espera",
    },
    # Of the right type, out of its range.
    "err.policy.type.score": {
        "en": "field '{field}' must be a whole number from 0 to 100, or null",
        "es": "el campo '{field}' tiene que ser un número entero de 0 a 100, o null",
    },
    "err.policy.type.whole": {
        "en": "field '{field}' must be a whole number from 0 to 1000000",
        "es": "el campo '{field}' tiene que ser un número entero de 0 a 1000000",
    },
    "err.policy.type.positive": {
        "en": "field '{field}' must be a whole number from 1 to 1000000",
        "es": "el campo '{field}' tiene que ser un número entero de 1 a 1000000",
    },
    "err.policy.type.pair": {
        "en": "field '{field}' must be a list of two values",
        "es": "el campo '{field}' tiene que ser una lista de dos valores",
    },
    "err.policy.no_grades": {
        "en": "policy has no grade scale",
        "es": "la política no trae escala de notas",
    },
    "err.policy.bad_severity": {
        "en": "vulnerability {id}: '{value}' is not a valid severity",
        "es": "vulnerabilidad {id}: '{value}' no es una severidad válida",
    },
    "err.policy.detection_shape": {
        "en": "vulnerability {id}: malformed detection rule ({detail})",
        "es": "vulnerabilidad {id}: regla de detección mal formada ({detail})",
    },
    "err.policy.grade_order": {
        "en": "the grade scale must go from the best grade to the worst, each with a numeric 'min'",
        "es": (
            "la escala de notas tiene que ir de la mejor a la peor, cada una con un «min» numérico"
        ),
    },
    "err.policy.grade_floor": {
        "en": "the lowest grade of the scale must start at 0, not at {value}",
        "es": "la nota más baja de la escala tiene que empezar en 0, no en {value}",
    },
    "err.policy.unknown_cap": {
        "en": (
            "grade cap '{name}' is not a condition the tool evaluates; the conditions are: {names}"
        ),
        "es": (
            "el tope «{name}» no es una condición que la herramienta evalúe; "
            "las condiciones son: {names}"
        ),
    },
    "err.policy.cap_grade": {
        "en": "grade cap '{name}' caps at '{value}', which is not a grade of the scale",
        "es": "el tope «{name}» limita a «{value}», que no es una nota de la escala",
    },
    "err.policy.detection_node": {
        "en": "vulnerability {id}: each detection node needs exactly one of {keys}",
        "es": "vulnerabilidad {id}: cada nodo de detección necesita exactamente uno de {keys}",
    },
    # One per kind of entry, because the kind is a word and a word gets
    # translated; the identifier and the category written for it are data.
    "err.policy.category.protocol": {
        "en": "protocol '{name}': '{value}' is not a valid category",
        "es": "protocolo '{name}': '{value}' no es una categoría válida",
    },
    "err.policy.category.group": {
        "en": "group '{name}': '{value}' is not a valid category",
        "es": "grupo '{name}': '{value}' no es una categoría válida",
    },
    "err.policy.category.signature": {
        "en": "signature '{name}': '{value}' is not a valid category",
        "es": "firma '{name}': '{value}' no es una categoría válida",
    },
    "err.policy.category.cipher_tag": {
        "en": "cipher tag '{name}': '{value}' is not a valid category",
        "es": "etiqueta de cifrado '{name}': '{value}' no es una categoría válida",
    },
    # -- the HTML report, served by the web front end ------------------------
    "rep.cond.trust_off": {
        "en": (
            "Chain validation: off (--no-trust). Whether each certificate chains to a trusted "
            "root was not checked, so CERT-UNTRUSTED and the certificate_invalid cap it brings "
            "were not evaluated: a grade here can be higher than the certificate deserves."
        ),
        "es": (
            "Validación de la cadena: desactivada (--no-trust). No se comprobó si cada "
            "certificado encadena con una raíz de confianza, así que CERT-UNTRUSTED y el tope "
            "certificate_invalid que conlleva no se evaluaron: una nota aquí puede ser más alta "
            "de lo que merece el certificado."
        ),
    },
    "rep.cond.trust_empty": {
        "en": (
            "Chain validation: the trust store has no usable root, so whether each certificate "
            "chains to a trusted root was not checked."
        ),
        "es": (
            "Validación de la cadena: el almacén de confianza no tiene ninguna raíz utilizable, "
            "así que no se comprobó si cada certificado encadena con una raíz de confianza."
        ),
    },
    "rep.cond.profiles_unassessed": {
        "en": (
            "Standards not assessed on any target: {profiles}; no target they apply to "
            "could be scanned."
        ),
        "es": (
            "Normativas sin evaluar en ningún objetivo: {profiles}; no se pudo escanear "
            "ningún objetivo al que se apliquen."
        ),
    },
    # The reason a standard asked for has no verdict when no target it applies to was
    # scanned: the JSON's and the CSV's ``detail``, after the "not verified: " mark.
    "rep.cond.profile_unassessed_reason": {
        "en": "no target it applies to could be scanned",
        "es": "no se pudo escanear ningún objetivo al que se aplique",
    },
    "rep.cond.incomplete": {
        "en": (
            "Incomplete scan: not everything could be measured on {targets}; their grade is "
            "marked incomplete and their verdict cannot read as secure or acceptable."
        ),
        "es": (
            "Escaneo incompleto: no se pudo medir todo en {targets}; su nota va marcada como "
            "incompleta y su veredicto no puede ser seguro ni aceptable."
        ),
    },
    "rep.html.active_off_title": {
        "en": "Active probes: not run.",
        "es": "Sondas activas: no lanzadas.",
    },
    "rep.html.active_off_cli": {
        "en": (
            "Heartbleed, ROBOT, CCS injection and insecure renegotiation were not "
            "checked: they are not assessed, which is not the same as passed. Scan "
            "again with --active, only against servers you may test, to check them."
        ),
        "es": (
            "Heartbleed, ROBOT, la inyección de CCS y la renegociación insegura no se "
            "han comprobado: quedan sin evaluar, que no es lo mismo que superadas. "
            "Vuelve a escanear con --active, solo contra servidores que puedas probar, "
            "para comprobarlas."
        ),
    },
    "rep.html.active_off_web": {
        "en": (
            "Heartbleed, ROBOT, CCS injection and insecure renegotiation were not "
            "checked: they are not assessed, which is not the same as passed. On this "
            "web front end they are switched on by whoever runs it, not from the form."
        ),
        "es": (
            "Heartbleed, ROBOT, la inyección de CCS y la renegociación insegura no se "
            "han comprobado: quedan sin evaluar, que no es lo mismo que superadas. En "
            "esta web las activa quien la administra, no el formulario."
        ),
    },
    "rep.html.conformance_not_evaluated_web": {
        "en": (
            "Standards conformance: not assessed. Pick one or more standards in the "
            "form (or «All standards») and scan again."
        ),
        "es": (
            "Conformidad con normativas: sin evaluar. Elige una o varias "
            "normativas en el formulario (o «Todas las normativas») y vuelve a escanear."
        ),
    },
    # -- web front end: refusals ---------------------------------------------
    # The API answers {error_code, message}: the code is the part of the key
    # after "web.err." (stable, for programs) and the message is this text in
    # the language the request asked for.
    "web.err.body_not_object": {
        "en": "The request body must be a JSON object",
        "es": "El cuerpo de la petición tiene que ser un objeto JSON",
    },
    "web.err.bad_json": {
        "en": "The request body is not valid JSON ({detail})",
        "es": "El cuerpo de la petición no es JSON válido ({detail})",
    },
    "web.err.not_a_list": {
        "en": "'{name}' must be a list of strings",
        "es": "'{name}' tiene que ser una lista de textos",
    },
    "web.err.list_too_long": {
        "en": "'{name}' has {n} entries; at most {cap} allowed",
        "es": "'{name}' tiene {n} elementos; se admiten {cap} como mucho",
    },
    "web.err.inventory_not_text": {
        "en": "'inventory' must be text",
        "es": "'inventory' tiene que ser texto",
    },
    "web.err.bad_sni": {
        "en": "{reason}",
        "es": "{reason}",
    },
    "web.err.not_text": {
        "en": "'{name}' must be text",
        "es": "'{name}' tiene que ser texto",
    },
    "web.err.inventory_lines": {
        "en": "The inventory has more than {cap} lines",
        "es": "El inventario tiene más de {cap} líneas",
    },
    "web.err.nothing_to_scan": {
        "en": "Nothing to scan: give at least one target or an inventory",
        "es": "No hay nada que escanear: indica al menos un objetivo o un inventario",
    },
    "web.err.not_a_number": {
        "en": "'{name}' must be a number",
        "es": "'{name}' tiene que ser un número",
    },
    "web.err.out_of_range": {
        "en": "'{name}' must be between {low} and {high}",
        "es": "'{name}' tiene que estar entre {low} y {high}",
    },
    "web.err.not_whole": {
        "en": "'{name}' must be a whole number, or absent",
        "es": "'{name}' tiene que ser un número entero, o no venir",
    },
    "web.err.bad_family": {
        "en": "'family' must be one of auto, 4, 6",
        "es": "'family' tiene que ser auto, 4 o 6",
    },
    "web.err.bad_ports": {
        "en": "'port' must be a port number or a comma-separated list: {detail}",
        "es": "'port' tiene que ser un puerto o una lista separada por comas: {detail}",
    },
    "web.err.bad_length": {
        "en": "Invalid Content-Length",
        "es": "Content-Length no válido",
    },
    "web.err.body_too_large": {
        "en": "Request body over {cap} bytes",
        "es": "El cuerpo de la petición pasa de {cap} bytes",
    },
    "web.err.private_target": {
        "en": (
            "Target '{host}' resolves to a private or reserved address, "
            "which this deployment refuses to scan"
        ),
        "es": (
            "El objetivo '{host}' resuelve a una dirección privada o reservada, "
            "y este despliegue no las escanea"
        ),
    },
    "web.err.private_dns": {
        "en": (
            "DNS server '{host}' is a private or reserved address, "
            "which this deployment refuses to query"
        ),
        "es": (
            "El servidor DNS '{host}' es una dirección privada o reservada, "
            "y este despliegue no las consulta"
        ),
    },
    "web.err.bad_dns": {
        "en": (
            "DNS server '{host}' is not a valid address or does not resolve, so this "
            "deployment cannot check where it points"
        ),
        "es": (
            "El servidor DNS '{host}' no es una dirección válida o no resuelve, así que "
            "este despliegue no puede comprobar adónde apunta"
        ),
    },
    "web.err.unknown_profile": {
        "en": "Unknown profile '{id}'",
        "es": "Normativa desconocida: '{id}'",
    },
    "web.err.policy": {
        "en": "The policy could not be loaded: {detail}",
        "es": "No se pudo cargar la política: {detail}",
    },
    "web.err.inventory_stage": {
        "en": "Could not stage the inventory",
        "es": "No se pudo preparar el inventario",
    },
    "web.err.bad_targets": {
        "en": "Invalid targets: {detail}",
        "es": "Objetivos no válidos: {detail}",
    },
    "web.err.no_valid_target": {
        "en": "Nothing to scan: no valid target survived parsing",
        "es": "No hay nada que escanear: ningún objetivo es válido",
    },
    "web.err.too_many_targets": {
        "en": "More than {cap} targets in total",
        "es": "Más de {cap} objetivos en total",
    },
    "web.err.busy": {
        "en": "Scans already running: {n}; try again shortly",
        "es": "Escaneos en marcha: {n}; prueba de nuevo en un momento",
    },
    "web.err.no_capacity": {
        "en": "Could not start the scan; the server is out of capacity",
        "es": "No se pudo empezar el escaneo; el servidor no tiene capacidad",
    },
    "web.err.unknown_format": {
        "en": "Unknown format '{name}'; valid: {valid}",
        "es": "Formato desconocido: '{name}'; los válidos son: {valid}",
    },
    "web.err.not_found": {
        "en": "Not found",
        "es": "No existe",
    },
    "web.err.no_such_scan": {
        "en": "No such scan (the server keeps only the last {n})",
        "es": "Ese escaneo no existe (el servidor guarda solo los últimos {n})",
    },
    "web.err.not_ready": {
        "en": "The scan has no report yet",
        "es": "El escaneo aún no tiene informe",
    },
    "web.err.unauthorised": {
        "en": "Missing or wrong X-Auth-Token",
        "es": "Falta X-Auth-Token o no es el correcto",
    },
    "web.err.abandoned": {
        "en": "The scan was cancelled and did not stop within {seconds} s: it was abandoned "
              "and its place freed",
        "es": "El escaneo se canceló y no se detuvo en {seconds} s: se abandonó y se liberó "
              "su plaza",
    },
    "web.err.scan_failed": {
        "en": "The scan failed: {detail}",
        "es": "El escaneo falló: {detail}",
    },
    # -- web front end: the synthetic "every standard" choice ----------------
    "web.profile.all": {
        "en": "every standard this tool ships",
        "es": "todas las normativas que trae la herramienta",
    },
    # -- web front end: what each download is --------------------------------
    "web.fmt.console": {
        "en": "The report as the terminal shows it, as plain text.",
        "es": "El informe tal como sale en el terminal, en texto plano.",
    },
    "web.fmt.text": {
        "en": "A plain-text document with its own header: to archive or attach.",
        "es": "Un documento de texto con su propia cabecera: para archivar o adjuntar.",
    },
    "web.fmt.html": {
        "en": "The report shown on this page, as a self-contained file.",
        "es": "El informe que ves en esta página, en un fichero autocontenido.",
    },
    "web.fmt.json": {
        "en": "Everything observed and judged, for programs, --reanalyse and --compare.",
        "es": "Todo lo observado y valorado, para programas, --reanalyse y --compare.",
    },
    "web.fmt.csv": {
        "en": "One row per finding, for a spreadsheet or an issue tracker.",
        "es": "Una fila por hallazgo, para una hoja de cálculo o un gestor de incidencias.",
    },
    "web.fmt.sarif": {
        "en": "SARIF 2.1.0 findings, for code-scanning dashboards and CI.",
        "es": "Hallazgos en SARIF 2.1.0, para paneles de análisis y CI.",
    },
    "web.fmt.inventory": {
        "en": (
            "Inventory of the cryptography in use (PCI DSS v4.0.1, requirement 12.3.3), "
            "in Markdown."
        ),
        "es": (
            "Inventario de la criptografía en uso (PCI DSS v4.0.1, requisito 12.3.3), "
            "en Markdown."
        ),
    },
    "web.fmt.inventory-csv": {
        "en": "One row per server: protocols, certificate and expiry, for a CMDB.",
        "es": "Una fila por servidor: protocolos, certificado y caducidad, para una CMDB.",
    },
    "web.fmt.openmetrics": {
        "en": "Metrics in OpenMetrics text, for Prometheus.",
        "es": "Métricas en texto OpenMetrics, para Prometheus.",
    },
}
