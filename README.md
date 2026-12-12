# SOC Detection & Triage Pipeline

[![CI](https://github.com/ncypherr/soc-detection-triage-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/ncypherr/soc-detection-triage-pipeline/actions/workflows/ci.yml) [![Demo en vivo](https://img.shields.io/badge/demo-en%20vivo-e0e1e5?labelColor=111114)](https://ncypherr.github.io/soc-detection-triage-pipeline/)

Pipeline de Detection-as-Code para Linux: una cadena de ataque simulada, cinco reglas Sigma con exclusiones de falsos positivos, un validador que mide aciertos y errores, y un triage automatizado que termina en un informe de incidente. Corre en local con Python, sin red, sin máquinas virtuales y sin API keys. Una consola web de un solo archivo, con la identidad visual de SaintSec, reúne los resultados como en un SOC. **Demo en vivo, sin instalar nada: https://ncypherr.github.io/soc-detection-triage-pipeline/**

> **Laboratorio con datos sintéticos.** Los eventos, las IP (rangos de documentación `198.51.100.0/24` y `203.0.113.0/24`), el hash y la inteligencia de amenazas son inventados. No hay malware ni sistemas reales. Las reglas están ajustadas a este escenario; en un entorno real habría que recalibrarlas con telemetría propia.

## Escenario

Un portal PHP en `web01` (nginx + PHP-FPM) permite subir archivos sin restricciones. El atacante sube un web shell, hace reconocimiento, descarga un payload, abre una reverse shell, escala a root con una regla `sudo` sobre `find` y deja persistencia en cron. Mapeo revisado contra MITRE ATT&CK v20.

| Paso | Evento | Qué se observa | Técnicas |
|---|---|---|---|
| 1 | ATK-001 | POST a `/portal/upload.php` desde `203[.]0[.]113[.]66` | T1190 |
| 2 | ATK-002 | `php-fpm` escribe `uploads/avatar_8f3a.php` | T1505.003 |
| 3 | ATK-003 | `id; uname -a` lanzado por `php-fpm` | T1059.004, T1033, T1082 |
| 4 | ATK-004 | `cat /etc/passwd; sudo -n -l` | T1087.001, T1033, T1069.001 |
| 5 | ATK-005 | `curl` descarga `/tmp/.cache-upd` y le da permiso de ejecución | T1105, T1222.002, T1564.001 |
| 6 | ATK-006 | `bash -i >& /dev/tcp/...` (reverse shell) | T1059.004 |
| 7 | ATK-007 | Conexión de `bash` a `198[.]51[.]100[.]23:4444` | T1095 |
| 8 | ATK-008 | `sudo find ... -exec /bin/sh -p` como `www-data` | T1548.003 |
| 9 | ATK-009 | root crea `/etc/cron.d/system-cache-update` | T1053.003, T1036.005 |
| 10 | ATK-010 | cron ejecuta `/tmp/.cache-upd` como root | T1053.003, T1564.001 |

`telemetry/benign_baseline.json` suma 25 eventos legítimos hechos para parecerse al ataque: `php-fpm` lanzando shells (correo, miniaturas, health checks), `sudo` de administradores y de Ansible, una recarga de PHP-FPM con `sudo` desde una tarea programada, `/dev/tcp` en un chequeo de base de datos, archivos en `/etc/cron.d` creados por `dpkg` y por Ansible, un editor AppImage montado en una carpeta oculta de `/tmp` y la caché de plantillas de PHP escrita como `.php` fuera de `uploads/`. Cada evento trae un campo `ground_truth` que solo sirve para medir: ni las reglas ni el triage lo leen.

```text
telemetry/*.json ---> detections/rules/*.yml ---> detections/validate_detection.py
       |                        |                    (mide TP, FN, FP, TN)
       |                        v
       +-----------> automation/triage_enricher.py <--- automation/threat_intel_mock.json
                                |
                                v
                  incident-reports/INC-001-triage.md
```

## Reglas

Cada regla vigila una conducta y vive en `detections/rules/`, con el prefijo del tipo de log que usa SigmaHQ (`proc_creation_lnx_`, `file_event_lnx_`). Cada archivo trae sus exclusiones de falsos positivos y, al final, sus puntos ciegos.

| Regla | Qué vigila | Técnicas | Nivel | Alerta en | Excluye |
|---|---|---|---|---|---|
| `webshell_script_in_uploads` | Un servidor web crea un script PHP en una carpeta de subidas | T1505.003 | high | ATK-002 | - |
| `webserver_spawns_shell` | Un servidor web lanza `sh`, `bash` o `dash` | T1505.003, T1059.004 | high | ATK-003, ATK-004, ATK-005, ATK-006 | BEN-005, BEN-008, BEN-021, BEN-022 |
| `sudo_by_web_account` | Una cuenta de servidor web ejecuta `sudo` | T1548.003 | high | ATK-008 | BEN-023 |
| `cron_unexpected_writer` | Se crea un archivo de cron | T1053.003 | high | ATK-009 | BEN-014, BEN-015 |
| `hidden_binary_in_tmp` | Se ejecuta un binario con nombre oculto en una carpeta temporal | T1564.001 | medium | ATK-010 | BEN-024 |

La primera versión del proyecto tenía solo `webserver_spawns_shell`. El validador la midió con un recall de 67 %: no alertaba sobre el `sudo` (ATK-008) ni sobre el payload oculto (ATK-010) y, como solo evalúa creación de procesos, tampoco veía el web shell ni la tarea de cron. Cada paso sin alerta tiene ahora su regla, y para cada una el baseline trae el evento legítimo más parecido (BEN-014, BEN-015, BEN-023 y BEN-024) que obliga a escribir su exclusión. Las reglas nuevas también alertan antes: la primera alerta pasó de la primera shell (ATK-003) a la creación del web shell (ATK-002), 34 segundos antes.

## Cómo ejecutarlo

Probado con Python 3.11 a 3.14. Los comandos son los mismos en Linux, macOS y PowerShell (en Linux puede ser `python3`).

```bash
pip install -r automation/requirements.txt                                     # solo PyYAML
python detections/validate_detection.py                                        # mide las cinco reglas: TP, FN, FP, TN
python detections/validate_detection.py --rule detections/rules/proc_creation_lnx_webserver_spawns_shell.yml  # solo la primera regla
python automation/triage_enricher.py                                           # triage del ataque
python automation/triage_enricher.py --events telemetry/benign_baseline.json   # triage del baseline
python dashboard/build_console.py                                              # genera la consola SOC
```

`--rule` acepta archivos o carpetas y se puede repetir; sin él se cargan todas las reglas de `detections/rules/`. El validador devuelve 0 si no hay falsos positivos y alguna regla alerta sobre el ataque, 1 si falla y 2 ante un error de entrada.

El triage imprime el informe en pantalla. Con `--output ruta.md` lo guarda, y no sobrescribe un archivo existente sin `--force`.

`build_console.py` escribe `dashboard/soc_console.html`, que se abre con doble clic en el navegador (probado en Chrome). El archivo ya viene en el repositorio. El generador solo sobrescribe archivos que él mismo creó, salvo con `--force`.

## Resultados

| Medida | Valor |
|---|---|
| Eventos de ataque / benignos | 10 / 25 |
| Eventos que las reglas pueden evaluar (`file_event` y `process_creation`) | 8 de ataque y 22 benignos |
| Verdaderos positivos | 8 (todos los de ataque menos ATK-001 y ATK-007) |
| Falsos negativos | 0 |
| Falsos positivos | 0 |
| Verdaderos negativos | 22 |
| Precisión / recall en su alcance | 100 % / 100 % |
| Cobertura de la cadena completa | 8 de 10 eventos: ATK-001 (log web) y ATK-007 (conexión de red) no son eventos que las reglas evalúen |
| Con la primera regla sola | 4 de 10 eventos y recall de 67 %: ATK-008 y ATK-010 sin alerta |
| Ventana de respuesta | La primera alerta (ATK-002) llega 4 min 37 s antes del `sudo` y 5 min 54 s antes de ejecutar el payload |
| Triage del ataque | `VERDADERO POSITIVO`, confianza alta, prioridad crítica |
| Triage del baseline | `BENIGNO PROBABLE`, prioridad baja |

El recall de 100 % y los 0 falsos positivos salen de eventos que el mismo autor escribió, y las cuatro reglas nuevas se escribieron después de ver los dos pasos que la primera dejó sin alerta. Estas cifras miden que las reglas hacen lo que dicen en este laboratorio; no estiman cuánto detectarían ni cuánto ruido producirían en un entorno real.

El informe completo del incidente está en [`incident-reports/INC-001-triage.md`](incident-reports/INC-001-triage.md).

## Consola SOC

`dashboard/build_console.py` reúne en un solo HTML lo que producen el validador y el triage. No hay cifras escritas a mano: cada número, alerta, indicador y paso se calcula al generar el archivo con los mismos módulos que se usan desde la terminal, y las reglas y el informe que muestra son los archivos del repositorio.

La consola está publicada en [GitHub Pages](https://ncypherr.github.io/soc-detection-triage-pipeline/), con el mismo archivo que genera el script. Para verla en local basta abrir `dashboard/soc_console.html` en el navegador. La copia que sirve Pages es `docs/index.html` y debe ser idéntica; tras regenerar la consola se actualiza con `cp dashboard/soc_console.html docs/index.html` (en PowerShell, `Copy-Item dashboard\soc_console.html docs\index.html`).

![Resumen del incidente](docs/img/console-resumen.png)

![Línea de tiempo con la ventana de respuesta](docs/img/console-linea-tiempo.png)

![Reglas Sigma y exclusiones de falsos positivos](docs/img/console-deteccion.png)

| Vista | Qué muestra |
|---|---|
| Resumen | KPI, cadena de ataque con el resultado de las reglas en cada paso, matriz de confusión, ventana de respuesta, candidatos que un filtro frenó y puntos ciegos |
| Alertas | Cola de alertas con la regla que saltó y, para cada evento sin alerta, la condición que no se cumplió |
| Línea de tiempo | Eje proporcional, enlaces por PID y reproducción del incidente |
| ATT&CK | Cada técnica como alertada, no detectada o fuera del alcance de las reglas |
| Detección | Las cinco reglas Sigma, sus bloques `filter_*` y el resultado de los 35 eventos |
| Indicadores | IOC con el veredicto de la intel local, en formato defang |
| Caso | Veredicto, acciones recomendadas y el informe INC-001 |

El selector de la barra superior alterna entre el incidente y el baseline benigno. Atajos: `1` a `7` cambian de vista, `D` alterna el defang, `↑` y `↓` recorren los eventos y `?` abre la ayuda.

La interfaz usa JavaScript, pero no hace peticiones de red ni carga recursos externos. Los datos viajan como JSON inerte dentro del HTML y la pantalla se arma solo con `createElement` y `textContent`, así que un comando malicioso en la telemetría se ve como texto y no se ejecuta. Los saltos de línea ocultos y los caracteres que invierten el sentido del texto se muestran escritos (`\n`, `\u202e`). Una política CSP bloquea además la red y los scripts externos, y solo deja pasar imágenes y tipografías incrustadas (`data:`). Es una vista de los datos del laboratorio: no consulta un SIEM ni telemetría en vivo, y la reproducción recorre eventos ya registrados. El `ground_truth` solo aparece en bloques marcados como etiqueta del laboratorio.

El aspecto sigue la guía de marca de SaintSec: fondo negro y grafito, texto en gris y blanco, un solo botón cromado por vista, ámbar para lo expuesto y rojo solo para incidentes. El logo (`dashboard/assets/`) y las tipografías Geist y Geist Mono (`dashboard/fonts/`, subconjunto latino) se incrustan en el HTML, así que la consola sigue siendo un único archivo que funciona sin conexión.

## Pruebas

```bash
python -m unittest discover -s tests -v
```

Usan solo la biblioteca estándar y PyYAML (si `git` está instalado, también revisan `.gitignore` y `.gitattributes`) y comprueban que lo que este README afirma sea cierto:

| Archivo | Qué comprueba |
|---|---|
| `test_deteccion.py` | La matriz de confusión de las cinco reglas y de la primera sola; qué regla alerta en cada evento; que sacar una regla cueste exactamente sus alertas; que cada campo de cada exclusión importe y que un usuario, padre, carpeta o comando parecido no la herede; que los puntos ciegos documentados sigan siendo ciegos; que `ground_truth` no cambie ninguna alerta; el intérprete de `condition` contra 500 expresiones al azar; los códigos de salida del validador |
| `test_triage.py` | Los cinco veredictos, qué regla alertó en cada evento, la extracción de indicadores, el enlace por PID, el defang y los errores |
| `test_entradas_hostiles.py` | Que un comando o un nombre de archivo con saltos de línea, secuencias de escape o caracteres de inversión de texto siga alertando y no falsifique el informe, la terminal ni la consola |
| `test_consola.py` | Que la consola sea reproducible, que sus cifras salgan del validador, que su código no use `innerHTML`, `eval` ni red, y que el logo y las tipografías viajen dentro del archivo con una paleta de solo neutros, ámbar y rojo; además, que la copia publicada en `docs/index.html` sea idéntica |
| `test_telemetria.py` | El formato de los eventos y que todas las IP y dominios sean de documentación o privados |
| `test_documentacion.py` | Que las tablas, cifras, árbol de carpetas y comandos de este README y de INC-001 coincidan con lo que produce el código |

Si cambian las reglas, la telemetría o este README y no se regenera la consola con `python dashboard/build_console.py`, las pruebas fallan. El flujo [`ci.yml`](.github/workflows/ci.yml) ejecuta lo mismo, más el validador y el triage, en Python 3.11 a 3.14 con cada push y cada pull request.

## Decisiones de diseño

- **Conducta en vez de palabras clave.** Cada regla vigila qué hace un proceso o un archivo, no una lista de comandos. Una lista (`id`, `curl`) se evade con otros comandos; esconder que el servidor web abre una shell o que un binario vive en una carpeta oculta es más difícil.
- **Exclusiones exactas.** Cada falso positivo conocido tiene su bloque `filter_*` con todos los campos que lo identifican (comando completo y carpeta, o programa, usuario y archivo), sin comodines ni "contiene". Una exclusión con "contiene" se evade pegando un segundo comando; con campos exactos, no. Cambiar el usuario, el padre o la carpeta sigue alertando, y las pruebas lo verifican campo por campo.
- **Sin trampas al medir.** El validador y el triage descartan `ground_truth` al cargar cada evento.
- **Validador propio, sin SIEM.** Implementa el subconjunto de Sigma que usan las reglas y falla con un error claro ante algo que no entiende.
- **La telemetría es texto hostil.** Un comando puede traer saltos de línea, secuencias de escape de la terminal o caracteres que invierten el sentido de lectura. Todo texto que viene de los eventos entra al informe, a la terminal y a la consola sin caracteres de control y sin Markdown activo. Solo se escapa al mostrar: las reglas siempre evalúan el texto original, así que escapar no sirve para evadirlas.
- **Triage seguro.** No usa red, no ejecuta nada de la telemetría, muestra IP, dominios y URL con los puntos entre corchetes y no sobrescribe archivos sin `--force`.

## Puntos ciegos

- **Telemetría:** el log de nginx no guarda el cuerpo del POST; los eventos de archivo no guardan su contenido (no se ve la línea de cron); faltan la creación de `bash -i` y de la shell de root, así que la correlación por PID se corta entre ATK-008 y ATK-009; el `sudo -n -l` de ATK-004 solo se ve dentro de la shell que lo contiene; no hay `auditd` ni `auth.log`.
- **Reglas:** `webserver_spawns_shell` no ve un web shell que solo use funciones PHP, ni a PHP ejecutando un binario sin pasar por una shell (`proc_open` con arreglo), ni los comandos dentro de la reverse shell (su padre es `bash`), y solo cubre PHP-FPM, nginx, apache2 y httpd; `webshell_script_in_uploads` no ve un `.jpg` que el servidor ejecute como PHP, una carpeta con otro nombre ni un archivo que ya existía y se modifica; `sudo_by_web_account` no ve `su`, `doas`, `pkexec` ni binarios SUID, y solo vigila `www-data`, `nginx` y `apache`; `hidden_binary_in_tmp` no ve un payload sin punto en el nombre ni uno lanzado a través de un intérprete; `cron_unexpected_writer` no ve el contenido de la tarea ni la sobrescritura de un archivo existente; las exclusiones comparan texto de la telemetría, así que un atacante que ya actúe como `mrojas` desde su `bash` y ponga un binario en `/tmp/.mount_<texto>/usr/bin/nvim` pasa por `filter_appimage_nvim`, y quien controle el nombre de un proceso padre puede repetir la recarga de PHP-FPM de BEN-023 sin alerta.
- **Triage:** la inteligencia es local y sintética, y un indicador sin ficha es desconocido, no inocente. El enlace por PID es una heurística con ventana de 10 minutos.

## Roadmap (no implementado)

- Reglas para `su`, `pkexec` y `doas` como vías de escalamiento, y para binarios ocultos lanzados a través de un intérprete (`python3 /tmp/.x.py`).
- Una regla de correlación que una la creación del web shell con el `sudo` y la persistencia que le siguen en una ventana corta, para priorizar un incidente en vez de cinco alertas sueltas.
- Telemetría adicional: `auditd` con `execve` y registro del nombre de los archivos subidos.

## Estructura

```text
soc-detection-triage-pipeline/
├── README.md
├── LICENSE
├── .gitignore
├── .gitattributes
├── .github/
│   ├── dependabot.yml
│   └── workflows/
│       └── ci.yml
├── telemetry/
│   ├── attack_simulation.json
│   └── benign_baseline.json
├── detections/
│   ├── validate_detection.py
│   └── rules/
│       ├── file_event_lnx_cron_unexpected_writer.yml
│       ├── file_event_lnx_webshell_script_in_uploads.yml
│       ├── proc_creation_lnx_hidden_binary_in_tmp.yml
│       ├── proc_creation_lnx_sudo_by_web_account.yml
│       └── proc_creation_lnx_webserver_spawns_shell.yml
├── automation/
│   ├── triage_enricher.py
│   ├── threat_intel_mock.json
│   └── requirements.txt
├── dashboard/
│   ├── build_console.py
│   ├── console_template.html
│   ├── console.css
│   ├── console.js
│   ├── soc_console.html
│   ├── assets/
│   │   └── saintsec-logo.png
│   └── fonts/
│       ├── Geist-Variable.subset.woff2
│       ├── GeistMono-Variable.subset.woff2
│       └── OFL.txt
├── tests/
│   ├── helpers.py
│   ├── test_deteccion.py
│   ├── test_triage.py
│   ├── test_entradas_hostiles.py
│   ├── test_consola.py
│   ├── test_telemetria.py
│   └── test_documentacion.py
├── docs/
│   ├── index.html
│   └── img/
│       ├── console-resumen.png
│       ├── console-linea-tiempo.png
│       └── console-deteccion.png
└── incident-reports/
    └── INC-001-triage.md
```

## Licencia

MIT. Ver [`LICENSE`](LICENSE). El nombre y el logo de SaintSec pertenecen a su autor y no se licencian con el código. Las tipografías Geist y Geist Mono van con su propia licencia, la SIL Open Font License 1.1 ([`dashboard/fonts/OFL.txt`](dashboard/fonts/OFL.txt)).
