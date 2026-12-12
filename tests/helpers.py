"""Utilidades comunes de las pruebas.

Solo usan la biblioteca estándar y PyYAML, que el proyecto ya necesita: no hay que instalar nada más.
"""
import copy
import json
import os
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
for _carpeta in ("detections", "automation", "dashboard"):
    sys.path.insert(0, str(RAIZ / _carpeta))

import build_console as bc  # noqa: E402,F401  (Fase 6)
import triage_enricher as te  # noqa: E402,F401  (Fase 4)
import validate_detection as vd  # noqa: E402,F401  (Fase 3)

REGLAS_DIR = RAIZ / "detections" / "rules"
REGLA_WEBSERVER = REGLAS_DIR / "proc_creation_lnx_webserver_spawns_shell.yml"  # la regla original de las Fases 2 y 3
ATAQUE = RAIZ / "telemetry" / "attack_simulation.json"
BENIGNO = RAIZ / "telemetry" / "benign_baseline.json"
INTEL = RAIZ / "automation" / "threat_intel_mock.json"
INFORME = RAIZ / "incident-reports" / "INC-001-triage.md"
README = RAIZ / "README.md"
CONSOLA = RAIZ / "dashboard" / "soc_console.html"
DEMO = RAIZ / "docs" / "index.html"  # la copia que publica GitHub Pages
MARCA_LOGO = RAIZ / "dashboard" / "assets" / "saintsec-logo.png"
MARCA_FUENTES = RAIZ / "dashboard" / "fonts"


def cargar(ruta):
    with open(ruta, encoding="utf-8-sig") as f:
        return json.load(f)


def evento(grupo, id_, **cambios):
    """Copia de un evento del laboratorio con algunos campos cambiados y sin ground_truth, como lo ve la regla."""
    copia = copy.deepcopy(next(e for e in grupo if e["EventRecordID"] == id_))
    copia.update(cambios)
    return vd.sin_etiqueta(copia)


def guardar_json(carpeta, nombre, datos):
    ruta = Path(carpeta) / nombre
    ruta.write_text(json.dumps(datos, ensure_ascii=False, indent=1), encoding="utf-8")
    return ruta


def ejecutar(script, *args, codificacion="utf-8", entorno=None, cwd=None):
    """Corre un script del proyecto como se hace en la terminal. Devuelve (código de salida, stdout, stderr).

    `codificacion` es la que usa el programa para escribir en pantalla; con "cp1252" se imita la consola de Windows.
    """
    env = dict(os.environ, PYTHONIOENCODING=codificacion)
    env.update(entorno or {})
    p = subprocess.run([sys.executable, str(RAIZ / script), *map(str, args)], capture_output=True,
                       text=True, encoding=codificacion, env=env, cwd=cwd)
    return p.returncode, p.stdout, p.stderr
