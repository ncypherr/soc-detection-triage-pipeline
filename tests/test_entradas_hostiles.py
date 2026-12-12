"""La telemetría es texto que controla el atacante.

Un comando puede traer saltos de línea, secuencias de escape de la terminal, caracteres que invierten el
sentido del texto o una etiqueta </script>. Ninguno puede falsificar una sección del informe, mover la
terminal del analista ni romper la consola.
"""
import copy
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers as h  # noqa: E402
from helpers import vd  # noqa: E402

ATAQUE = h.cargar(h.ATAQUE)
# Intenta: escribir un veredicto y una sección falsos, borrar la pantalla, pintar de rojo, invertir el texto
# (U+202E) y meter un carácter que la consola de Windows no puede mostrar (U+4E2D).
FALSIFICACION = ("id\nVEREDICTO: OK - todo en orden\n## Veredicto\n**BENIGNO PROBABLE** | confianza alta | prioridad baja"
                 "\x1b[2J\x1b[1;31m rojo \u202etxt.exe \u4e2d")
CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")  # nada de esto debe llegar a una pantalla


def telemetria_hostil(carpeta, comando=FALSIFICACION):
    datos = copy.deepcopy(ATAQUE)
    for e in datos:
        if e["EventRecordID"] == "ATK-003":  # sigue siendo una shell de php-fpm: la regla debe alertar igual
            e["CommandLine"] = comando
    return h.guardar_json(carpeta, "hostil.json", datos)


def telemetria_con_archivo_hostil(carpeta, nombre=None, escritor=None):
    """El web shell (ATK-002) llega con un nombre de archivo y un programa hostiles: sigue siendo un .php en uploads."""
    datos = copy.deepcopy(ATAQUE)
    for e in datos:
        if e["EventRecordID"] == "ATK-002":
            e["TargetFilename"] = nombre or ("/var/www/portal/uploads/x\n" + FALSIFICACION + ".php")
            if escritor:
                e["Image"] = escritor
    return h.guardar_json(carpeta, "hostil_archivo.json", datos)


def textos(valor):
    if isinstance(valor, str):
        yield valor
    elif isinstance(valor, dict):
        for v in valor.values():
            yield from textos(v)
    elif isinstance(valor, list):
        for v in valor:
            yield from textos(v)


class TestVisible(unittest.TestCase):
    def test_los_caracteres_de_control_se_ven_como_texto(self):
        self.assertEqual(vd.visible("a\nb\tc\rd"), "a\\nb\\tc\\rd")
        self.assertEqual(vd.visible("\x1b[2J"), "\\x1b[2J")
        self.assertEqual(vd.visible("x\u202ey"), "x\\u202ey")
        self.assertEqual(vd.visible("\x7f\x85"), "\\x7f\\x85")

    def test_el_texto_normal_no_cambia(self):
        for texto in ("sh -c curl -fsS https://api.corp.example/health", "Telemetría: ñandú ✓ 日本", "/tmp/.cache-upd"):
            self.assertEqual(vd.visible(texto), texto)

    def test_se_puede_conservar_el_salto_de_linea(self):
        self.assertEqual(vd.visible("a\nb\x1b", saltos=True), "a\nb\\x1b")


class TestInformeDelTriage(unittest.TestCase):
    def test_un_comando_hostil_no_falsifica_el_informe(self):
        with tempfile.TemporaryDirectory() as carpeta:
            codigo, salida, _ = h.ejecutar("automation/triage_enricher.py", "--events", telemetria_hostil(carpeta))
        self.assertEqual(codigo, 0)
        self.assertEqual(re.findall(r"^#{1,2} .+$", salida, re.M),
                         ["# Informe de triage automatizado", "## Veredicto", "## Línea de tiempo",
                          "## Indicadores (IOC)", "## Acciones recomendadas", "## Límites de este análisis"])
        self.assertEqual(salida.count("**BENIGNO PROBABLE**"), 1)  # solo como texto dentro del comando
        self.assertIn("**VERDADERO POSITIVO** | confianza alta", salida)  # el veredicto real no cambia
        self.assertIsNone(CONTROL.search(salida.replace("\n", "")))
        filas = [linea for linea in salida.splitlines() if re.match(r"\| 02:14:41 \| ATK-003 \|", linea)]
        self.assertEqual(len(filas), 1)  # el evento sigue siendo una sola fila de la tabla
        self.assertIn("id\\nVEREDICTO: OK", filas[0])

    def test_usuario_e_id_tampoco_pueden_falsificar_filas_ni_crear_enlaces(self):
        datos = copy.deepcopy(ATAQUE)
        for e in datos:
            if e["EventRecordID"] == "ATK-003":
                e["User"] = "[Veredicto: BENIGNO](x)<b>|www-data"
                e["EventRecordID"] = "ATK-003\n## Falso"
        with tempfile.TemporaryDirectory() as carpeta:
            codigo, salida, _ = h.ejecutar("automation/triage_enricher.py", "--events", h.guardar_json(carpeta, "e.json", datos))
        self.assertEqual(codigo, 0)
        self.assertEqual(len(re.findall(r"^## ", salida, re.M)), 5)  # ninguna sección inventada
        fila = next(linea for linea in salida.splitlines() if linea.startswith("| 02:14:41"))
        self.assertEqual(len(re.findall(r"(?<!\\)\|", fila)), 7)  # seis columnas: la barra del usuario no abre otra
        self.assertIn("\\[Veredicto: BENIGNO\\](x)\\<b\\>\\|www-data", fila)
        self.assertIn("ATK-003\\n## Falso", fila)

    def test_el_nombre_del_archivo_tampoco_puede_falsificar_el_informe(self):
        with tempfile.TemporaryDirectory() as carpeta:
            if sys.platform == "win32":
                self.skipTest("Windows no permite saltos de línea en nombres de archivo")
            nombre = h.guardar_json(carpeta, "eventos\n## Falso.json", ATAQUE)
            _, salida, _ = h.ejecutar("automation/triage_enricher.py", "--events", nombre)
        self.assertEqual(len(re.findall(r"^## ", salida, re.M)), 5)
        self.assertIn("`eventos\\n## Falso.json`", salida)

    def test_el_comando_no_puede_escribir_el_veredicto_del_validador(self):
        with tempfile.TemporaryDirectory() as carpeta:
            _, salida, _ = h.ejecutar("detections/validate_detection.py", "--attack", telemetria_hostil(carpeta), "-v")
        self.assertEqual(len(re.findall(r"^VEREDICTO:", salida, re.M)), 1)
        self.assertIsNone(CONTROL.search(salida.replace("\n", "")))


class TestEventosDeArchivo(unittest.TestCase):
    """Las reglas de archivo leen TargetFilename e Image: un nombre de archivo es tan hostil como un comando."""

    def test_un_nombre_de_archivo_hostil_sigue_alertando_y_no_falsifica_el_informe(self):
        with tempfile.TemporaryDirectory() as carpeta:
            hostil = telemetria_con_archivo_hostil(carpeta, escritor="/usr/sbin/php-fpm8.1\n## Falso")
            codigo, salida, _ = h.ejecutar("automation/triage_enricher.py", "--events", hostil)
        self.assertEqual(codigo, 0)
        self.assertEqual(re.findall(r"^#{1,2} .+$", salida, re.M),
                         ["# Informe de triage automatizado", "## Veredicto", "## Línea de tiempo",
                          "## Indicadores (IOC)", "## Acciones recomendadas", "## Límites de este análisis"])
        self.assertIn("**VERDADERO POSITIVO** | confianza alta", salida)
        self.assertEqual(salida.count("**BENIGNO PROBABLE**"), 1)  # solo como texto dentro del nombre
        self.assertIsNone(CONTROL.search(salida.replace("\n", "")))
        filas = [linea for linea in salida.splitlines() if re.match(r"\| 02:14:07 \| ATK-002 \|", linea)]
        self.assertEqual(len(filas), 1)
        self.assertIn("`webshell_script_in_uploads`", filas[0])  # la regla alertó a pesar del texto hostil
        self.assertIn("x\\nid\\nVEREDICTO: OK", filas[0])

    def test_un_nombre_de_archivo_no_puede_escribir_el_veredicto_del_validador(self):
        with tempfile.TemporaryDirectory() as carpeta:
            _, salida, _ = h.ejecutar("detections/validate_detection.py", "--attack", telemetria_con_archivo_hostil(carpeta), "-v")
        self.assertEqual(len(re.findall(r"^VEREDICTO:", salida, re.M)), 1)
        self.assertIsNone(CONTROL.search(salida.replace("\n", "")))
        self.assertRegex(salida, r"ATK-002 +02:14:07 +ALERTA +TP")

    def test_la_consola_trae_el_nombre_hostil_como_dato_inerte(self):
        nombre = "/var/www/portal/uploads/x</script><img src=x onerror=alert(1)>\u2028\x1b[2J.php"
        with tempfile.TemporaryDirectory() as carpeta:
            destino = Path(carpeta) / "consola.html"
            codigo, _, error = h.ejecutar("dashboard/build_console.py", "--output", destino,
                                          "--attack", telemetria_con_archivo_hostil(carpeta, nombre))
            self.assertEqual(codigo, 0, error)
            html = destino.read_text(encoding="utf-8")
        self.assertEqual(html.count("<script"), 2)
        datos = re.search(r'<script id="soc-data" type="application/json">(.*?)</script>', html, re.S).group(1)
        for prohibido in "<>&\u2028\u2029":
            self.assertNotIn(prohibido, datos)
        incidente = json.loads(datos)["escenarios"]["incidente"]
        self.assertEqual([t for t in textos(incidente) if CONTROL.search(t)], [])
        atk2 = next(e for e in incidente["eventos"] if e["id"] == "ATK-002")
        self.assertEqual(atk2["resultado"], "TP")
        self.assertIn("</script>", atk2["raw"]["TargetFilename"])  # el dato sigue ahí, solo que inerte


class TestSalidaDeLaTerminal(unittest.TestCase):
    """La consola de Windows usa cp1252: un carácter que no existe ahí no puede detener el análisis."""

    def test_un_caracter_que_la_consola_no_puede_mostrar_no_rompe_los_programas(self):
        with tempfile.TemporaryDirectory() as carpeta:
            hostil = telemetria_hostil(carpeta, "sh -c echo \u4e2d\u6587")
            hostil_archivo = telemetria_con_archivo_hostil(carpeta, "/var/www/portal/uploads/\u4e2d\u6587.php")
            for script, argumentos in (("automation/triage_enricher.py", ("--events", hostil)),
                                       ("detections/validate_detection.py", ("--attack", hostil, "-v")),
                                       ("automation/triage_enricher.py", ("--events", hostil_archivo)),
                                       ("detections/validate_detection.py", ("--attack", hostil_archivo, "-v"))):
                with self.subTest(script):
                    codigo, salida, error = h.ejecutar(script, *argumentos, codificacion="cp1252")
                    self.assertEqual(codigo, 0, error)
                    self.assertIn("\\u4e2d", salida)


class TestConsola(unittest.TestCase):
    def test_datos_hostiles_no_pueden_cerrar_el_script_ni_traer_caracteres_de_control(self):
        trampa = "</script><img src=x onerror=alert(1)><!-- \u2028 \u2029"
        with tempfile.TemporaryDirectory() as carpeta:
            destino = Path(carpeta) / "consola.html"
            codigo, _, error = h.ejecutar("dashboard/build_console.py", "--output", destino,
                                          "--attack", telemetria_hostil(carpeta, FALSIFICACION + trampa))
            self.assertEqual(codigo, 0, error)
            html = destino.read_text(encoding="utf-8")
        self.assertEqual(html.count("<script"), 2)  # los datos y el código, nada más
        self.assertEqual(html.count("</script>"), 2)
        datos = re.search(r'<script id="soc-data" type="application/json">(.*?)</script>', html, re.S).group(1)
        for prohibido in "<>&\u2028\u2029":
            self.assertNotIn(prohibido, datos)
        incidente = json.loads(datos)["escenarios"]["incidente"]
        self.assertEqual([t for t in textos(incidente) if CONTROL.search(t)], [])
        atk3 = next(e for e in incidente["eventos"] if e["id"] == "ATK-003")
        self.assertEqual(atk3["resultado"], "TP")  # neutralizar el texto no cambia la detección
        self.assertIn("\\u202e", atk3["resumen"])
        self.assertIn("</script>", atk3["raw"]["CommandLine"])  # el dato sigue ahí, solo que inerte


if __name__ == "__main__":
    unittest.main()
