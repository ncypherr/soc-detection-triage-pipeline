"""La telemetría del laboratorio: formato, coherencia y que de verdad sea sintética.

El README afirma que no hay datos reales. Esta prueba lo comprueba: las únicas IP son de rangos de documentación
o privadas, y los únicos dominios terminan en .example.
"""
import ipaddress
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers as h  # noqa: E402
from helpers import bc, te, vd  # noqa: E402

ARCHIVOS = {"ataque": (h.ATAQUE, "ATK", "malicious"), "baseline": (h.BENIGNO, "BEN", "benign")}
CAMPOS = {
    "process_creation": {"CommandLine", "CurrentDirectory", "Image", "ParentImage", "ProcessId", "ParentProcessId", "User"},
    "file_event": {"TargetFilename", "Image", "ProcessId", "User"},
    "network_connection": {"DestinationIp", "DestinationPort", "Image", "ProcessId", "User"},
    "webserver": {"c-ip", "cs-method", "cs-uri-stem", "sc-status"},
}
RANGOS_PERMITIDOS = [ipaddress.ip_network(r) for r in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",  # documentación (RFC 5737)
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",       # privadas (RFC 1918)
)]


class TestFormato(unittest.TestCase):
    def test_cada_archivo(self):
        for nombre, (ruta, prefijo, etiqueta) in ARCHIVOS.items():
            eventos = h.cargar(ruta)
            with self.subTest(nombre):
                self.assertEqual([e["EventRecordID"] for e in eventos], [f"{prefijo}-{i:03d}" for i in range(1, len(eventos) + 1)])
                tiempos = [e["UtcTime"] for e in eventos]
                self.assertEqual(tiempos, sorted(tiempos))
                for e in eventos:
                    self.assertRegex(e["UtcTime"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
                    self.assertTrue({"Computer", "source", "category"} <= set(e), e["EventRecordID"])
                    self.assertIn(e["category"], CAMPOS)
                    self.assertEqual(CAMPOS[e["category"]] - set(e), set(), f"{e['EventRecordID']}: faltan campos de {e['category']}")
                    self.assertEqual(e["ground_truth"]["label"], etiqueta)

    def test_los_identificadores_no_se_repiten_entre_archivos(self):
        ids = [e["EventRecordID"] for ruta, _, _ in ARCHIVOS.values() for e in h.cargar(ruta)]
        self.assertEqual(len(ids), len(set(ids)))

    def test_etiquetas_del_laboratorio(self):
        for e in h.cargar(h.ATAQUE):
            etiqueta = e["ground_truth"]
            with self.subTest(e["EventRecordID"]):
                self.assertEqual(etiqueta["step"], int(e["EventRecordID"][-3:]))
                self.assertTrue(etiqueta["tactic"])
                self.assertTrue(etiqueta["techniques"])
                self.assertLessEqual(set(etiqueta["techniques"]), set(bc.TECNICAS))  # la consola conoce todas
        for e in h.cargar(h.BENIGNO):
            with self.subTest(e["EventRecordID"]):
                self.assertTrue(e["ground_truth"]["scenario"])
                self.assertTrue(e["ground_truth"]["resembles"])

    def test_los_archivos_son_utf8_sin_bom(self):
        """Los saltos de línea no se exigen: un checkout con CRLF en Windows da las mismas huellas (build_console las normaliza)."""
        for ruta in (h.ATAQUE, h.BENIGNO, h.INTEL):
            with self.subTest(ruta.name):
                datos = ruta.read_bytes()
                self.assertFalse(datos.startswith(b"\xef\xbb\xbf"))
                datos.decode("utf-8")


class TestEsSintetica(unittest.TestCase):
    TEXTO = "\n".join(ruta.read_text(encoding="utf-8") for ruta in (h.ATAQUE, h.BENIGNO, h.INTEL))

    def test_las_ip_son_de_documentacion_o_privadas(self):
        encontradas = set(re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", self.TEXTO))
        self.assertGreaterEqual(len(encontradas), 5)
        for ip in encontradas:
            with self.subTest(ip):
                self.assertTrue(any(ipaddress.ip_address(ip) in rango for rango in RANGOS_PERMITIDOS))

    def test_los_dominios_terminan_en_example(self):
        dominios = {valor for ruta in (h.ATAQUE, h.BENIGNO) for tipo, valor in te.extraer_iocs(te.cargar_eventos(ruta)) if tipo == "dominio"}
        self.assertTrue(dominios)
        for dominio in dominios:
            with self.subTest(dominio):
                self.assertTrue(dominio.endswith(".example"))
        intel = h.cargar(h.INTEL)
        for dominio in intel.get("dominios", {}):
            self.assertTrue(dominio.endswith(".example"), dominio)

    def test_la_intel_solo_habla_de_indicadores_sinteticos(self):
        intel = h.cargar(h.INTEL)
        for ip in intel["ips"]:
            self.assertTrue(any(ipaddress.ip_address(ip) in rango for rango in RANGOS_PERMITIDOS), ip)
        self.assertIn("sintétic", intel["_meta"]["descripcion"].lower())


class TestReglaYTelemetriaEstanAlineadas(unittest.TestCase):
    def test_todo_evento_de_ataque_es_visto_por_el_validador(self):
        reglas = [regla for _, regla in vd.cargar_reglas()]
        for ruta, _, etiqueta in ARCHIVOS.values():
            vd.puntuar(reglas, h.cargar(ruta), etiqueta)  # lanza ValueError si una etiqueta no corresponde al archivo


if __name__ == "__main__":
    unittest.main()
