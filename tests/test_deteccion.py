"""Pruebas de las reglas Sigma y del validador (Fases 2, 3 y 8).

Lo que el README afirma sobre las reglas es verificable: cuántas alertas da cada una, qué se le escapa,
que cada exclusión es exacta y que ninguna depende de la etiqueta `ground_truth`.
"""
import ast
import copy
import random
import re
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers as h  # noqa: E402
from helpers import vd  # noqa: E402

ATAQUE, BENIGNO = h.cargar(h.ATAQUE), h.cargar(h.BENIGNO)
CONJUNTO = vd.cargar_reglas()  # [(nombre corto, regla)] en orden alfabético de archivo: R1..R5 en la terminal
NOMBRES = [nombre for nombre, _ in CONJUNTO]
REGLAS = [regla for _, regla in CONJUNTO]
POR_NOMBRE = dict(CONJUNTO)
WEB = POR_NOMBRE["webserver_spawns_shell"]  # la regla original de las Fases 2 y 3
ARCHIVOS = {vd.nombre_corto(ruta): ruta.name for ruta in vd.rutas_de_reglas()}
BLOQUES_QUE_NO_SON_DE_SELECCION = ("condition", "timeframe")


def veredictos(reglas, eventos, etiqueta):
    return {e["EventRecordID"]: v for e, _, v in vd.puntuar(reglas, eventos, etiqueta)}


def con_veredicto(reglas, eventos, etiqueta, buscado):
    return {id_ for id_, v in veredictos(reglas, eventos, etiqueta).items() if v == buscado}


def quien_alerta(evento):
    """Nombres de las reglas del conjunto que alertan sobre un evento del laboratorio."""
    return [NOMBRES[i] for i in vd.reglas_que_alertan(REGLAS, vd.sin_etiqueta(evento))]


def evento_de(id_):
    return next(e for e in ATAQUE + BENIGNO if e["EventRecordID"] == id_)


def sin_filtros(regla):
    """La misma regla sin sus bloques filter_*: lo que alertaría si nadie hubiera revisado el baseline."""
    copia = copy.deepcopy(regla)
    detection = copia["detection"]
    selecciones = [n for n in detection if n not in BLOQUES_QUE_NO_SON_DE_SELECCION and not n.startswith("filter_")]
    for nombre in [n for n in detection if n.startswith("filter_")]:
        del detection[nombre]
    detection["condition"] = " and ".join(selecciones)
    return copia


class TestMedicionDelConjunto(unittest.TestCase):
    def test_matriz_de_confusion(self):
        filas = vd.puntuar(REGLAS, ATAQUE, "malicious") + vd.puntuar(REGLAS, BENIGNO, "benign")
        cuenta = Counter(v for _, _, v in filas)
        self.assertEqual([cuenta[k] for k in ("TP", "FN", "FP", "TN")], [8, 0, 0, 22])
        self.assertEqual(cuenta["fuera de alcance"], 5)  # 2 de ataque y 3 benignos: no son file_event ni process_creation

    def test_que_eventos_alertan_y_cuales_no_se_evaluan(self):
        self.assertEqual(con_veredicto(REGLAS, ATAQUE, "malicious", "TP"),
                         {"ATK-002", "ATK-003", "ATK-004", "ATK-005", "ATK-006", "ATK-008", "ATK-009", "ATK-010"})
        self.assertEqual(con_veredicto(REGLAS, ATAQUE, "malicious", "FN"), set())
        self.assertEqual(con_veredicto(REGLAS, ATAQUE, "malicious", "fuera de alcance"), {"ATK-001", "ATK-007"})
        self.assertEqual(con_veredicto(REGLAS, BENIGNO, "benign", "fuera de alcance"), {"BEN-004", "BEN-006", "BEN-020"})
        self.assertEqual(con_veredicto(REGLAS, BENIGNO, "benign", "FP"), set())

    def test_cada_alerta_la_da_una_sola_regla(self):
        esperado = {"ATK-002": "webshell_script_in_uploads", "ATK-003": "webserver_spawns_shell",
                    "ATK-004": "webserver_spawns_shell", "ATK-005": "webserver_spawns_shell",
                    "ATK-006": "webserver_spawns_shell", "ATK-008": "sudo_by_web_account",
                    "ATK-009": "cron_unexpected_writer", "ATK-010": "hidden_binary_in_tmp"}
        reales = {e["EventRecordID"]: quien_alerta(e) for e in ATAQUE}
        self.assertEqual({k: v for k, v in reales.items() if v}, {k: [n] for k, n in esperado.items()})
        self.assertEqual([e["EventRecordID"] for e in BENIGNO if quien_alerta(e)], [])

    def test_sacar_una_regla_cuesta_justo_sus_alertas(self):
        alertas = {"webserver_spawns_shell": 4}  # las otras cuatro reglas alertan sobre un evento cada una
        for i, nombre in enumerate(NOMBRES):
            resto = [regla for j, regla in enumerate(REGLAS) if j != i]
            cuenta = Counter(v for _, _, v in vd.puntuar(resto, ATAQUE, "malicious"))
            with self.subTest(nombre):
                self.assertEqual(cuenta["FN"], alertas.get(nombre, 1))
                self.assertEqual(cuenta["TP"], 8 - alertas.get(nombre, 1))
                self.assertEqual(Counter(v for _, _, v in vd.puntuar(resto, BENIGNO, "benign"))["FP"], 0)

    def test_balance_por_regla(self):
        etiquetados = [(e, "malicious") for e in ATAQUE] + [(e, "benign") for e in BENIGNO]
        esperado = {"cron_unexpected_writer": (1, 0, 2), "webshell_script_in_uploads": (1, 0, 0),
                    "hidden_binary_in_tmp": (1, 0, 1), "sudo_by_web_account": (1, 0, 1),
                    "webserver_spawns_shell": (4, 0, 4)}  # (sobre ataque, sobre benignos, excluidos por filtro)
        self.assertEqual({n: vd.balance_de_regla(r, etiquetados) for n, r in CONJUNTO}, esperado)

    def test_las_reglas_no_dependen_de_ground_truth(self):
        for nombre, regla in CONJUNTO:
            bloques = [m for b in regla["detection"].values() if not isinstance(b, str)
                       for m in (b if isinstance(b, list) else [b])]
            with self.subTest(nombre):
                self.assertNotIn("ground_truth", {clave.split("|")[0] for mapa in bloques for clave in mapa})
        con_etiqueta_falsa, sin_etiqueta = [], []
        for e in ATAQUE + BENIGNO:
            falso = copy.deepcopy(e)
            falso["ground_truth"] = {"label": "benign" if e["ground_truth"]["label"] == "malicious" else "malicious"}
            con_etiqueta_falsa.append(vd.evaluar_conjunto(REGLAS, falso))
            sin_etiqueta.append(vd.evaluar_conjunto(REGLAS, vd.sin_etiqueta(e)))
        self.assertEqual(con_etiqueta_falsa, sin_etiqueta)

    def test_una_regla_que_mire_ground_truth_no_ve_nada(self):
        """El validador le quita la etiqueta a cada evento antes de evaluarlo: no hay forma de que la regla la lea."""
        espia = copy.deepcopy(WEB)
        espia["logsource"] = {}
        espia["detection"] = {"espia": {"ground_truth|contains": "malicious"}, "condition": "espia"}
        for eventos, etiqueta in ((ATAQUE, "malicious"), (BENIGNO, "benign")):
            self.assertEqual({v for _, _, v in vd.puntuar(espia, eventos, etiqueta)},
                             {"FN"} if etiqueta == "malicious" else {"TN"})
        con_etiqueta = {"EventRecordID": "X", "ground_truth": {"label": "malicious"}}
        self.assertFalse(vd.seleccion_coincide(vd.sin_etiqueta(con_etiqueta), espia["detection"]["espia"]))
        self.assertTrue(vd.seleccion_coincide(con_etiqueta, espia["detection"]["espia"]))  # el espía funcionaría si la viera


class TestUnaReglaSola(unittest.TestCase):
    """Con la regla de las Fases 2 y 3 sola, dos pasos del atacante quedan sin alerta: lo que cierra el conjunto."""

    def test_matriz_de_confusion(self):
        filas = vd.puntuar(WEB, ATAQUE, "malicious") + vd.puntuar([WEB], BENIGNO, "benign")  # una regla o una lista
        cuenta = Counter(v for _, _, v in filas)
        self.assertEqual([cuenta[k] for k in ("TP", "FN", "FP", "TN")], [4, 2, 0, 18])
        self.assertEqual(cuenta["fuera de alcance"], 11)  # 4 de ataque y 7 benignos: no son process_creation

    def test_los_pasos_que_se_escapaban(self):
        sola = veredictos([WEB], ATAQUE, "malicious")
        self.assertEqual({k for k, v in sola.items() if v == "TP"}, {"ATK-003", "ATK-004", "ATK-005", "ATK-006"})
        self.assertEqual({k for k, v in sola.items() if v == "FN"}, {"ATK-008", "ATK-010"})
        self.assertEqual({k for k, v in sola.items() if v == "fuera de alcance"},
                         {"ATK-001", "ATK-002", "ATK-007", "ATK-009"})
        conjunto = veredictos(REGLAS, ATAQUE, "malicious")
        for id_ in ("ATK-002", "ATK-008", "ATK-009", "ATK-010"):
            self.assertEqual(conjunto[id_], "TP", id_)


class TestExclusiones(unittest.TestCase):
    CONOCIDOS = {  # evento benigno -> (regla, filtro que lo excluye)
        "BEN-005": ("webserver_spawns_shell", "filter_mail"),
        "BEN-008": ("webserver_spawns_shell", "filter_thumbnail"),
        "BEN-021": ("webserver_spawns_shell", "filter_status_page"),
        "BEN-022": ("webserver_spawns_shell", "filter_api_healthcheck"),
        "BEN-014": ("cron_unexpected_writer", "filter_dpkg"),
        "BEN-015": ("cron_unexpected_writer", "filter_ansible_node_exporter"),
        "BEN-023": ("sudo_by_web_account", "filter_scheduled_fpm_reload"),
        "BEN-024": ("hidden_binary_in_tmp", "filter_appimage_nvim"),
    }
    CAMPOS = {  # filtro -> campos que debe exigir: la exclusión es un contrato y quitar un campo la ensancha sin avisar
        ("webserver_spawns_shell", "filter_mail"): {"CurrentDirectory", "CommandLine"},
        ("webserver_spawns_shell", "filter_thumbnail"): {"CurrentDirectory", "CommandLine"},
        ("webserver_spawns_shell", "filter_status_page"): {"CurrentDirectory", "CommandLine"},
        ("webserver_spawns_shell", "filter_api_healthcheck"): {"CurrentDirectory", "CommandLine"},
        ("cron_unexpected_writer", "filter_dpkg"): {"Image", "User", "TargetFilename"},
        ("cron_unexpected_writer", "filter_ansible_node_exporter"): {"Image", "User", "TargetFilename"},
        ("sudo_by_web_account", "filter_scheduled_fpm_reload"): {"CurrentDirectory", "CommandLine", "ParentImage", "ParentCommandLine"},
        ("hidden_binary_in_tmp", "filter_appimage_nvim"): {"Image", "User", "ParentImage", "ParentCommandLine"},
    }
    SIN_FILTROS = {"webserver_spawns_shell": 4, "cron_unexpected_writer": 2, "sudo_by_web_account": 1,
                   "hidden_binary_in_tmp": 1, "webshell_script_in_uploads": 0}

    def test_cada_falso_positivo_conocido_lo_cubre_su_filtro(self):
        """Los benignos que cumplen todas las selecciones de una regla son justo estos ocho, y cada uno lo frena un filtro."""
        candidatos = {}
        for nombre, regla in CONJUNTO:
            categoria = regla["logsource"]["category"]
            for e in BENIGNO:
                if e["category"] != categoria:
                    continue
                bloques = vd.bloques_de(regla, vd.sin_etiqueta(e))
                if vd.es_candidato(bloques):
                    self.assertNotIn(e["EventRecordID"], candidatos, "un benigno no debería ser candidato de dos reglas")
                    candidatos[e["EventRecordID"]] = (nombre, vd.filtros_que_excluyen(bloques))
        self.assertEqual(candidatos, {k: (r, [f]) for k, (r, f) in self.CONOCIDOS.items()})

    def test_sin_los_filtros_habria_ocho_falsos_positivos(self):
        for nombre, esperado in self.SIN_FILTROS.items():
            cuenta = Counter(v for _, _, v in vd.puntuar(sin_filtros(POR_NOMBRE[nombre]), BENIGNO, "benign"))
            with self.subTest(nombre):
                self.assertEqual(cuenta["FP"], esperado)
        self.assertEqual(sum(self.SIN_FILTROS.values()), len(self.CONOCIDOS))

    def test_ningun_filtro_sobra_ni_esconde_un_ataque(self):
        usados = set()
        for nombre, regla in CONJUNTO:
            for e in ATAQUE + BENIGNO:
                if e["category"] != regla["logsource"]["category"]:
                    continue
                bloques = vd.bloques_de(regla, vd.sin_etiqueta(e))
                if vd.es_candidato(bloques):
                    for filtro in vd.filtros_que_excluyen(bloques):
                        usados.add((nombre, filtro, e["ground_truth"]["label"]))
        existentes = {(n, f) for n, r in CONJUNTO for f in r["detection"] if f.startswith("filter_")}
        self.assertEqual({(n, f) for n, f, etiqueta in usados if etiqueta == "benign"}, existentes)  # todos excluyen algo
        self.assertEqual([u for u in usados if u[2] == "malicious"], [])  # y ninguno excluye un evento de ataque

    def test_cada_campo_de_cada_filtro_importa(self):
        """Si un evento excluido falla en un solo campo del filtro, la regla alerta: las exclusiones son exactas."""
        for id_, (nombre, filtro) in self.CONOCIDOS.items():
            regla = POR_NOMBRE[nombre]
            for campo in sorted(self.CAMPOS[(nombre, filtro)]):  # los campos del contrato, no los que el filtro tenga hoy
                original = evento_de(id_)[campo]
                with self.subTest(f"{id_}: {campo} distinto"):
                    self.assertIs(vd.evaluar_evento(regla, h.evento(BENIGNO, id_, **{campo: original + "x"})), True)
                    self.assertIs(vd.evaluar_evento(regla, h.evento(BENIGNO, id_)), False)  # sin tocar sigue excluido

    def test_las_exclusiones_del_servidor_web_son_exactas(self):
        """Pegar un segundo comando o cambiar la carpeta no hereda la excepción (lo que dice el README)."""
        original = {k: evento_de(k)["CommandLine"] for k in ("BEN-005", "BEN-008", "BEN-021", "BEN-022")}
        casos = {
            "BEN-021 desde la carpeta de subidas": h.evento(BENIGNO, "BEN-021", CurrentDirectory="/var/www/portal/uploads"),
            "BEN-021 desde la raíz del portal": h.evento(BENIGNO, "BEN-021", CurrentDirectory="/var/www/portal"),
            "BEN-008 desde otra carpeta": h.evento(BENIGNO, "BEN-008", CurrentDirectory="/tmp"),
            "ATK-003 imitando la carpeta del portal": h.evento(ATAQUE, "ATK-003", CurrentDirectory="/var/www/portal/public"),
            "BEN-008 con sustitución de comandos": h.evento(
                BENIGNO, "BEN-008", CommandLine=re.sub(r"uploads/[\w-]+\.", "uploads/x$(id).", original["BEN-008"], count=1)),
        }
        for id_, comando in original.items():  # al comando exacto se le pega algo antes, después o en otra línea
            for nombre, mutado in (("; id", comando + "; id"), (" && id", comando + " && id"), ("salto de línea", comando + "\nid"),
                                   ("espacio final", comando + " "), ("otro comando antes", "id; " + comando)):
                casos[f"{id_} + {nombre}"] = h.evento(BENIGNO, id_, CommandLine=mutado)
        for nombre, e in casos.items():
            with self.subTest(nombre):
                self.assertIs(vd.evaluar_evento(WEB, e), True)

    def test_las_exclusiones_de_las_otras_reglas_no_se_imitan_con_parecidos(self):
        casos = [  # (regla, evento que se parece a uno excluido pero no es ese)
            ("sudo_by_web_account", "recarga con otro padre", h.evento(BENIGNO, "BEN-023", ParentImage="/usr/bin/bash")),
            ("sudo_by_web_account", "recarga con otro comando", h.evento(
                BENIGNO, "BEN-023", CommandLine="sudo -n /usr/bin/systemctl reload php8.1-fpm; id")),
            ("sudo_by_web_account", "recarga de otro servicio", h.evento(
                BENIGNO, "BEN-023", CommandLine="sudo -n /usr/bin/systemctl reload nginx")),
            ("hidden_binary_in_tmp", "AppImage de otro usuario", h.evento(BENIGNO, "BEN-024", User="root")),
            ("hidden_binary_in_tmp", "AppImage con otro programa", h.evento(
                BENIGNO, "BEN-024", Image="/tmp/.mount_nvim8w3Kd2/usr/bin/vim")),
            ("hidden_binary_in_tmp", "punto de montaje demasiado corto", h.evento(
                BENIGNO, "BEN-024", Image="/tmp/.mount_abc/usr/bin/nvim")),
            ("hidden_binary_in_tmp", "punto de montaje con símbolos", h.evento(
                BENIGNO, "BEN-024", Image="/tmp/.mount_nv;id/usr/bin/nvim")),
            ("hidden_binary_in_tmp", "AppImage lanzado desde otro padre", h.evento(
                BENIGNO, "BEN-024", ParentImage="/usr/bin/python3")),
            ("cron_unexpected_writer", "dpkg con mayúsculas en el nombre", h.evento(
                BENIGNO, "BEN-014", TargetFilename="/etc/cron.d/PHP.dpkg-new")),
            ("cron_unexpected_writer", "dpkg en una subcarpeta", h.evento(
                BENIGNO, "BEN-014", TargetFilename="/etc/cron.d/sub/php.dpkg-new")),
            ("cron_unexpected_writer", "dpkg con otro sufijo", h.evento(BENIGNO, "BEN-014", TargetFilename="/etc/cron.d/php.dpkg-old")),
            ("cron_unexpected_writer", "dpkg escribiendo en crontab", h.evento(BENIGNO, "BEN-014", TargetFilename="/etc/crontab")),
            ("cron_unexpected_writer", "dpkg ejecutado por otro usuario", h.evento(BENIGNO, "BEN-014", User="www-data")),
            ("cron_unexpected_writer", "otro intérprete en la tarea de métricas", h.evento(
                BENIGNO, "BEN-015", Image="/usr/bin/python3")),
            ("cron_unexpected_writer", "tarea de métricas con otro nombre", h.evento(
                BENIGNO, "BEN-015", TargetFilename="/etc/cron.d/node-exporter-textfile2")),
        ]
        for nombre, descripcion, e in casos:
            with self.subTest(f"{nombre}: {descripcion}"):
                self.assertIs(vd.evaluar_evento(POR_NOMBRE[nombre], e), True)

    def test_politica_de_exclusiones(self):
        """Cada filter_* exige al menos dos campos exactos: un solo valor por campo, sin contains, startswith, endswith ni comodines."""
        total = 0
        for nombre, regla in CONJUNTO:
            for filtro, bloque in regla["detection"].items():
                if not filtro.startswith("filter_"):
                    continue
                total += 1
                with self.subTest(f"{nombre}/{filtro}"):
                    self.assertGreaterEqual(len(bloque), 2)
                    for clave, valor in bloque.items():
                        modificadores = set(clave.split("|")[1:])
                        self.assertFalse(modificadores & {"contains", "startswith", "endswith", "all"}, clave)
                        self.assertNotIsInstance(valor, list, f"{clave}: una lista de alternativas ensancha la exclusión")
                        if "re" in modificadores:
                            self.assertTrue(str(valor).startswith("^") and str(valor).endswith("$"), f"{clave}: regex sin anclar")
                        else:
                            self.assertNotRegex(str(valor), r"[*?]", f"{clave}: sin comodines")
        self.assertEqual(total, len(self.CONOCIDOS))

    def test_cada_filtro_exige_todos_sus_campos(self):
        """Los de las reglas del servidor web exigen carpeta y comando completo; el resto, programa, usuario y padre o archivo."""
        existentes = {(n, f): {k.split("|")[0] for k in bloque}
                      for n, regla in CONJUNTO for f, bloque in regla["detection"].items() if f.startswith("filter_")}
        self.assertEqual(existentes, self.CAMPOS)
        self.assertEqual({clave for clave in self.CAMPOS}, {(r, f) for r, f in self.CONOCIDOS.values()})

    def test_todo_filtro_participa_en_la_condicion(self):
        for nombre, regla in CONJUNTO:
            det = regla["detection"]
            nombres = [n for n in det if n not in BLOQUES_QUE_NO_SON_DE_SELECCION]
            filtros = [n for n in nombres if n.startswith("filter_")]
            base = {n: not n.startswith("filter_") for n in nombres}
            self.assertTrue(vd.Condicion(det["condition"], dict(base)).evaluar(), nombre)
            for f in filtros:
                with self.subTest(f"{nombre}/{f}"):
                    self.assertFalse(vd.Condicion(det["condition"], {**base, f: True}).evaluar())

    def test_los_puntos_ciegos_documentados_siguen_siendo_ciegos(self):
        """Lo que cada regla dice no ver, no lo ve. Si alguna vez deja de ser así, hay que actualizar el README."""
        ciegos = {
            "webserver: proc_open sin pasar por una shell": h.evento(ATAQUE, "ATK-003", Image="/usr/bin/id", CommandLine="id"),
            "webserver: comando dentro de la reverse shell (padre bash)": h.evento(ATAQUE, "ATK-003", ParentImage="/usr/bin/bash"),
            "webserver: servidor que no es PHP, nginx, apache ni httpd": h.evento(ATAQUE, "ATK-003", ParentImage="/usr/bin/node"),
            "webshell: un .jpg que el servidor ejecuta como PHP": h.evento(
                ATAQUE, "ATK-002", TargetFilename="/var/www/portal/uploads/avatar_8f3a.jpg"),
            "webshell: carpeta con otro nombre": h.evento(ATAQUE, "ATK-002", TargetFilename="/var/www/portal/media/avatar_8f3a.php"),
            "webshell: escritor que no es un servidor web": h.evento(ATAQUE, "ATK-002", Image="/usr/sbin/lighttpd"),
            "cron: temporizador de systemd": h.evento(ATAQUE, "ATK-009", TargetFilename="/etc/systemd/system/cache.timer"),
            "cron: la tarea de métricas sobrescrita con python3.10 es igual a BEN-015": h.evento(BENIGNO, "BEN-015"),
            "oculto: payload sin punto en el nombre": h.evento(ATAQUE, "ATK-010", Image="/tmp/cache-upd", CommandLine="/tmp/cache-upd"),
            "oculto: ejecutado a través de un intérprete": h.evento(
                ATAQUE, "ATK-010", Image="/usr/bin/python3", CommandLine="python3 /tmp/.x.py"),
            "oculto: carpeta oculta fuera de las temporales": h.evento(
                ATAQUE, "ATK-010", Image="/home/mrojas/.cache/x", CommandLine="/home/mrojas/.cache/x"),
            "oculto: mrojas con la ruta del AppImage desde bash": h.evento(
                BENIGNO, "BEN-024", CommandLine="/tmp/.mount_nvim8w3Kd2/usr/bin/nvim -c ':!id'"),
            "sudo: pkexec en vez de sudo": h.evento(ATAQUE, "ATK-008", Image="/usr/bin/pkexec"),
            "sudo: servidor web con otro usuario": h.evento(ATAQUE, "ATK-008", User="www"),
            "sudo: imitar a BEN-023 controlando el nombre del padre": h.evento(
                ATAQUE, "ATK-008", CommandLine=evento_de("BEN-023")["CommandLine"], CurrentDirectory="/var/www/portal",
                ParentImage="/usr/bin/php8.1", ParentCommandLine="php artisan schedule:run"),
        }
        for nombre, e in ciegos.items():
            with self.subTest(nombre):
                self.assertIs(vd.evaluar_conjunto(REGLAS, e), False)

    def test_variantes_que_si_alertan_y_las_que_no(self):
        casos = [  # (regla, evento, ¿alerta?)
            ("webshell_script_in_uploads", h.evento(ATAQUE, "ATK-002", TargetFilename="/var/www/portal/uploads/x.PHP"), True),
            ("webshell_script_in_uploads", h.evento(ATAQUE, "ATK-002", TargetFilename="/var/www/portal/upload/x.phtml"), True),
            ("webshell_script_in_uploads", h.evento(ATAQUE, "ATK-002", TargetFilename="/var/www/portal/uploads/x.phar"), True),
            ("webshell_script_in_uploads", h.evento(ATAQUE, "ATK-002", Image="/usr/sbin/nginx"), True),
            ("webshell_script_in_uploads", h.evento(ATAQUE, "ATK-002", Image="/usr/sbin/apache2"), True),
            ("webshell_script_in_uploads", h.evento(BENIGNO, "BEN-025"), False),  # .php de la plantilla, fuera de uploads
            ("webshell_script_in_uploads", h.evento(BENIGNO, "BEN-007"), False),  # una imagen en uploads
            ("cron_unexpected_writer", h.evento(ATAQUE, "ATK-009", TargetFilename="/etc/crontab"), True),
            ("cron_unexpected_writer", h.evento(ATAQUE, "ATK-009", TargetFilename="/var/spool/cron/crontabs/root"), True),
            ("cron_unexpected_writer", h.evento(ATAQUE, "ATK-009", TargetFilename="/etc/cron.hourly/x", Image="/bin/bash"), True),
            ("cron_unexpected_writer", h.evento(ATAQUE, "ATK-009", TargetFilename="/etc/nginx/nginx.conf"), False),
            ("hidden_binary_in_tmp", h.evento(ATAQUE, "ATK-010", Image="/dev/shm/.x"), True),
            ("hidden_binary_in_tmp", h.evento(ATAQUE, "ATK-010", Image="/var/tmp/.hidden/bin/tool"), True),
            ("hidden_binary_in_tmp", h.evento(ATAQUE, "ATK-010", Image="/tmp/a/.b/c"), True),
            ("hidden_binary_in_tmp", h.evento(ATAQUE, "ATK-010", Image="/tmp/normal"), False),
            ("hidden_binary_in_tmp", h.evento(ATAQUE, "ATK-010", Image="/home/mrojas/.local/bin/tool"), False),
            ("sudo_by_web_account", h.evento(ATAQUE, "ATK-008", User="nginx"), True),
            ("sudo_by_web_account", h.evento(ATAQUE, "ATK-008", User="apache"), True),
            ("sudo_by_web_account", h.evento(ATAQUE, "ATK-008", Image="/usr/local/bin/sudo"), True),
            ("sudo_by_web_account", h.evento(ATAQUE, "ATK-008", User="mrojas"), False),  # un administrador usa sudo todos los días
            ("sudo_by_web_account", h.evento(ATAQUE, "ATK-008", Image="/opt/tools/mysudo"), False),  # su nombre contiene "sudo" pero no es sudo
            ("webserver_spawns_shell", h.evento(ATAQUE, "ATK-003", ParentImage="/usr/sbin/nginx"), True),
            ("webserver_spawns_shell", h.evento(ATAQUE, "ATK-003", ParentImage="/usr/sbin/httpd"), True),
            ("webserver_spawns_shell", h.evento(ATAQUE, "ATK-003", Image="/bin/bash"), True),
            ("webserver_spawns_shell", h.evento(ATAQUE, "ATK-003", Image="/bin/sh"), True),
        ]
        for nombre, e, esperado in casos:
            with self.subTest(f"{nombre}: {e.get('Image')} {e.get('TargetFilename', '')} -> {esperado}"):
                self.assertIs(vd.evaluar_evento(POR_NOMBRE[nombre], e), esperado)


class TestFormatoDeLasReglas(unittest.TestCase):
    def test_hay_cinco_reglas_en_un_orden_estable(self):
        self.assertEqual(NOMBRES, ["cron_unexpected_writer", "webshell_script_in_uploads", "hidden_binary_in_tmp",
                                   "sudo_by_web_account", "webserver_spawns_shell"])
        self.assertEqual(len(list(h.REGLAS_DIR.iterdir())), 5)  # ni borradores ni archivos sueltos

    def test_campos_obligatorios(self):
        for nombre, regla in CONJUNTO:
            with self.subTest(nombre):
                for campo in ("title", "id", "status", "description", "author", "date", "tags", "logsource", "detection",
                              "falsepositives", "level", "references"):
                    self.assertTrue(regla.get(campo), campo)
                self.assertRegex(regla["id"], r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
                self.assertIn(regla["status"], {"stable", "test", "experimental", "deprecated", "unsupported"})
                self.assertIn(regla["level"], {"informational", "low", "medium", "high", "critical"})
                self.assertRegex(str(regla["date"]), r"^\d{4}/\d{2}/\d{2}$")
                self.assertEqual(regla["author"], "Nicolás Ormeño")
                self.assertEqual(regla["logsource"]["product"], "linux")

    def test_los_ids_son_distintos(self):
        self.assertEqual(len({regla["id"] for regla in REGLAS}), len(REGLAS))

    def test_el_nombre_del_archivo_dice_el_tipo_de_log(self):
        prefijos = {"proc_creation": "process_creation", "file_event": "file_event"}
        for ruta in sorted(h.REGLAS_DIR.glob("*.yml")):
            regla = vd.cargar_regla(ruta)
            with self.subTest(ruta.name):
                self.assertTrue(re.fullmatch(r"(proc_creation|file_event)_lnx_[a-z0-9_]+\.yml", ruta.name))
                self.assertEqual(prefijos[ruta.name.split("_lnx_")[0]], regla["logsource"]["category"])

    def test_etiquetas_attack_validas_y_conocidas_por_la_consola(self):
        for nombre, regla in CONJUNTO:
            with self.subTest(nombre):
                for etiqueta in regla["tags"]:
                    self.assertRegex(etiqueta, r"^attack\.([a-z_-]+|t\d{4}(\.\d{3})?)$")
                tecnicas = vd.tecnicas_de_regla(regla)
                self.assertTrue(tecnicas)
                for tecnica in tecnicas:
                    self.assertIn(tecnica, h.bc.TECNICAS)
                    self.assertTrue(any(tecnica.replace(".", "/") in r for r in regla["references"]), tecnica)

    def test_cada_regla_cuenta_sus_puntos_ciegos(self):
        for ruta in h.REGLAS_DIR.glob("*.yml"):
            with self.subTest(ruta.name):
                self.assertIn("# Puntos ciegos conocidos de esta regla:", ruta.read_text(encoding="utf-8"))

    def test_archivos_en_utf8_sin_bom_y_con_salto_final(self):
        for ruta in h.REGLAS_DIR.glob("*.yml"):
            datos = ruta.read_bytes()
            with self.subTest(ruta.name):
                datos.decode("utf-8")
                self.assertFalse(datos.startswith(b"\xef\xbb\xbf"))
                self.assertTrue(datos.endswith(b"\n"))

    def test_las_reglas_con_saltos_crlf_miden_lo_mismo(self):
        """Un archivo guardado con saltos de Windows (CRLF) no cambia ninguna alerta: .gitattributes los normaliza al subirlos."""
        with tempfile.TemporaryDirectory() as carpeta:
            for ruta in h.REGLAS_DIR.glob("*.yml"):
                (Path(carpeta) / ruta.name).write_bytes(ruta.read_bytes().replace(b"\n", b"\r\n"))
            con_crlf = [regla for _, regla in vd.cargar_reglas([carpeta])]
        for e in ATAQUE + BENIGNO:
            limpio = vd.sin_etiqueta(e)
            with self.subTest(e["EventRecordID"]):
                self.assertEqual(vd.reglas_que_alertan(con_crlf, limpio), vd.reglas_que_alertan(REGLAS, limpio))


class TestCargaDeReglas(unittest.TestCase):
    @staticmethod
    def copiar(carpeta, nombre, como=None):
        destino = Path(carpeta) / (como or nombre)
        destino.write_bytes((h.REGLAS_DIR / nombre).read_bytes())
        return destino

    def test_orden_y_nombres_cortos(self):
        rutas = vd.rutas_de_reglas()
        self.assertEqual([r.name for r in rutas], sorted(r.name for r in rutas))
        self.assertEqual([vd.nombre_corto(r) for r in rutas], NOMBRES)
        self.assertEqual(vd.nombre_corto("sin_prefijo.yml"), "sin_prefijo")

    def test_se_pueden_mezclar_archivos_y_carpetas(self):
        with tempfile.TemporaryDirectory() as carpeta:
            self.copiar(carpeta, "file_event_lnx_cron_unexpected_writer.yml")
            cargadas = vd.cargar_reglas([carpeta, h.REGLA_WEBSERVER])
        self.assertEqual([n for n, _ in cargadas], ["cron_unexpected_writer", "webserver_spawns_shell"])

    def test_una_carpeta_sin_reglas_es_un_error(self):
        with tempfile.TemporaryDirectory() as carpeta:
            (Path(carpeta) / "notas.txt").write_text("no es una regla", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "No hay ninguna regla"):
                vd.cargar_reglas([carpeta])

    def test_nombre_o_id_repetidos_se_rechazan(self):
        with tempfile.TemporaryDirectory() as uno, tempfile.TemporaryDirectory() as dos:
            self.copiar(uno, "proc_creation_lnx_webserver_spawns_shell.yml")
            self.copiar(dos, "proc_creation_lnx_webserver_spawns_shell.yml")
            with self.assertRaisesRegex(ValueError, "Dos reglas se llaman 'webserver_spawns_shell'"):
                vd.cargar_reglas([uno, dos])
        with tempfile.TemporaryDirectory() as carpeta:
            self.copiar(carpeta, "proc_creation_lnx_webserver_spawns_shell.yml")
            self.copiar(carpeta, "proc_creation_lnx_webserver_spawns_shell.yml", "proc_creation_lnx_copia.yml")
            with self.assertRaisesRegex(ValueError, "aparece en dos reglas"):
                vd.cargar_reglas([carpeta])

    def test_una_regla_sin_condicion_es_un_error(self):
        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "proc_creation_lnx_sin_condicion.yml"
            ruta.write_text("title: x\ndetection:\n  selection:\n    Image: /bin/sh\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "condition"):
                vd.cargar_regla(ruta)

    def test_quien_alerta_sobre_un_evento(self):
        e008, e001 = vd.sin_etiqueta(evento_de("ATK-008")), vd.sin_etiqueta(evento_de("ATK-001"))
        self.assertEqual(vd.reglas_que_alertan(REGLAS, e008), [NOMBRES.index("sudo_by_web_account")])
        self.assertEqual(vd.reglas_que_alertan(REGLAS, e001), [])
        self.assertIs(vd.evaluar_conjunto(REGLAS, e008), True)
        self.assertIsNone(vd.evaluar_conjunto(REGLAS, e001))  # ninguna regla vigila el log web
        self.assertIs(vd.evaluar_conjunto(REGLAS, vd.sin_etiqueta(evento_de("BEN-001"))), False)
        self.assertIsNone(vd.evaluar_conjunto(WEB, vd.sin_etiqueta(evento_de("ATK-002"))))  # una regla suelta también sirve
        self.assertEqual(vd.codigos([0, 4]), "R1,R5")
        self.assertEqual(vd.codigos([]), "-")

    def test_un_archivo_con_la_etiqueta_cambiada_se_rechaza(self):
        with self.assertRaisesRegex(ValueError, "etiqueta 'benign' en un archivo de eventos 'malicious'"):
            vd.puntuar(REGLAS, BENIGNO, "malicious")


class TestComparaciones(unittest.TestCase):
    def test_modificadores(self):
        casos = [
            ("/usr/bin/DASH", ["endswith"], "/dash", True),  # Sigma no distingue mayúsculas en texto normal
            ("abc", ["contains"], "b", True),
            ("abc", ["startswith"], "b", False),
            ("abc", [], "a*c", True),
            ("abc", [], "a?c", True),
            ("ABC", ["re"], "abc", False),  # la regex sí las distingue
            ("sh -c id", ["re"], r"^sh -c \w+$", True),
            ("xabcx", ["re"], "abc", True),  # la regex busca dentro del texto: por eso los filtros la anclan con ^ y $
            ("/tmp/.mount_x/usr/bin/nvimEXTRA", ["re"], r"^/tmp/\.mount_x/usr/bin/nvim$", False),
        ]
        for valor, mods, patron, esperado in casos:
            with self.subTest(valor=valor, mods=mods, patron=patron):
                self.assertEqual(vd.coincide(valor, mods, patron), esperado)

    def test_listas_all_y_campos_ausentes(self):
        e = {"x": "foo bar"}
        self.assertTrue(vd.campo_coincide(e, "x|contains", ["zzz", "foo"]))  # lista = OR
        self.assertTrue(vd.campo_coincide(e, "x|contains|all", ["foo", "bar"]))
        self.assertFalse(vd.campo_coincide(e, "x|contains|all", ["foo", "zzz"]))
        self.assertFalse(vd.campo_coincide(e, "y|contains", "foo"))
        with self.assertRaises(ValueError):
            vd.campo_coincide(e, "x|base64offset|contains", "foo")


class TestCondiciones(unittest.TestCase):
    def test_el_parser_coincide_con_python_en_500_expresiones(self):
        azar = random.Random(7)

        def generar(profundidad=0):
            r = azar.random()
            if profundidad > 3 or r < 0.3:
                return azar.choice("abc")
            if r < 0.45:
                return "not " + generar(profundidad + 1)
            if r < 0.6:
                return "(" + generar(profundidad + 1) + ")"
            return generar(profundidad + 1) + " " + azar.choice(["and", "or"]) + " " + generar(profundidad + 1)

        def evaluar(nodo, valores):  # evaluador mínimo sobre el árbol de Python: sin usar eval
            if isinstance(nodo, ast.Expression):
                return evaluar(nodo.body, valores)
            if isinstance(nodo, ast.BoolOp):
                partes = [evaluar(x, valores) for x in nodo.values]
                return all(partes) if isinstance(nodo.op, ast.And) else any(partes)
            if isinstance(nodo, ast.UnaryOp) and isinstance(nodo.op, ast.Not):
                return not evaluar(nodo.operand, valores)
            if isinstance(nodo, ast.Name):
                return valores[nodo.id]
            raise AssertionError(ast.dump(nodo))

        for _ in range(500):
            texto, valores = generar(), {k: azar.random() < 0.5 for k in "abc"}
            esperado = evaluar(ast.parse(texto, mode="eval"), valores)
            self.assertEqual(vd.Condicion(texto, dict(valores)).evaluar(), esperado, texto)

    def test_cuantificadores(self):
        r = {"x1": False, "x2": False, "a": True}
        self.assertTrue(vd.Condicion("a and not 1 of x*", dict(r)).evaluar())
        self.assertFalse(vd.Condicion("all of them", dict(r)).evaluar())
        self.assertTrue(vd.Condicion("1 of them", dict(r)).evaluar())

    def test_condiciones_invalidas_fallan_con_un_error_claro(self):
        for texto in ("a and", "(a", "a b", "a and zzz", "1 of nada*"):
            with self.subTest(texto), self.assertRaises(ValueError):
                vd.Condicion(texto, {"a": True, "b": True}).evaluar()


class TestValidadorEnLaTerminal(unittest.TestCase):
    def correr_con_reglas(self, modificar, *argumentos):
        """Escribe las cinco reglas en una carpeta temporal, deja que `modificar` cambie las que quiera y corre el validador."""
        with tempfile.TemporaryDirectory() as carpeta:
            reglas = {nombre: copy.deepcopy(regla) for nombre, regla in CONJUNTO}
            modificar(reglas)
            for nombre, regla in reglas.items():
                (Path(carpeta) / ARCHIVOS[nombre]).write_text(
                    yaml.safe_dump(regla, allow_unicode=True, sort_keys=False), encoding="utf-8")
            return h.ejecutar("detections/validate_detection.py", "--rule", carpeta, *argumentos)

    @staticmethod
    def quitar_filtros(reglas, solo=None):
        for nombre in ([solo] if solo else list(reglas)):
            reglas[nombre] = sin_filtros(reglas[nombre])

    def test_el_laboratorio_pasa(self):
        codigo, salida, _ = h.ejecutar("detections/validate_detection.py")
        self.assertEqual(codigo, 0)
        for texto in ("Reglas cargadas: 5", "R1  cron_unexpected_writer       high     file_event       T1053.003",
                      "R5  webserver_spawns_shell       high     process_creation T1505.003, T1059.004",
                      "TP 8   FN 0   FP 0   TN 22", "Precisión 100%   Recall 100%",
                      "Fuera de alcance de las reglas: 2 de ataque y 3 benignos",
                      "Cobertura de la cadena: 8 de 10 eventos de ataque con alerta",
                      "R5  webserver_spawns_shell       alertas 4 (sobre ataque 4, sobre benignos 0)   excluidos por filtro 4",
                      "R2  webshell_script_in_uploads   alertas 1 (sobre ataque 1, sobre benignos 0)   excluidos por filtro 0",
                      "Primera alerta: ATK-002 a las 02:14:07", "ATK-007  +3:23", "VEREDICTO: OK"):
            self.assertIn(texto, salida)
        self.assertIn("(ninguna alerta; usa -v para ver los 25 eventos)", salida)

    def test_cada_linea_de_ataque_dice_que_regla_alerto(self):
        _, salida, _ = h.ejecutar("detections/validate_detection.py")
        lineas = {m.group(1): m.group(0) for m in re.finditer(r"^  (ATK-\d+)  \d\d:\d\d:\d\d .*$", salida, re.MULTILINE)}
        self.assertEqual(len(lineas), 10)  # las 10 del ataque; la lista de actividad posterior lleva "+m:ss", no una hora
        esperado = {"ATK-002": "R2", "ATK-003": "R5", "ATK-006": "R5", "ATK-008": "R4", "ATK-009": "R1", "ATK-010": "R3"}
        for id_, codigo in esperado.items():
            self.assertRegex(lineas[id_], rf"\bTP\s+{codigo}\b", id_)
        for id_ in ("ATK-001", "ATK-007"):
            self.assertRegex(lineas[id_], r"fuera de alcance\s+-\s", id_)

    def test_con_la_opcion_v_salen_los_benignos(self):
        codigo, salida, _ = h.ejecutar("detections/validate_detection.py", "-v")
        self.assertEqual(codigo, 0)
        self.assertEqual(len([l for l in salida.splitlines() if l.startswith("  BEN-")]), 25)

    def test_con_una_sola_regla_quedan_pasos_sin_alerta(self):
        codigo, salida, _ = h.ejecutar("detections/validate_detection.py", "--rule", h.REGLA_WEBSERVER)
        self.assertEqual(codigo, 0)  # sin falsos positivos y con alertas: la regla sola pasa, aunque deje dos pasos sin cubrir
        for texto in ("Reglas cargadas: 1", "TP 4   FN 2   FP 0   TN 18", "Precisión 100%   Recall 67%",
                      "Fuera de alcance de las reglas: 4 de ataque y 7 benignos",
                      "Cobertura de la cadena: 4 de 10 eventos de ataque con alerta", "Primera alerta: ATK-003",
                      "ATK-008  +4:03", "ATK-009  +4:47", "ATK-010  +5:20", "VEREDICTO: OK"):
            self.assertIn(texto, salida)

    def test_un_filtro_que_falta_provoca_un_falso_positivo(self):
        codigo, salida, _ = self.correr_con_reglas(
            lambda r: r["webserver_spawns_shell"]["detection"].pop("filter_status_page"))
        self.assertEqual(codigo, 1)
        self.assertIn("1 falso(s) positivo(s)", salida)
        self.assertIn("VEREDICTO: FALLA", salida)

    def test_sin_excluir_los_filtros_hay_un_falso_positivo_por_candidato(self):
        codigo, salida, _ = self.correr_con_reglas(self.quitar_filtros)
        self.assertEqual(codigo, 1)
        self.assertIn("8 falso(s) positivo(s)", salida)
        for nombre, esperado in TestExclusiones.SIN_FILTROS.items():
            codigo, salida, _ = self.correr_con_reglas(lambda r, n=nombre: self.quitar_filtros(r, n))
            with self.subTest(nombre):
                self.assertEqual(codigo, 1 if esperado else 0)
                if esperado:
                    self.assertIn(f"{esperado} falso(s) positivo(s)", salida)

    def test_reglas_que_no_detectan_nada_fallan(self):
        def apagar(reglas):
            for regla in reglas.values():  # cada regla exige una selección y su contrario: nunca alerta
                primera = next(n for n in regla["detection"] if n not in BLOQUES_QUE_NO_SON_DE_SELECCION)
                regla["detection"]["condition"] = f"{primera} and not {primera}"
        codigo, salida, _ = self.correr_con_reglas(apagar)
        self.assertEqual(codigo, 1)
        self.assertIn("las reglas no detectan ningún evento de ataque", salida)

    def test_errores_de_las_reglas_o_de_los_archivos_dan_codigo_2(self):
        casos = {
            "bloque inexistente": lambda r: r["webserver_spawns_shell"]["detection"].update(
                condition="selection_parent and selection_inventada"),
            "modificador no soportado": lambda r: r["webserver_spawns_shell"]["detection"].update(
                selection_shell={"CommandLine|base64offset|contains": "x"}),
            "id repetido": lambda r: r["sudo_by_web_account"].update(id=r["webserver_spawns_shell"]["id"]),
        }
        for nombre, modificar in casos.items():
            with self.subTest(nombre):
                codigo, _, error = self.correr_con_reglas(modificar)
                self.assertEqual(codigo, 2)
                self.assertTrue(error.startswith("Error:"), error)
        with tempfile.TemporaryDirectory() as vacia:
            codigo, _, error = h.ejecutar("detections/validate_detection.py", "--rule", vacia)
            self.assertEqual(codigo, 2)
            self.assertIn("No hay ninguna regla Sigma", error)
        self.assertEqual(h.ejecutar("detections/validate_detection.py", "--rule", "no_existe.yml")[0], 2)
        self.assertEqual(h.ejecutar("detections/validate_detection.py", "--attack", "no_existe.json")[0], 2)
        codigo, _, error = h.ejecutar("detections/validate_detection.py", "--attack", h.BENIGNO)  # archivos cambiados de sitio
        self.assertEqual(codigo, 2)
        self.assertIn("etiqueta 'benign' en un archivo de eventos 'malicious'", error)


if __name__ == "__main__":
    unittest.main()
