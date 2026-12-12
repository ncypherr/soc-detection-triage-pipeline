"""La documentación también se prueba: lo que el README y el informe afirman se compara con lo que el código produce.

Si cambian las reglas, la telemetría o la estructura del repositorio y el texto no se actualiza, estas pruebas fallan.
"""
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from collections import Counter
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers as h  # noqa: E402
from helpers import te, vd  # noqa: E402

README = h.README.read_text(encoding="utf-8")
INFORME = h.INFORME.read_text(encoding="utf-8")
ATAQUE, BENIGNO = h.cargar(h.ATAQUE), h.cargar(h.BENIGNO)
CONJUNTO = vd.cargar_reglas()  # [(nombre corto, regla)]
REGLAS = [regla for _, regla in CONJUNTO]
POR_NOMBRE = dict(CONJUNTO)
POR_ID = {e["EventRecordID"]: e for e in ATAQUE}
TECNICA = re.compile(r"T\d{4}(?:\.\d{3})?")
IGNORADOS = {"__pycache__", ".git", ".venv", "venv", ".vscode", ".idea", "Thumbs.db", "desktop.ini"}


def falta(texto, fragmento):
    """Mensaje corto cuando un texto no contiene lo esperado (assertIn volcaría el README entero)."""
    return None if fragmento in texto else f"falta {fragmento!r}"


def filas(texto):
    """Filas de las tablas Markdown como listas de celdas, sin la fila de guiones."""
    for linea in texto.splitlines():
        if linea.startswith("|") and not re.fullmatch(r"\|[-| :]+\|", linea):
            yield [c.strip() for c in linea.strip().strip("|").split("|")]


def hora(id_):
    return vd.hora(POR_ID[id_])


def quien_alerta(evento):
    return [CONJUNTO[i][0] for i in vd.reglas_que_alertan(REGLAS, vd.sin_etiqueta(evento))]


def lista(ids):
    return ", ".join(sorted(ids)) or "-"


def minutos_y_segundos(desde, hasta):
    m, s = divmod(round((hora(hasta) - hora(desde)).total_seconds()), 60)
    return f"{m} min {s} s"


def archivos_reales():
    """Todo lo que existe en el repositorio y no es ruido local (lo que .gitignore deja fuera)."""
    return {p.relative_to(h.RAIZ).as_posix() for p in h.RAIZ.rglob("*")
            if not set(p.relative_to(h.RAIZ).parts) & IGNORADOS
            and not p.name.endswith(".pyc") and not re.fullmatch(r"borrador.*\.md", p.name)}


def arbol_del_readme():
    bloque = README.split("## Estructura", 1)[1].split("```text", 1)[1].split("```", 1)[0]
    rutas, pila = set(), []
    for linea in bloque.strip("\n").splitlines()[1:]:  # la primera línea es la carpeta raíz
        m = re.fullmatch(r"((?:│   |    )*)(?:├── |└── )(.+?)/?", linea)
        assert m, f"línea del árbol que no entiendo: {linea!r}"
        pila = pila[:len(m.group(1)) // 4] + [m.group(2)]
        rutas.add("/".join(pila))
    return rutas


class TestTablasContraLaTelemetria(unittest.TestCase):
    def test_readme_e_informe_listan_las_tecnicas_del_laboratorio(self):
        esperado = {k: set(e["ground_truth"]["techniques"]) for k, e in POR_ID.items()}
        readme = {c[1]: set(TECNICA.findall(c[3])) for c in filas(README) if len(c) == 4 and c[1].startswith("ATK-")}
        informe = {c[1]: set(TECNICA.findall(c[4])) for c in filas(INFORME) if len(c) == 6 and c[1].startswith("ATK-")}
        self.assertEqual(readme, esperado)
        self.assertEqual(informe, esperado)

    def test_hora_usuario_y_regla_de_cada_fila_del_informe(self):
        vistas = 0
        for c in filas(INFORME):
            if len(c) == 6 and c[1].startswith("ATK-"):
                vistas += 1
                with self.subTest(c[1]):
                    self.assertEqual(c[0], POR_ID[c[1]]["UtcTime"][11:19])
                    self.assertEqual(c[2], POR_ID[c[1]].get("User") or "-")
                    self.assertEqual([n.strip("`") for n in c[5].split(", ") if n], quien_alerta(POR_ID[c[1]]))
        self.assertEqual(vistas, len(ATAQUE))

    def test_las_cifras_del_informe_salen_de_la_telemetria(self):
        inicio, fin = hora("ATK-001"), hora("ATK-010")
        self.assertIsNone(falta(INFORME, f"{inicio:%Y-%m-%d}, de {inicio:%H:%M:%S} a {fin:%H:%M:%S} UTC "
                      f"({minutos_y_segundos('ATK-001', 'ATK-010')} observados)"))
        self.assertIsNone(falta(INFORME, f"{round((hora('ATK-002') - hora('ATK-001')).total_seconds() * 1000)} ms después"))
        self.assertIsNone(falta(INFORME, f"unos {round((hora('ATK-003') - hora('ATK-002')).total_seconds())} segundos antes"))
        for evento, nombre in (("ATK-008", "sudo"), ("ATK-009", "persistencia"), ("ATK-010", "payload")):
            with self.subTest(nombre):
                self.assertIsNone(falta(INFORME, f"{minutos_y_segundos('ATK-002', evento)} antes"))
        self.assertIsNone(falta(INFORME, str(POR_ID["ATK-002"]["ProcessId"])))  # el php-fpm que escribió el web shell
        self.assertIsNone(falta(INFORME, str(POR_ID["ATK-007"]["ProcessId"])))  # el bash que abrió la conexión al C2
        con_alerta = [e["EventRecordID"] for e, _, v in vd.puntuar(REGLAS, ATAQUE, "malicious") if v == "TP"]
        primera = min(con_alerta, key=hora)
        self.assertEqual(primera, "ATK-002")
        self.assertIsNone(falta(INFORME, f"primera alerta a las {hora(primera):%H:%M:%S} UTC ({primera}, `{quien_alerta(POR_ID[primera])[0]}`)"))
        self.assertIsNone(falta(INFORME, f"Las reglas alertaron en {len(con_alerta)} de los {len(ATAQUE)} eventos"))

    def test_los_indicadores_del_informe_son_los_que_imprime_el_triage(self):
        salida = h.ejecutar("automation/triage_enricher.py")[1]
        impresos = {m.group(1) for m in re.finditer(r"^\| (?:ip|url|dominio|sha256|ruta) \| `([^`]+)`", salida, re.M)}
        seccion = INFORME.split("## Indicadores (IOC)", 1)[1].split("\n## ", 1)[0]
        self.assertEqual(impresos, set(re.findall(r"`([^`]+)`", seccion)))
        self.assertEqual(len(impresos), 7)

    def test_ningun_indicador_aparece_sin_defang(self):
        crudos = [valor for evento in (h.ATAQUE, h.BENIGNO) for tipo, valor in te.extraer_iocs(te.cargar_eventos(evento))
                  if tipo in ("ip", "url", "dominio")]
        self.assertGreaterEqual(len(crudos), 5)
        for nombre, texto in (("README", README), ("informe", INFORME)):
            for valor in crudos:
                with self.subTest(nombre=nombre, valor=valor):
                    self.assertNotIn(valor, texto)


class TestReglasDelReadme(unittest.TestCase):
    """La tabla de reglas del README sale de los archivos de reglas y de lo que el validador mide con ellos."""

    @classmethod
    def setUpClass(cls):
        tabla = README.split("## Reglas", 1)[1].split("\n## ", 1)[0]
        cls.filas = {c[0].strip("`"): c for c in filas(tabla) if len(c) == 6 and c[0] != "Regla"}

    def test_estan_las_cinco_reglas(self):
        self.assertEqual(set(self.filas), {n for n, _ in CONJUNTO})

    def test_nivel_y_tecnicas_son_los_del_archivo(self):
        for nombre, regla in CONJUNTO:
            with self.subTest(nombre):
                c = self.filas[nombre]
                self.assertEqual(c[2], ", ".join(vd.tecnicas_de_regla(regla)))
                self.assertEqual(c[3], regla["level"])

    def test_en_que_eventos_alerta_y_que_eventos_excluye_cada_regla(self):
        alertas = {n: set() for n, _ in CONJUNTO}
        excluidos = {n: set() for n, _ in CONJUNTO}
        for e in ATAQUE + BENIGNO:
            limpio = vd.sin_etiqueta(e)
            for nombre, regla in CONJUNTO:
                if vd.evaluar_evento(regla, limpio) is True:
                    alertas[nombre].add(e["EventRecordID"])
                elif vd.evaluar_evento(regla, limpio) is False:
                    bloques = vd.bloques_de(regla, limpio)
                    if vd.es_candidato(bloques) and vd.filtros_que_excluyen(bloques):
                        excluidos[nombre].add(e["EventRecordID"])
        for nombre, _ in CONJUNTO:
            with self.subTest(nombre):
                self.assertEqual(self.filas[nombre][4], lista(alertas[nombre]))
                self.assertEqual(self.filas[nombre][5], lista(excluidos[nombre]))

    def test_cada_regla_tiene_su_descripcion_en_el_readme_y_en_el_archivo(self):
        for nombre, regla in CONJUNTO:
            with self.subTest(nombre):
                self.assertGreater(len(self.filas[nombre][1]), 20)
                self.assertTrue(regla["title"])

    def test_el_readme_cuenta_la_historia_de_la_primera_regla(self):
        sola = Counter(v for _, _, v in vd.puntuar([POR_NOMBRE["webserver_spawns_shell"]], ATAQUE, "malicious"))
        self.assertEqual((sola["TP"], sola["FN"]), (4, 2))
        recall = vd.porcentaje(sola["TP"], sola["TP"] + sola["FN"]).replace("%", " %")
        todas = Counter(v for _, _, v in vd.puntuar(REGLAS, ATAQUE, "malicious"))
        recall_total = vd.porcentaje(todas["TP"], todas["TP"] + todas["FN"]).replace("%", " %")
        dichos = Counter(re.findall(r"recall de (\d+ %)", README))
        self.assertGreaterEqual(dichos[recall], 2)  # en la historia de las reglas y en la tabla de resultados
        self.assertEqual(set(dichos), {recall, recall_total})
        con_alerta = [e for e, _, v in vd.puntuar(REGLAS, ATAQUE, "malicious") if v == "TP"]
        primera_sola = min((e for e, _, v in vd.puntuar([POR_NOMBRE["webserver_spawns_shell"]], ATAQUE, "malicious") if v == "TP"), key=vd.hora)
        adelanto = round((vd.hora(primera_sola) - min((vd.hora(e) for e in con_alerta))).total_seconds())
        self.assertIsNone(falta(README, f"({primera_sola['EventRecordID']}) a la creación del web shell (ATK-002), {adelanto} segundos antes"))


class TestResultadosDelReadme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tabla = README.split("## Resultados", 1)[1].split("\n## ", 1)[0]
        cls.celdas = {c[0]: c[1] for c in filas(tabla) if len(c) == 2 and c[0] != "Medida"}
        cls.ataque = vd.puntuar(REGLAS, ATAQUE, "malicious")
        cls.benigno = vd.puntuar(REGLAS, BENIGNO, "benign")

    def ids(self, veredicto):
        return sorted(e["EventRecordID"] for e, _, v in self.ataque + self.benigno if v == veredicto)

    def test_cantidades(self):
        evaluados = lambda filas_: sum(1 for _, _, v in filas_ if v != "fuera de alcance")  # noqa: E731
        c = self.celdas
        self.assertEqual(c["Eventos de ataque / benignos"], f"{len(ATAQUE)} / {len(BENIGNO)}")
        self.assertEqual(c["Eventos que las reglas pueden evaluar (`file_event` y `process_creation`)"],
                         f"{evaluados(self.ataque)} de ataque y {evaluados(self.benigno)} benignos")
        tp, fn = self.ids("TP"), self.ids("FN")
        sin_alerta = " y ".join(sorted(e["EventRecordID"] for e in ATAQUE if e["EventRecordID"] not in tp))
        self.assertEqual(c["Verdaderos positivos"], f"{len(tp)} (todos los de ataque menos {sin_alerta})")
        self.assertEqual(c["Falsos negativos"], str(len(fn)))
        self.assertEqual(c["Falsos positivos"], str(len(self.ids("FP"))))
        self.assertEqual(c["Verdaderos negativos"], str(len(self.ids("TN"))))
        self.assertEqual(c["Cobertura de la cadena completa"].split(":")[0], f"{len(tp)} de {len(ATAQUE)} eventos")
        self.assertEqual(self.ids("FN"), [])  # el README habla de falsos negativos como un cero; si cambia, hay que reescribirlo
        for id_ in ("ATK-001", "ATK-007"):
            self.assertIn(id_, c["Cobertura de la cadena completa"])

    def test_con_la_primera_regla_sola(self):
        sola = vd.puntuar([POR_NOMBRE["webserver_spawns_shell"]], ATAQUE, "malicious")
        tp = sum(1 for _, _, v in sola if v == "TP")
        fn = sorted(e["EventRecordID"] for e, _, v in sola if v == "FN")
        recall = vd.porcentaje(tp, tp + len(fn)).replace("%", " %")
        self.assertEqual(self.celdas["Con la primera regla sola"],
                         f"{tp} de {len(ATAQUE)} eventos y recall de {recall}: {' y '.join(fn)} sin alerta")

    def test_precision_y_recall(self):
        tp, fn, fp = (len(self.ids(v)) for v in ("TP", "FN", "FP"))
        esperado = f"{vd.porcentaje(tp, tp + fp)} / {vd.porcentaje(tp, tp + fn)}".replace("%", " %")
        self.assertEqual(self.celdas["Precisión / recall en su alcance"], esperado)

    def test_ventana_de_respuesta(self):
        texto = self.celdas["Ventana de respuesta"]
        self.assertIn("La primera alerta (ATK-002)", texto)
        self.assertIn(f"{minutos_y_segundos('ATK-002', 'ATK-008')} antes del `sudo`", texto)
        self.assertIn(f"{minutos_y_segundos('ATK-002', 'ATK-010')} antes de ejecutar el payload", texto)

    def test_veredictos_del_triage(self):
        for clave, argumentos, esperado in (
                ("Triage del ataque", (), "`VERDADERO POSITIVO`, confianza alta, prioridad crítica"),
                ("Triage del baseline", ("--events", h.BENIGNO), "`BENIGNO PROBABLE`, prioridad baja")):
            with self.subTest(clave):
                nombre, confianza, prioridad = re.search(r"\*\*(.+?)\*\* \| confianza (\w+) \| prioridad (\w+)",
                                                         h.ejecutar("automation/triage_enricher.py", *argumentos)[1]).groups()
                self.assertEqual(self.celdas[clave], esperado)
                self.assertIn(f"`{nombre}`", self.celdas[clave])
                self.assertIn(f"prioridad {prioridad}", self.celdas[clave])
                if "confianza" in esperado:
                    self.assertIn(f"confianza {confianza}", self.celdas[clave])

    def test_otras_cifras_del_texto(self):
        total = len(ATAQUE) + len(BENIGNO)
        self.assertIsNone(falta(README, f"suma {len(BENIGNO)} eventos legítimos"))
        self.assertIsNone(falta(README, f"resultado de los {total} eventos"))


class TestFormato(unittest.TestCase):
    def test_todas_las_filas_de_cada_tabla_tienen_el_mismo_ancho(self):
        for nombre, texto in (("README", README), ("informe", INFORME)):
            ancho = None
            for linea in texto.splitlines():
                if not linea.startswith("|"):
                    ancho = None
                    continue
                n = len(linea.strip().strip("|").split("|"))
                ancho = ancho or n
                self.assertEqual(n, ancho, f"{nombre}: {linea[:70]}")

    def test_los_enlaces_relativos_apuntan_a_archivos_que_existen(self):
        for nombre, texto, base in (("README", README, h.RAIZ), ("informe", INFORME, h.RAIZ / "incident-reports")):
            for destino in re.findall(r"\]\(([^)#\s]+)\)", texto):
                if not destino.startswith("http"):
                    with self.subTest(nombre=nombre, destino=destino):
                        self.assertTrue((base / destino).exists())

    def test_las_capturas_son_png_validos(self):
        for ruta in sorted((h.RAIZ / "docs" / "img").glob("*.png")):
            with self.subTest(ruta.name):
                datos = ruta.read_bytes()
                self.assertEqual(datos[:8], b"\x89PNG\r\n\x1a\n")
                self.assertEqual(datos[12:16], b"IHDR")

    def test_el_arbol_del_readme_es_el_del_repositorio(self):
        arbol, real = arbol_del_readme(), archivos_reales()
        self.assertEqual(arbol - real, set(), "en el README pero no en el repositorio")
        self.assertEqual(real - arbol, set(), "en el repositorio pero no en el README")

    def test_la_licencia_es_mit_y_nombra_al_autor_de_la_regla(self):
        texto = (h.RAIZ / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(texto.startswith("MIT License"))
        self.assertRegex(texto, r"Copyright \(c\) 20\d\d \S")
        self.assertIn("Permission is hereby granted, free of charge", texto)
        for regla in REGLAS:
            self.assertIn(regla["author"], texto)


class TestDependencias(unittest.TestCase):
    def test_lo_que_se_importa_esta_declarado(self):
        locales, importados = set(), set()
        for ruta in h.RAIZ.rglob("*.py"):
            if "__pycache__" in ruta.parts:
                continue
            locales.add(ruta.stem)
            for nodo in ast.walk(ast.parse(ruta.read_text(encoding="utf-8"))):
                if isinstance(nodo, ast.Import):
                    importados |= {a.name.split(".")[0] for a in nodo.names}
                elif isinstance(nodo, ast.ImportFrom) and nodo.level == 0 and nodo.module:
                    importados.add(nodo.module.split(".")[0])
        lineas = (h.RAIZ / "automation" / "requirements.txt").read_text(encoding="utf-8").splitlines()
        declarados = {re.split(r"[<>=!~\[\s;]", l.strip(), maxsplit=1)[0].lower() for l in lineas
                      if l.strip() and not l.startswith("#")}
        self.assertEqual(importados - locales - set(sys.stdlib_module_names), {"yaml"})
        self.assertEqual(declarados, {"pyyaml"})


class TestComandosDelReadme(unittest.TestCase):
    def test_los_comandos_documentados_corren_en_una_copia_limpia(self):
        bloque = README.split("## Cómo ejecutarlo", 1)[1].split("```bash", 1)[1].split("```", 1)[0]
        comandos = [linea.split("  #")[0].split() for linea in bloque.splitlines() if linea.startswith("python ")]
        self.assertGreaterEqual(len(comandos), 4)
        with tempfile.TemporaryDirectory() as carpeta:
            clon = Path(carpeta) / "clon"
            shutil.copytree(h.RAIZ, clon, ignore=shutil.ignore_patterns("__pycache__", ".git", ".venv"))
            for comando in comandos:
                with self.subTest(" ".join(comando)):
                    p = subprocess.run([sys.executable, *comando[1:]], cwd=clon, capture_output=True, text=True,
                                       encoding="utf-8", env=dict(os.environ, PYTHONIOENCODING="utf-8"))
                    self.assertEqual(p.returncode, 0, p.stderr)


class TestGit(unittest.TestCase):
    ENTORNO = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

    def git(self, repo, *args, entrada=None):
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, input=entrada,
                              env=self.ENTORNO)

    @unittest.skipUnless(shutil.which("git"), "git no está instalado")
    def test_gitignore_excluye_el_ruido_y_no_pierde_nada_publicable(self):
        ruido = {"detections/__pycache__/validate_detection.cpython-313.pyc", "detections/__pycache__/notas.txt", "tests/helpers.pyc", ".venv/bin/python",
                 "venv/pyvenv.cfg", "incident-reports/borrador-triage.md", ".vscode/settings.json", ".idea/x.xml",
                 "Thumbs.db", "desktop.ini"}
        with tempfile.TemporaryDirectory() as carpeta:
            repo = Path(carpeta)
            self.git(repo, "init", "-q")
            shutil.copy(h.RAIZ / ".gitignore", repo / ".gitignore")
            # -z separa con NUL: en Windows subprocess convierte cada \n de la entrada en \r\n y git leería la \r como parte del nombre
            salida = self.git(repo, "check-ignore", "--stdin", "-z", entrada="\0".join(sorted(ruido | archivos_reales())) + "\0")
            self.assertEqual(set(salida.stdout.split("\0")) - {""}, ruido)

    @unittest.skipUnless(shutil.which("git"), "git no está instalado")
    def test_gitattributes_fuerza_lf_y_trata_los_png_y_las_tipografias_como_binarios(self):
        with tempfile.TemporaryDirectory() as carpeta:
            repo = Path(carpeta)
            self.git(repo, "init", "-q")
            shutil.copy(h.RAIZ / ".gitattributes", repo / ".gitattributes")
            texto = self.git(repo, "check-attr", "text", "eol", "--", "detections/validate_detection.py",
                             "detections/rules/proc_creation_lnx_webserver_spawns_shell.yml",
                             "dashboard/soc_console.html", "telemetry/attack_simulation.json").stdout
            self.assertEqual(len(re.findall(r": text: auto$", texto, re.M)), 4)
            self.assertEqual(len(re.findall(r": eol: lf$", texto, re.M)), 4)
            for binario in ("docs/img/console-resumen.png", "dashboard/assets/saintsec-logo.png",
                            "dashboard/fonts/Geist-Variable.subset.woff2", "dashboard/fonts/GeistMono-Variable.subset.woff2"):
                with self.subTest(binario):
                    salida = self.git(repo, "check-attr", "text", "diff", "--", binario).stdout
                    self.assertIn("text: unset", salida)
                    self.assertIn("diff: unset", salida)


class TestHigiene(unittest.TestCase):
    """Nada que no deba publicarse: llaves, tokens ni rutas del equipo de quien lo desarrolló."""
    SECRETOS = re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}"
        r"|(?i:(?:api[_-]?key|secret|token|passw(?:or)?d)[\"']?\s*[:=]\s*[\"'][^\"'\s]{8,}[\"'])")
    RUTAS_PERSONALES = re.compile(r"[A-Za-z]:\\Users\\|/Users/[A-Za-z]|/home/claude|/mnt/user-data|\\OneDrive\\")
    SUFIJOS = {".py", ".md", ".json", ".yml", ".yaml", ".html", ".css", ".js", ".txt"}

    def archivos_de_texto(self):
        for relativo in sorted(archivos_reales()):
            ruta = h.RAIZ / relativo
            if ruta.is_file() and ruta != Path(__file__).resolve() and (ruta.suffix in self.SUFIJOS or ruta.name == "LICENSE"):
                yield relativo, ruta.read_text(encoding="utf-8")

    def test_no_hay_llaves_ni_tokens(self):
        archivos = list(self.archivos_de_texto())
        self.assertGreaterEqual(len(archivos), 15)
        self.assertEqual([(r, m.group(0)[:30]) for r, texto in archivos for m in self.SECRETOS.finditer(texto)], [])

    def test_no_hay_caracteres_ocultos_ni_que_inviertan_el_texto(self):
        """Un carácter invisible o de dirección (el truco "Trojan Source") no tiene sitio en el código ni en los documentos."""
        malos = [(relativo, n, f"U+{ord(c):04X}")
                 for relativo, texto in self.archivos_de_texto()
                 for n, linea in enumerate(texto.split("\n"), 1)
                 for c in linea if unicodedata.category(c) in ("Cf", "Cc", "Zl", "Zp") and c not in "\t\r"]
        self.assertEqual(malos, [])

    def test_no_hay_rutas_del_equipo_de_desarrollo(self):
        self.assertEqual([(r, m.group(0)) for r, texto in self.archivos_de_texto() for m in self.RUTAS_PERSONALES.finditer(texto)], [])


class TestIntegracionContinua(unittest.TestCase):
    WORKFLOW = h.RAIZ / ".github" / "workflows" / "ci.yml"

    @classmethod
    def setUpClass(cls):
        cls.ci = yaml.safe_load(cls.WORKFLOW.read_text(encoding="utf-8"))
        cls.texto = cls.WORKFLOW.read_text(encoding="utf-8")

    def pasos(self):
        return self.ci["jobs"]["pruebas"]["steps"]

    def test_permisos_minimos_y_acciones_fijadas_por_commit(self):
        self.assertEqual(self.ci["permissions"], {"contents": "read"})
        usos = re.findall(r"uses:\s*(\S+)", self.texto)
        self.assertGreaterEqual(len(usos), 2)
        for uso in usos:
            with self.subTest(uso):
                self.assertRegex(uso, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")

    def test_la_matriz_coincide_con_lo_que_dice_el_readme(self):
        versiones = self.ci["jobs"]["pruebas"]["strategy"]["matrix"]["python-version"]
        self.assertEqual([str(v) for v in versiones], sorted((str(v) for v in versiones), key=lambda v: tuple(map(int, v.split(".")))))
        dichas = re.findall(r"Python (\d+\.\d+) a (\d+\.\d+)", README)
        self.assertGreaterEqual(len(dichas), 2)  # el README lo dice al explicar cómo ejecutarlo y al hablar de las pruebas
        self.assertEqual(set(dichas), {(str(versiones[0]), str(versiones[-1]))})

    def test_el_flujo_ejecuta_lo_mismo_que_el_readme(self):
        comandos = "\n".join(p.get("run", "") for p in self.pasos())
        for esperado in ("pip install -r automation/requirements.txt", "python -m unittest discover -s tests -v",
                         "python detections/validate_detection.py", "python automation/triage_enricher.py",
                         "python dashboard/build_console.py"):
            self.assertIn(esperado, comandos)

    def test_dependabot_vigila_las_acciones_y_pip(self):
        dependabot = yaml.safe_load((h.RAIZ / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
        self.assertEqual(dependabot["version"], 2)
        self.assertEqual({u["package-ecosystem"] for u in dependabot["updates"]}, {"github-actions", "pip"})


if __name__ == "__main__":
    unittest.main()
