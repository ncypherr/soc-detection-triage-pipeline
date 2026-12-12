"""Pruebas del generador de la consola SOC (Fases 6 y 8).

La consola no tiene cifras escritas a mano: todo sale de los mismos módulos que se usan en la terminal. Estas
pruebas comprueban que eso es cierto, que el archivo es reproducible, que el código de la interfaz no usa nada
que pueda ejecutar texto de la telemetría y que la marca (logo, tipografías y colores) viaja dentro del archivo
sin cargar nada de afuera.
"""
import base64
import colorsys
import hashlib
import json
import re
import shutil
import struct
import sys
import tempfile
import unittest
import zlib
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers as h  # noqa: E402
from helpers import bc, vd  # noqa: E402

CONJUNTO = vd.cargar_reglas()
REGLAS = [regla for _, regla in CONJUNTO]
POR_NOMBRE = dict(CONJUNTO)
ATAQUE, BENIGNO = h.cargar(h.ATAQUE), h.cargar(h.BENIGNO)
RE_DATOS = re.compile(r'<script id="soc-data" type="application/json">(.*?)</script>', re.S)


def datos_de(html):
    return json.loads(RE_DATOS.search(html).group(1))


def construir(*args, **kwargs):
    """Corre el generador hacia un archivo temporal. Devuelve (código, html o None, stderr)."""
    with tempfile.TemporaryDirectory() as carpeta:
        destino = Path(carpeta) / "consola.html"
        codigo, _, error = h.ejecutar("dashboard/build_console.py", "--output", destino, *args, **kwargs)
        return codigo, (destino.read_text(encoding="utf-8") if destino.exists() else None), error


class TestConsolaGenerada(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        codigo, cls.html, error = construir()
        assert codigo == 0, error
        cls.datos = datos_de(cls.html)

    def test_es_reproducible_y_no_depende_de_donde_se_ejecute(self):
        with tempfile.TemporaryDirectory() as otra_carpeta:
            otra = construir(cwd=otra_carpeta)
        self.assertEqual(otra[0], 0)
        self.assertEqual(construir()[1], self.html)
        self.assertEqual(otra[1], self.html)

    def test_el_archivo_del_repositorio_esta_al_dia(self):
        """Si cambia la regla, la telemetría, el README o la interfaz, hay que volver a correr el generador."""
        publicado = h.CONSOLA.read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(publicado).hexdigest(),
                         hashlib.sha256(self.html.encode("utf-8")).hexdigest(),
                         "dashboard/soc_console.html está desactualizado: ejecuta python dashboard/build_console.py")

    def test_la_demo_publicada_es_identica_a_la_consola(self):
        """GitHub Pages sirve docs/index.html: si difiere de la consola, la demo en vivo muestra otra cosa que el repositorio."""
        demo = h.DEMO.read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(demo).hexdigest(), hashlib.sha256(self.html.encode("utf-8")).hexdigest(),
                         "docs/index.html está desactualizado: copia dashboard/soc_console.html a docs/index.html")

    def test_los_datos_viajan_en_un_solo_bloque_inerte(self):
        self.assertEqual(len(RE_DATOS.findall(self.html)), 1)
        self.assertEqual(self.html.count("<script"), 2)  # los datos y el código
        self.assertEqual(set(self.datos), {"meta", "reglas", "metricas", "escenarios", "attack", "docs", "defang"})
        self.assertIn(bc.MARCA, self.html[:600])

    def test_las_metricas_son_las_del_validador(self):
        filas = vd.puntuar(REGLAS, ATAQUE, "malicious") + vd.puntuar(REGLAS, BENIGNO, "benign")
        cuenta = Counter(v for _, _, v in filas)
        m = self.datos["metricas"]
        self.assertEqual([m[k] for k in ("tp", "fn", "fp", "tn")], [cuenta[k] for k in ("TP", "FN", "FP", "TN")])
        self.assertEqual([m[k] for k in ("tp", "fn", "fp", "tn")], [8, 0, 0, 22])
        self.assertEqual((m["precision"], m["recall"]), (vd.porcentaje(cuenta["TP"], cuenta["TP"] + cuenta["FP"]),
                                                        vd.porcentaje(cuenta["TP"], cuenta["TP"] + cuenta["FN"])))
        self.assertEqual((m["fuera_ataque"], m["fuera_benigno"]), (2, 3))
        self.assertEqual(m["categorias"], ["file_event", "process_creation"])
        self.assertEqual(m["excluidos_por_filtro"], 8)

    def test_las_cifras_por_regla_son_las_del_validador(self):
        etiquetados = [(e, "malicious") for e in ATAQUE] + [(e, "benign") for e in BENIGNO]
        esperado = {nombre: vd.balance_de_regla(regla, etiquetados) for nombre, regla in CONJUNTO}
        mostrado = {f["regla"]: (f["sobre_ataque"], f["sobre_benignos"], f["excluidos"]) for f in self.datos["metricas"]["por_regla"]}
        self.assertEqual(mostrado, esperado)
        self.assertEqual({f["regla"]: f["alertas"] for f in self.datos["metricas"]["por_regla"]},
                         {n: a + f for n, (a, f, _) in esperado.items()})

    def test_la_consola_trae_las_cinco_reglas_con_su_yaml(self):
        self.assertEqual(sorted(r["clave"] for r in self.datos["reglas"]), sorted(n for n, _ in CONJUNTO))
        for r in self.datos["reglas"]:
            with self.subTest(r["clave"]):
                self.assertEqual((h.RAIZ / r["archivo"]).read_text(encoding="utf-8").rstrip("\n"), r["yaml"].rstrip("\n"))
                self.assertEqual(r["id"], POR_NOMBRE[r["clave"]]["id"])
                self.assertEqual(r["tecnicas"], [t for t in vd.tecnicas_de_regla(POR_NOMBRE[r["clave"]])])
        self.assertEqual([c for c in self.datos["metricas"]["por_regla"][0]], ["regla", "alertas", "sobre_ataque", "sobre_benignos", "excluidos"])

    def test_las_reglas_van_en_el_orden_en_que_alertan_durante_el_ataque(self):
        """La primera es la que alerta antes (el web shell) y la última la que alerta más tarde: así se lee la cadena."""
        primeras = {nombre: min(vd.hora(e) for e in ATAQUE if vd.evaluar_evento(regla, vd.sin_etiqueta(e)) is True)
                    for nombre, regla in CONJUNTO}
        esperado = sorted(primeras, key=primeras.get)
        self.assertEqual([r["clave"] for r in self.datos["reglas"]], esperado)
        self.assertEqual([f["regla"] for f in self.datos["metricas"]["por_regla"]], esperado)
        self.assertEqual(esperado, ["webshell_script_in_uploads", "webserver_spawns_shell", "sudo_by_web_account",
                                    "cron_unexpected_writer", "hidden_binary_in_tmp"])
        self.assertNotEqual(esperado, [n for n, _ in CONJUNTO])  # no es el orden alfabético de los archivos

    def test_cada_evento_dice_que_regla_alerto_y_cual_lo_excluyo(self):
        for esc, eventos in (("incidente", ATAQUE), ("baseline", BENIGNO)):
            mostrados = {e["id"]: e for e in self.datos["escenarios"][esc]["eventos"]}
            for evento in eventos:
                limpio = vd.sin_etiqueta(evento)
                en_alcance = [n for n, regla in CONJUNTO if vd.evaluar_evento(regla, limpio) is not None]
                alertan = [n for n, regla in CONJUNTO if vd.evaluar_evento(regla, limpio) is True]
                excluyen = [f"{n}/{f}" for n, regla in CONJUNTO if vd.evaluar_evento(regla, limpio) is False
                            for f in vd.filtros_que_excluyen(vd.bloques_de(regla, limpio)) if vd.es_candidato(vd.bloques_de(regla, limpio))]
                m = mostrados[evento["EventRecordID"]]
                with self.subTest(evento["EventRecordID"]):
                    self.assertEqual(sorted(m["alertas_de"]), sorted(alertan))
                    self.assertEqual(sorted(m["excluido_por"]), sorted(excluyen))
                    self.assertEqual(sorted(x["regla"] for x in m["evals"]), sorted(en_alcance))
                    self.assertEqual(m["alerta"], True if alertan else (False if en_alcance else None))

    def test_cada_evento_muestra_el_veredicto_del_validador(self):
        esperado = {e["EventRecordID"]: bc.RESULTADO[v]
                    for ruta, etiqueta in ((h.ATAQUE, "malicious"), (h.BENIGNO, "benign"))
                    for e, _, v in vd.puntuar(REGLAS, h.cargar(ruta), etiqueta)}
        mostrado = {e["id"]: e["resultado"] for esc in self.datos["escenarios"].values() for e in esc["eventos"]}
        self.assertEqual(mostrado, esperado)
        self.assertEqual(len(mostrado), len(ATAQUE) + len(BENIGNO))

    def test_la_matriz_attack_clasifica_las_14_tecnicas(self):
        estados = Counter(t["estado"] for t in self.datos["attack"]["tecnicas"])
        self.assertEqual(dict(estados), {"alertada": 12, "fuera_de_alcance": 2})  # ya no queda ninguna técnica sin detectar
        fuera = {t["id"] for t in self.datos["attack"]["tecnicas"] if t["estado"] == "fuera_de_alcance"}
        self.assertEqual(fuera, {"T1190", "T1095"})  # el POST de subida y la conexión de red: no son file_event ni process_creation

    def test_la_ventana_de_respuesta_sale_de_la_primera_alerta_y_el_sudo(self):
        inc = self.datos["escenarios"]["incidente"]
        self.assertEqual(inc["primera_alerta"]["id"], "ATK-002")
        self.assertEqual(inc["ventana"], {"desde": "ATK-002", "hasta": "ATK-008", "segundos": 277})
        self.assertEqual([(x["clave"], x["id"], x["dt_s"]) for x in inc["hitos"]],
                         [("sudo", "ATK-008", 277), ("persistencia", "ATK-009", 320), ("payload", "ATK-010", 354)])
        self.assertEqual([(x["id"], x["dt_s"]) for x in inc["post_alerta"]], [("ATK-007", 203)])
        self.assertEqual(len(inc["alertas"]), 8)
        self.assertEqual(self.datos["escenarios"]["baseline"]["alertas"], [])

    def test_los_archivos_de_entrada_llevan_su_huella(self):
        archivos = self.datos["meta"]["archivos"]
        self.assertEqual(Counter(a["rol"] for a in archivos),
                         {"ataque": 1, "baseline": 1, "regla": 5, "intel": 1, "incidente": 1, "readme": 1})
        for a in archivos:
            with self.subTest(a["ruta"]):
                self.assertEqual(a["sha256"], bc.huella(h.RAIZ / a["ruta"], a["rol"])["sha256"])

    def test_los_puntos_ciegos_y_el_roadmap_salen_del_readme(self):
        texto = h.README.read_text(encoding="utf-8")
        roadmap = texto.split("## Roadmap", 1)[1].split("\n## ", 1)[0]
        self.assertEqual(len(self.datos["docs"]["roadmap"]), len(re.findall(r"^- ", roadmap, re.M)))
        self.assertEqual([c["grupo"] for c in self.datos["docs"]["puntos_ciegos"]], ["Telemetría", "Reglas", "Triage"])

    def test_la_politica_csp_no_permite_red_ni_scripts_externos(self):
        meta = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', self.html)
        self.assertEqual(len(meta), 1)
        politica = dict(d.strip().split(" ", 1) for d in meta[0].split(";") if d.strip())
        self.assertEqual(politica["default-src"], "'none'")
        self.assertNotIn("connect-src", politica)  # sin permiso explícito, default-src 'none' bloquea toda la red
        for valor in politica.values():
            self.assertNotRegex(valor, r"https?:|\*|unsafe-eval")
        self.assertTrue(self.datos["meta"]["csp"])

    def test_la_variante_sin_csp_solo_omite_la_meta(self):
        codigo, html, error = construir("--sin-csp")
        self.assertEqual(codigo, 0, error)
        self.assertNotIn("Content-Security-Policy", html)
        self.assertFalse(datos_de(html)["meta"]["csp"])
        sin_meta = re.sub(r'<meta http-equiv="Content-Security-Policy"[^\n]*>\n', "", self.html)
        self.assertEqual(sin_meta.replace('"csp":true', '"csp":false'), html)


class TestArchivoDeSalida(unittest.TestCase):
    def test_no_pisa_un_archivo_ajeno_pero_si_uno_propio(self):
        with tempfile.TemporaryDirectory() as carpeta:
            destino = Path(carpeta) / "x.html"
            destino.write_text("<p>mío</p>", encoding="utf-8")
            codigo, _, error = h.ejecutar("dashboard/build_console.py", "--output", destino)
            self.assertEqual(codigo, 2)
            self.assertIn("no parece generado", error)
            self.assertEqual(destino.read_text(encoding="utf-8"), "<p>mío</p>")

            self.assertEqual(h.ejecutar("dashboard/build_console.py", "--output", destino, "--force")[0], 0)
            self.assertIn(bc.MARCA, destino.read_text(encoding="utf-8")[:600])
            self.assertEqual(h.ejecutar("dashboard/build_console.py", "--output", destino)[0], 0)  # propio: sin --force
            self.assertNotIn(b"\r\n", destino.read_bytes())  # siempre LF, también en Windows

    def test_errores_dan_codigo_2(self):
        with tempfile.TemporaryDirectory() as carpeta:
            casos = {
                "telemetría inexistente": ("--attack", Path(carpeta) / "no.json"),
                "informe inexistente": ("--incident", Path(carpeta) / "no.md"),
                "README sin las secciones que la consola necesita": ("--readme", Path(carpeta) / "vacio.md"),
            }
            (Path(carpeta) / "vacio.md").write_text("# Sin secciones\n", encoding="utf-8")
            for nombre, argumentos in casos.items():
                with self.subTest(nombre):
                    codigo, _, error = h.ejecutar("dashboard/build_console.py", "--output",
                                                  Path(carpeta) / "o.html", *argumentos)
                    self.assertEqual(codigo, 2)
                    self.assertTrue(error.startswith("Error:"), error)


class TestPiezas(unittest.TestCase):
    def test_json_seguro_escapa_lo_que_podria_cerrar_el_script(self):
        datos = {"x": "</script><b>&amp;\u2028\u2029", "n": [1, 2.5, None, True]}
        texto = bc.json_seguro(datos)
        for prohibido in "<>&\u2028\u2029":
            self.assertNotIn(prohibido, texto)
        self.assertEqual(json.loads(texto), datos)

    def test_la_huella_no_depende_de_los_saltos_de_linea(self):
        with tempfile.TemporaryDirectory() as carpeta:
            lf, crlf = Path(carpeta) / "lf.txt", Path(carpeta) / "crlf.txt"
            lf.write_bytes(b"uno\ndos\n")
            crlf.write_bytes(b"uno\r\ndos\r\n")
            self.assertEqual(bc.huella(lf, "x")["sha256"], bc.huella(crlf, "x")["sha256"])
            self.assertEqual(bc.huella(crlf, "x")["bytes"], 8)

    def test_una_plantilla_sin_marcador_se_rechaza(self):
        with tempfile.TemporaryDirectory() as carpeta:
            copia = copiar_interfaz(carpeta)
            plantilla = copia / "console_template.html"
            plantilla.write_text(plantilla.read_text(encoding="utf-8").replace("__SOC_DATA__", ""), encoding="utf-8")
            with usando_interfaz(copia), self.assertRaises(ValueError):
                bc.ensamblar({})

    def test_un_css_sin_el_marcador_de_la_marca_se_rechaza(self):
        with tempfile.TemporaryDirectory() as carpeta:
            copia = copiar_interfaz(carpeta)
            css = copia / "console.css"
            css.write_text(css.read_text(encoding="utf-8").replace("/*__MARCA__*/", ""), encoding="utf-8")
            with usando_interfaz(copia), self.assertRaises(ValueError):
                bc.ensamblar({})

    def test_si_falta_un_archivo_de_la_marca_el_error_lo_nombra(self):
        for ruta in ("assets/saintsec-logo.png", "fonts/Geist-Variable.subset.woff2", "fonts/GeistMono-Variable.subset.woff2"):
            with self.subTest(ruta), tempfile.TemporaryDirectory() as carpeta:
                copia = copiar_interfaz(carpeta)
                (copia / ruta).unlink()
                with usando_interfaz(copia), self.assertRaisesRegex(ValueError, "No encuentro"):
                    bc.ensamblar({})

    def test_la_interfaz_copiada_sin_tocar_si_se_arma(self):
        """Protege las pruebas de arriba: fallan por lo que se les quitó, no porque la copia esté mal hecha."""
        with tempfile.TemporaryDirectory() as carpeta:
            copia = copiar_interfaz(carpeta)
            with usando_interfaz(copia):
                self.assertIn("soc-data", bc.ensamblar({}))


def bloque_png(tipo, datos):
    return struct.pack(">I", len(datos)) + tipo + datos + struct.pack(">I", zlib.crc32(tipo + datos))


def bloques_de(png):
    bloques, i = [], 8
    while i < len(png):
        largo = struct.unpack(">I", png[i:i + 4])[0]
        bloques.append(png[i + 4:i + 8].decode("ascii"))
        i += 12 + largo
    return bloques


class TestLogoSinMetadatos(unittest.TestCase):
    """Una herramienta puede agregar un bloque C2PA al PNG del logo: la consola no debe cambiar por eso."""

    @staticmethod
    def con_metadatos(png):
        fin_de_ihdr = 8 + 12 + 13
        return (png[:fin_de_ihdr] + bloque_png(b"caBX", b"jumb" * 1440) + bloque_png(b"tEXt", b"Software\0otra herramienta")
                + png[fin_de_ihdr:])

    def test_se_quitan_los_bloques_que_no_cambian_la_imagen_y_se_deja_el_resto(self):
        original = h.MARCA_LOGO.read_bytes()
        con = self.con_metadatos(original)
        self.assertEqual(bloques_de(con)[:3], ["IHDR", "caBX", "tEXt"])
        limpio = bc.sin_metadatos_png(con)
        self.assertEqual(limpio, bc.sin_metadatos_png(original))
        self.assertEqual(set(bloques_de(limpio)) & bc.BLOQUES_PNG_SIN_EFECTO, set())
        self.assertEqual(bloques_de(limpio)[0], "IHDR")
        self.assertEqual(bloques_de(limpio)[-2:], ["IDAT", "IEND"])
        self.assertEqual(bc.sin_metadatos_png(limpio), limpio)  # quitar dos veces no cambia nada

    def test_solo_se_quitan_bloques_que_no_cambian_la_imagen(self):
        """Los de color, transparencia y tamaño (iCCP, sRGB, gAMA, PLTE, tRNS, pHYs...) tienen que sobrevivir."""
        con_efecto = [b"IHDR", b"PLTE", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"sBIT", b"bKGD", b"pHYs", b"IDAT", b"IEND"]
        self.assertEqual(bc.BLOQUES_PNG_SIN_EFECTO & set(con_efecto), set())
        firma = b"\x89PNG\r\n\x1a\n"
        mezcla = [b"IHDR", b"caBX", b"sRGB", b"tEXt", b"iCCP", b"tIME", b"PLTE", b"eXIf", b"IDAT", b"zTXt", b"IEND"]
        png = firma + b"".join(bloque_png(tipo, b"datos de " + tipo) for tipo in mezcla)
        self.assertEqual(bloques_de(bc.sin_metadatos_png(png)), ["IHDR", "sRGB", "iCCP", "PLTE", "IDAT", "IEND"])

    def test_un_logo_que_no_es_png_o_esta_incompleto_se_rechaza(self):
        original = h.MARCA_LOGO.read_bytes()
        for malo in (b"GIF89a" + original[6:], original[:-20], b""):
            with self.subTest(len(malo)), self.assertRaises(ValueError):
                bc.sin_metadatos_png(malo)

    def test_la_consola_sale_igual_con_un_logo_que_trae_metadatos(self):
        with tempfile.TemporaryDirectory() as carpeta:
            copia = copiar_interfaz(carpeta)
            with usando_interfaz(copia):
                limpia = bc.ensamblar({})
            logo = copia / "assets" / "saintsec-logo.png"
            logo.write_bytes(self.con_metadatos(logo.read_bytes()))
            self.assertIn(b"caBX", logo.read_bytes())
            with usando_interfaz(copia):
                self.assertEqual(bc.ensamblar({}), limpia)

    def test_el_logo_del_repositorio_es_un_png_valido_y_chico(self):
        logo = h.MARCA_LOGO.read_bytes()
        self.assertEqual(bloques_de(logo)[0], "IHDR")
        self.assertEqual(bloques_de(logo)[-1], "IEND")
        self.assertLess(len(logo), 64 * 1024)


def copiar_interfaz(carpeta):
    """Copia los archivos de la interfaz (plantilla, estilos, script, logo y tipografías) para romper uno sin tocar el original."""
    destino = Path(carpeta) / "dashboard"
    destino.mkdir()
    for nombre in ("console_template.html", "console.css", "console.js"):
        shutil.copyfile(bc.DIR / nombre, destino / nombre)
    for carpeta_de_marca in ("assets", "fonts"):
        shutil.copytree(bc.DIR / carpeta_de_marca, destino / carpeta_de_marca)
    return destino


class usando_interfaz:
    """Hace que el generador lea la interfaz de otra carpeta mientras dura el bloque."""
    def __init__(self, carpeta):
        self.carpeta = carpeta

    def __enter__(self):
        self.original, bc.DIR = bc.DIR, self.carpeta

    def __exit__(self, *_):
        bc.DIR = self.original


def sin_comentarios(texto, html=False):
    """Quita comentarios para revisar solo el código. Los `//` dentro de una URL (precedidos de `:`) se conservan."""
    if html:
        return re.sub(r"<!--.*?-->", "", texto, flags=re.S)
    texto = re.sub(r"/\*.*?\*/", "", texto, flags=re.S)
    return re.sub(r"(?m)(^|\s)//.*$", "", texto)


class TestCodigoDeLaInterfaz(unittest.TestCase):
    """Revisión estática: la consola arma la pantalla con textContent y no hace nada de red."""
    JS = sin_comentarios((bc.DIR / "console.js").read_text(encoding="utf-8"))
    CSS = sin_comentarios((bc.DIR / "console.css").read_text(encoding="utf-8"))
    PLANTILLA = sin_comentarios((bc.DIR / "console_template.html").read_text(encoding="utf-8"), html=True)

    PROHIBIDO_EN_JS = {
        "inserta HTML como texto": r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|srcdoc)\b|\bdocument\.write(?:ln)?\b",
        "ejecuta texto como código": r"\beval\s*\(|\bnew\s+Function\b|\bFunction\s*\(|\bset(?:Timeout|Interval)\s*\(\s*[\"'`]",
        "usa la red": r"\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b|\bEventSource\b|\bsendBeacon\b|\bimportScripts\b|\bimport\s*\(",
        "guarda o saca datos": r"\blocalStorage\b|\bsessionStorage\b|\bindexedDB\b|\bdocument\.cookie\b|\bwindow\.open\b|\bpostMessage\b",
        "navega": r"\blocation\s*=[^=]|\blocation\.(?:href|assign|replace)\b|\bjavascript:",
    }

    def test_el_script_no_usa_apis_peligrosas(self):
        for motivo, patron in self.PROHIBIDO_EN_JS.items():
            with self.subTest(motivo):
                self.assertEqual(re.findall(patron, self.JS), [])

    def test_las_unicas_urls_son_el_espacio_de_nombres_svg(self):
        for nombre, texto in (("console.js", self.JS), ("console.css", self.CSS), ("plantilla", self.PLANTILLA)):
            with self.subTest(nombre):
                self.assertEqual(set(re.findall(r"https?://[^\s\"'`)]+", texto)) - {"http://www.w3.org/2000/svg"}, set())

    def test_el_css_no_carga_nada_externo(self):
        self.assertEqual(re.findall(r"@import|@font-face|url\s*\(\s*[^d\s)\"']|expression\s*\(", self.CSS, re.I), [])

    def test_la_plantilla_no_trae_manejadores_ni_recursos(self):
        self.assertEqual(re.findall(r"\son[a-z]+\s*=|<iframe|<object|<embed|<form|<base|<script\s+src", self.PLANTILLA, re.I), [])
        # el único <link> es el icono, y su dirección se completa al armar la página con el logo embebido (data:)
        self.assertEqual(re.findall(r"<link\b[^>]*>", self.PLANTILLA, re.I), ['<link rel="icon" type="image/png" href="__ICONO__">'])

    def test_los_comentarios_que_mencionan_innerhtml_no_son_codigo(self):
        """Protege la propia revisión: si dejara de quitar comentarios, estas pruebas darían falsos positivos."""
        crudo = (bc.DIR / "console.js").read_text(encoding="utf-8")
        self.assertIn("innerHTML", crudo)
        self.assertNotIn("innerHTML", self.JS)


def colores_de(texto):
    """Todos los colores (#rrggbb, #rgb y rgb[a](r, g, b)) que aparecen en el código, como tuplas (r, g, b)."""
    texto = re.sub(r"/\*.*?\*/", "", texto, flags=re.S)
    colores = set()
    for m in re.finditer(r"#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b", texto):
        hexa = m.group(1) if len(m.group(1)) == 6 else "".join(c * 2 for c in m.group(1))
        colores.add(tuple(int(hexa[i:i + 2], 16) for i in (0, 2, 4)))
    for m in re.finditer(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)", texto):
        colores.add(tuple(int(x) for x in m.groups()))
    return colores


class TestMarca(unittest.TestCase):
    """La marca SaintSec viaja dentro del HTML: un solo archivo, sin pedir nada afuera, con los colores y reglas de la guía."""

    @classmethod
    def setUpClass(cls):
        codigo, cls.html, error = construir()
        assert codigo == 0, error
        cls.estilos = re.search(r"<style>(.*?)</style>", cls.html, re.S).group(1)

    def test_las_dos_tipografias_viajan_dentro_y_son_las_del_repositorio(self):
        bloques = re.findall(r"@font-face\s*\{[^}]*\}", self.estilos)
        self.assertEqual(len(bloques), 2)
        embebidas = {}
        for bloque in bloques:
            familia = re.search(r'font-family:\s*"([^"]+)"', bloque).group(1)
            datos = re.search(r'src:\s*url\("data:font/woff2;base64,([A-Za-z0-9+/=]+)"\)', bloque)
            self.assertIsNotNone(datos, familia)
            embebidas[familia] = base64.b64decode(datos.group(1))
        self.assertEqual(embebidas, {"Geist": (h.MARCA_FUENTES / "Geist-Variable.subset.woff2").read_bytes(),
                                     "Geist Mono": (h.MARCA_FUENTES / "GeistMono-Variable.subset.woff2").read_bytes()})
        for datos in embebidas.values():
            self.assertEqual(datos[:4], b"wOF2")

    def test_el_logo_y_el_icono_son_el_mismo_png_embebido(self):
        logo = bc.sin_metadatos_png(h.MARCA_LOGO.read_bytes())
        self.assertEqual(logo[:8], b"\x89PNG\r\n\x1a\n")
        uri = "data:image/png;base64," + base64.b64encode(logo).decode("ascii")
        self.assertIn(f'--logo:url("{uri}")', self.estilos.replace(": ", ":"))
        self.assertEqual(re.findall(r'<link rel="icon" type="image/png" href="([^"]+)">', self.html), [uri])
        self.assertNotIn("__ICONO__", self.html)
        self.assertNotIn("/*__MARCA__*/", self.html)

    def test_los_estilos_no_cargan_nada_de_afuera(self):
        self.assertEqual(re.findall(r"@import", self.estilos), [])
        for url in re.findall(r"url\(\s*([^)]*)\)", self.estilos):
            self.assertRegex(url, r'^"data:(font/woff2|image/png);base64,[A-Za-z0-9+/=]+"$')
        self.assertEqual(re.findall(r"<link\b", self.html), ["<link"])  # solo el del icono
        self.assertEqual(re.findall(r"<img\b|<script\s+src|<iframe|<object|<embed", self.html, re.I), [])

    def test_la_politica_csp_deja_pasar_solo_datos_embebidos(self):
        meta = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', self.html).group(1)
        politica = dict(d.strip().split(" ", 1) for d in meta.split(";") if d.strip())
        self.assertEqual(politica["img-src"], "data:")
        self.assertEqual(politica["font-src"], "data:")
        self.assertEqual(politica["default-src"], "'none'")

    def test_la_licencia_de_la_tipografia_va_con_los_archivos(self):
        licencia = (h.MARCA_FUENTES / "OFL.txt").read_text(encoding="utf-8")
        self.assertIn("SIL OPEN FONT LICENSE Version 1.1", licencia)
        self.assertIn("Vercel", licencia)

    def test_la_paleta_es_la_de_la_guia(self):
        """Colores base de la guía de marca. Los tonos intermedios (superficies, bordes) se derivan de ellos."""
        css = re.sub(r"/\*.*?\*/", "", (bc.DIR / "console.css").read_text(encoding="utf-8"), flags=re.S)
        raiz = re.search(r":root\s*\{(.*?)\}", css, re.S).group(1).replace(" ", "").lower()
        for variable, color in {"--bg": "#050506", "--surface": "#111114", "--line": "#26272c", "--ink-2": "#a9abb3",
                                "--ink": "#f4f5f7", "--warn": "#fbbf24", "--critical": "#ef4444"}.items():
            self.assertIn(f"{variable}:{color};", raiz)
        self.assertIn("#fbfbfc", raiz)  # el cromo parte del blanco de la guía

    def test_solo_hay_neutros_ambar_y_rojo(self):
        """Regla 02 de la guía: nada de azules ni neones; el ámbar es solo para lo expuesto y el rojo solo para incidentes."""
        for nombre in ("console.css", "console.js"):
            for r, g, b in colores_de((bc.DIR / nombre).read_text(encoding="utf-8")):
                if max(r, g, b) - min(r, g, b) <= 14:
                    continue  # gris casi puro
                tono = colorsys.rgb_to_hsv(r / 255, g / 255, b / 255)[0] * 360
                es_rojo, es_ambar = tono <= 10 or tono >= 350, 36 <= tono <= 50
                self.assertTrue(es_rojo or es_ambar, f"{nombre}: #{r:02x}{g:02x}{b:02x} (tono {tono:.0f}°) no es de la marca")

    def test_el_rojo_solo_se_usa_para_incidentes(self):
        """El rojo (--critical) aparece solo en las pastillas, métricas y marcas de gravedad, nunca como color de fondo de la página."""
        css = (bc.DIR / "console.css").read_text(encoding="utf-8")
        fondos = re.findall(r"(?:body|\.app|\.main|\.rail|\.top)\s*\{[^}]*background[^;}]*", css)
        self.assertGreaterEqual(len(fondos), 3)  # la revisión no queda vacía si cambian los selectores
        for regla in fondos:
            self.assertNotRegex(regla, r"--critical|#ef4444|#fca5a5|rgba?\(\s*239|\bred\b|\bcrimson\b")

    def test_las_pastillas_de_att_ck_no_usan_el_rojo_de_incidentes(self):
        """"No detectada" es una advertencia (ámbar): el rojo queda para los incidentes."""
        js = (bc.DIR / "console.js").read_text(encoding="utf-8")
        estados = re.search(r"const ESTADO_TEC = \{(.*?)\};", js, re.S).group(1)
        tonos = dict(re.findall(r"(\w+): \[\"[^\"]+\", \"(\w+)\"", estados))
        self.assertEqual(tonos, {"alertada": "good", "no_detectada": "warn", "fuera_de_alcance": "dash"})

    def test_un_solo_boton_cromado_por_vista_mas_el_logo(self):
        """Regla 01 de la guía: el cromo es el acento y solo hay un elemento cromado por pantalla."""
        css = (bc.DIR / "console.css").read_text(encoding="utf-8")
        con_cromo = [linea.strip() for linea in css.splitlines() if "var(--chrome)" in linea]
        self.assertEqual(len(con_cromo), 2)  # el botón principal y su estado al pasar el mouse
        for linea in con_cromo:
            self.assertTrue(linea.startswith(".btn--accent"), linea)
        js = (bc.DIR / "console.js").read_text(encoding="utf-8")
        # un botón principal en el Resumen ("Ver el caso completo") y otro en la Línea de tiempo (reproducir): vistas distintas
        self.assertEqual(len(re.findall(r'class: "btn btn--accent"', js)), 2)

    def test_el_logo_tiene_texto_alternativo(self):
        js = (bc.DIR / "console.js").read_text(encoding="utf-8")
        for clase in ("brand__mark", "about__logo"):  # la barra superior y la ventana "Acerca de"
            with self.subTest(clase):
                self.assertRegex(js, rf'class: "{clase}", role: "img", "aria-label": "Logo de SaintSec"')


if __name__ == "__main__":
    unittest.main()
