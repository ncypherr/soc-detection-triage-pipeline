#!/usr/bin/env python3
"""Fase 6 - Consola SOC: genera dashboard/soc_console.html con los datos reales del pipeline.

Qué hace, en orden:
  1. Evalúa las reglas Sigma de detections/rules sobre la telemetría con el mismo código de la
     Fase 3 (detections/validate_detection.py): aciertos, errores y qué regla alerta cada evento.
  2. Corre el triage de la Fase 4 (automation/triage_enricher.py) sobre cada archivo de
     eventos: IOC, inteligencia local, enlaces por PID, veredicto y acciones.
  3. Lee el informe INC-001 y el README, para que los textos del analista tengan una sola
     fuente de verdad.
  4. Incrusta todo como JSON inerte en una plantilla HTML autocontenida
     (console_template.html + console.css + console.js) con la identidad de marca de SaintSec:
     el logo (assets/) y las fuentes Geist y Geist Mono (fonts/, licencia OFL) van como data: URI.

Ninguna cifra de la consola se escribe a mano: todas salen de los módulos del repositorio.

Garantías:
  - No usa red y no ejecuta nada de lo que aparece en la telemetría: solo lee texto.
  - El HTML resultante tampoco usa red (sin CDN ni fuentes externas: el logo y las fuentes van
    incrustados) y declara una Content-Security-Policy que lo impide (la variante --sin-csp la omite).
  - Los datos viajan como JSON dentro de <script type="application/json"> con < > & escapados,
    y la interfaz los pinta solo con textContent: un comando malicioso en un log no se ejecuta.
  - No sobrescribe un archivo que no haya generado este script, salvo con --force.

Uso, desde la raíz del repositorio:
  python dashboard/build_console.py
  python dashboard/build_console.py --output /ruta/consola.html --force
  python dashboard/build_console.py --sin-csp --output /ruta/artefacto.html   # donde el visor aplica su propia CSP

Código de salida: 0 si generó el archivo; 2 si hubo un error.
"""
import argparse
import base64
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "detections"))
sys.path.insert(0, str(RAIZ / "automation"))
import validate_detection as vd  # noqa: E402  (Fase 3: evalúa la regla)
import triage_enricher as te  # noqa: E402  (Fase 4: IOC, intel, veredicto)
import yaml  # noqa: E402  (vd ya comprobó que está instalado)

DIR = Path(__file__).resolve().parent
MARCA = "GENERADO por dashboard/build_console.py"
# Identidad de marca de SaintSec (v1, diciembre 2026): archivos que se incrustan como data: URI.
ACTIVOS_DE_MARCA = {
    "logo": ("assets/saintsec-logo.png", "image/png"),
    "geist": ("fonts/Geist-Variable.subset.woff2", "font/woff2"),
    "geist_mono": ("fonts/GeistMono-Variable.subset.woff2", "font/woff2"),
}
UMBRAL_LINEAL_SEG = 3600  # hasta 1 h el eje de tiempo es proporcional; más allá se usan horas del reloj
RESULTADO = {"TP": "TP", "FN": "FN", "FP": "FP", "TN": "TN", "fuera de alcance": "OOS"}

# ---------------------------------------------------------------------------
# Catálogo MITRE ATT&CK Enterprise (nombres y tácticas verificados en attack.mitre.org el 2026-12-09).
# "Defense Evasion" ya no existe como táctica única: ahora son Stealth (TA0005) y Defense Impairment (TA0112).
# ---------------------------------------------------------------------------
TACTICAS = [
    ("TA0001", "Initial Access"), ("TA0002", "Execution"), ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"), ("TA0005", "Stealth"), ("TA0112", "Defense Impairment"),
    ("TA0007", "Discovery"), ("TA0011", "Command and Control"),
]
TECNICAS = {
    "T1190": ("Exploit Public-Facing Application", ["Initial Access"]),
    "T1505.003": ("Server Software Component: Web Shell", ["Persistence"]),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", ["Execution"]),
    "T1033": ("System Owner/User Discovery", ["Discovery"]),
    "T1082": ("System Information Discovery", ["Discovery"]),
    "T1087.001": ("Account Discovery: Local Account", ["Discovery"]),
    "T1069.001": ("Permission Groups Discovery: Local Groups", ["Discovery"]),
    "T1105": ("Ingress Tool Transfer", ["Command and Control"]),
    "T1222.002": ("File and Directory Permissions Modification: Linux and Mac Permissions", ["Defense Impairment"]),
    "T1564.001": ("Hide Artifacts: Hidden Files and Directories", ["Stealth"]),
    "T1095": ("Non-Application Layer Protocol", ["Command and Control"]),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", ["Privilege Escalation"]),
    "T1053.003": ("Scheduled Task/Job: Cron", ["Execution", "Persistence", "Privilege Escalation"]),
    "T1036.005": ("Masquerading: Match Legitimate Resource Name or Location", ["Stealth"]),
}


# ---------------------------------------------------------------------------
# 1. Markdown mínimo -> bloques (solo lo que usan INC-001 y el README)
# ---------------------------------------------------------------------------
ESPECIAL = re.compile(r"^(#{1,3} |>|\||\d+\. |- |```)")


def celdas_md(linea):
    """Celdas de una fila de tabla Markdown; una barra escapada (\\|) es texto, no separador."""
    interior = linea.strip()
    interior = interior[1:] if interior.startswith("|") else interior
    interior = interior[:-1] if interior.endswith("|") and not interior.endswith("\\|") else interior
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", interior)]


def bloques_md(texto):
    lineas = texto.splitlines()
    bloques, i = [], 0
    while i < len(lineas):
        linea = lineas[i].rstrip()
        if not linea.strip():
            i += 1
            continue
        if linea.startswith("```"):
            j = i + 1
            while j < len(lineas) and not lineas[j].startswith("```"):
                j += 1
            bloques.append({"t": "code", "x": "\n".join(lineas[i + 1:j])})
            i = j + 1
            continue
        m = re.match(r"^(#{1,3}) +(.+)$", linea)
        if m:
            bloques.append({"t": f"h{len(m.group(1))}", "x": m.group(2).strip()})
            i += 1
            continue
        if linea.startswith(">"):
            j, partes = i, []
            while j < len(lineas) and lineas[j].startswith(">"):
                partes.append(lineas[j].lstrip("> ").strip())
                j += 1
            bloques.append({"t": "cita", "x": " ".join(partes)})
            i = j
            continue
        if linea.startswith("|"):
            j, filas = i, []
            while j < len(lineas) and lineas[j].startswith("|"):
                celdas = celdas_md(lineas[j])
                if not all(re.fullmatch(r":?-{3,}:?", c) for c in celdas):
                    filas.append(celdas)
                j += 1
            bloques.append({"t": "tabla", "filas": filas})
            i = j
            continue
        m = re.match(r"^(\d+)\. +", linea)
        if m:
            j, items = i, []
            while j < len(lineas) and re.match(r"^\d+\. +", lineas[j]):
                items.append(re.sub(r"^\d+\. +", "", lineas[j]).strip())
                j += 1
            bloques.append({"t": "ol", "inicio": int(m.group(1)), "items": items})
            i = j
            continue
        if linea.startswith("- "):
            j, items = i, []
            while j < len(lineas) and lineas[j].startswith("- "):
                items.append(lineas[j][2:].strip())
                j += 1
            bloques.append({"t": "ul", "items": items})
            i = j
            continue
        j, partes = i, [linea.strip()]
        j += 1
        while j < len(lineas) and lineas[j].strip() and not ESPECIAL.match(lineas[j]):
            partes.append(lineas[j].strip())
            j += 1
        bloques.append({"t": "p", "x": " ".join(partes)})
        i = j
    return bloques


def secciones_md(texto):
    """(titulo H1, [{titulo, bloques}]) separando por encabezados de nivel 2."""
    bloques = bloques_md(texto)
    h1 = next((b["x"] for b in bloques if b["t"] == "h1"), "")
    secciones, actual = [], {"titulo": "", "bloques": []}
    for b in bloques:
        if b["t"] == "h1":
            continue
        if b["t"] == "h2":
            secciones.append(actual)
            actual = {"titulo": b["x"], "bloques": []}
        else:
            actual["bloques"].append(b)
    secciones.append(actual)
    return h1, [s for s in secciones if s["titulo"] or s["bloques"]]


def leer_texto(ruta, que):
    ruta = Path(ruta)
    if not ruta.is_file():
        raise ValueError(f"No encuentro {que}: {ruta}")
    return ruta.read_text(encoding="utf-8-sig")


# Bloques de un PNG que no cambian cómo se ve la imagen: texto, fecha, EXIF y la firma de procedencia C2PA ("caBX"),
# que algunas herramientas agregan al copiar o guardar un PNG. Si el logo trae uno, la consola cambiaría de bytes sin
# que cambie nada visible, y la prueba de "la consola está al día" (y el CI) fallarían. Por eso no se incrustan.
BLOQUES_PNG_SIN_EFECTO = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME", b"caBX"}


def sin_metadatos_png(datos):
    """El mismo PNG sin sus bloques de metadatos: la consola sale idéntica desde cualquier copia del logo."""
    firma = b"\x89PNG\r\n\x1a\n"
    if datos[:8] != firma:
        raise ValueError("El logo de la marca no es un PNG")
    partes, i = [firma], 8
    while i < len(datos):
        fin = i + 12 + int.from_bytes(datos[i:i + 4], "big")
        if fin > len(datos):
            raise ValueError("El logo de la marca es un PNG incompleto")
        if datos[i + 4:i + 8] not in BLOQUES_PNG_SIN_EFECTO:
            partes.append(datos[i:fin])
        i = fin
    return b"".join(partes)


def uri_de_marca(clave):
    """data: URI de un archivo de la marca. La consola no carga nada externo: logo y fuentes viajan dentro del HTML."""
    archivo, tipo = ACTIVOS_DE_MARCA[clave]
    ruta = DIR / archivo
    if not ruta.is_file():
        raise ValueError(f"No encuentro {archivo} de la marca: {ruta}")
    datos = ruta.read_bytes()
    if tipo == "image/png":
        datos = sin_metadatos_png(datos)
    return f"data:{tipo};base64,{base64.b64encode(datos).decode('ascii')}"


def css_de_marca():
    """@font-face de Geist y Geist Mono (fuentes variables, peso 100 a 900) y la variable --logo."""
    caras = "\n".join(
        f'@font-face {{ font-family: "{familia}"; font-style: normal; font-weight: 100 900; font-display: swap; '
        f'src: url("{uri_de_marca(clave)}") format("woff2"); }}'
        for familia, clave in (("Geist", "geist"), ("Geist Mono", "geist_mono")))
    return f'{caras}\n:root {{ --logo: url("{uri_de_marca("logo")}"); }}'


def docs_del_analista(ruta_inc, ruta_readme):
    titulo, secciones = secciones_md(leer_texto(ruta_inc, "el informe del incidente"))
    nombres = {s["titulo"] for s in secciones}
    for requerida in ("Resumen", "Veredicto", "Acciones recomendadas", "Límites de este informe"):
        if requerida not in nombres:
            raise ValueError(f"El informe del incidente no tiene la sección '## {requerida}'")
    _, sec_readme = secciones_md(leer_texto(ruta_readme, "el README"))
    por_titulo = {s["titulo"]: s for s in sec_readme}
    ciegos_md = por_titulo.get("Puntos ciegos")
    roadmap_md = next((s for t, s in por_titulo.items() if t.startswith("Roadmap")), None)
    if not ciegos_md or not roadmap_md:
        raise ValueError("El README debe tener las secciones '## Puntos ciegos' y '## Roadmap'")
    ciegos = []
    for bloque in ciegos_md["bloques"]:
        for item in bloque.get("items", []) if bloque["t"] == "ul" else []:
            m = re.match(r"^\*\*(.+?):\*\*\s*(.*)$", item)
            grupo, resto = (m.group(1), m.group(2)) if m else ("General", item)
            partes = [p.strip().rstrip(".") for p in resto.split("; ") if p.strip()]
            ciegos.append({"grupo": grupo, "items": partes})
    roadmap = [i for b in roadmap_md["bloques"] if b["t"] == "ul" for i in b["items"]]
    return {
        "inc": {"titulo": titulo, "secciones": secciones},
        "puntos_ciegos": ciegos,
        "roadmap": roadmap,
    }


# ---------------------------------------------------------------------------
# 2. Regla y evaluación explicada
# ---------------------------------------------------------------------------
def datos_de_regla(regla, ruta, corto):
    det = regla["detection"]
    bloques = []
    for nombre, contenido in det.items():
        if nombre in ("condition", "timeframe"):
            continue
        if not isinstance(contenido, dict):
            raise ValueError(f"La consola solo muestra bloques tipo mapa; '{nombre}' no lo es")
        campos = []
        for clave, esperado in contenido.items():
            campo, *mods = clave.split("|")
            valores = esperado if isinstance(esperado, list) else [esperado]
            campos.append({"campo": campo, "mods": mods, "valores": [str(v) for v in valores]})
        bloques.append({"nombre": nombre, "tipo": "filtro" if nombre.startswith("filter") else "seleccion",
                        "campos": campos})
    return {
        "clave": corto, "archivo": te.nombre_para_informe(ruta), "categoria": (regla.get("logsource") or {}).get("category"),
        "titulo": regla.get("title"), "id": regla.get("id"), "estado": regla.get("status"),
        "nivel": regla.get("level"), "descripcion": (regla.get("description") or "").strip(),
        "autor": regla.get("author"), "fecha": str(regla.get("date")), "tags": regla.get("tags") or [],
        "logsource": regla.get("logsource") or {}, "referencias": regla.get("references") or [],
        "condicion": det["condition"], "bloques": bloques,
        "falsos_positivos": regla.get("falsepositives") or [], "campos_log": regla.get("fields") or [],
        "tecnicas": te.tecnicas_de_la_regla(regla),
        "yaml": leer_texto(ruta, "la regla Sigma"),
    }


def explicar(regla, limpio):
    """Por qué la regla coincide (o no) con un evento, bloque por bloque y campo por campo."""
    resultado = {}
    for nombre, contenido in regla["detection"].items():
        if nombre in ("condition", "timeframe"):
            continue
        campos = []
        for clave, esperado in contenido.items():
            campo, *mods = clave.split("|")
            valores = esperado if isinstance(esperado, list) else [esperado]
            acierto = None
            if campo in limpio and "all" not in mods:
                acierto = next((str(v) for v in valores if vd.coincide(limpio[campo], mods, v)), None)
            campos.append({
                "campo": campo, "mods": mods, "esperado": [str(v) for v in valores],
                "valor": str(limpio[campo]) if campo in limpio else None,
                "ok": vd.campo_coincide(limpio, clave, esperado), "acierto": acierto,
            })
        resultado[nombre] = {"ok": vd.seleccion_coincide(limpio, contenido), "campos": campos}
    return resultado


def ordenar_por_cadena(reglas, ruta_ataque):
    """Las reglas en el orden en que alertan durante el ataque (la que alerta antes, primero).
    Las que no alertan nada van al final, por nombre."""
    crudos = [vd.sin_etiqueta(e) for e in vd.cargar_eventos(ruta_ataque)]

    def clave(par):
        horas = [vd.hora(e) for e in crudos if vd.evaluar_evento(par[1], e) is True]
        return (0, min(horas), par[0]) if horas else (1, 0, par[0])

    return sorted(reglas, key=clave)


def carril(e):
    categoria = e.get("category")
    if categoria == "webserver":
        return "web"
    if categoria == "network_connection":
        return "red"
    if e.get("User") == "root":
        return "root"
    if categoria == "file_event" and "php-fpm" in str(e.get("Image", "")):
        return "web"
    return "proc"


# ---------------------------------------------------------------------------
# 3. Un escenario = un archivo de eventos con su triage
# ---------------------------------------------------------------------------
def neutralizar(valor):
    """Todo texto que viene de la telemetría llega a la interfaz sin caracteres de control ni de formato.

    La interfaz ya arma la pantalla con textContent, así que un comando no se ejecuta. Esto evita además que
    se vea distinto de lo que es: U+202E invierte el sentido de lectura y un salto de línea escondido parte
    una fila. Se aplica al terminar el análisis, nunca antes: la regla evalúa el texto original.
    """
    if isinstance(valor, str):
        return vd.visible(valor)
    if isinstance(valor, dict):
        return {neutralizar(k): neutralizar(v) for k, v in valor.items()}
    if isinstance(valor, (list, tuple)):
        return [neutralizar(v) for v in valor]
    return valor


def hitos_tras_alerta(crudos, primera):
    """Momentos clave del atacante después de la primera alerta, detectados por campos de la telemetría."""
    hitos = {}
    etiquetas = {
        "sudo": "Escalamiento con sudo",
        "persistencia": "Persistencia en cron",
        "payload": "Payload ejecutado",
    }
    for e in crudos:
        if vd.hora(e) <= vd.hora(primera):
            continue
        eid = e["EventRecordID"]
        if "sudo" not in hitos and str(e.get("Image", "")).endswith("/sudo"):
            hitos["sudo"] = eid
        if "persistencia" not in hitos and e.get("category") == "file_event" \
                and str(e.get("TargetFilename", "")).startswith(("/etc/cron", "/var/spool/cron")):
            hitos["persistencia"] = eid
        if "payload" not in hitos and e.get("Hashes"):
            hitos["payload"] = eid
    por_id = {e["EventRecordID"]: e for e in crudos}
    lista = [{"clave": k, "id": v, "etiqueta": etiquetas[k],
              "dt_s": round((vd.hora(por_id[v]) - vd.hora(primera)).total_seconds())}
             for k, v in hitos.items()]
    return sorted(lista, key=lambda h: h["dt_s"])


def analizar(clave, titulo, ruta, etiqueta, reglas, intel):
    """`reglas` es [(nombre corto, regla)], ya en el orden con el que se mostrarán."""
    crudos = sorted(vd.cargar_eventos(ruta), key=vd.hora)
    filas = {e["EventRecordID"]: (alerta, veredicto)
             for e, alerta, veredicto in vd.puntuar([r for _, r in reglas], crudos, etiqueta)}
    limpios = te.cargar_eventos(ruta)  # mismo camino que el triage: ordenados y sin ground_truth
    alertas = {}  # {id del evento: nombres de las reglas que alertan}
    for e in limpios:
        quienes = [corto for corto, regla in reglas if vd.evaluar_evento(regla, e) is True]
        if quienes:
            alertas[e["EventRecordID"]] = quienes
    enlaces = te.enlaces_por_pid(limpios)
    fichas = te.fichas_de(intel, te.extraer_iocs(limpios))
    malos = sum(1 for f in fichas if f["tipo"] in te.TIPOS_CON_REPUTACION and f["veredicto"] == "malicious")
    sospechosos = sum(1 for f in fichas if f["tipo"] in te.TIPOS_CON_REPUTACION and f["veredicto"] == "suspicious")
    nombre, confianza, prioridad, motivo = te.decidir(len(alertas), malos, sospechosos)
    acciones = te.acciones(nombre, fichas, limpios, alertas, lambda texto: texto)  # el defang lo aplica la interfaz

    hijos = {}
    for hijo, padre in enlaces.items():
        hijos.setdefault(padre, []).append(hijo)
    iocs_de = {}
    for i, f in enumerate(fichas):
        for eid in f["eventos"]:
            iocs_de.setdefault(eid, []).append(i)

    inicio = vd.hora(crudos[0])
    eventos = []
    for e in crudos:
        eid = e["EventRecordID"]
        limpio = vd.sin_etiqueta(e)
        alerta, veredicto = filas[eid]
        evals = []  # una entrada por regla que vigila este tipo de evento
        for corto, regla in reglas:
            if vd.evaluar_evento(regla, limpio) is None:
                continue
            bloques = explicar(regla, limpio)
            candidato = all(b["ok"] for n, b in bloques.items() if not n.startswith("filter"))
            evals.append({
                "regla": corto, "alerta": corto in alertas.get(eid, []), "candidato": candidato,
                "excluido_por": [n for n, b in bloques.items() if n.startswith("filter") and b["ok"]] if candidato else [],
                "bloques": bloques,
            })
        excluido = [f"{x['regla']}/{n}" for x in evals if not x["alerta"] for n in x["excluido_por"]]
        eventos.append({
            "id": eid, "t": round((vd.hora(e) - inicio).total_seconds(), 3), "utc": e["UtcTime"],
            "resultado": RESULTADO[veredicto], "alerta": alerta, "alertas_de": alertas.get(eid, []),
            "candidato": any(x["candidato"] for x in evals) if evals else None,
            "excluido_por": excluido, "evals": evals, "carril": carril(e),
            "resumen": vd.resumen(limpio), "padre": enlaces.get(eid), "hijos": hijos.get(eid, []),
            "iocs": iocs_de.get(eid, []), "lab": e.get("ground_truth") or {}, "raw": limpio,
        })

    verdaderos = [e for e in crudos if filas[e["EventRecordID"]][1] == "TP"]
    primera = min(verdaderos, key=vd.hora) if verdaderos else None
    primera_alerta = hitos = post = ventana = None
    if primera:
        primera_alerta = {"id": primera["EventRecordID"], "t": round((vd.hora(primera) - inicio).total_seconds(), 3)}
        post = [{"id": e["EventRecordID"], "dt_s": round((vd.hora(e) - vd.hora(primera)).total_seconds())}
                for e in crudos if vd.hora(e) > vd.hora(primera) and filas[e["EventRecordID"]][1] != "TP"]
        hitos = hitos_tras_alerta(crudos, primera)
        sudo = next((h for h in hitos if h["clave"] == "sudo"), None)
        if sudo:
            ventana = {"desde": primera["EventRecordID"], "hasta": sudo["id"], "segundos": sudo["dt_s"]}

    duracion = (vd.hora(crudos[-1]) - inicio).total_seconds()
    return neutralizar({
        "clave": clave, "titulo": titulo, "host": ", ".join(sorted({e.get("Computer", "?") for e in crudos})),
        "archivo": te.nombre_para_informe(ruta), "inicio": crudos[0]["UtcTime"], "fin": crudos[-1]["UtcTime"],
        "duracion_s": round(duracion, 3), "lineal": duracion <= UMBRAL_LINEAL_SEG,
        "eventos": eventos, "alertas": sorted(alertas),
        "primera_alerta": primera_alerta, "hitos": hitos, "post_alerta": post, "ventana": ventana,
        "triage": {"veredicto": nombre, "confianza": confianza, "prioridad": prioridad, "motivo": motivo,
                   "acciones": acciones, "root_tras_alertas": te.hubo_root_tras_alertas(limpios, alertas)},
        "iocs": fichas,
    }), filas, crudos


def tecnicas_attack(esc, reglas):
    """Matriz ATT&CK del incidente: cada técnica con su estado frente a las reglas. `reglas` es [(nombre, regla)]."""
    por_tecnica = {}
    for pos, e in enumerate(esc["eventos"]):
        lab = e["lab"]
        tacticas_evento = {t.strip() for t in str(lab.get("tactic", "")).split(",") if t.strip()}
        for tid in lab.get("techniques", []):
            if tid not in TECNICAS:
                raise ValueError(f"{tid} no está en el catálogo ATT&CK de build_console.py")
            d = por_tecnica.setdefault(tid, {"eventos": [], "tacticas_lab": set(), "pos": pos, "tacticas_de": {}})
            d["eventos"].append(e["id"])
            d["tacticas_lab"] |= tacticas_evento
            d["tacticas_de"][e["id"]] = tacticas_evento
    resultado_de = {e["id"]: e["resultado"] for e in esc["eventos"]}
    etiquetas_de = {corto: set(te.tecnicas_de_la_regla(regla)) for corto, regla in reglas}
    tecnicas = []
    for tid, d in sorted(por_tecnica.items(), key=lambda kv: kv[1]["pos"]):
        nombre, oficiales = TECNICAS[tid]
        resultados = [resultado_de[i] for i in d["eventos"]]
        estado = "alertada" if "TP" in resultados else "no_detectada" if "FN" in resultados else "fuera_de_alcance"
        colocada = [t for t in oficiales if t in d["tacticas_lab"]] or oficiales
        # en cada táctica solo cuentan los eventos que el laboratorio etiqueta con ella
        # (si ninguno la nombra, se usan todos los de la técnica)
        por_tactica = {}
        for tactica in colocada:
            ids = [i for i in d["eventos"] if tactica in d["tacticas_de"][i]] or list(d["eventos"])
            res = [resultado_de[i] for i in ids]
            por_tactica[tactica] = {
                "eventos": ids, "alertados": res.count("TP"), "total": len(res),
                "estado": "alertada" if "TP" in res else "no_detectada" if "FN" in res else "fuera_de_alcance",
            }
        tecnicas.append({
            "id": tid, "nombre": nombre, "tacticas": colocada, "oficiales": oficiales, "eventos": d["eventos"],
            "estado": estado, "alertados": resultados.count("TP"), "total": len(resultados),
            "reglas": [corto for corto, _ in reglas if tid in etiquetas_de[corto]], "por_tactica": por_tactica,
        })
    columnas = [{"id": tid, "nombre": nombre, "tecnicas": [t["id"] for t in tecnicas if nombre in t["tacticas"]]}
                for tid, nombre in TACTICAS]
    return {"columnas": [c for c in columnas if c["tecnicas"]], "tecnicas": tecnicas}


def lista_defang(escenarios, crudos_todos):
    valores = {f["valor"] for esc in escenarios for f in esc["iocs"] if f["tipo"] in ("ip", "dominio", "url")}
    for e in crudos_todos:
        for v in e.values():
            if isinstance(v, str):
                valores |= {ip for ip in te.RE_IP.findall(v) if te.ip_valida(ip)}
    seguro = lambda v: v.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")  # noqa: E731
    pares = [[v, seguro(v)] for v in sorted(valores, key=lambda v: (-len(v), v))]  # largos primero; el empate se desempata por texto
    return neutralizar(pares)


def huella(ruta, rol):
    # saltos de línea a LF: el mismo repositorio da la misma huella con git en Windows (CRLF) y en Linux
    datos = Path(ruta).read_bytes().replace(b"\r\n", b"\n")
    return {"rol": rol, "ruta": te.nombre_para_informe(ruta), "sha256": hashlib.sha256(datos).hexdigest(), "bytes": len(datos)}


# ---------------------------------------------------------------------------
# 4. Ensamblar el HTML
# ---------------------------------------------------------------------------
def json_seguro(datos):
    """JSON para incrustar en <script>: < > & y los separadores de línea quedan escapados."""
    texto = json.dumps(datos, ensure_ascii=False, separators=(",", ":"))
    for crudo, escapado in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                            ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        texto = texto.replace(crudo, escapado)
    return texto


RE_CSP = re.compile(r'^<meta http-equiv="Content-Security-Policy"[^\n]*>\n', re.M)


def ensamblar(datos, con_csp=True):
    html = leer_texto(DIR / "console_template.html", "la plantilla")
    if not con_csp:  # el visor donde se publica aplica su propia CSP; una meta propia le bloquearía sus scripts
        html, n = RE_CSP.subn("", html)
        if n != 1:
            raise ValueError("La plantilla debe tener exactamente una meta Content-Security-Policy")
    css = leer_texto(DIR / "console.css", "la hoja de estilos")
    js = leer_texto(DIR / "console.js", "el script")
    if "</script" in js.lower() or "</style" in css.lower():
        raise ValueError("console.js o console.css contienen una etiqueta de cierre que rompería la página")
    if css.count("/*__MARCA__*/") != 1:
        raise ValueError("console.css debe tener exactamente un /*__MARCA__*/")
    css = css.replace("/*__MARCA__*/", css_de_marca())
    for marcador, contenido in (("/*__CSS__*/", css), ("/*__JS__*/", js), ("__SOC_DATA__", json_seguro(datos)),
                                ("__ICONO__", uri_de_marca("logo"))):
        if html.count(marcador) != 1:
            raise ValueError(f"La plantilla debe tener exactamente un {marcador}")
        html = html.replace(marcador, contenido)  # replace de texto: no interpreta barras invertidas
    return html


def escribir(destino, html, forzar):
    destino = Path(destino)
    if destino.exists() and not forzar:
        inicio = destino.read_text(encoding="utf-8", errors="replace")[:600]
        if MARCA not in inicio:
            raise ValueError(f"{destino} ya existe y no parece generado por este script; usa --force para sobrescribirlo")
    destino.parent.mkdir(parents=True, exist_ok=True)
    with open(destino, "w", encoding="utf-8", newline="\n") as f:
        f.write(html)


def main():
    p = argparse.ArgumentParser(description="Genera la consola SOC (HTML autocontenido) con los datos del pipeline.")
    p.add_argument("--attack", default=RAIZ / "telemetry" / "attack_simulation.json")
    p.add_argument("--benign", default=RAIZ / "telemetry" / "benign_baseline.json")
    p.add_argument("--rule", action="append", metavar="RUTA",
                   help="archivo o carpeta de reglas; se puede repetir (por defecto, todas las de detections/rules)")
    p.add_argument("--intel", default=RAIZ / "automation" / "threat_intel_mock.json")
    p.add_argument("--incident", default=RAIZ / "incident-reports" / "INC-001-triage.md")
    p.add_argument("--readme", default=RAIZ / "README.md")
    p.add_argument("--output", default=DIR / "soc_console.html")
    p.add_argument("--force", action="store_true", help="permite sobrescribir un archivo que no generó este script")
    p.add_argument("--sin-csp", action="store_true",
                   help="omite la meta CSP propia; para publicar donde el visor ya aplica la suya (p. ej. un artefacto de Claude)")
    args = p.parse_args()

    rutas = {vd.nombre_corto(r): r for r in vd.rutas_de_reglas(args.rule)}
    reglas = ordenar_por_cadena(vd.cargar_reglas(args.rule), args.attack)
    intel = te.cargar_intel(args.intel)
    docs = docs_del_analista(args.incident, args.readme)

    incidente, filas_a, crudos_a = analizar("incidente", docs["inc"]["titulo"] or "Incidente", args.attack,
                                            "malicious", reglas, intel)
    baseline, filas_b, crudos_b = analizar("baseline", "Baseline benigno: actividad legítima del servidor",
                                           args.benign, "benign", reglas, intel)

    cuenta = Counter(v for _, v in list(filas_a.values()) + list(filas_b.values()))
    tp, fn, fp, tn = (cuenta[k] for k in ("TP", "FN", "FP", "TN"))
    etiquetados = [(e, "malicious") for e in crudos_a] + [(e, "benign") for e in crudos_b]
    por_regla = []
    for corto, regla in reglas:
        sobre_ataque, sobre_benignos, excluidos = vd.balance_de_regla(regla, etiquetados)
        por_regla.append({"regla": corto, "alertas": sobre_ataque + sobre_benignos, "sobre_ataque": sobre_ataque,
                          "sobre_benignos": sobre_benignos, "excluidos": excluidos})
    metricas = {
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "fuera_ataque": cuenta_de(filas_a, "fuera de alcance"), "fuera_benigno": cuenta_de(filas_b, "fuera de alcance"),
        "precision": vd.porcentaje(tp, tp + fp), "recall": vd.porcentaje(tp, tp + fn),
        "categorias": sorted({(r.get("logsource") or {}).get("category") for _, r in reglas} - {None}),
        "excluidos_por_filtro": sum(1 for e in baseline["eventos"] if e["excluido_por"] and e["alerta"] is not True),
        "por_regla": por_regla,
    }
    datos = {
        "meta": {
            "titulo": "Detection & Triage Console", "comando": "python dashboard/build_console.py", "csp": not args.sin_csp,
            "intel": (intel.get("_meta") or {}).get("descripcion", ""),
            "archivos": [huella(args.attack, "ataque"), huella(args.benign, "baseline")]
            + [huella(rutas[corto], "regla") for corto, _ in reglas]
            + [huella(args.intel, "intel"), huella(args.incident, "incidente"), huella(args.readme, "readme")],
        },
        "reglas": [datos_de_regla(regla, rutas[corto], corto) for corto, regla in reglas],
        "metricas": metricas,
        "escenarios": {"incidente": incidente, "baseline": baseline},
        "attack": tecnicas_attack(incidente, reglas),
        "docs": docs,
        "defang": lista_defang([incidente, baseline], crudos_a + crudos_b),
    }
    html = ensamblar(datos, con_csp=not args.sin_csp)
    escribir(args.output, html, args.force)
    print(f"Consola generada: {args.output} ({len(html) / 1024:.0f} KB)")
    print(f"  Reglas: {len(reglas)}   Eventos: {len(incidente['eventos'])} de ataque y {len(baseline['eventos'])} benignos")
    print(f"  TP {tp}   FN {fn}   FP {fp}   TN {tn}   Precisión {metricas['precision']}   Recall {metricas['recall']}")
    return 0


def cuenta_de(filas, veredicto):
    return sum(1 for _, v in filas.values() if v == veredicto)


if __name__ == "__main__":
    vd.salida_segura()
    try:
        sys.exit(main())
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"Error: {vd.visible(error)}", file=sys.stderr)
        sys.exit(2)
