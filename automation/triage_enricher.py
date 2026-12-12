#!/usr/bin/env python3
"""Fase 4 - Triage automatizado: de la telemetría al informe de incidente.

Qué hace, en orden:
  1. Carga los eventos y las reglas Sigma (carpeta detections/rules) y marca qué eventos alertan y con qué regla.
  2. Extrae indicadores (IOC): IP, URL, dominio, SHA256 y rutas sensibles.
  3. Los enriquece con una base de reputación LOCAL (automation/threat_intel_mock.json).
  4. Une eventos por PID, calcula un veredicto y arma un informe en Markdown.

Garantías:
  - No usa red y no ejecuta nada de lo que aparece en la telemetría: solo lee texto.
  - Nunca lee ground_truth (se descarta al cargar cada evento).
  - Solo escribe un archivo si se usa --output, y no sobrescribe sin --force.
  - Muestra IP, dominios y URL "defanged" (198[.]51[.]100[.]23) para que nadie
    haga clic o los abra por accidente.
  - Trata la telemetría como texto hostil: lo que viene de ella entra al informe sin saltos de línea,
    sin caracteres de control y sin Markdown activo, así que un comando no puede falsificar una sección
    ni mover la terminal. Solo se escapa al escribir: la detección usa siempre el texto original.

Uso, desde la raíz del repositorio:
  python automation/triage_enricher.py
  python automation/triage_enricher.py --events telemetry/benign_baseline.json
  python automation/triage_enricher.py --output incident-reports/borrador.md

Código de salida: 0 si generó el informe; 2 si hubo un error.
"""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "detections"))
import validate_detection as vd  # noqa: E402  (la Fase 3 ya sabe leer la regla y evaluar eventos)
import yaml  # noqa: E402  (vd ya comprobó que está instalado)

VEREDICTO_ES = {
    "malicious": "malicioso", "suspicious": "sospechoso", "benign": "benigno",
    "interna": "interna", "desconocido": "desconocido", "revisar": "revisar", "-": "-",
}
ORDEN_VEREDICTO = {"malicious": 0, "suspicious": 1, "revisar": 2, "desconocido": 3,
                   "interna": 4, "benign": 5, "-": 6}
ORDEN_TIPO = {"ip": 0, "dominio": 1, "sha256": 2, "ruta": 3, "url": 4}
TIPOS_CON_REPUTACION = ("ip", "dominio", "sha256")
VENTANA_PID_SEG = 600  # un proceso padre solo se enlaza si aparece hasta 10 minutos antes


# ---------------------------------------------------------------------------
# 1. Extraer indicadores (IOC)
# ---------------------------------------------------------------------------
RE_URL = re.compile(r"https?://[^\s'\"<>()]+", re.IGNORECASE)
RE_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
RE_SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
RE_RUTA_TEMPORAL = re.compile(r"(?<![\w/.-])/(?:tmp|var/tmp|dev/shm)/[^\s'\";&|()<>]+")

REGLAS_RUTA = [
    (re.compile(r"^/(?:tmp|var/tmp|dev/shm)/"), "carpeta temporal que cualquiera puede escribir"),
    (re.compile(r"^/etc/(?:cron|systemd|init\.d|rc\d?\.d|sudoers|ld\.so\.preload)"),
     "ubicación de persistencia o de configuración sensible"),
    (re.compile(r"/\.ssh/authorized_keys$"), "llaves SSH autorizadas"),
    (re.compile(r"/uploads?/.*\.(?:php\d?|phtml|phar|jsp|aspx?|sh|py|pl)$", re.IGNORECASE),
     "script dentro de una carpeta de subidas"),
    (re.compile(r"/\.[^/]+$"), "archivo oculto"),
    (re.compile(r"/\.[^/]+/"), "carpeta oculta en la ruta"),
]

CAMPOS_IP = ("c-ip", "DestinationIp")  # SourceIp se omite: es el propio host
CAMPOS_TEXTO = ("CommandLine", "ParentCommandLine", "cs-uri-query")


def razones_ruta(ruta):
    return [texto for patron, texto in REGLAS_RUTA if patron.search(ruta)]


def ip_valida(texto):
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        return None
    return None if ip.is_loopback or ip.is_unspecified or ip.is_multicast else str(ip)


def host_de(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def extraer_iocs(eventos):
    """Devuelve {(tipo, valor): {ids de los eventos donde aparece}}."""
    iocs = {}

    def agregar(tipo, valor, evento_id):
        iocs.setdefault((tipo, valor), set()).add(evento_id)

    for e in eventos:
        eid = e["EventRecordID"]
        for campo in CAMPOS_IP:
            ip = ip_valida(str(e.get(campo, "")))
            if ip:
                agregar("ip", ip, eid)
        for campo in CAMPOS_TEXTO:
            texto = str(e.get(campo) or "")
            for url in RE_URL.findall(texto):
                url = url.rstrip(".,;:")
                agregar("url", url, eid)
                host = host_de(url)
                if ip_valida(host):
                    agregar("ip", ip_valida(host), eid)
                elif host:
                    agregar("dominio", host, eid)
            for crudo in RE_IP.findall(texto):
                if ip_valida(crudo):
                    agregar("ip", ip_valida(crudo), eid)
            for ruta in RE_RUTA_TEMPORAL.findall(texto):
                agregar("ruta", ruta, eid)
            for h in RE_SHA256.findall(texto):
                agregar("sha256", h.lower(), eid)
        for h in RE_SHA256.findall(str(e.get("Hashes") or "")):
            agregar("sha256", h.lower(), eid)
        for campo in ("TargetFilename", "Image"):
            ruta = e.get(campo)
            if ruta and razones_ruta(ruta):
                agregar("ruta", ruta, eid)
    return iocs


# ---------------------------------------------------------------------------
# 2. Enriquecer con la base de reputación local
# ---------------------------------------------------------------------------
def cargar_intel(ruta):
    with open(ruta, encoding="utf-8-sig") as f:
        intel = json.load(f)
    if not isinstance(intel, dict):
        raise ValueError("La base de reputación debe ser un objeto JSON")
    for seccion in ("ips", "dominios", "hashes"):
        for clave, dato in (intel.get(seccion) or {}).items():
            if not isinstance(dato, dict) or dato.get("veredicto") not in ("malicious", "suspicious", "benign"):
                raise ValueError(f"{seccion}/{clave}: 'veredicto' debe ser malicious, suspicious o benign")
    return intel


def describir(dato):
    texto = f"{dato.get('categoria', '')}; confianza {dato.get('confianza', '?')}%"
    if dato.get("etiquetas"):
        texto += "; " + ", ".join(dato["etiquetas"])
    return texto


def enriquecer(intel, tipo, valor):
    seccion = {"ip": "ips", "dominio": "dominios", "sha256": "hashes"}.get(tipo)
    if seccion:
        dato = (intel.get(seccion) or {}).get(valor)
        if dato:
            return {"veredicto": dato["veredicto"], "detalle": describir(dato)}
        if tipo == "ip" and ipaddress.ip_address(valor).is_private:
            return {"veredicto": "interna", "detalle": "IP privada sin ficha en la intel local"}
        return {"veredicto": "desconocido", "detalle": "sin datos en la intel local"}
    if tipo == "ruta":
        return {"veredicto": "revisar", "detalle": "; ".join(razones_ruta(valor))}
    if tipo == "url":  # una URL hereda la reputación de su host
        host = host_de(valor)
        tipo_host = "ip" if ip_valida(host) else "dominio"
        return {"veredicto": enriquecer(intel, tipo_host, host)["veredicto"], "detalle": "según el host de la URL"}
    return {"veredicto": "-", "detalle": ""}


def fichas_de(intel, iocs):
    fichas = []
    for (tipo, valor), ids in iocs.items():
        ficha = enriquecer(intel, tipo, valor)
        ficha.update(tipo=tipo, valor=valor, eventos=sorted(ids))
        fichas.append(ficha)
    return sorted(fichas, key=lambda f: (ORDEN_VEREDICTO[f["veredicto"]], ORDEN_TIPO[f["tipo"]], f["valor"]))


# ---------------------------------------------------------------------------
# 3. Correlacionar y decidir
# ---------------------------------------------------------------------------
def enlaces_por_pid(eventos):
    """{evento: evento padre}, si ParentProcessId coincide con el ProcessId de un evento
    anterior del mismo host dentro de la ventana. Es una heurística: los PID se reutilizan."""
    enlaces = {}
    for e in eventos:
        padre = e.get("ParentProcessId")
        if padre is None:
            continue
        candidatos = [
            c for c in eventos
            if c is not e and c.get("ProcessId") == padre and c.get("Computer") == e.get("Computer")
            and 0 <= (vd.hora(e) - vd.hora(c)).total_seconds() <= VENTANA_PID_SEG
        ]
        if candidatos:
            enlaces[e["EventRecordID"]] = max(candidatos, key=vd.hora)["EventRecordID"]
    return enlaces


def tecnicas_de_la_regla(regla):
    return vd.tecnicas_de_regla(regla)


def tecnicas_de_las_reglas(reglas):
    """Técnicas de todas las reglas, sin repetir y en el orden en que aparecen. `reglas` es [(nombre, regla)]."""
    vistas = []
    for _, regla in reglas:
        vistas += [t for t in tecnicas_de_la_regla(regla) if t not in vistas]
    return vistas


def hubo_root_tras_alertas(eventos, alertas):
    """True si el atacante pasó a root después de la primera alerta. Si esa primera alerta ya era de root, no hay salto que avisar."""
    en_alerta = [e for e in eventos if e["EventRecordID"] in alertas]
    if not en_alerta:
        return False
    primera = min(en_alerta, key=vd.hora)
    if primera.get("User") == "root":
        return False
    return any(e.get("User") == "root" and vd.hora(e) > vd.hora(primera) for e in eventos)


def decidir(n_alertas, malos, sospechosos):
    """Devuelve (veredicto, confianza, prioridad, motivo). Es una ayuda de priorización."""
    if n_alertas and malos:
        return ("VERDADERO POSITIVO", "alta", "crítica",
                f"las reglas alertaron en {n_alertas} evento(s) y {malos} indicador(es) son maliciosos según la intel local")
    if n_alertas and sospechosos:
        return ("VERDADERO POSITIVO PROBABLE", "media", "alta",
                f"las reglas alertaron en {n_alertas} evento(s) y {sospechosos} indicador(es) son sospechosos según la intel local")
    if n_alertas:
        return ("INDETERMINADO", "baja", "media",
                f"las reglas alertaron en {n_alertas} evento(s) pero la intel no marca ningún indicador; puede ser un "
                "comportamiento legítimo nuevo o un ataque con infraestructura desconocida")
    if malos:
        return ("ACTIVIDAD SOSPECHOSA SIN ALERTA", "media", "alta",
                f"{malos} indicador(es) son maliciosos pero ninguna regla alertó: posible hueco de detección")
    return ("BENIGNO PROBABLE", "media", "baja",
            "no hay alertas ni indicadores maliciosos o sospechosos")


# ---------------------------------------------------------------------------
# 4. Armar el informe en Markdown
# ---------------------------------------------------------------------------
def crear_defang(fichas):
    valores = sorted((f["valor"] for f in fichas if f["tipo"] in ("ip", "dominio", "url")), key=len, reverse=True)

    def defang(texto):
        for valor in valores:
            seguro = valor.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")
            texto = texto.replace(valor, seguro)
        return texto

    return defang


def celda(texto):
    """Texto en una celda de tabla: una sola línea y sin caracteres de control."""
    return vd.visible(texto).replace("|", "\\|")


def plano(texto):
    """Como celda, y además sin Markdown activo: un usuario "[x](http://...)" no puede crear enlaces ni HTML."""
    return vd.visible(re.sub(r"([\\`*_\[\]<>|])", r"\\\1", str(texto)))  # primero el Markdown: así no se duplican las barras de visible()


def codigo(texto):
    return "`" + vd.visible(texto).replace("`", "'").replace("|", "\\|") + "`"


def duracion(segundos):
    minutos, resto = divmod(round(segundos), 60)
    return f"{minutos} min {resto} s"


def nombre_para_informe(ruta):
    ruta = Path(ruta).resolve()
    try:
        return ruta.relative_to(RAIZ).as_posix()
    except ValueError:
        return ruta.name  # fuera del repo: solo el nombre, para no publicar rutas personales


def seccion_resumen(archivo, eventos, reglas, alertas):
    inicio, fin = vd.hora(eventos[0]), vd.hora(eventos[-1])
    hosts = plano(", ".join(sorted({str(e.get("Computer", "?")) for e in eventos})))
    tecnicas = ", ".join(tecnicas_de_las_reglas(reglas)) or "sin etiquetas"
    nombres = ", ".join(codigo(nombre) for nombre, _ in reglas)
    return [
        "# Informe de triage automatizado", "",
        "| Campo | Valor |", "|---|---|",
        f"| Telemetría | {codigo(archivo)} ({len(eventos)} eventos) |",
        f"| Host | {hosts} |",
        f"| Ventana (UTC) | {inicio:%Y-%m-%d %H:%M:%S} a {fin:%Y-%m-%d %H:%M:%S} ({duracion((fin - inicio).total_seconds())}) |",
        f"| Reglas | {len(reglas)} {'regla Sigma' if len(reglas) == 1 else 'reglas Sigma'}: {nombres} |",
        f"| Eventos con alerta | {len(alertas)} de {len(eventos)} |",
        f"| Técnicas ATT&CK de las reglas | {tecnicas} |",
        "| Inteligencia | `threat_intel_mock.json` (sintética, sin consultas de red) |",
        "",
    ]


def seccion_veredicto(veredicto):
    nombre, confianza, prioridad, motivo = veredicto
    return ["## Veredicto", "", f"**{nombre}** | confianza {confianza} | prioridad {prioridad}", "",
            f"Motivo: {motivo}.", ""]


def seccion_linea_tiempo(eventos, alertas, enlaces, defang):
    filas = ["## Línea de tiempo", "",
             "| Hora (UTC) | ID | Usuario | Evento | Proceso padre visto en | Alerta (regla) |",
             "|---|---|---|---|---|---|"]
    for e in eventos:
        eid = e["EventRecordID"]
        filas.append(
            f"| {vd.hora(e):%H:%M:%S} | {plano(eid)} | {plano(e.get('User', '-'))} | {codigo(defang(vd.resumen(e)))} "
            f"| {plano(enlaces.get(eid, ''))} | {', '.join(codigo(nombre) for nombre in alertas.get(eid, []))} |"
        )
    return filas + [""]


def seccion_iocs(fichas, defang):
    filas = ["## Indicadores (IOC)", "",
             "| Tipo | Indicador | Veredicto | Detalle | Eventos |", "|---|---|---|---|---|"]
    for f in fichas:
        valor = f["valor"] if f["tipo"] in ("sha256", "ruta") else defang(f["valor"])
        filas.append(f"| {f['tipo']} | {codigo(valor)} | {VEREDICTO_ES[f['veredicto']]} "
                     f"| {celda(f['detalle'])} | {plano(', '.join(f['eventos']))} |")
    if not fichas:
        filas.append("| - | no se extrajeron indicadores | - | - | - |")
    return filas + ["", "IP, dominios y URL aparecen con los puntos entre corchetes (defanged) para evitar clics "
                    "accidentales.", ""]


def acciones(nombre, fichas, eventos, alertas, defang):
    hosts = plano(", ".join(sorted({str(e.get("Computer", "?")) for e in eventos})))
    if nombre in ("VERDADERO POSITIVO", "VERDADERO POSITIVO PROBABLE", "ACTIVIDAD SOSPECHOSA SIN ALERTA"):
        lista = [f"Aislar el host {hosts} de la red sin apagarlo, para conservar la memoria y los procesos activos.",
                 "Copiar como evidencia los archivos mencionados más abajo y los logs, antes de limpiar nada."]
        if hubo_root_tras_alertas(eventos, alertas):
            lista.append("Hubo actividad como root después de las alertas: tratar el servidor como totalmente "
                         "comprometido y rotar las credenciales y llaves que guarda.")
        for f in fichas:
            if f["tipo"] == "ip" and f["veredicto"] in ("malicious", "suspicious"):
                lista.append(f"Bloquear {defang(f['valor'])} en el firewall y buscar otras conexiones hacia esa IP "
                             "en el resto de la red.")
            elif f["tipo"] == "sha256" and f["veredicto"] == "malicious":
                lista.append(f"Buscar el hash {f['valor'][:16]}... en los demás servidores.")
            elif f["tipo"] == "ruta" and "persistencia" in f["detalle"]:
                lista.append(f"Revisar y retirar la entrada de persistencia {codigo(f['valor'])}.")
            elif f["tipo"] == "ruta":
                lista.append(f"Analizar y retirar {codigo(f['valor'])}.")
        if any(f["tipo"] == "ruta" and "subidas" in f["detalle"] for f in fichas):
            lista.append("Corregir la validación del formulario de subida y quitar la ejecución de PHP en la "
                         "carpeta de subidas.")
        return lista
    if nombre == "INDETERMINADO":
        return ["Preguntar al responsable de la aplicación si ese comportamiento es legítimo.",
                "Si lo es, agregar un bloque filter_* con el comando exacto a la regla; si no, tratarlo como incidente."]
    lista = ["Archivar el caso como benigno."]
    rutas = [f["valor"] for f in fichas if f["tipo"] == "ruta"]
    if rutas:
        muestra = ", ".join(codigo(r) for r in rutas[:5]) + (f" y {len(rutas) - 5} más" if len(rutas) > 5 else "")
        lista.append(f"Confirmar con quien administra el servidor que estas rutas sensibles son esperadas: {muestra}.")
    return lista


def seccion_acciones(lista):
    return ["## Acciones recomendadas", ""] + [f"{i}. {texto}" for i, texto in enumerate(lista, 1)] + [""]


def seccion_limites():
    return [
        "## Límites de este análisis", "",
        "- La intel es local y sintética: un indicador sin ficha no es inocente, solo desconocido.",
        "- El enlace por PID es una heurística con ventana de 10 minutos; los PID se reutilizan.",
        "- Solo se ve lo que registra la telemetría: no hay contenido de las peticiones web ni el texto de los "
        "archivos de cron.",
        "- El veredicto ayuda a priorizar; no reemplaza el criterio del analista.",
        "",
    ]


# ---------------------------------------------------------------------------
# 5. Programa principal
# ---------------------------------------------------------------------------
def cargar_eventos(ruta):
    eventos = vd.cargar_eventos(ruta)
    if not isinstance(eventos, list) or not eventos:
        raise ValueError("El archivo de eventos debe ser una lista con al menos un evento")
    for e in eventos:
        if not isinstance(e, dict) or "EventRecordID" not in e or "UtcTime" not in e:
            raise ValueError("Cada evento necesita EventRecordID y UtcTime")
    return sorted((vd.sin_etiqueta(e) for e in eventos), key=vd.hora)  # aquí se descarta ground_truth


def main():
    p = argparse.ArgumentParser(description="Triage automatizado: alertas, IOC, enriquecimiento offline e informe.")
    p.add_argument("--events", default=RAIZ / "telemetry" / "attack_simulation.json")
    p.add_argument("--rule", action="append", metavar="RUTA",
                   help="archivo o carpeta de reglas; se puede repetir (por defecto, todas las de detections/rules)")
    p.add_argument("--intel", default=RAIZ / "automation" / "threat_intel_mock.json")
    p.add_argument("--output", help="guarda el informe en este archivo (UTF-8) en vez de imprimirlo")
    p.add_argument("--force", action="store_true", help="permite sobrescribir el archivo de --output")
    args = p.parse_args()

    reglas = vd.cargar_reglas(args.rule)
    intel = cargar_intel(args.intel)
    eventos = cargar_eventos(args.events)

    alertas = {}  # {id del evento: nombres de las reglas que alertan}
    for e in eventos:
        quienes = [nombre for nombre, regla in reglas if vd.evaluar_evento(regla, e) is True]
        if quienes:
            alertas[e["EventRecordID"]] = quienes
    fichas = fichas_de(intel, extraer_iocs(eventos))
    malos = sum(1 for f in fichas if f["tipo"] in TIPOS_CON_REPUTACION and f["veredicto"] == "malicious")
    sospechosos = sum(1 for f in fichas if f["tipo"] in TIPOS_CON_REPUTACION and f["veredicto"] == "suspicious")
    veredicto = decidir(len(alertas), malos, sospechosos)
    defang = crear_defang(fichas)

    lineas = (
        seccion_resumen(nombre_para_informe(args.events), eventos, reglas, alertas)
        + seccion_veredicto(veredicto)
        + seccion_linea_tiempo(eventos, alertas, enlaces_por_pid(eventos), defang)
        + seccion_iocs(fichas, defang)
        + seccion_acciones(acciones(veredicto[0], fichas, eventos, alertas, defang))
        + seccion_limites()
    )
    informe = "\n".join(lineas)

    if args.output:
        destino = Path(args.output)
        if destino.exists() and not args.force:
            raise ValueError(f"{destino} ya existe; usa --force para sobrescribirlo")
        destino.parent.mkdir(parents=True, exist_ok=True)
        with open(destino, "w", encoding="utf-8", newline="\n") as f:
            f.write(informe)
        print(f"Informe guardado en {destino}")
    else:
        print(informe)
    return 0


if __name__ == "__main__":
    vd.salida_segura()
    try:
        sys.exit(main())
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"Error: {vd.visible(error)}", file=sys.stderr)
        sys.exit(2)
