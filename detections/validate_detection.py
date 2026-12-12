#!/usr/bin/env python3
"""Fase 3 - Valida las reglas Sigma contra la telemetría.

Para cada evento decide si alguna regla alerta (sin mirar ground_truth) y después
compara con la etiqueta real:

  TP  alertó y era ataque          FN  no alertó y era ataque
  FP  alertó y era benigno         TN  no alertó y era benigno

Cada regla solo puede evaluar eventos de su tipo de log (logsource.category). Un
evento que ninguna regla evalúa se informa como "fuera de alcance" y no cuenta como
acierto ni como error.

Solo usa la librería estándar y PyYAML. Entiende el subconjunto de Sigma que usan
las reglas de detections/rules: igualdad, contains, startswith, endswith, re, all,
listas (OR) y condiciones con and / or / not / paréntesis / "1 of" / "all of".

Uso, desde la raíz del repositorio:
  python detections/validate_detection.py        resumen de todas las reglas de detections/rules
  python detections/validate_detection.py -v     lista también los benignos
  python detections/validate_detection.py --rule otra.yml --rule otra_carpeta

Código de salida: 0 sin falsos positivos y con al menos un TP; 1 en otro caso;
2 si hay un error (archivo ausente, regla con algo no soportado, etc.).

La telemetría la controla quien ataca: todo texto que viene de ella se escribe en pantalla con visible(),
así que un comando con saltos de línea o secuencias de escape no puede falsificar la salida. La regla
siempre evalúa el texto original: escapar solo ocurre al mostrar y no puede evadir una detección.
"""
import argparse
import json
import re
import sys
import unicodedata
from collections import Counter
from datetime import datetime
from fnmatch import fnmatchcase
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("Falta PyYAML. Instálalo con: pip install pyyaml")

RAIZ = Path(__file__).resolve().parent.parent
RUTA_REGLAS = RAIZ / "detections" / "rules"
MODIFICADORES = {"contains", "startswith", "endswith", "re", "all"}


# ---------------------------------------------------------------------------
# 1. Comparar un valor del evento con un valor de la regla
# ---------------------------------------------------------------------------
def comodin_a_regex(valor):
    """Convierte un valor Sigma con comodines (* y ?) en una regex."""
    return "".join(
        ".*" if c == "*" else "." if c == "?" else re.escape(c) for c in str(valor)
    )


def coincide(valor_evento, modificadores, patron):
    texto = str(valor_evento)
    if "re" in modificadores:
        return re.search(str(patron), texto) is not None  # regex: distingue mayúsculas
    regex = comodin_a_regex(patron)
    if "contains" in modificadores:
        regex = ".*" + regex + ".*"
    elif "startswith" in modificadores:
        regex = regex + ".*"
    elif "endswith" in modificadores:
        regex = ".*" + regex
    # Sigma no distingue mayúsculas en los textos normales
    return re.fullmatch(regex, texto, re.IGNORECASE | re.DOTALL) is not None


def campo_coincide(evento, clave, esperado):
    """clave puede ser 'CommandLine' o 'CommandLine|contains|all'."""
    campo, *mods = clave.split("|")
    desconocidos = set(mods) - MODIFICADORES
    if desconocidos:
        raise ValueError(f"Modificador Sigma no soportado {sorted(desconocidos)} en '{clave}'")
    if campo not in evento:
        return False
    valores = esperado if isinstance(esperado, list) else [esperado]
    resultados = [coincide(evento[campo], mods, v) for v in valores]
    return all(resultados) if "all" in mods else any(resultados)  # lista = OR


def seleccion_coincide(evento, seleccion):
    """Un bloque es un mapa (todos sus campos deben coincidir) o una lista de mapas (basta uno)."""
    if isinstance(seleccion, dict):
        return all(campo_coincide(evento, k, v) for k, v in seleccion.items())
    if isinstance(seleccion, list) and all(isinstance(s, dict) for s in seleccion):
        return any(seleccion_coincide(evento, s) for s in seleccion)
    raise ValueError("Tipo de bloque no soportado: solo mapas o listas de mapas")


# ---------------------------------------------------------------------------
# 2. Evaluar la línea "condition"
#    Prioridad: not  >  and  >  or   (igual que en Sigma)
# ---------------------------------------------------------------------------
TOKENS = re.compile(r"\s*(\(|\)|(?:1|all)\s+of\s+[\w*]+|[\w*]+)")


def tokenizar(texto):
    texto, pos, tokens = texto.strip(), 0, []
    while pos < len(texto):
        m = TOKENS.match(texto, pos)
        if not m:
            raise ValueError(f"Condición no válida cerca de: {texto[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class Condicion:
    def __init__(self, texto, resultados):
        self.tokens = tokenizar(texto)
        self.pos = 0
        self.resultados = resultados  # {nombre_del_bloque: True/False}

    def siguiente(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consumir(self):
        token = self.siguiente()
        self.pos += 1
        return token

    def es(self, palabra):
        return (self.siguiente() or "").lower() == palabra

    def evaluar(self):
        valor = self.o()
        if self.siguiente() is not None:
            raise ValueError(f"Sobra texto en la condición: {self.siguiente()!r}")
        return valor

    def o(self):
        valor = self.y()
        while self.es("or"):
            self.consumir()
            derecha = self.y()
            valor = valor or derecha
        return valor

    def y(self):
        valor = self.no()
        while self.es("and"):
            self.consumir()
            derecha = self.no()
            valor = valor and derecha
        return valor

    def no(self):
        if self.es("not"):
            self.consumir()
            return not self.no()
        return self.atomo()

    def atomo(self):
        token = self.consumir()
        if token is None:
            raise ValueError("La condición termina antes de tiempo")
        if token == "(":
            valor = self.o()
            if self.consumir() != ")":
                raise ValueError("Falta cerrar un paréntesis en la condición")
            return valor
        m = re.fullmatch(r"(1|all)\s+of\s+([\w*]+)", token, re.IGNORECASE)
        if m:
            cuantos, patron = m.group(1).lower(), m.group(2)
            if patron == "them":
                nombres = list(self.resultados)
            else:
                nombres = [n for n in self.resultados if fnmatchcase(n, patron)]
            if not nombres:
                raise ValueError(f"'{token}' no coincide con ningún bloque de detection")
            valores = [self.resultados[n] for n in nombres]
            return any(valores) if cuantos == "1" else all(valores)
        if token not in self.resultados:
            raise ValueError(f"La condición usa '{token}', que no existe en detection")
        return self.resultados[token]


# ---------------------------------------------------------------------------
# 3. Evaluar la regla sobre un evento
# ---------------------------------------------------------------------------
def cargar_regla(ruta):
    with open(ruta, encoding="utf-8") as f:
        regla = yaml.safe_load(f)
    deteccion = (regla or {}).get("detection")
    if not isinstance(deteccion, dict) or not isinstance(deteccion.get("condition"), str):
        raise ValueError("La regla necesita detection con una 'condition' de una sola línea")
    return regla


def rutas_de_reglas(valores=None):
    """Archivos de reglas. Cada valor es un archivo o una carpeta (se toman sus .yml en orden alfabético)."""
    pedidos = list(valores) if valores else [RUTA_REGLAS]
    rutas = []
    for valor in pedidos:
        valor = Path(valor)
        if valor.is_dir():
            rutas += sorted(p for p in valor.iterdir() if p.is_file() and p.suffix.lower() in (".yml", ".yaml"))
        else:
            rutas.append(valor)
    if not rutas:
        raise ValueError("No hay ninguna regla Sigma (.yml) en " + ", ".join(str(v) for v in pedidos))
    return rutas


def nombre_corto(ruta):
    """proc_creation_lnx_webserver_spawns_shell.yml -> webserver_spawns_shell (el prefijo, de SigmaHQ, indica el tipo de log)."""
    base = Path(ruta).stem
    return base.split("_lnx_", 1)[1] if "_lnx_" in base else base


def cargar_reglas(valores=None):
    """[(nombre corto, regla)] de los archivos indicados; por defecto, todos los de detections/rules."""
    cargadas, nombres, ids = [], set(), set()
    for ruta in rutas_de_reglas(valores):
        regla, nombre = cargar_regla(ruta), nombre_corto(ruta)
        if nombre in nombres:
            raise ValueError(f"Dos reglas se llaman '{nombre}': {ruta}")
        if regla.get("id") and regla["id"] in ids:
            raise ValueError(f"El id {regla['id']} aparece en dos reglas: {ruta}")
        nombres.add(nombre)
        ids.add(regla.get("id"))
        cargadas.append((nombre, regla))
    return cargadas


def como_lista(reglas):
    """Una regla suelta o una lista de reglas, siempre como lista."""
    return [reglas] if isinstance(reglas, dict) else list(reglas)


def tecnicas_de_regla(regla):
    """Técnicas ATT&CK que declaran las etiquetas attack.tNNNN[.NNN] de la regla."""
    etiquetas = regla.get("tags") or []
    return [t.split(".", 1)[1].upper() for t in etiquetas
            if re.fullmatch(r"attack\.t\d{4}(?:\.\d{3})?", str(t), re.IGNORECASE)]


def bloques_de(regla, evento):
    """{bloque: coincide} para cada bloque de detection (sin condition ni timeframe)."""
    return {
        nombre: seleccion_coincide(evento, contenido)
        for nombre, contenido in regla["detection"].items()
        if nombre not in ("condition", "timeframe")
    }


def es_candidato(bloques):
    """El evento cumple todas las selecciones (los bloques que no son filter_*): solo un filtro puede impedir la alerta."""
    selecciones = [ok for nombre, ok in bloques.items() if not nombre.startswith("filter")]
    return bool(selecciones) and all(selecciones)


def filtros_que_excluyen(bloques):
    return [nombre for nombre, ok in bloques.items() if nombre.startswith("filter") and ok]


def evaluar_evento(regla, evento):
    """True/False si la regla alerta; None si el evento no es del tipo que la regla vigila."""
    categoria = (regla.get("logsource") or {}).get("category")
    if categoria and evento.get("category") != categoria:
        return None
    return Condicion(regla["detection"]["condition"], bloques_de(regla, evento)).evaluar()


def reglas_que_alertan(reglas, evento):
    """Posiciones (desde 0) de las reglas que alertan sobre el evento."""
    return [i for i, regla in enumerate(como_lista(reglas)) if evaluar_evento(regla, evento) is True]


def evaluar_conjunto(reglas, evento):
    """True si alguna regla alerta; False si alguna lo evalúa y ninguna alerta; None si ninguna lo vigila."""
    resultados = [r for r in (evaluar_evento(regla, evento) for regla in como_lista(reglas)) if r is not None]
    return any(resultados) if resultados else None


def sin_etiqueta(evento):
    """Copia del evento sin ground_truth: la regla nunca debe ver la respuesta."""
    return {k: v for k, v in evento.items() if k != "ground_truth"}


# ---------------------------------------------------------------------------
# 4. Puntuar y mostrar resultados
# ---------------------------------------------------------------------------
OCULTOS = {"Cc", "Cf", "Zl", "Zp", "Cs"}  # control, formato (invisibles y de dirección), separadores de línea, suplentes
ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def visible(texto, saltos=False):
    """Texto de la telemetría listo para mostrar: lo que no se ve, o mueve la pantalla, sale escrito.

    Un comando con saltos de línea puede inventar líneas en un informe; uno con ESC puede borrar o repintar la
    terminal del analista; uno con U+202E invierte el sentido de lectura. Esos caracteres se muestran como
    \\n, \\x1b o \\u202e. Con saltos=True se conserva el salto de línea (para texto de varias líneas).
    """
    salida = []
    for c in str(texto):
        if c == "\n" and saltos:
            salida.append(c)
        elif unicodedata.category(c) in OCULTOS:
            n = ord(c)
            salida.append(ESCAPES.get(c) or (f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}"))
        else:
            salida.append(c)
    return "".join(salida)


def salida_segura():
    """Un carácter que la consola no puede mostrar (por ejemplo 中 en cp1252) sale como \\u4e2d en vez de abortar."""
    for flujo in (sys.stdout, sys.stderr):
        if hasattr(flujo, "reconfigure"):
            flujo.reconfigure(errors="backslashreplace")


def cargar_eventos(ruta):
    with open(ruta, encoding="utf-8-sig") as f:
        return json.load(f)


def hora(evento):
    return datetime.fromisoformat(evento["UtcTime"].replace("Z", "+00:00"))


def puntuar(reglas, eventos, etiqueta_esperada):
    """[(evento, alerta, veredicto)]. `reglas` es una regla o una lista: el evento alerta si alguna alerta."""
    filas = []
    for e in eventos:
        real = (e.get("ground_truth") or {}).get("label")
        if real != etiqueta_esperada:
            raise ValueError(
                f"{e.get('EventRecordID')}: etiqueta '{real}' en un archivo de eventos '{etiqueta_esperada}'"
            )
        alerta = evaluar_conjunto(reglas, sin_etiqueta(e))
        if alerta is None:
            veredicto = "fuera de alcance"
        elif real == "malicious":
            veredicto = "TP" if alerta else "FN"
        else:
            veredicto = "FP" if alerta else "TN"
        filas.append((e, alerta, veredicto))
    return filas


def resumen(e):
    if e.get("CommandLine"):
        return e["CommandLine"]
    if e.get("TargetFilename"):
        return "archivo " + e["TargetFilename"]
    if e.get("DestinationIp"):
        return f"conexión a {e['DestinationIp']}:{e.get('DestinationPort')}"
    if e.get("cs-uri-stem"):
        return f"{e.get('cs-method', '')} {e['cs-uri-stem']}".strip()
    return ""


def linea(e, alerta, veredicto, quienes=""):
    estado = {True: "ALERTA", False: "sin alerta", None: "no evaluado"}[alerta]
    texto = visible(resumen(e))
    if len(texto) > 48:
        texto = texto[:45] + "..."
    print(f"  {visible(e['EventRecordID']):<8} {hora(e):%H:%M:%S}  {estado:<12} {veredicto:<16} {quienes:<9} {texto}")


def porcentaje(parte, total):
    return "n/a" if total == 0 else f"{100 * parte / total:.0f}%"


def codigos(indices):
    """Posiciones de reglas como R1, R2...: así cada línea muestra qué regla alertó sin ensancharse."""
    return ",".join(f"R{i + 1}" for i in indices) or "-"


def balance_de_regla(regla, etiquetados):
    """(alertas sobre ataque, alertas sobre benignos, eventos que cumplían la selección y un filtro descartó)."""
    categoria = (regla.get("logsource") or {}).get("category")
    sobre_ataque = sobre_benigno = excluidos = 0
    for evento, etiqueta in etiquetados:
        limpio = sin_etiqueta(evento)
        if categoria and limpio.get("category") != categoria:
            continue
        bloques = bloques_de(regla, limpio)
        if Condicion(regla["detection"]["condition"], bloques).evaluar():
            if etiqueta == "malicious":
                sobre_ataque += 1
            else:
                sobre_benigno += 1
        elif es_candidato(bloques) and filtros_que_excluyen(bloques):
            excluidos += 1
    return sobre_ataque, sobre_benigno, excluidos


def main():
    p = argparse.ArgumentParser(description="Valida las reglas Sigma contra la telemetría.")
    p.add_argument("--rule", action="append", metavar="RUTA",
                   help="archivo o carpeta de reglas; se puede repetir (por defecto, todas las de detections/rules)")
    p.add_argument("--attack", default=RAIZ / "telemetry" / "attack_simulation.json")
    p.add_argument("--benign", default=RAIZ / "telemetry" / "benign_baseline.json")
    p.add_argument("-v", "--verbose", action="store_true", help="lista también los eventos benignos")
    args = p.parse_args()

    cargadas = cargar_reglas(args.rule)
    reglas = [regla for _, regla in cargadas]
    eventos_ataque, eventos_benignos = cargar_eventos(args.attack), cargar_eventos(args.benign)
    ataque = puntuar(reglas, eventos_ataque, "malicious")
    benigno = puntuar(reglas, eventos_benignos, "benign")

    categorias = ", ".join(sorted({(r.get("logsource") or {}).get("category") for r in reglas} - {None})) or "cualquiera"
    print(f"Reglas cargadas: {len(reglas)}")
    for i, (nombre, regla) in enumerate(cargadas, 1):
        categoria = (regla.get("logsource") or {}).get("category", "cualquiera")
        tecnicas = ", ".join(tecnicas_de_regla(regla)) or "-"
        print(f"  R{i:<3}{visible(nombre):<28} {visible(regla.get('level', '?')):<8} {visible(categoria):<17}{visible(tecnicas)}")
    print(f"Evalúan eventos con category = {visible(categorias)}\n")

    print("ATAQUE")
    for e, alerta, veredicto in ataque:
        linea(e, alerta, veredicto, codigos(reglas_que_alertan(reglas, sin_etiqueta(e))))

    print("\nBENIGNOS")
    mostrados = [f for f in benigno if args.verbose or f[2] == "FP"]
    for e, alerta, veredicto in mostrados:
        linea(e, alerta, veredicto, codigos(reglas_que_alertan(reglas, sin_etiqueta(e))))
    if not mostrados:
        print(f"  (ninguna alerta; usa -v para ver los {len(benigno)} eventos)")

    cuenta = Counter(v for _, _, v in ataque + benigno)
    tp, fn, fp, tn = (cuenta[k] for k in ("TP", "FN", "FP", "TN"))
    fuera_a = sum(1 for _, _, v in ataque if v == "fuera de alcance")
    fuera_b = sum(1 for _, _, v in benigno if v == "fuera de alcance")

    print(f"\nRESULTADOS (solo eventos con category = {categorias})")
    print(f"  TP {tp}   FN {fn}   FP {fp}   TN {tn}")
    print(f"  Precisión {porcentaje(tp, tp + fp)}   Recall {porcentaje(tp, tp + fn)}")
    print(f"  Fuera de alcance de las reglas: {fuera_a} de ataque y {fuera_b} benignos")
    print(f"  Cobertura de la cadena: {tp} de {len(ataque)} eventos de ataque con alerta")

    etiquetados = [(e, "malicious") for e, _, _ in ataque] + [(e, "benign") for e, _, _ in benigno]
    print("\nPOR REGLA")
    for i, (nombre, regla) in enumerate(cargadas, 1):
        acierto, falsa, excluidos = balance_de_regla(regla, etiquetados)
        print(f"  R{i:<3}{visible(nombre):<28} alertas {acierto + falsa} (sobre ataque {acierto}, sobre benignos {falsa})   "
              f"excluidos por filtro {excluidos}")

    verdaderos = [e for e, _, v in ataque if v == "TP"]
    if verdaderos:
        primera = min(verdaderos, key=hora)
        despues = sorted(
            (e for e, _, v in ataque if hora(e) > hora(primera) and v != "TP"), key=hora
        )
        print(f"\nPrimera alerta: {visible(primera['EventRecordID'])} a las {hora(primera):%H:%M:%S}")
        if despues:
            print("Actividad posterior del atacante que ninguna regla alerta:")
            for e in despues:
                minutos, segundos = divmod(round((hora(e) - hora(primera)).total_seconds()), 60)
                print(f"  {visible(e['EventRecordID'])}  +{minutos}:{segundos:02d}  {visible(resumen(e))}")

    ok = fp == 0 and tp > 0
    if ok:
        motivo = "detecta el ataque sin falsos positivos"
    elif fp > 0:
        motivo = f"{fp} falso(s) positivo(s): revisa los bloques filter_* de las reglas"
    else:
        motivo = "las reglas no detectan ningún evento de ataque"
    print(f"\nVEREDICTO: {'OK' if ok else 'FALLA'} - {motivo}")
    return 0 if ok else 1


if __name__ == "__main__":
    salida_segura()
    try:
        sys.exit(main())
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"Error: {visible(error)}", file=sys.stderr)
        sys.exit(2)
