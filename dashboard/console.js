"use strict";
/* Consola SOC (Fases 6 y 8).
   Los datos llegan como JSON inerte desde build_console.py. El DOM se construye solo con
   createElement/createElementNS y textContent: no hay innerHTML, eval ni red, así que un comando
   malicioso dentro de la telemetría se muestra como texto y nunca se ejecuta. */
(() => {
  const SVGNS = "http://www.w3.org/2000/svg";
  const app = document.getElementById("app");
  let D;
  try {
    D = JSON.parse(document.getElementById("soc-data").textContent);
  } catch (err) {
    app.textContent = "No se pudieron leer los datos de la consola. Vuelve a generarla con build_console.py.";
    return;
  }

  /* ===================== 1. constructor de DOM ===================== */
  function setAttrs(node, attrs) {
    if (!attrs) return;
    for (const key of Object.keys(attrs)) {
      const val = attrs[key];
      if (val === null || val === undefined || val === false) continue;
      if (key === "class") node.setAttribute("class", val);
      else if (key === "style" && typeof val === "object") {
        for (const prop of Object.keys(val)) {
          if (prop.startsWith("--")) node.style.setProperty(prop, val[prop]);
          else node.style[prop] = val[prop];
        }
      } else if (key.startsWith("on") && typeof val === "function") node.addEventListener(key.slice(2), val);
      else node.setAttribute(key, val === true ? "" : String(val));
    }
  }
  function addKids(node, kids) {
    for (const kid of kids) {
      if (kid === null || kid === undefined || kid === false) continue;
      if (Array.isArray(kid)) addKids(node, kid);
      else if (kid instanceof Node) node.appendChild(kid);
      else node.appendChild(document.createTextNode(String(kid)));
    }
  }
  const h = (tag, attrs, ...kids) => { const n = document.createElement(tag); setAttrs(n, attrs); addKids(n, kids); return n; };
  const sv = (tag, attrs, ...kids) => { const n = document.createElementNS(SVGNS, tag); setAttrs(n, attrs); addKids(n, kids); return n; };

  const IC = {
    check: [["path", { d: "M5 12.5l4.5 4.5L19 7.5" }]],
    x: [["path", { d: "M6 6l12 12M18 6L6 18" }]],
    minus: [["path", { d: "M6.5 12h11" }]],
    alert: [["path", { d: "M12 4.5l9 15.5H3z" }], ["path", { d: "M12 10.2v4.2M12 17.3v.1" }]],
    info: [["circle", { cx: 12, cy: 12, r: 9 }], ["path", { d: "M12 11v5.2M12 7.9v.1" }]],
    oos: [["circle", { cx: 12, cy: 12, r: 8, "stroke-dasharray": "3.2 3.2" }]],
    shield: [["path", { d: "M12 3l7.5 3v5.4c0 4.7-3.2 8.1-7.5 9.6-4.3-1.5-7.5-4.9-7.5-9.6V6z" }]],
    pulse: [["path", { d: "M12 3l7.5 3v5.4c0 4.7-3.2 8.1-7.5 9.6-4.3-1.5-7.5-4.9-7.5-9.6V6z" }], ["path", { d: "M7.8 12.2h2.1l1.4-3 2 6 1.4-3h1.5" }]],
    clock: [["circle", { cx: 12, cy: 12, r: 9 }], ["path", { d: "M12 7v5l3.2 2" }]],
    gauge: [["path", { d: "M4.5 17a8 8 0 1115 0" }], ["path", { d: "M12 16.5l3.6-5" }]],
    list: [["path", { d: "M9 7h11M9 12h11M9 17h11M4.5 7h.1M4.5 12h.1M4.5 17h.1" }]],
    timeline: [["path", { d: "M3.5 6.5h9M8 12h12.5M5.5 17.5h8" }]],
    grid: [["path", { d: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z" }]],
    code: [["path", { d: "M8.5 8l-4 4 4 4M15.5 8l4 4-4 4M13.5 6l-3 12" }]],
    target: [["circle", { cx: 12, cy: 12, r: 8.5 }], ["circle", { cx: 12, cy: 12, r: 4.5 }], ["path", { d: "M12 12v.1" }]],
    file: [["path", { d: "M7 3.5h7l4 4V20.5H7z" }], ["path", { d: "M14 3.5v4h4M10 12.5h5M10 16h5" }]],
    play: [["path", { d: "M8 5.5l10.5 6.5L8 18.5z" }]],
    pause: [["path", { d: "M8.5 5.5v13M15.5 5.5v13" }]],
    reset: [["path", { d: "M4.5 12a7.5 7.5 0 1 0 2.3-5.4" }], ["path", { d: "M4.5 4.5v4.3h4.3" }]],
    close: [["path", { d: "M6 6l12 12M18 6L6 18" }]],
    copy: [["path", { d: "M9 9h10.5v11H9z" }], ["path", { d: "M15 9V4H4.5v11H9" }]],
    search: [["circle", { cx: 11, cy: 11, r: 6.5 }], ["path", { d: "M16 16l4.5 4.5" }]],
    chevron: [["path", { d: "M9.5 6l6 6-6 6" }]],
    up: [["path", { d: "M6 14.5l6-6 6 6" }]],
    down: [["path", { d: "M6 9.5l6 6 6-6" }]],
    arrow: [["path", { d: "M4 12h15M13.5 6.5L19 12l-5.5 5.5" }]],
    globe: [["circle", { cx: 12, cy: 12, r: 8.5 }], ["path", { d: "M3.5 12h17M12 3.5c3 2.6 3 14.4 0 17M12 3.5c-3 2.6-3 14.4 0 17" }]],
    terminal: [["path", { d: "M4 5.5h16v13H4z" }], ["path", { d: "M7.5 10l3 2.2-3 2.2M13 14.5h4" }]],
    network: [["circle", { cx: 12, cy: 6, r: 2.2 }], ["circle", { cx: 6, cy: 18, r: 2.2 }], ["circle", { cx: 18, cy: 18, r: 2.2 }], ["path", { d: "M12 8.2v3.3M12 11.5l-5 4.6M12 11.5l5 4.6" }]],
    key: [["circle", { cx: 8, cy: 12, r: 3.6 }], ["path", { d: "M11.6 12H21M17.5 12v3M20.5 12v2.2" }]],
  };
  function icon(name, size, cls) {
    const px = size || 16;
    return sv("svg", { viewBox: "0 0 24 24", width: px, height: px, fill: "none", stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", focusable: "false", class: cls },
      (IC[name] || []).map((p) => sv(p[0], p[1])));
  }

  /* ===================== 2. formato y estado ===================== */
  const bool = (v) => (v ? "true" : "false");
  const clock = (utc) => String(utc || "").slice(11, 19);
  const mmss = (s) => { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); };
  function dur(s) {
    s = Math.max(0, Math.round(s));
    const hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
    return hh ? hh + " h " + mm + " min" : mm ? mm + " min " + ss + " s" : ss + " s";
  }
  const plural = (n, uno, varios) => n + " " + (n === 1 ? uno : varios);
  const clip = (t, n) => { t = String(t); return t.length > n ? t.slice(0, n - 1) + "…" : t; };
  const cap = (t) => String(t).charAt(0) + String(t).slice(1).toLowerCase();
  /* en una ruta lo que más informa es el final (el nombre del archivo), así que el recorte se hace por el principio */
  const clipRuta = (t, n) => { t = String(t); return t.length > n && t.charAt(0) === "/" ? "…" + t.slice(t.length - n + 1) : clip(t, n); };

  const state = {
    view: "resumen", scen: "incidente", defang: true, sel: null,
    cur: null, playing: false, speed: 16,
    q: "", qIoc: "", fEvt: "todos", fIoc: "todos", tax: "matriz", caso: 0, open: {}, rule: null,
  };
  const scen = () => D.escenarios[state.scen];
  const evById = (id) => scen().eventos.find((e) => e.id === id);
  const tecNombre = (id) => { const t = D.attack.tecnicas.find((x) => x.id === id); return t ? t.nombre : ""; };
  const incId = (D.escenarios.incidente.titulo.match(/^INC-\d+/) || ["Incidente"])[0];
  const ruleByKey = (k) => D.reglas.find((r) => r.clave === k) || D.reglas[0];
  const archivoDe = (rol) => D.meta.archivos.find((a) => a.rol === rol);
  const NIVELES = ["informational", "low", "medium", "high", "critical"];
  /* severidad de una alerta: la más alta entre las reglas que la producen */
  const nivelDe = (ev) => ev.alertas_de.map((k) => ruleByKey(k).nivel).sort((a, b) => NIVELES.indexOf(b) - NIVELES.indexOf(a))[0];
  const categoriasTxt = () => D.metricas.categorias.join(" y ");

  /* defang: con el interruptor activo se muestran IP, dominios y URL inofensivos (hxxp, [.]);
     apagado, se muestran tal cual. Todo texto que viene de la telemetría pasa por df(). */
  function df(t) {
    let out = String(t === null || t === undefined ? "" : t);
    for (const par of D.defang) out = state.defang ? out.split(par[0]).join(par[1]) : out.split(par[1]).join(par[0]);
    return out;
  }
  /* Markdown mínimo (negrita y código) sin tocar innerHTML. */
  function inline(text) {
    return df(text).replace(/\[([^\]]+)\]\([^)]*\)/g, "$1").split(/(\*\*[^*]+\*\*|`[^`]+`)/g).filter((p) => p !== "").map((p) => {
      if (p.length > 4 && p.startsWith("**") && p.endsWith("**")) return h("strong", null, p.slice(2, -2));
      if (p.length > 2 && p.startsWith("`") && p.endsWith("`")) return h("code", null, p.slice(1, -1));
      return p;
    });
  }

  const OUT = {
    TP: { label: "Alerta correcta", tone: "good", icon: "check" },
    FN: { label: "No detectado", tone: "warn", icon: "x" },
    FP: { label: "Falso positivo", tone: "warn", icon: "alert" },
    TN: { label: "Benigno sin alerta", tone: "", icon: "minus" },
    OOS: { label: "Fuera de alcance", tone: "dash", icon: "oos" },
    EXC: { label: "Excluido por filtro", tone: "accent", icon: "shield" },
  };
  const outKey = (ev) => (ev.resultado === "TN" && ev.excluido_por.length ? "EXC" : ev.resultado);
  /* Colores de la marca: rojo solo para incidentes, ámbar para lo expuesto y las advertencias, plata para lo neutro. */
  const SEV = { critical: ["Crítica", "critical", "var(--critical)"], high: ["Alta", "warn", "var(--warn)"], medium: ["Media", "accent", "var(--ink-2)"], low: ["Baja", "", "var(--ink-3)"], informational: ["Info", "", "var(--ink-3)"] };
  const PRIO = { "crítica": ["Crítica", "critical"], alta: ["Alta", "warn"], media: ["Media", "accent"], baja: ["Baja", ""] };
  const VTONE = { "VERDADERO POSITIVO": ["critical", "alert"], "VERDADERO POSITIVO PROBABLE": ["warn", "alert"], INDETERMINADO: ["warn", "info"], "ACTIVIDAD SOSPECHOSA SIN ALERTA": ["warn", "alert"], "BENIGNO PROBABLE": ["good", "check"] };
  const IV = { malicious: ["Malicioso", "critical", "alert"], suspicious: ["Sospechoso", "warn", "alert"], benign: ["Benigno", "good", "check"], revisar: ["Revisar", "warn", "info"], interna: ["Interna", "dash", "minus"], desconocido: ["Desconocido", "dash", "minus"], "-": ["—", "dash", "minus"] };
  const TIPO = { ip: "IP", dominio: "Dominio", url: "URL", sha256: "SHA-256", ruta: "Ruta" };
  const LANES = { web: ["Entrada web", "globe"], proc: ["Procesos de servicio y usuario", "terminal"], red: ["Red", "network"], root: ["Root y sistema", "key"] };

  function pill(tone, text, ic, extra) {
    return h("span", { class: "pill" + (tone ? " pill--" + tone : "") + (extra ? " " + extra : "") }, ic ? icon(ic, 13) : null, text);
  }
  const outPill = (k, big) => pill(OUT[k].tone, OUT[k].label, OUT[k].icon, big ? "pill--lg" : "");
  const sevPill = (lvl) => { const s = SEV[lvl] || ["—", "", ""]; return pill(s[1], s[0], "alert", "pill--mono"); };
  const verdictPill = (v, big) => { const t = VTONE[v] || ["", "info"]; return pill(t[0], cap(v), t[1], big ? "pill--lg" : ""); };
  const iocPill = (v) => { const t = IV[v] || IV["-"]; return pill(t[1], t[0], t[2]); };

  /* ===================== 3. piezas comunes ===================== */
  function card(opts, ...body) {
    return h("section", { class: "card" + (opts.cls ? " " + opts.cls : "") },
      opts.title || opts.actions ? h("div", { class: "card__h" },
        h("div", { style: { minWidth: "0" } }, opts.title && h("h2", { class: "card__t" }, opts.title), opts.sub && h("p", { class: "card__s" }, opts.sub)),
        opts.actions || null) : null,
      h("div", { class: "card__b" + (opts.flush ? " card__b--flush" : "") }, body),
      opts.footer ? h("div", { class: "card__f" }, opts.footer) : null);
  }
  const pageHead = (title, sub, actions) => h("div", { class: "page__h" },
    h("div", { style: { minWidth: "0" } }, h("h1", { class: "page__t" }, title), sub && h("p", { class: "page__s" }, sub)),
    actions ? h("div", { class: "page__a" }, actions) : null);
  const kpi = (tone, label, value, sub, ic, text) => h("div", { class: "kpi" + (tone ? " kpi--" + tone : "") },
    h("div", { class: "kpi__l" }, ic ? icon(ic, 14) : null, h("span", { class: "kpi__t", title: label }, label)),
    h("div", { class: "kpi__v" + (text ? " kpi__v--text" : "") }, value),
    h("div", { class: "kpi__s" }, sub));
  const kpiDuo = (tone, label, a, b, sub, ic) => h("div", { class: "kpi" + (tone ? " kpi--" + tone : "") },
    h("div", { class: "kpi__l" }, ic ? icon(ic, 14) : null, h("span", { class: "kpi__t", title: label }, label)),
    h("div", { class: "kpi__duo" }, [a, b].map((x) => h("div", null, h("div", { class: "kpi__v" }, x[0]), h("div", { class: "kpi__cap" }, x[1])))),
    h("div", { class: "kpi__s" }, sub));
  const dsec = (title, ...kids) => h("section", { class: "dsec" }, h("h3", { class: "dsec__t" }, title), kids);
  const evChip = (id) => h("button", { class: "chip", title: "Abrir " + id, onclick: () => openEvent(id) }, id);
  const copyBtn = (getText, label) => h("button", { class: "iconbtn", title: label || "Copiar", "aria-label": label || "Copiar", onclick: (e) => { e.stopPropagation(); copyText(getText()); } }, icon("copy", 15));
  function kvList(pairs) {
    return h("dl", { class: "kv", style: { marginTop: "10px" } },
      pairs.filter((p) => p[1] !== null && p[1] !== undefined && p[1] !== "").map((p) => [h("dt", null, p[0]), h("dd", { class: "mono" }, df(p[1]))]));
  }
  function emptyState(ic, title, text) {
    return h("div", { class: "empty" }, icon(ic, 30), h("div", { class: "empty__t" }, title), h("p", null, text));
  }
  function filterChips(options, current, onPick, label) {
    return h("div", { class: "tabs", role: "group", "aria-label": label }, options.map((o) =>
      h("button", { class: "btn", "aria-pressed": bool(current === o[0]), onclick: () => onPick(o[0]) }, o[1], o[2] !== undefined ? h("span", { class: "seg__n" }, String(o[2])) : null)));
  }
  function laneIcon(ev) { const l = LANES[ev.carril] || LANES.proc; return h("span", { class: "tl__lane", title: l[0] }, icon(l[1], 14), h("span", { class: "sr" }, l[0])); }

  /* la regla que más se acercó a alertar un evento: la que cumple más bloques de selección y, a igualdad, más campos */
  function puntajeDe(x) {
    let p = 0;
    for (const n of Object.keys(x.bloques)) {
      if (n.startsWith("filter")) continue;
      const b = x.bloques[n];
      p += b.ok ? 1000 : b.campos.filter((c) => c.ok).length;
    }
    return p;
  }
  function cercana(ev) {
    let mejor = null, puntos = -1;
    for (const x of ev.evals) {
      const p = puntajeDe(x);
      if (p > puntos) { puntos = p; mejor = x; }
    }
    return mejor;
  }
  /* razón por la que un evento alertó o no (todo sale de la evaluación guardada por el builder) */
  function razon(ev) {
    if (ev.alerta === null) return "Ninguna regla vigila eventos " + ev.raw.category + " (las reglas evalúan " + categoriasTxt() + "), así que no se evalúa.";
    if (ev.alerta === true) return (ev.alertas_de.length > 1 ? "Alertan " + ev.alertas_de.join(" y ") : "Alerta " + ev.alertas_de[0]) + ": cumple la selección y ningún filtro lo excluye.";
    if (ev.excluido_por.length) return "Cumplía la selección, pero lo excluye " + ev.excluido_por.join(", ") + ".";
    const x = cercana(ev), cerca = puntajeDe(x) > 0;
    let fallo = "";
    for (const n of Object.keys(x.bloques)) {
      const b = x.bloques[n];
      if (n.startsWith("filter") || b.ok) continue;
      const c = b.campos.find((f) => !f.ok);
      fallo = c ? c.campo + (c.valor === null ? " no existe en el evento" : " = " + clipRuta(df(c.valor), 34)) : n;
      break;
    }
    return (ev.evals.length > 1 ? "Ninguna de las " + ev.evals.length + " reglas lo selecciona. " + (cerca ? "Más cercana: " : "Por ejemplo, ") + x.regla : "La regla " + x.regla + " no lo selecciona") + " (" + fallo + ").";
  }

  /* ===================== 4. carcasa, rutas y estado global ===================== */
  const el = {};
  const VIEWS = [
    { id: "resumen", label: "Resumen", icon: "gauge", fn: viewResumen },
    { id: "alertas", label: "Alertas", icon: "list", fn: viewAlertas },
    { id: "linea-tiempo", label: "Línea de tiempo", icon: "timeline", fn: viewTimeline },
    { id: "attack", label: "ATT&CK", icon: "grid", fn: viewAttack },
    { id: "deteccion", label: "Detección", icon: "code", fn: viewDeteccion },
    { id: "indicadores", label: "Indicadores", icon: "target", fn: viewIndicadores },
    { id: "caso", label: "Caso", icon: "file", fn: viewCaso },
  ];
  let cleanup = null;
  let lastView = null;

  function buildShell() {
    el.sw = h("button", { class: "switch", "data-fk": "sw", "aria-pressed": "true", title: "Muestra IP, dominios y URL con los puntos entre corchetes (tecla D)", onclick: toggleDefang }, h("span", { class: "switch__t" }), "Defang IOC");
    el.seg = h("div", { class: "seg", role: "group", "aria-label": "Escenario" });
    [["incidente", "Incidente " + incId], ["baseline", "Baseline benigno"]].forEach((s) => {
      el.seg.appendChild(h("button", { class: "seg__b", "data-scen": s[0], "data-fk": "sc-" + s[0], "aria-pressed": bool(s[0] === state.scen), onclick: () => setScen(s[0]) },
        s[1], h("span", { class: "seg__n" }, plural(D.escenarios[s[0]].alertas.length, "alerta", "alertas"))));
    });
    el.top = h("header", { class: "top" },
      h("div", { class: "brand" },
        h("span", { class: "brand__mark", role: "img", "aria-label": "Logo de SaintSec" }),
        h("div", { style: { minWidth: "0" } }, h("div", { class: "brand__name" }, "SaintSec"), h("div", { class: "brand__sub" }, D.meta.titulo))),
      h("span", { class: "env", title: "Todos los eventos son simulados; no hay datos reales" }, h("span", null, "Laboratorio", h("span", { class: "env__x" }, " · datos sintéticos"))),
      h("div", { class: "top__sp" }), el.seg, el.sw,
      h("button", { class: "iconbtn", "data-fk": "about", title: "Acerca de esta consola (?)", "aria-label": "Acerca de esta consola", onclick: openAbout }, icon("info", 18)));
    el.rail = h("nav", { class: "rail", "aria-label": "Vistas de la consola" }, h("div", { class: "rail__g" }, "Operaciones"));
    VIEWS.forEach((v, i) => {
      const tail = v.id === "alertas" ? (el.badge = h("span", { class: "rail__badge" }, "0")) : h("span", { class: "rail__k" }, String(i + 1));
      el.rail.appendChild(h("button", { class: "rail__b", "data-view": v.id, "data-fk": "v-" + v.id, onclick: () => go(v.id) }, icon(v.icon, 18), h("span", { class: "rail__l" }, v.label), tail));
    });
    el.rail.appendChild(h("div", { class: "rail__foot" }, h("b", null, "Laboratorio. "), "Datos sintéticos. Esta consola no ejecuta ninguna acción: solo muestra resultados."));
    el.main = h("main", { class: "main", id: "main", tabindex: "-1" });
    el.status = h("footer", { class: "status" });
    el.drawer = h("aside", { class: "drawer", role: "dialog", "aria-label": "Detalle del evento", "aria-hidden": "true" });
    el.modal = h("div", { class: "modal", hidden: true, onclick: (e) => { if (e.target === el.modal) closeAbout(); } });
    el.toast = h("div", { class: "toast", role: "status", "aria-live": "polite" });
    el.tip = h("div", { class: "tip", hidden: true, role: "tooltip" });
    app.replaceChildren(el.top, el.rail, el.main, el.status, el.drawer, el.modal, el.toast, el.tip);
  }

  function syncChrome() {
    const S = scen();
    el.sw.setAttribute("aria-pressed", bool(state.defang));
    for (const b of el.seg.children) b.setAttribute("aria-pressed", bool(b.getAttribute("data-scen") === state.scen));
    for (const b of el.rail.querySelectorAll(".rail__b")) {
      if (b.getAttribute("data-view") === state.view) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
    }
    el.badge.textContent = String(S.alertas.length);
    el.badge.hidden = S.alertas.length === 0;
    el.status.replaceChildren(
      h("span", { class: "status__i" }, h("i"), "Datos generados por el pipeline"),
      h("span", { class: "status__i" }, S.host),
      h("span", { class: "status__i" }, plural(S.eventos.length, "evento", "eventos")),
      h("span", { class: "status__i" }, clock(S.inicio) + "–" + clock(S.fin) + " UTC"),
      h("span", { class: "status__sp" }),
      h("span", { class: "status__i status__hint" }, "1–7 vistas · ↑↓ eventos · D defang · ? ayuda"));
  }

  function render() {
    if (cleanup) { cleanup(); cleanup = null; }
    const view = VIEWS.find((v) => v.id === state.view) || VIEWS[0];
    const prevTop = el.main.scrollTop;
    el.main.replaceChildren(h("div", { class: "page" }, view.fn()));
    el.main.scrollTop = lastView === view.id ? prevTop : 0;
    lastView = view.id;
    syncChrome();
    markSelected();
  }
  function go(id) {
    if (!VIEWS.some((v) => v.id === id)) id = "resumen";
    if (state.view !== id) { state.view = id; stopPlay(); }
    try { if (location.hash !== "#" + id) location.hash = id; } catch (err) { /* sin hash la vista igual cambia */ }
    render();
  }
  function setScen(k) {
    if (state.scen === k) return;
    state.scen = k; state.sel = null; state.cur = null; state.q = ""; state.qIoc = ""; state.fEvt = "todos"; state.fIoc = "todos"; state.caso = 0;
    stopPlay();
    el.drawer.classList.remove("on"); el.drawer.setAttribute("aria-hidden", "true");
    render();
  }
  function toggleDefang() {
    state.defang = !state.defang;
    render();
    if (state.sel) renderDrawer();
    toast(state.defang ? "Defang activado: IP, dominios y URL inofensivos" : "Defang desactivado: se muestran IP y URL reales del laboratorio");
  }
  function markSelected() {
    for (const n of el.main.querySelectorAll("[data-ev]")) n.classList.toggle("is-sel", n.getAttribute("data-ev") === state.sel);
  }

  /* ===================== 5. aviso, tooltip, copiar ===================== */
  let toastTimer = 0;
  function toast(msg) {
    el.toast.textContent = msg;
    el.toast.classList.add("on");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.remove("on"), 1800);
  }
  function copyText(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => toast("Copiado al portapapeles"), () => toast("No se pudo copiar"));
        return;
      }
    } catch (err) { /* cae al aviso */ }
    toast("No se pudo copiar");
  }
  function showTip(evt, title, lines) {
    el.tip.replaceChildren(h("div", { class: "tip__t" }, title), lines.map((l) => h("div", null, l)));
    el.tip.hidden = false;
    moveTip(evt);
  }
  function moveTip(evt) {
    const r = el.tip.getBoundingClientRect();
    let x = evt.clientX + 14, y = evt.clientY + 16;
    if (x + r.width > window.innerWidth - 8) x = evt.clientX - r.width - 14;
    if (y + r.height > window.innerHeight - 8) y = evt.clientY - r.height - 14;
    el.tip.style.left = Math.max(8, x) + "px";
    el.tip.style.top = Math.max(8, y) + "px";
  }
  const hideTip = () => { el.tip.hidden = true; };
  function evTip(evt, ev) {
    showTip(evt, ev.id + " · " + clock(ev.utc) + " UTC", [OUT[outKey(ev)].label, h("code", null, clip(df(ev.resumen), 110))]);
  }

  /* ===================== 6. panel de detalle del evento ===================== */
  let drawerOpener = null;
  function openEvent(id) {
    if (!state.sel) drawerOpener = document.activeElement;
    state.sel = id;
    renderDrawer();
    markSelected();
  }
  function closeDrawer() {
    state.sel = null;
    el.drawer.classList.remove("on");
    el.drawer.setAttribute("aria-hidden", "true");
    markSelected();
    if (drawerOpener && document.contains(drawerOpener) && drawerOpener.focus) drawerOpener.focus();
    drawerOpener = null;
  }
  function navEvent(delta) {
    const list = scen().eventos;
    const i = list.findIndex((e) => e.id === state.sel);
    if (i < 0) return;
    const j = Math.min(list.length - 1, Math.max(0, i + delta));
    if (j === i) return;
    state.sel = list[j].id;
    renderDrawer();
    markSelected();
    const target = Array.from(el.main.querySelectorAll("[data-ev]")).find((n) => n.getAttribute("data-ev") === state.sel);
    if (target && target.scrollIntoView) target.scrollIntoView({ block: "nearest" });
  }
  function renderDrawer() {
    const ev = evById(state.sel);
    if (!ev) { el.drawer.classList.remove("on"); el.drawer.setAttribute("aria-hidden", "true"); return; }
    const wasOpen = el.drawer.classList.contains("on");
    const body = drawerBody(ev);
    el.drawer.replaceChildren(drawerHead(ev), body);
    el.drawer.classList.add("on");
    el.drawer.setAttribute("aria-hidden", "false");
    if (!wasOpen) { const c = el.drawer.querySelector("[data-fk=drawer-close]"); if (c) c.focus(); }
  }
  function drawerHead(ev) {
    return h("div", { class: "drawer__h" },
      h("div", { style: { minWidth: "0" } },
        h("div", { class: "drawer__t" }, ev.id, outPill(outKey(ev))),
        h("div", { class: "muted mono", style: { marginTop: "5px" } }, ev.utc + " · " + ev.raw.category)),
      h("div", { class: "page__a" },
        h("button", { class: "iconbtn", title: "Evento anterior (↑)", "aria-label": "Evento anterior", onclick: () => navEvent(-1) }, icon("up", 18)),
        h("button", { class: "iconbtn", title: "Evento siguiente (↓)", "aria-label": "Evento siguiente", onclick: () => navEvent(1) }, icon("down", 18)),
        h("button", { class: "iconbtn", "data-fk": "drawer-close", title: "Cerrar (Esc)", "aria-label": "Cerrar detalle", onclick: closeDrawer }, icon("close", 18))));
  }
  function drawerBody(ev) {
    const S = scen(), R = ev.raw, secs = [];
    const hasPid = R.ProcessId !== undefined && R.ProcessId !== null;
    secs.push(dsec("Qué pasó",
      h("div", { class: "codebox" }, df(ev.resumen)),
      kvList([
        ["Hora (UTC)", ev.utc], ["Host", R.Computer], ["Usuario", R.User], ["Proceso", R.Image], ["Padre", R.ParentImage],
        ["Directorio", R.CurrentDirectory], ["PID / PPID", hasPid ? R.ProcessId + " / " + (R.ParentProcessId === undefined ? "—" : R.ParentProcessId) : null],
        ["Destino", R.DestinationIp ? R.DestinationIp + ":" + (R.DestinationPort === undefined ? "?" : R.DestinationPort) : null],
        ["Origen web", R["c-ip"]], ["Petición", R["cs-uri-stem"] ? (R["cs-method"] || "") + " " + R["cs-uri-stem"] : null], ["Archivo", R.TargetFilename],
      ])));
    secs.push(dsec("Resultado de las reglas", ruleBlock(ev)));
    if (ev.padre || ev.hijos.length) {
      secs.push(dsec("Linaje de procesos", lineage(ev),
        h("p", { class: "muted", style: { margin: "9px 0 0", fontSize: "12px" } }, "Enlace por PID: heurística (ParentProcessId igual al ProcessId de un evento anterior, ventana de 10 min). Los PID se reutilizan.")));
    }
    secs.push(dsec("Etiqueta del laboratorio",
      h("p", { class: "muted", style: { margin: "0 0 8px", fontSize: "12px" } }, "Solo sirve para medir la regla. La regla, el validador y el triage nunca la leen."),
      labBlock(ev.lab)));
    if (ev.iocs.length) secs.push(dsec("Indicadores en este evento", ev.iocs.map((i) => iocCard(S.iocs[i]))));
    const json = df(JSON.stringify(R, null, 2));
    const pre = h("pre", { class: "codebox", hidden: true, style: { marginTop: "10px" } }, json);
    const lbl = h("span", null, "Mostrar JSON");
    const tg = h("button", { class: "btn", "aria-expanded": "false", onclick: () => {
      const abrir = pre.hidden;
      pre.hidden = !abrir;
      tg.setAttribute("aria-expanded", bool(abrir));
      lbl.textContent = abrir ? "Ocultar JSON" : "Mostrar JSON";
    } }, icon("code", 14), lbl);
    secs.push(dsec("Evento crudo (sin ground_truth)", h("div", { class: "page__a" }, tg,
      h("button", { class: "btn", onclick: () => copyText(json) }, icon("copy", 14), "Copiar")), pre));
    return h("div", { class: "drawer__b" }, secs);
  }
  /* una regla por sección: las que alertan o excluyen vienen abiertas y primero; el resto, plegado */
  function ruleBlock(ev) {
    if (ev.alerta === null) return [h("div", { class: "verdict" }, h("span", null, razon(ev)), outPill("OOS"))];
    const rango = (x) => (x.alerta ? 0 : x.excluido_por.length ? 1 : 2);
    const orden = ev.evals.slice().sort((a, b) => rango(a) - rango(b));
    return [h("p", { class: "ink2", style: { margin: "0 0 10px" } }, razon(ev)), orden.map((x) => ruleEval(x))];
  }
  function ruleEval(x) {
    const excluida = !x.alerta && x.excluido_por.length > 0;
    const abierto = x.alerta || excluida;
    const estado = x.alerta ? pill("warn", "ALERTA", "alert", "pill--mono") : excluida ? pill("accent", "Excluido por filtro", "shield") : pill("", "Sin alerta", "minus");
    const cuerpo = h("div", { class: "acc__b", hidden: !abierto }, ruleDetail(x));
    const cab = h("button", { class: "acc__h", "aria-expanded": bool(abierto), onclick: () => {
      const abrir = cuerpo.hidden;
      cuerpo.hidden = !abrir;
      cab.setAttribute("aria-expanded", bool(abrir));
    } }, icon("chevron", 15, "acc__i"), h("span", { class: "acc__t mono" }, x.regla), estado);
    return h("div", { class: "acc acc--box" }, cab, cuerpo);
  }
  function ruleDetail(x) {
    const out = [h("div", { class: "verdict" },
      h("div", { style: { minWidth: "0" } }, h("div", { class: "muted", style: { fontSize: "12px" } }, "Condición"), h("code", null, ruleByKey(x.regla).condicion)))];
    const nombres = Object.keys(x.bloques);
    for (const n of nombres.filter((k) => !k.startsWith("filter"))) out.push(clauseBox(n, x.bloques[n], false));
    const filtros = nombres.filter((k) => k.startsWith("filter"));
    if (!x.candidato) {
      if (filtros.length) out.push(h("p", { class: "muted", style: { fontSize: "12px" } }, "Los bloques filter_* no se evalúan: el evento ya quedó fuera de la selección."));
    } else {
      for (const n of filtros.filter((k) => x.bloques[k].ok)) out.push(clauseBox(n, x.bloques[n], true));
      const resto = filtros.filter((k) => !x.bloques[k].ok);
      if (resto.length) {
        const box = h("div", { hidden: true }, resto.map((n) => clauseBox(n, x.bloques[n], true)));
        const lbl = h("span", null, "Ver " + plural(resto.length, "filtro que no coincide", "filtros que no coinciden"));
        const tg = h("button", { class: "btn", "aria-expanded": "false", onclick: () => {
          const abrir = box.hidden;
          box.hidden = !abrir;
          tg.setAttribute("aria-expanded", bool(abrir));
          lbl.textContent = abrir ? "Ocultar filtros" : "Ver " + plural(resto.length, "filtro que no coincide", "filtros que no coinciden");
        } }, icon("shield", 14), lbl);
        out.push(h("div", { style: { margin: "4px 0 10px" } }, tg), box);
      }
    }
    return out;
  }
  function clauseBox(name, blk, esFiltro) {
    return h("div", { class: "clause" },
      h("div", { class: "clause__h" }, h("code", null, name),
        pill(blk.ok ? (esFiltro ? "accent" : "good") : "", blk.ok ? (esFiltro ? "Coincide: excluye" : "Coincide") : "No coincide", blk.ok ? "check" : "minus")),
      blk.campos.map((c) => h("div", { class: "cf" },
        h("div", { class: "cf__h" }, icon(c.ok ? "check" : "minus", 14, c.ok ? "is-ok" : "is-no"),
          h("code", null, c.campo + (c.mods.length ? "|" + c.mods.join("|") : ""))),
        h("div", { class: "cf__e" },
          c.esperado.slice(0, 8).map((v) => h("span", { class: "chip chip--ghost" + (c.acierto === v ? " chip--hit" : "") }, df(v))),
          c.esperado.length > 8 ? h("span", { class: "muted" }, "+" + (c.esperado.length - 8) + " más") : null),
        h("div", { class: "cf__v" }, h("span", { class: "muted" }, "Valor del evento: "),
          c.valor === null ? h("em", { class: "muted" }, "el campo no existe") : h("code", null, df(c.valor))))));
  }
  function lineage(ev) {
    const node = (id, me) => {
      const e = evById(id);
      if (!e) return null;
      const body = [h("div", { class: "lineage__r" }, h("span", { class: "mono" }, e.id), outPill(outKey(e)), e.raw.ProcessId !== undefined ? h("span", { class: "muted mono" }, "pid " + e.raw.ProcessId) : null),
        h("div", { class: "ell mono", style: { fontSize: "12px" } }, df(e.resumen))];
      return me ? h("div", { class: "lineage__n lineage__n--me" }, body) : h("button", { class: "lineage__n", style: { textAlign: "left", width: "100%" }, onclick: () => openEvent(id) }, body);
    };
    const arrow = () => h("div", { class: "lineage__a" }, icon("down", 14));
    const parts = [];
    if (ev.padre) parts.push(h("div", { class: "muted", style: { fontSize: "11.5px" } }, "Proceso padre"), node(ev.padre, false), arrow());
    parts.push(node(ev.id, true));
    if (ev.hijos.length) {
      parts.push(arrow(), h("div", { class: "muted", style: { fontSize: "11.5px" } }, "Procesos hijos (" + ev.hijos.length + ")"));
      ev.hijos.forEach((id) => parts.push(node(id, false)));
    }
    return h("div", { class: "lineage" }, parts);
  }
  function labBlock(lab) {
    const rows = [];
    const label = { label: "Etiqueta", step: "Paso", tactic: "Táctica", scenario: "Escenario", resembles: "Se parece a" };
    for (const k of Object.keys(lab)) {
      if (k === "techniques") continue;
      let v = lab[k];
      if (k === "label") v = v === "malicious" ? "malicioso" : v === "benign" ? "benigno" : v;
      rows.push([label[k] || k, String(v)]);
    }
    const out = [kvList(rows)];
    if (Array.isArray(lab.techniques) && lab.techniques.length) {
      out.push(h("div", { class: "chips", style: { marginTop: "10px" } }, lab.techniques.map((t) =>
        h("span", { class: "chip", title: tecNombre(t) }, t + (tecNombre(t) ? " · " + clip(tecNombre(t), 34) : "")))));
    }
    return out;
  }
  function iocCard(f) {
    return h("div", { class: "fx" },
      h("div", { class: "fx__h" }, h("span", { class: "chip chip--ghost" }, TIPO[f.tipo] || f.tipo), iocPill(f.veredicto)),
      h("div", { class: "fx__f", style: { display: "flex", justifyContent: "space-between", gap: "8px", alignItems: "flex-start" } },
        h("b", null, f.tipo === "sha256" || f.tipo === "ruta" ? f.valor : df(f.valor)),
        copyBtn(() => (f.tipo === "sha256" || f.tipo === "ruta" ? f.valor : df(f.valor)), "Copiar indicador")),
      f.detalle ? h("div", { class: "muted", style: { fontSize: "12px", marginTop: "4px" } }, df(f.detalle)) : null);
  }

  /* ===================== 7. ventana "Acerca de" ===================== */
  let modalOpener = null;
  function openAbout() {
    modalOpener = document.activeElement;
    const filas = D.meta.archivos.map((a) => h("tr", null,
      h("td", { class: "mono" }, a.ruta), h("td", { class: "mono" }, a.bytes.toLocaleString("es-CL") + " B"), h("td", { class: "mono" }, a.sha256.slice(0, 16) + "…")));
    const atajos = [["1–7", "cambiar de vista"], ["↑ ↓", "evento anterior o siguiente con el panel abierto"], ["D", "activar o desactivar el defang"], ["Esc", "cerrar el panel o esta ventana"], ["?", "abrir esta ayuda"]];
    el.modal.replaceChildren(h("div", { class: "modal__box", role: "dialog", "aria-modal": "true", "aria-label": "Acerca de esta consola" },
      h("div", { class: "modal__h" }, h("span", null, "Acerca de esta consola"),
        h("button", { class: "iconbtn", "data-fk": "about-close", "aria-label": "Cerrar", onclick: closeAbout }, icon("close", 18))),
      h("div", { class: "modal__b" },
        h("div", { class: "about__brand" }, h("span", { class: "about__logo", role: "img", "aria-label": "Logo de SaintSec" }),
          h("div", null, h("div", { class: "about__name" }, "SaintSec"), h("div", { class: "about__tag" }, "Ciberseguridad defensiva · Gran Concepción"))),
        h("p", null, "Vista visual del proyecto soc-detection-triage-pipeline. Muestra, con el aspecto de una consola de SOC, lo que producen los scripts del repositorio: " + plural(D.reglas.length, "regla Sigma evaluada", "reglas Sigma evaluadas") + " sobre telemetría sintética y el triage automático del incidente. No es un SIEM: no recibe datos en vivo ni ejecuta acciones."),
        h("h4", null, "De dónde salen las cifras"),
        h("p", null, "Alertas, métricas, indicadores y veredictos los calculan detections/validate_detection.py y automation/triage_enricher.py al ejecutar ", h("code", null, D.meta.comando), ". Ninguna cifra está escrita a mano en la página; si cambias la regla o la telemetría, vuelve a ejecutar ese comando."),
        h("div", { class: "tblw", style: { border: "1px solid var(--line)", borderRadius: "8px" } },
          h("table", { class: "tbl tbl--auto" }, h("thead", null, h("tr", null, h("th", null, "Archivo de entrada"), h("th", null, "Tamaño"), h("th", null, "SHA-256"))), h("tbody", null, filas))),
        h("p", { class: "muted", style: { fontSize: "12px", margin: "8px 0 0" } }, "Huellas calculadas con saltos de línea LF, para que coincidan en Windows y en Linux."),
        h("h4", null, "Qué es el ground truth"),
        h("p", null, "Las etiquetas del laboratorio (ground_truth) solo sirven para medir aciertos y errores. La regla, el validador y el triage nunca las leen, y por eso el evento crudo se muestra sin ellas."),
        h("h4", null, "Cómo se protege esta página"),
        h("p", null, "Los datos viajan como JSON inerte y se pintan solo con textContent, así que un comando malicioso dentro de un log aparece como texto y no se ejecuta. La página no hace peticiones de red ni carga recursos externos" + (D.meta.csp ? ", y declara una política CSP que lo impide" : ", y el visor donde se publica aplica su propia política CSP que lo impide") + ". Los indicadores se muestran con defang por defecto."),
        h("h4", null, "Atajos de teclado"),
        h("dl", { class: "kv" }, atajos.map((a) => [h("dt", null, h("kbd", null, a[0])), h("dd", null, a[1])])))));
    el.modal.hidden = false;
    const c = el.modal.querySelector("[data-fk=about-close]");
    if (c) c.focus();
  }
  function closeAbout() {
    el.modal.hidden = true;
    el.modal.replaceChildren();
    if (modalOpener && document.contains(modalOpener) && modalOpener.focus) modalOpener.focus();
    modalOpener = null;
  }
  function trapFocus(e) {
    if (el.modal.hidden || e.key !== "Tab") return;
    const f = Array.from(el.modal.querySelectorAll("button, [href], input, [tabindex]:not([tabindex='-1'])"));
    if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }

  /* ===================== 8. vista: resumen ===================== */
  function lrow(ev, motivo) {
    return h("button", { class: "lrow", "data-ev": ev.id, onclick: () => openEvent(ev.id) },
      h("span", { class: "mono" }, ev.id), h("span", { class: "mono muted" }, clock(ev.utc)),
      h("span", { class: "lrow__b" }, h("span", { class: "ell mono" }, df(ev.resumen)), motivo ? h("span", { class: "lrow__r" }, motivo) : null));
  }

  function viewResumen() {
    const S = scen(), M = D.metricas, T = S.triage, inc = S.clave === "incidente";
    const evaluados = S.eventos.filter((e) => e.alerta !== null).length;
    const fuera = S.eventos.length - evaluados;
    const nAl = S.alertas.length;
    const vt = VTONE[T.veredicto] || ["", "info"];
    const win = S.ventana;
    const hitoFin = win && (S.hitos || []).find((x) => x.id === win.hasta);
    const nTP = S.eventos.filter((e) => e.resultado === "TP").length;
    const nFN = S.eventos.filter((e) => e.resultado === "FN").length;
    const kpis = h("div", { class: "kpis" },
      kpi(nAl ? "warn" : "good", "Alertas", String(nAl), "de " + evaluados + " eventos evaluados por las reglas · " + fuera + " fuera de su alcance", "alert"),
      kpi(vt[0], "Veredicto de triage", cap(T.veredicto), "confianza " + T.confianza + " · prioridad " + T.prioridad, vt[1], true),
      win ? kpi("accent", "Ventana de respuesta", dur(win.segundos), S.primera_alerta.id + " (primera alerta) → " + (hitoFin ? hitoFin.etiqueta.toLowerCase() : "evento") + " (" + win.hasta + ")", "clock")
        : kpi("", "Ventana de respuesta", "—", "sin alertas no hay ventana que medir", "clock"),
      kpiDuo("accent", "Calidad de reglas", [M.precision, "precisión"], [M.recall, "recall"], "TP " + M.tp + " · FN " + M.fn + " · FP " + M.fp + " sobre " + (M.tp + M.fn + M.fp + M.tn) + " eventos evaluados", "target"),
      kpi(M.fp ? "warn" : "good", "Falsos positivos", String(M.fp), "de " + (M.tn + M.fp) + " benignos evaluados · " + M.excluidos_por_filtro + " candidatos frenados por filtros", "shield"),
      inc ? kpi("serious", "Cadena cubierta", nTP + " de " + S.eventos.length, "pasos alertados · " + nFN + " sin detectar · " + (S.eventos.length - nTP - nFN) + " fuera de alcance", "list")
        : kpi("accent", "Candidatos excluidos", String(M.excluidos_por_filtro), "cumplían la selección y los frenó un bloque filter_*", "shield"));
    const head = pageHead(inc ? "Resumen del incidente" : "Resumen del baseline benigno",
      (inc ? S.titulo + " · " : "") + S.host + " · " + clock(S.inicio) + "–" + clock(S.fin) + " UTC (" + dur(S.duracion_s) + ")");
    const izquierda = inc ? [cardCadena(S), cardVentana(S)] : [cardExcluidos(S), cardCiegos(false)];
    return [head, kpis,
      h("div", { class: "grid" },
        h("div", { class: "s7 stack" }, izquierda),
        h("div", { class: "s5 stack" }, cardMatriz(), cardVeredicto(S))),
      cardPorRegla(),
      inc ? cardCiegos(true) : null,
      cardPipeline()];
  }

  function cardCadena(S) {
    const rows = S.eventos.map((ev, i) => h("button", { class: "kc__r", "data-ev": ev.id, onclick: () => openEvent(ev.id) },
      h("span", { class: "kc__n" }, String(ev.lab.step === undefined ? i + 1 : ev.lab.step)),
      h("span", { class: "kc__id" }, ev.id),
      h("span", { class: "kc__m" }, h("div", { class: "ell mono" }, df(ev.resumen)), h("div", { class: "kc__t ell" }, [ev.lab.tactic, ev.alertas_de.join(", ")].filter(Boolean).join(" · "))),
      outPill(outKey(ev))));
    return card({ title: "Cadena de ataque simulada", sub: plural(S.eventos.length, "paso", "pasos") + " en " + dur(S.duracion_s) + " · el resultado indica qué hicieron las reglas con cada uno", flush: true }, h("div", { class: "kc" }, rows));
  }

  function cardExcluidos(S) {
    const lista = S.eventos.filter((e) => e.excluido_por.length && e.alerta !== true);
    return card({ title: "Candidatos que las reglas estuvieron a punto de alertar", sub: "Cumplen la selección de una regla, pero un filtro con el comando exacto los descarta", flush: true },
      lista.length ? h("div", { class: "kc" }, lista.map((ev) => h("button", { class: "kc__r", "data-ev": ev.id, onclick: () => openEvent(ev.id) },
        h("span", { class: "kc__n" }, icon("shield", 13)),
        h("span", { class: "kc__id" }, ev.id),
        h("span", { class: "kc__m" }, h("div", { class: "ell mono" }, df(ev.resumen)), h("div", { class: "kc__t ell" }, (ev.lab.scenario ? ev.lab.scenario + " · " : "") + "excluido por " + ev.excluido_por.join(", "))),
        outPill("EXC"))))
        : emptyState("check", "Ningún candidato", "Ningún evento llegó a cumplir la selección de una regla."));
  }

  function cardMatriz() {
    const M = D.metricas;
    const celda = (cls, n, texto) => h("div", { class: "cm__c cm__c--" + cls }, h("div", { class: "cm__n" }, String(n)), h("div", { class: "cm__k" }, texto));
    const grid = h("div", { class: "cm" },
      h("div", { class: "cm__h" }), h("div", { class: "cm__h" }, "Con alerta"), h("div", { class: "cm__h" }, "Sin alerta"),
      h("div", { class: "cm__h cm__h--r" }, "Ataque"), celda("TP", M.tp, "TP · alertas correctas"), celda(M.fn ? "FN" : "FN0", M.fn, "FN · ataque sin detectar"),
      h("div", { class: "cm__h cm__h--r" }, "Benigno"), celda(M.fp ? "FP" : "FP0", M.fp, "FP · falsas alarmas"), celda("TN", M.tn, "TN · benigno sin alerta"));
    const fuera = M.fuera_ataque + M.fuera_benigno;
    const seg = [["TP", M.tp, "var(--good)", "Alerta correcta"], ["FN", M.fn, "var(--warn)", "No detectado"], ["FP", M.fp, "var(--warn)", "Falso positivo"], ["TN", M.tn, "var(--ink-3)", "Benigno sin alerta"]].filter((s) => s[1] > 0);
    const barra = h("div", { class: "sbar", role: "img", "aria-label": "Distribución de los eventos del laboratorio por resultado" },
      seg.map((s) => h("div", { class: "sbar__s", style: { "--sc": s[2], "--n": s[1] } })),
      fuera ? h("div", { class: "sbar__s sbar__s--dash", style: { "--n": fuera } }) : null);
    const leyenda = h("div", { class: "legend" },
      seg.map((s) => h("span", { class: "legend__i" }, h("i", { class: "sw", style: { "--sc": s[2] } }), s[3] + " " + s[1])),
      fuera ? h("span", { class: "legend__i" }, h("i", { class: "sw sw--dash" }), "Fuera de alcance " + fuera) : null);
    return card({ title: "Resultados de las reglas en el laboratorio", sub: plural(M.tp + M.fn + M.fp + M.tn + fuera, "evento", "eventos") + " entre el ataque y el baseline benigno", footer: "Se mide solo sobre eventos " + categoriasTxt() + ", los tipos de log que vigilan las reglas." },
      grid, h("div", { style: { marginTop: "14px" } }, barra, leyenda),
      h("div", { class: "note", style: { marginTop: "14px" } },
        h("div", null, h("b", null, "Precisión"), " = TP / (TP + FP) = " + M.tp + " / " + (M.tp + M.fp) + " = " + M.precision),
        h("div", null, h("b", null, "Recall"), " = TP / (TP + FN) = " + M.tp + " / " + (M.tp + M.fn) + " = " + M.recall)));
  }

  function cardVeredicto(S, completo) {
    const T = S.triage, pr = PRIO[T.prioridad] || [T.prioridad, ""];
    return card({ title: "Veredicto de triage", sub: "automation/triage_enricher.py",
      footer: completo ? null : h("button", { class: "btn btn--accent", onclick: () => go("caso") }, "Ver el caso completo", icon("arrow", 14)) },
      h("div", { class: "chips", style: { alignItems: "center" } }, verdictPill(T.veredicto, true), pill(pr[1], "Prioridad " + String(pr[0]).toLowerCase(), T.prioridad === "crítica" || T.prioridad === "alta" ? "alert" : "info"), pill("", "Confianza " + T.confianza)),
      h("p", { class: "ink2", style: { margin: "12px 0 0" } }, "Motivo: " + df(T.motivo) + "."),
      completo ? null : [
        h("div", { class: "muted", style: { fontSize: "12px", margin: "12px 0 6px" } }, "Primeras acciones recomendadas"),
        h("ol", { class: "acts" }, T.acciones.slice(0, 3).map((a) => h("li", null, h("span", null, inline(a)))))]);
  }

  function cardVentana(S) {
    if (!S.ventana) return null;
    const w = S.ventana, hitos = S.hitos || [];
    /* después de la primera alerta: los hitos del atacante y los eventos que ninguna regla alerta, sin repetir ninguno */
    const despuesDe = {};
    S.post_alerta.forEach((p) => { despuesDe[p.id] = p.dt_s; });
    hitos.forEach((x) => { despuesDe[x.id] = x.dt_s; });
    const puntos = [{ id: S.primera_alerta.id, dt: 0, etiqueta: "Primera alerta", tono: "accent" }].concat(
      Object.keys(despuesDe).map((id) => {
        const ht = hitos.find((x) => x.id === id);
        return { id: id, dt: despuesDe[id], etiqueta: ht ? ht.etiqueta : "", tono: ht ? "critical" : "" };
      }).sort((a, b) => a.dt - b.dt));
    const fin = Math.max.apply(null, puntos.map((p) => p.dt).concat([w.segundos]));
    const X = (s) => (fin ? (s / fin) * 100 : 0);
    const paso = fin > 240 ? 60 : fin > 90 ? 30 : 10;
    const ticks = [];
    for (let s = 0; s <= fin; s += paso) ticks.push(h("span", { class: "win__tk", style: { left: X(s) + "%" } }, "+" + mmss(s)));
    const eje = h("div", { class: "win" },
      h("div", { class: "win__line" }),
      h("div", { class: "win__band", style: { left: "0%", width: X(w.segundos) + "%" } }),
      h("div", { class: "win__bandl", style: { left: X(w.segundos) / 2 + "%" } }, "Ventana de " + dur(w.segundos)),
      puntos.map((p, i) => h("button", { class: "win__m" + (p.tono ? " win__m--" + p.tono : ""), style: { left: X(p.dt) + "%" }, title: p.id + (i ? " · +" + mmss(p.dt) : " · primera alerta"), "aria-label": p.id + (i ? ", " + mmss(p.dt) + " después de la primera alerta" : ", primera alerta"), onclick: () => openEvent(p.id) }, String(i + 1))),
      ticks);
    const lista = h("div", { class: "winl", style: { marginTop: "10px" } }, puntos.map((p, i) => {
      const e = evById(p.id);
      return h("button", { class: "winl__i", onclick: () => openEvent(p.id) },
        h("span", { class: "winl__n", style: p.tono ? { "--mc": p.tono === "critical" ? "var(--critical)" : "var(--accent)" } : null }, String(i + 1)),
        h("span", { style: { minWidth: "0" } },
          h("div", { class: "mono" }, p.id + (i === 0 ? " · alerta" : " · +" + mmss(p.dt))),
          h("div", { class: "muted ell" }, p.etiqueta && i > 0 ? p.etiqueta + " · " + clip(df(e.resumen), 38) : clip(df(e.resumen), 56))));
    }));
    const hitoFin = hitos.find((x) => x.id === w.hasta);
    const despues = hitos.filter((x) => x.dt_s > w.segundos);
    return card({ title: "Ventana de respuesta", sub: "De la primera alerta (" + S.primera_alerta.id + ") a " + (hitoFin ? hitoFin.etiqueta.toLowerCase() : w.hasta) + " (" + w.hasta + "): " + dur(w.segundos),
      footer: "Tiempos medidos desde la primera alerta." + (despues.length ? " Después de esa ventana: " + despues.map((x) => x.etiqueta.toLowerCase() + " (+" + mmss(x.dt_s) + ")").join(", ") + "." : "") }, eje, lista);
  }

  function cardPorRegla() {
    const filas = D.metricas.por_regla.map((m) => {
      const R = ruleByKey(m.regla);
      return h("tr", { class: "tr--go", tabindex: "0", title: "Ver la regla " + R.clave, onclick: () => { state.rule = R.clave; go("deteccion"); },
        onkeydown: (e) => { if (e.key === "Enter") { state.rule = R.clave; go("deteccion"); } } },
        h("td", null, h("div", { class: "ell mono", title: R.titulo }, R.clave)),
        h("td", null, sevPill(R.nivel)),
        h("td", { class: "mono" }, R.tecnicas.join(", ") || "—"),
        h("td", { class: "mono" }, String(m.sobre_ataque)),
        h("td", { class: "mono" }, String(m.sobre_benignos)),
        h("td", { class: "mono" }, String(m.excluidos)));
    });
    return card({ title: "Qué hace cada regla", sub: plural(D.reglas.length, "regla", "reglas") + ", en el orden en que alertan durante el ataque", flush: true,
      footer: "Alertas sobre el ataque y sobre actividad benigna, y eventos que cumplían la selección y un filtro descartó. Clic en una regla para ver su YAML." },
      h("div", { class: "tblw" }, h("table", { class: "tbl" },
        h("colgroup", null, [0, 110, 190, 130, 130, 110].map((w) => h("col", { style: w ? { width: w + "px" } : null }))),
        h("thead", null, h("tr", null, ["Regla", "Severidad", "ATT&CK", "Alertas ataque", "Alertas benigno", "Excluidos"].map((c) => h("th", null, c)))),
        h("tbody", null, filas))));
  }

  function cardCiegos(ancho) {
    return card({ title: "Puntos ciegos conocidos", sub: "Lo que esta detección no ve, según el README", footer: "Fuente: README.md, sección Puntos ciegos" },
      h("div", { class: "blind" + (ancho ? " blind--cols" : "") }, D.docs.puntos_ciegos.map((g) => h("div", { class: "blind__g" },
        h("div", { class: "blind__t" }, g.grupo), h("ul", null, g.items.map((t) => h("li", null, inline(t))))))));
  }

  function cardPipeline() {
    const a = {};
    D.meta.archivos.forEach((x) => { if (!a[x.rol]) a[x.rol] = x.ruta; });
    const inc = D.escenarios.incidente, base = D.escenarios.baseline;
    const nodos = [
      ["Telemetría", a.ataque + " y " + a.baseline, inc.eventos.length + " eventos de ataque y " + base.eventos.length + " benignos, sintéticos"],
      ["Reglas Sigma", "detections/rules/ (" + plural(D.reglas.length, "regla", "reglas") + ")", "detections/validate_detection.py las evalúa y mide los aciertos"],
      ["Alertas", inc.alertas.length + " en el incidente · " + base.alertas.length + " en el baseline", "cada una con la regla que la produjo y el motivo"],
      ["Triage", "automation/triage_enricher.py", "extrae IOC, consulta la intel local y decide"],
      ["Informe", a.incidente, "el caso documentado por el analista"],
      ["Esta consola", "dashboard/build_console.py", "reúne todo lo anterior en un solo HTML"],
    ];
    const piezas = [];
    nodos.forEach((n, i) => {
      if (i) piezas.push(h("span", { class: "flow__a" }, icon("arrow", 16)));
      piezas.push(h("div", { class: "flow__n" + (i === nodos.length - 1 ? " flow__n--me" : "") },
        h("div", { style: { fontWeight: "650", marginBottom: "3px" } }, n[0]), h("div", { class: "flow__f" }, n[1]), h("div", { class: "flow__d" }, n[2])));
    });
    return card({ title: "Cómo se produce lo que ves", sub: "Del archivo de eventos a esta consola, sin pasos manuales: " + D.meta.comando }, h("div", { class: "flow" }, piezas));
  }

  /* ===================== 9. vista: alertas ===================== */
  function viewAlertas() {
    const S = scen();
    const alertas = S.eventos.filter((e) => e.alerta === true);
    return [
      pageHead("Cola de alertas", plural(alertas.length, "alerta", "alertas") + " de " + plural(D.reglas.length, "regla", "reglas") + " · host " + S.host),
      alertas.length ? cardCola(S, alertas) : cardSinAlertas(S),
      cardSinAlerta(S)];
  }

  function filaAlerta(ev) {
    const nivel = nivelDe(ev), sev = SEV[nivel] || ["—", "", "var(--ink-3)"];
    const malos = ev.iocs.map((i) => scen().iocs[i]).filter((f) => f.veredicto === "malicious").length;
    return h("tr", { "data-ev": ev.id, onclick: () => openEvent(ev.id) },
      h("td", { class: "sevc", style: { "--sc": sev[2] } }, sevPill(nivel)),
      h("td", { class: "mono" }, clock(ev.utc)),
      h("td", null, h("button", { class: "chip", onclick: (e) => { e.stopPropagation(); openEvent(ev.id); } }, ev.id)),
      h("td", null, h("div", { class: "ell mono", title: ev.alertas_de.join(", ") }, ev.alertas_de.join(", "))),
      h("td", { class: "mono" }, ev.raw.User || "—"),
      h("td", null, h("div", { class: "ell mono", title: df(ev.resumen) }, df(ev.resumen))),
      h("td", null, ev.iocs.length
        ? h("span", { class: "chips" }, pill("", ev.iocs.length + " IOC", "target"), malos ? pill("critical", plural(malos, "malicioso", "maliciosos"), "alert") : null)
        : h("span", { class: "muted" }, "—")));
  }

  function cardCola(S, alertas) {
    const tbody = h("tbody");
    const contador = h("span", null);
    const buscar = h("label", { class: "field" }, icon("search", 15),
      h("input", { type: "search", placeholder: "Filtrar por ID, regla o comando", "aria-label": "Filtrar alertas", value: state.q, oninput: (e) => { state.q = e.target.value; llenar(); } }));
    function llenar() {
      const q = state.q.trim().toLowerCase();
      const filas = alertas.filter((ev) => !q || (ev.id + " " + ev.alertas_de.join(" ") + " " + (ev.raw.User || "") + " " + ev.resumen + " " + ev.utc).toLowerCase().includes(q));
      tbody.replaceChildren.apply(tbody, filas.length ? filas.map(filaAlerta) : [h("tr", null, h("td", { colspan: 7, class: "muted", style: { textAlign: "center", padding: "22px" } }, "Ninguna alerta coincide con el filtro."))]);
      contador.textContent = "Mostrando " + filas.length + " de " + alertas.length + " alertas · clic en una fila para ver el detalle";
    }
    const tabla = h("table", { class: "tbl" },
      h("colgroup", null, [116, 84, 100, 212, 88, 0, 190].map((w) => h("col", { style: w ? { width: w + "px" } : null }))),
      h("thead", null, h("tr", null, ["Severidad", "Hora UTC", "ID", "Regla", "Usuario", "Evento", "Indicadores"].map((t) => h("th", null, t)))),
      tbody);
    llenar();
    return card({ title: "Alertas", sub: "Severidad según la regla que alerta · prioridad del caso tras el triage: " + S.triage.prioridad, actions: buscar, flush: true, footer: contador },
      h("div", { class: "tblw" }, tabla));
  }

  function cardSinAlertas(S) {
    const evaluados = S.eventos.filter((e) => e.alerta !== null).length;
    const excl = S.eventos.filter((e) => e.excluido_por.length).length;
    return card({ title: "Cola de alertas" }, emptyState("check", "Sin alertas en este escenario",
      "Las reglas evaluaron " + evaluados + " eventos " + categoriasTxt() + " y ninguno terminó en alerta. " +
      (excl ? plural(excl, "evento cumplía", "eventos cumplían") + " la selección de una regla, pero un bloque filter_* con el comando exacto lo descartó (más abajo). " : "") +
      "Es lo que deben hacer las reglas frente a actividad legítima."));
  }

  function cardSinAlerta(S) {
    const grupos = [
      ["fn", "Ataque no detectado", S.eventos.filter((e) => e.resultado === "FN"), "FN", true],
      ["exc", "Candidatos excluidos por filtro", S.eventos.filter((e) => outKey(e) === "EXC"), "EXC", true],
      ["oos", "Fuera del alcance de las reglas", S.eventos.filter((e) => e.resultado === "OOS"), "OOS", false],
      ["tn", "Benignos sin alerta", S.eventos.filter((e) => outKey(e) === "TN"), "TN", false],
    ].filter((g) => g[2].length);
    const acordeon = (g) => {
      const key = state.scen + ":" + g[0];
      const abierto = state.open[key] === undefined ? g[4] : state.open[key];
      const cuerpo = h("div", { class: "acc__b", hidden: !abierto }, g[2].map((ev) => lrow(ev, razon(ev))));
      const cab = h("button", { class: "acc__h", "aria-expanded": bool(abierto), onclick: () => {
        const abrir = cuerpo.hidden;
        cuerpo.hidden = !abrir;
        state.open[key] = abrir;
        cab.setAttribute("aria-expanded", bool(abrir));
      } }, icon("chevron", 15, "acc__i"), h("span", { class: "acc__t" }, g[1]), h("span", { class: "seg__n" }, String(g[2].length)), outPill(g[3]));
      return h("div", { class: "acc" }, cab, cuerpo);
    };
    return card({ title: "Eventos sin alerta", sub: "Qué no marcaron las reglas y por qué: cada motivo sale de la evaluación campo por campo", flush: true }, grupos.map(acordeon));
  }

  /* ===================== 10. vista: línea de tiempo ===================== */
  function markerShape(k, x, y) {
    if (k === "TP") return sv("circle", { class: "mk mk--TP", cx: x, cy: y, r: 6.5 });
    if (k === "FN") return sv("rect", { class: "mk mk--FN", x: x - 5.5, y: y - 5.5, width: 11, height: 11, transform: "rotate(45 " + x + " " + y + ")" });
    if (k === "FP") return sv("path", { class: "mk mk--FP", d: "M" + x + " " + (y - 7.5) + "L" + (x + 7) + " " + (y + 5.5) + "L" + (x - 7) + " " + (y + 5.5) + "Z" });
    if (k === "EXC") return sv("circle", { class: "mk mk--EXC", cx: x, cy: y, r: 5.5 });
    if (k === "OOS") return sv("circle", { class: "mk mk--OOS", cx: x, cy: y, r: 5.5 });
    return sv("circle", { class: "mk mk--TN", cx: x, cy: y, r: 4.5 });
  }
  function stopPlay() { state.playing = false; }

  function viewTimeline() {
    const S = scen(), N = S.eventos.length, lineal = S.lineal;
    const posOf = (ev, i) => (lineal ? ev.t : i);
    const maxPos = lineal ? Math.max(1, S.duracion_s) : Math.max(1, N - 1);
    const rMax = lineal ? Math.ceil(S.duracion_s) : N - 1;
    const visible = (ev, i) => state.cur === null || posOf(ev, i) <= state.cur + 1e-9;
    let dead = false, raf = 0, tPrev = 0, lastCur = null, shown = -1, geom = null, svg = null, curLine = null;
    let markers = [], hotRects = [];

    const rows = S.eventos.map((ev, i) => {
      const k = outKey(ev);
      return h("button", { class: "tl__row", "data-ev": ev.id, onclick: () => openEvent(ev.id),
        onmouseenter: (e) => { setHot(ev.id); evTip(e, ev); }, onmousemove: moveTip, onmouseleave: () => { setHot(null); hideTip(); } },
        laneIcon(ev), h("span", { class: "tl__id" }, ev.id), h("span", { class: "tl__sum" }, df(ev.resumen)),
        h("span", { class: "tl__st tl__st--" + k, title: OUT[k].label }, icon(OUT[k].icon, 15), h("span", { class: "sr" }, OUT[k].label)));
    });
    const chart = h("div", { class: "tl__chart" });
    const tl = h("div", { class: "tl" }, h("div", { class: "tl__rows" }, h("div", { class: "tl__hd" }, "Evento"), rows), chart);

    const btnPlay = h("button", { class: "btn btn--accent", "data-fk": "play", onclick: () => { if (state.playing) { state.playing = false; syncPlay(); } else startPlay(); } });
    const btnInicio = h("button", { class: "btn", title: "Volver al inicio", onclick: () => { state.playing = false; state.cur = 0; lastCur = 0; syncPlay(); updateReplay(); } }, icon("reset", 15), "Inicio");
    const btnTodo = h("button", { class: "btn", title: "Mostrar todos los eventos", onclick: () => { state.playing = false; state.cur = null; lastCur = null; syncPlay(); updateReplay(); } }, "Mostrar todo");
    const velocidades = h("div", { class: "tabs", role: "group", "aria-label": "Velocidad de reproducción" },
      [4, 16, 64].map((v) => h("button", { class: "btn", "data-speed": v, "aria-pressed": bool(state.speed === v), onclick: () => { state.speed = v; syncSpeed(); } }, v + "×")));
    const range = h("input", { class: "tlc__range", type: "range", min: 0, max: rMax, step: 1, value: rMax, "aria-label": "Posición de la reproducción",
      oninput: (e) => { state.playing = false; state.cur = Number(e.target.value); syncPlay(); updateReplay(); } });
    const timeLbl = h("span", { class: "tlc__time" });
    const controles = h("div", { class: "tlc" }, btnPlay, btnInicio, velocidades, range, timeLbl, btnTodo);
    const feed = h("div", { class: "feed", role: "log", "aria-label": "Registro de los eventos reproducidos" });

    function syncPlay() {
      btnPlay.replaceChildren(icon(state.playing ? "pause" : "play", 15), state.playing ? "Pausar" : (state.cur === null || state.cur >= maxPos ? "Reproducir" : "Continuar"));
      btnPlay.setAttribute("aria-pressed", bool(state.playing));
    }
    function syncSpeed() { for (const b of velocidades.children) b.setAttribute("aria-pressed", bool(Number(b.getAttribute("data-speed")) === state.speed)); }
    function setHot(id) {
      S.eventos.forEach((ev, i) => {
        const on = ev.id === id;
        rows[i].classList.toggle("is-hot", on);
        if (hotRects[i]) hotRects[i].style.display = on ? "" : "none";
      });
    }
    function feedLine(ev) {
      return h("button", { class: "feed__l" + (ev.alerta === true ? " feed__l--alert" : ""), style: { textAlign: "left", width: "100%" }, onclick: () => openEvent(ev.id) },
        h("span", { class: "muted" }, lineal ? "+" + mmss(ev.t) : clock(ev.utc)), h("span", null, ev.id),
        h("span", { class: "ell" }, (ev.alerta === true ? "ALERTA " + ev.alertas_de.join(", ") + " · " : "") + df(ev.resumen)));
    }
    function renderFeed() {
      const vis = S.eventos.filter((ev, i) => visible(ev, i));
      feed.replaceChildren.apply(feed, vis.length ? vis.map(feedLine) : [h("div", { class: "feed__e" }, "Aún no ha pasado ningún evento. Pulsa Reproducir o mueve el control.")]);
      // el nodo puede no estar aún en el DOM: se baja al último evento cuando ya tiene altura
      requestAnimationFrame(() => { feed.scrollTop = feed.scrollHeight; });
    }
    function pingAt(i) {
      if (!geom || !svg) return;
      const c = sv("circle", { class: "ping", cx: geom.X(posOf(S.eventos[i], i)), cy: geom.Y(i), r: 7 });
      svg.insertBefore(c, curLine);
      setTimeout(() => c.remove(), 2500);
    }
    function updateReplay() {
      const cur = state.cur;
      let count = 0;
      S.eventos.forEach((ev, i) => {
        const vis = visible(ev, i);
        if (vis) count++;
        rows[i].classList.toggle("is-future", !vis);
        if (markers[i]) markers[i].classList.toggle("tl__fut", !vis);
      });
      if (curLine && geom) {
        if (cur === null) curLine.style.display = "none";
        else { const x = geom.X(cur); curLine.setAttribute("x1", x); curLine.setAttribute("x2", x); curLine.style.display = ""; }
      }
      range.value = String(cur === null ? rMax : Math.min(rMax, Math.round(cur)));
      timeLbl.textContent = cur === null ? "Mostrando todo el período"
        : lineal ? "t+" + mmss(cur) + " · " + clock(new Date(Date.parse(S.inicio) + cur * 1000).toISOString()) + " UTC" : "Evento " + count + " de " + N;
      if (count !== shown) { shown = count; renderFeed(); }
      if (state.playing && lastCur !== null && cur !== null) {
        S.eventos.forEach((ev, i) => { const p = posOf(ev, i); if (ev.alerta === true && p > lastCur + 1e-9 && p <= cur + 1e-9) pingAt(i); });
      }
      lastCur = cur;
    }
    function frame(ts) {
      if (dead || !state.playing) return;
      const dt = Math.min(0.25, (ts - tPrev) / 1000);
      tPrev = ts;
      const rate = lineal ? state.speed : state.speed / 8;
      state.cur = Math.min(maxPos, (state.cur === null ? 0 : state.cur) + dt * rate);
      updateReplay();
      if (state.cur >= maxPos) { state.playing = false; syncPlay(); return; }
      raf = requestAnimationFrame(frame);
    }
    function startPlay() {
      if (state.cur === null || state.cur >= maxPos) state.cur = 0;
      state.playing = true;
      lastCur = state.cur;
      tPrev = performance.now();
      syncPlay();
      updateReplay();
      raf = requestAnimationFrame(frame);
    }

    function drawChart() {
      const W = Math.max(320, Math.floor(chart.clientWidth));
      const padL = 16, padR = 20, top = 44, rowH = 36, H = top + N * rowH, plotW = W - padL - padR;
      const X = (p) => padL + (p / maxPos) * plotW;
      const Y = (i) => top + i * rowH + rowH / 2;
      geom = { X: X, Y: Y };
      markers = []; hotRects = [];
      svg = sv("svg", { width: W, height: H, viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Línea de tiempo: una fila por evento, ordenada por hora" });
      S.eventos.forEach((ev, i) => {
        if (i % 2 === 1) svg.appendChild(sv("rect", { class: "sv-stripe", x: 0, y: top + i * rowH, width: W, height: rowH }));
        const hot = sv("rect", { class: "sv-hot", x: 0, y: top + i * rowH, width: W, height: rowH });
        hot.style.display = "none";
        hotRects.push(hot);
        svg.appendChild(hot);
      });
      const ticks = [];
      if (lineal) {
        const cand = [10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600];
        const paso = cand.find((c) => (maxPos / c) * 70 <= plotW) || cand[cand.length - 1];
        for (let s = 0; s <= maxPos; s += paso) ticks.push([s, "+" + mmss(s)]);
      } else {
        const salto = Math.max(1, Math.ceil((N - 1) / Math.max(1, Math.floor(plotW / 78))));
        for (let i = 0; i < N; i += salto) ticks.push([i, clock(S.eventos[i].utc).slice(0, 5)]);
      }
      ticks.forEach((t) => {
        const x = X(t[0]);
        svg.appendChild(sv("line", { class: "sv-grid", x1: x, x2: x, y1: top, y2: H }));
        svg.appendChild(sv("text", { class: "sv-tick", x: x, y: 38, "text-anchor": "middle" }, t[1]));
      });
      svg.appendChild(sv("line", { class: "sv-axis", x1: 0, x2: W, y1: top, y2: top }));
      if (lineal && S.ventana && S.primera_alerta) {
        const x1 = X(S.primera_alerta.t), x2 = X(evById(S.ventana.hasta).t);
        svg.appendChild(sv("rect", { class: "sv-band", x: x1, y: top, width: Math.max(0, x2 - x1), height: H - top }));
        svg.appendChild(sv("line", { class: "sv-alert", x1: x1, x2: x1, y1: 20, y2: H }));
        svg.appendChild(sv("text", { class: "sv-alertl", x: x1 + 6, y: 15 }, "Primera alerta " + S.primera_alerta.id));
        if (x2 - x1 > 300) svg.appendChild(sv("text", { class: "sv-bandl", x: x2 - 6, y: 15, "text-anchor": "end" }, "Ventana de respuesta " + dur(S.ventana.segundos)));
      }
      S.eventos.forEach((ev, i) => {
        if (!ev.padre) return;
        const j = S.eventos.findIndex((e) => e.id === ev.padre);
        if (j < 0) return;
        const x1 = X(posOf(S.eventos[j], j)), y1 = Y(j), x2 = X(posOf(ev, i)), y2 = Y(i);
        const dx = Math.max(26, Math.abs(x2 - x1) / 2);
        const d = x2 - x1 >= 26
          ? "M" + x1 + " " + y1 + " C" + (x1 + dx) + " " + y1 + " " + (x2 - dx) + " " + y2 + " " + x2 + " " + y2
          : "M" + x1 + " " + y1 + " C" + (x1 - 30) + " " + y1 + " " + (x2 - 30) + " " + y2 + " " + x2 + " " + y2;
        svg.appendChild(sv("path", { class: "sv-link", d: d }));
      });
      S.eventos.forEach((ev, i) => {
        const x = X(posOf(ev, i)), y = Y(i);
        const g = sv("g", { class: "sv-m", "data-ev": ev.id }, sv("circle", { class: "sv-ring", cx: x, cy: y, r: 9.5 }), markerShape(outKey(ev), x, y));
        markers.push(g);
        svg.appendChild(g);
      });
      curLine = sv("line", { class: "sv-cur", x1: 0, x2: 0, y1: top - 8, y2: H });
      curLine.style.display = "none";
      svg.appendChild(curLine);
      S.eventos.forEach((ev, i) => {
        svg.appendChild(sv("rect", { class: "sv-hit", "data-ev": ev.id, x: 0, y: top + i * rowH, width: W, height: rowH,
          onclick: () => openEvent(ev.id), onmouseenter: (e) => { setHot(ev.id); evTip(e, ev); }, onmousemove: moveTip, onmouseleave: () => { setHot(null); hideTip(); } }));
      });
      chart.replaceChildren(svg);
    }

    const ro = typeof ResizeObserver === "function" ? new ResizeObserver(() => { drawChart(); updateReplay(); markSelected(); }) : null;
    if (ro) ro.observe(chart);
    cleanup = () => { dead = true; cancelAnimationFrame(raf); if (ro) ro.disconnect(); hideTip(); };

    const presentes = ["TP", "FN", "FP", "OOS", "TN", "EXC"].filter((k) => S.eventos.some((e) => outKey(e) === k));
    const leyenda = h("div", { class: "lgd" },
      presentes.map((k) => h("span", { class: "lgd__i" }, sv("svg", { width: 16, height: 16, viewBox: "0 0 16 16", "aria-hidden": "true" }, markerShape(k, 8, 8)), OUT[k].label)),
      h("span", { class: "lgd__i" }, sv("svg", { width: 22, height: 16, viewBox: "0 0 22 16", "aria-hidden": "true" }, sv("path", { class: "sv-link", d: "M1 12C9 12 13 4 21 4" })), "Enlace por PID (heurística)"),
      Object.keys(LANES).map((k) => h("span", { class: "lgd__i" }, icon(LANES[k][1], 14), LANES[k][0])));

    syncPlay();
    syncSpeed();
    updateReplay();
    if (state.playing) { tPrev = performance.now(); lastCur = state.cur; raf = requestAnimationFrame(frame); }

    return [
      pageHead("Línea de tiempo", lineal ? "Eje de tiempo proporcional, medido desde el primer evento · " + dur(S.duracion_s) + " · cada fila es un evento, ordenado por hora"
        : "Eje por secuencia, no proporcional al tiempo: " + N + " eventos entre " + clock(S.inicio) + " y " + clock(S.fin) + " UTC"),
      controles, tl, leyenda,
      card({ title: "Registro de eventos", sub: "Lo que ha pasado hasta el punto de reproducción", flush: true }, feed)];
  }

  /* ===================== 11. vista: ATT&CK ===================== */
  const ESTADO_TEC = { alertada: ["Alertada", "good", "check"], no_detectada: ["No detectada", "warn", "x"], fuera_de_alcance: ["Fuera de alcance", "dash", "oos"] };
  const estadoPill = (e) => { const t = ESTADO_TEC[e]; return pill(t[1], t[0], t[2]); };

  function etiquetaPill(t) {
    const x = pill("accent", "Etiquetada por " + plural(t.reglas.length, "regla", "reglas"), "shield");
    x.setAttribute("title", t.reglas.join(", "));
    return x;
  }

  function tecCard(t, tactica) {
    const c = (t.por_tactica && t.por_tactica[tactica]) || { estado: t.estado, alertados: t.alertados, total: t.total, eventos: t.eventos };
    return h("div", { class: "tc tc--" + c.estado },
      h("div", { class: "tc__id" }, h("span", null, t.id), estadoPill(c.estado)),
      h("div", { class: "tc__n" }, t.nombre),
      h("div", { class: "tc__f" },
        t.reglas.length ? etiquetaPill(t) : null,
        h("span", null, c.alertados + " de " + c.total + (c.total === 1 ? " evento alertado" : " eventos alertados"))),
      h("div", { class: "chips" }, c.eventos.map((id) => evChip(id))));
  }

  function viewAttack() {
    const S = scen(), A = D.attack, inc = S.clave === "incidente";
    if (!inc) {
      const declaradas = [];
      D.reglas.forEach((r) => r.tecnicas.forEach((id) => {
        const ya = declaradas.find((x) => x.id === id);
        if (ya) ya.reglas.push(r.clave); else declaradas.push({ id: id, reglas: [r.clave] });
      }));
      return [
        pageHead("Cobertura MITRE ATT&CK", "El baseline benigno no contiene ataque: no hay técnicas que mapear"),
        card({ title: "Técnicas que declaran las reglas", sub: "Etiquetas attack.* de los archivos Sigma" },
          declaradas.length ? h("div", { class: "chips" }, declaradas.map((t) => h("span", { class: "chip", title: t.reglas.join(", ") }, t.id + (tecNombre(t.id) ? " · " + tecNombre(t.id) : "")))) : h("p", { class: "muted" }, "Las reglas no declaran técnicas."),
          h("p", { class: "ink2", style: { marginTop: "12px" } }, "Aquí el objetivo es otro: comprobar que las reglas no alertan sobre actividad legítima. Cambia al escenario del incidente para ver la matriz con el estado de cada técnica."))];
    }
    const cuenta = { alertada: 0, no_detectada: 0, fuera_de_alcance: 0 };
    A.tecnicas.forEach((t) => { cuenta[t.estado] += 1; });
    const resumen = h("div", { class: "kpis kpis--4" },
      kpi("accent", "Técnicas observadas", String(A.tecnicas.length), "repartidas en " + A.columnas.length + " tácticas", "grid"),
      kpi("good", "Con evento alertado", String(cuenta.alertada), "alguna regla alertó al menos un evento que la evidencia", "check"),
      kpi(cuenta.no_detectada ? "warn" : "good", "Sin detectar", String(cuenta.no_detectada), "en el alcance de las reglas, pero sin alerta", "x"),
      kpi("", "Fuera de alcance", String(cuenta.fuera_de_alcance), "su evidencia no es un evento " + D.metricas.categorias.join(" ni "), "oos"));
    const modo = filterChips([["matriz", "Matriz"], ["tabla", "Tabla"]], state.tax, (v) => { state.tax = v; render(); }, "Forma de ver las técnicas");
    const matriz = h("div", { class: "mxw" }, h("div", { class: "mx" }, A.columnas.map((col) => h("div", { class: "mx__col" },
      h("div", { class: "mx__h" }, h("div", { class: "mx__ht" }, col.nombre), h("div", { class: "mx__hs" }, col.id + " · " + plural(col.tecnicas.length, "técnica", "técnicas"))),
      col.tecnicas.map((id) => tecCard(A.tecnicas.find((t) => t.id === id), col.nombre))))));
    const tabla = h("div", { class: "tblw", style: { border: "1px solid var(--line)", borderRadius: "8px" } }, h("table", { class: "tbl tbl--auto" },
      h("thead", null, h("tr", null, ["Técnica", "Nombre", "Táctica", "Estado", "Reglas que la etiquetan", "Eventos"].map((c) => h("th", null, c)))),
      h("tbody", null, A.tecnicas.map((t) => h("tr", null,
        h("td", { class: "mono" }, t.id), h("td", null, t.nombre), h("td", null, t.tacticas.join(", ")), h("td", null, estadoPill(t.estado)),
        h("td", null, t.reglas.length ? h("span", { class: "chips" }, t.reglas.map((r) => h("span", { class: "chip chip--ghost" }, r))) : "—"),
        h("td", null, h("span", { class: "chips" }, t.eventos.map((id) => evChip(id)))))))));
    const avisos = A.tecnicas.filter((t) => t.reglas.length && t.estado !== "alertada").map((t) =>
      "Las reglas " + t.reglas.join(", ") + " declaran " + t.id + " en sus etiquetas, pero la evidencia de laboratorio (" + t.eventos.join(", ") + ") " +
      (t.estado === "fuera_de_alcance" ? "no es un evento que esas reglas evalúen: ven el comportamiento posterior, no esa acción." : "no generó alerta."));
    const sinEtiqueta = A.tecnicas.filter((t) => t.estado === "alertada" && !t.reglas.length);
    if (sinEtiqueta.length) {
      avisos.push(sinEtiqueta.length === 1
        ? sinEtiqueta[0].id + " figura como alertada sin que ninguna regla la etiquete: se alertó el evento que la evidencia, no la técnica por sí misma."
        : sinEtiqueta.length + " técnicas (" + sinEtiqueta.map((t) => t.id).join(", ") + ") figuran como alertadas sin que ninguna regla las etiquete: se alertó el evento que las evidencia (por ejemplo, la shell que ejecuta el reconocimiento), no cada técnica por separado.");
    }
    return [
      pageHead("Cobertura MITRE ATT&CK", "Técnicas del incidente según el laboratorio, con el estado de las reglas frente a cada una", modo),
      resumen,
      card({ title: state.tax === "matriz" ? "Matriz por táctica" : "Técnicas observadas", sub: "El estado resume los eventos que evidencian cada técnica: alertada, sin detectar o fuera del alcance de las reglas",
        footer: "Nombres y tácticas según attack.mitre.org. Una técnica con varias tácticas aparece en cada una que usa el laboratorio, con los eventos que la etiquetan." }, state.tax === "matriz" ? matriz : tabla),
      card({ title: "Cómo leer la cobertura" },
        h("div", { class: "note" }, h("b", null, "Prioridad del estado: "), "alertada gana a no detectada y esta a fuera de alcance. Una técnica puede estar evidenciada por varios eventos; basta que alguna regla alerte uno para marcarla como alertada."),
        avisos.length ? h("div", { class: "stack", style: { marginTop: "10px" } }, avisos.map((a) => h("div", { class: "note" }, h("b", null, "Matiz honesto: "), a))) : null)];
  }

  /* ===================== 12. vista: detección ===================== */
  function openAny(id) {
    const k = D.escenarios.incidente.eventos.some((e) => e.id === id) ? "incidente" : "baseline";
    if (k !== state.scen) setScen(k);
    openEvent(id);
  }

  function yamlCode(code) {
    const out = [];
    let rest = code;
    const dash = rest.match(/^(- +)(.*)$/);
    if (dash) { out.push(h("span", { class: "y-d" }, dash[1])); rest = dash[2]; }
    const kv = rest.match(/^([A-Za-z_][\w*.-]*)((?:\|[A-Za-z]+)*)(:)(?=\s|$)(\s*)(.*)$/);
    if (kv) {
      out.push(h("span", { class: "y-k" }, kv[1]));
      if (kv[2]) out.push(h("span", { class: "y-m" }, kv[2]));
      out.push(kv[3] + kv[4]);
      if (kv[5]) out.push(h("span", { class: /^['"]/.test(kv[5]) ? "y-s" : "y-d" }, kv[5]));
    } else if (rest) {
      out.push(h("span", { class: /^['"]/.test(rest) ? "y-s" : "y-d" }, rest));
    }
    return out;
  }
  function yamlLine(raw) {
    const m = raw.match(/^(\s*)(.*)$/);
    const ind = m[1], rest = m[2];
    if (rest === "") return [" "];
    if (rest.startsWith("#")) return [ind, h("span", { class: "y-c" }, rest)];
    let corte = -1, q = "";
    for (let i = 0; i < rest.length; i++) {
      const c = rest[i];
      if (q) { if (c === q) q = ""; }
      else if (c === "'" || c === '"') q = c;
      else if (c === "#" && i > 0 && /\s/.test(rest[i - 1])) { corte = i; break; }
    }
    const code = corte < 0 ? rest : rest.slice(0, corte).replace(/\s+$/, "");
    const nodes = [ind].concat(yamlCode(code));
    if (corte >= 0) nodes.push(" ", h("span", { class: "y-c" }, rest.slice(corte)));
    return nodes;
  }
  function yamlView(text) {
    const lines = text.replace(/\r\n?/g, "\n").replace(/\n+$/, "").split("\n");
    const info = lines.map((l) => { const m = l.match(/^(\s*)(\S.*)$/); return { ind: m ? m[1].length : -1, body: m ? m[2] : "" }; });
    const esFiltro = new Array(lines.length).fill(false);
    let dentro = false;
    info.forEach((L, i) => {
      if (L.ind < 0 || L.body.startsWith("#")) return;
      const key = L.body.match(/^([\w*.-]+):/);
      if (L.ind <= 2 && key) dentro = L.ind === 2 && key[1].startsWith("filter_");
      else if (L.ind === 0) dentro = false;
      esFiltro[i] = dentro;
    });
    let sigue = false;
    for (let i = info.length - 1; i >= 0; i--) {
      const L = info[i];
      if (L.ind < 0) continue;
      if (L.body.startsWith("#")) { esFiltro[i] = sigue && L.ind === 2; continue; }
      const key = L.body.match(/^([\w*.-]+):/);
      sigue = !!(key && L.ind === 2 && key[1].startsWith("filter_"));
    }
    return h("div", { class: "yaml", tabindex: "0", "aria-label": "Código de la regla Sigma" }, lines.map((l, i) =>
      h("div", { class: "yl" + (esFiltro[i] ? " yl--f" : "") }, h("span", { class: "yl__n" }, String(i + 1)), h("span", { class: "yl__c" }, yamlLine(l)))));
  }

  function condTokens(cond) { return cond.match(/\(|\)|(?:1|all)\s+of\s+[\w*]+|[\w*]+/g) || []; }
  function globRe(p) { return new RegExp("^" + p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$"); }
  function bloqueResumen(b) { return b.campos.map((c) => c.campo + (c.mods.length ? "|" + c.mods.join("|") : "") + " (" + c.valores.length + ")").join(" · "); }

  function cardCondicion(R) {
    const toks = condTokens(R.condicion), piezas = [];
    toks.forEach((t, i) => {
      const low = t.toLowerCase();
      if (low === "and" || low === "or" || low === "not") { piezas.push(h("span", { class: "cond__op" }, low.toUpperCase())); return; }
      if (t === "(" || t === ")") { piezas.push(h("span", { class: "cond__op" }, t)); return; }
      const grupo = t.match(/^(1|all)\s+of\s+([\w*]+)$/);
      const negado = i > 0 && toks[i - 1].toLowerCase() === "not";
      if (grupo) {
        const re = globRe(grupo[2]);
        const n = R.bloques.filter((b) => re.test(b.nombre)).length;
        piezas.push(h("div", { class: "cond__b" + (negado ? " cond__b--not" : "") }, h("b", null, t), h("span", null, n + " bloques (" + (grupo[1] === "1" ? "basta uno" : "todos") + ")")));
        return;
      }
      const b = R.bloques.find((x) => x.nombre === t);
      piezas.push(h("div", { class: "cond__b" }, h("b", null, t), h("span", null, b ? bloqueResumen(b) : "")));
    });
    return card({ title: "Condición", sub: "Cómo se combinan los bloques" }, h("div", { class: "cond" }, piezas),
      h("p", { class: "muted", style: { margin: "10px 0 0", fontSize: "12px" } }, "Un evento alerta si cumple todas las selecciones y ningún filter_* lo excluye."));
  }

  function cardFiltros(R) {
    const base = D.escenarios.baseline, inc = D.escenarios.incidente;
    const filtros = R.bloques.filter((b) => b.tipo === "filtro");
    const propio = (e) => e.excluido_por.filter((x) => x.indexOf(R.clave + "/") === 0);
    const malos = inc.eventos.filter((e) => propio(e).length).length;
    if (!filtros.length) {
      const candidatos = base.eventos.filter((e) => e.evals.some((x) => x.regla === R.clave && x.candidato)).length;
      return card({ title: "Exclusiones de falsos positivos", sub: "Esta regla no tiene bloques filter_*" },
        emptyState("shield", "Sin exclusiones", candidatos
          ? plural(candidatos, "evento del baseline cumple", "eventos del baseline cumplen") + " la selección de esta regla y no hay filtro que los descarte."
          : "Ningún evento legítimo del baseline cumple su selección, así que no hace falta excluir nada. Si aparece un caso legítimo, se agrega un bloque filter_* con valores exactos."));
    }
    return card({ title: "Exclusiones de falsos positivos", sub: plural(filtros.length, "bloque", "bloques") + " filter_*, cada uno con valores exactos",
      footer: malos ? malos + " evento(s) del ataque quedan excluidos por un filtro: revisar." : "Ningún evento del ataque queda excluido por un filtro: las excepciones no tapan al atacante." },
      filtros.map((f) => {
        const evs = base.eventos.filter((e) => e.excluido_por.indexOf(R.clave + "/" + f.nombre) >= 0);
        return h("div", { class: "fx" },
          h("div", { class: "fx__h" }, h("code", null, f.nombre), pill("accent", plural(evs.length, "evento excluido", "eventos excluidos"), "shield")),
          f.campos.map((c) => h("div", { class: "fx__f" }, h("b", null, c.campo + (c.mods.length ? "|" + c.mods.join("|") : "")), " = " + c.valores.map((v) => df(v)).join("  |  "))),
          evs.length ? h("div", { class: "chips", style: { marginTop: "8px" } }, evs.map((e) => h("button", { class: "chip", title: e.lab.scenario || "", onclick: () => openAny(e.id) }, e.id + (e.lab.scenario ? " · " + e.lab.scenario : "")))) : null);
      }));
  }

  function tile(ev) {
    const k = outKey(ev);
    return h("button", { class: "tile tile--" + k, "data-ev": ev.id, onclick: () => openAny(ev.id) },
      h("div", { class: "tile__h" }, h("span", { class: "tile__id" }, ev.id), outPill(k)),
      h("div", { class: "tile__t ell mono" }, df(ev.resumen)),
      h("div", { class: "tile__s" }, razon(ev)));
  }
  function cardTiles() {
    const inc = D.escenarios.incidente.eventos, base = D.escenarios.baseline.eventos, todos = inc.concat(base);
    const cuenta = (k) => todos.filter((e) => outKey(e) === k).length;
    const opciones = [["todos", "Todos", todos.length]].concat(["TP", "FN", "EXC", "TN", "OOS"].filter((k) => cuenta(k)).map((k) => [k, OUT[k].label, cuenta(k)]));
    const pasa = (e) => state.fEvt === "todos" || outKey(e) === state.fEvt;
    const grupo = (titulo, lista) => {
      const sel = lista.filter(pasa);
      return sel.length ? [h("h3", { class: "dsec__t", style: { margin: "14px 0 8px" } }, titulo + " · " + sel.length), h("div", { class: "tiles" }, sel.map(tile))] : null;
    };
    return card({ title: "Resultado evento por evento", sub: plural(todos.length, "evento", "eventos") + " del laboratorio frente al conjunto de reglas",
      actions: filterChips(opciones, state.fEvt, (v) => { state.fEvt = v; render(); }, "Filtrar por resultado") },
      grupo("Ataque", inc), grupo("Benigno", base));
  }

  function viewDeteccion() {
    if (!D.reglas.some((r) => r.clave === state.rule)) state.rule = D.reglas[0].clave;
    const R = ruleByKey(state.rule), lvl = SEV[R.nivel] || ["—", ""];
    const M = D.metricas.por_regla.find((m) => m.regla === R.clave);
    const selector = filterChips(D.reglas.map((r) => [r.clave, r.clave]), state.rule, (v) => { state.rule = v; render(); }, "Regla Sigma");
    const cab = card({ title: R.titulo, sub: "Sigma · " + (R.logsource.product || "") + " / " + (R.logsource.category || "") + " · " + R.archivo },
      h("p", { class: "ink2", style: { whiteSpace: "pre-line", maxWidth: "96ch", margin: "0 0 12px" } }, R.descripcion),
      h("dl", { class: "kv" },
        h("dt", null, "ID"), h("dd", { class: "mono" }, R.id),
        h("dt", null, "Estado"), h("dd", null, pill("warn", R.estado || "—", "", "pill--mono")),
        h("dt", null, "Nivel"), h("dd", null, pill(lvl[1], lvl[0], "alert", "pill--mono")),
        h("dt", null, "Autor"), h("dd", null, (R.autor || "—") + " · " + R.fecha),
        h("dt", null, "Etiquetas"), h("dd", null, h("span", { class: "chips" }, R.tags.map((t) => h("span", { class: "chip" }, t)))),
        M ? [h("dt", null, "En el laboratorio"), h("dd", null, plural(M.sobre_ataque, "alerta", "alertas") + " sobre el ataque · " + plural(M.sobre_benignos, "alerta", "alertas") + " sobre benignos · " + plural(M.excluidos, "candidato descartado", "candidatos descartados") + " por un filtro")] : null,
        h("dt", null, "Referencias"), h("dd", { class: "mono" }, R.referencias.map((r) => h("div", null, r)))));
    const yaml = card({ title: "Regla Sigma", sub: R.archivo + " · las líneas resaltadas con una barra a la izquierda son bloques filter_* (exclusiones de falsos positivos)",
      actions: h("button", { class: "btn", onclick: () => copyText(R.yaml) }, icon("copy", 14), "Copiar") }, yamlView(R.yaml));
    const roadmap = card({ title: "Roadmap (no implementado)", sub: "Reglas y telemetría que cerrarían los puntos ciegos", footer: "Fuente: README.md, sección Roadmap" },
      h("ol", { class: "acts" }, D.docs.roadmap.map((t) => h("li", null, h("span", null, inline(t))))));
    return [
      pageHead("Reglas de detección", "Elige una regla para ver cómo decide y qué excepciones tiene", selector),
      cab,
      h("div", { class: "grid" }, h("div", { class: "s7 stack" }, yaml), h("div", { class: "s5 stack" }, cardCondicion(R), cardFiltros(R))),
      cardTiles(),
      h("div", { class: "grid" }, h("div", { class: "s6 stack" }, cardCiegos()), h("div", { class: "s6 stack" }, roadmap))];
  }

  /* ===================== 13. vista: indicadores ===================== */
  function filaIoc(f) {
    const valor = f.tipo === "sha256" || f.tipo === "ruta" ? f.valor : df(f.valor);
    return h("tr", null,
      h("td", null, h("span", { class: "chip chip--ghost", style: { whiteSpace: "nowrap" } }, TIPO[f.tipo] || f.tipo)),
      h("td", null, h("div", { style: { display: "flex", alignItems: "center", gap: "6px" } }, h("span", { class: "mono", style: { overflowWrap: "anywhere" } }, valor), copyBtn(() => valor, "Copiar indicador"))),
      h("td", null, iocPill(f.veredicto)),
      h("td", { class: "ink2" }, df(f.detalle) || "—"),
      h("td", null, h("span", { class: "chips" }, f.eventos.map((id) => evChip(id)))));
  }
  function viewIndicadores() {
    const S = scen(), fichas = S.iocs;
    const cnt = (fn) => fichas.filter(fn).length;
    const tipos = Array.from(new Set(fichas.map((f) => f.tipo)));
    const opciones = [["todos", "Todos", fichas.length]].concat(tipos.map((t) => [t, TIPO[t] || t, cnt((f) => f.tipo === t)]));
    const tbody = h("tbody");
    const contador = h("span", null);
    function llenar() {
      const q = state.qIoc.trim().toLowerCase();
      const filas = fichas.filter((f) => (state.fIoc === "todos" || f.tipo === state.fIoc) && (!q || (f.valor + " " + f.detalle).toLowerCase().includes(q)));
      tbody.replaceChildren.apply(tbody, filas.length ? filas.map(filaIoc) : [h("tr", null, h("td", { colspan: 5, class: "muted", style: { textAlign: "center", padding: "22px" } }, "Ningún indicador coincide con el filtro."))]);
      contador.textContent = "Mostrando " + filas.length + " de " + fichas.length + " indicadores";
    }
    const buscar = h("label", { class: "field" }, icon("search", 15),
      h("input", { type: "search", placeholder: "Filtrar por valor o detalle", "aria-label": "Filtrar indicadores", value: state.qIoc, oninput: (e) => { state.qIoc = e.target.value; llenar(); } }));
    llenar();
    const sinFicha = cnt((f) => ["desconocido", "revisar", "interna"].indexOf(f.veredicto) >= 0);
    const kp = h("div", { class: "kpis kpis--4" },
      kpi("accent", "Indicadores", String(fichas.length), "extraídos de " + S.eventos.length + " eventos", "target"),
      kpi(cnt((f) => f.veredicto === "malicious") ? "critical" : "good", "Maliciosos", String(cnt((f) => f.veredicto === "malicious")), "según la intel local", "alert"),
      kpi(cnt((f) => f.veredicto === "suspicious") ? "serious" : "good", "Sospechosos", String(cnt((f) => f.veredicto === "suspicious")), "según la intel local", "alert"),
      kpi("", "Sin ficha o por revisar", String(sinFicha), "desconocidos, internos o rutas a revisar", "info"));
    const tabla = h("table", { class: "tbl tbl--auto" },
      h("thead", null, h("tr", null, ["Tipo", "Indicador", "Veredicto", "Detalle", "Eventos"].map((t) => h("th", null, t)))), tbody);
    return [
      pageHead("Indicadores de compromiso", "Extraídos automáticamente de la telemetría y enriquecidos con la base local"),
      kp,
      card({ title: "Indicadores", sub: state.defang ? "IP, dominios y URL en formato defang para evitar clics accidentales" : "Defang desactivado: se muestran los valores reales del laboratorio",
        actions: h("div", { class: "page__a" }, filterChips(opciones, state.fIoc, (v) => { state.fIoc = v; render(); }, "Filtrar por tipo"), buscar), flush: true, footer: contador },
        h("div", { class: "tblw" }, tabla)),
      h("div", { class: "note" }, h("b", null, "Límite: "), df(D.meta.intel) + " Un indicador sin ficha no es inocente, solo desconocido.")];
  }

  /* ===================== 14. vista: caso ===================== */
  function renderBlocks(bloques) {
    return bloques.map((b) => {
      switch (b.t) {
        case "h3": return h("h3", null, inline(b.x));
        case "p": return h("p", null, inline(b.x));
        case "cita": return h("div", { class: "note", style: { margin: "0 0 10px" } }, inline(b.x));
        case "ul": return h("ul", null, b.items.map((i) => h("li", null, inline(i))));
        case "ol": return h("ol", { start: b.inicio }, b.items.map((i) => h("li", null, inline(i))));
        case "code": return h("pre", { class: "codebox", style: { marginBottom: "10px" } }, df(b.x));
        case "tabla": return h("div", { class: "tblw", style: { margin: "0 0 12px", border: "1px solid var(--line)", borderRadius: "8px" } },
          h("table", { class: "tbl tbl--auto" },
            h("thead", null, h("tr", null, b.filas[0].map((c) => h("th", null, inline(c))))),
            h("tbody", null, b.filas.slice(1).map((r) => h("tr", null, r.map((c) => h("td", null, inline(c))))))));
        default: return null;
      }
    });
  }

  function viewCaso() {
    const S = scen(), T = S.triage, inc = S.clave === "incidente", doc = D.docs.inc;
    const head = pageHead(inc ? doc.titulo : "Triage del baseline benigno", inc ? "Informe del analista y triage automático del mismo caso" : "Resultado del triage automático sobre actividad legítima");
    const acciones = card({ title: "Acciones recomendadas por el triage", sub: "Las genera automation/triage_enricher.py según el veredicto y los indicadores" },
      h("ol", { class: "acts" }, T.acciones.map((a) => h("li", null, h("span", null, inline(a))))));
    if (!inc) {
      const top = h("div", { class: "grid" }, h("div", { class: "s5 stack" }, cardVeredicto(S, true)), h("div", { class: "s7 stack" }, acciones));
      return [head, top, card({ title: "Informe del analista" }, emptyState("file", "Este escenario no tiene informe de incidente",
        "El baseline es actividad legítima: el triage lo clasifica como benigno y no se abre caso. El informe INC-001 corresponde al escenario del incidente."))];
    }
    const cabecera = doc.secciones.find((s) => !s.titulo);
    const nombradas = doc.secciones.filter((s) => s.titulo);
    const idx = Math.min(state.caso, nombradas.length - 1);
    const corto = (t) => t.replace(/\s*\(.*\)\s*$/, "");
    const tabs = filterChips(nombradas.map((s, i) => [i, corto(s.titulo)]), idx, (v) => { state.caso = v; render(); }, "Secciones del informe");
    const tablaCab = cabecera && cabecera.bloques.find((b) => b.t === "tabla");
    const otrosCab = cabecera ? cabecera.bloques.filter((b) => b.t !== "tabla") : [];
    const archivo = archivoDe("incidente") ? archivoDe("incidente").ruta : "incident-reports/INC-001-triage.md";
    const ficha = tablaCab ? card({ title: "Ficha del caso", sub: "Cabecera de " + archivo },
      h("dl", { class: "kv" }, tablaCab.filas.slice(1).map((r) => [h("dt", null, inline(r[0])), h("dd", null, inline(r.slice(1).join(" | ")))]))) : null;
    const top = h("div", { class: "grid" }, h("div", { class: "s5 stack" }, cardVeredicto(S, true), ficha), h("div", { class: "s7 stack" }, acciones));
    return [head, top,
      card({ title: "Informe del analista", sub: archivo },
        otrosCab.length ? h("div", { class: "doc", style: { marginBottom: "12px" } }, renderBlocks(otrosCab)) : null,
        h("div", { style: { margin: "4px 0 14px" } }, tabs),
        h("div", { class: "doc" }, h("h3", null, nombradas[idx].titulo), renderBlocks(nombradas[idx].bloques)))];
  }

  /* ===================== 15. teclado y arranque ===================== */
  function onKey(e) {
    trapFocus(e);
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const tag = e.target && e.target.tagName ? e.target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || tag === "select") { if (e.key === "Escape") e.target.blur(); return; }
    if (e.key === "Escape") { if (!el.modal.hidden) closeAbout(); else if (state.sel) closeDrawer(); return; }
    if (!el.modal.hidden) return;
    if (/^[1-7]$/.test(e.key)) { go(VIEWS[Number(e.key) - 1].id); return; }
    if (e.key === "d" || e.key === "D") { toggleDefang(); return; }
    if (e.key === "?") { openAbout(); return; }
    if (state.sel && (e.key === "ArrowDown" || e.key === "ArrowUp")) { e.preventDefault(); navEvent(e.key === "ArrowDown" ? 1 : -1); }
  }
  function hashView() {
    try { return (location.hash || "").replace(/^#/, ""); } catch (err) { return ""; }
  }
  function boot() {
    buildShell();
    const inicial = hashView();
    if (VIEWS.some((v) => v.id === inicial)) state.view = inicial;
    window.addEventListener("hashchange", () => {
      const id = hashView();
      if (VIEWS.some((v) => v.id === id) && id !== state.view) { state.view = id; stopPlay(); render(); }
    });
    document.addEventListener("keydown", onKey);
    window.addEventListener("resize", hideTip);
    render();
  }
  boot();
})();
