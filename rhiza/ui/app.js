/* Rhiza – Oberfläche (ohne Framework). Daten nur aus /api (Pi-hole-v6-kompatibel + /api/rhiza).
   Sicherheit: Inhalte aus DNS-Daten nur als Text (textContent), Sitzung per X-FTL-SID-Header
   aus sessionStorage – kein Cookie nötig, damit kein CSRF-Weg. */
"use strict";

const nf = new Intl.NumberFormat(LOC);
const pf = new Intl.NumberFormat(LOC, { maximumFractionDigits: 1 });
const STATUS = {
  upstream: ["Ab Root", "b-upstream"], forward: ["Weitergeleitet", "b-upstream"], cache: ["Cache", "b-cache"], local: ["Lokal", "b-local"],
  special: ["Umgehungsschutz", "b-special"], stale: ["Stale", "b-stale"], servfail: ["SERVFAIL", "b-servfail"],
  blocked: ["Gefiltert", "b-blocked"], service: ["Dienst gesperrt", "b-service"],
  rewritten: ["Umgeschrieben", "b-rewritten"], error: ["Fehler", "b-error"], geo: ["Land gesperrt", "b-blocked"],
  curfew: ["Sperrzeit", "b-blocked"],
};
const WHY = {
  upstream: ["Keine Regel greift", "Nicht im Cache → Rekursion ab den Root-Servern"],
  forward: ["Keine Regel greift", "Nicht im Cache → an einen Upstream-DNS-Server weitergeleitet (Menü Auflösung)"],
  cache: ["Keine Regel greift", "Antwort aus dem Cache"],
  local: ["Eigener Eintrag, DHCP-Name (Kea) oder lokale Zone", "Kein Kontakt nach draußen"],
  special: ["Sonder-Domain (Umgehungsschutz)", "Wird immer lokal beantwortet"],
  stale: ["Zuständige Server nicht erreichbar", "Abgelaufener Eintrag als Notnagel (RFC 8767)"],
  servfail: ["Auflösung fehlgeschlagen"], error: ["Interner Fehler – siehe Log"],
  blocked: ["Filterregel greift – vor der Auflösung, kein Kontakt nach draußen"],
  service: ["Gesperrter Dienst – vor der Auflösung, kein Kontakt nach draußen"],
  rewritten: ["Umschreibung ($dnsrewrite oder hosts-Eintrag)"],
  geo: ["Länder-Sperre (Weltkarte)", "Adresse liegt in einem gesperrten Land – nach der Auflösung gefiltert"],
  curfew: ["Zeitfilter: Sperrzeit für diese Gruppe bzw. dieses Gerät", "Vor der Auflösung, kein Kontakt nach draußen"],
};
const PILLS = [
  ["alle", "Alle", null], ["gefiltert", "Gefiltert", ["blocked", "service", "geo", "curfew"]],
  ["erlaubt", "Erlaubt", ["upstream", "forward", "cache", "stale"]], ["lokal", "Lokal", ["local", "rewritten", "special"]],
  ["fehler", "Fehler", ["servfail", "error"]],
];

let SID = sessionStorage.getItem("rhiza-sid");
let timer = null;
/* Eingebettet in die OPNsense-Oberfläche (Plugin os-rhiza, embed.html im iframe): kein eigenes Menü, keine eigene
   Anmeldung – Anfragen gehen über OPNsenses API (/api/rhiza/proxy/call, OPNsense-Sitzung + CSRF) an Rhizas Unix-Socket.
   Änderungen immer als POST mit X-Rhiza-Method, damit OPNsense auch PATCH auf CSRF prüft. */
const EMBED = document.documentElement.dataset.embed === "opnsense";
const ASSET = EMBED ? "/ui/js/rhiza/" : "/";
/* view.html (z. B. in IP-Symcon eingebettet): nur die Weltkarte, nur lesen – Anmeldung per Lese-Schlüssel ?k=
   (Einstellungen → Einbetten), gesendet als X-Rhiza-View. Kein Menü, kein Anmeldefenster. */
const VIEW = document.documentElement.dataset.embed === "view";
const VKEY = VIEW ? (new URLSearchParams(location.search).get("k") || "") : "";

/* „? Hilfe“ oben rechts: öffnet die Anleitung (anleitung.pdf) an der Stelle der Seite. Die Sprungmarken sind
   Überschriften mit {#id} in docs/anleitung.md – beim Umbenennen beide Seiten ändern (Test prüft). */
const HELP = {
  uebersicht: "seite-uebersicht", abfragen: "seite-query-log", auffaellig: "seite-auffaellig",
  empfang: "seite-empfang", umschreibungen: "seite-umschreibungen", zeitfilter: "seite-zeitfilter",
  filter: "seite-filter", dienste: "seite-dienste", aufloesung: "seite-aufloesung", weltkarte: "seite-weltkarte",
  clients: "seite-clients", cache: "seite-cache", domain: "seite-domain", einstellungen: "seite-einstellungen",
  update: "seite-update",
};
function helpUpdate(page) {
  if (VIEW) return;
  let a = document.getElementById("help-link");
  if (!a) {
    a = el("a", { id: "help-link", class: "help-link", target: "_blank", rel: "noopener",
      title: "Anleitung (PDF) an dieser Stelle öffnen", text: "? Hilfe" });
    document.body.append(a);
  }
  // gleiche Versionskennung wie app.js (OPNsense hält /ui/js/ 50 h im Browser-Cache)
  const s = document.querySelector('script[src*="app.js"]');
  const v = s && s.src.includes("?") ? "?" + s.src.split("?")[1] : "";
  a.href = ASSET + "anleitung.pdf" + v + "#" + (HELP[page] || "einsteiger");
}

/* Rechtsklick auf ein Feld → „? Hilfe zu …“: öffnet die Anleitung (Teil 7) bei genau diesem Feld. Welche Zeile,
   steht in hilfe.json (baut contrib/tools/anleitung_pdf.py aus docs/einstellungen.md: je Seite Karten + Felder mit
   Sprungmarke). Zuordnung über die Wörter von Feld, Zeile und Karte – überall: Felder, Texte, Tabellen, Links, Menü
   links, Dialoge; ohne Treffer die Seite. Umschalt + Rechtsklick und markierter Text: normales Menü des Browsers. */
let HELP_STOP = new Set();                       // Füllwörter – kommen mit hilfe.json („stop“)
let helpIndex = null;
function helpWords(t) {
  const n = t.toLowerCase().replace(/ä/g, "ae").replace(/ö/g, "oe").replace(/ü/g, "ue").replace(/ß/g, "ss");
  return n.split(/[^a-z0-9]+/).filter((w) => w.length > 2 && !HELP_STOP.has(w));
}
function helpGerman(t) {                         // Englisch angezeigt → deutscher Text fürs Vergleichen
  if (!window.RHIZA_EN || document.documentElement.lang !== "en") return t;
  if (!helpGerman.rev) helpGerman.rev = new Map(Object.entries(window.RHIZA_EN).map(([k, v]) => [v.trim(), k]));
  return helpGerman.rev.get(t.trim()) || t;
}
function ownText(node) {                         // Text eines Elements ohne Eingabefelder darin
  let t = "";
  for (const c of node.childNodes) {
    if (c.nodeType === 3) t += c.nodeValue + " ";
    else if (c.nodeType === 1 && !c.matches("input, textarea, select, button")) t += ownText(c) + " ";
  }
  return t.replace(/\s+/g, " ").trim();
}
function helpContext(target) {
  // label = Beschriftung des Feldes selbst, near = Überschriften der Zeile, weak = Beschreibung/Beispiel/Gruppe,
  // heads = Karte/Dialog
  const label = [], near = [], weak = [], heads = [];
  const push = (arr, t) => { if (t && t.length < 200) arr.push(helpGerman(t)); };
  const c0 = (arr) => arr.length > 0;
  push(label, target.getAttribute("aria-label"));
  push(label, target.getAttribute("title"));
  push(weak, target.getAttribute("placeholder"));          // Beispiele („…/acme-client/…“) zählen wenig
  if (target.matches("button, .btn, strong, label, th, h3, h4")) push(label, target.textContent.trim());
  else if (!target.matches("input, textarea, select")) {    // Text, Kachel, Zelle: der angeklickte Text selbst
    const own = ownText(target);
    if (own && own.length < 80) push(label, own);
    const tile = target.closest(".kpi, .chip, .pill, .stat, td, th");
    if (tile && tile !== target) push(near, ownText(tile).slice(0, 80));
  }
  const lab = target.closest("label");               // umschließendes <label>: oft mit Beschreibung → eine Stufe tiefer
  if (lab) push(c0(label) ? near : label, ownText(lab));
  let n = target, depth = 0;
  while (n && n !== document.body && !n.matches(".card, dialog, section, main") && depth < 5) {
    if (n.matches("label, .cs-row, .form-row, tr, li, .row, .field")) {
      for (const s of n.querySelectorAll("strong, b, legend, th, .lbl")) push(depth < 3 ? near : weak, ownText(s));
      push(weak, ownText(n).slice(0, 160));
    }
    let p = n.previousElementSibling;           // Zwischenüberschrift einer Gruppe (z. B. „Normale Antworten“)
    for (let i = 0; p && i < 8; i++, p = p.previousElementSibling) if (p.matches(".cs-group, h3, h4, legend")) { push(weak, p.textContent.trim()); break; }
    n = n.parentElement; depth++;
  }
  const card = target.closest(".card, dialog, section");
  if (card) {
    const h = card.querySelector("h2, h3, legend, .dlg-title");
    if (h) push(heads, h.textContent.trim().replace(/\s*(nichts gesperrt|\d+ von \d+ gesperrt|\d+ aktiv|\d+ Geräte?)$/, ""));
    push(heads, card.getAttribute("aria-label"));
  }
  return { label, near, weak, heads };
}
function helpFind(page, target) {
  const pg = helpIndex && helpIndex.pages && helpIndex.pages[page];
  if (!pg) return null;
  const c = helpContext(target);
  const set = (a) => new Set(a.flatMap(helpWords));
  const lw_ = set(c.label), nw = set(c.near), ww = set(c.weak), hw = set(c.heads);
  const ov = (words, st) => words.length ? words.filter((w) => st.has(w)).length / words.length : 0;
  const both = (a, b) => Math.max(ov(a, b), ov([...b], new Set(a)));      // Teil in Ganzem, in beide Richtungen
  // „Speichern“, „Anwenden“ …: kein eigenes Feld – dann die Karte, in der der Knopf steht
  const generic = new Set(helpIndex.generic || []);
  const plainBtn = target.matches("button, .btn") && [...lw_].every((w) => generic.has(w));
  let best = null, bs = 0;
  for (const [text, id, ci] of plainBtn ? [] : pg.fields) {
    const fw = helpWords(text);
    if (!fw.length) continue;
    let sc = 0;
    for (const w of fw) sc += lw_.has(w) ? 1 : nw.has(w) ? 0.6 : (ww.has(w) || hw.has(w)) ? 0.3 : 0;
    sc /= fw.length;
    const sw = fw.includes("schalter") && target.matches('input[type="checkbox"], [role="switch"]');
    if (!sw && !fw.some((w) => lw_.has(w) || nw.has(w))) continue;   // ohne Treffer in Beschriftung/Zeile: nicht dieses Feld
    sc += 0.3 * both(helpWords(ci >= 0 ? pg.cards[ci][0] : ""), hw);
    if (sw) sc += 0.5;                            // Schalter: Zeile „Schalter …“ der Karte
    if (sc > bs) { bs = sc; best = { label: text, id }; }
  }
  if (best && bs >= 0.5) return best;
  let cbest = null, cs = 0;
  for (const [title, id] of pg.cards) {
    const sc = both(helpWords(title), hw) + 0.3 * ov(helpWords(title), new Set([...lw_, ...nw]));
    if (sc > cs) { cs = sc; cbest = { label: title, id }; }
  }
  return cbest && cs >= 0.5 ? cbest : null;
}
function helpUrl(id) {
  const a = document.getElementById("help-link");
  return (a ? a.href.split("#")[0] : ASSET + "anleitung.pdf") + "#" + id;
}
function helpMenuClose() { const m = document.getElementById("help-menu"); if (m) m.remove(); }
function navLabel(a) {                           // „Empfang“ aus dem Menüpunkt (ohne Unterzeile und Nummer)
  const t = a.querySelector(".nav-txt");
  return (t ? t.firstChild.nodeValue : a.textContent).trim();
}
async function helpMenu(ev) {
  if (VIEW || ev.shiftKey || ev.target.closest("#help-menu, #help-link")) return;
  if (String(window.getSelection() || "").trim()) return;      // markierter Text: Kopieren übers normale Menü
  const nav = ev.target.closest(".nav-item[data-page]");       // Menüpunkt links: Hilfe zu dieser Seite
  const page = nav ? nav.dataset.page : (location.hash.replace(/^#\//, "") || "uebersicht").split("?")[0];
  if (!HELP[page]) return;
  ev.preventDefault();
  helpMenuClose();
  if (!helpIndex) {
    try {
      const v = (document.getElementById("help-link")?.href.split("anleitung.pdf")[1] || "").split("#")[0];
      helpIndex = await (await fetch(ASSET + "hilfe.json" + v)).json();
      HELP_STOP = new Set(helpIndex.stop || []);
    } catch (e) { helpIndex = {}; }
  }
  // genau: Feld > Karte > Seite (überall gibt es mindestens die Seite)
  const h1 = document.querySelector("main h1");
  const hit = nav ? { label: navLabel(nav), id: HELP[page] }
    : (ev.target.closest("main, dialog") && !ev.target.closest(".page-head h1") && helpFind(page, ev.target))
      || { label: h1 ? h1.textContent.trim() : page, id: HELP[page] };
  const go = (id) => () => { helpMenuClose(); window.open(helpUrl(id), "_blank", "noopener"); };
  const items = [el("button", { type: "button", onclick: go(hit.id) }, "? Hilfe zu ", el("b", { text: "„" + hit.label + "“", "data-notr": "" }))];
  if (hit.id !== HELP[page]) items.push(el("button", { type: "button", onclick: go(HELP[page]) }, "? Hilfe zu dieser Seite"));
  const pg = helpIndex.pages && helpIndex.pages[page];
  if (pg) items.push(el("button", { type: "button", onclick: go(pg.sec) }, nav ? "Alle Einstellungen dazu" : "Alle Einstellungen dieser Seite"));
  items.push(el("small", { text: "Umschalt + Rechtsklick = Menü des Browsers" }));
  const m = el("div", { id: "help-menu", class: "help-menu", role: "menu" }, items);
  document.body.append(m);
  const r = m.getBoundingClientRect();
  m.style.left = Math.min(ev.clientX, innerWidth - r.width - 8) + "px";
  m.style.top = Math.min(ev.clientY, innerHeight - r.height - 8) + "px";
  m.querySelector("button").focus();
}
document.addEventListener("contextmenu", helpMenu);
document.addEventListener("click", (e) => { if (!e.target.closest("#help-menu")) helpMenuClose(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") helpMenuClose(); });
addEventListener("hashchange", helpMenuClose);

function apiFetch(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (VIEW) {
    headers["X-Rhiza-View"] = VKEY;
    return fetch("/api" + path, { ...opts, headers, cache: "no-store", credentials: "omit" });
  }
  if (!EMBED) {
    if (SID && !headers["X-FTL-SID"]) headers["X-FTL-SID"] = SID;
    return fetch("/api" + path, { ...opts, headers, cache: "no-store", credentials: "omit" });
  }
  const method = (opts.method || "GET").toUpperCase();
  if (method !== "GET") {
    headers["X-Rhiza-Method"] = method;
    let csrf = "";
    try { csrf = window.parent.rhizaCsrf || ""; } catch (e) { /* anderer Ursprung */ }
    headers["X-CSRFToken"] = csrf;
  }
  return fetch("/api/rhiza/proxy/call?p=" + encodeURIComponent("/api" + path),
    { ...opts, method: method === "GET" ? "GET" : "POST", headers, cache: "no-store", credentials: "same-origin" });
}

function opnsenseLogin() {
  // OPNsense-Sitzung abgelaufen: ganze Seite neu laden -> OPNsense zeigt seine Anmeldung
  try { window.top.location.reload(); } catch (e) { location.reload(); }
}

/* ------------------------------------------------------------------ Helfer */
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of kids.flat()) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}
const svg = (html) => { const t = document.createElement("template"); t.innerHTML = html; return t.content.firstChild; };
const hhmm = (ts) => new Date(ts * 1000).toLocaleTimeString(LOC, { hour: "2-digit", minute: "2-digit" });
const hms = (ts) => new Date(ts * 1000).toLocaleTimeString(LOC);
const ms = (s) => { const v = s * 1000; return v < 10 ? pf.format(v) + " ms" : nf.format(Math.round(v)) + " ms"; };
const pct = (a, b) => (b ? pf.format(a / b * 100) : "0") + " %";

async function api(path, opts = {}) {
  const r = await apiFetch(path, { ...opts, headers: { "Content-Type": "application/json" } });
  if (EMBED && r.status === 401) { opnsenseLogin(); throw new Error("auth"); }       // OPNsense-Sitzung weg
  if (EMBED && r.status === 403) throw new Error("OPNsense lehnt ab (Berechtigung oder CSRF) – Seite neu laden");
  if (VIEW && (r.status === 401 || r.status === 403)) throw new Error("Lese-Schlüssel ungültig oder Einbetten in Rhiza aus (Einstellungen → Einbetten)");
  if (r.status === 401) { SID = null; sessionStorage.removeItem("rhiza-sid"); showLogin(); throw new Error("auth"); }
  const data = r.status === 204 ? null : await r.json();
  if (!r.ok) throw new Error((data && data.error && (data.error.hint || data.error.message)) || r.status);
  return data;
}

function setMain(...nodes) {
  // null/undefined/false weglassen – replaceChildren macht sonst den Text „null“ daraus
  const m = document.getElementById("main");
  m.replaceChildren(...nodes.flat().filter((n) => n !== null && n !== undefined && n !== false));
}

function fail(e) {
  if (e && e.message === "auth") return;
  setMain(el("div", { class: "card" }, el("h2", { text: "Fehler" }),
    el("p", { class: "muted", text: String(e && e.message || e) }),
    e && e.stack ? el("pre", { class: "mono client-sub", text: String(e.stack).split("\n").slice(0, 4).join("\n") }) : null));
}

// Unerwartete Fehler sichtbar machen (sonst bleibt die Seite in manchen Browsern einfach leer)
function showJsError(text) {
  const m = document.getElementById("main");
  if (!m || m.querySelector(".js-error")) return;
  m.prepend(el("div", { class: "chip chip-bad js-error", role: "alert", text: "Fehler in der Oberfläche: " + text }));
}
window.addEventListener("error", (ev) => showJsError(`${ev.message} (${(ev.filename || "").split("/").pop()}:${ev.lineno}:${ev.colno})`));
window.addEventListener("unhandledrejection", (ev) => { if (!(ev.reason && ev.reason.message === "auth")) showJsError(String(ev.reason && (ev.reason.stack || ev.reason.message) || ev.reason)); });

/* ------------------------------------------------------------------ Anmeldung */
function showLogin(msg) {
  clearInterval(timer);
  const lo = document.getElementById("logout");
  if (lo) lo.hidden = true;
  const err = el("p", { class: "err", role: "alert", text: msg || "" });
  const pw = el("input", { type: "password", name: "password", autocomplete: "current-password", required: true });
  const form = el("form", { class: "card login", onsubmit: async (ev) => {
    ev.preventDefault();
    err.textContent = "";
    try {
      const r = await fetch("/api/auth", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: pw.value }), credentials: "omit" });
      const d = await r.json();
      if (r.status === 429) { err.textContent = "Zu viele Fehlversuche – bitte eine Minute warten."; return; }
      if (!d.session || !d.session.valid) { err.textContent = "Passwort falsch."; pw.select(); return; }
      SID = d.session.sid;
      if (SID) sessionStorage.setItem("rhiza-sid", SID);
      route();
    } catch (e) { err.textContent = "Keine Verbindung zu Rhiza."; }
  } },
    el("h1", { text: "Anmelden" }),
    el("label", {}, "Passwort", pw), err,
    el("button", { class: "btn btn-primary", type: "submit", text: "Anmelden" }));
  setMain(form);
  pw.focus();
}

document.getElementById("logout")?.addEventListener("click", async () => {
  try { await api("/auth", { method: "DELETE" }); } catch (e) { /* egal */ }
  SID = null; sessionStorage.removeItem("rhiza-sid"); showLogin("Abgemeldet.");
});

/* ------------------------------------------------------------------ Übersicht */
async function pageOverview() {
  const [sum, hist, topB, topC, st, topA, anom] = await Promise.all([
    api("/stats/summary"), loadTimeline(), api("/stats/top_domains?blocked=true&count=50"),
    api("/stats/top_clients?count=50"), api("/rhiza/status"), api("/stats/top_domains?blocked=false&count=50" + (topSort() === "out" ? "&sort=out" : "")),
    api("/rhiza/anomalies").catch((e) => { if (e.message === "auth") throw e; return null; })]);
  const q = sum.queries;
  const rs = sum.rhiza.status;

  const head = el("header", { class: "page-head" },
    el("div", {}, el("h1", { text: "Übersicht" }),
      el("p", {}, "Letzte 24 Stunden · Stand " + hhmm(st.now) + " · ",
        el("a", { href: "#/update", class: "muted", title: "Update", text: "Version " + st.version }))),
    blockingControl(st.blocking));

  const chips = el("section", { class: "chips", "aria-label": "Systemstatus" });
  if (st.update && st.update.available) chips.append(el("a", { class: "chip chip-warn", href: "#/update" },
    el("span", { class: "dot dot-warn", "aria-hidden": "true" }), `Update ${st.update.available} verfügbar`));
  const t = st.selftest;
  if (t) {
    const ok = t.status === "OK";
    chips.append(el("div", { class: "chip " + (ok ? "chip-ok" : "chip-bad"), title: t.details.join("\n") },
      el("span", { class: "dot " + (ok ? "dot-ok" : "dot-bad"), "aria-hidden": "true" }),
      `Leitung ${ok ? "OK" : t.status} · Selbsttest ${hhmm(t.time)}`));
  } else {
    chips.append(el("div", { class: "chip" }, el("span", { class: "dot dot-off", "aria-hidden": "true" }),
      "Leitungs-Selbsttest noch nicht gelaufen"));
  }
  const f = st.features;
  chips.append(el("div", { class: "chip", text: ["Rekursion ab Root", f.qname_minimization && "QNAME-Minimierung",
    f.case_randomization && "0x20", f.rebind_protection && "Rebind-Schutz"].filter(Boolean).join(" · ") }));
  chips.append(el("div", { class: "chip", text: `Cache ${nf.format(st.cache.entries)} Einträge` }));
  if (st.filter) chips.append(el("div", { class: "chip", text: `${nf.format(sum.gravity.domains_being_blocked)} Regeln aktiv` }));

  const resolved = rs.cache + rs.upstream;
  const kpi = (label, value, note, dot) => el("div", { class: "card kpi" },
    el("span", { class: "kpi-label" }, dot ? el("span", { class: "dot " + dot, "aria-hidden": "true" }) : null, label),
    el("span", { class: "kpi-value", text: value }), el("span", { class: "kpi-note", text: note }));
  const kpis = el("section", { class: "grid-kpi", "aria-label": "Kennzahlen" },
    kpi("Anfragen", nf.format(q.total), q.total / 86400 >= 0.1
      ? `≈ ${pf.format(q.total / 86400)} pro Sekunde im Schnitt` : `≈ ${nf.format(Math.round(q.total / 24))} pro Stunde im Schnitt`),
    kpi("Gefiltert", nf.format(q.blocked), `${pct(q.blocked, q.total)} aller Anfragen`, "dot-warn"),
    kpi("Aus dem Cache", resolved ? pct(rs.cache, resolved) : "–",
      `${nf.format(rs.stale)} davon „stale“ · ${nf.format(rs.local)} lokal beantwortet`, "dot-ok"),
    kpi("Ø Auflösung ab Root", sum.rhiza.upstream_ms ? ms(sum.rhiza.upstream_ms / 1000) : "–",
      `${nf.format(rs.upstream)} Anfragen ohne Cache-Treffer`),
    outKpi(sum.rhiza.out));

  function outKpi(o) {
    if (!o) return null;
    const missed = (rs.upstream || 0) + (rs.forward || 0), perQ = missed ? o.n / missed : 0;
    return kpi("Wirklich nach draußen", nf.format(o.n),
      `Fragen an ${nf.format(o.servers)} Server` + (perQ ? ` · ${pf.format(perQ)} je Anfrage` : "")
        + (o.fails ? ` · ${nf.format(o.fails)} ohne Antwort` : ""));
  }
  setMain(head, chips, kpis, chartCard(hist),
    el("section", { class: "grid-3" }, topDomainsCard("Meist aufgerufen", topA.domains, null, "fill-ok", true),
      topDomainsCard("Meist gefiltert", topB.domains, "gefiltert", ""), topClientsCard(topC.clients),
      reasonsCard(rs), anom ? anomaliesCard(anom) : null));
}

/* „Auffällig“ (stündliche Durchsicht, rhiza/anomaly.py): Gerät fragt einen Namen sehr oft, Name scheitert oft,
   neues Gerät, Antworten in neuem Land; neue MAC in Kea sofort (alle 30 s) – letzte 7 Tage, Klick = Query-Log, „ausblenden“ = nie wieder melden. */
const ANOM_KIND = { fire: "fragt oft", servfail: "scheitert", device: "neues Gerät", country: "neues Land", dhcp: "neues Gerät (DHCP)", vlan: "Netzwechsel",
  back: "wieder da", gone: "gegangen" };
function anomaliesCard(a) {
  const card = el("div", { class: "card" });
  const call = (path, body, method = "POST") => async () => {
    try { const d = await api(path, { method, body: JSON.stringify(body) }); card.replaceWith(anomaliesCard(d)); }
    catch (e) { fail(e); }
  };
  const when = (ts) => new Date(ts * 1000).toLocaleString(LOC, { weekday: "short", hour: "2-digit", minute: "2-digit" });
  const list = a.events.length ? el("ol", { class: "toplist scroll anom-list" }, a.events.map((e) => el("li", {},
    el("a", { class: "toplink", href: qlHref(["device", "dhcp", "vlan", "back", "gone"].includes(e.kind) ? e.client : e.kind === "fire" ? e.name : e.name || e.client),
      title: "Im Query-Log ansehen" },
      el("div", { class: "toprow" }, el("span", { class: "name" }, el("span", { text: e.text }), el("br"),
        el("span", { class: "client-sub", text: `${ANOM_KIND[e.kind] || e.kind} · ${when(e.ts)}` + (e.watch ? " · überwachtes Netz" : "") })))),
    a.editable ? el("button", { type: "button", class: "btn btn-small", text: "ausblenden",
      "aria-label": "Nicht mehr melden: " + e.text, onclick: call("/rhiza/anomalies/ignore", { key: e.key }) }) : null)))
    : el("p", { class: "empty", text: a.enabled ? "Nichts Auffälliges in den letzten 7 Tagen." : "Durchsicht ist aus." });
  card.append(el("h2", {}, "Auffällig ", el("span", { class: "cat-count", text: "7 Tage" })), list,
    el("div", { class: "anom-foot" },
      location.hash.split("?")[0] !== "#/auffaellig" ? el("a", { class: "btn btn-small", href: "#/auffaellig", text: "Einstellungen" }) : null,
      a.editable ? el("button", { type: "button", class: "btn btn-small", text: "jetzt prüfen", onclick: call("/rhiza/anomalies/check", {}) }) : null,
      a.ignored.length && a.editable ? el("button", { type: "button", class: "btn btn-small", text: `${nf.format(a.ignored.length)} ausgeblendete wieder zeigen`,
        onclick: call("/rhiza/anomalies", { ignore: [] }, "PUT") }) : null),
    el("p", { class: "note", text: a.checked_at ? "Zuletzt geprüft " + hhmm(a.checked_at) : "Erste Durchsicht 5 min nach dem Start." }),
    a.dhcp ? el("p", { class: "note", text: "Neue Geräte per DHCP (Kea): sofort, alle 30 s geprüft." }) : null);
  return card;
}

function blockingControl(b) {
  const label = b.enabled ? "Filter an" : (b.timer ? `Filter aus · noch ${Math.ceil(b.timer / 60)} min` : "Filter aus");
  const set = (blocking, t) => async () => {
    try { await api("/dns/blocking", { method: "POST", body: JSON.stringify({ blocking, timer: t }) }); route(); }
    catch (e) { fail(e); }
  };
  const group = el("div", { class: "seg", role: "group", "aria-label": "Filter schalten" },
    el("span", { class: "chip " + (b.enabled ? "chip-ok" : "chip-warn") },
      el("span", { class: "dot " + (b.enabled ? "dot-ok" : "dot-warn"), "aria-hidden": "true" }), label));
  if (b.enabled) {
    group.append(el("button", { type: "button", onclick: set(false, 300), text: "5 min aus" }),
      el("button", { type: "button", onclick: set(false, 3600), text: "1 h aus" }));
  } else {
    group.append(el("button", { type: "button", onclick: set(true, null), text: "Wieder an" }));
  }
  return group;
}

/* Verlauf als Linien (15.12.2026, statt Balken): Kacheln = Summe und Anteil im sichtbaren Zeitraum und zugleich Schalter der
   Linie (je Browser gemerkt). Cache | nach draußen | lokal | gefiltert teilen die Anfragen auf (durchgezogen); „gibt es nicht“
   und „Fehler“ sind Antworten quer dazu (gestrichelt). Letzter Abschnitt gestrichelt = läuft noch.
   Ein Zustand (vl.from/vl.to) für alles: Ziehen, Leiste, Mausrad-Zoom und die Felder Von/Bis ändern dasselbe Fenster und
   zeigen es alle an. Farben per dataviz-Validator auf #171B22 geprüft (alle Paare). */
const VL_SERIES = [["total", "Anfragen"], ["cache", "Cache"], ["out", "nach draußen"], ["local", "lokal"],
  ["blocked", "gefiltert"], ["nx", "gibt es nicht"], ["fail", "Fehler"]];
// Knopf, Beschreibung, Schritt in Sekunden, Zahl der Schritte; „custom“ = eigener Zeitraum
const VL_SPANS = { min: ["Minuten", "letzte 10 Minuten", 10, 60], hour: ["Stunde", "letzte Stunde", 60, 60], custom: ["Eigener", ""],
  day: ["Tag", "letzte 24 Stunden", 3600, 24], week: ["Woche", "letzte 7 Tage", 3600, 168],
  month: ["Monat", "letzte 30 Tage", 86400, 30], year: ["Jahr", "letzte 365 Tage", 86400, 365] };
const VL_STEP = { 5: "Anfragen je 5 Sekunden", 10: "Anfragen je 10 Sekunden", 60: "Anfragen pro Minute", 300: "Anfragen je 5 Minuten",
  600: "Anfragen je 10 Minuten", 1800: "Anfragen je 30 Minuten", 3600: "Anfragen pro Stunde", 10800: "Anfragen je 3 Stunden",
  21600: "Anfragen je 6 Stunden", 86400: "Anfragen pro Tag" };
const VL_MIN = 120;                                                    // kleinstes Fenster: 2 Minuten
const vl = (() => {
  let v = {};
  try { v = JSON.parse(localStorage.getItem("rhiza-verlauf")) || {}; } catch (e) { /* egal */ }
  return { span: VL_SPANS[v.span] && v.span !== "custom" ? v.span : "day", off: new Set(Array.isArray(v.off) ? v.off : []),
    from: 0, to: 0, step: 3600, skew: 0, old: null, ro: null, wheelOut: 0 };
})();
const vlSave = () => {                                                 // eigener Zeitraum gilt nur, bis die Seite neu geladen wird
  try { localStorage.setItem("rhiza-verlauf", JSON.stringify({ span: vl.span === "custom" ? "day" : vl.span, off: [...vl.off] })); } catch (e) { /* egal */ }
};
const vlNow = () => Date.now() / 1000 + vl.skew;                       // Uhr von Rhiza, nicht die des Browsers
// Mausrad außerhalb des Diagramms = die Seite rollt gerade; läuft sie unter die Maus, soll nicht plötzlich gezoomt werden
document.addEventListener("wheel", (e) => { if (!(e.target.closest && e.target.closest(".vl-plot"))) vl.wheelOut = Date.now(); }, { passive: true, capture: true });

function vlPreset() {                                                  // Fenster der festen Zeiträume, endet jetzt
  if (vl.span === "custom") return;
  const [, , step, n] = VL_SPANS[vl.span], now = vlNow(), d = new Date(now * 1000);
  if (step === 86400) vl.from = new Date(d.getFullYear(), d.getMonth(), d.getDate() - n + 1) / 1000;
  else if (step === 3600) vl.from = new Date(d.getFullYear(), d.getMonth(), d.getDate(), d.getHours()) / 1000 - (n - 1) * 3600;
  else vl.from = (Math.floor(now / step) - n + 1) * step;
  vl.to = now; vl.step = step;
}
function vlStep(len) {                                                 // eigener Zeitraum: Schritt behalten, solange er passt
  const n = len / vl.step;
  return n >= 20 && n <= 200 ? vl.step : Number(Object.keys(VL_STEP).find((s) => len / s <= 150) || 86400);
}
async function vlFetch() {
  const d = await api("/rhiza/timeline?" + new URLSearchParams({ from: vl.from.toFixed(3), to: vl.to.toFixed(3), step: vl.step }));
  vl.skew = d.now - Date.now() / 1000;
  return d;
}
async function loadTimeline() {
  // Monat/Jahr ändern sich langsam und kosten mehr – bei der Aktualisierung alle 15 s höchstens alle 5 min neu
  const o = vl.old;
  if (o && o.span === vl.span && ["month", "year"].includes(vl.span) && Date.now() - o.at < 300000) return o.d;
  vlPreset();
  let d = await vlFetch();
  if (vl.span !== "custom" && !vlSpans(d).includes(vl.span)) {         // Aufbewahrung kürzer bzw. Protokoll aus
    vl.span = vl.span === "min" ? "hour" : "day"; vlPreset(); d = await vlFetch();
  }
  vl.old = { d, span: vl.span, at: Date.now() };
  return d;
}
const vlSpans = (d) => Object.keys(VL_SPANS).filter((k) => ({ min: d.log_from !== null, week: d.keep_hours > 24, month: d.keep_hours > 168,
  year: d.keep_hours > 720 })[k] !== false);

function vlTicks(max) {                                                // runde Schritte, 4–6 Linien
  const raw = Math.max(1, max) / 5, p = 10 ** Math.floor(Math.log10(raw));
  const st = Math.max(1, [1, 2, 2.5, 5, 10].map((m) => m * p).find((x) => x >= raw && x % 1 === 0) || 1);
  return Array.from({ length: Math.ceil(Math.max(1, max) / st) + 1 }, (_, i) => i * st);
}
function vlTimes(from, to, n) {                                        // runde Uhrzeiten/Tage/Monate (Ortszeit), höchstens n
  const st = [5, 10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200].find((s) => (to - from) / s <= n), out = [];
  const a = new Date(from * 1000), y = a.getFullYear(), mo = a.getMonth(), day = a.getDate();
  const put = (d, label) => { const t = d / 1000; if (t >= from && t <= to) out.push([t, label]); return t <= to; };
  if (st) {
    for (let i = 0; ; i++) {
      const mid = new Date(y, mo, day + i), k0 = Math.max(0, Math.floor((from - mid / 1000) / st) - 1);
      for (let k = k0; k * st < 86400; k++) {
        const d = new Date(y, mo, day + i, 0, 0, k * st);
        if (!put(d, k === 0 ? vlDay(d / 1000) : st < 60 ? hms(d / 1000) : hhmm(d / 1000))) return out;
      }
    }
  }
  const ds = [1, 2, 7, 14].find((s) => (to - from) / 86400 / s <= n);
  if (ds) { for (let i = 0; put(new Date(y, mo, day + i * ds), vlDay(new Date(y, mo, day + i * ds) / 1000)); i++); return out; }
  const ms = [1, 2, 3, 6, 12].find((s) => (to - from) / 2629800 / s <= n) || 12;
  for (let i = 0; ; i += ms) { const d = new Date(y, mo + i, 1); if (!put(d, d.toLocaleDateString(LOC, { month: "short" }))) return out; }
}
function vlPath(pts) {                                                 // weiche Linie ohne Überschwingen (monoton, Fritsch–Carlson)
  if (pts.length < 2) return "";
  const n = pts.length, dx = [], k = [], m = [];
  for (let i = 0; i < n - 1; i++) { dx[i] = Math.max(1e-6, pts[i + 1][0] - pts[i][0]); k[i] = (pts[i + 1][1] - pts[i][1]) / dx[i]; }
  m[0] = k[0]; m[n - 1] = k[n - 2];
  for (let i = 1; i < n - 1; i++) m[i] = k[i - 1] * k[i] <= 0 ? 0 : 2 * k[i - 1] * k[i] / (k[i - 1] + k[i]);
  let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
  for (let i = 0; i < n - 1; i++) d += `C${[pts[i][0] + dx[i] / 3, pts[i][1] + m[i] * dx[i] / 3, pts[i + 1][0] - dx[i] / 3,
    pts[i + 1][1] - m[i + 1] * dx[i] / 3, pts[i + 1][0], pts[i + 1][1]].map((x) => x.toFixed(1)).join(",")}`;
  return d;
}
const vlDay = (ts, o) => new Date(ts * 1000).toLocaleDateString(LOC, o || { day: "2-digit", month: "2-digit" });
const VL_WD = { weekday: "short", day: "2-digit", month: "2-digit" };
function vlWhen(p, step) {
  if (step === 86400) return vlDay(p.ts, { ...VL_WD, year: "numeric" });
  return `${vlDay(p.ts, VL_WD)} · ${step < 60 ? hms(p.ts) : hhmm(p.ts)}` + (step <= 60 ? "" : `–${hhmm(p.end)}`);
}
function vlLocal(ts, sec) {                                            // Wert für <input type="datetime-local">
  const d = new Date(ts * 1000), z = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}T${z(d.getHours())}:${z(d.getMinutes())}` + (sec ? ":" + z(d.getSeconds()) : "");
}

function chartCard(d) {
  const shown = () => VL_SERIES.filter(([k]) => !vl.off.has(k));
  const live = (p) => p.end > d.now;                                   // Abschnitt läuft noch – sein Punkt sitzt bei „jetzt“
  const time = (p) => live(p) ? Math.max(p.ts, d.now) : p.ts;
  const inside = () => d.points.filter((p) => p.ts >= vl.from && p.ts < vl.to && p.total !== null);
  const limits = () => [Math.min(d.data_from || vlNow() - 3600, vlNow() - 3600), vlNow()];       // so weit reicht Schieben/Zoomen
  let cur = null, frame = 0, wait = 0, seq = 0;

  /* ---- Fenster ändern: einzige Stelle für Ziehen, Leiste, Mausrad, Knöpfe und Felder ---- */
  function view(from, to) {
    const [lo, hi] = limits(); bad.textContent = "";
    // unter 10-Minuten-Schritten braucht es das Protokoll – davor höchstens auf 1 Stunde hinein
    const min = d.log_from !== null && from >= d.log_from ? VL_MIN : 3600;
    let len = to - from;
    if (len < min) { const c = (from + to) / 2; len = min; from = c - len / 2; }
    len = Math.min(len, Math.max(hi - lo, 3600));
    from = Math.max(Math.min(from, hi - len), Math.min(lo, hi - len));
    vl.span = "custom"; vl.from = from; vl.to = from + len; vl.step = vlStep(len);
    if (d.log_from === null || from < d.log_from) vl.step = Math.max(600, vl.step);
    paint();
    clearTimeout(wait); wait = setTimeout(load, 160);
  }
  const pan = (sec) => view(vl.from + sec, vl.to + sec);
  const zoom = (f, at) => view(at - (at - vl.from) * f, at + (vl.to - at) * f);
  async function load() {
    const n = ++seq;
    try {
      const x = await vlFetch();
      if (n !== seq || !card.isConnected) return;
      d = x; vl.old = { d, span: vl.span, at: Date.now() }; paint();
    } catch (e) { if (n === seq) fail(e); }
  }
  async function preset(k) {
    if (k === "custom") { vl.span = k; paint(); fromIn.focus(); return; }
    clearTimeout(wait);
    vl.span = k; vl.old = null; vlPreset(); vlSave(); paint(); await load();
  }
  const paint = () => { if (!frame) frame = requestAnimationFrame(() => { frame = 0; draw(); labels(); }); };

  /* ---- Diagramm ---- */
  const box = el("div", { class: "vl-plot", tabindex: "0", role: "group",
    "aria-label": "Verlauf – Pfeiltasten: Werte, Umschalt + Pfeile: verschieben, Plus/Minus: Zoom" });
  const tip = el("div", { class: "tooltip", hidden: true });
  const geom = { L: 52, R: 12, T: 10, B: 26, W: 0, H: 0 };
  const tAt = (cx) => vl.from + (cx - box.getBoundingClientRect().left - geom.L) / (geom.W - geom.L - geom.R) * (vl.to - vl.from);
  let hover = () => {};

  function draw() {
    const W = box.clientWidth, H = W < 560 ? 220 : 300, { L, R, T, B } = geom;
    if (!W) return;
    geom.W = W; geom.H = H;
    const on = shown(), x = (t) => L + (W - L - R) * (t - vl.from) / (vl.to - vl.from);
    // sichtbare Punkte und je einer daneben, damit die Linien bis an den Rand laufen
    const all = d.points.filter((p) => p.total !== null), i0 = all.findIndex((p) => time(p) >= vl.from);
    let i1 = all.length; while (i1 > 0 && time(all[i1 - 1]) > vl.to) i1--;
    const pts = i0 < 0 ? [] : all.slice(Math.max(0, i0 - 1), i1 + 1), see = pts.filter((p) => time(p) >= vl.from && time(p) <= vl.to);
    const ticks = vlTicks(Math.max(0, ...on.flatMap(([k]) => (see.length ? see : pts).map((p) => p[k])))), top = ticks[ticks.length - 1];
    const y = (v) => T + (H - T - B) * (1 - v / top);
    const g = svgNode("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, class: "vl-svg", role: "img",
      "aria-label": `${VL_STEP[d.step]}, ${vlTitle()}: ${on.map((s) => s[1]).join(", ")}` });
    const clip = svgNode("clipPath", { id: "vl-clip" }); clip.append(svgNode("rect", { x: L - 5, y: 0, width: W - L - R + 10, height: H - B + 5 }));
    const lines = svgNode("g", { "clip-path": "url(#vl-clip)" });
    const text = (tx, ty, t, anchor) => { const e = svgNode("text", { x: tx, y: ty, "text-anchor": anchor }); e.textContent = t; g.append(e); };
    g.append(clip);
    for (const t of ticks) {
      g.append(svgNode("line", { x1: L, x2: W - R, y1: y(t), y2: y(t), class: t ? "vl-grid" : "vl-base" }));
      text(L - 8, y(t) + 4, nf.format(t), "end");
    }
    for (const [t, label] of vlTimes(vl.from, vl.to, Math.max(2, Math.floor((W - L - R) / 64)))) {
      g.append(svgNode("line", { x1: x(t), x2: x(t), y1: H - B, y2: H - B + 4, class: "vl-base" }));
      text(Math.min(W - 20, Math.max(L, x(t))), H - 6, label, "middle");
    }
    for (const [k] of [...on].reverse()) {                             // „Anfragen“ zuletzt = obenauf
      const line = pts.map((p) => [x(time(p)), y(p[k]), live(p)]);
      if (!line.length) continue;
      const done = line.filter((q) => !q[2]);
      if (line.length > 1 && k !== "nx" && k !== "fail")
        lines.append(svgNode("path", { d: `${vlPath(line)}L${line[line.length - 1][0].toFixed(1)},${y(0)}L${line[0][0].toFixed(1)},${y(0)}Z`, class: "vl-area vl-" + k }));
      if (done.length > 1) lines.append(svgNode("path", { d: vlPath(done), class: "vl-line vl-" + k }));
      if (line.length > 1 && line[line.length - 1][2]) lines.append(svgNode("path", { d: vlPath(line.slice(-2)), class: "vl-line vl-now vl-" + k }));
      if (see.length <= 31) for (const q of line) lines.append(svgNode("circle", { cx: q[0], cy: q[1], r: 3, class: "vl-dot vl-" + k }));
    }
    const cross = svgNode("g", { class: "vl-cross" }); g.append(lines, cross);
    hover = (t) => {                                                   // t = Zeit unter der Maus -> nächster Punkt
      const p = t === null || !see.length ? null : see.reduce((a, b) => Math.abs(time(b) - t) < Math.abs(time(a) - t) ? b : a);
      cur = p ? time(p) : null;
      cross.replaceChildren(); tip.hidden = !p;
      if (!p) return;
      const px = x(time(p));
      cross.append(svgNode("line", { x1: px, x2: px, y1: T, y2: H - B }));
      for (const [k] of on) cross.append(svgNode("circle", { cx: px, cy: y(p[k]), r: 4.5, class: "vl-dot vl-" + k }));
      tip.replaceChildren(el("b", { text: vlWhen(p, d.step) }), live(p) ? el("span", { class: "muted", text: " · läuft noch" }) : "",
        el("div", { class: "vl-tip" }, on.map(([k, label]) => [el("i", { class: "vl-key vl-" + k }), el("span", { text: label }),
          el("span", { class: "num", text: nf.format(p[k]) }), el("span", { class: "num muted", text: k === "total" ? "" : pct(p[k], p.total) })]).flat()));
      const w = tip.offsetWidth;
      tip.style.left = Math.max(0, px + 14 + w > W ? px - 14 - w : px + 14) + "px"; tip.style.top = T + "px";
    };
    hover.step = (n) => {
      const i = cur === null ? (n < 0 ? see.length : -1) : see.findIndex((p) => time(p) === cur);
      const p = see[Math.max(0, Math.min(see.length - 1, i + n))]; if (p) hover(time(p));
    };
    box.replaceChildren(g, tip); tip.hidden = true;
    if (cur !== null && !drag) hover(cur);
  }

  /* ---- Maus, Finger, Tasten ---- */
  const ptr = new Map(); let drag = null;
  box.addEventListener("pointerdown", (e) => {
    if (e.button) return;
    ptr.set(e.pointerId, e.clientX); box.setPointerCapture(e.pointerId);
    const xs = [...ptr.values()];
    drag = { from: vl.from, to: vl.to, x: xs[0], moved: false, pinch: xs.length === 2 ? { d: Math.max(20, Math.abs(xs[0] - xs[1])), at: tAt((xs[0] + xs[1]) / 2) } : null };
    hover(tAt(e.clientX));
  });
  box.addEventListener("pointermove", (e) => {
    if (!drag || !ptr.has(e.pointerId)) { if (e.pointerType === "mouse") hover(tAt(e.clientX)); return; }
    ptr.set(e.pointerId, e.clientX);
    const xs = [...ptr.values()];
    if (drag.pinch && xs.length === 2) {                               // zwei Finger: Zoom um die Mitte
      const f = drag.pinch.d / Math.max(20, Math.abs(xs[0] - xs[1])), at = drag.pinch.at;
      drag.moved = true; view(at - (at - drag.from) * f, at + (drag.to - at) * f);
      return;
    }
    const dx = e.clientX - drag.x;
    if (!drag.moved && Math.abs(dx) < 4) return;
    drag.moved = true; box.classList.add("grab"); tip.hidden = true; cur = null;
    const sec = dx / (geom.W - geom.L - geom.R) * (drag.to - drag.from);
    view(drag.from - sec, drag.to - sec);
  });
  const up = (e) => {
    ptr.delete(e.pointerId); box.classList.remove("grab");
    drag = ptr.size ? { from: vl.from, to: vl.to, x: [...ptr.values()][0], moved: true, pinch: null } : null;
  };
  box.addEventListener("pointerup", up); box.addEventListener("pointercancel", up);
  box.addEventListener("pointerleave", () => { if (!drag) hover(null); });
  box.addEventListener("blur", () => { if (!drag) hover(null); });
  box.addEventListener("wheel", (e) => {
    if (e.ctrlKey && !e.deltaY) return;
    if (Date.now() - vl.wheelOut < 400) { vl.wheelOut = Date.now(); return; }        // Seite rollt gerade durch
    const unit = e.deltaMode === 1 ? 33 : e.deltaMode === 2 ? 300 : 1, dx = (e.shiftKey && !e.deltaX ? e.deltaY : e.deltaX) * unit;
    const dy = e.shiftKey ? 0 : e.deltaY * unit, len = vl.to - vl.from, [lo, hi] = limits();
    if (Math.abs(dx) > Math.abs(dy)) { e.preventDefault(); pan(dx / (geom.W - geom.L - geom.R) * len); return; }
    if (dy > 0 && len >= hi - lo - 1) { vl.wheelOut = Date.now(); return; }          // schon alles zu sehen: Seite weiterrollen
    e.preventDefault();
    zoom(Math.exp(Math.max(-240, Math.min(240, dy)) * 0.002), Math.max(vl.from, Math.min(vl.to, tAt(e.clientX))));
  }, { passive: false });
  box.addEventListener("keydown", (e) => {
    const len = vl.to - vl.from, mid = (vl.from + vl.to) / 2, dir = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (dir && e.shiftKey) pan(dir * len / 4);
    else if (dir) hover.step(dir);
    else if (e.key === "+") zoom(0.6, mid);
    else if (e.key === "-") zoom(1 / 0.6, mid);
    else return;
    e.preventDefault();
  });

  /* ---- Leiste: ganzer Zeitraum mit Daten, Griff = sichtbares Fenster (ziehen = schieben, Ränder = Zoom) ---- */
  const thumb = el("div", { class: "vl-thumb" }, el("i", { class: "vl-grip" }), el("i", { class: "vl-grip" }));
  const bar = el("div", { class: "vl-bar", "aria-hidden": "true", title: "Ziehen: verschieben · an den Rändern ziehen: Zoom" }, thumb);
  let hold = null;
  const full = () => { const [lo, hi] = limits(); return [Math.min(lo, vl.from), Math.max(hi, vl.to)]; };
  bar.addEventListener("pointerdown", (e) => {
    if (e.button) return;
    const [lo, hi] = full(), r = bar.getBoundingClientRect(), t = thumb.getBoundingClientRect(), at = lo + (e.clientX - r.left) / r.width * (hi - lo);
    if (e.clientX < t.left || e.clientX > t.right) { const h = (vl.to - vl.from) / 2; view(at - h, at + h); }
    const edge = e.target.classList.contains("vl-grip") ? (e.target === thumb.firstChild ? "l" : "r") : "";
    hold = { x: e.clientX, from: vl.from, to: vl.to, per: (hi - lo) / r.width, edge };
    bar.setPointerCapture(e.pointerId); e.preventDefault();
  });
  bar.addEventListener("pointermove", (e) => {
    if (!hold) return;
    const sec = (e.clientX - hold.x) * hold.per;
    if (hold.edge === "l") view(Math.min(hold.from + sec, hold.to - VL_MIN), hold.to);
    else if (hold.edge === "r") view(hold.from, Math.max(hold.to + sec, hold.from + VL_MIN));
    else view(hold.from + sec, hold.to + sec);
  });
  for (const t of ["pointerup", "pointercancel"]) bar.addEventListener(t, () => { hold = null; });

  /* ---- Felder und Knöpfe ---- */
  const bad = el("span", { class: "err", "aria-live": "polite" });
  const field = (label) => el("input", { type: "datetime-local", step: "1", "aria-label": label });
  const fromIn = field("Von"), toIn = field("Bis");
  const typed = () => {
    const a = new Date(fromIn.value) / 1000, b = new Date(toIn.value) / 1000;
    if (a < 946684800 || b < 946684800) return;                        // Jahr wird gerade getippt (0002, 0020 …)
    bad.textContent = !a || !b ? "Datum und Uhrzeit fehlen." : a >= b ? "„Bis“ muss nach „Von“ liegen." : a >= vlNow() ? "„Von“ liegt in der Zukunft." : "";
    if (!bad.textContent) view(Math.max(a, Math.min(limits()[0], b - VL_MIN)), Math.min(b, vlNow()));
  };
  fromIn.addEventListener("change", typed); toIn.addEventListener("change", typed);
  const btn = (text, title, fn) => el("button", { type: "button", text, title, "aria-label": title, onclick: fn });
  const mid = () => (vl.from + vl.to) / 2;
  const range = el("div", { class: "vl-range" }, el("label", {}, el("span", { text: "Von" }), fromIn), el("label", {}, el("span", { text: "Bis" }), toIn),
    el("div", { class: "seg seg-small vl-btns", role: "group", "aria-label": "Verschieben und Zoom" },
      btn("‹", "Zurück in der Zeit", () => pan(-(vl.to - vl.from) / 2)), btn("›", "Vor in der Zeit", () => pan((vl.to - vl.from) / 2)),
      btn("−", "Kleiner zoomen: mehr Zeit", () => zoom(1 / 0.6, mid())), btn("+", "Größer zoomen: weniger Zeit", () => zoom(0.6, mid()))), bad);
  const spans = el("div", { class: "seg vl-spans", role: "group", "aria-label": "Zeitraum" }, vlSpans(d).map((k) => {
    const b = btn(VL_SPANS[k][0], k === "custom" ? "Eigener Zeitraum: Von/Bis eintragen, ziehen oder zoomen" : VL_SPANS[k][1], () => preset(k));
    b.dataset.span = k; b.removeAttribute("aria-label");
    return b;
  }));

  /* ---- Kacheln, Überschrift, Fußzeile, Tabelle: immer passend zum sichtbaren Fenster ---- */
  const val = {}, share = {};
  const tiles = el("div", { class: "vl-tiles", role: "group", "aria-label": "Linien ein- und ausschalten" },
    VL_SERIES.map(([k, label]) => {
      val[k] = el("strong", { class: "num" }); share[k] = el("small", { class: "num" });
      const b = el("button", { type: "button", class: "vl-tile vl-" + k, "aria-pressed": String(!vl.off.has(k)), title: "Linie ein- oder ausblenden",
        onclick: () => {
          if (vl.off.has(k)) vl.off.delete(k); else if (shown().length > 1) vl.off.add(k);
          b.setAttribute("aria-pressed", String(!vl.off.has(k))); vlSave(); paint();
        } }, el("span", { class: "vl-name" }, el("i", { class: "vl-key vl-" + k, "aria-hidden": "true" }), el("span", { text: label })), val[k], share[k]);
      return b;
    }),
    el("div", { class: "vl-tile vl-plain" }, el("span", { class: "vl-name" }, el("span", { text: "Geräte" })),
      val.clients = el("strong", { class: "num" }), el("small", { text: "haben gefragt" })));
  const h = el("span"), sub = el("span", { class: "cat-count" }), cap = el("figcaption", { class: "caption" }), tbody = el("tbody");
  const table = el("details", { class: "table-view", ontoggle: () => rows() }, el("summary", { text: "Als Tabelle" }),
    el("div", { class: "vl-table" }, el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Zeit" }), VL_SERIES.map((s) => el("th", { text: s[1] })))), tbody)));
  function rows() {
    if (table.open) tbody.replaceChildren(...inside().reverse().map((p) => el("tr", {}, el("td", { text: vlWhen(p, d.step) }), VL_SERIES.map(([k]) => el("td", { text: nf.format(p[k]) })))));
  }
  function vlTitle() {
    if (vl.span !== "custom") return VL_SPANS[vl.span][1];
    const one = vlDay(vl.from) === vlDay(vl.to), f = vl.to - vl.from < 1800 ? hms : hhmm;
    return vl.to - vl.from > 3 * 86400 ? `${vlDay(vl.from, VL_WD)} – ${vlDay(vl.to, VL_WD)}`
      : `${vlDay(vl.from, VL_WD)} ${f(vl.from)} – ${one ? "" : vlDay(vl.to, VL_WD) + " "}${f(vl.to)}`;
  }
  function labels() {
    const see = inside(), sum = Object.fromEntries(VL_SERIES.map(([k]) => [k, see.reduce((s, p) => s + p[k], 0)]));
    h.textContent = VL_STEP[d.step]; sub.textContent = vlTitle();
    for (const [k] of VL_SERIES) { val[k].textContent = nf.format(sum[k]); share[k].textContent = sum.total ? pct(sum[k], sum.total) : "–"; }
    val.clients.textContent = nf.format(d.clients);
    for (const b of spans.children) b.setAttribute("aria-pressed", String(b.dataset.span === vl.span));
    const sec = vl.to - vl.from < 1800;
    if (document.activeElement !== fromIn) fromIn.value = vlLocal(vl.from, sec);
    if (document.activeElement !== toIn) toIn.value = vlLocal(vl.to, sec);
    const [lo, hi] = full(), a = (vl.from - lo) / (hi - lo) * 100, w = (vl.to - vl.from) / (hi - lo) * 100;
    thumb.style.width = `max(28px, ${w}%)`; thumb.style.left = `min(${a}%, calc(100% - 28px))`;
    const peak = see.reduce((x, p) => (!x || p.total > x.total ? p : x), null);
    const notes = [d.stats_on ? null : "Die Statistik ist ausgeschaltet (Einstellungen → Statistik).",
      peak && peak.total ? `Spitze: ${vlWhen(peak, d.step)} mit ${nf.format(peak.total)} Anfragen.` : "Noch keine Anfragen in diesem Zeitraum.",
      d.data_from && d.data_from > vl.from + d.step && sum.total ? `Daten gibt es erst ab ${vlDay(d.data_from)}, ${hhmm(d.data_from)} Uhr.` : null].filter(Boolean);
    cap.replaceChildren(...notes.map((n) => [el("span", { text: n }), " "]).flat(),
      el("span", { class: "vl-hint", text: "Mausrad: Zoom · Ziehen: verschieben" }));
    rows();
  }

  const card = el("section", { class: "card vl", "aria-labelledby": "verlauf-h" },
    el("div", { class: "chart-head" }, el("h2", { id: "verlauf-h" }, h, " ", sub), spans),
    tiles, el("figure", { class: "fig" }, box, bar, range, cap), table);
  labels();
  if (vl.ro) vl.ro.disconnect();
  let w = 0;
  // erst im nächsten Bild zeichnen – sonst meldet der Browser „ResizeObserver loop“ (Höhe ändert sich beim Zeichnen)
  vl.ro = new ResizeObserver(() => { if (box.clientWidth !== w) { w = box.clientWidth; paint(); } });
  vl.ro.observe(box);
  return card;
}

function barList(items, cls) {
  if (!items.length) return el("p", { class: "empty", text: "Noch nichts." });
  const m = Math.max(...items.map((x) => x.count));
  return el("ol", { class: "toplist" }, items.map((x) => {
    const fill = el("div", { class: "fill " + (cls || "") }); fill.style.width = Math.round(x.count / m * 100) + "%";
    return el("li", {}, el("div", { class: "toprow" },
      el("span", { class: "name mono", text: x.label, title: x.label }),
      el("span", { class: "cnt", text: nf.format(x.count) })),
      el("div", { class: "track", "aria-hidden": "true" }, fill));
  }));
}

/* Klick = Query-Log (18.11.2026): „Meist gefiltert“ -> Anfragen dieser Domain (gefiltert, mit Client je Zeile),
   „Meist aufgerufen“ (erlaubte, 19.11.2026) -> alle Anfragen dieser Domain,
   „Aktivste Clients“ -> nur dieses Gerät, live. Im Query-Log führt ein Klick auf den Client ebenso dorthin. */
const qlHref = (search, filter) => "#/abfragen?" + new URLSearchParams(filter ? { suche: search, filter } : { suche: search });

/* Je 50 Einträge, die Liste rollt in der Karte (19.11.2026). */
/* Sortierung „Meist aufgerufen“: rein (Anzahl) | raus (ins Internet) – je Browser gemerkt (19.11.2026) */
function topSort() { try { return localStorage.getItem("rhiza-top-sort") === "out" ? "out" : "in"; } catch (e) { return "in"; } }
function setTopSort(v) { try { localStorage.setItem("rhiza-top-sort", v); } catch (e) { /* egal */ } route(); }

/* inout: „rein : raus“ je Domain (19.11.2026) – rein = Anfragen der Geräte, raus = davon ins Internet gefragt
   (ab Root oder weitergeleitet); der Rest kam aus Cache oder lokal. */
function topDomainsCard(title, domains, filter, fillClass, inout) {
  if (!domains.length) return el("div", { class: "card" }, el("h2", { text: title }), el("p", { class: "empty", text: "Noch nichts." }));
  const byOut = inout && topSort() === "out";
  const val = (x) => byOut ? (x.rhiza_out || 0) : x.count;
  const m = Math.max(1, ...domains.map(val));
  const sortBtn = (v, label, tip) => el("button", { type: "button", class: "inout-sort" + (topSort() === v ? " on" : ""),
    "aria-pressed": String(topSort() === v), title: tip, text: label, onclick: () => setTopSort(v) });
  const head = inout ? el("div", { class: "card-head" }, el("h2", { text: title }),
    el("span", { class: "inout-legend" },
      sortBtn("in", "rein", "Sortieren nach Anfragen der Geräte"), " : ",
      sortBtn("out", "raus", "Sortieren danach, wie oft Rhiza ins Internet musste (Rest: Cache/lokal)")))
    : el("h2", { text: title });
  const cnt = (x) => !inout ? el("span", { class: "cnt", text: nf.format(x.count) })
    : el("span", { class: "cnt", title: nf.format(x.count) + " Anfragen, " + nf.format(x.rhiza_out || 0) + " davon ins Internet ("
        + (x.count ? Math.round((x.rhiza_out || 0) / x.count * 100) : 0) + " %)" },
      el("span", { text: nf.format(x.count) }), el("span", { class: "out", text: " : " + nf.format(x.rhiza_out || 0) }));
  return el("div", { class: "card" }, head,
    el("ol", { class: "toplist scroll" }, domains.map((x) => {
      const fill = el("div", { class: ("fill " + fillClass).trim() }); fill.style.width = Math.round(val(x) / m * 100) + "%";
      return el("li", {}, el("a", { class: "toplink", href: qlHref(x.domain, filter), title: "Im Query-Log: wer fragt " + x.domain },
        el("div", { class: "toprow" }, el("span", { class: "name mono", text: x.domain }),
          cnt(x)),
        el("div", { class: "track", "aria-hidden": "true" }, fill)));
    })));
}

function topClientsCard(clients) {
  const list = clients.length ? el("ol", { class: "toplist scroll" }, clients.map((c) => el("li", {},
    el("a", { class: "toplink", href: qlHref(c.ip), title: "Im Query-Log nur dieses Gerät beobachten" },
      el("div", { class: "toprow" },
        el("span", { class: "name" }, el("span", { text: c.name ? c.name.split(".")[0] : c.ip }), el("br"),
          el("span", { class: "client-sub", text: c.ip })),
        el("span", { class: "cnt", text: nf.format(c.count) })))))) : el("p", { class: "empty", text: "Noch nichts." });
  return el("div", { class: "card" }, el("h2", { text: "Aktivste Clients" }), list);
}

function reasonsCard(rs) {
  const items = [
    { label: "Filterregeln und Listen", count: rs.blocked },
    { label: "Gesperrte Dienste", count: rs.service },
    { label: "Umgehungsschutz", count: rs.special },
  ];
  const m = Math.max(1, ...items.map((x) => x.count));
  return el("div", { class: "card" }, el("h2", { text: "Gefiltert nach Grund" }),
    el("ol", { class: "toplist" }, items.map((x) => {
      const fill = el("div", { class: "fill" }); fill.style.width = Math.round(x.count / m * 100) + "%";
      return el("li", {}, el("div", { class: "toprow" }, el("span", { text: x.label }),
        el("span", { class: "cnt", text: nf.format(x.count) })),
        el("div", { class: "track track-6", "aria-hidden": "true" }, fill));
    })),
    el("p", { class: "note", text: "Umgehungsschutz: Firefox-DoH, iCloud Private Relay und resolver.arpa werden immer lokal beantwortet." }));
}

/* ------------------------------------------------------------------ Query-Log
   Das Gerüst (Suche, Pillen, Tabelle, Details) wird einmal gebaut; Live-Updates ersetzen nur
   Zeilen und Zähler – Tippen, Fokus und Scrollen werden nicht unterbrochen. */
const ql = { pill: "alle", search: "", rows: [], sel: null, live: true, cursor: null, start: 0, total: 0, ui: null };

function qlQuery(extra) {
  const p = new URLSearchParams({ length: "50" });
  const pill = PILLS.find((x) => x[0] === ql.pill);
  if (pill && pill[2]) p.set("rhiza_status", pill[2].join(","));
  const s = ql.search.trim();
  if (s) {
    if (/^[0-9a-f.:]+$/i.test(s) && /[.:]/.test(s) && /\d/.test(s) && !/[a-z]{2,}/i.test(s)) p.set("client_ip", s + (s.endsWith(".") ? "*" : ""));
    else p.set("q", s);                                   // Domain, Client-ID oder Gerätename
  }
  for (const [k, v] of Object.entries(extra || {})) p.set(k, String(v));
  return "/queries?" + p.toString();
}

const rate = (f) => f >= 0.1 ? `${pf.format(f)} Anfragen/s` : `${pf.format(f * 60)} Anfragen/min`;
const countOf = (rs, keys) => (keys || Object.keys(rs)).reduce((s, k) => s + (rs[k] || 0), 0);

async function pageQueries() {
  if (!ql.ui || !document.contains(ql.ui.root)) buildQueries();
  await refreshQueries(false);
}

async function refreshQueries(keepSel) {
  const [d, sum] = await Promise.all([api(qlQuery()), api("/stats/summary")]);
  ql.rows = d.queries; ql.cursor = d.cursor; ql.start = d.queries.length; ql.total = d.recordsFiltered;
  if (!keepSel || !ql.rows.some((r) => ql.sel && r.id === ql.sel.id)) ql.sel = ql.rows[0] || null;
  updateQueries(sum);
}

function buildQueries() {
  const u = {};
  u.search = el("input", { type: "search", placeholder: "Domain, Gerät, IP oder Client-ID suchen", value: ql.search,
    "aria-label": "Domain, Gerät, IP oder Client-ID suchen" });
  let deb = null;
  u.search.addEventListener("input", () => {
    clearTimeout(deb);
    deb = setTimeout(() => { ql.search = u.search.value; refreshQueries(false).catch(fail); }, 300);
  });
  u.liveDot = el("span", { class: "dot " + (ql.live ? "dot-ok" : "dot-off"), "aria-hidden": "true" });
  u.liveText = el("span", { text: ql.live ? "Live" : "Angehalten" });
  u.live = el("button", { type: "button", class: "live", "aria-pressed": String(ql.live),
    onclick: () => setLive(!ql.live) }, u.liveDot, u.liveText);
  u.pills = PILLS.map(([key, label, keys]) => {
    const num = el("span", { class: "num" });
    const btn = el("button", { type: "button", class: "pill", "aria-pressed": String(ql.pill === key),
      onclick: () => {
        ql.pill = key;
        for (const p of u.pills) p.btn.setAttribute("aria-pressed", String(p.key === key));
        refreshQueries(false).catch(fail);
      } }, label, num);
    return { key, keys, btn, num };
  });
  u.tbody = el("tbody");
  u.empty = el("p", { class: "empty", text: "Keine Anfragen in dieser Auswahl.", hidden: true });
  u.more = el("div", { class: "more" });
  u.detail = el("aside", { class: "card detail", "aria-label": "Details zur Anfrage" });
  const table = el("table", { class: "ql" },
    el("thead", {}, el("tr", {}, ["Zeit", "Client", "Domain", "Typ", "Status", "Cache noch", "Dauer"].map((t) => el("th", { scope: "col", text: t,
      title: t === "Cache noch" ? "So lange kommt die Antwort jetzt noch aus dem Cache, darunter die volle Haltezeit (TTL)" : null })))),
    u.tbody);
  u.root = el("div", { class: "page" },
    el("header", { class: "page-head" },
      el("div", {}, el("h1", { text: "Query-Log" }), el("p", { text: "Jede Anfrage mit Client, Grund und Weg" })),
      u.live),
    el("section", { class: "filters", "aria-label": "Filter" },
      el("label", { class: "search" },
        svg('<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#8E97A6" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>'),
        u.search),
      el("div", { class: "pills", role: "group", "aria-label": "Status" }, u.pills.map((p) => p.btn))),
    el("div", { class: "ql-wrap" },
      el("section", { class: "card ql-table", "aria-label": "Anfragen" }, table, u.empty, u.more), u.detail));
  ql.ui = u;
  setMain(u.root);
}

function setLive(on) {
  const u = ql.ui;
  ql.live = on;
  u.live.setAttribute("aria-pressed", String(on));
  u.liveDot.className = "dot " + (on ? "dot-ok" : "dot-off");
  u.liveText.textContent = on ? "Live" : "Angehalten";
  if (on) refreshQueries(true).catch(fail);
}

function updateQueries(sum) {
  const u = ql.ui;
  const rs = sum.rhiza.status;
  for (const p of u.pills) p.num.textContent = nf.format(countOf(rs, p.keys));
  if (ql.live) u.liveText.textContent = "Live · " + rate(sum.queries.frequency);
  u.tbody.replaceChildren(...ql.rows.map(qlRow));
  u.empty.hidden = ql.rows.length > 0;
  updateMore();
  const id = ql.sel ? ql.sel.id : null;           // Details nur bei anderer Auswahl neu – sonst springt die Eingabe weg
  if (u.detailId !== id) { u.detail.replaceChildren(...detailContent(ql.sel)); u.detailId = id; }
}

function updateMore() {
  const u = ql.ui;
  u.more.replaceChildren();
  if (ql.start >= ql.total) return;
  u.more.append(el("button", { class: "btn", type: "button",
    text: `Ältere laden (${nf.format(ql.total - ql.start)} weitere)`, onclick: async () => {
      try {
        if (ql.live) setLive(false);
        const d = await api(qlQuery({ cursor: ql.cursor, start: ql.start }));
        ql.rows.push(...d.queries); ql.start += d.queries.length;
        u.tbody.append(...d.queries.map(qlRow));
        updateMore();
      } catch (e) { fail(e); }
    } }));
}

function selectRow(r) {
  ql.sel = r;
  for (const tr of ql.ui.tbody.children) tr.classList.toggle("sel", tr.dataset.id === String(r.id));
  for (const b of ql.ui.tbody.querySelectorAll(".t-domain button")) b.setAttribute("aria-pressed", String(b.closest("tr").dataset.id === String(r.id)));
  ql.ui.detail.replaceChildren(...detailContent(r));
  ql.ui.detailId = r.id;
}

function badge(status) {
  const [label, cls] = STATUS[status] || [status, "b-error"];
  return el("span", { class: "badge " + cls, text: label });
}

/* Status anklicken (18.11.2026) -> der Menüpunkt, der darüber entschieden hat. Filter: gleich „Domain prüfen“. */
function statusHref(r) {
  const st = r.rhiza.status, q = new URLSearchParams({ pruefen: r.domain, client: r.client.ip });
  return { blocked: "#/filter?" + q, rewritten: "#/filter?" + q, service: "#/dienste", curfew: "#/zeitfilter",
    geo: "#/weltkarte", local: "#/umschreibungen", upstream: "#/aufloesung", forward: "#/aufloesung",
    servfail: "#/aufloesung", cache: "#/cache?" + new URLSearchParams({ name: r.domain }),
    stale: "#/cache?" + new URLSearchParams({ name: r.domain }) }[st] || null;
}
const STATUS_GO = { blocked: "Filter: welche Regel greift", rewritten: "Filter: welche Regel greift", service: "Gesperrte Dienste",
  curfew: "Zeitfilter", geo: "Weltkarte (Länder-Sperre)", local: "Umschreibungen und eigene Einträge", upstream: "Auflösung",
  forward: "Auflösung", servfail: "Auflösung", cache: "Cache", stale: "Cache" };
/* Wer hat gesperrt? Aus dem Grund im Protokoll: „Filter (HaGeZi Pro): ||x^ (CNAME y)“, „Dienst Samsung: ||x^“,
   „Eigene Regel (Gruppe Kinder): ||x^“, „Land gesperrt: US“, „Zeitfilter: Sperrzeit (Gruppe Kinder)“.
   Ältere Einträge (vor 25.11.2026) haben nur „Filter: …“ ohne Liste. */
function blockedBy(r) {
  const s = (r.rhiza && r.rhiza.reason) || "";
  if (!s || !["blocked", "service", "geo", "curfew", "rewritten"].includes(r.rhiza.status)) return null;
  let rest = s, cname = "";
  const c = rest.match(/ \(CNAME ([^)]+)\)$/);
  if (c) { cname = c[1]; rest = rest.slice(0, c.index); }
  const i = rest.indexOf(": ");
  const head = i > 0 ? rest.slice(0, i) : rest, rule = i > 0 ? rest.slice(i + 2) : "";
  let m;
  if ((m = head.match(/^(?:Filter|Umschreibung) \((.+)\)$/))) return { kind: "Filterliste", name: m[1], rule, cname };
  if (head === "Filter" || head === "Umschreibung") return { kind: "Filterliste", name: "", rule, cname };
  if ((m = head.match(/^Dienst (.+)$/))) return { kind: "Dienst", name: m[1], rule, cname };
  if ((m = head.match(/^Eigene Regel \((.+)\)$/))) return { kind: "Eigene Regel", name: m[1], rule, cname };
  if (head === "Land gesperrt") return { kind: "Land", name: rule, rule: "", cname };
  if (head === "Zeitfilter") return { kind: "Zeitfilter", name: rule.replace(/^Sperrzeit \((.+)\)$/, "$1"), rule: "", cname };
  return { kind: head, name: "", rule, cname };
}
const byText = (b) => b.name ? `${b.kind} ${b.name}` : (b.kind === "Filterliste" ? "Filterregel" : b.kind);

function statusLink(r) {
  const href = statusHref(r);
  return href ? el("a", { class: "badge-link", href, title: "Öffnen: " + STATUS_GO[r.rhiza.status] }, badge(r.rhiza.status))
    : badge(r.rhiza.status);
}

/* Sperren/Freigeben aus dem Query-Log: eine Zeile ||domain^ bzw. @@||domain^ in die eigenen Regeln von Gerät,
   Gruppe oder Standard. Je ausgewählter Anfrage einmal gebaut (Live-Update baut die Details nicht neu). */
function ruleBox(r) {
  const box = el("div", { class: "rule-box" }, el("h3", { text: "Regel für diese Domain" }));
  const dom = el("input", { type: "text", value: r.domain, spellcheck: "false", "aria-label": "Domain (mit Subdomains)" });
  const sel = el("select", { "aria-label": "Für wen" }, el("option", { value: "client:" + r.client.ip,
    text: "nur dieses Gerät (" + (r.client.name ? r.client.name.split(".")[0] : r.client.ip) + ")" }));
  const out = el("div", { class: "check-out", "aria-live": "polite" });
  api("/rhiza/filter/own?client=" + encodeURIComponent(r.client.ip)).then((o) => {
    const f = o.for_client;
    sel.append(el("option", { value: f.group, text: f.group_label + (f.group === "standard" ? " (Geräte ohne Gruppe)" : "") }),
      ...o.groups.filter((g) => `group:${g.id}` !== f.group).map((g) => el("option", { value: `group:${g.id}`, text: "Gruppe " + g.name })),
      ...(f.group !== "standard" ? [el("option", { value: "standard", text: "Standard (Geräte ohne Gruppe)" })] : []));
  }).catch(() => {});
  const go = (action) => async () => {
    out.replaceChildren();
    try {
      const x = await api("/rhiza/filter/own/rule", { method: "POST",
        body: JSON.stringify({ target: sel.value, domain: dom.value.trim(), action }) });
      out.append(el("span", { class: "badge " + (action === "block" ? "b-blocked" : "b-upstream"),
        text: (action === "block" ? "Gesperrt" : "Freigegeben") + " für " + x.label }),
        el("span", { class: "mono", text: x.rule }),
        el("a", { href: "#/filter?" + new URLSearchParams({ ziel: x.target }), text: "Regeln ansehen" }));
    } catch (e) { if (e.message !== "auth") out.append(el("span", { class: "err", text: String(e.message || e) })); }
  };
  box.append(el("div", { class: "rule-row" }, dom, sel),
    el("div", { class: "rule-row" },
      el("button", { type: "button", class: "btn btn-small", text: "Sperren", onclick: go("block") }),
      el("button", { type: "button", class: "btn btn-small", text: "Freigeben", onclick: go("allow") })),
    el("p", { class: "note", text: "Gilt mit Subdomains und vor allen Listen und Diensten. Geräte fragen eine Weile aus ihrem eigenen Cache." }),
    out);
  return box;
}

/* Echter Absender hinter einer Weiterleitung (16.12.2026): gemeldet vom Dienst auf dem Server (contrib/vps). */
function originText(r, full) {
  const o = r.rhiza.origin;
  const place = o.ip === r.client.ip ? "der Server selbst" : [o.city, full ? o.country : o.cc].filter(Boolean).join(", ");
  return [full && o.port ? `${o.ip}:${o.port}` : o.ip, place].filter(Boolean).join(" · ");
}

function qlRow(r) {
  const isSel = !!(ql.sel && ql.sel.id === r.id);
  return el("tr", { class: isSel ? "sel" : null, "data-id": r.id },
    el("td", { class: "t-time", text: hms(r.time) }),
    el("td", {}, el("a", { class: "t-client", href: qlHref(r.client.ip), title: "Nur dieses Gerät beobachten", onclick: (e) => {
      if (location.hash !== e.currentTarget.getAttribute("href")) return;      // gleicher Link: Suche selbst zurücksetzen
      e.preventDefault(); ql.search = r.client.ip; ql.ui.search.value = r.client.ip; refreshQueries(false).catch(fail);
    } },
      el("span", { text: r.client.name ? r.client.name.split(".")[0] : r.client.ip }), el("small", { text: r.client.ip }),
      r.rhiza.origin ? el("small", { class: "t-by", text: r.rhiza.origin.ip === r.client.ip ? "der Server selbst" : "aus " + originText(r), title: "Echter Absender: " + originText(r, true) }) : null)),
    el("td", { class: "t-domain" }, el("button", { type: "button", "aria-pressed": String(isSel),
      text: r.domain, title: r.domain, onclick: () => selectRow(r) })),
    el("td", { class: "t-type", text: r.type }),
    el("td", { class: "t-status" }, statusLink(r), (() => {
      const b = blockedBy(r);
      return b ? el("small", { class: "t-by", text: b.name || byText(b), title: [byText(b), b.rule].filter(Boolean).join(" · ") }) : null;
    })()),
    leftCell(r),
    el("td", { class: "t-ms", text: ms(r.reply.time) }));
}

/* Spalte „Cache noch“ (16.12.2026): Restzeit aus dem Cache von jetzt (nicht vom Zeitpunkt der Anfrage), zählt im Browser weiter.
   cache: {left, ttl} | null = nicht mehr drin | false = kommt nicht aus dem Cache (gesperrt, eigener Eintrag …) */
const span = (s) => {
  s = Math.max(0, Math.round(s));
  if (s < 120) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 172800) { const m = Math.floor(s % 3600 / 60); return `${Math.floor(s / 3600)} h` + (m ? ` ${m} min` : ""); }
  return `${Math.floor(s / 86400)} d`;
};
function leftCell(r) {
  const c = r.rhiza.cache, td = el("td", { class: "t-left" });
  if (!c) {
    td.append(el("span", { class: "faint", text: c === null ? "abgelaufen" : "–",
      title: c === null ? "Nicht mehr im Cache – die nächste Anfrage holt die Antwort neu" : null }));
    return td;
  }
  if (!r.until) r.until = Date.now() / 1000 + c.left;         // beim Laden festhalten, dann läuft die Zeit auch bei „Angehalten“
  td.until = r.until;
  td.append(el("span", { text: span(c.left) }), el("small", { text: `von ${span(c.ttl)}` }));
  return td;
}
setInterval(() => {
  if (!ql.ui || !ql.ui.tbody.isConnected) return;
  const now = Date.now() / 1000;
  for (const td of ql.ui.tbody.querySelectorAll(".t-left")) {
    if (!td.until) continue;
    const left = td.until - now, t = left > 0 ? span(left) : "abgelaufen";
    if (td.firstChild.textContent !== t) td.firstChild.textContent = t;
  }
}, 1000);

function detailContent(r) {
  if (!r) return [el("p", { class: "muted", text: "Keine Anfrage ausgewählt." })];
  const st = r.rhiza.status;
  const why = [...(WHY[st] || [])];
  const b = blockedBy(r);
  if (!b && r.rhiza.reason) why.push(r.rhiza.reason);
  if (r.cname) why.push(`Gesperrt über das CNAME-Ziel ${r.cname}`);
  const by = !b ? [] : [
    el("dt", { text: "Gesperrt von" }),
    el("dd", { text: b.name ? `${b.kind} · ${b.name}` : b.kind === "Filterliste" ? "Filterregel (Liste nicht gespeichert – älterer Eintrag)" : b.kind }),
    ...(b.rule ? [el("dt", { text: "Regel" }), el("dd", { class: "mono", text: b.rule })] : [])];
  return [
    el("div", {}, el("span", { class: "muted", text: "Ausgewählte Anfrage" }), el("h2", { text: r.domain }),
      el("div", { class: "badges" }, statusLink(r), el("span", { class: "badge-o", text: r.type }),
        el("span", { class: "badge-o", text: r.reply.type || "–" }), el("span", { class: "badge-o", text: r.status }))),
    el("dl", {},
      ...by,
      el("dt", { text: "Client" }), el("dd", { text: r.client.name ? `${r.client.name} · ${r.client.ip}` : r.client.ip }),
      ...(r.rhiza.origin ? [el("dt", { text: "Echter Absender", title: "Ort laut GeoIP – im Mobilfunk meist nur der Standort des Anbieters" }),
        el("dd", { class: "mono", text: originText(r, true) })] : []),
      el("dt", { text: "Antwort" }), el("dd", { class: "mono", text: r.rhiza.answer || (r.reply.type === "NODATA" ? "(leer)" : r.reply.type) }),
      el("dt", { text: "Zeit" }), el("dd", { text: `${new Date(r.time * 1000).toLocaleString(LOC)} · ${ms(r.reply.time)}` })),
    el("div", {}, el("h3", { text: "Warum?" }), el("ol", { class: "why" }, why.map((w) => el("li", { text: w })))),
    ruleBox(r),
  ];
}

/* ------------------------------------------------------------------ Filter
   Listen (an/aus, hinzufügen, löschen, jetzt aktualisieren), eigene Regeln, Domain prüfen.
   Änderungen baut Rhiza im Hintergrund neu auf – solange wird hier alle 2 s nachgesehen. */
const ago = (ts) => {
  if (!ts) return "–";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 90) return "gerade eben";
  if (s < 5400) return `vor ${Math.round(s / 60)} min`;
  if (s < 129600) return `vor ${Math.round(s / 3600)} h`;
  return `vor ${Math.round(s / 86400)} Tagen`;
};
const kb = (b) => b === null || b === undefined ? "–" : (b >= 1048576 ? pf.format(b / 1048576) + " MB" : nf.format(Math.round(b / 1024)) + " KB");
function listName(address) {
  try {
    const u = new URL(address);
    const last = u.pathname.split("/").filter(Boolean).pop() || "";
    return `${u.hostname}${last ? " · " + last : ""}`;
  } catch (e) { return address; }
}
const RESULT = {
  blocked: ["Gesperrt", "b-blocked"], allowed: ["Erlaubt", "b-upstream"], exception: ["Erlaubt (Ausnahme)", "b-upstream"],
  rewritten: ["Umgeschrieben", "b-rewritten"], local: ["Eigener Eintrag", "b-local"], off: ["Filter aus", "b-stale"],
};

/* Nach jeder Änderung baut Rhiza im Hintergrund neu auf. Solange `building` gilt, lädt die Seite
   alle 1,5 s neu – nur nicht, während jemand in einem Textfeld tippt (dann kurz danach erneut).
   Eingaben im Prüf-Feld und die Meldung nach „Speichern“ werden in den neuen Stand übernommen. */
const TYPING = "textarea, input[type=text], input[type=url], input:not([type])";
async function pageFilter(keep) {
  clearTimeout(pageFilter.t);
  const [d, own] = await Promise.all([api("/rhiza/filter"), api("/rhiza/filter/own").catch(() => null)]);
  if (location.hash !== "#/filter") return;
  const prev = pageFilter.prev && pageFilter.prev.dom.isConnected ? pageFilter.prev : {};
  const msg = el("p", { class: "err", role: "status" });
  const act = async (fn) => {
    msg.textContent = "";
    try { await fn(); await pageFilter(); } catch (e) { if (e.message !== "auth") msg.textContent = String(e.message || e); }
  };

  const head = el("header", { class: "page-head" },
    el("div", {}, el("h1", { text: "Filter" }),
      el("p", { text: `${nf.format(d.rules_total)} Regeln aktiv` +
        (d.built_at ? ` · aufgebaut ${hhmm(d.built_at)} in ${nf.format(d.build_ms)} ms` : "") +
        (d.skipped ? ` · ${nf.format(d.skipped)} übersprungen` : "") })),
    d.building ? el("span", { class: "chip chip-warn" }, el("span", { class: "dot dot-warn", "aria-hidden": "true" }),
      "Wird neu aufgebaut …") : null);

  // --- Domain prüfen
  const dom = el("input", { type: "text", placeholder: "z. B. ads.example.com", "aria-label": "Domain", spellcheck: "false" });
  const cli = el("input", { type: "text", placeholder: "Client-IP (leer = dieses Gerät)", "aria-label": "Client-IP" });
  const out = el("div", { class: "check-out", "aria-live": "polite" });
  if (prev.dom) { dom.value = prev.dom.value; cli.value = prev.cli.value; out.append(...prev.out.childNodes); }
  const check = el("form", { class: "card", onsubmit: async (ev) => {
    ev.preventDefault();
    out.replaceChildren();
    if (!dom.value.trim()) return;
    try {
      const p = new URLSearchParams({ domain: dom.value.trim() });
      if (cli.value.trim()) p.set("client", cli.value.trim());
      const r = await api("/rhiza/filter/check?" + p.toString());
      const [label, cls] = RESULT[r.result] || [r.result, "b-error"];
      out.append(...[el("span", { class: "badge " + cls, text: label }),
        el("span", { text: r.reason === "Filter" ? "Filterregel" : r.reason }),
        r.rule ? el("div", { class: "mono check-rule", text: r.rule }) : null,
        r.source ? el("div", { class: "client-sub", text: "aus: " + r.source }) : null,
        r.target ? el("button", { type: "button", class: "btn btn-small", text: "Diese Regeln bearbeiten",
          onclick: () => { pageFilter.want = { ziel: r.target }; pageFilter().catch(fail); } }) : null].filter(Boolean));
    } catch (e) { if (e.message !== "auth") out.append(el("span", { class: "err", text: String(e.message || e) })); }
  } },
    el("h2", { text: "Domain prüfen" }),
    el("div", { class: "form-row" }, dom, cli, el("button", { class: "btn btn-primary", type: "submit", text: "Prüfen" })),
    out);

  // --- Listen (wie AdGuard: Tabelle, Katalog-Dialog, eigene Liste, Bearbeiten)
  const dlg = (title, body, onOk, okText) => {
    const err = el("p", { class: "err", role: "alert" });
    const d2 = el("dialog", { class: "dlg", "aria-label": title });
    const close = () => { d2.close(); d2.remove(); };
    d2.append(el("form", { method: "dialog", onsubmit: async (ev) => {
      ev.preventDefault(); err.textContent = "";
      try { await onOk(); close(); await pageFilter(); } catch (e) { if (e.message !== "auth") err.textContent = String(e.message || e); }
    } }, el("div", { class: "dlg-head" }, el("h2", { text: title }),
        el("button", { type: "button", class: "dlg-x", "aria-label": "Schließen", text: "×", onclick: close })),
      el("div", { class: "dlg-body" }, body), err,
      el("div", { class: "dlg-foot" }, el("button", { type: "button", class: "btn", text: "Abbrechen", onclick: close }),
        el("button", { type: "submit", class: "btn btn-primary", text: okText || "Speichern" }))));
    document.body.append(d2);
    d2.showModal();
    return d2;
  };
  const GROUPS = [["general", "Allgemein", "Listen, die Tracking und Werbung auf den meisten Geräten sperren"],
    ["other", "Weitere", "Weitere Sperrlisten"],
    ["regional", "Regional", "Listen, die sich auf regionale Werbeanzeigen und Tracking-Server konzentrieren"],
    ["security", "Sicherheit", "Listen, die auf das Sperren von Malware-, Phishing- oder Scam-Domains spezialisiert sind"]];
  const openCatalog = () => {
    const boxes = [];
    const body = d.catalog.length ? GROUPS.map(([g, title, sub]) => {
      const items = d.catalog.filter((c) => c.group === g);
      if (!items.length) return null;
      return el("fieldset", { class: "cat-group" }, el("legend", { text: title }), el("p", { class: "note", text: sub }),
        items.map((c) => {
          const cb = el("input", { type: "checkbox", checked: c.added, disabled: c.added });
          if (!c.added) boxes.push([cb, c]);
          return el("label", { class: "cat-item" + (c.added ? " added" : ""), title: c.description || "" }, cb,
            el("span", { text: c.name }),
            c.homepage ? el("a", { href: c.homepage, target: "_blank", rel: "noopener noreferrer", class: "cat-home",
              "aria-label": `Homepage von ${c.name}`, text: "↗" }) : null,
            c.added ? el("small", { class: "client-sub", text: "schon hinzugefügt" }) : null);
        }));
    }).filter(Boolean) : [el("p", { class: "note", text: "Katalog nicht geladen (catalog_url/catalog_file)." })];
    dlg("Blocklisten auswählen", body, async () => {
      const pick = boxes.filter(([cb]) => cb.checked).map(([, c]) => ({ address: c.url, name: c.name }));
      if (!pick.length) throw new Error("Keine Liste ausgewählt");
      await api("/rhiza/filter/lists", { method: "POST", body: JSON.stringify({ lists: pick }) });
    }, "Hinzufügen");
  };
  const listForm = (x) => {
    const name = el("input", { type: "text", value: (x && x.name) || "", placeholder: "Name", "aria-label": "Name" });
    const url = el("input", { type: "url", value: (x && x.address) || "", placeholder: "Adresse (AdGuard-, hosts- oder Domain-Liste)",
      "aria-label": "Adresse", required: true });
    return [el("div", { class: "dlg-fields" }, el("label", {}, "Name", name), el("label", {}, "Adresse", url)), name, url];
  };
  const openCustom = () => {
    const [body, name, url] = listForm(null);
    dlg("Eigene Liste hinzufügen", body, () => api("/rhiza/filter/lists", { method: "POST",
      body: JSON.stringify({ address: url.value.trim(), name: name.value.trim() }) }), "Hinzufügen");
  };
  const openEdit = (x) => {
    const [body, name, url] = listForm(x);
    dlg("Liste bearbeiten", body, () => api(`/rhiza/filter/lists/${x.id}`, { method: "PATCH",
      body: JSON.stringify({ name: name.value.trim(), address: url.value.trim() }) }));
  };
  const withGroups = d.editable;
  const rows = d.lists.map((x) => {
    const ui = x.source === "ui";
    const cb = el("input", { type: "checkbox", checked: x.enabled, disabled: !ui,
      "aria-label": `${x.name || listName(x.address)} ${x.enabled ? "deaktivieren" : "aktivieren"}`,
      title: ui ? "" : "Steht in der Konfigurationsdatei",
      onchange: () => act(() => api(`/rhiza/filter/lists/${x.id}`, { method: "PATCH", body: JSON.stringify({ enabled: cb.checked }) })) });
    const updated = x.error ? el("span", { class: "badge b-error", title: x.error, text: "Fehler" })
      : el("span", { text: x.enabled && x.changed ? new Date(x.changed * 1000).toLocaleString(LOC, { dateStyle: "medium", timeStyle: "short" }) : "–",
        title: x.fetched ? "zuletzt geprüft " + ago(x.fetched) : "" });
    return el("tr", { class: x.enabled ? null : "off" },
      el("td", { class: "c" }, cb),
      el("td", { class: "l-name" }, el("span", { text: x.name || listName(x.address) }),
        ui ? null : el("small", { class: "tag", text: "Konfig" })),
      el("td", { class: "l-url" }, el("span", { text: x.address, title: x.address })),
      el("td", { class: "num", text: x.enabled ? nf.format(x.rules) : "0" }),
      el("td", {}, updated),
      el("td", { class: "l-act" }, ui ? [
        el("button", { type: "button", class: "btn btn-small", text: "Bearbeiten", "aria-label": `${x.name || x.address} bearbeiten`, onclick: () => openEdit(x) }),
        el("button", { type: "button", class: "btn btn-small", text: "Löschen", "aria-label": `${x.name || x.address} löschen`,
          onclick: () => { if (confirm(`Liste löschen?\n${x.name || ""}\n${x.address}`)) act(() => api(`/rhiza/filter/lists/${x.id}`, { method: "DELETE" })); } }),
      ] : []),
      withGroups ? el("td", { class: "l-grp" }, x.enabled && x.except
        ? el("button", { type: "button", class: "btn btn-small tgt-btn", "aria-label": `Ausnahmen für ${x.name || x.address}`,
            title: "Gruppen und Geräte ausnehmen", text: exceptText(x.except),
            onclick: () => openExceptions("list", x.address, x.name || listName(x.address), () => pageFilter()).catch(fail) })
        : el("span", { class: "muted", text: "–" })) : null);
  });
  const active = d.lists.filter((x) => x.enabled).length;
  const listsCard = el("section", { class: "card" },
    el("div", { class: "chart-head" }, el("h2", {}, "DNS-Blocklisten ", el("span", { class: "cat-count", text: `${active} von ${d.lists.length} aktiv` }))),
    el("p", { class: "note", text: "Rhiza versteht AdGuard-Filterregeln, hosts-Dateien und reine Domain-Listen." }),
    d.lists.length ? el("div", { class: "table-wrap" }, el("table", { class: "lists" },
      el("thead", {}, el("tr", {}, ["Aktiviert", "Name", "Adresse", "Regeln", "Letztes Update", "Aktionen", withGroups ? "Ausnahmen" : null]
        .filter(Boolean).map((t) => el("th", { scope: "col", text: t })))),
      el("tbody", {}, rows))) : el("p", { class: "empty", text: "Noch keine Listen." }),
    el("div", { class: "form-row" },
      d.editable ? el("button", { type: "button", class: "btn btn-primary", text: "Blocklisten auswählen", onclick: openCatalog }) : null,
      d.editable ? el("button", { type: "button", class: "btn", text: "Eigene Liste hinzufügen", onclick: openCustom }) : null,
      el("button", { type: "button", class: "btn", text: "Nach Updates suchen",
        onclick: () => act(() => api("/rhiza/filter/refresh", { method: "POST" })) })),
    el("p", { class: "note", text: `Aktive Listen werden alle ${Math.round(d.refresh / 3600)} h im Hintergrund erneuert; deaktivierte werden nicht geladen. Fällt ein Download aus, gilt die gespeicherte Kopie.` }));

  // --- Eigene Regeln
  const ta = el("textarea", { class: "rules", spellcheck: "false", rows: "12", "aria-label": "Eigene Regeln",
    placeholder: "||werbung.example^\n@@||ausnahme.example^\n||youtube.com^$client=192.168.27.0/24" });
  ta.value = prev.ta && !keep && prev.ta.value !== prev.saved ? prev.ta.value : d.rules_text;   // Ungespeichertes bleibt
  ta.readOnly = !d.editable;
  const res = el("div", { class: "check-out", "aria-live": "polite" });
  if (keep && keep.res) res.append(...keep.res);
  else if (prev.res) res.append(...prev.res.childNodes);
  const rulesCard = el("section", { class: "card" },
    el("div", { class: "chart-head" }, el("h2", { text: "Eigene Regeln" }),
      el("span", { class: "client-sub", text: `${nf.format(d.own_rules)} aktiv` })),
    ta,
    d.editable ? el("div", { class: "form-row" }, el("button", { class: "btn btn-primary", type: "button", text: "Speichern",
      onclick: async () => {
        res.replaceChildren();
        try {
          const r = await api("/rhiza/filter/rules", { method: "PUT", body: JSON.stringify({ text: ta.value }) });
          ta.blur();
          await pageFilter({ res: [el("span", { class: "badge b-upstream", text: `${nf.format(r.rules)} Regeln gespeichert` }),
            r.skipped ? el("span", { class: "badge b-stale", text: `${nf.format(r.skipped)} übersprungen` }) : null,
            r.warnings.length ? el("ul", { class: "warn-list" }, r.warnings.map((w) => el("li", { text: w }))) : null].filter(Boolean) });
        } catch (e) { if (e.message !== "auth") res.append(el("span", { class: "err", text: String(e.message || e) })); }
      } })) : null,
    res,
    d.config_rules.length ? el("details", { class: "table-view" }, el("summary", { text: `${d.config_rules.length} Regeln aus der Konfiguration (nur lesbar)` }),
      el("pre", { class: "mono cfg-rules", text: d.config_rules.join("\n") })) : null,
    el("p", { class: "note", text: "AdGuard-Syntax: ||domain^ mit Subdomains · domain nur exakt · @@ Ausnahme · /regex/ · $client=IP/Netz · $dnstype=AAAA · $important · $dnsrewrite=1.2.3.4 · ! Kommentar" }));

  const ownCard = own ? ownRulesCard(own, prev, d.editable) : null;

  const nodes = [head];
  if (!d.editable) nodes.push(el("div", { class: "chip chip-warn", text: "Bearbeiten ist aus – settings_db in der Konfiguration setzen." }));
  nodes.push(msg, check, ownCard ? ownCard.card : null, listsCard, rulesCard);
  setMain(...nodes.filter(Boolean));
  pageFilter.prev = { dom, cli, out, res, ta, saved: d.rules_text, own: ownCard };
  const want = pageFilter.want;
  pageFilter.want = null;
  if (want && want.pruefen) {                    // aus dem Query-Log: gleich prüfen, warum
    dom.value = want.pruefen; cli.value = want.client || "";
    check.requestSubmit();
    check.scrollIntoView({ block: "start" });
  } else if (want && want.ziel && ownCard) {
    ownCard.pick(want.ziel);
    ownCard.card.scrollIntoView({ block: "start" });
  }
  if (d.building) pageFilter.t = setTimeout(filterPoll, 1500);
}
/* Eigene Regeln je Gruppe und Gerät (18.11.2026): gelten vor allen Listen und Diensten, Gerät vor Gruppe/Standard. */
function ownRulesCard(own, prev, editable) {
  const label = (t) => (own.targets.find((x) => x.target === t) || {}).label || ownLabel(t, own);
  const sel = el("select", { "aria-label": "Für wen" });
  const optgroup = (title, items) => items.length ? el("optgroup", { label: title }, items) : null;
  const known = new Set(own.clients.map((c) => "client:" + c.ip));
  const extra = own.targets.filter((x) => x.target.startsWith("client:") && !known.has(x.target))
    .map((x) => ({ ip: x.target.slice(7), name: null }));
  const devs = [...own.clients, ...extra].sort((a, b) => (a.name || a.ip).localeCompare(b.name || b.ip));
  const count = (t) => { const x = own.targets.find((y) => y.target === t); return x ? ` (${x.rules})` : ""; };
  sel.append(el("option", { value: "standard", text: "Standard – Geräte ohne Gruppe" + count("standard") }),
    ...[optgroup("Gruppen", own.groups.map((g) => el("option", { value: `group:${g.id}`, text: g.name + count(`group:${g.id}`) }))),
      optgroup("Geräte", devs.map((c) => el("option", { value: "client:" + c.ip,
        text: (c.name ? `${c.name.split(".")[0]} · ${c.ip}` : c.ip) + count("client:" + c.ip) })))].filter(Boolean));
  const ta = el("textarea", { class: "rules", spellcheck: "false", rows: "8", "aria-label": "Eigene Regeln für das gewählte Ziel",
    placeholder: "||spiele.example^\n@@||schule.example^" });
  ta.readOnly = !editable;
  const res = el("div", { class: "check-out", "aria-live": "polite" });
  let saved = "";
  const pick = (t) => {
    if (![...sel.options].some((o) => o.value === t)) sel.append(el("option", { value: t, text: label(t) }));
    sel.value = t;
    saved = (own.targets.find((x) => x.target === t) || {}).text || "";
    ta.value = saved;
    res.replaceChildren();
  };
  const p = prev.own;
  if (p && p.sel.isConnected) {                  // Neuaufbau der Seite: Auswahl und Ungespeichertes behalten
    pick(p.sel.value);
    if (p.ta.value !== p.saved()) ta.value = p.ta.value;
    res.append(...p.res.childNodes);
  } else {
    pick((own.targets[0] || {}).target || "standard");
  }
  sel.addEventListener("change", () => {
    const t = sel.value;
    if (ta.value !== saved && !confirm("Ungespeicherte Änderungen verwerfen?")) { sel.value = pageFilter.prev.own.cur; return; }
    pick(t);
    pageFilter.prev.own.cur = t;
  });
  const chips = own.targets.length ? el("div", { class: "own-chips" }, own.targets.map((x) =>
    el("button", { type: "button", class: "chip own-chip", text: `${x.label} · ${nf.format(x.rules)}`,
      onclick: () => { sel.value = x.target; sel.dispatchEvent(new Event("change")); } }))) : null;
  const card = el("section", { class: "card", id: "own-rules" },
    el("div", { class: "chart-head" }, el("h2", { text: "Eigene Regeln je Gruppe und Gerät" }),
      el("span", { class: "client-sub", text: own.targets.length ? `${own.targets.length} mit Regeln` : "noch keine" })),
    el("p", { class: "note", text: "Gelten vor allen Listen und Diensten – Gerät vor Gruppe bzw. Standard. @@ gibt frei (auch gesperrte Dienste und Länder). Schnell aus dem Query-Log: Anfrage anklicken → Sperren/Freigeben." }),
    chips,
    el("div", { class: "form-row" }, el("label", { class: "own-for" }, "Für ", sel)),
    ta,
    editable ? el("div", { class: "form-row" }, el("button", { class: "btn btn-primary", type: "button", text: "Speichern",
      onclick: async () => {
        res.replaceChildren();
        try {
          const r = await api("/rhiza/filter/own", { method: "PUT", body: JSON.stringify({ target: sel.value, text: ta.value }) });
          saved = ta.value;
          res.append(...[el("span", { class: "badge b-upstream", text: `${r.label}: ${nf.format(r.rules)} Regeln gespeichert` }),
            r.skipped ? el("span", { class: "badge b-stale", text: `${nf.format(r.skipped)} übersprungen` }) : null,
            r.warnings.length ? el("ul", { class: "warn-list" }, r.warnings.map((w) => el("li", { text: w }))) : null].filter(Boolean));
          pageFilter().catch(fail);
        } catch (e) { if (e.message !== "auth") res.append(el("span", { class: "err", text: String(e.message || e) })); }
      } })) : null,
    res);
  return { card, sel, ta, res, pick, cur: sel.value, saved: () => saved };
}
const ownLabel = (t, own) => t === "standard" ? "Standard" : t.startsWith("group:")
  ? "Gruppe " + ((own.groups.find((g) => `group:${g.id}` === t) || {}).name || t.slice(6)) : "Gerät " + t.slice(7);

function filterPoll() {
  if (location.hash !== "#/filter") return;
  const a = document.activeElement;
  if (a && a.matches(TYPING) && document.getElementById("main").contains(a)) {
    pageFilter.t = setTimeout(filterPoll, 1500);        // tippt gerade – gleich noch mal
    return;
  }
  pageFilter().catch(fail);
}

/* ------------------------------------------------------------------ Gesperrte Dienste
   Nach dem Entwurf: Kategorien mit Kacheln und Schaltern, „alle sperren/entsperren“, Zeitplan.
   Gilt (bis Clients & Gruppen kommen) für alle Geräte. Jede Änderung wird kurz danach gespeichert.
   Icons aus AdGuards Liste nur als <img src="data:…"> – ein SVG im <img> führt keinen Code aus. */
const SVC_CATS = [
  ["manufacturer", "Hersteller"],   // eigene Dienste (19.11.2026), z. B. Telemetrie eines Fernsehers
  ["ai", "Künstliche Intelligenz"], ["cdn", "Content-Delivery-Netzwerke (CDN)"], ["dating", "Dating-Dienste"],
  ["gambling", "Glücksspiel und Wetten"], ["gaming", "Spiele"], ["hosting", "Webhosting"],
  ["messenger", "Messaging-Dienste"], ["privacy", "Datenschutz-Tools"], ["shopping", "Einkaufen"],
  ["social_network", "Soziale Netzwerke"], ["software", "Softwareentwicklung"], ["streaming", "Streaming-Dienste"],
];
const DAY_NAMES = [["mon", "Mo"], ["tue", "Di"], ["wed", "Mi"], ["thu", "Do"], ["fri", "Fr"], ["sat", "Sa"], ["sun", "So"]];
const svcState = { blocked: new Set(), pause: {}, saveTimer: null };

function pauseRanges(pause) {
  // {mon: "15:00-19:00", all: "22:00-06:00"} -> {mon: [[900,1140], …], …} inkl. über Mitternacht
  const out = Object.fromEntries(DAY_NAMES.map(([d]) => [d, []]));
  const mins = (t) => { const [h, m] = t.split(":").map(Number); return h * 60 + m; };
  for (const [key, val] of Object.entries(pause || {})) {
    const days = key === "all" ? DAY_NAMES.map(([d]) => d) : [key];
    for (const v of String(val).split(",").map((x) => x.trim()).filter(Boolean)) {
      const m = /^(\d{1,2}:\d{2})\s*-\s*(\d{1,2}:\d{2})$/.exec(v);
      if (!m) continue;
      const a = mins(m[1]), b = mins(m[2]);
      for (const d of days) {
        const i = DAY_NAMES.findIndex(([x]) => x === d);
        if (a < b) out[d].push([a, b]);
        else { out[d].push([a, 1440]); out[DAY_NAMES[(i + 1) % 7][0]].push([0, b]); }
      }
    }
  }
  for (const d of Object.keys(out)) out[d].sort((x, y) => x[0] - y[0]);
  return out;
}

/* Zeitliche Ausnahmen je Dienst (Untermenü der Kachel): wer – alle, Standard, Gruppe, Gerät – ist wann frei. */
function timeRows(times) {
  // [{target, pause:{mon:[…], all:[…]}}] -> Zeilen [{target, days:Set, time}] – gleiche Zeit eines Ziels = eine Zeile
  const out = new Map();
  for (const t of times || []) for (const [day, vals] of Object.entries(t.pause)) for (const v of [].concat(vals)) {
    const key = `${t.target}|${v}`;
    if (!out.has(key)) out.set(key, { target: t.target, time: v, days: new Set() });
    for (const d of day === "all" ? DAY_NAMES.map(([k]) => k) : [day]) out.get(key).days.add(d);
  }
  return [...out.values()];
}

// Zeit als vier Auswahllisten: Stunde : Minute – Stunde : Minute. Eine Zeile gilt innerhalb eines Tages:
// „bis“ muss nach „von“ liegen. Ende 23:59 = bis Tagesende (gespeichert als 24:00, keine Lücke).
function timePicker(value) {
  let m = /^(\d{1,2}):(\d{2})-(\d{1,2}):(\d{2})$/.exec(String(value || "").trim()) || [null, "16", "00", "18", "00"];
  if ((m[3] === "24" || Number(m[3]) === 0) && m[4] === "00") m = [m[0], m[1], m[2], "23", "59"];   // Tagesende
  const two = (n) => String(n).padStart(2, "0");
  const pick = (max, val, label) => {
    const sel = el("select", { class: "tp", "aria-label": label },
      Array.from({ length: max + 1 }, (_, i) => el("option", { value: two(i), text: two(i) })));
    sel.value = two(Number(val) % (max + 1));        // 24:00 aus älteren Einträgen -> 00:00
    return sel;
  };
  const fh = pick(23, m[1], "von Stunde"), fm = pick(59, m[2], "von Minute");
  const th = pick(23, m[3], "bis Stunde"), tm = pick(59, m[4], "bis Minute");
  const node = el("span", { class: "time-pick", role: "group", "aria-label": "Zeit von–bis" },
    fh, el("span", { class: "tp-sep", text: ":" }), fm, el("span", { class: "tp-sep", text: "–" }),
    th, el("span", { class: "tp-sep", text: ":" }), tm);
  return { node, focus: () => fh.focus(), from: () => `${fh.value}:${fm.value}`, to: () => `${th.value}:${tm.value}`,
           wire: () => `${fh.value}:${fm.value}-${th.value === "23" && tm.value === "59" ? "24:00" : `${th.value}:${tm.value}`}` };
}

function timesText(times, open) {
  const n = timeRows(times).length;
  return `Zeiten: ${n ? n : "keine"} ${open ? "▾" : "▸"}`;
}

// Zeit-Zeilen bearbeiten – für die Zeiten je Dienst (frei) und den Zeitfilter (gesperrt).
// o: {times, choices, exempt, intro, order, allowAll, word ("frei"/"gesperrt"), empty, save(times) -> gespeicherte, saved(times)}
function timesEditor(o) {
  const ch = o.choices || { groups: [], clients: [] };
  const deflt = o.allowAll ? "all" : "standard";
  const rows = [];
  const list = el("div", { class: "time-rows" });
  const msg = el("span", { class: "client-sub", "aria-live": "polite" });
  const err = el("p", { class: "err", role: "alert" });
  const targetSel = (val) => {
    const sel = el("select", { "aria-label": "Für wen" },
      o.allowAll ? el("option", { value: "all", text: "Alle Geräte" }) : null,
      el("option", { value: "standard", text: "Standard (ohne Gruppe)" }),
      ch.groups.length ? el("optgroup", { label: "Gruppen" }, ch.groups.map((g) => el("option", { value: g.target, text: g.label }))) : null,
      ch.clients.length ? el("optgroup", { label: "Geräte" }, ch.clients.map((c) => el("option", { value: c.target, text: `${c.label} (${c.group})` }))) : null);
    if (val && ![...sel.options].some((o) => o.value === val)) sel.append(el("option", { value: val, text: val.replace(/^client:/, "") }));
    sel.value = val || deflt;
    return sel;
  };
  const dayPick = (days) => {          // Tage einzeln anklickbar; alle an = täglich
    const on = new Set(days && days.size ? days : DAY_NAMES.map(([k]) => k));
    const btns = DAY_NAMES.map(([k, n]) => {
      const b = el("button", { type: "button", class: "day", text: n, "aria-pressed": String(on.has(k)), "aria-label": `${n} ${o.word || "frei"}` });
      b.onclick = () => { on.has(k) ? on.delete(k) : on.add(k); b.setAttribute("aria-pressed", String(on.has(k))); paintAll(); };
      return b;
    });
    const allBtn = el("button", { type: "button", class: "day day-all", text: "täglich", "aria-label": "Alle Tage" });
    const paintAll = () => allBtn.setAttribute("aria-pressed", String(on.size === 7));
    allBtn.onclick = () => {
      const all = on.size === 7;
      DAY_NAMES.forEach(([k], i) => { all ? on.delete(k) : on.add(k); btns[i].setAttribute("aria-pressed", String(!all)); });
      paintAll();
    };
    paintAll();
    return { node: el("div", { class: "days", role: "group", "aria-label": "Tage" }, allBtn, btns), on };
  };
  // Reihenfolge: frei -> Ausnahme (Gerät, Gruppe) -> Zeit. Wer ausgenommen ist, ist immer frei – Zeit wirkt dort nicht.
  const exempt = new Set(o.exempt || []);
  const groupOf = Object.fromEntries(ch.clients.map((c) => [c.target, c.group_target]));
  const isExempt = (t) => exempt.has(t) || (t.startsWith("client:") && exempt.has(groupOf[t]));
  // Gültigkeitsprüfung – live je Zeile: Fehler sperren „Speichern“, Hinweise erklären nur.
  const mins = (t) => { const [h, m] = t.split(":").map(Number); return h * 60 + m; };
  const spansOf = (r) => {            // [[Tag 0–6, von, bis]] in Minuten; 23:59 = Tagesende
    const a = mins(r.time.from()), b = r.time.to() === "23:59" ? 1440 : mins(r.time.to());
    return DAY_NAMES.map(([k], i) => [k, i]).filter(([k]) => r.days.on.has(k)).map(([, i]) => [i, a, b]);
  };
  const rowText = (r) => `${r.days.on.size === 7 ? "täglich" : DAY_NAMES.filter(([k]) => r.days.on.has(k)).map(([, n]) => n).join(" ")} ` +
    `${r.time.from()}–${r.time.to()}`;
  const validate = () => {
    let bad = 0;
    rows.forEach((r, i) => {
      let e = "", info = "";
      const from = r.time.from(), to = r.time.to();
      if (!r.days.on.size) e = "Mindestens einen Tag anklicken.";
      else if (mins(to) <= mins(from)) e = from === to ? "Von und bis sind gleich – das ist keine Zeitspanne."
        : "„bis“ muss nach „von“ liegen. Über Mitternacht: zwei Zeilen, z. B. 22:00–23:59 und am Folgetag 00:00–06:00.";
      else {
        const mine = spansOf(r);
        for (let j = 0; j < i && !e; j++) {
          const o = rows[j];
          if (o.target.value !== r.target.value || !o.days.on.size || mins(o.time.to()) <= mins(o.time.from())) continue;
          const theirs = spansOf(o);
          const hit = mine.find(([d, a, b]) => theirs.some(([d2, a2, b2]) => d === d2 && a < b2 && a2 < b));
          if (hit) e = `Überschneidet sich am ${DAY_NAMES[hit[0]][1]} mit „${rowText(o)}“ für dasselbe Ziel.`;
        }
        if (!e && to === "23:59") info = "bis Tagesende (24:00)";
      }
      r.check.textContent = e || info;
      r.check.className = e ? "time-err" : "time-info";
      r.check.hidden = !(e || info);
      r.node.classList.toggle("bad", !!e);
      r.target.setAttribute("aria-invalid", String(!!e));
      if (e) bad++;
    });
    saveBtn.disabled = bad > 0;
    err.textContent = bad ? `${bad} Zeile${bad === 1 ? "" : "n"} ungültig – bitte korrigieren, dann speichern.` : "";
    return bad === 0;
  };
  const addRow = (r) => {
    const row = { target: targetSel(r.target), days: dayPick(r.days),
      time: timePicker(r.time),
      hint: el("span", { class: "time-hint", text: "ausgenommen – immer frei, Zeit wirkt nicht" }),
      check: el("span", { class: "time-info", hidden: true, "aria-live": "polite" }) };
    const mark = () => { row.hint.hidden = !isExempt(row.target.value); };
    row.target.addEventListener("change", mark); mark();
    row.node = el("div", { class: "time-row" }, row.target, row.days.node, row.time.node,
      el("button", { type: "button", class: "dlg-x", "aria-label": "Zeile entfernen", text: "×", onclick: () => {
        row.node.remove(); rows.splice(rows.indexOf(row), 1); empty.hidden = rows.length > 0; validate(); } }), row.check, row.hint);
    row.node.addEventListener("change", validate);            // Für wen, Uhrzeiten
    row.days.node.addEventListener("click", validate);       // Tage
    rows.push(row); list.append(row.node); empty.hidden = true;
    return row;
  };
  const empty = el("p", { class: "empty", text: o.empty || "Keine – gesperrt rund um die Uhr." });
  const saveBtn = el("button", { type: "button", class: "btn btn-small btn-primary", text: "Speichern" });
  for (const r of timeRows(o.times)) addRow(r);
  empty.hidden = rows.length > 0;
  const save = async () => {
    msg.textContent = "";
    if (!validate()) return;
    const times = [];
    for (const r of rows) {
      const spans = [r.time.wire()];
      const keys = r.days.on.size === 7 ? ["all"] : DAY_NAMES.map(([k]) => k).filter((k) => r.days.on.has(k));
      times.push({ target: r.target.value, pause: Object.fromEntries(keys.map((k) => [k, spans])) });
    }
    try {
      o.saved(await o.save(times)); msg.textContent = "gespeichert";
    } catch (e) { if (e.message !== "auth") err.textContent = String(e.message || e); }
  };
  saveBtn.onclick = save;
  validate();
  return [
    el("p", { class: "note", text: `${o.intro} Je Zeile: für wen, welche Tage, welche Zeit – beliebig viele Zeilen (andere Tage, andere Zeiten, andere Geräte). „bis“ liegt nach „von“, 23:59 = bis Tagesende. Über Mitternacht: zwei Zeilen (22:00–23:59 und am Folgetag 00:00–06:00).` }),
    o.order ? el("p", { class: "time-order" }, "Reihenfolge: ", el("strong", { text: "frei" }), " → ", el("strong", { text: "Ausnahme" }),
      " (Gerät, Gruppe – immer frei) → ", el("strong", { text: "Zeit" }), " (Gerät, Gruppe) → sonst gesperrt") : null,
    list, empty, err,
    el("div", { class: "time-act" },
      el("button", { type: "button", class: "btn btn-small", text: "+ weitere Zeit", onclick: () => {
        const last = rows[rows.length - 1];         // gleiches Ziel wie die letzte Zeile – meist will man nur andere Tage/Zeit
        addRow({ target: last ? last.target.value : deflt }).time.focus();
        validate();
      } }),
      saveBtn, msg)];
}

async function pageServices() {
  const d = await api("/rhiza/services");
  const ro = !d.editable;
  svcState.blocked = new Set(d.services.filter((s) => s.blocked).map((s) => s.id));
  svcState.pause = d.pause || {};
  const status = el("span", { class: "client-sub", "aria-live": "polite" });
  const save = () => {
    clearTimeout(svcState.saveTimer);
    status.textContent = "wird gespeichert …";
    svcState.saveTimer = setTimeout(async () => {
      try {
        const r = await api("/rhiza/services", { method: "PUT",
          body: JSON.stringify({ blocked: [...svcState.blocked], pause: svcState.pause }) });
        status.textContent = `gespeichert · ${nf.format(r.blocked)} gesperrt`;
      } catch (e) { if (e.message !== "auth") status.textContent = "Fehler: " + (e.message || e); }
    }, 500);
  };

  const tiles = new Map();          // id -> {tile, sw, state}
  const catInfo = [];               // {ids, label}
  const paint = (id) => {
    const t = tiles.get(id); if (!t) return;
    const on = svcState.blocked.has(id);
    t.sw.setAttribute("aria-checked", String(on));
    t.tile.classList.toggle("on", on);
    t.state.textContent = on ? "gesperrt" : "frei";
    if (t.exc) t.exc.hidden = !on;                // Ausnahmen nur bei gesperrten Diensten – bei freien sinnlos
    if (t.zeit) {
      t.zeit.hidden = !on;
      if (!on && !t.sub.hidden) t.zeit.click();   // Untermenü zu, wenn der Dienst frei wird
    }
  };
  const paintCats = () => {
    for (const c of catInfo) {
      const n = c.ids.filter((id) => svcState.blocked.has(id)).length;
      c.label.textContent = n === 0 ? "nichts gesperrt" : `${n} von ${c.ids.length} gesperrt`;
    }
    total.textContent = `${nf.format(svcState.blocked.size)} von ${nf.format(d.services.length)} gesperrt`;
  };
  const setMany = (ids, on) => {
    if (ro) return;
    for (const id of ids) on ? svcState.blocked.add(id) : svcState.blocked.delete(id);
    ids.forEach(paint); paintCats(); save();
  };

  const byCat = new Map();
  for (const s of d.services) { if (!byCat.has(s.group)) byCat.set(s.group, []); byCat.get(s.group).push(s); }
  const cats = [...SVC_CATS, ...[...byCat.keys()].filter((g) => !SVC_CATS.some(([k]) => k === g)).map((g) => [g, g])];
  const total = el("span", { class: "client-sub" });
  const sections = cats.filter(([k]) => byCat.has(k) || (k === "manufacturer" && !ro)).map(([key, title]) => {
    const list = (byCat.get(key) || []).sort((a, b) => a.name.localeCompare(b.name, "de"));
    const label = el("span", { class: "cat-count" });
    catInfo.push({ ids: list.map((s) => s.id), label });
    const grid = el("div", { class: "svc-grid" }, list.map((s) => {
      const sw = el("button", { type: "button", class: "switch", role: "switch", "aria-label": `${s.name} sperren`,
        disabled: ro, onclick: () => setMany([s.id], !svcState.blocked.has(s.id)) });
      const state = el("span", { class: "svc-state" });
      const exc = d.editable && s.except ? el("button", { type: "button", class: "svc-for", title: "Gruppen und Geräte ausnehmen",
        "aria-label": `Ausnahmen für ${s.name}`, text: "Ausnahmen: " + exceptText(s.except),
        onclick: () => openExceptions("service", s.id, s.name, () => pageServices()).catch(fail) }) : null;
      const icon = s.icon ? el("img", { class: "svc-icon", src: s.icon, alt: "", loading: "lazy" })
        : el("span", { class: "svc-icon svc-initial", "aria-hidden": "true", text: s.name.slice(0, 1).toUpperCase() });
      const sub = el("div", { class: "svc-sub", hidden: true, id: `zeit-${s.id}` });
      const zeit = d.editable && s.times ? el("button", { type: "button", class: "svc-for", "aria-expanded": "false",
        "aria-controls": `zeit-${s.id}`, "aria-label": `Zeitliche Ausnahmen für ${s.name}`, text: timesText(s.times) }) : null;
      const tile = el("div", { class: "svc", title: `${s.name} · ${s.rules} Regeln` }, icon,
        el("div", { class: "svc-text" }, el("span", { class: "svc-name", text: s.name }),
          el("span", {}, state, s.config ? el("span", { class: "tag svc-cfg", text: "auch in Konfig" }) : null,
            s.new ? el("span", { class: "tag svc-new", text: "neu", title: `Neu in der Dienste-Liste seit ${new Date(s.new * 1000).toLocaleDateString(LOC)} – automatisch gesperrt` }) : null),
          exc, zeit,
          s.own && !ro ? el("button", { type: "button", class: "svc-for", text: `${s.domains.length} Domain${s.domains.length === 1 ? "" : "s"} · bearbeiten`,
            "aria-label": `${s.name} bearbeiten`, onclick: () => customServiceDialog(s) }) : null),
        sw, sub);
      if (zeit) zeit.onclick = () => {
        const open = sub.hidden;
        sub.hidden = !open; tile.classList.toggle("open", open); zeit.setAttribute("aria-expanded", String(open));
        zeit.textContent = timesText(s.times, open);
        if (open && !sub.firstChild) sub.append(...timesEditor({ times: s.times, choices: d.time_choices,
          exempt: s.except_targets, order: true, allowAll: true, word: "frei", intro: `Zu diesen Zeiten ist ${s.name} frei.`,
          save: async (times) => (await api("/rhiza/services/times", { method: "PUT", body: JSON.stringify({ service: s.id, times }) })).times,
          saved: (times) => { s.times = times; zeit.textContent = timesText(times, true); } }).filter(Boolean));
      };
      tiles.set(s.id, { tile, sw, state, exc, zeit, sub });
      return tile;
    }));
    return el("section", { class: "card svc-cat" },
      el("div", { class: "chart-head" }, el("h2", {}, title, " ", label),
        !ro ? el("div", { class: "cat-actions" },
          key === "manufacturer" ? el("button", { type: "button", class: "btn", text: "+ Eigener Dienst",
            onclick: () => customServiceDialog(null) }) : null,
          el("button", { type: "button", class: "link-block", text: "alle sperren", onclick: () => setMany(list.map((s) => s.id), true) }),
          el("button", { type: "button", class: "link-free", text: "alle entsperren", onclick: () => setMany(list.map((s) => s.id), false) })) : null),
      list.length ? grid : el("p", { class: "note", text: "Eigene Dienste: Domains eines Herstellers (z. B. Telemetrie von Fernseher oder Monitor) "
        + "zusammenfassen und wie jeden Dienst sperren – mit Ausnahmen und Zeiten." }));
  });

  const aside = el("aside", { class: "svc-aside" },
    el("section", { class: "card" }, el("h2", { text: "Umgehungsschutz" }),
      el("p", { class: "note", text: "Damit Sperren nicht per eigenem DNS ausgehebelt werden – immer an:" }),
      el("ul", { class: "bypass" },
        el("li", {}, "Firefox-DoH abschalten", el("small", { class: "client-sub", text: "use-application-dns.net" })),
        el("li", {}, "iCloud Private Relay abschalten", el("small", { class: "client-sub", text: "mask.icloud.com, mask-h2.icloud.com" })),
        el("li", {}, "Designated Resolvers (RFC 9462)", el("small", { class: "client-sub", text: "resolver.arpa → NODATA" })))),
    d.config_blocks.length ? el("section", { class: "card" }, el("h2", { text: "Aus der Konfiguration" }),
      el("ul", { class: "bypass" }, d.config_blocks.map((b) => el("li", {}, b.services.join(", "),
        el("small", { class: "client-sub", text: (b.clients.length ? "für " + b.clients.join(", ") : "für alle") +
          (Object.keys(b.pause || {}).length ? " · mit Zeitplan" : "") }))))) : null);

  const head = el("header", { class: "page-head" },
    el("div", {}, el("h1", { text: "Gesperrte Dienste" }),
      el("p", {}, `${nf.format(d.services.filter((s) => !s.own).length)} Dienste aus der AdGuard-Dienstliste` +
        (d.updated ? ` · Stand ${new Date(d.updated * 1000).toLocaleDateString(LOC)}` : "") +
        " · gilt für alle Geräte (Ausnahmen und Zeiten je Dienst) · neue Dienste werden automatisch gesperrt · ", total, " ", status)),
    !ro ? el("div", { class: "cat-actions" },
      el("button", { type: "button", class: "btn btn-block", text: "Alle sperren", onclick: () => setMany(d.services.map((s) => s.id), true) }),
      el("button", { type: "button", class: "btn btn-free", text: "Alle entsperren", onclick: () => setMany(d.services.map((s) => s.id), false) })) : null);
  const nodes = [head];
  if (!d.enabled) nodes.push(el("div", { class: "chip chip-warn", text: "Dienste-Liste nicht geladen – Filter aus oder services_file fehlt." }));
  if (!d.editable) nodes.push(el("div", { class: "chip chip-warn", text: "Bearbeiten ist aus – settings_db in der Konfiguration setzen." }));
  nodes.push(el("div", { class: "svc-wrap" }, el("div", { class: "svc-main" }, sections), aside));
  setMain(...nodes);
  for (const id of tiles.keys()) paint(id);
  paintCats();
}

/* Eigener Dienst (Kategorie „Hersteller“): Name + Domains, eine je Zeile (mit Unterdomains). Neu = erst einmal frei. */
function customServiceDialog(s) {
  const err = el("p", { class: "err", role: "alert" });
  const name = el("input", { type: "text", required: true, maxlength: "60", value: s ? s.name : "", "aria-label": "Name" });
  const plain = (r) => { const m = /^\|\|([^/^$]+)\^$/.exec(r); return m ? m[1] : r; };
  const doms = el("textarea", { rows: "6", class: "rules grp-members", spellcheck: "false", "aria-label": "Domains" });
  doms.value = s ? s.domains.map(plain).join("\n") : "";
  const dlg = el("dialog", { class: "dlg", "aria-label": s ? `${s.name} bearbeiten` : "Eigener Dienst" });
  const close = () => { dlg.close(); dlg.remove(); };
  const del = s ? el("button", { type: "button", class: "btn btn-block", text: "Löschen", onclick: async () => {
    if (!confirm(`${s.name} löschen? Sperre und Zeiten dieses Dienstes fallen weg.`)) return;
    try { await api("/rhiza/services/custom?id=" + encodeURIComponent(s.id), { method: "DELETE" }); close(); pageServices(); }
    catch (e) { if (e.message !== "auth") err.textContent = String(e.message || e); }
  } }) : null;
  dlg.append(el("form", { method: "dialog", onsubmit: async (ev) => {
    ev.preventDefault(); err.textContent = "";
    try {
      await api("/rhiza/services/custom", { method: "POST",
        body: JSON.stringify(Object.assign(s ? { id: s.id } : {}, { name: name.value, domains: doms.value })) });
      close(); pageServices();
    } catch (e) { if (e.message !== "auth") err.textContent = String(e.message || e); }
  } },
    el("div", { class: "dlg-head" }, el("h2", { text: s ? `${s.name} bearbeiten` : "Eigener Dienst (Hersteller)" }),
      el("button", { type: "button", class: "dlg-x", "aria-label": "Schließen", text: "×", onclick: close })),
    el("div", { class: "dlg-body" },
      el("div", { class: "dlg-fields" }, el("label", {}, "Name", name),
        el("label", {}, "Domains – eine je Zeile, gilt mit Unterdomains", doms)),
      el("p", { class: "note", text: s ? "Sperre, Ausnahmen und Zeiten bleiben beim Speichern erhalten."
        : "Neu angelegt ist der Dienst frei – sperren über den Schalter auf der Kachel." })),
    err,
    el("div", { class: "dlg-foot" }, del, el("button", { type: "button", class: "btn", text: "Abbrechen", onclick: close }),
      el("button", { type: "submit", class: "btn btn-primary", text: "Speichern" }))));
  document.body.append(dlg);
  dlg.showModal();
  name.focus();
}

/* ------------------------------------------------------------------ Router */
/* Ausnahmen (negative Logik): alles Gesperrte gilt für alle. Angehakt = ausgenommen (frei) –
   Standard (Geräte ohne Gruppe), Gruppen oder einzelne Geräte; je Filterliste, Dienst und Land. */
function exceptText(x) {
  if (!x) return "–";
  const parts = [...(x.standard ? ["Standard"] : []), ...x.groups];
  if (x.clients) parts.push(`${x.clients} Gerät${x.clients === 1 ? "" : "e"}`);
  return parts.length ? parts.join(", ") : "keine";
}
async function openExceptions(kind, id, title, done) {
  const t = await api(`/rhiza/targets?kind=${kind}&id=${encodeURIComponent(id)}`);
  const err = el("p", { class: "err", role: "alert" });
  const std = el("input", { type: "checkbox", checked: t.standard });
  const gBoxes = t.groups.map((g) => [g, el("input", { type: "checkbox", checked: g.except })]);
  const cRows = t.clients.map((c) => {
    const b = el("input", { type: "checkbox", checked: c.except });
    const why = el("small", { class: "client-sub tgt-why" });
    const row = el("label", { class: "cat-item tgt-client", "data-q": `${c.name || ""} ${c.ip}`.toLowerCase() }, b,
      el("span", { text: c.name || c.ip }), el("small", { class: "mono client-sub", text: c.name ? c.ip : "" }), why);
    return { c, b, why, row, own: c.except };
  });
  const paint = () => {
    const gx = new Map(gBoxes.map(([g, b]) => [g.id, b.checked]));
    for (const r of cRows) {
      r.viaGroup = r.c.group === null ? std.checked : !!gx.get(r.c.group);
      r.b.disabled = r.viaGroup;
      r.b.checked = r.viaGroup || r.own;
      r.why.textContent = r.viaGroup ? `ausgenommen über ${r.c.group_name}` : (r.own ? "ausgenommen" : `gesperrt (${r.c.group_name})`);
      r.row.classList.toggle("is-except", r.b.checked);
    }
  };
  for (const r of cRows) r.b.addEventListener("change", () => { r.own = r.b.checked; paint(); });
  std.addEventListener("change", paint);
  for (const [, b] of gBoxes) b.addEventListener("change", paint);
  const search = el("input", { type: "search", placeholder: "Gerät oder IP suchen", "aria-label": "Geräte suchen" });
  search.addEventListener("input", () => { const q = search.value.trim().toLowerCase(); for (const r of cRows) r.row.hidden = !!q && !r.row.dataset.q.includes(q); });
  paint();
  const d2 = el("dialog", { class: "dlg dlg-wide", "aria-label": "Ausnahmen" });
  const close = () => { d2.close(); d2.remove(); };
  d2.append(el("form", { method: "dialog", onsubmit: async (ev) => {
    ev.preventDefault(); err.textContent = "";
    try {
      await api("/rhiza/targets", { method: "PUT", body: JSON.stringify({ kind, id, standard: std.checked,
        groups: gBoxes.filter(([, b]) => b.checked).map(([g]) => g.id),
        clients: cRows.filter((r) => !r.viaGroup && r.own).map((r) => r.c.ip) }) });
      close(); await done();
    } catch (e) { if (e.message !== "auth") err.textContent = String(e.message || e); }
  } },
    el("div", { class: "dlg-head" }, el("h2", { text: `Ausnahmen – ${title}` }),
      el("button", { type: "button", class: "dlg-x", "aria-label": "Schließen", text: "×", onclick: close })),
    el("div", { class: "dlg-body" },
      el("p", { class: "note", text: "Gesperrt ist es für alle. Angehakt = ausgenommen (für diese Geräte frei)." }),
      el("fieldset", { class: "cat-group" }, el("legend", { text: "Gruppen ausnehmen" }),
        el("label", { class: "cat-item" }, std, el("span", { text: "Standard" }), el("small", { class: "client-sub", text: "alle Geräte ohne Gruppe" })),
        gBoxes.map(([g, b]) => el("label", { class: "cat-item" }, b, el("span", { text: g.name })))),
      el("fieldset", { class: "cat-group" }, el("legend", { text: "Einzelne Geräte ausnehmen" }),
        t.clients.length ? search : null,
        el("div", { class: "tgt-clients" }, cRows.length ? cRows.map((r) => r.row) : el("p", { class: "note", text: "Noch keine Geräte gesehen (letzte 24 h)." })))),
    err,
    el("div", { class: "dlg-foot" }, el("button", { type: "button", class: "btn", text: "Abbrechen", onclick: close }),
      el("button", { type: "submit", class: "btn btn-primary", text: "Speichern" }))));
  document.body.append(d2);
  d2.showModal();
}

/* ------------------------------------------------------------------ Clients & Gruppen
   Nach dem Entwurf: Gruppen-Karten, Clients-Tabelle (aus dem Abfrageprotokoll, Namen aus Kea/PTR),
   Gruppe je Gerät direkt umstellen. Wie AdGuard: Gruppen erben vom Standard, bis sie selbst
   etwas festlegen (Listen-Auswahl, Filter aus, eigene Dienste/Länder). */
const hashParam = (k) => new URLSearchParams(location.hash.split("?")[1] || "").get(k);
function groupTags(g) {
  const t = [];
  if (g.filtering === false) t.push(["strict", "Filter aus"]);
  const n = (arr, one, many) => arr.length === 1 ? `1 ${one}` : `${arr.length} ${many}`;
  if (g.lists_except.length) t.push(["block", n(g.lists_except, "Liste", "Listen") + " ausgenommen"]);
  if (g.services_except.length) t.push(["block", n(g.services_except, "Dienst", "Dienste") + " ausgenommen"]);
  if (g.countries_except.length) t.push(["block", "Länder frei: " + g.countries_except.join(", ")]);
  if (g.pause) t.push(["sched", "eigener Zeitplan"]);
  if (!t.length) t.push(["info", "alles gesperrt wie überall"]);
  return el("div", { class: "grp-tags" }, t.map(([k, x]) => el("span", { class: "grp-tag t-" + k, text: x })));
}
async function openGroup(g, d, reload) {
  // Gruppe: Name und Mitglieder. Filter, Ausnahmen (Listen, Dienste, Länder) und Zeiten stellt man in den
  // jeweiligen Menüpunkten ein (05.11.2026) – nicht hier.
  const isNew = !g;
  g = g || { name: "", members: [], filtering: true, lists_except: [], services_except: [], countries_except: [], pause: null };
  const err = el("p", { class: "err", role: "alert" });
  const name = el("input", { type: "text", value: g.name, placeholder: "z. B. Kinder", "aria-label": "Name", required: true });
  const members = el("textarea", { class: "rules grp-members", rows: "3", spellcheck: "false", "aria-label": "Mitglieder",
    placeholder: "192.168.27.0/24\n192.168.5.161" });
  members.value = g.members.join("\n");
  const d2 = el("dialog", { class: "dlg dlg-wide", "aria-label": isNew ? "Gruppe anlegen" : "Gruppe bearbeiten" });
  const close = () => { d2.close(); d2.remove(); };
  const body = el("div", { class: "dlg-body" },
    el("div", { class: "dlg-fields" }, el("label", {}, "Name", name),
      el("label", {}, "Mitglieder – je Zeile eine IP oder ein Netz (genauestes gewinnt)", members)),
    el("p", { class: "note" }, "Alles Gesperrte gilt auch für diese Gruppe. Ausnahmen und Zeiten stellst du dort ein, wo gesperrt wird: ",
      el("a", { href: "#/filter", text: "Filter" }), " (Listen), ", el("a", { href: "#/dienste", text: "Gesperrte Dienste" }),
      " (Ausnahmen, Zeiten), ", el("a", { href: "#/weltkarte", text: "Weltkarte" }), " (Länder), ",
      el("a", { href: "#/umschreibungen", text: "Umschreibungen" }), "."));
  d2.append(el("form", { method: "dialog", onsubmit: async (ev) => {
    ev.preventDefault(); err.textContent = "";
    // nur Name und Mitglieder – Filter, Ausnahmen, Zeiten bleiben, wie sie in den anderen Menüpunkten gesetzt sind
    const payload = { name: name.value.trim(), members: members.value.split(/[\s,;]+/).filter(Boolean) };
    try {
      await api(isNew ? "/rhiza/groups" : `/rhiza/groups/${g.id}`, { method: isNew ? "POST" : "PATCH", body: JSON.stringify(payload) });
      close(); await reload();
    } catch (e) { if (e.message !== "auth") err.textContent = String(e.message || e); }
  } },
    el("div", { class: "dlg-head" }, el("h2", { text: isNew ? "Gruppe anlegen" : `Gruppe „${g.name}“` }),
      el("button", { type: "button", class: "dlg-x", "aria-label": "Schließen", text: "×", onclick: close })),
    body, err,
    el("div", { class: "dlg-foot" },
      isNew ? null : el("button", { type: "button", class: "btn btn-danger", text: "Gruppe löschen", onclick: async () => {
        if (!confirm(`Gruppe „${g.name}“ löschen? Ihre Geräte gehören danach zu Standard (oder einer anderen passenden Gruppe).`)) return;
        try { await api(`/rhiza/groups/${g.id}`, { method: "DELETE" }); close(); await reload(); }
        catch (e) { if (e.message !== "auth") err.textContent = String(e.message || e); }
      } }),
      el("button", { type: "button", class: "btn", text: "Abbrechen", onclick: close }),
      el("button", { type: "submit", class: "btn btn-primary", text: isNew ? "Anlegen" : "Speichern" }))));
  document.body.append(d2);
  d2.showModal();
  name.focus();
}
const cl = { q: "" };
const geraete = (n) => `${nf.format(n)} ${n === 1 ? "Gerät" : "Geräte"}`;
async function pageClients() {
  const d = await api("/rhiza/groups");
  const c = await api("/rhiza/clients");
  if (location.hash.split("?")[0] !== "#/clients") return;
  const msg = el("p", { class: "err", role: "status" });
  const reload = () => pageClients().catch(fail);
  const std = d.standard;
  const cards = [el("div", { class: "card grp-card" },
    el("div", { class: "chart-head" }, el("h2", { text: "Standard" }), el("span", { class: "client-sub", text: geraete(std.clients) })),
    el("span", { class: "client-sub", text: "alle übrigen" }),
    groupTags({ filtering: true, lists_except: std.lists_except, services_except: std.services_except,
      countries_except: std.countries_except, pause: null }),
    el("p", { class: "note" }, `Gesperrt für alle: ${d.lists.length} Listen, ${d.services.length} Dienste, ` +
      (d.countries.length ? d.countries.join(", ") : "keine Länder") + " – einstellen unter ",
      el("a", { href: "#/filter", text: "Filter" }), ", ", el("a", { href: "#/dienste", text: "Dienste" }), ", ",
      el("a", { href: "#/weltkarte", text: "Weltkarte" })))];
  for (const g of d.groups) {
    cards.push(el("button", { type: "button", class: "card grp-card grp-edit", disabled: !d.editable, onclick: () => openGroup(g, d, reload).catch(fail),
      "aria-label": `Gruppe ${g.name} bearbeiten` },
      el("div", { class: "chart-head" }, el("h2", { text: g.name }), el("span", { class: "client-sub", text: geraete(g.clients) })),
      el("span", { class: "client-sub mono", text: g.members.length ? g.members.join(", ") : "noch keine Mitglieder" }),
      groupTags(g)));
  }
  const opts = [[null, "Standard"], ...d.groups.map((g) => [g.id, g.name])];
  const search = el("input", { type: "search", placeholder: "Gerät oder IP suchen", "aria-label": "Clients suchen", value: cl.q });
  const tbody = el("tbody");
  const paint = () => {
    const q = cl.q.trim().toLowerCase();
    const rows = c.clients.filter((x) => !q || x.ip.includes(q) || (x.name || "").toLowerCase().includes(q));
    tbody.replaceChildren(...rows.map((x) => {
      const sel = el("select", { "aria-label": `Gruppe für ${x.name || x.ip}`, disabled: !d.editable, onchange: async (ev) => {
        msg.textContent = "";
        const v = ev.target.value === "" ? null : Number(ev.target.value);
        try {
          const r = await api("/rhiza/clients/group", { method: "PUT", body: JSON.stringify({ ip: x.ip, group: v }) });
          msg.textContent = `${x.name || x.ip} → ${r.group_name}` + (r.how === "Subnetz" ? " (über das Netz)" : "");
          await reload();
        } catch (e) { if (e.message !== "auth") msg.textContent = String(e.message || e); }
      } }, opts.map(([id, n]) => el("option", { value: id === null ? "" : String(id), selected: id === x.group, text: n })));
      return el("tr", {},
        el("td", { class: "l-name" }, el("a", { class: "cl-ql", href: qlHref(x.ip), title: "Im Query-Log nur dieses Gerät beobachten",
          text: x.name || x.ip })),
        el("td", {}, el("span", { class: "grp-kind k-" + (x.how === "IP" ? "ip" : x.how === "Subnetz" ? "net" : "none"), text: x.how === "–" ? "Standard" : x.how }),
          " ", el("span", { class: "mono", text: x.ip })),
        el("td", {}, sel),
        el("td", { class: "muted", text: x.last ? ago(x.last) : "heute noch nicht" }),
        el("td", { class: "num" }, el("a", { class: "cl-ql", href: qlHref(x.ip), title: "Im Query-Log nur dieses Gerät beobachten",
          text: nf.format(x.count) })));
    }));
  };
  search.addEventListener("input", () => { cl.q = search.value; paint(); });
  paint();
  const table = el("section", { class: "card grp-clients", "aria-labelledby": "clients-h" },
    el("div", { class: "chart-head" }, el("h2", { id: "clients-h" }, "Clients ", el("span", { class: "cat-count", text: `${nf.format(c.clients.length)} in 24 h` })), search),
    msg,
    el("div", { class: "table-wrap" }, el("table", { class: "lists" },
      el("thead", {}, el("tr", {}, ["Gerät", "Erkannt an", "Gruppe", "Zuletzt", "24 h"].map((t) => el("th", { scope: "col", text: t })))),
      tbody)),
    el("p", { class: "note", text: "Klick auf Gerät oder Anzahl = Query-Log nur für dieses Gerät. Gruppe hier wählen = feste Zuordnung dieser IP (schlägt das Netz). „Standard“ löst sie wieder." }));
  const connect = el("aside", { class: "card grp-connect", "aria-labelledby": "neu-h" }, el("h2", { id: "neu-h", text: "Gerät verbinden" }),
    el("p", { class: "note", text: "Im Heimnetz ist nichts einzustellen: Die Anfragen kommen mit ihrer echten Quell-IP an." }),
    el("ul", { class: "bypass" },
      el("li", {}, "Feste IP oder DHCP-Reservierung → eigener Client (Gruppe in der Tabelle wählen)"),
      el("li", {}, "Sonst gilt die Gruppe des Netzes (z. B. Kinder-VLAN als 192.168.27.0/24)"),
      el("li", {}, "Namen kommen automatisch aus Kea und den eigenen Einträgen")),
    el("p", { class: "note", text: "Unterwegs per DoT (Hostname-Kennung) und DoH (Pfad-Kennung) mit .mobileconfig – kommt mit Teil 1.5." }));
  setMain(
    el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Clients & Gruppen" }),
      el("p", { text: "Alles Gesperrte gilt für alle Geräte · Gruppen und Geräte lassen sich bewusst ausnehmen · Namen aus Kea" })),
      d.editable ? el("button", { type: "button", class: "btn btn-primary", text: "Gruppe anlegen", onclick: () => openGroup(null, d, reload).catch(fail) }) : null),
    d.editable ? null : el("div", { class: "chip chip-warn", text: "Bearbeiten ist aus – settings_db in der Konfiguration setzen." }),
    el("section", { class: "grp-cards", "aria-label": "Gruppen" }, cards),
    el("div", { class: "geo-row" }, el("div", { class: "geo-left" }, table), connect));
}

/* ------------------------------------------------------------------ Weltkarte
   Nach dem Entwurf (Artifact „Weltkarte“): wohin Rhiza fragt (DNS-Server) bzw. wohin Geräte sich
   verbinden (Antwort-Ziele), letzte 24 h. Länderformen: Natural Earth 110m (gemeinfrei) als
   world.json in Grad (x = Länge, y = -Breite) – Welt und Europa sind nur verschiedene Ausschnitte.
   Punkte/Bögen in derselben Abbildung wie im Entwurf. Nur textContent, SVG per createElementNS. */
const SVGNS = svg('<svg></svg>').namespaceURI;     // ohne Namensraum-Adresse im Code
function svgNode(tag, attrs) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
  return e;
}
// Weltkarte: Standard ist die Erdkugel; die zuletzt gewählte Ansicht merkt sich der Browser
const geo = { mode: (() => { try { return localStorage.getItem("rhiza-geo-mode") || "live"; } catch (e) { return "live"; } })(), sel: null, world: null };
const setGeoMode = (k) => { geo.mode = k; try { localStorage.setItem("rhiza-geo-mode", k); } catch (e) { /* egal */ } };
const MAPS = {
  welt: { box: [-180, -80, 360, 138], ratio: "1000 / 383", lift: 0.22 },
  europa: { box: [-11, -61, 42, 20], ratio: "1000 / 722", lift: 0.18 },
};
const inEurope = (p) => p.lon >= -11 && p.lon <= 31 && p.lat >= 41 && p.lat <= 61;
const GEO_WARN = {
  US: "Vorsicht: Viele Apps holen Updates und Push-Nachrichten nur von US-Adressen. Erst testen – und: Google, Apple & Co. stehen laut Datenbank oft in den USA, auch wenn ein Server in Frankfurt antwortet.",
  IE: "Vorsicht: Hier stehen große CDN- und Cloud-Knoten für ganz Europa (Microsoft, Meta). Eine Sperre trifft viele normale Dienste.",
  NL: "Vorsicht: Hier stehen große CDN- und Cloud-Knoten für ganz Europa (AMS-IX). Eine Sperre trifft viele normale Dienste.",
};
function countryName(cc, d) {
  if (!cc) return "unbekannt";
  if (geo.world && geo.world[cc]) return geo.world[cc][0];
  const c = d && d.countries.find((x) => x.cc === cc);
  return c ? c.name : cc;
}
function geoMap(kind, d, places) {
  const m = MAPS[kind], [x0, y0, w, h] = m.box;
  const wrap = el("div", { class: "geo-map" });
  wrap.style.aspectRatio = m.ratio;
  const s = svgNode("svg", { viewBox: m.box.join(" "), preserveAspectRatio: "none", "aria-hidden": "true", class: "geo-svg" });
  const blocked = new Set(d.blocked);
  for (const [cc, [, path]] of Object.entries(geo.world || {})) {
    const cls = "geo-land" + (blocked.has(cc) ? " is-blocked" : "") + (cc === geo.sel ? " is-sel" : "");
    const p = svgNode("path", { d: path, class: cls, "vector-effect": "non-scaling-stroke" });
    p.addEventListener("click", () => { geo.sel = cc; pageGeo().catch(fail); });
    s.append(p);
  }
  const pos = (lat, lon) => [(lon - x0) / w * 100, (-lat - y0) / h * 100];
  const home = d.home;
  if (home) {                                         // Bögen von zu Hause
    const tiers = { weak: "", mid: "", strong: "" };
    const hx = home.lon, hy = -home.lat;
    for (const p of places) {
      if (p.kind === "anycast") continue;
      const px = p.lon, py = -p.lat, dist = Math.hypot(px - hx, py - hy);
      if (dist < 0.4) continue;
      const t = p.share >= 5 ? "strong" : p.share >= 1 ? "mid" : "weak";
      tiers[t] += `M${hx} ${hy}Q${(hx + px) / 2} ${Math.min(hy, py) - dist * m.lift} ${px} ${py}`;
    }
    for (const [t, dd] of Object.entries(tiers)) if (dd) s.append(svgNode("path", { d: dd, class: "geo-arc arc-" + t, "vector-effect": "non-scaling-stroke" }));
  }
  wrap.append(s);
  for (const p of places) {
    const [lx, ty] = pos(p.lat, p.lon);
    if (lx < 0 || lx > 100 || ty < 0 || ty > 100) continue;
    const size = Math.round((kind === "europa" ? 10 : 6) + Math.sqrt(p.share) * 2.6);
    const label = p.kind === "anycast" ? `Anycast in der Nähe (≤ ${nf.format(p.reach_km || 0)} km)` : `${p.city || "?"}, ${countryName(p.cc, d)}`;
    const b = el("button", { type: "button", class: "geo-dot" + (p.kind === "anycast" ? " is-any" : "") + (p.cc && p.cc === geo.sel ? " is-sel" : ""),
      "aria-label": `${label}: ${pf.format(p.share)} % (${nf.format(p.n)})`, title: `${label}\n${pf.format(p.share)} % · ${nf.format(p.n)}\n${p.detail.join("\n")}`,
      onclick: () => { if (p.cc) { geo.sel = p.cc; pageGeo().catch(fail); } } });
    b.style.left = lx + "%"; b.style.top = ty + "%";
    b.style.setProperty("--d", size + "px");
    wrap.append(b);
    if (kind === "europa" && p.share >= 2 && p.kind !== "anycast") {
      const lab = el("span", { class: "geo-label", "aria-hidden": "true", text: p.city || countryName(p.cc, d) });
      lab.style.left = lx + "%"; lab.style.top = ty + "%";
      wrap.append(lab);
    }
  }
  if (home) {
    const [lx, ty] = pos(home.lat, home.lon);
    const hm = el("span", { class: "geo-home", "aria-hidden": "true", title: home.name });
    hm.style.left = lx + "%"; hm.style.top = ty + "%";
    wrap.append(hm);
    if (kind === "europa") {
      const lab = el("span", { class: "geo-label geo-home-label", "aria-hidden": "true", text: home.name });
      lab.style.left = lx + "%"; lab.style.top = ty + "%";
      wrap.append(lab);
    }
  }
  return wrap;
}
function openHome(d) {
  // Standort: manuell (Name + Koordinaten oder Klick auf die Karte) oder automatisch (WAN-Adresse + GeoIP)
  const h = d.home || {};
  const err = el("p", { class: "err", role: "alert" });
  const hint = el("p", { class: "note" });
  const name = el("input", { type: "text", value: h.source === "auto" ? "" : (h.name || ""), placeholder: "z. B. Stuttgart", "aria-label": "Name" });
  const lat = el("input", { type: "text", inputmode: "decimal", value: h.source === "auto" || h.lat == null ? "" : String(h.lat).replace(".", ","), placeholder: "48,21", "aria-label": "Breite" });
  const lon = el("input", { type: "text", inputmode: "decimal", value: h.source === "auto" || h.lon == null ? "" : String(h.lon).replace(".", ","), placeholder: "9,02", "aria-label": "Länge" });
  const num = (i) => parseFloat(i.value.trim().replace(",", "."));
  let mode = h.source === "auto" ? "auto" : "manual";
  let view = "europa";
  const mapBox = el("div", { class: "geo-map home-map" });
  const dot = el("span", { class: "geo-home" });
  const drawMap = () => {
    const m = MAPS[view], [x0, y0, w, hh] = m.box;
    mapBox.style.aspectRatio = m.ratio;
    const s = svgNode("svg", { viewBox: m.box.join(" "), preserveAspectRatio: "none", class: "geo-svg" });
    for (const [, [, path]] of Object.entries(geo.world || {})) s.append(svgNode("path", { d: path, class: "geo-land", "vector-effect": "non-scaling-stroke" }));
    s.addEventListener("click", (ev) => {
      const r = s.getBoundingClientRect();
      const lo = x0 + (ev.clientX - r.left) / r.width * w, la = -(y0 + (ev.clientY - r.top) / r.height * hh);
      lat.value = la.toFixed(2).replace(".", ","); lon.value = lo.toFixed(2).replace(".", ",");
      setMode("manual"); place();
    });
    mapBox.replaceChildren(s, dot);
    place();
  };
  const place = () => {
    const la = num(lat), lo = num(lon), [x0, y0, w, hh] = MAPS[view].box;
    if (isNaN(la) || isNaN(lo)) { dot.hidden = true; return; }
    dot.hidden = false;
    dot.style.left = (lo - x0) / w * 100 + "%"; dot.style.top = (-la - y0) / hh * 100 + "%";
  };
  lat.addEventListener("input", place); lon.addEventListener("input", place);
  const views = el("div", { class: "seg seg-small", role: "group", "aria-label": "Kartenausschnitt" },
    [["europa", "Europa"], ["welt", "Welt"]].map(([k, l]) => el("button", { type: "button", "aria-pressed": String(view === k),
      onclick: (ev) => { view = k; for (const b of ev.target.parentNode.children) b.setAttribute("aria-pressed", String(b === ev.target)); drawMap(); }, text: l })));
  const manualBox = el("div", { class: "home-manual" },
    el("div", { class: "dlg-fields home-fields" }, el("label", {}, "Name", name), el("label", {}, "Breite (Nord)", lat), el("label", {}, "Länge (Ost)", lon)),
    el("div", { class: "chart-head" }, el("span", { class: "note", text: "oder auf die Karte klicken:" }), views), mapBox);
  const autoBox = el("div", { class: "home-auto" },
    el("p", { class: "geo-warn", text: "Automatisch: Rhiza ermittelt die eigene WAN-Adresse per DNS (whoami.akamai.net) und schlägt sie in der GeoIP-Datenbank nach – alle 6 h neu. Das ist oft der Standort des Providers (Telekom z. B. Frankfurt oder Bonn), nicht deiner. Die Anycast-Prüfung rechnet dann mit diesem Ort." }),
    hint);
  const detect = async () => {
    hint.textContent = "Erkenne …";
    try {
      const r = await api("/rhiza/geo/home/detect", { method: "POST" });
      hint.textContent = `Erkannt über ${r.ip}: ${r.name} (${r.country}), ${pf.format(r.lat)} / ${pf.format(r.lon)}` +
        (d.home && d.home.lat != null && d.home.source !== "auto" ? ` – ${nf.format(Math.round(distKm(d.home, r)))} km von „${d.home.name}“ entfernt` : "");
      return r;
    } catch (e) { hint.textContent = ""; if (e.message !== "auth") err.textContent = String(e.message || e); return null; }
  };
  const radios = el("div", { class: "home-modes", role: "radiogroup", "aria-label": "Standort bestimmen" });
  const setMode = (m) => {
    mode = m;
    for (const r of radios.querySelectorAll("input")) r.checked = r.value === m;
    manualBox.hidden = m !== "manual"; autoBox.hidden = m !== "auto";
    if (m === "auto" && !hint.textContent) detect();
  };
  for (const [v, l, sub] of [["manual", "Manuell", "Ort eingeben oder auf die Karte klicken – genau"],
    ["auto", "Automatisch", "aus der WAN-Adresse – oft nur der Provider-Standort"]]) {
    radios.append(el("label", { class: "geo-opt" }, el("input", { type: "radio", name: "home-mode", value: v, onchange: () => setMode(v) }),
      el("span", {}, l, el("br"), el("small", { text: sub }))));
  }
  const d2 = el("dialog", { class: "dlg dlg-wide", "aria-label": "Standort" });
  const close = () => { d2.close(); d2.remove(); };
  const send = async (body) => {
    err.textContent = "";
    try { await api("/rhiza/geo/home", { method: "PUT", body: JSON.stringify(body) }); close(); await pageGeo(); }
    catch (e) { if (e.message !== "auth") err.textContent = String(e.message || e); }
  };
  d2.append(el("form", { method: "dialog", onsubmit: (ev) => {
    ev.preventDefault();
    if (mode === "auto") return send({ auto: true });
    const la = num(lat), lo = num(lon);
    if (isNaN(la) || isNaN(lo)) { err.textContent = "Breite und Länge eintragen oder auf die Karte klicken."; return; }
    return send({ name: name.value.trim(), lat: la, lon: lo });
  } },
    el("div", { class: "dlg-head" }, el("h2", { text: "Standort" }), el("button", { type: "button", class: "dlg-x", "aria-label": "Schließen", text: "×", onclick: close })),
    el("div", { class: "dlg-body" },
      el("p", { class: "note", text: "Wird für die Bögen und die Anycast-Prüfung gebraucht (Entfernung zum Server gegen gemessene Laufzeit)." }),
      h.source === "config" ? el("p", { class: "note", text: "Zurzeit aus der Konfigurationsdatei (home_*). Was du hier speicherst, hat Vorrang." }) : null,
      radios, manualBox, autoBox),
    err,
    el("div", { class: "dlg-foot" },
      h.source === "ui" || h.source === "auto" ? el("button", { type: "button", class: "btn", text: "Aus der Oberfläche entfernen", onclick: () => send({ reset: true }) }) : null,
      el("button", { type: "button", class: "btn", text: "Abbrechen", onclick: close }),
      el("button", { type: "submit", class: "btn btn-primary", text: "Speichern" }))));
  document.body.append(d2);
  d2.showModal();
  drawMap();
  setMode(mode);
}
function distKm(a, b) {
  const r = Math.PI / 180, dLa = (b.lat - a.lat) * r, dLo = (b.lon - a.lon) * r;
  const x = Math.sin(dLa / 2) ** 2 + Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin(dLo / 2) ** 2;
  return 12742 * Math.asin(Math.min(1, Math.sqrt(x)));
}
/* ------------------------------------------------------------------ Erdkugel live (Weltkarte, dritte Ansicht)
   Idee (04.11.2026): drehbare Erde, live sieht man, wohin Anfragen gehen – Bogen vom Standort zum Ziel und ein
   „Einschlag“, wo die Antwort herkommt; gesperrte Länder eingefärbt, abgefangene Versuche als Einschlag in Orange.
   Ohne Bibliothek (CSP): Canvas 2D, orthografische Projektion der vorhandenen world.json. Daten alle 1,5 s von
   /api/rhiza/globe (Antworten aus dem Query-Log aller Prozesse, Fragen nach draußen aus dem Hauptprozess).
   Farben geprüft (dataviz-Validator, dunkel auf #0E1014): Antwort #2FA88E, Nameserver #6E8CF0, abgefangen #D4772B. */
const GLOBE_C = { answer: "#2FA88E", ns: "#6E8CF0", geo: "#D4772B" };
const globe = { lon: 9, lat: 35, zoom: 1, spin: true, show: { answer: true, ns: true, geo: true } };

function globeWorld(world) {
  // {CC: [Name, "M lon -lat L …Z M …"]} -> [{cc, name, rings: [[ [x,y,z], … ]], center}]
  const R = Math.PI / 180, vec = (lon, lat) => [Math.cos(lat * R) * Math.cos(lon * R), Math.cos(lat * R) * Math.sin(lon * R), Math.sin(lat * R)];
  return Object.entries(world).map(([cc, [name, path]]) => {
    const rings = [];
    let best = null, bestArea = -1;
    for (const part of path.split("M").filter(Boolean)) {
      const pts = part.replace(/Z/g, "").split("L").map((p) => p.trim().split(/\s+/).map(Number)).filter((p) => p.length === 2 && !isNaN(p[0]));
      if (pts.length < 3) continue;
      rings.push(pts.map(([lon, y]) => vec(lon, -y)));
      const xs = pts.map((p) => p[0]), ys = pts.map((p) => -p[1]);
      const area = (Math.max(...xs) - Math.min(...xs)) * (Math.max(...ys) - Math.min(...ys));
      if (area > bestArea) { bestArea = area; best = vec((Math.max(...xs) + Math.min(...xs)) / 2, (Math.max(...ys) + Math.min(...ys)) / 2); }
    }
    return { cc, name, rings, center: best };
  });
}
const gVec = (lon, lat) => { const R = Math.PI / 180; return [Math.cos(lat * R) * Math.cos(lon * R), Math.cos(lat * R) * Math.sin(lon * R), Math.sin(lat * R)]; };

async function pageGlobe() {
  if (!geo.world) geo.world = await fetch(ASSET + "world.json", { cache: "force-cache" }).then((r) => r.json());
  if (!globe.shapes) globe.shapes = globeWorld(geo.world);
  const first = await api("/rhiza/globe");
  if (location.hash.split("?")[0] !== "#/weltkarte" || geo.mode !== "live") return;
  const home = first.home;
  if (home && !globe.centered) { globe.lon = home.lon; globe.lat = Math.max(-60, Math.min(60, home.lat - 10)); globe.centered = true; }
  const homeV = home ? gVec(home.lon, home.lat) : null;
  const byCC = Object.fromEntries(globe.shapes.map((s) => [s.cc, s]));
  let blocked = new Set(first.blocked);
  const events = [];                      // laufende Animationen
  const count = { answer: 0, ns: 0, geo: 0, anycast: 0 };
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduced) globe.spin = false;

  const canvas = el("canvas", { class: "globe-canvas", role: "img", "aria-label": "Erdkugel mit den aktuellen DNS-Zielen" });
  const ctx = canvas.getContext("2d");
  const list = el("ol", { class: "globe-list", "aria-live": "off" });
  const stats = el("div", { class: "globe-stats" });
  const paintStats = () => stats.replaceChildren(
    ...[["answer", "Antwort-Ziele"], ["ns", "Fragen an Nameserver"], ["geo", "abgefangen (Land gesperrt)"]].map(([k, t]) =>
      el("span", { class: "globe-stat" }, el("i", { class: "globe-key k-" + k }), el("strong", { text: nf.format(count[k]) }), " " + t)),
    el("span", { class: "globe-stat muted", text: `davon Anycast in der Nähe: ${nf.format(count.anycast)}` }),
    count.answer + count.ns + count.geo < 5 ? el("span", { class: "globe-stat muted", text: "Wenig los: hier erscheint nur, was über Rhiza läuft – im Testbetrieb nur Geräte, die Port 5300 fragen." }) : null);
  paintStats();

  const addRow = (cls, label, text, sub) => {
    list.prepend(el("li", { class: "globe-row" }, el("i", { class: "globe-key k-" + cls, title: label }),
      el("span", {}, el("strong", { text }), el("small", { class: "client-sub", text: sub }))));
    while (list.children.length > 40) list.lastChild.remove();
  };
  const now = () => performance.now();
  const MAX_ARCS = 60;
  const ingest = (d, replay = false) => {
    // Rückblick: nacheinander statt alle auf einmal (alle 120 ms einer)
    let k = 0;
    const T = () => now() + (replay ? 120 * k++ : 0);
    for (const a of d.answers) {
      if (a.status === "geo") {
        count.geo++;
        const s = byCC[a.cc];
        if (s && s.center && globe.show.geo && (replay || events.length < MAX_ARCS)) events.push({ kind: "geo", to: s.center, t0: T() });
        addRow("geo", "abgefangen", a.name, `${a.cc} gesperrt · ${a.client} · ${hms(a.t)}`);
      } else {
        count.answer++;
        if (homeV && globe.show.answer && (replay || events.length < MAX_ARCS)) events.push({ kind: "answer", to: gVec(a.lon, a.lat), t0: T() });
        addRow("answer", "Antwort-Ziel", a.name, `${a.city ? a.city + ", " : ""}${a.cc} · ${a.ip} · ${a.client} · ${hms(a.t)}`);
      }
    }
    for (const n of d.ns) {
      count.ns++;
      if (n.anycast) count.anycast++;
      if (globe.show.ns && (replay || events.length < MAX_ARCS)) {
        if (n.anycast && homeV) events.push({ kind: "anycast", to: homeV, t0: T() });
        else if (homeV) events.push({ kind: "ns", to: gVec(n.lon, n.lat), t0: T() });
      }
      addRow("ns", "Nameserver", n.ip, `${n.anycast ? "Anycast in der Nähe" : (n.city ? n.city + ", " : "") + n.cc} · ${n.ms != null ? pf.format(n.ms) + " ms" : "keine Antwort"} · ${hms(n.t)}`);
    }
    paintStats();
  };
  ingest(first, true);
  let after = first.last_id, seq = first.seq;

  // ---------------------------------------------------------------- Zeichnen
  let W = 0, H = 0, dpr = 1;
  const fit = () => {
    const r = canvas.getBoundingClientRect();
    dpr = window.devicePixelRatio || 1;
    W = Math.max(300, r.width); H = Math.max(300, Math.min(r.width * 0.75, window.innerHeight - 220));
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    canvas.style.height = H + "px";
  };
  const proj = (v, lift = 1) => {
    const R = Math.PI / 180, l0 = globe.lon * R, p0 = globe.lat * R;
    const x1 = v[0] * Math.cos(-l0) - v[1] * Math.sin(-l0), y1 = v[0] * Math.sin(-l0) + v[1] * Math.cos(-l0), z1 = v[2];
    const depth = x1 * Math.cos(p0) + z1 * Math.sin(p0), up = -x1 * Math.sin(p0) + z1 * Math.cos(p0);
    const rad = Math.min(W, H) * 0.44 * globe.zoom;
    return { x: W / 2 + rad * y1 * lift, y: H / 2 - rad * up * lift, depth, vis: depth > 0 || (y1 * y1 + up * up) * lift * lift > 1, y1, up, rad };
  };
  const slerp = (a, b, t) => {
    const dot = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2])), om = Math.acos(dot);
    if (om < 1e-6) return a;
    const s = Math.sin(om), k1 = Math.sin((1 - t) * om) / s, k2 = Math.sin(t * om) / s;
    return [a[0] * k1 + b[0] * k2, a[1] * k1 + b[1] * k2, a[2] * k1 + b[2] * k2];
  };
  const drawRing = (ring) => {
    let any = false;
    ctx.beginPath();
    ring.forEach((v, i) => {
      const p = proj(v);
      let x = p.x, y = p.y;
      if (p.depth < 0) { const n = Math.hypot(p.y1, p.up) || 1; x = W / 2 + p.rad * p.y1 / n; y = H / 2 - p.rad * p.up / n; } else any = true;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.closePath();
    return any;
  };
  const frame = () => {
    if (!document.body.contains(canvas)) { clearInterval(poll); return; }
    const t = now();
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const c = proj([1, 0, 0]);
    // Meer
    const g = ctx.createRadialGradient(W / 2 - c.rad * 0.3, H / 2 - c.rad * 0.3, c.rad * 0.1, W / 2, H / 2, c.rad);
    g.addColorStop(0, "#1A2230"); g.addColorStop(1, "#10151D");
    ctx.beginPath(); ctx.arc(W / 2, H / 2, c.rad, 0, Math.PI * 2); ctx.fillStyle = g; ctx.fill();
    ctx.strokeStyle = "#2A3342"; ctx.lineWidth = 1; ctx.stroke();
    // Länder
    for (const s of globe.shapes) {
      const isBlocked = blocked.has(s.cc);
      for (const ring of s.rings) {
        if (!drawRing(ring)) continue;
        ctx.fillStyle = isBlocked ? "rgba(212,119,43,0.38)" : "#232A35";
        ctx.fill();
        ctx.strokeStyle = isBlocked ? "rgba(212,119,43,0.8)" : "#323C4B"; ctx.lineWidth = 0.6; ctx.stroke();
      }
    }
    // Standort
    if (homeV) {
      const p = proj(homeV);
      if (p.depth > 0) {
        ctx.beginPath(); ctx.arc(p.x, p.y, 4, 0, Math.PI * 2); ctx.fillStyle = "#E8ECF2"; ctx.fill();
        ctx.strokeStyle = "#0E1014"; ctx.lineWidth = 2; ctx.stroke();
        ctx.fillStyle = "#C9D1DC"; ctx.font = "12px IBM Plex Sans, system-ui, sans-serif"; ctx.fillText(home.name, p.x + 8, p.y - 6);
      }
    }
    // Bögen und Einschläge
    for (let i = events.length - 1; i >= 0; i--) {
      const e = events[i], age = (t - e.t0) / 1000;
      const col = GLOBE_C[e.kind === "anycast" ? "ns" : e.kind];
      if (age > 2.6) { events.splice(i, 1); continue; }
      if (age < 0) continue;                                         // Rückblick: kommt noch
      if ((e.kind === "answer" || e.kind === "ns") && homeV) {
        const grow = Math.min(1, age / 0.9), fade = age < 1.4 ? 1 : Math.max(0, 1 - (age - 1.4) / 1.2);
        const om = Math.acos(Math.max(-1, Math.min(1, homeV[0] * e.to[0] + homeV[1] * e.to[1] + homeV[2] * e.to[2])));
        const h = 0.04 + 0.22 * om / Math.PI;                        // weite Ziele höherer Bogen
        ctx.beginPath(); let started = false;
        const steps = 40;
        for (let k = 0; k <= steps * grow; k++) {
          const u = k / steps, p = proj(slerp(homeV, e.to, u), 1 + h * Math.sin(Math.PI * u));
          if (!p.vis) { started = false; continue; }
          if (!started) { ctx.moveTo(p.x, p.y); started = true; } else ctx.lineTo(p.x, p.y);
        }
        ctx.strokeStyle = col; ctx.globalAlpha = 0.85 * fade; ctx.lineWidth = 2; ctx.stroke(); ctx.globalAlpha = 1;
        if (grow >= 1) impact(e.to, col, age - 0.9);
      } else {
        impact(e.to, col, age, e.kind === "anycast" ? 0.6 : 1.2);
      }
    }
    requestAnimationFrame(frame);
    if (globe.spin && !drag && t - lastTouch > 3000) globe.lon = (globe.lon + 0.06) % 360;
  };
  const impact = (v, col, age, size = 1) => {
    if (age < 0 || age > 1.6) return;
    const p = proj(v);
    if (p.depth <= 0) return;
    const r = (3 + 16 * Math.min(1, age / 1.2)) * size, a = Math.max(0, 1 - age / 1.6);
    ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, Math.PI * 2); ctx.strokeStyle = col; ctx.globalAlpha = a; ctx.lineWidth = 2; ctx.stroke();
    ctx.beginPath(); ctx.arc(p.x, p.y, 3 * size, 0, Math.PI * 2); ctx.fillStyle = col; ctx.fill(); ctx.globalAlpha = 1;
  };

  // ---------------------------------------------------------------- Bedienung
  let drag = null, lastTouch = 0;
  canvas.addEventListener("pointerdown", (ev) => { drag = { x: ev.clientX, y: ev.clientY, lon: globe.lon, lat: globe.lat }; canvas.setPointerCapture(ev.pointerId); });
  canvas.addEventListener("pointermove", (ev) => {
    if (!drag) return;
    const k = 0.35 / globe.zoom;
    globe.lon = drag.lon - (ev.clientX - drag.x) * k;
    globe.lat = Math.max(-80, Math.min(80, drag.lat + (ev.clientY - drag.y) * k));
    lastTouch = now();
  });
  canvas.addEventListener("pointerup", () => { drag = null; lastTouch = now(); });
  canvas.addEventListener("wheel", (ev) => { ev.preventDefault(); globe.zoom = Math.max(0.7, Math.min(3, globe.zoom * (ev.deltaY < 0 ? 1.1 : 0.9))); lastTouch = now(); }, { passive: false });
  canvas.addEventListener("dblclick", () => { if (home) { globe.lon = home.lon; globe.lat = home.lat; globe.zoom = 1.6; } });
  const tog = (key, label) => {
    const b = el("input", { type: "checkbox", checked: globe.show[key] });
    b.addEventListener("change", () => { globe.show[key] = b.checked; });
    return el("label", { class: "globe-toggle" }, b, el("i", { class: "globe-key k-" + key }), el("span", { text: label }));
  };
  const spin = el("input", { type: "checkbox", checked: globe.spin });
  spin.addEventListener("change", () => { globe.spin = spin.checked; });

  const modes = el("div", { class: "seg geo-modes", role: "group", "aria-label": "Was wird gezeigt" },
    [["live", "Erdkugel live", "jetzt, drehbar"], ["dns", "DNS-Server", "wen Rhiza fragt · 24 h"], ["ziele", "Antwort-Ziele", "wohin Geräte sich verbinden · 24 h"]].map(([k, l, sub]) =>
      el("button", { type: "button", "aria-pressed": String(geo.mode === k), onclick: () => { setGeoMode(k); pageGeo().catch(fail); } },
        el("span", { text: l }), el("small", { text: sub }))));
  const notes = [];
  if (!home) notes.push("Kein Standort festgelegt – ohne ihn keine Bögen (Ansicht „DNS-Server“ → Standort festlegen).");
  if (!first.geoip) notes.push("GeoIP ist aus oder noch nicht geladen – ohne sie kein Ort für die Adressen.");
  setMain(
    el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Weltkarte" }),
      el("p", { text: "Live: wohin Anfragen gehen – Bogen vom Standort zum Ziel, Einschlag am Ziel. Beim Öffnen: Rückblick auf die letzte Stunde. Ziehen = drehen, Mausrad = Zoom, Doppelklick = zum Standort." })), modes),
    notes.map((n) => el("div", { class: "chip chip-warn", text: n })),
    el("div", { class: "globe-wrap" },
      el("section", { class: "card globe-card" }, canvas,
        el("div", { class: "globe-legend" }, tog("answer", "Antwort-Ziel"), tog("ns", "Nameserver (Anycast in der Nähe = Ring am Standort)"),
          tog("geo", "abgefangen – Land gesperrt"), el("span", { class: "globe-toggle" }, el("i", { class: "globe-key k-blocked" }), el("span", { text: "gesperrtes Land" })),
          el("label", { class: "globe-toggle" }, spin, el("span", { text: "dreht sich" }))),
        stats),
      el("aside", { class: "card globe-side" }, el("h2", { text: "Gerade eben" }), list,
        el("p", { class: "note", text: "Orte aus der GeoIP-Datenbank (DB-IP) – Anycast-Server antworten oft aus der Nähe; bei Nameservern prüft Rhiza das an der Laufzeit." }))));
  fit();
  new ResizeObserver(fit).observe(canvas);
  requestAnimationFrame(frame);
  let busy = false;
  const poll = setInterval(async () => {
    if (document.hidden || busy) return;
    if (!document.body.contains(canvas)) { clearInterval(poll); return; }
    busy = true;
    try {
      const d = await api(`/rhiza/globe?after=${after}&seq=${seq}`);
      after = d.last_id; seq = d.seq; blocked = new Set(d.blocked);
      ingest(d);
    } catch (e) { /* nächster Versuch */ } finally { busy = false; }
  }, 1500);
}

async function pageGeo() {
  if (geo.mode === "live") return pageGlobe();
  const mode = geo.mode;
  const [d, world] = await Promise.all([api("/rhiza/geo?mode=" + geo.mode),
    geo.world ? Promise.resolve(geo.world) : fetch(ASSET + "world.json", { cache: "force-cache" }).then((r) => r.json())]);
  geo.world = world;
  if (VIEW) d.editable = false;                     // eingebettet: nur ansehen (auch wenn Rhiza kein Passwort hat)
  if (location.hash.split("?")[0] !== "#/weltkarte" || geo.mode !== mode) return;   // inzwischen umgeschaltet (z. B. Erdkugel)
  const homeInfo = d.home;
  d.home = homeInfo && homeInfo.lat != null ? homeInfo : null;     // ohne Koordinaten: keine Bögen
  const dns = geo.mode === "dns";
  const placed = d.places.filter((p) => p.lat !== null && p.lat !== undefined);
  if (!geo.sel) geo.sel = (d.countries.find((c) => c.cc && c.cc !== "DE") || { cc: "DE" }).cc;
  const msg = el("p", { class: "err", role: "status" });

  const modes = el("div", { class: "seg geo-modes", role: "group", "aria-label": "Was wird gezeigt" },
    [["live", "Erdkugel live", "jetzt, drehbar"], ["dns", "DNS-Server", "wen Rhiza fragt · 24 h"], ["ziele", "Antwort-Ziele", "wohin Geräte sich verbinden · 24 h"]].map(([k, l, sub]) =>
      el("button", { type: "button", "aria-pressed": String(geo.mode === k), onclick: () => { setGeoMode(k); pageGeo().catch(fail); } },
        el("span", { text: l }), el("small", { text: sub }))));
  const SRC = { ui: "manuell", config: "aus der Konfiguration", auto: "automatisch" };
  const homeLine = el("p", { class: "geo-homeline" }, "Standort: ",
    el("strong", { text: d.home ? d.home.name : (homeInfo && homeInfo.error ? "nicht erkannt" : "nicht festgelegt") }),
    homeInfo ? el("span", { class: "muted", text: ` · ${SRC[homeInfo.source] || ""}` + (homeInfo.source === "auto" && homeInfo.ip ? ` über ${homeInfo.ip} – oft Provider-Standort` : "") }) : null,
    d.editable ? el("button", { type: "button", class: "btn btn-small", text: d.home ? "ändern" : "festlegen", onclick: () => openHome({ ...d, home: homeInfo }) }) : null);
  const head = el("header", { class: "page-head" },
    el("div", {}, el("h1", { text: "Weltkarte" }),
      el("p", { text: (dns ? "Wohin Rhiza fragt" : "Wohin deine Geräte sich verbinden") + ` · letzte 24 h · ${nf.format(d.total)} ` + (dns ? "Anfragen nach draußen" : "Antworten mit Adresse") }),
      homeLine),
    modes);
  const notes = [];
  if (!d.geoip.on) notes.push("GeoIP ist aus – geoip_file in der Konfiguration setzen.");
  else if (!d.geoip.loaded) notes.push("GeoIP-Datenbank wird geladen (DB-IP City Lite, ~60 MB) – gleich neu laden." + (d.geoip.error ? " Fehler: " + d.geoip.error : ""));
  if (!d.home) notes.push(homeInfo && homeInfo.error ? "Standort automatisch nicht erkannt: " + homeInfo.error + " – bitte manuell festlegen."
    : "Kein Standort festgelegt – ohne ihn keine Bögen und keine Anycast-Prüfung. Oben bei „Standort“ festlegen.");
  if (!d.blocking) notes.push("Sperre ist gerade aus – auch Länder-Sperren greifen nicht.");

  const k = d.kpi;
  const tiles = [
    ["In Deutschland", pf.format(k.de) + " %", dns ? "der Anfragen nach draußen" : "der Verbindungsziele", "k-ok"],
    ["In der EU", pf.format(k.eu) + " %", "inkl. Deutschland", ""],
    ["Außerhalb der EU", pf.format(k.non_eu) + " %", "davon USA " + pf.format(k.us) + " %", "k-warn"],
    dns ? ["Anycast in der Nähe", pf.format(k.anycast) + " %", "Ort laut Datenbank widerlegt (Laufzeit)", ""] : null,
    ["Gesperrte Länder", nf.format(k.blocked_countries), nf.format(k.tries) + " Versuche abgefangen", "k-bad"],
  ].filter(Boolean).map(([l, v, sub, cls]) => el("div", { class: "card kpi" }, el("span", { class: "kpi-label", text: l }),
    el("span", { class: "kpi-value " + cls, text: v }), el("span", { class: "kpi-sub", text: sub })));
  if (k.unknown) tiles.push(el("div", { class: "card kpi" }, el("span", { class: "kpi-label", text: "Ohne Ort" }),
    el("span", { class: "kpi-value", text: pf.format(k.unknown) + " %" }), el("span", { class: "kpi-sub", text: "private oder unbekannte Adressen" })));

  const legend = el("div", { class: "geo-legend" },
    d.home ? el("span", {}, el("i", { class: "lg-home" }), d.home.name) : null,
    el("span", {}, el("i", { class: "lg-dot" }), dns ? "Nameserver" : "Ziel"),
    dns ? el("span", {}, el("i", { class: "lg-any" }), "Anycast nah") : null,
    el("span", {}, el("i", { class: "lg-block" }), "gesperrtes Land"));
  const euShare = placed.filter(inEurope).reduce((a, p) => a + p.share, 0);
  const worldCard = el("section", { class: "card", "aria-labelledby": "welt-h" },
    el("div", { class: "chart-head" }, el("h2", { id: "welt-h" }, "Welt ", el("span", { class: "cat-count", text: "Land anklicken zum Auswählen" })), legend),
    geoMap("welt", d, placed.slice(0, 80)),
    el("p", { class: "note", text: `Europa: ${pf.format(euShare)} % · Ausschnitt unten` }));
  const euCard = el("section", { class: "card", "aria-labelledby": "eu-h" }, el("h2", { id: "eu-h", text: "Europa" }),
    geoMap("europa", d, placed.filter(inEurope).slice(0, 60)));

  // --- Land
  const cc = geo.sel, c = d.countries.find((x) => x.cc === cc) || { cc, n: 0, share: 0, eu: null, blocked: d.blocked.includes(cc) };
  const blocked = d.blocked.includes(cc);
  const inCountry = d.places.filter((p) => p.cc === cc);
  const pick = el("select", { "aria-label": "Land wählen", onchange: (ev) => { geo.sel = ev.target.value; pageGeo().catch(fail); } },
    Object.entries(geo.world || {}).sort((a, b) => a[1][0].localeCompare(b[1][0], "de"))
      .map(([code, [name]]) => el("option", { value: code, selected: code === cc, text: name })));
  if (!(geo.world || {})[cc]) pick.prepend(el("option", { value: cc, selected: true, text: countryName(cc, d) }));
  const save = async (list) => {
    msg.textContent = "";
    try { await api("/rhiza/geo", { method: "PUT", body: JSON.stringify({ blocked: list }) }); await pageGeo(); }
    catch (e) { if (e.message !== "auth") msg.textContent = String(e.message || e); }
  };
  let action;
  if (blocked) {
    action = el("div", { class: "geo-blockbox" },
      el("strong", { text: "Gesperrt · gilt für alle Geräte" }),
      el("span", { text: "Ausgenommen: " + exceptText(c.except) }),
      el("span", { text: "Antworten mit Adressen dort werden gefiltert (bleibt keine übrig → 0.0.0.0)." }),
      d.avoid_ns ? el("span", { text: "Nameserver dort werden nicht gefragt (nach gemessenem Ort)." }) : null,
      el("span", { text: `${nf.format(c.tries || 0)} abgefangene Versuche in 24 h` }),
      d.editable ? el("button", { type: "button", class: "btn", text: "Sperre aufheben", onclick: () => save(d.blocked.filter((x) => x !== cc)) }) : null);
  } else if (cc === "DE") {
    action = el("p", { class: "note", text: "Deutschland lässt sich nicht sperren – hier stehen u. a. Root- und .de-Server." });
  } else {
    action = el("div", { class: "geo-blockform" },
      el("strong", { text: "Land sperren" }),
      el("label", { class: "geo-opt" }, el("input", { type: "checkbox", checked: true, disabled: true }),
        el("span", {}, `Antworten mit Adressen in ${countryName(cc, d)} herausfiltern`, el("br"), el("small", { text: "bleibt keine Adresse übrig → 0.0.0.0" }))),
      el("label", { class: "geo-opt" }, el("input", { type: "checkbox", checked: !!d.avoid_ns, disabled: true }),
        el("span", {}, "Nameserver dort nicht mehr fragen", el("br"), el("small", { text: d.avoid_ns ? "an – gilt für alle gesperrten Länder (Schalter unter „Gesperrte Länder“)"
          : "aus – Schalter unter „Gesperrte Länder“, gilt für alle gesperrten Länder" }))),
      el("label", { class: "geo-opt is-later" }, el("input", { type: "checkbox", disabled: true }),
        el("span", {}, "Auch in OPNsense sperren", el("br"), el("small", { text: "folgt – GeoIP-Alias, nur nach ausdrücklichem OK" }))),
      el("p", { class: "note", text: dns ? `Rhiza hat ${nf.format(c.n)}-mal Server dort gefragt – die Sperre betrifft nur Antwort-Adressen (Ansicht „Antwort-Ziele“ zeigt, wie viele).`
        : `Betroffen wären ${nf.format(c.n)} Antworten der letzten 24 h (laut Datenbank-Ort).` }),
      GEO_WARN[cc] ? el("p", { class: "geo-warn", text: GEO_WARN[cc] }) : null,
      d.editable ? el("button", { type: "button", class: "btn btn-block", text: `${countryName(cc, d)} sperren`, onclick: () => save([...d.blocked, cc]) })
        : el("p", { class: "note", text: "Bearbeiten ist aus – settings_db in der Konfiguration setzen." }));
  }
  const forWhom = d.editable && blocked ? el("div", { class: "geo-forwhom" },
    el("button", { type: "button", class: "btn btn-small", "aria-label": `Ausnahmen für ${countryName(cc, d)}`,
      text: "Ausnahmen festlegen", onclick: () => openExceptions("country", cc, countryName(cc, d), () => pageGeo()).catch(fail) })) : null;
  const panel = el("section", { class: "card geo-panel", "aria-labelledby": "sel-h" },
    el("div", { class: "chart-head" }, el("h2", { id: "sel-h", text: countryName(cc, d) }),
      el("span", { class: "kpi-value " + (blocked ? "k-bad" : "k-warn"), text: blocked ? "gesperrt" : pf.format(c.share || 0) + " %" })),
    pick,
    el("div", { class: "geo-chips" }, el("span", { class: "chip-s mono", text: cc }),
      c.eu === true ? el("span", { class: "chip-s is-eu", text: "EU" }) : c.eu === false ? el("span", { class: "chip-s is-noneu", text: "außerhalb der EU" }) : null,
      el("span", { class: "chip-s", text: nf.format(c.n) + (dns ? " Anfragen" : " Antworten") })),
    inCountry.length ? el("ul", { class: "geo-items" }, inCountry.slice(0, 6).map((p) =>
      el("li", { text: `${p.city || "?"} (${pf.format(p.share)} %): ${p.detail.join(", ")}` })))
      : el("p", { class: "note", text: "Zurzeit keine " + (dns ? "Anfragen" : "Verbindungen") + " dorthin." }),
    forWhom, msg, action,
    null);
  const blockedList = el("section", { class: "card", "aria-labelledby": "gesperrt-h" }, el("h2", { id: "gesperrt-h", text: "Gesperrte Länder · gelten für alle" }),
    d.blocked.length ? el("ul", { class: "geo-blocked" }, d.blocked.map((b) => {
      const bc = d.countries.find((x) => x.cc === b) || {};
      return el("li", {}, el("button", { type: "button", class: "linkish", onclick: () => { geo.sel = b; pageGeo().catch(fail); } },
        el("span", { text: countryName(b, d) + " " }), el("span", { class: "mono muted", text: b }),
        bc.except ? el("small", { class: "client-sub geo-tgt", text: "ausgenommen: " + exceptText(bc.except) }) : null),
        el("span", { class: "k-bad", text: `${nf.format(bc.tries || 0)} Versuche` }));
    })) : el("p", { class: "note", text: "Kein Land gesperrt." }),
    nsAvoidBox(d, msg));

  // --- Tabelle (Alternative zur Karte) und Erklärung
  const table = el("details", { class: "table-view" }, el("summary", { text: `Als Tabelle (${d.places.length} Orte)` }),
    el("div", { class: "table-wrap" }, el("table", { class: "lists" },
      el("thead", {}, el("tr", {}, ["Ort", "Land", "Anteil", dns ? "Anfragen" : "Antworten", dns ? "Server" : "häufigste Namen"].map((t) => el("th", { scope: "col", text: t })))),
      el("tbody", {}, d.places.map((p) => el("tr", {}, el("td", { text: p.kind === "anycast" ? "Anycast in der Nähe" : (p.city || "–") }),
        el("td", { text: p.cc ? `${countryName(p.cc, d)} (${p.cc})` : p.country }), el("td", { class: "num", text: pf.format(p.share) + " %" }),
        el("td", { class: "num", text: nf.format(p.n) }), el("td", { class: "mono", text: p.detail.join(", ") })))))));
  const any = dns ? (d.servers || []).find((s) => s.kind === "anycast" && s.km) : null;
  const why = el("section", { class: "card geo-why" },
    el("h2", { text: dns ? "Warum Anycast-Server nicht „in den USA“ stehen" : "Wie genau ist der Ort?" }),
    el("p", { text: dns
      ? (any ? `Die Datenbank sagt für ${any.ip}${any.name !== any.ip ? " (" + any.name + ")" : ""} „${any.country}“ – ${nf.format(any.km)} km entfernt. Gemessen sind aber ${pf.format(any.ms_min)} ms: Licht schafft in Glasfaser rund 200 km pro Millisekunde, hin und zurück also höchstens ${nf.format(any.reach_km)} km. Root- und große Nameserver nutzen Anycast – dieselbe Adresse an vielen Orten. Deshalb zählt hier der gemessene Standort, sonst würde „USA sperren“ auch die Root-Server treffen.`
        : "Root- und große Nameserver nutzen Anycast – dieselbe Adresse an vielen Orten. Rhiza vergleicht den Ort laut Datenbank mit der gemessenen Laufzeit (Glasfaser: ~200 km/ms); ist er physikalisch zu weit weg, zählt der Server als „Anycast in der Nähe“.")
      : "Für Antwort-Ziele misst Rhiza keine Laufzeit – es gilt der Ort laut Datenbank. Große Anbieter (Google, Apple, Microsoft) stehen dort oft am Firmensitz, auch wenn ein Server in Frankfurt antwortet. Der Anteil „außerhalb der EU“ ist deshalb eher zu hoch." }));
  const foot = el("p", { class: "note geo-foot" }, "IP-Geolokalisierung: ",
    el("a", { href: "https://db-ip.com", rel: "noopener noreferrer", target: "_blank", text: "IP Geolocation by DB-IP" }),
    " (CC BY 4.0)" + (d.geoip.built ? ", Stand " + new Date(d.geoip.built * 1000).toLocaleDateString(LOC) : "") + " · Karte: Natural Earth (gemeinfrei)");

  setMain(head, ...notes.map((t) => el("div", { class: "chip chip-warn", text: t })),
    el("section", { class: "kpis geo-kpis", "aria-label": "Verteilung" }, tiles), worldCard,
    el("div", { class: "geo-row" }, el("div", { class: "geo-left" }, euCard, table), el("aside", { class: "geo-right", "aria-label": "Land" }, panel, blockedList)),
    why, foot);
}

/* Weltkarte Stufe 2: Nameserver in gesperrten Ländern nicht fragen – ein Schalter für alle gesperrten Länder.
   Ort nach Messung: widerlegt die Laufzeit den Datenbank-Ort (Anycast in der Nähe), wird der Server weiter gefragt. */
function nsAvoidBox(d, msg) {
  const sw = el("input", { type: "checkbox", checked: !!d.avoid_ns, disabled: !d.editable,
    onchange: async () => {
      msg.textContent = "";
      try { await api("/rhiza/geo", { method: "PUT", body: JSON.stringify({ avoid_ns: sw.checked }) }); await pageGeo(); }
      catch (e) { sw.checked = !sw.checked; if (e.message !== "auth") msg.textContent = String(e.message || e); }
    } });
  const list = d.ns_avoided || [];
  return el("div", { class: "geo-nsavoid" },
    el("label", { class: "geo-opt" }, sw,
      el("span", {}, "Nameserver in gesperrten Ländern nicht fragen", el("br"),
        el("small", { text: "nach gemessenem Ort: Anycast in der Nähe wird weiter gefragt · gilt für alle Geräte · stehen alle Nameserver eines Namens dort → gesperrt (0.0.0.0)" }))),
    d.avoid_ns && list.length ? el("details", {}, el("summary", { text: `${nf.format(list.length)} Nameserver übergangen (24 h)` }),
      el("ul", { class: "geo-items" }, list.map((x) => el("li", {}, el("span", { class: "mono", text: x.ip }),
        el("span", { text: ` ${countryName(x.cc, d)} · ${nf.format(x.n)}×` })))))
      : d.avoid_ns ? el("p", { class: "note", text: "Noch kein Nameserver übergangen." }) : null);
}

/* ------------------------------------------------------------------ Einstellungen
   System und Leistung: Kerne dieses Rechners, Zahl der DNS-Prozesse (wirkt sofort, ohne Neustart). */
/* ------------------------------------------------------------------ Einstellungen statt TOML
   Karten nach Thema; je Karte ein „Speichern“ (PUT /api/rhiza/config, nur geänderte Felder) – wirkt sofort, auch in den
   Helfer-Prozessen. Werte aus der Oberfläche gelten vor der TOML. */
async function configCards() {
  const c = await api("/rhiza/config");
  const ro = !c.editable, v = c.values;
  const sw = (on, label) => el("input", { type: "checkbox", checked: on, disabled: ro, class: "cfg-sw", "aria-label": label });
  const num = (val, label, attrs = {}) => el("input", { type: "number", value: String(val), readonly: ro, "aria-label": label, ...attrs });
  const ctl = {   // Feld -> { node, get }
    bool: (k, label) => { const x = sw(v[k], label); return { node: el("div", { class: "cs-ctl" }, x), get: () => x.checked }; },
    num: (k, label, unit, scale = 1, step = "1") => {
      const x = num(+(v[k] / scale).toFixed(2), label, { step });
      return { node: el("div", { class: "cs-ctl" }, x, el("span", { class: "cs-unit", text: unit })),
        get: () => scale === 1 && !String(step).includes(".") ? Math.round(Number(x.value)) : Math.round(Number(x.value) * scale * 1000) / 1000 };
    },
    sel: (k, label, opts) => {
      const x = el("select", { "aria-label": label, disabled: ro }, opts.map(([o, t]) => el("option", { value: o, text: t }))); x.value = v[k];
      return { node: el("div", { class: "cs-ctl" }, x), get: () => x.value };
    },
    ip: (k, label) => { const x = el("input", { type: "text", value: v[k], readonly: ro, "aria-label": label, spellcheck: "false" });
      return { node: el("div", { class: "cs-ctl" }, x), get: () => x.value.trim() }; },
    list: (k, label, ph) => { const x = el("textarea", { class: "rules cfg-list", rows: "3", readonly: ro, "aria-label": label, placeholder: ph, spellcheck: "false" });
      x.value = (v[k] || []).join("\n");
      return { node: x, wide: true, get: () => x.value.split(/[\s,]+/).filter(Boolean) }; },
  };
  const card = (title, sub, rows, after) => {
    const msg = el("span", { class: "client-sub", "aria-live": "polite" });
    const got = {};
    const body = el("div", { class: "cs-rows" }, rows.map(([k, label, help, make]) => {
      if (!make) return el("div", { class: "cs-group", text: k });
      const x = got[k] = make(k, label);
      const head = el("div", {}, el("strong", { text: label }), el("small", { class: "client-sub", text: help }),
        c.from_ui.includes(k) ? el("small", { class: "cfg-ui", text: "in der Oberfläche eingestellt" }) : null);
      return x.wide ? el("div", { class: "cs-row cfg-wide" }, head, x.node) : el("div", { class: "cs-row" }, head, x.node);
    }));
    const save = el("button", { type: "button", class: "btn btn-primary", text: "Speichern", disabled: ro, onclick: async () => {
      const out = {};
      for (const [k, x] of Object.entries(got)) { const nv = x.get(); if (JSON.stringify(nv) !== JSON.stringify(v[k])) out[k] = nv; }
      if (!Object.keys(out).length) { msg.textContent = "nichts geändert"; return; }
      msg.textContent = "wird gespeichert …";
      try {
        const r = await api("/rhiza/config", { method: "PUT", body: JSON.stringify(out) });
        Object.assign(v, r.values); for (const k of Object.keys(out)) if (!c.from_ui.includes(k)) c.from_ui.push(k);
        msg.textContent = "gespeichert – wirkt sofort";
      } catch (e) { if (e.message !== "auth") msg.textContent = "Fehler: " + (e.message || e); }
    } });
    return el("section", { class: "card cache-set" }, el("div", { class: "chart-head" }, el("h2", { text: title })),
      sub ? el("p", { class: "note", text: sub }) : null, body, after || null, el("div", { class: "form-row" }, save, msg));
  };
  const H = 3600;
  // Passwort
  const pw = (label) => el("input", { type: "password", autocomplete: "new-password", "aria-label": label, readonly: ro });
  const cur = pw("Bisheriges Passwort"), nw = pw("Neues Passwort"), nw2 = pw("Neues Passwort wiederholen");
  const pmsg = el("span", { class: "client-sub", "aria-live": "polite" });
  const pwBox = el("section", { class: "card cache-set" }, el("div", { class: "chart-head" }, el("h2", { text: "Passwort der Oberfläche" })), el("div", { class: "cfg-pw" },
    c.password_set ? el("label", {}, el("span", { text: "Bisheriges Passwort" }), cur) : el("p", { class: "time-err", text: "Noch kein Passwort – jeder aus den erlaubten Netzen kann alles ändern." }),
    el("label", {}, el("span", { text: "Neues Passwort (mind. 8 Zeichen)" }), nw), el("label", {}, el("span", { text: "Wiederholen" }), nw2),
    el("div", { class: "form-row" }, el("button", { type: "button", class: "btn", text: "Passwort ändern", disabled: ro, onclick: async () => {
      if (nw.value !== nw2.value) { pmsg.textContent = "Die beiden neuen Passwörter sind verschieden."; return; }
      try {
        await api("/rhiza/password", { method: "POST", body: JSON.stringify({ current: cur.value, new: nw.value }) });
        cur.value = nw.value = nw2.value = ""; pmsg.textContent = "geändert – gilt ab der nächsten Anmeldung";
      } catch (e) { if (e.message !== "auth") pmsg.textContent = "Fehler: " + (e.message || e); }
    } }), pmsg)));
  return [
    card("Zugriff", "Wer Rhiza fragen und die Oberfläche öffnen darf." + (c.client ? " Deine Adresse " + c.client + " muss dabei bleiben." : ""), [
      ["allow", "Erlaubte Netze", "DNS (Port 53) und Oberfläche – eine Zeile je Netz. DoT/DoH/DoQ mit Client-ID gehen auch von außen.", (k, l) => ctl.list(k, l, "192.168.0.0/16")],
      ["api_listen", "Oberfläche lauscht auf", "Adresse:Port je Zeile, z. B. 192.0.2.1:8053 – eigene Oberfläche im LAN (mit Passwort). Leer = nur über die OPNsense (Dienste → Rhiza DNS). Wirkt sofort." +
        (c.via ? ` Du bist über ${c.via} verbunden – diese Adresse muss dabei bleiben.` : ""), (k, l) => ctl.list(k, l, "192.0.2.1:8053")],
      ["web_ui", "Oberfläche im Browser", "Aus = die Seite auf Port 8053 ist gesperrt, Rhiza nur noch über die OPNsense (Dienste → Rhiza DNS). Die API (z. B. IP-Symcon) und die eingebettete Weltkarte gehen weiter.", ctl.bool],
      ["api_session_timeout", "Anmeldung gilt", "ohne Klick – danach neu anmelden", (k, l) => ctl.num(k, l, "Minuten", 60)],
    ]),
    pwBox,
    card("Antwort bei Sperre", "Was ein Gerät für einen gesperrten Namen bekommt (Filter, Dienste, Zeitfilter, Länder).", [
      ["blocking_mode", "Art", "Standard: A 0.0.0.0, AAAA ::, sonst „keine Daten“. NXDOMAIN = „gibt es nicht“. REFUSED = abgelehnt.", (k, l) => ctl.sel(k, l, [["default", "Standard"], ["null_ip", "0.0.0.0 / ::"], ["nxdomain", "NXDOMAIN"], ["refused", "REFUSED"], ["custom_ip", "Eigene IP"]])],
      ["blocking_ipv4", "Eigene IPv4", "nur bei „Eigene IP“ – z. B. eine Hinweisseite", ctl.ip],
      ["blocking_ipv6", "Eigene IPv6", "nur bei „Eigene IP“", ctl.ip],
      ["blocked_response_ttl", "TTL", "so lange merkt sich das Gerät die Sperre", (k, l) => ctl.num(k, l, "Sekunden")],
      ["blocked_ede", "Sperrgrund mitschicken (EDE)", "Grund der Sperre in der Antwort (RFC 8914, z. B. für dig). Im Query-Log steht er immer.", ctl.bool],
    ]),
    card("Schutz", null, [
      ["rebind_protection", "Rebind-Schutz", "Private Adressen (192.168.x, 10.x …) für fremde Namen verwerfen – schützt Router und Geräte im Heimnetz.", ctl.bool],
      ["private_domains", "Ausnahmen vom Rebind-Schutz", "Domains, die private Adressen liefern dürfen (z. B. fritz.box, plex.direct) – eine je Zeile.", (k, l) => ctl.list(k, l, "plex.direct")],
      ["special_domains", "Umgehungsschutz", "Firefox-DoH-Kanarienvogel, iCloud Private Relay und DDR abschalten – sonst gehen Geräte an Rhiza vorbei.", ctl.bool],
      ["locally_served_zones", "Lokale Zonen", "Private Rückwärtszonen, home.arpa, local. … selbst beantworten statt ins Internet (RFC 6303/6761).", ctl.bool],
    ]),
    card("Auflösung ab Root", "Nur bei „Ab Root“ (Schritt 6). Standardwerte passen fast immer.", [
      ["qname_minimization", "QNAME-Minimierung", "Root sieht nur „de.“, nicht den ganzen Namen (RFC 9156).", ctl.bool],
      ["case_randomization", "0x20", "Zufällige Groß-/Kleinschreibung gegen gefälschte Antworten.", ctl.bool],
      ["prefetch", "Prefetch", "Häufige Einträge kurz vor Ablauf im Hintergrund erneuern.", ctl.bool],
      ["timeout", "Timeout je Nameserver", "danach der nächste", (k, l) => ctl.num(k, l, "Sekunden", 1, "0.1")],
      ["retries", "Versuche je Zone", "Runden über alle Nameserver einer Zone", (k, l) => ctl.num(k, l, "mal")],
      ["edns_payload", "EDNS-Puffergröße", "1232 passt in jede Leitung (auch WireGuard MTU 1280)", (k, l) => ctl.num(k, l, "Byte")],
    ]),
    card("Aktualisierung", null, [
      ["filter_refresh", "Filterlisten erneuern", "Listen per URL neu laden", (k, l) => ctl.num(k, l, "Stunden", H)],
      ["services_refresh", "Dienste-Liste erneuern", "AdGuards services.json neu laden", (k, l) => ctl.num(k, l, "Stunden", H)],
      ["selftest_interval", "Selbsttest ab Root", "prüft, ob Antworten wirklich von Root kommen – 0 = nur beim Start", (k, l) => ctl.num(k, l, "Stunden", H, "0.5")],
    ]),
  ];
}

/* Meldungen per Gotify – Einstellungen, Ereignisse, „Test senden“, letzte Meldungen. Token wird nie angezeigt. */
async function gotifyCard() {
  const g = await api("/rhiza/gotify");
  const ro = !g.editable;
  const on = el("input", { type: "checkbox", checked: g.enabled, disabled: ro, class: "cfg-sw", "aria-label": "Gotify an" });
  const url = el("input", { type: "text", value: g.url, readonly: ro, placeholder: "10.0.0.1:8070", "aria-label": "Gotify-Adresse", spellcheck: "false" });
  const tok = el("input", { type: "password", autocomplete: "off", readonly: ro, "aria-label": "App-Token",
    placeholder: g.token_set ? "gesetzt – leer lassen = bleibt" : "App-Token aus Gotify (Apps → Rhiza)" });
  const evs = g.events.map((e) => [e.id, el("input", { type: "checkbox", checked: e.on, disabled: ro, class: "cfg-sw", "aria-label": e.title })]);
  const msg = el("span", { class: "client-sub", "aria-live": "polite" });
  const recent = el("div", {});
  const paintRecent = (list) => recent.replaceChildren(list.length ? el("div", { class: "table-wrap" }, el("table", { class: "lists" },
    el("thead", {}, el("tr", {}, ["Zeit", "Meldung", ""].map((t) => el("th", { scope: "col", text: t })))),
    el("tbody", {}, list.map((r) => el("tr", {}, el("td", { class: "mono", text: hms(r.time) }),
      el("td", {}, el("strong", { text: r.title }), el("br"), el("small", { class: "client-sub", text: r.message })),
      el("td", {}, el("span", { class: "badge " + (r.ok ? "b-upstream" : "b-error"), text: r.ok ? "gesendet" : (r.error || "Fehler") })))))))
    : el("p", { class: "empty", text: "Seit dem Start noch keine Meldung." }));
  paintRecent(g.recent);
  const body = () => ({ enabled: on.checked, url: url.value.trim(), token: tok.value.trim(), events: Object.fromEntries(evs.map(([k, x]) => [k, x.checked])) });
  const rows = el("div", { class: "cs-rows" },
    el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Meldungen senden" }), el("small", { class: "client-sub", text: "Wichtiges aus Rhiza als Push-Nachricht (Gotify-App auf dem Handy)." })), el("div", { class: "cs-ctl" }, on)),
    el("div", { class: "cs-row cfg-wide" }, el("div", {}, el("strong", { text: "Gotify-Server" }), el("small", { class: "client-sub", text: "Adresse und Port, z. B. 10.0.0.1:8070 – für HTTPS das Schema „https“ davorschreiben" })), url),
    el("div", { class: "cs-row cfg-wide" }, el("div", {}, el("strong", { text: "App-Token" }), el("small", { class: "client-sub", text: "In Gotify unter „Apps“ eine App „Rhiza“ anlegen und ihren Token hier eintragen." })), tok),
    el("div", { class: "cs-group", text: "Was gemeldet wird" }),
    g.events.map((e, i) => el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: e.title }), el("small", { class: "client-sub", text: `${e.text} · Priorität ${e.priority}` })),
      el("div", { class: "cs-ctl" }, evs[i][1]))));
  return el("section", { class: "card cache-set" }, el("div", { class: "chart-head" }, el("h2", { text: "Meldungen (Gotify)" }),
      el("span", { class: "client-sub", text: "gleiche Meldung höchstens einmal je Stunde" })),
    rows,
    el("div", { class: "form-row" },
      el("button", { type: "button", class: "btn btn-primary", text: "Speichern", disabled: ro, onclick: async () => {
        msg.textContent = "";
        try { const r = await api("/rhiza/gotify", { method: "PUT", body: JSON.stringify(body()) }); tok.value = "";
          tok.placeholder = r.token_set ? "gesetzt – leer lassen = bleibt" : tok.placeholder; msg.textContent = "gespeichert"; }
        catch (e) { if (e.message !== "auth") msg.textContent = "Fehler: " + (e.message || e); }
      } }),
      el("button", { type: "button", class: "btn", text: "Test senden", disabled: ro, onclick: async () => {
        msg.textContent = "sende …";
        try { const r = await api("/rhiza/gotify/test", { method: "POST", body: JSON.stringify({ url: url.value.trim(), token: tok.value.trim() }) });
          msg.textContent = r.ok ? "Test-Meldung angekommen" : "nicht angekommen: " + r.error; }
        catch (e) { if (e.message !== "auth") msg.textContent = "Fehler: " + (e.message || e); }
      } }), msg),
    el("h3", { class: "up-h3", text: "Letzte Meldungen" }), recent);
}

/* Protokoll und Statistik – wie AdGuards „Konfiguration der Protokolle“ / „Statistikkonfiguration“. */
async function loggingCards() {
  const d = await api("/rhiza/logging");
  const ro = !d.editable;
  const H = 3600;
  const fmtWhen = (ts) => ts ? new Date(ts * 1000).toLocaleString(LOC) : "–";
  const block = (prefix, title, enabledLabel, enabledSub, presets, ignoreSub, clearText, clearWhat, sizeText) => {
    const on = el("input", { type: "checkbox", checked: d[prefix + "_enabled"], disabled: ro, class: "cfg-sw" });
    const hours = d[prefix + "_hours"];
    const name = "ret-" + prefix;
    const known = presets.some(([h]) => h === hours);
    const custom = el("input", { type: "number", min: "1", max: String(365 * 24), value: String(hours), readonly: ro, "aria-label": "Stunden" });
    const radios = [["custom", "Benutzerdefiniert"], ...presets].map(([h, t]) => {
      const r = el("input", { type: "radio", name, value: String(h), disabled: ro, checked: h === "custom" ? !known : h === hours });
      r.addEventListener("change", () => { customRow.hidden = !radios[0][0].checked; });
      return [r, el("label", { class: "cat-item" }, r, el("span", { text: t }))];
    });
    const customRow = el("div", { class: "cs-ctl log-custom" }, custom, el("span", { class: "cs-unit", text: "Stunden" }));
    customRow.hidden = known;
    const ign = el("textarea", { class: "rules cfg-list", rows: "4", readonly: ro, spellcheck: "false", "aria-label": "Ignorierte Domains",
      placeholder: "Ignorierte Domains (je Zeile eine): x.de · *.x.de · ||x.de^" });
    ign.value = (d[prefix + "_ignore"] || []).join("\n");
    const msg = el("span", { class: "client-sub", "aria-live": "polite" });
    const size = el("p", { class: "note", text: sizeText(d) });
    const body = () => {
      const sel = radios.find(([r]) => r.checked)[0].value;
      return { [prefix + "_enabled"]: on.checked, [prefix + "_hours"]: sel === "custom" ? Number(custom.value) : Number(sel),
        [prefix + "_ignore"]: ign.value, ...(prefix === "log" ? { anonymize: anon.checked } : {}) };
    };
    let anon = null;
    const extra = [];
    if (prefix === "log") {
      anon = el("input", { type: "checkbox", checked: d.anonymize, disabled: ro, class: "cfg-sw" });
      extra.push(el("label", { class: "log-opt" }, anon, el("span", {}, el("strong", { text: "Client-IP anonymisieren" }),
        el("small", { class: "client-sub", text: "Vollständige IP-Adresse nicht in Protokoll und Statistik speichern (IPv4 letztes Byte = 0, IPv6 /48 – wie AdGuard). Client-IDs (DoT/DoH) bleiben." }))));
    }
    return el("section", { class: "card cache-set" }, el("div", { class: "chart-head" }, el("h2", { text: title })),
      el("label", { class: "log-opt" }, on, el("span", {}, el("strong", { text: enabledLabel }), el("small", { class: "client-sub", text: enabledSub }))),
      ...extra,
      el("div", { class: "rw-h", text: prefix === "log" ? "Aufbewahrung des Abfrageprotokolls" : "Statistiken speichern" }),
      prefix === "stats" ? el("small", { class: "client-sub", text: "Wenn du den Zeitraum verkleinerst, gehen ältere Daten verloren." }) : null,
      el("div", { class: "log-radios" }, radios.map(([, l]) => l)), customRow,
      el("div", { class: "rw-h", text: "Ignorierte Domains" }),
      el("small", { class: "client-sub", text: ignoreSub }), ign, size,
      el("div", { class: "form-row" },
        el("button", { type: "button", class: "btn btn-primary", text: "Speichern", disabled: ro, onclick: async () => {
          msg.textContent = "";
          try { const r = await api("/rhiza/logging", { method: "PUT", body: JSON.stringify(body()) }); size.textContent = sizeText(r); msg.textContent = "gespeichert – gilt sofort"; }
          catch (e) { if (e.message !== "auth") msg.textContent = "Fehler: " + (e.message || e); }
        } }),
        el("button", { type: "button", class: "btn", text: clearText, disabled: ro, onclick: async () => {
          if (!window.confirm(clearText + "? Das lässt sich nicht rückgängig machen.")) return;
          try { const r = await api("/rhiza/logging/clear", { method: "POST", body: JSON.stringify({ what: clearWhat }) }); size.textContent = sizeText(r); msg.textContent = "geleert"; }
          catch (e) { if (e.message !== "auth") msg.textContent = "Fehler: " + (e.message || e); }
        } }), msg));
  };
  return [
    block("log", "Abfrageprotokoll", "Protokoll aktivieren", "Jede Anfrage einzeln – Query-Log, Weltkarte, Suche.",
      [[6, "6 Stunden"], [24, "24 Stunden"], [7 * 24, "7 Tage"], [30 * 24, "30 Tage"], [90 * 24, "90 Tage"]],
      "Anfragen nach diesen Namen kommen nicht ins Abfrageprotokoll.", "Abfrageprotokoll leeren", "log",
      (x) => x.sizes ? `Im Protokoll: ${nf.format(x.sizes.log_rows)} Anfragen, die älteste vom ${fmtWhen(x.sizes.log_first)}.` : ""),
    block("stats", "Statistik", "Statistik aktivieren", "Summen je 10 Minuten – Übersicht und Pi-hole-API; unabhängig vom Protokoll.",
      [[24, "24 Stunden"], [7 * 24, "7 Tage"], [30 * 24, "30 Tage"], [90 * 24, "90 Tage"]],
      "Anfragen nach diesen Namen kommen nicht in die Statistik.", "Statistik leeren", "stats",
      (x) => x.sizes ? `In der Statistik: ${nf.format(x.sizes.stats_rows)} Anfragen seit ${fmtWhen(x.sizes.stats_first)}.` : ""),
  ];
}

/* Update (update.py, 23./24.11.2026): Kanal stabil/beta aus dem Git-Repo (URL + Token nur lesen), prüfen, einspielen,
   frühere Archive zurück, Archiv hochladen. Quelle ändern / hochladen = Passwort (außer in der OPNsense, dort angemeldet). */
const dmyhm = (t) => t ? new Date(t * 1000).toLocaleString(LOC, { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "–";
const vText = (b) => [b.version, b.commit, b.date && b.date.split("-").reverse().join(".")].filter(Boolean).join(" · ");
async function updateCard() {
  const box = el("section", { class: "card cache-set", "aria-labelledby": "upd-h" });
  let u = await api("/rhiza/update");
  const msg = el("span", { class: "client-sub", role: "status", "aria-live": "polite" });
  const say = (t, bad) => { msg.textContent = t; msg.className = bad ? "err" : "client-sub"; };
  const call = async (path, opts, done) => {
    say("…");
    try { u = await api(path, opts); render(); if (done) say(done); }
    catch (e) { if (e.message !== "auth") say(String(e.message || e), true); }
  };
  const url = el("input", { type: "text", spellcheck: "false", placeholder: "git.example.org/gruppe/rhiza", "aria-label": "Repo-Adresse" });
  const branch = el("input", { type: "text", spellcheck: "false", placeholder: "main", "aria-label": "Branch" });
  const tok = el("input", { type: "password", autocomplete: "off", "aria-label": "Token" });
  const pw = el("input", { type: "password", autocomplete: "current-password", "aria-label": "Passwort zur Bestätigung", placeholder: "nur beim Ändern der Quelle oder Hochladen" });
  const force = el("input", { type: "checkbox", class: "cfg-sw", "aria-label": "auch ältere oder gleiche Version einspielen" });
  const file = el("input", { type: "file", accept: ".tar.gz,.tgz,.zip,application/gzip,application/zip", "aria-label": "Archiv (.zip oder .tar.gz)" });
  url.value = u.url; branch.value = u.branch;
  const body = (b) => Object.assign(b, EMBED ? {} : { password: pw.value });
  const poll = () => {
    clearInterval(timer);
    timer = setInterval(async () => {
      if (location.hash.split("?")[0] !== "#/update") { clearInterval(timer); return; }
      try { u = await api("/rhiza/update"); } catch (e) { return; }      // während des Neustarts kurz keine Antwort
      render();
      if (!u.pending) { clearInterval(timer); if (u.result) say(u.result.ok ? `Eingespielt: ${u.result.version} – Seite neu laden für die neue Oberfläche` : "Fehlgeschlagen – siehe Protokoll", !u.result.ok); }
    }, 3000);
  };
  const render = () => {
    const inst = u.installed, a = u.available, rem = u.remote || {};
    tok.placeholder = u.token_set ? "gesetzt – leer lassen = bleibt" : "Token nur lesen (read_repository, Rolle Reporter)";
    const state = u.pending ? el("div", { class: "chip chip-warn" }, el("span", { class: "dot dot-warn", "aria-hidden": "true" }), `Wird eingespielt: ${u.pending.version} (${u.pending.source}) – Rhiza startet gleich neu`)
      : a ? el("div", { class: "chip chip-warn" }, el("span", { class: "dot dot-warn", "aria-hidden": "true" }), `Neu im Kanal ${u.channels[u.channel]}: ${vText(a)}`)
      : u.error ? el("div", { class: "chip chip-bad" }, el("span", { class: "dot dot-bad", "aria-hidden": "true" }), "Prüfen: " + u.error)
      : u.checked ? el("div", { class: "chip chip-ok" }, el("span", { class: "dot dot-ok", "aria-hidden": "true" }), `Aktuell (Kanal ${u.channels[u.channel]}) · geprüft ${dmyhm(u.checked)}`)
      : el("div", { class: "chip" }, el("span", { class: "dot dot-off", "aria-hidden": "true" }), u.url ? "Noch nicht geprüft" : "Keine Quelle eingetragen");
    const seg = el("div", { class: "seg sys-procs", role: "group", "aria-label": "Kanal" }, Object.entries(u.channels).map(([k, t]) => el("button", {
      type: "button", "aria-pressed": String(u.channel === k), onclick: () => call("/rhiza/update", { method: "PUT", body: JSON.stringify({ channel: k }) }) },
      el("span", { text: t }), el("small", { text: rem[k] ? rem[k].version : k === "stable" ? "geprüft, für alle" : "neuester Stand" }))));
    const res = u.result ? el("p", { class: u.result.ok ? "note" : "err", text: u.result.ok
      ? `Zuletzt eingespielt: ${u.result.version} (vorher ${u.result.from || "?"}) · ${dmyhm(u.result.at)}`
      : `Fehlgeschlagen: ${u.result.version} – ${u.result.text} · ${dmyhm(u.result.at)}` }) : null;
    const logv = u.log ? el("pre", { class: "upd-log", text: u.log.split(" · ").join("\n") }) : null;
    const arch = u.archives.length ? el("div", { class: "table-wrap" }, el("table", { class: "lists" },
      el("thead", {}, el("tr", {}, ["Version", "Größe", "geladen", ""].map((t) => el("th", { scope: "col", text: t })))),
      el("tbody", {}, u.archives.map((x) => el("tr", {}, el("td", { class: "mono", text: x.version + (x.version === inst.version ? " (läuft)" : "") }),
        el("td", { class: "num", text: pf.format(x.size / 1024) + " KB" }), el("td", { text: dmyhm(x.mtime) }),
        el("td", {}, el("button", { type: "button", class: "btn btn-small", text: "einspielen", disabled: !u.can_install || !!u.pending,
          onclick: async () => { if (!confirm(`${x.version} einspielen? Rhiza startet dabei neu (wenige Sekunden ohne DNS).`)) return;
            await call("/rhiza/update/install", { method: "POST", body: JSON.stringify({ file: x.file, force: true }) }); if (u.pending) poll(); } }))))))) : null;
    box.replaceChildren(...[
      el("div", { class: "chart-head" }, el("h2", { id: "upd-h", text: "Stand & Quelle" }), el("span", { class: "client-sub", text: "installiert " + vText(inst) })),
      state, u.hint ? el("p", { class: "note", text: u.hint }) : null,
      el("div", { class: "cs-rows" },
        el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Kanal" }), el("small", { class: "client-sub", text: "stabil = geprüfter Stand · beta = neuester Stand (zum Ausprobieren). Wechsel auf stabil kann älter sein – dann „auch ältere“ anhaken." })), seg),
        el("div", { class: "cs-row cfg-wide" }, el("div", {}, el("strong", { text: "Repo-Adresse" }), el("small", { class: "client-sub", text: "GitLab-Projekt (https) – Rhiza liest dort nur dist/channels.json und das Archiv des Kanals" })), url),
        el("div", { class: "cs-row cfg-wide" }, el("div", {}, el("strong", { text: "Branch" })), branch),
        el("div", { class: "cs-row cfg-wide" }, el("div", {}, el("strong", { text: "Token" }), el("small", { class: "client-sub", text: "GitLab: Zugriffstoken mit read_repository (Rolle Reporter). Wird nie angezeigt, steht in den Einstellungen (config.xml)." })), tok),
        EMBED ? null : el("div", { class: "cs-row cfg-wide" }, el("div", {}, el("strong", { text: "Passwort der Oberfläche" }), el("small", { class: "client-sub", text: "Wer die Quelle ändert oder ein Archiv hochlädt, spielt Code ein – darum noch einmal bestätigen." })), pw),
        el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Auch ältere oder gleiche Version einspielen" }), el("small", { class: "client-sub", text: "zurück auf einen früheren Stand" })), el("div", { class: "cs-ctl" }, force))),
      el("div", { class: "form-row" },
        el("button", { type: "button", class: "btn", text: "Quelle speichern", onclick: () => call("/rhiza/update", { method: "PUT",
          body: JSON.stringify(body({ url: url.value.trim(), branch: branch.value.trim(), token: tok.value.trim() })) }, "gespeichert").then(() => { tok.value = ""; pw.value = ""; }) }),
        el("button", { type: "button", class: "btn", text: "Jetzt prüfen", disabled: !u.url, onclick: () => call("/rhiza/update/check", { method: "POST", body: "{}" }) }),
        el("button", { type: "button", class: "btn btn-primary", text: a ? `${a.version} einspielen` : `Kanal ${u.channels[u.channel]} einspielen`,
          disabled: !u.can_install || !!u.pending || !u.url || (!a && !force.checked), onclick: async () => {
            const v = a ? a.version : (rem[u.channel] || {}).version || "?";
            if (!confirm(`${v} einspielen? Rhiza startet dabei neu (wenige Sekunden ohne DNS).`)) return;
            await call("/rhiza/update/install", { method: "POST", body: JSON.stringify({ channel: u.channel, force: force.checked }) });
            if (u.pending) poll(); } }), msg),
      res, logv,
      u.archives.length ? el("h3", { class: "up-h3", text: "Gespeicherte Archive (zurück)" }) : null, arch,
      el("h3", { class: "up-h3", text: "Archiv hochladen" }),
      el("p", { class: "note", text: "Download von GitHub („Source code“ als zip oder tar.gz) oder selbst gebautes rhiza-….tar.gz. Höchstens 6 MB." }),
      el("div", { class: "form-row" }, file, el("button", { type: "button", class: "btn", text: "Hochladen und einspielen", disabled: !u.can_install || !!u.pending,
        onclick: async () => {
          const f = file.files[0];
          if (!f) { say("Erst eine Datei wählen", true); return; }
          if (f.size > u.max_upload) {          // vorher prüfen: lehnt der Server ab, sieht der Browser nur einen Abbruch
            say(`Datei zu groß: ${(Math.ceil(f.size / 104857.6) / 10).toLocaleString(LOC)} MB, höchstens ${u.max_upload / 1048576} MB`, true);
            return;
          }
          if (!confirm(`${f.name} einspielen? Rhiza startet dabei neu.`)) return;
          const b = new Uint8Array(await f.arrayBuffer());
          let bin = ""; for (let i = 0; i < b.length; i += 0x8000) bin += String.fromCharCode(...b.subarray(i, i + 0x8000));
          await call("/rhiza/update/upload", { method: "POST", body: JSON.stringify(body({ data: btoa(bin), name: f.name, force: force.checked })) });
          if (u.pending) poll(); } }))].filter(Boolean));
    force.onchange = render;
  };
  render();
  if (u.pending) poll();
  return box;
}

/* Hinweis-Punkt am Menü „Update“, wenn im gewählten Kanal ein neuerer Stand liegt (Status höchstens alle 10 min) */
const updNav = { at: 0, upd: null };
async function navUpdate() {
  if (Date.now() - updNav.at > 600000) {
    updNav.at = Date.now();
    try { updNav.upd = (await api("/rhiza/status")).update; } catch (e) { return; }
  }
  const a = document.querySelector('.nav-item[data-page="update"]');
  if (!a) return;
  let dot = a.querySelector(".nav-upd");
  const v = updNav.upd && updNav.upd.available;
  if (v && !dot) { dot = el("span", { class: "nav-upd" }); a.append(dot); }
  if (dot) { dot.hidden = !v; dot.title = v ? `Update ${v} verfügbar` : ""; dot.setAttribute("aria-label", dot.title); }
}

/* Menüpunkt „Update“ (24.11.2026) */
/* Seite „Auffällig“ (30.11.2026: eigener Menüpunkt – was geprüft wird, wie oft, Schwellen, ausgeblendete Funde,
   bekannte Geräte mit „vergessen“). Einstellungen in kv anomaly, Zustand (bekannte Geräte) in anomaly.json. */
const ANOM_CHECKS = {
  dhcp: ["Neues Gerät per DHCP", "Neue MAC-Adresse in Kea – sofort, auch Geräte ohne DNS-Anfragen. Reservierungen gelten als bekannt."],
  vlan: ["Gerät wechselt das Netz", "Bekannte MAC bekommt eine Lease in einem anderen Netz (VLAN) als zuletzt – gleich bei der Kea-Prüfung."],
  back: ["Wieder da", "Nur überwachte Netze: ein bekanntes Gerät bekommt nach einer Pause wieder eine Lease – jedes Mal."],
  gone: ["Gegangen + Bilanz", "Nur überwachte Netze: Lease abgelaufen = Gerät weg, mit da von–bis, DNS-Anfragen, Gesperrtem und meist gefragten Namen."],
  device: ["Neues Gerät (DNS)", "Eine Client-IP oder Client-ID fragt zum ersten Mal – bei der Durchsicht."],
  country: ["Neues Land", "Antwort-Adresse in einem Land, in das bisher nichts ging (Ort laut GeoIP) – bei der Durchsicht."],
  fire: ["Fragt sehr oft", "Ein Gerät fragt denselben Namen sehr oft, auch gesperrte – bei der Durchsicht."],
  servfail: ["Scheitert oft", "Ein Name endet oft mit SERVFAIL – bei der Durchsicht."],
};
async function pageAnomaly() {
  const [a, k] = await Promise.all([api("/rhiza/anomalies"), api("/rhiza/anomalies/known")]);
  if (location.hash.split("?")[0] !== "#/auffaellig") return;
  const ro = !a.editable;
  const msg = el("span", { class: "client-sub", "aria-live": "polite" });
  const save = async (body, text = "gespeichert") => {
    msg.textContent = "";
    try { await api("/rhiza/anomalies", { method: "PUT", body: JSON.stringify(body) }); await pageAnomaly();
      const m = document.querySelector(".anom-msg"); if (m) m.textContent = text; }
    catch (e) { if (e.message !== "auth") msg.textContent = "Fehler: " + (e.message || e); }
  };
  const on = el("input", { type: "checkbox", checked: a.enabled, disabled: ro, class: "cfg-sw", "aria-label": "Auffällig an" });
  const chk = Object.fromEntries(Object.keys(ANOM_CHECKS).map((kd) => [kd, el("input", { type: "checkbox", class: "cfg-sw",
    checked: a.checks[kd], disabled: ro || (["dhcp", "vlan", "back", "gone"].includes(kd) && !a.dhcp), "aria-label": ANOM_CHECKS[kd][0] })]));
  const sel = (key, opts, unit) => el("select", { disabled: ro, "aria-label": unit },
    opts.map(([v, t]) => el("option", { value: String(v), selected: v === a[key], text: t })));
  const num = (key, label) => el("input", { type: "number", min: String(a.limits[key].min), max: String(a.limits[key].max),
    value: String(a[key]), readonly: ro, "aria-label": label });
  const every = sel("every", [[5, "5 min"], [10, "10 min"], [15, "15 min"], [30, "30 min"], [60, "1 h"], [120, "2 h"], [360, "6 h"], [1440, "24 h"]]
    .concat([5, 10, 15, 30, 60, 120, 360, 1440].includes(a.every) ? [] : [[a.every, `${a.every} min`]]), "Durchsicht alle");
  const dhcpEvery = sel("dhcp_every", [[10, "10 s"], [15, "15 s"], [20, "20 s"], [30, "30 s"], [45, "45 s"], [60, "60 s"]]
    .concat([10, 15, 20, 30, 45, 60].includes(a.dhcp_every) ? [] : [[a.dhcp_every, `${a.dhcp_every} s`]]), "Kea prüfen alle");
  if (!a.dhcp) dhcpEvery.disabled = true;
  const fireMin = num("fire_min", "Anfragen je Stunde"), sfMin = num("servfail_min", "SERVFAIL je Stunde");
  const repeat = num("repeat_days", "Tage");
  // Überwachte Netze (06.12.2026): Kea-Netze zum Anhaken + weitere als Text
  const kea = new Set(a.subnets.map((n) => n.net));
  const netBox = a.subnets.map((n) => el("input", { type: "checkbox", value: n.net, checked: a.watch_nets.includes(n.net), disabled: ro,
    "aria-label": `${n.name || n.net} überwachen` }));
  const moreNets = el("input", { type: "text", class: "watch-more", readonly: ro, placeholder: "z. B. 192.0.2.0/24, 198.51.100.7",
    value: a.watch_nets.filter((n) => !kea.has(n)).join(", "), "aria-label": "Weitere Netze" });
  const pauseH = num("watch_pause_h", "Stunden"), wFire = num("watch_fire_min", "Anfragen je Stunde"),
    wSf = num("watch_servfail_min", "SERVFAIL je Stunde");
  const prio = sel("watch_priority", Array.from({ length: 10 }, (_, i) => [i + 1, String(i + 1)]), "Gotify-Priorität");
  const watchNets = () => netBox.filter((x) => x.checked).map((x) => x.value)
    .concat(moreNets.value.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean));
  const extra = { dhcp: el("div", { class: "cs-ctl" }, dhcpEvery, el("span", { class: "cs-unit", text: "Kea prüfen alle" })),
    fire: el("div", { class: "cs-ctl" }, fireMin, el("span", { class: "cs-unit", text: "je Stunde ab" })),
    servfail: el("div", { class: "cs-ctl" }, sfMin, el("span", { class: "cs-unit", text: "je Stunde ab" })) };
  const settings = el("section", { class: "card cache-set" },
    el("div", { class: "chart-head" }, el("h2", { text: "Einstellungen" }),
      el("span", { class: "client-sub", text: "Meldung in der Übersicht, im Log und per Gotify (Ereignis „Auffällig“)" })),
    el("div", { class: "cs-rows" },
      el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Auffällig prüfen" }),
        el("small", { class: "client-sub", text: "Aus = nichts melden. Bekannte Geräte und Länder lernt Rhiza trotzdem weiter – beim Einschalten kommt nicht alles auf einmal." })),
        el("div", { class: "cs-ctl" }, on)),
      el("div", { class: "cs-group", text: "Was geprüft wird" }),
      Object.entries(ANOM_CHECKS).map(([kd, [t, s]]) => el("div", { class: "cs-row" },
        el("div", {}, el("strong", { text: t }), el("small", { class: "client-sub",
          text: ["dhcp", "vlan", "back", "gone"].includes(kd) && !a.dhcp ? "Kea ist in der Konfiguration nicht eingetragen (kea_leases)." : s })),
        extra[kd] || null, el("div", { class: "cs-ctl" }, chk[kd]))),
      el("div", { class: "cs-group", text: "Überwachte Netze" }),
      el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Diese Netze genauer ansehen" }),
        el("small", { class: "client-sub", text: "Z. B. Gäste-WLAN: meldet „wieder da“ und „gegangen“ mit Bilanz, eigene, niedrigere Schwellen und Gotify mit eigener Priorität." }),
        a.subnets.length ? el("div", { class: "watch-nets" }, a.subnets.map((n, i) => el("label", { class: "watch-net" }, netBox[i],
          el("span", { text: n.name || n.net }), el("small", { class: "client-sub mono", text: n.net })))) : null,
        el("label", { class: "watch-more-row" }, el("span", { class: "client-sub", text: a.subnets.length ? "weitere Netze" : "Netze (CIDR, mit Komma)" }), moreNets))),
      el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "„Wieder da“ nach einer Pause von" }),
        el("small", { class: "client-sub", text: "So lange muss das Gerät weg gewesen sein (seit der letzten Verlängerung der Lease). Weg = Lease abgelaufen." })),
        el("div", { class: "cs-ctl" }, pauseH, el("span", { class: "cs-unit", text: "Stunden" }))),
      el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Fragt sehr oft" }),
        el("small", { class: "client-sub", text: "Schwelle für Geräte in überwachten Netzen (sonst gilt die obere)." })),
        el("div", { class: "cs-ctl" }, wFire, el("span", { class: "cs-unit", text: "je Stunde ab" }))),
      el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Scheitert oft" }),
        el("small", { class: "client-sub", text: "SERVFAIL aus überwachten Netzen, gezählt nur ihre Anfragen." })),
        el("div", { class: "cs-ctl" }, wSf, el("span", { class: "cs-unit", text: "je Stunde ab" }))),
      el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Gotify-Priorität" }),
        el("small", { class: "client-sub", text: "Für alle Meldungen aus überwachten Netzen (sonst 4). Ab 8 klingelt das Handy deutlicher." })),
        el("div", { class: "cs-ctl" }, prio)),
      el("div", { class: "cs-group", text: "Takt" }),
      el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Durchsicht alle" }),
        el("small", { class: "client-sub", text: "Sieht jeweils die letzte Stunde des Abfrageprotokolls an (neues Gerät, neues Land, fragt oft, scheitert oft). Erste Durchsicht 5 min nach dem Start." })),
        el("div", { class: "cs-ctl" }, every)),
      el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Gleichen Fund wieder melden nach" }),
        el("small", { class: "client-sub", text: "Derselbe Fund (z. B. dasselbe Gerät fragt denselben Namen oft) kommt frühestens nach so vielen Tagen wieder." })),
        el("div", { class: "cs-ctl" }, repeat, el("span", { class: "cs-unit", text: "Tagen" })))),
    el("div", { class: "form-row" },
      el("button", { type: "button", class: "btn btn-primary", text: "Speichern", disabled: ro, onclick: () => save({
        enabled: on.checked, checks: Object.fromEntries(Object.entries(chk).map(([kd, x]) => [kd, x.checked])),
        every: Number(every.value), dhcp_every: Number(dhcpEvery.value), fire_min: Number(fireMin.value),
        servfail_min: Number(sfMin.value), repeat_days: Number(repeat.value), watch_nets: watchNets(),
        watch_pause_h: Number(pauseH.value), watch_fire_min: Number(wFire.value), watch_servfail_min: Number(wSf.value),
        watch_priority: Number(prio.value) }) }),
      el("button", { type: "button", class: "btn", text: "Vorgaben", disabled: ro, onclick: () => {
        for (const [key, x] of [["every", every], ["dhcp_every", dhcpEvery], ["fire_min", fireMin], ["servfail_min", sfMin], ["repeat_days", repeat],
          ["watch_pause_h", pauseH], ["watch_fire_min", wFire], ["watch_servfail_min", wSf], ["watch_priority", prio]])
          x.value = String(a.limits[key].default);
        for (const x of Object.values(chk)) if (!x.disabled) x.checked = true;
      } }), msg),
    el("p", { class: "note", text: (a.checked_at ? "Durchsicht zuletzt " + hhmm(a.checked_at) : "Noch keine Durchsicht seit dem Start.")
      + (a.dhcp && a.dhcp_checked_at ? " · Kea zuletzt " + hhmm(a.dhcp_checked_at) : "") }));
  msg.classList.add("anom-msg");

  // Ausgeblendete Funde einzeln wieder zeigen
  const kindOf = (key) => { const [kd, ...rest] = key.split("|"); return [ANOM_KIND[kd] || kd, rest.join(" · ")]; };
  const ignored = el("section", { class: "card" }, el("h2", {}, "Ausgeblendet ", el("span", { class: "cat-count", text: nf.format(a.ignored.length) })),
    a.ignored.length ? el("ul", { class: "toplist" }, a.ignored.map((key) => { const [kd, what] = kindOf(key);
      return el("li", {}, el("div", { class: "toprow" }, el("span", { class: "name" }, el("span", { class: "mono", text: what }), el("br"),
        el("span", { class: "client-sub", text: kd }))),
        el("button", { type: "button", class: "btn btn-small", text: "wieder zeigen", disabled: ro,
          onclick: () => save({ ignore: a.ignored.filter((x) => x !== key) }, "wird wieder gemeldet") })); }))
    : el("p", { class: "empty", text: "Keine – „ausblenden“ bei einem Fund meldet ihn nie wieder." }));

  // Bekannte Geräte (Kea-MACs) – „vergessen“ = beim nächsten Auftauchen wieder melden
  const now = Date.now() / 1000;
  const q = el("input", { type: "search", placeholder: "suchen (Name, IP, MAC, Netz)", "aria-label": "Bekannte Geräte durchsuchen" });
  const forget = (body, what) => async () => {
    if (!confirm(`${what} vergessen? Rhiza meldet es beim nächsten Auftauchen wieder als neues Gerät.`)) return;
    try { await api("/rhiza/anomalies/forget", { method: "POST", body: JSON.stringify(body) }); await pageAnomaly();
      const m = document.querySelector(".anom-msg"); if (m) m.textContent = what + " vergessen"; }
    catch (e) { if (e.message !== "auth") alert(String(e.message || e)); }
  };
  const rows = k.macs.map((m) => el("tr", { "data-q": `${m.name || ""} ${m.ip || ""} ${m.mac} ${m.net || ""}`.toLowerCase() },
    el("td", {}, el("span", { text: m.name || "–" }), m.reserved ? el("span", { class: "tag", text: "Reservierung" }) : null),
    el("td", {}, el("span", { class: "mono", text: m.ip || "–" }), m.net ? el("br") : null, m.net ? el("small", { class: "client-sub", text: m.net }) : null),
    el("td", { class: "mono" }, m.mac, m.random ? el("span", { class: "tag", text: "zufällig", title: "Vom Gerät ausgedachte MAC (privates WLAN) – kann sich ändern" }) : null),
    el("td", { class: "client-sub", text: m.expire ? (m.expire > now ? "aktiv bis " + hhmm(m.expire) : "abgelaufen " + new Date(m.expire * 1000).toLocaleString(LOC, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" })) : "keine Lease" }),
    el("td", {}, el("button", { type: "button", class: "btn btn-small", text: "vergessen", disabled: ro || m.reserved,
      "aria-label": `${m.name || m.mac} vergessen`, onclick: forget({ mac: m.mac }, m.name || m.mac) }))));
  q.addEventListener("input", () => { const s = q.value.trim().toLowerCase(); for (const r of rows) r.hidden = !!s && !r.dataset.q.includes(s); });
  const known = el("section", { class: "card" },
    el("h2", {}, "Bekannte Geräte ", el("span", { class: "cat-count", text: `${nf.format(k.macs.length)} MAC · ${nf.format(k.clients.length)} Clients` })),
    el("p", { class: "note", text: "Diese Geräte meldet Rhiza nicht als neu. „Vergessen“ = beim nächsten Auftauchen wieder melden – steht die Lease noch bei Kea, sofort." }),
    k.macs.length ? el("div", { class: "form-row" }, q) : null,
    k.macs.length ? el("div", { class: "table-wrap" }, el("table", { class: "lists" },
      el("thead", {}, el("tr", {}, ["Name", "IP · Netz", "MAC", "Lease", ""].map((t) => el("th", { scope: "col", text: t })))),
      el("tbody", {}, rows))) : el("p", { class: "empty", text: a.dhcp ? "Noch keine – die erste Kea-Prüfung merkt sich alle Geräte." : "Ohne Kea keine MAC-Adressen." }),
    el("details", {}, el("summary", { text: `Clients aus dem Abfrageprotokoll (${nf.format(k.clients.length)})` }),
      el("ul", { class: "toplist" }, k.clients.map((c) => el("li", {}, el("div", { class: "toprow" }, el("span", { class: "name mono", text: c })),
        el("button", { type: "button", class: "btn btn-small", text: "vergessen", disabled: ro, onclick: forget({ client: c }, c) }))))));

  setMain(el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Auffällig" }),
      el("p", { text: "Was man im Query-Log sonst nur zufällig sieht: neue Geräte (per DHCP sofort), neue Länder, Geräte, die einen Namen sehr oft fragen, Namen, die oft scheitern." }))),
    !a.editable ? el("div", { class: "chip chip-warn", text: "Bearbeiten ist aus – settings_db in der Konfiguration setzen." }) : null,
    anomaliesCard(a), settings, ignored, known);
}

async function pageUpdate() {
  const card = await updateCard();
  if (location.hash.split("?")[0] !== "#/update") return;
  setMain(el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Update" }),
    el("p", { text: "Neuen Stand aus dem Repo holen (Kanal stabil oder beta), zurück auf einen früheren, oder ein Archiv hochladen" }))),
    card, el("section", { class: "card" }, el("h2", { text: "Gut zu wissen" }), el("p", { class: "note", text: "Rhiza ist ein privates Projekt: Nutzung auf eigene Gefahr, ohne Gewährleistung und, soweit das Gesetz es zulässt, ohne Haftung. Bei einem Fehler kann im ganzen Haus das Internet ausfallen, und behoben wird er, wenn Zeit dafür ist. Darum den Weg zurück zum alten DNS-Server kennen." })));
}

async function pageSettings() {
  const d = await api("/rhiza/system");
  if (location.hash.split("?")[0] !== "#/einstellungen") return;
  const msg = el("p", { class: "err", role: "status" });
  const mb = (kb) => kb ? pf.format(kb / 1024) + " MB" : "–";
  const load = d.load ? d.load.map((x) => pf.format(x)).join(" / ") : "–";
  const box = el("section", { class: "card", "aria-labelledby": "cpu-h" },
    el("h2", { id: "cpu-h", text: "Dieser Rechner" }),
    el("dl", { class: "sys-facts" },
      el("dt", { text: "Prozessor" }), el("dd", { text: d.cpu_model }),
      el("dt", { text: "Kerne" }), el("dd", { text: nf.format(d.cpus) }),
      el("dt", { text: "Last (1 / 5 / 15 min)" }), el("dd", { class: "num", text: load })));
  const choose = el("div", { class: "seg sys-procs", role: "group", "aria-label": "Zahl der DNS-Prozesse" },
    Array.from({ length: d.cpus }, (_, i) => i + 1).map((n) => el("button", { type: "button",
      "aria-pressed": String(n === d.dns_processes), disabled: !d.editable,
      "aria-label": `${n} DNS-Prozess${n === 1 ? "" : "e"}` + (n === d.recommended ? " (empfohlen)" : ""),
      onclick: async () => {
        msg.textContent = "wird umgestellt …";
        try {
          await api("/rhiza/system", { method: "PUT", body: JSON.stringify({ dns_processes: n }) });
          await pageSettings();
          const m = document.querySelector(".sys-msg"); if (m) m.textContent = `Jetzt ${n} DNS-Prozess${n === 1 ? "" : "e"} – ohne Neustart.`;
        } catch (e) { if (e.message !== "auth") { msg.className = "sys-msg err"; msg.textContent = String(e.message || e); } }
      } },
      el("span", { text: String(n) }),
      el("small", { text: n === d.recommended ? "empfohlen" : n === d.cpus ? "alle Kerne" : n === 1 ? "einer" : "" }))));
  msg.className = "sys-msg";                    // Erfolgsmeldung, kein Fehler-Rot
  const fmt = (m) => Object.entries(m).map(([n, q]) => `${n}: ${nf.format(q)}/s`).join(" · ");
  const measured = `gemeinsamer Cache – ${fmt(d.measured.shared)}; Cache je Prozess – ${fmt(d.measured.separate)}`;
  const cmsg = el("p", { class: "sys-msg", role: "status" });
  const cacheMode = el("div", { class: "seg sys-procs", role: "group", "aria-label": "Cache bei mehreren DNS-Prozessen" },
    [[true, "Ein gemeinsamer Cache", "im Hauptprozess"], [false, "Ein Cache je Prozess", "wie vorher"]].map(([v, t, sub]) => el("button", {
      type: "button", "aria-pressed": String(d.shared_cache === v), disabled: !d.editable, onclick: async () => {
        cmsg.textContent = "Helfer starten neu …";
        try {
          await api("/rhiza/system", { method: "PUT", body: JSON.stringify({ shared_cache: v }) });
          await pageSettings();
          const m = document.querySelectorAll(".sys-msg")[1]; if (m) m.textContent = `Jetzt: ${t.toLowerCase()} – Helfer neu gestartet, Hauptprozess lief durch.`;
        } catch (e) { if (e.message !== "auth") cmsg.textContent = String(e.message || e); }
      } }, el("span", { text: t }), el("small", { text: sub }))));
  const src = d.chosen ? "in der Oberfläche gewählt" : `aus der Konfiguration (dns_processes = ${d.config})`;
  const procs = el("section", { class: "card", "aria-labelledby": "dns-h" },
    el("div", { class: "chart-head" }, el("h2", { id: "dns-h" }, "DNS-Prozesse ", el("span", { class: "cat-count", text: `${d.dns_processes} laufen · ${src}` }))),
    el("p", { class: "note", text: "Rhiza beantwortet DNS in mehreren Prozessen auf demselben Port – der Kernel verteilt die Anfragen. " +
      "Mehr Prozesse = mehr Anfragen pro Sekunde, jeder braucht aber ~60–80 MB. Einen Kern für die Firewall frei lassen." }),
    choose, msg,
    el("h3", { class: "up-h3", text: "Cache bei mehreren Prozessen" }),
    el("p", { class: "note", text: "Gemeinsam: ein Cache im Hauptprozess – jeder Name nur einmal nach draußen, Cache-Ansicht zeigt alles; Treffer über einen Helfer ~1–3 ms langsamer. Je Prozess: schneller und mehr Durchsatz, aber jeder Prozess fragt selbst nach und die Cache-Ansicht zeigt nur den Hauptprozess." + (d.shared_served != null ? ` Vom Hauptprozess für Helfer beantwortet: ${nf.format(d.shared_served)}.` : "") }),
    cacheMode, cmsg,
    el("p", { class: "note", text: `Gemessen auf dieser OPNsense (nur Cache-Treffer, 05.11.2026), Prozesse: ${measured}. Dein Heimnetz: ~0,5 Anfragen/s.` }),
    el("div", { class: "table-wrap" }, el("table", { class: "lists" },
      el("thead", {}, el("tr", {}, ["Prozess", "PID", "Status", "Speicher"].map((t) => el("th", { scope: "col", text: t })))),
      el("tbody", {}, d.processes.map((p) => el("tr", {},
        el("td", { text: p.role }), el("td", { class: "mono", text: String(p.pid) }),
        el("td", {}, el("span", { class: "badge " + (p.running ? "b-upstream" : "b-error"), text: p.running ? "läuft" : "beendet" })),
        el("td", { class: "num", text: mb(p.rss_kb) })))))),
    el("p", { class: "note", text: `Zusammen: ${mb(d.processes.reduce((a, p) => a + (p.rss_kb || 0), 0))}` }));
  setMain(el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Einstellungen" }),
    el("p", { text: "System, Leistung, Zugriff, Sperr-Antwort, Schutz – was sonst nur in der Konfigurationsdatei steht" }))),
    d.editable ? null : el("div", { class: "chip chip-warn", text: "Bearbeiten ist aus – settings_db in der Konfiguration setzen." }),
    langCard(),
    el("div", { class: "geo-row" }, el("div", { class: "geo-left" }, procs), el("aside", { class: "geo-right" }, box)),
    await gotifyCard(),
    await embedCard(),
    ...(await loggingCards()),
    ...(await configCards()));
}

/* Einbetten (z. B. IP-Symcon): view.html zeigt nur die Weltkarte, nur lesen, mit Lese-Schlüssel im Link.
   Das IP-Symcon-Modul holt sich den Link selbst (GET /api/rhiza/embed mit seiner Anmeldung). */
async function embedCard() {
  let e;
  try { e = await api("/rhiza/embed"); } catch (x) { if (x.message === "auth") throw x; return null; }
  // in OPNsense eingebettet: der Link muss auf Rhizas eigene Oberfläche zeigen (api_listen), nicht auf OPNsense
  const listen = EMBED ? ((await api("/rhiza/config").catch(() => null)) || { values: {} }).values.api_listen || [] : [];
  const msg = el("span", { class: "client-sub", "aria-live": "polite" });
  const on = el("input", { type: "checkbox", checked: e.enabled, class: "cfg-sw", "aria-label": "Einbetten an" });
  const link = el("input", { type: "text", readonly: true, class: "mono", "aria-label": "Link zum Einbetten", spellcheck: "false" });
  const base = () => {
    if (!EMBED) return location.origin;
    const a = listen[0];                            // Rhizas eigene Oberfläche spricht HTTP (kein Zertifikat auf 8053)
    return "http" + "://" + (a || "<Adresse der Oberfläche>");
  };
  const paint = () => {
    link.value = e.enabled && e.key ? `${base()}${e.path}?k=${e.key}#/weltkarte?ansicht=live` : "";
    link.placeholder = e.enabled ? "" : "aus";
  };
  paint();
  const put = async (body, done) => {
    msg.textContent = "";
    try { e = await api("/rhiza/embed", { method: "PUT", body: JSON.stringify(body) }); paint(); msg.textContent = done; }
    catch (x) { if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); }
  };
  on.addEventListener("change", () => put({ enabled: on.checked }, on.checked ? "an" : "aus"));
  return el("section", { class: "card cache-set" }, el("div", { class: "chart-head" }, el("h2", { text: "Einbetten (z. B. IP-Symcon)" })),
    el("p", { class: "note", text: "Weltkarte als eigene Seite zum Einbetten in andere Oberflächen – nur ansehen, nichts ändern. Der Lese-Schlüssel steht im Link; wer ihn hat, sieht die Weltkarte (Orte, gefragte Server, Antwort-Ziele)." }),
    el("div", { class: "cs-rows" },
      el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: "Einbetten erlauben" }),
        el("small", { class: "client-sub", text: "Das IP-Symcon-Modul Rhiza Status holt sich den Link selbst." })), el("div", { class: "cs-ctl" }, on)),
      el("div", { class: "cs-row cfg-wide" }, el("div", {}, el("strong", { text: "Link" }),
        el("small", { class: "client-sub", text: "Ende „ansicht=live“ = Erdkugel, „dns“ = DNS-Server, „ziele“ = Antwort-Ziele" })), link)),
    el("div", { class: "form-row" },
      el("button", { type: "button", class: "btn", text: "Neuer Schlüssel", disabled: !e.enabled, onclick: () => {
        if (confirm("Neuen Schlüssel erzeugen? Bisherige Links (auch in IP-Symcon) zeigen dann nichts mehr, bis das Modul neu abfragt.")) put({ new_key: true }, "neuer Schlüssel");
      } }), msg));
}

// Sprache der Oberfläche – gilt für diesen Browser (localStorage), Texte nicht übersetzen (data-notr)
function langCard() {
  const b = (l, t) => el("button", { type: "button", "aria-pressed": String(LANG === l), onclick: () => { if (LANG !== l) setLang(l); } }, t);
  return el("section", { class: "card", "data-notr": true, "aria-labelledby": "lang-h" },
    el("h2", { id: "lang-h", text: "Sprache · Language" }),
    el("div", { class: "seg", role: "group", "aria-label": "Sprache · Language" }, b("de", "Deutsch"), b("en", "English")),
    el("p", { class: "note", text: LANG === "en" ? "Applies to this browser." : "Gilt für diesen Browser." }));
}

/* ------------------------------------------------------------------ Cache
   Nach Technitiums „Cache“-Reiter: Ebene für Ebene ab Root, links die Labels darunter, rechts die
   Einträge genau dieses Namens als JSON (Feldnamen wie Technitium). Ebene steht in der Adresse
   (#/cache?name=example.com), damit „Zurück“ im Browser geht. Alles nur per textContent. */
function cacheHash(name) { return "#/cache" + (name && name !== "." ? "?name=" + encodeURIComponent(name) : ""); }
async function pageCache() {
  const name = new URLSearchParams(location.hash.split("?")[1] || "").get("name") || "";
  const d = await api("/rhiza/cache" + (name ? "?name=" + encodeURIComponent(name) : ""));
  const msg = el("p", { class: "err", role: "status" });
  const q = el("input", { type: "text", placeholder: "example.com", "aria-label": "Name im Cache", spellcheck: "false",
    value: d.root ? "" : d.name });
  const search = el("form", { class: "cache-search", onsubmit: (ev) => {
    ev.preventDefault();
    const v = q.value.trim().replace(/\.$/, "").toLowerCase();
    location.hash = cacheHash(v);
  } }, q, el("button", { class: "btn btn-primary", type: "submit", text: "Anzeigen" }));
  const here = d.root ? "" : d.name;
  const items = [
    el("li", {}, el("a", { href: cacheHash(here), text: "[neu laden]", onclick: (ev) => { ev.preventDefault(); pageCache().catch(fail); } })),
    d.parent !== null ? el("li", {}, el("a", { href: cacheHash(d.parent), text: "..", "aria-label": "eine Ebene höher" })) : null,
    ...d.zones.map((z) => el("li", {}, el("a", { href: cacheHash(here ? z.label + "." + here : z.label), text: z.label }),
      el("span", { class: "client-sub", text: nf.format(z.entries) }))),
  ].filter(Boolean);
  const left = el("aside", { class: "card cache-side", "aria-label": "Ebenen" }, search,
    el("ul", { class: "cache-list" }, items),
    d.zones.length ? null : el("p", { class: "note", text: "Keine Einträge darunter." }));
  const flush = el("button", { type: "button", class: "btn btn-small btn-danger", text: d.root ? "Cache leeren" : "Zweig löschen",
    onclick: async () => {
      const what = d.root ? `den ganzen Cache (${nf.format(d.total)} Einträge)` : `${d.name} und alles darunter`;
      if (!confirm(`Wirklich ${what} löschen? Rhiza fragt diese Namen danach neu ab Root nach.`)) return;
      try {
        const r = await api("/rhiza/cache" + (d.root ? "" : "?name=" + encodeURIComponent(d.name)), { method: "DELETE" });
        await pageCache();
        const m = document.querySelector(".cache-main .err");
        if (m) m.textContent = r.deleted === 1 ? "1 Eintrag gelöscht." : `${nf.format(r.deleted)} Einträge gelöscht.`;
      } catch (e) { if (e.message !== "auth") msg.textContent = String(e.message || e); }
    } });
  const right = el("section", { class: "card cache-main" },
    el("div", { class: "chart-head" }, el("h2", { class: "mono", text: d.root ? "<ROOT>" : d.name }), flush),
    msg,
    d.records.length ? el("pre", { class: "mono cache-json", tabindex: "0", "aria-label": "Einträge als JSON",
      text: JSON.stringify(d.records, null, 2) })
      : el("p", { class: "empty", text: "Für genau diesen Namen liegt nichts im Cache – Unterzonen stehen links." }));
  setMain(
    el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Cache" }),
      el("p", { text: `${nf.format(d.total)} Einträge · Ebene für Ebene ab Root · TTL = Restzeit` }))),
    await cacheSettingsCard(),                      // Einstellungen oben
    el("div", { class: "cache-grid" }, left, right));
}

// Wie lange Einträge halten – wie AdGuards „TTL-Minimalwert/-Höchstwert überschreiben“, dazu negative Antworten und Serve-Stale
async function cacheSettingsCard() {
  const c = await api("/rhiza/cache/settings");
  const msg = el("span", { class: "client-sub", "aria-live": "polite" });
  const UNITS = [[86400, "Tage"], [3600, "Stunden"], [60, "Minuten"], [1, "Sekunden"]];
  // Zeit: Zahl + Einheit (größte Einheit, die glatt aufgeht)
  const timeCtl = (k, label) => {
    const v = c[k];
    const [mul] = UNITS.find(([m]) => v === 0 ? m === 1 : v % m === 0) || [1];
    const num = el("input", { type: "number", min: "0", step: "1", value: String(v / mul), "aria-label": label, readonly: !c.editable });
    const unit = el("select", { "aria-label": `${label} – Einheit`, disabled: !c.editable }, UNITS.map(([m, n]) => el("option", { value: String(m), text: n })));
    unit.value = String(mul);
    return { node: el("div", { class: "cs-ctl" }, num, unit), get: () => Math.round(Number(num.value) * Number(unit.value)) };
  };
  const countCtl = (k, label) => {
    const num = el("input", { type: "number", min: "1000", step: "1000", value: String(c[k]), "aria-label": label, readonly: !c.editable });
    return { node: el("div", { class: "cs-ctl" }, num, el("span", { class: "cs-unit", text: "Einträge" })), get: () => Math.round(Number(num.value)) };
  };
  // Namen ohne Mindest-TTL (je Zeile, Schreibweise wie die ignorierten Domains)
  const listCtl = (k, label) => {
    const ta = el("textarea", { class: "rules cfg-list", rows: "3", spellcheck: "false", "aria-label": label, readonly: !c.editable,
      placeholder: "je Zeile eine: x.de · *.x.de · ||x.de^" });
    ta.value = (c[k] || []).join("\n");
    return { node: el("div", { class: "cs-ctl cs-wide" }, ta), get: () => ta.value };
  };
  const rows = [
    ["Normale Antworten", null],
    ["min_ttl", "mindestens behalten", "Kürzere Zeiten der Server werden verlängert. 0 = wie der Server sagt.", timeCtl],
    ["max_ttl", "höchstens behalten", "Längere Zeiten werden gekürzt – danach fragt Rhiza neu.", timeCtl],
    ["min_ttl_except", "Ausnahmen von „mindestens“", "Diese Namen behalten die Zeit des Servers (nur „höchstens“ gilt) – z. B. die eigene Domain oder DynDNS, damit Änderungen gleich ankommen. x.de genau, *.x.de darunter, ||x.de^ beides.", listCtl],
    ["„Gibt es nicht“", null],
    ["negative_max_ttl", "höchstens behalten", "Antwort „Name existiert nicht“. Kurz halten, sonst bleibt ein neuer Name lange unsichtbar.", timeCtl],
    ["Wenn kein Server antwortet", null],
    ["stale_max_age", "abgelaufene Einträge noch nutzen", "Notnagel bei Ausfall (Serve-Stale). 0 = aus.", timeCtl],
    ["Größe", null],
    ["max_entries", "höchstens", "Danach fliegen die am längsten ungenutzten raus.", countCtl],
  ];
  const ctls = {};
  const body = el("div", { class: "cs-rows" }, rows.map(([k, label, help, mk]) => {
    if (!mk) return el("div", { class: "cs-group", text: k });
    const ctl = mk(k, label);
    ctls[k] = ctl;
    return el("div", { class: "cs-row" }, el("div", {}, el("strong", { text: label }), el("small", { class: "client-sub", text: help })), ctl.node);
  }));
  const save = el("button", { type: "button", class: "btn btn-primary", text: "Speichern", disabled: !c.editable, onclick: async () => {
    msg.textContent = "";
    try {
      const r = await api("/rhiza/cache/settings", { method: "PUT", body: JSON.stringify(Object.fromEntries(Object.entries(ctls).map(([k, x]) => [k, x.get()]))) });
      msg.textContent = r.flushed ? `gespeichert – ${r.flushed} Einträge der Ausnahmen neu geholt` : "gespeichert – gilt ab sofort für neue Einträge";
    } catch (x) { if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); }
  } });
  return el("section", { class: "card cache-set" }, el("div", { class: "chart-head" }, el("h2", { text: "Wie lange Einträge halten" }),
      el("span", { class: "client-sub", text: c.source === "Oberfläche" ? "in der Oberfläche eingestellt" : "Stand aus der Konfiguration" })),
    body, el("div", { class: "form-row" }, save, msg));
}

/* ------------------------------------------------------------------ Lokale Umschreibungen
   Eigene Antworten für Namen (wie AdGuard „DNS-Umschreibungen“ / Pi-hole „Local DNS“) – für alle oder nur
   für Gruppen/Geräte. Vorrang: Gerät → Gruppe → alle; genauer Name vor *.Platzhalter. */
const RW_NAME = /^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/;
const RW_IP4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const RW_IP6 = /^[0-9a-f:.]*:[0-9a-f:.]*$/i;

function rwChecks(name, kind, value) {
  // Gültigkeitsprüfung schon beim Tippen – die API prüft dasselbe noch einmal
  const n = name.trim().toLowerCase().replace(/\.$/, "");
  if (!n) return "Name fehlt.";
  if (!RW_NAME.test(n) || n.length > 255) return "Kein gültiger Name – erlaubt: a–z, 0–9, - und _, Teile mit Punkt; *. nur ganz vorn.";
  if (kind === "ip") {
    const ips = value.split(/[\s,]+/).filter(Boolean);
    if (!ips.length) return "Mindestens eine IP-Adresse angeben.";
    const bad = ips.find((x) => !RW_IP4.test(x) && !RW_IP6.test(x));
    if (bad) return `„${bad}“ ist keine IP-Adresse.`;
  }
  if (kind === "cname") {
    const v = value.trim().toLowerCase().replace(/\.$/, "");
    if (!v || v.startsWith("*.") || !RW_NAME.test(v)) return "Ziel ist kein gültiger Name.";
    if (v === n.replace(/^\*\./, "")) return "Ein Name kann nicht auf sich selbst zeigen.";
  }
  return "";
}

async function openRewrite(entry, d, done) {
  const e = entry || { name: "", answer: { type: "ip", values: [] }, targets: ["all"], enabled: true, comment: "" };
  const err = el("p", { class: "err", role: "alert" });
  const live = el("p", { class: "time-err", "aria-live": "polite" });
  const name = el("input", { type: "text", value: e.name, placeholder: "nas.lan oder *.lan", autocomplete: "off", spellcheck: "false" });
  const kinds = [["ip", "IP-Adresse(n)"], ["cname", "Anderer Name (CNAME)"], ["pass", "Normal auflösen"]];
  const kindBtns = kinds.map(([k, t]) => el("button", { type: "button", class: "day rw-kind", text: t, "aria-pressed": String(e.answer.type === k), "data-k": k }));
  let kind = e.answer.type;
  const value = el("input", { type: "text", autocomplete: "off", spellcheck: "false",
    value: e.answer.type === "ip" ? e.answer.values.join(", ") : (e.answer.value || "") });
  const valueLabel = el("span");
  const valueRow = el("label", {}, valueLabel, value);
  const passNote = el("p", { class: "note", text: "Dieses Ziel bekommt die echte Antwort aus dem Internet – auch an Unbound-Overrides vorbei (z. B. der LANCache selbst)." });
  const paintKind = () => {
    for (const b of kindBtns) b.setAttribute("aria-pressed", String(b.dataset.k === kind));
    valueRow.hidden = kind === "pass"; passNote.hidden = kind !== "pass";
    valueLabel.textContent = kind === "ip" ? "IP-Adressen (mehrere mit Komma)" : "Ziel-Name";
    value.placeholder = kind === "ip" ? "192.168.5.9, 192.168.5.138" : "ziel.example.de";
  };
  for (const b of kindBtns) b.onclick = () => { kind = b.dataset.k; paintKind(); check(); };
  // Für wen
  const allMode = el("input", { type: "radio", name: "rw-who", checked: e.targets.includes("all") });
  const someMode = el("input", { type: "radio", name: "rw-who", checked: !e.targets.includes("all") });
  const box = (t, label, sub) => {
    const b = el("input", { type: "checkbox", checked: e.targets.includes(t), "data-t": t });
    return { b, row: el("label", { class: "cat-item tgt-client", "data-q": `${label} ${sub || ""}`.toLowerCase() }, b,
      el("span", { text: label }), sub ? el("small", { class: "mono client-sub", text: sub }) : null) };
  };
  const std = box("standard", "Standard", "alle Geräte ohne Gruppe");
  const grp = d.choices.groups.map((g) => box(g.target, g.label));
  const known = new Set(d.choices.clients.map((c) => c.target));
  const cl = d.choices.clients.map((c) => box(c.target, c.label, `${c.ip} · ${c.group}`))
    .concat(e.targets.filter((t) => t.startsWith("client:") && !known.has(t)).map((t) => box(t, t.slice(7))));
  const extra = el("input", { type: "text", placeholder: "weitere IP, z. B. 192.168.27.83", "aria-label": "Weiteres Gerät per IP", autocomplete: "off" });
  const search = el("input", { type: "search", placeholder: "Gerät oder IP suchen", "aria-label": "Geräte suchen" });
  search.addEventListener("input", () => { const q = search.value.trim().toLowerCase(); for (const x of cl) x.row.hidden = !!q && !x.row.dataset.q.includes(q); });
  const picker = el("div", { class: "rw-picker" },
    el("fieldset", { class: "cat-group" }, el("legend", { text: "Gruppen" }), std.row, grp.map((x) => x.row)),
    el("fieldset", { class: "cat-group" }, el("legend", { text: "Einzelne Geräte" }), cl.length > 6 ? search : null,
      el("div", { class: "tgt-clients" }, cl.map((x) => x.row)), el("div", { class: "dlg-fields" }, extra)));
  const paintWho = () => { picker.hidden = allMode.checked; };
  allMode.onchange = someMode.onchange = () => { paintWho(); check(); };
  const comment = el("input", { type: "text", value: e.comment || "", placeholder: "optional", maxlength: 200 });
  const enabled = el("input", { type: "checkbox", checked: e.enabled });
  const save = el("button", { type: "submit", class: "btn btn-primary", text: "Speichern" });
  const targets = () => {
    if (allMode.checked) return ["all"];
    const t = [std, ...grp, ...cl].filter((x) => x.b.checked).map((x) => x.b.dataset.t);
    for (const ip of extra.value.split(/[\s,]+/).filter(Boolean)) t.push("client:" + ip);
    return t;
  };
  const check = () => {
    let m = rwChecks(name.value, kind, value.value);
    if (!m && !allMode.checked) {
      const bad = extra.value.split(/[\s,]+/).filter(Boolean).find((x) => !RW_IP4.test(x) && !RW_IP6.test(x));
      if (bad) m = `„${bad}“ ist keine IP-Adresse.`;
      else if (!targets().length) m = "Mindestens eine Gruppe oder ein Gerät anhaken – oder „Alle Geräte“.";
    }
    live.textContent = m; save.disabled = !!m;
    return !m;
  };
  for (const x of [name, value, extra]) x.addEventListener("input", check);
  picker.addEventListener("change", check);
  const d2 = el("dialog", { class: "dlg dlg-wide", "aria-label": "Umschreibung" });
  const close = () => { d2.close(); d2.remove(); };
  d2.append(el("form", { method: "dialog", onsubmit: async (ev) => {
    ev.preventDefault(); err.textContent = "";
    if (!check()) return;
    const answer = kind === "ip" ? { type: "ip", values: value.value.split(/[\s,]+/).filter(Boolean) }
      : kind === "cname" ? { type: "cname", value: value.value.trim() } : { type: "pass" };
    const body = { name: name.value.trim(), answer, targets: targets(), enabled: enabled.checked, comment: comment.value.trim() };
    try {
      await api(entry ? `/rhiza/rewrites/${entry.id}` : "/rhiza/rewrites", { method: entry ? "PATCH" : "POST", body: JSON.stringify(body) });
      close(); await done();
    } catch (x) { if (x.message !== "auth") err.textContent = String(x.message || x); }
  } },
    el("div", { class: "dlg-head" }, el("h2", { text: entry ? `Umschreibung – ${entry.name}` : "Umschreibung hinzufügen" }),
      el("button", { type: "button", class: "dlg-x", "aria-label": "Schließen", text: "×", onclick: close })),
    el("div", { class: "dlg-body" },
      el("div", { class: "dlg-fields" }, el("label", {}, "Name", name),
        el("p", { class: "note", text: "Genau dieser Name – oder *.name für alle Namen darunter (nicht den Namen selbst)." })),
      el("div", { class: "rw-block" }, el("div", { class: "rw-h", text: "Antwort" }), el("div", { class: "days", role: "group", "aria-label": "Art der Antwort" }, kindBtns)),
      el("div", { class: "dlg-fields" }, valueRow), passNote,
      el("div", { class: "rw-block" }, el("div", { class: "rw-h", text: "Für wen" }),
        el("label", { class: "cat-item" }, allMode, el("span", { text: "Alle Geräte" })),
        el("label", { class: "cat-item" }, someMode, el("span", { text: "Nur für bestimmte Gruppen oder Geräte" })),
        picker,
        el("p", { class: "note", text: "Vorrang: Gerät → Gruppe → alle Geräte. Für denselben Namen kann es je Ziel eine eigene Antwort geben." })),
      el("div", { class: "dlg-fields" }, el("label", {}, "Bemerkung", comment)),
      el("label", { class: "cat-item" }, enabled, el("span", { text: "Aktiv" })),
      live),
    err,
    el("div", { class: "dlg-foot" }, el("button", { type: "button", class: "btn", text: "Abbrechen", onclick: close }), save)));
  paintKind(); paintWho(); check();
  document.body.append(d2);
  d2.showModal();
  name.focus();
}

/* ------------------------------------------------------------------ Zeitfilter (Schritt 3)
   Sperrzeiten für Gruppen und Geräte: in diesen Zeiten ist das Internet gesperrt (z. B. Kinder nachts).
   Nach den Umschreibungen, vor den Filterlisten. Heimnetz wahlweise weiter erreichbar. */
async function pageCurfew() {
  const d = await api("/rhiza/curfew");
  const status = el("div", { "aria-live": "polite" });
  const paintActive = (active) => status.replaceChildren(active.length
    ? el("div", { class: "chip chip-warn", text: `Jetzt gesperrt: ${active.map((a) => a.label).join(", ")}` })
    : el("div", { class: "chip chip-ok", text: "Gerade ist niemand gesperrt." }));
  paintActive(d.active);
  const homeMsg = el("span", { class: "client-sub", "aria-live": "polite" });
  const home = el("input", { type: "checkbox", checked: d.home, disabled: !d.editable });
  home.addEventListener("change", async () => {
    homeMsg.textContent = "";
    try { await api("/rhiza/curfew", { method: "PUT", body: JSON.stringify({ home: home.checked }) }); homeMsg.textContent = "gespeichert"; }
    catch (x) { home.checked = !home.checked; if (x.message !== "auth") homeMsg.textContent = "Fehler: " + (x.message || x); }
  });
  const times = d.editable ? timesEditor({ times: d.times, choices: d.choices, allowAll: false, word: "gesperrt",
    intro: "Zu diesen Zeiten ist das Internet für die Gruppe bzw. das Gerät gesperrt.",
    empty: "Keine Sperrzeiten – das Internet ist immer frei.",
    save: async (t) => (await api("/rhiza/curfew", { method: "PUT", body: JSON.stringify({ times: t }) })).times,
    saved: async () => { try { paintActive((await api("/rhiza/curfew")).active); } catch (x) { /* Anzeige bleibt */ } } }).filter(Boolean)
    : [el("p", { class: "empty", text: "Bearbeiten ist aus – settings_db in der Konfiguration setzen." })];
  setMain(
    el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Zeitfilter" }),
      el("p", { text: "Sperrzeiten für Gruppen und Geräte: in diesen Zeiten ist das Internet gesperrt. Schritt 3 – nach den Umschreibungen, vor den Filterlisten." }))),
    status,
    el("section", { class: "card" }, el("div", { class: "chart-head" }, el("h2", { text: "Sperrzeiten" }),
      el("span", { class: "client-sub", text: d.timezone || "Systemzeit" })),
      el("div", { class: "svc-sub cf-times" }, ...times)),
    el("section", { class: "card" }, el("h2", { text: "Während der Sperrzeit" }),
      el("label", { class: "geo-opt" }, home, el("span", {}, "Heimnetz bleibt erreichbar", el("br"),
        el("small", { text: "Umschreibungen, eigene Einträge (Unbound, [[local]]), DHCP-Namen aus Kea und lokale Zonen gehen weiter – NAS, Drucker, Home Assistant. Aus = jede Anfrage bekommt 0.0.0.0 (Umschreibungen gelten trotzdem, Schritt 2)." }))),
      homeMsg,
      el("p", { class: "note", text: "Alle passenden Sperrzeiten zählen: die des Geräts und die seiner Gruppe (bzw. Standard). „Sperre aus“ in der Übersicht schaltet auch den Zeitfilter ab." })));
}

/* ------------------------------------------------------------------ Auflösung (Schritt 6)
   Woher die Antwort kommt: selbst ab Root (Rekursion) oder von Upstream-DNS-Servern – Schreibweise wie AdGuard
   (UDP/TCP 53, DoT 853, DoH 443, DoH3, DoQ, [/domain/]server). Filter & Co. gelten in beiden Fällen. */
const DOH_EXAMPLE = "https://dns.quad9.net/dns-query";   // nur Beispieltext für das Upstream-Feld, wird nie geladen
const UP_EXAMPLES = [
  ["9.9.9.9", "normales DNS über UDP (Port 53), bei Bedarf TCP"], ["9.9.9.9:5353", "mit Port"],
  ["tcp://9.9.9.9", "normales DNS über TCP"], ["tls://dns.quad9.net", "DNS-over-TLS (Port 853)"],
  [DOH_EXAMPLE, "DNS-over-HTTPS (Port 443)"], ["h3://dns.google/dns-query", "DNS-over-HTTPS nur über HTTP/3"],
  ["quic://dns.adguard-dns.com", "DNS-over-QUIC"], ["# Text", "Kommentar"],
];
const RULE_EXAMPLES = [
  ["[/fritz.box/]192.168.178.1", "diese Domain und alles darunter an diesen Server"],
  ["[/a.de/b.de/]1.1.1.1 9.9.9.9", "mehrere Domains, mehrere Server"], ["[/*.lan/]192.168.5.1", "nur Namen unter lan, nicht lan selbst"],
  ["[/x.de/]#", "Ausnahme von einer breiteren Regel: Standard-Weg"], ["# Text", "Kommentar"],
];

async function pageResolve() {
  const d = await api("/rhiza/upstream");
  const ro = !d.editable;
  const status = el("div", { "aria-live": "polite" });
  const paintStatus = (x) => status.replaceChildren(x.forwarding
    ? el("div", { class: "chip chip-warn", text: "Weiterleiten an Upstream-DNS-Server – deren Sperren (z. B. CUII) greifen, sie sehen alle Namen." })
    : el("div", { class: "chip chip-ok", text: "Rekursion ab Root – kein Provider-Resolver dazwischen." + (x.rule_count ? ` ${x.rule_count} Domain-Regel(n) aktiv.` : "") }));
  paintStatus(d);
  const radio = (name, v, cur, title, text) => {
    const r = el("input", { type: "radio", name, value: v, checked: cur === v, disabled: ro });
    return [r, el("label", { class: "up-mode" }, r, el("span", {}, el("strong", { text: title }), el("small", { text })))];
  };
  const [mRec, lRec] = radio("up-mode", "recursive", d.mode, "Ab Root (eigene Rekursion)", "Rhiza fragt Root → TLD → zuständige Nameserver selbst. Keine CUII-Sperren, kein Dritter sieht alle Anfragen.");
  const [mFwd, lFwd] = radio("up-mode", "forward", d.mode, "Weiterleiten an Upstream-DNS-Server", "Alle Anfragen gehen an Upstream-Server (z. B. Quad9 per DoT/DoH). Filter, Zeitfilter, Dienste und Länder gelten weiter.");
  const area = (val, rows, label, ph) => { const t = el("textarea", { class: "rules up-text", rows: String(rows), spellcheck: "false", "aria-label": label, placeholder: ph, readonly: ro }); t.value = val || ""; return t; };
  const text = area(d.text, 5, "Upstream-DNS-Server", `tls://dns.quad9.net\n${DOH_EXAMPLE}`);
  const rules = area(d.rules, 4, "Domain-Regeln", "[/fritz.box/]192.168.178.1");
  const fallback = area(d.fallback, 2, "Fallback-DNS-Server", "9.9.9.9");
  const bootstrap = area(d.bootstrap, 2, "Bootstrap-DNS-Server", "leer = Rhiza löst Server-Namen selbst ab Root auf");
  const [sLb, lLb] = radio("up-strat", "load_balance", d.strategy || "load_balance", "Lastverteilung", "Ein Server je Anfrage – gewichteter Zufall: schnelle und zuverlässige Server häufiger. Fällt einer aus, der nächste.");
  const [sPar, lPar] = radio("up-strat", "parallel", d.strategy || "load_balance", "Parallele Anfragen", "Alle Server gleichzeitig, die erste brauchbare Antwort zählt. Schneller, aber mehr Verkehr.");
  const timeout = el("input", { type: "number", min: "0.5", max: "30", step: "0.5", value: String(d.timeout || 3), "aria-label": "Timeout in Sekunden", readonly: ro });
  const ex = (title, list) => el("details", { class: "up-ex" }, el("summary", { text: title }),
    el("ul", {}, list.map(([a, b]) => el("li", {}, el("code", { text: a }), " – " + b))));
  const fwd = () => mFwd.checked;
  const body = () => ({ mode: fwd() ? "forward" : "recursive", text: text.value, rules: rules.value, fallback: fallback.value,
    bootstrap: bootstrap.value, strategy: sPar.checked ? "parallel" : "load_balance", timeout: Number(timeout.value) });
  // Prüfen beim Tippen
  const check = el("div", { class: "up-check", "aria-live": "polite" });
  const apply = el("button", { type: "button", class: "btn btn-primary", text: "Anwenden", disabled: ro });
  let tmr = null;
  const runCheck = async () => {
    try {
      const r = await api("/rhiza/upstream/check", { method: "POST", body: JSON.stringify(body()) });
      // bei „ab Root“ zählen nur die Domain-Regeln – Fehler im ausgeblendeten Upstream-Feld nicht anzeigen
      const errs = fwd() ? r.errors : r.errors.filter((e) => !/^(Upstream-Server|Fallback|Bootstrap)/.test(e) && !e.startsWith("Weiterleiten"));
      check.replaceChildren(
        el("p", { class: "client-sub", text: fwd() ? `${r.servers} Server · ${r.rules} Domain-Regel(n) · ${r.fallback} Fallback` : `${r.rules} Domain-Regel(n)` }),
        ...errs.map((e) => el("p", { class: "time-err", text: e })));
      apply.disabled = ro || errs.length > 0;
    } catch (x) { if (x.message !== "auth") { check.replaceChildren(el("p", { class: "time-err", text: String(x.message || x) })); apply.disabled = true; } }
  };
  const later = () => { clearTimeout(tmr); tmr = setTimeout(runCheck, 350); };
  for (const x of [text, rules, fallback, bootstrap, timeout]) x.addEventListener("input", later);
  for (const x of [sLb, sPar]) x.addEventListener("change", later);
  const msg = el("span", { class: "client-sub", "aria-live": "polite" });
  // Upstreams testen
  const testName = el("input", { type: "text", value: "example.com", "aria-label": "Testname", spellcheck: "false" });
  const testOut = el("div", { "aria-live": "polite" });
  const testBtn = el("button", { type: "button", class: "btn", text: "Server testen", onclick: async () => {
    testOut.replaceChildren(el("p", { class: "client-sub", text: "frage …" }));
    const b = body();
    if (!fwd()) { b.text = ""; b.fallback = ""; }                 // bei „ab Root“ nur die Server der Domain-Regeln
    try {
      const r = await api("/rhiza/upstream/test", { method: "POST", body: JSON.stringify({ ...b, name: testName.value }) });
      testOut.replaceChildren(r.results.length ? el("div", { class: "table-wrap" }, el("table", { class: "lists" },
        el("thead", {}, el("tr", {}, ["Server", "Art", "Für", "Ergebnis", "Zeit", "Antwort / Fehler"].map((t, i) => el("th", { scope: "col", text: t, class: i === 4 ? "num" : null })))),
        el("tbody", {}, r.results.map((x) => el("tr", {},
          el("td", { class: "mono", text: x.text }), el("td", { text: x.kind }), el("td", { class: "client-sub", text: x.where }),
          el("td", {}, el("span", { class: "grp-kind " + (x.ok ? "k-net" : "k-ip"), text: x.ok ? "OK" : "Fehler" })),
          el("td", { class: "num", text: x.ok ? `${nf.format(x.ms)} ms` : "–" }),
          el("td", { class: x.ok ? "mono" : "time-err", text: x.ok ? `${x.ip} → ${x.answer.join(", ") || x.rcode}` : x.error }))))))
        : el("p", { class: "empty", text: "Keine Server eingetragen." }));
    } catch (x) { if (x.message !== "auth") testOut.replaceChildren(el("p", { class: "time-err", text: String(x.message || x) })); }
  } });
  // Über Rhiza abfragen: wie eine echte Geräteanfrage durch alle Schritte – landet im Cache
  const askOut = el("div", { class: "check-out", "aria-live": "polite" });
  const askBtn = el("button", { type: "button", class: "btn", text: "Über Rhiza abfragen", onclick: async () => {
    askOut.replaceChildren(el("p", { class: "client-sub", text: "frage …" }));
    try {
      const r = await api("/rhiza/query", { method: "POST", body: JSON.stringify({ name: testName.value }) });
      askOut.replaceChildren(
        el("p", {}, el("span", { class: "grp-kind k-net", text: r.step ? `Schritt ${r.step}` : "?" }), " ",
          el("strong", { text: r.label }), ` · ${nf.format(r.ms)} ms · ${r.rcode}`,
          el("small", { class: "client-sub", text: r.cached ? " – aus dem Cache" : r.in_cache ? " – jetzt im Cache" : " – kommt nicht in den Cache (geräteabhängig/lokal)" })),
        r.answer.length ? el("pre", { class: "mono up-answer", text: r.answer.join("\n") }) : el("p", { class: "client-sub", text: "keine Datensätze" }),
        ...r.ede.map((t) => el("p", { class: "client-sub", text: t })));
      await refreshStats();                       // Upstream-Statistik zählt die Abfrage mit
    } catch (x) { if (x.message !== "auth") askOut.replaceChildren(el("p", { class: "time-err", text: String(x.message || x) })); }
  } });
  // Statistik
  const statBox = el("div");
  const refreshStats = async () => {
    const x = await api("/rhiza/upstream");
    statBox.replaceChildren(x.stats.length ? el("div", { class: "table-wrap" }, el("table", { class: "lists" },
      el("thead", {}, el("tr", {}, ["Server", "Art", "Anfragen", "Fehler", "Ø Antwortzeit", "Letzter Fehler"].map((t, i) => el("th", { scope: "col", text: t, class: i >= 2 && i <= 4 ? "num" : null })))),
      el("tbody", {}, x.stats.map((u) => el("tr", {}, el("td", { class: "mono", text: u.text }), el("td", { text: u.kind }),
        el("td", { class: "num", text: nf.format(u.n) }), el("td", { class: "num", text: nf.format(u.fails) }),
        el("td", { class: "num", text: u.srtt_ms != null ? `${nf.format(u.srtt_ms)} ms` : "–" }),
        el("td", { class: "client-sub", text: u.last_error || "" }))))))
      : el("p", { class: "empty", text: "Noch keine Anfragen an Upstream-Server." }));
    return x;
  };
  apply.onclick = async () => {
    msg.textContent = "";
    try {
      const r = await api("/rhiza/upstream", { method: "PUT", body: JSON.stringify(body()) });
      msg.textContent = "angewendet" + (r.flushed ? ` – ${r.flushed}` : " – Cache bleibt (Weg unverändert)");
      const x = await refreshStats();
      paintStatus({ forwarding: r.forwarding, rule_count: x.rule_count });
    } catch (x) { if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); }
  };
  await refreshStats();
  // Karten – je nach Art sichtbar
  const upCard = el("section", { class: "card" }, el("h2", { text: "Upstream-DNS-Server" }),
    el("p", { class: "note", text: "Eine Zeile je Server – an diese gehen alle Anfragen ohne passende Domain-Regel." }), text, ex("Beispiele (Schreibweise wie AdGuard)", UP_EXAMPLES),
    el("h3", { class: "up-h3", text: "Verteilung" }), el("div", { class: "up-modes" }, lLb, lPar),
    el("div", { class: "up-grid" },
      el("label", {}, el("span", { text: "Fallback-DNS-Server" }), fallback, el("small", { class: "client-sub", text: "wenn alle Upstreams ausfallen" })),
      el("label", {}, el("span", { text: "Bootstrap-DNS-Server" }), bootstrap, el("small", { class: "client-sub", text: "nur IP-Adressen; löst die Namen von DoT/DoH/DoQ-Servern auf" }))));
  const ruleNote = el("p", { class: "note" });
  const ruleCard = el("section", { class: "card" }, el("h2", { text: "Domain-Regeln" }), ruleNote, rules, ex("Beispiele", RULE_EXAMPLES));
  const statCard = el("section", { class: "card" }, el("h2", { text: "Upstream-Statistik" }), statBox);
  const lineCard = el("section", { class: "card" }, el("h2", { text: "Leitung" }),
    el("p", {}, "Selbsttest ab Root: ", el("strong", { text: d.selftest || "noch nicht gelaufen" })),
    el("p", { class: "note" }, "Cache ansehen: ", el("a", { href: "#/cache", text: "Cache" })));
  const { card: rootCard, start: startRoot } = rootServersCard();
  const paint = () => {
    const f = fwd();
    upCard.hidden = !f;
    lineCard.hidden = rootCard.hidden = f;
    if (!f) startRoot();
    statCard.hidden = !f && !rules.value.trim();
    ruleNote.textContent = f
      ? "Ausnahmen je Domain: diese Namen an andere Server (z. B. die Fritzbox) – der Rest an die Upstreams oben."
      : "Einzelne Domains an bestimmte Server (z. B. die Fritzbox) – alles andere löst Rhiza selbst ab Root auf.";
    runCheck();
  };
  // Art umschalten wirkt sofort – nicht erst mit „Anwenden“ weit unten
  const modeMsg = el("p", { class: "client-sub", "aria-live": "polite" });
  const switchMode = async () => {
    paint();
    modeMsg.textContent = "schalte um …";
    try {
      const r = await api("/rhiza/upstream", { method: "PUT", body: JSON.stringify(body()) });
      modeMsg.textContent = (r.forwarding ? "Umgeschaltet: Weiterleiten an Upstream-DNS-Server" : "Umgeschaltet: ab Root")
        + (r.flushed ? ` – ${r.flushed}` : "");
      const x = await refreshStats();
      paintStatus({ forwarding: r.forwarding, rule_count: x.rule_count });
    } catch (x) {
      if (x.message === "auth") { modeMsg.textContent = "Nicht umgeschaltet – bitte neu anmelden."; return; }
      modeMsg.textContent = "Nicht umgeschaltet: " + (x.message || x) + (fwd() ? " – Upstream-Server eintragen, dann „Anwenden“." : "");
    }
  };
  for (const x of [mRec, mFwd]) x.addEventListener("change", switchMode);
  setMain(
    el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Auflösung" }),
      el("p", { text: "Schritt 6: woher die Antwort kommt – selbst ab Root oder von Upstream-DNS-Servern (Port 53, DoT 853, DoH 443, DoQ). Filter, Zeitfilter, Dienste und Länder gelten in beiden Fällen." }))),
    status,
    d.errors && d.errors.length ? el("div", { class: "chip chip-bad", text: "Einstellung: " + d.errors.join(" · ") }) : null,
    el("section", { class: "card" }, el("h2", { text: "Art der Auflösung" }), el("div", { class: "up-modes" }, lRec, lFwd), modeMsg,
      el("p", { class: "note", text: "Ein Klick auf die Art schaltet sofort um. Server, Regeln, Verteilung und Timeout gelten mit „Anwenden“." }),
      d.source === "Konfiguration" ? el("p", { class: "note", text: "Stand aus der Konfiguration (TOML). Ab der ersten Änderung gilt die Oberfläche." }) : null),
    upCard, ruleCard,
    el("section", { class: "card" }, el("h2", { text: "Prüfen und anwenden" }),
      el("label", { class: "up-timeout" }, el("span", { text: "Timeout je Server (Sekunden)" }), timeout),
      check, el("div", { class: "form-row" }, testName, testBtn, askBtn, apply, msg),
      el("p", { class: "note", text: "„Server testen“ fragt die Server direkt (nicht im Cache). „Über Rhiza abfragen“ geht wie ein Gerät durch alle Schritte und zeigt, welcher geantwortet hat – das Ergebnis landet im Cache." }),
      testOut, askOut),
    statCard, rootCard, lineCard);
  paint();
}

/* Root-Server: wie schnell sie gerade antworten + „Root-Liste lokal halten“ (RFC 8806, rootzone.py) – nur bei „ab Root“ */
function rootServersCard() {
  const out = el("div", { "aria-live": "polite" }), box = el("div"), msg = el("span", { class: "client-sub", "aria-live": "polite" });
  const again = el("button", { type: "button", class: "btn", text: "Neu messen", onclick: () => measure() });
  const measure = async () => {
    again.disabled = true;
    out.replaceChildren(el("p", { class: "client-sub", text: "messe …" }));
    try {
      const r = await api("/rhiza/rootzone/measure", { method: "POST", body: "{}" });
      const rows = [...r.servers].sort((a, b) => (a.ms ?? 1e9) - (b.ms ?? 1e9)), max = Math.max(1, ...rows.map((x) => x.ms || 0));
      out.replaceChildren(el("div", { class: "table-wrap" }, el("table", { class: "lists root-t" },
        el("thead", {}, el("tr", {}, ["Root-Server", "Adresse", "Antwortzeit", "Stand der Liste"].map((t) => el("th", { scope: "col", text: t })))),
        el("tbody", {}, rows.map((x) => {
          const bar = el("span", { class: "root-bar" });
          bar.style.width = `${x.ms ? Math.max(2, Math.round(x.ms / max * 120)) : 0}px`;
          return el("tr", {}, el("td", { class: "mono", text: x.name }), el("td", { class: "mono client-sub", text: x.ip }),
            x.error ? el("td", { class: "time-err", text: x.error }) : el("td", {}, bar, el("span", { text: `${nf.format(x.ms)} ms` })),
            el("td", { class: "mono client-sub", text: x.serial ?? "–" }));
        })))));
    } catch (x) { if (x.message !== "auth") out.replaceChildren(el("p", { class: "time-err", text: String(x.message || x) })); }
    again.disabled = false;
  };
  const EVERY = [[6, "alle 6 Stunden"], [12, "alle 12 Stunden"], [24, "jeden Tag"], [48, "alle 2 Tage"], [72, "alle 3 Tage"], [144, "alle 6 Tage"]];
  let tmr = null;
  const put = async (body) => {
    msg.textContent = "";
    try { paint(await api("/rhiza/rootzone", { method: "PUT", body: JSON.stringify(body) })); }
    catch (x) { if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); }
  };
  const load = async () => { try { paint(await api("/rhiza/rootzone")); } catch (x) { if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); } };
  const paint = (s) => {
    clearTimeout(tmr);
    if (s.busy) tmr = setTimeout(() => { if (box.isConnected) load(); }, 1500);
    const off = !s.editable || !s.available, c = s.copy;
    const on = el("button", { type: "button", class: "switch", role: "switch", "aria-checked": String(s.enabled), "aria-label": "Root-Liste lokal halten",
      disabled: off, onclick: () => { on.disabled = true; put({ enabled: !s.enabled }).then(() => { on.disabled = false; }); } });
    const every = el("select", { "aria-label": "Neu holen", disabled: off, onchange: () => put({ hours: Number(every.value) }) },
      (EVERY.some(([h]) => h === s.hours) ? EVERY : [...EVERY, [s.hours, `alle ${s.hours} Stunden`]]).map(([h, t]) => el("option", { value: String(h), text: t })));
    every.value = String(s.hours);
    const state = s.busy ? ["chip-warn", "Liste wird geholt und geprüft …"]
      : !s.enabled ? ["", "aus – Rhiza fragt die Root-Server"]
      : s.active ? ["chip-ok", "Kopie aktiv – Rhiza schlägt die Endungen selbst nach"]
      : ["chip-bad", "keine gültige Kopie – Rhiza fragt die Root-Server"];
    box.replaceChildren(...[
      el("div", { class: "form-row" }, el("div", { class: "root-on" }, on, el("b", { text: "Root-Liste lokal halten" })), every,
        el("button", { type: "button", class: "btn", text: "Jetzt holen", disabled: off || !s.enabled || s.busy,
          onclick: async () => { try { paint(await api("/rhiza/rootzone/fetch", { method: "POST", body: "{}" })); } catch (x) { if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); } } }), msg),
      el("div", { class: "chip root-st " + state[0], text: state[1] }),
      s.enabled && c ? el("dl", { class: "root-dl" },
        el("dt", { text: "Stand der Liste" }), el("dd", { text: `${c.serial} · ${nf.format(c.tlds)} Endungen` }),
        el("dt", { text: "Geholt" }), el("dd", { text: `${dmyhm(c.fetched)} · ${c.source}` }),
        el("dt", { text: "Gilt höchstens bis" }), el("dd", { text: dmyhm(c.until) }),
        el("dt", { text: "Fragen an Root gespart" }), el("dd", { text: `${nf.format(s.saved)} seit dem Start` })) : null,
      s.enabled && s.error ? el("p", { class: "time-err", text: "Letzter Versuch: " + s.error }) : null].filter(Boolean));
  };
  const card = el("section", { class: "card" }, el("div", { class: "chart-head" }, el("h2", { text: "Root-Server" })),
    box,
    el("p", { class: "note", text: "Rhiza holt die Liste aller Endungen (.de, .com …) und schlägt selbst nach, statt Root zu fragen. Das läuft auch weiter, wenn Root nicht erreichbar ist, und Tippfehler bei der Endung bleiben im Haus. Jede Kopie wird mit Signatur und Prüfsumme geprüft. Klappt das Holen nicht, gilt die alte Kopie noch bis zum Ablauf, danach fragt Rhiza wieder Root." }),
    el("div", { class: "chart-head root-m" }, el("h3", { text: "Antwortzeit der Root-Server" }), again),
    el("p", { class: "note", text: "Wie schnell die 13 Root-Server gerade antworten – beim Öffnen der Seite je einmal gefragt." }), out);
  let started = false;
  return { card, start: () => { if (!started) { started = true; load(); measure(); } } };
}

/* Echter Absender (16.12.2026): Schlüssel und Stand des Dienstes, der auf dem weiterleitenden Server mitliest. */
async function senderCard() {
  let s;
  try { s = await api("/rhiza/absender"); } catch (x) { if (x.message === "auth") throw x; return null; }
  // in OPNsense eingebettet: die Adresse von Rhizas eigener Oberfläche zeigen, nicht die der OPNsense
  const listen = EMBED ? ((await api("/rhiza/config").catch(() => null)) || { values: {} }).values.api_listen || [] : [];
  const url = (EMBED ? "http" + "://" + (listen.find((x) => !x.startsWith("127.")) || "<Adresse der Oberfläche>") : location.origin) + "/api/rhiza/absender";
  const box = el("div"), msg = el("span", { class: "client-sub", "aria-live": "polite" });
  let tmr = null;
  const put = async (body) => {
    msg.textContent = "";
    try { paint(await api("/rhiza/absender", { method: "PUT", body: JSON.stringify(body) })); }
    catch (x) { if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); }
  };
  const keyBox = el("div", { hidden: true });
  const state = (d) => {
    if (!d.available) return [["chip-warn", "Geht nur mit Abfrageprotokoll und gespeicherten Einstellungen"]];
    if (!d.enabled) return [["", "aus – die Adresse für Meldungen gibt es nicht"]];
    if (!d.has_key) return [["chip-warn", "Noch kein Schlüssel – erst erzeugen"]];
    const l = d.senders.map((x) => x.ok ? ["chip-ok", `${x.ip}: verbunden · ${nf.format(x.n)} Verbindungen gemeldet`]
      : ["chip-bad", `${x.ip}: keine Meldung seit ${dmyhm(x.last)}`]);
    if (d.denied) l.push(["chip-bad", `${d.denied.ip}: Meldung mit falschem Schlüssel abgelehnt (${dmyhm(d.denied.ts)})`]);
    return l.length ? l : [["chip-warn", "Noch keine Meldung seit dem Start"]];
  };
  const paint = (d) => {
    clearTimeout(tmr);
    if (d.enabled) tmr = setTimeout(async () => {
      if (!box.isConnected) return;
      try { paint(await api("/rhiza/absender")); } catch { /* nächstes Mal */ }
    }, 5000);
    const off = !d.editable || !d.available;
    const on = el("button", { type: "button", class: "switch", role: "switch", "aria-checked": String(d.enabled), "aria-label": "Echten Absender annehmen",
      disabled: off, onclick: () => { on.disabled = true; put({ enabled: !d.enabled }).then(() => { on.disabled = false; }); } });
    box.replaceChildren(el("div", { class: "form-row" }, el("div", { class: "root-on" }, on, el("b", { text: "Echten Absender annehmen" })),
      el("button", { type: "button", class: "btn", text: d.has_key ? "Neuer Schlüssel" : "Schlüssel erzeugen", disabled: off, onclick: () => {
        if (!d.has_key || confirm("Neuen Schlüssel erzeugen? Der bisherige gilt dann nicht mehr – der Dienst meldet erst wieder, wenn der neue eingetragen ist.")) put({ new_key: true });
      } }), msg),
      el("p", { class: "send-url" + (d.enabled ? "" : " off") }, el("span", { class: "client-sub", text: "Adresse für Meldungen" }), el("code", { text: url })),
      el("div", { class: "badges" }, state(d).map(([c, t]) => el("div", { class: "chip root-st " + c, text: t }))));
    if (d.key) {
      const inp = el("input", { type: "text", readonly: true, class: "mono", value: d.key, spellcheck: "false", "aria-label": "Schlüssel", "data-notr": "" });
      inp.addEventListener("focus", () => inp.select());
      keyBox.hidden = false;
      keyBox.replaceChildren(el("p", { class: "note", text: "Dieser Schlüssel steht nur jetzt hier. Auf dem Server in absender.conf bei schluessel eintragen:" }), el("div", { class: "form-row key-row" }, inp));
    }
  };
  paint(s);
  return el("section", { class: "card" }, el("h2", { text: "Echter Absender" }), box, keyBox,
    el("p", { class: "note", text: "Für Geräte, die von unterwegs über einen Server mit fester Adresse kommen: Rhiza sieht dann nur dessen Tunnel-Adresse. Ein kleiner Docker-Dienst auf dem Server (Ordner contrib/vps) meldet die echte Adresse mit Port, sie steht dann im Query-Log. Gruppen, Sperren und erlaubte Netze ändern sich dadurch nicht." }));
}

/* Dasselbe Zertifikat für die Weboberfläche der OPNsense (webguicert.py) – nur dort, sonst keine Karte. */
async function webguiCard() {
  let s;
  try { s = await api("/rhiza/tls/webgui"); } catch (x) { if (x.message === "auth") throw x; return null; }
  if (!s.available) return null;
  const box = el("div"), msg = el("span", { class: "client-sub", "aria-live": "polite" });
  let tmr = null, busy = false;
  const chips = (d) => {
    const x = d.status, l = [];
    if (d.running) return [["chip-warn", "wird gerade umgestellt oder geprüft …"]];
    if (d.enabled && x.ok) l.push(["chip-ok", `eingestellt · gültig bis ${new Date(x.not_after).toLocaleDateString(LOC)}`]);
    else if (x.ok === false) l.push(["chip-bad", x.error]);
    else if (d.enabled) l.push(["chip-warn", "noch nicht geprüft"]);
    else l.push(["", "aus – die OPNsense benutzt ihr eigenes Zertifikat"]);
    if (x.changed_at) l.push(["", `zuletzt umgestellt: ${dmyhm(x.changed_at)}`]);
    return l;
  };
  const load = async () => {
    if (!box.isConnected) return;
    try { paint(await api("/rhiza/tls/webgui")); msg.textContent = ""; }
    catch (x) {                                      // die Weboberfläche startet neu – und über diese Adresse passt das Zertifikat evtl. nicht
      if (x.message === "auth") return;
      msg.textContent = "Keine Antwort – die Weboberfläche startet neu. Bleibt es so, die Seite über die Adresse unten neu öffnen.";
      tmr = setTimeout(load, 3000);
    }
  };
  const paint = (d) => {
    clearTimeout(tmr);
    if (busy || d.running || d.enabled) tmr = setTimeout(load, d.running ? 2000 : 15000);
    busy = false;
    const on = el("button", { type: "button", class: "switch", role: "switch", "aria-checked": String(d.enabled), "aria-label": "Zertifikat auch für die OPNsense-Oberfläche",
      disabled: !d.editable || d.running || (!d.enabled && !d.urls.length), onclick: async () => {
        const q = d.enabled ? "Ausschalten? Die OPNsense bekommt ihr früheres Zertifikat zurück. Ihre Weboberfläche startet dafür kurz neu."
          : "Das Zertifikat jetzt auch in der OPNsense einstellen? Ihre Weboberfläche startet dafür kurz neu, DNS und Internet laufen weiter. Danach öffnen über:\n" + d.urls.join("\n");
        if (!confirm(q)) return;
        on.disabled = busy = true; msg.textContent = "";
        try { paint(await api("/rhiza/tls/webgui", { method: "PUT", body: JSON.stringify({ enabled: !d.enabled }) })); }
        catch (x) { busy = on.disabled = false; if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); }
      } });
    box.replaceChildren(el("div", { class: "form-row" }, el("div", { class: "root-on" }, on, el("b", { text: "Zertifikat auch für die OPNsense-Oberfläche" })), msg),
      el("div", { class: "badges" }, chips(d).map(([c, t]) => el("div", { class: "chip root-st " + c, text: t }))),
      d.urls.length ? el("p", { class: "send-url" + (d.enabled ? "" : " off") }, el("span", { class: "client-sub", text: "Ohne Browser-Warnung über" }), d.urls.map((u) => el("code", { text: u })))
        : el("p", { class: "note", text: d.hint || "Im Zertifikat steht kein Name dieser OPNsense. Den Namen unter System → Einstellungen → Verwaltung bei „Alternative Hostnamen“ eintragen." }));
  };
  paint(s);
  return el("section", { class: "card" }, el("h2", { text: "OPNsense-Oberfläche" }), box,
    el("p", { class: "note", text: "Rhiza trägt das Zertifikat von hier in den Zertifikatsspeicher der OPNsense ein, stellt ihre Weboberfläche darauf um und wiederholt das bei jeder Erneuerung. Antwortet sie danach nicht, kommt das alte Zertifikat von selbst zurück. Ausschalten stellt das frühere wieder ein." }));
}

/* ------------------------------------------------------------------ Empfang (Schritt 1)
   Wie Anfragen ankommen: einfaches DNS (53) und verschlüsselt (DoT, DoH, DoQ) – Einstellungen wie AdGuards
   „Verschlüsselungseinstellungen“. Zertifikat/Schlüssel als Pfad (nur erlaubte Ordner) oder eingefügt. */
/* Apple-Profil (.mobileconfig) für eine Client-ID – Felder wie im „DNS Profile Creator“ (dns.senkl.eu). */
// Steht der Name im Zertifikat? *.x deckt genau eine Ebene unter x ab.
const certCovers = (hosts, name) => (hosts || []).some((h) => {
  h = h.toLowerCase(); name = name.toLowerCase();
  return h.startsWith("*.") ? name.endsWith(h.slice(1)) && name.split(".").length === h.split(".").length : h === name;
});

// .mobileconfig -> Felder. Signiert (CMS, DER) steckt die XML-Plist unverändert drin; binäre Plists gehen nicht.
function readAppleProfile(buf) {
  const txt = new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(buf));
  const a = txt.indexOf("<?xml"), b = txt.indexOf("</plist>");
  if (a < 0 || b < a) throw new Error("keine XML-Plist gefunden (kein Apple-Profil?)");
  const doc = new DOMParser().parseFromString(txt.slice(a, b + 8), "application/xml");
  if (doc.querySelector("parsererror")) throw new Error("Plist nicht lesbar");
  const val = (n) => {
    switch (n.tagName) {
      case "dict": { const o = {}; const c = [...n.children]; for (let i = 0; i + 1 < c.length; i += 2) o[c[i].textContent] = val(c[i + 1]); return o; }
      case "array": return [...n.children].map(val);
      case "true": return true;
      case "false": return false;
      case "integer": case "real": return Number(n.textContent);
      default: return n.textContent;
    }
  };
  const root = doc.documentElement && doc.documentElement.firstElementChild;
  const prof = root ? val(root) : {};
  const pl = (prof.PayloadContent || []).find((x) => x && x.PayloadType === "com.apple.dnsSettings.managed");
  if (!pl || !pl.DNSSettings) throw new Error("kein DNS-Profil (com.apple.dnsSettings.managed) darin");
  const dns = pl.DNSSettings, rules = pl.OnDemandRules || [];
  const out = { proto: dns.DNSProtocol === "HTTPS" ? "https" : "tls", addresses: dns.ServerAddresses || [], ssids: [], domains: [],
    wifi: true, cellular: true, ethernet: true, prohibit: !!pl.ProhibitDisablement, port: null, host: "", cid: null, lanDns: [], lanDoms: [],
    device: prof.PayloadScope === "System" ? "mac" : "ios" };
  for (const r of rules) {
    if (r.Action === "Disconnect" && r.SSIDMatch) out.ssids.push(...r.SSIDMatch);
    const lan = r.Action === "Disconnect" && (r.DNSServerAddressMatch || r.DNSDomainMatch);   // Heimnetz-Regel (auch alte nur fürs Kabel)
    if (lan) { out.lanDns.push(...(r.DNSServerAddressMatch || [])); out.lanDoms.push(...(r.DNSDomainMatch || [])); continue; }
    if (r.Action === "Disconnect" && r.InterfaceTypeMatch) out[{ WiFi: "wifi", Cellular: "cellular", Ethernet: "ethernet" }[r.InterfaceTypeMatch] || "_"] = false;
    for (const ap of r.ActionParameters || []) if (ap.DomainAction === "NeverConnect") out.domains.push(...(ap.Domains || []));
  }
  if (dns.ServerName) { out.host = dns.ServerName; out.cid = dns.ServerName.split(".")[0]; }
  if (dns.ServerURL) {
    try {
      const u = new URL(dns.ServerURL); out.host = u.host; out.port = Number(u.port) || 443;
      const m = u.pathname.match(/^\/dns-query\/([^/]+)/); out.cid = m ? m[1] : "";
    } catch { /* kaputte Adresse: Felder ohne Port/ID */ }
  }
  return out;
}

// Client-ID mit Zufall (11.12.2026): Name bis zum ersten „-“ bleibt, dazu 16 Zeichen a–z0–9 (≈ 82 Bit)
function randomCid(cur) {
  const base = (String(cur || "").split("-")[0].replace(/[^a-z0-9]/g, "") || "geraet").slice(0, 40);
  const abc = "abcdefghijklmnopqrstuvwxyz0123456789", out = [];
  const buf = new Uint8Array(64);
  while (out.length < 16) {
    crypto.getRandomValues(buf);
    for (const b of buf) if (b < 252 && out.length < 16) out.push(abc[b % 36]);   // 252 = 7 × 36: gleich verteilt
  }
  return `${base}-${out.join("")}`;
}

async function openAppleProfile(cid, serverName, fromCid) {
  const d = await api("/rhiza/tls");                 // frisch: Zertifikat, Server an/aus
  if (serverName) d.server_name = serverName;        // Servername so, wie er im Feld steht – auch ungespeichert
  const err = el("p", { class: "err", role: "alert" });
  const saved = el("p", { class: "note apple-saved", role: "status", hidden: true });
  const protos = [["tls", "DNS-over-TLS (DoT)", d.dot], ["https", "DNS-over-HTTPS (DoH)", d.doh]];
  // zuletzt erstellt -> vorfüllen; kopierte Zeile ohne eigenes Profil: Einstellungen der Vorlage (11.12.2026)
  // Neue ID ohne Vorlage: Einstellungen des zuletzt angelegten Profils (gleicher Server) – sonst leere Felder
  const aps = d.apple_profiles || {};
  const last = aps[cid || ""] || (fromCid ? aps[fromCid] : undefined) || Object.values(aps).filter((v) => v && v.proto).pop();
  const first = last ? Math.max(0, protos.findIndex((p) => p[0] === last.proto))
    : Math.max(0, protos.findIndex((p) => p[2]));              // beide immer wählbar; vorgewählt: was an ist
  const radios = protos.map(([v, t, on], i) => [v, el("input", { type: "radio", name: "ap-proto", value: v, checked: i === first }), t, on]);
  // Gerät (11.12.2026): Mac braucht PayloadScope System, iPhone/iPad bekommen ihn nicht. Ohne gemerkte Wahl: ID „mac…“ = Mac
  const dev0 = (last && last.device) || (/^mac/.test(cid || "") ? "mac" : "ios");
  const devs = [["ios", "iPhone / iPad"], ["mac", "Mac"]].map(([v, t]) => [v, el("input", { type: "radio", name: "ap-dev", value: v, checked: v === dev0 }), t]);
  // Mac-Profil aufs iPad: iPadOS hing, Wiederherstellung per Finder nötig (m2pro, 11.12.2026) – Warnung + Rückfrage, Datei heißt „…-NUR-MAC“
  const macWarn = el("p", { class: "time-err", text: "NUR FÜR MAC – dieses Profil NIE auf iPhone oder iPad installieren! Es zerschießt dort das System: kein Netz mehr, das Profil lässt sich nicht mehr entfernen, nur eine Wiederherstellung per Mac/Finder hilft (so geschehen am 11.12.2026). Datei, Profilname und Beschreibung tragen „NUR MAC“." });
  const paintDev = () => { macWarn.hidden = !devs[1][1].checked; };
  // Umstellen auf Mac nur mit Bestätigung (11.12.2026) – abgelehnt = zurück auf iPhone/iPad; einmal bestätigt gilt für den Dialog
  let macOk = false;
  const askMac = () => macOk || (macOk = confirm("Profil NUR FÜR MAC erstellen?\n\nNie auf iPhone oder iPad installieren – es zerschießt dort das System (kein Netz mehr, nur Wiederherstellung per Mac/Finder hilft)."));
  devs[1][1].addEventListener("change", () => { if (!askMac()) devs[0][1].checked = true; paintDev(); });
  devs[0][1].addEventListener("change", paintDev);
  paintDev();
  const f = (label, ph, help) => { const x = el("input", { type: "text", placeholder: ph, "aria-label": label, spellcheck: "false" });
    return [x, el("label", {}, el("span", { text: label }), x, help ? el("small", { class: "client-sub", text: help }) : null)]; };
  const [addrs, lAddrs] = f("Server-Adressen (optional)", "Rhiza im Heimnetz, Rhiza von außen",
    "Erst die Adresse im Heimnetz, dann die von außen – das Gerät nimmt, was erreichbar ist. Nur Adressen, hinter denen Rhiza steht " +
    "(nie einen fremden DNS-Server als Ersatz). Leer = das Gerät löst den " +
    "Servernamen selbst auf: dann braucht er einen öffentlichen Eintrag (z. B. DynDNS + Port 853 weitergeleitet) und zu Hause eine " +
    "Umschreibung auf die Heimnetz-Adresse.");
  const [ssids, lSsids] = f("Ausgenommene WLANs", "z. B. das Heim-WLAN",
    "In diesen WLANs ist das Profil aus – das Gerät fragt dort das DNS des Netzes (zu Hause Rhiza über Port 53). Überall sonst verschlüsselt.");
  // 25.11.2026: mit Ausnahme und Verbindungshilfe an fragte iOS gesperrte Namen über Mobilfunk beim Provider -> Werbung;
  // Verbindungshilfe aus: 0 Nachfragen, keine Werbung -> Ausnahme ist dann in Ordnung
  const ssidWarn = el("small", { class: "time-err", role: "alert",
    text: "Nur mit „Verbindungshilfe“ aus (siehe oben): sonst fragt iOS in diesen WLANs gesperrte Namen über Mobilfunk beim DNS des Providers nach – die Werbung kommt durch." });
  lSsids.append(ssidWarn);
  const paintSsid = () => { ssidWarn.hidden = !ssids.value.trim(); };
  ssids.addEventListener("input", paintSsid);
  // 11.12.2026: zu Hause (WLAN + Kabel) ohne DoT, sonst mit – erkannt an DNS-Server + Suchdomain, die DHCP verteilt
  const [lanDns, lLanDns] = f("Heimnetz erkennen: DNS-Server", "z. B. 192.0.2.1",
    "Das Profil ist aus, wenn das Netz diesen DNS-Server verteilt – WLAN und Kabel. Allein ist das schwach (192.168.5.1 haben viele), deshalb mit Suchdomain. Leer = keine Heimnetz-Regel.");
  const [lanDoms, lLanDoms] = f("Heimnetz erkennen: Suchdomain", "z. B. meins.home.arpa",
    "Eine Suchdomain, die nur dein Heimnetz per DHCP verteilt (z. B. Kea „Domain search“) – beides muss passen. „localdomain“ haben viele.");
  const [doms, lDoms] = f("Ausgenommene Domains", "firma.local", "Für diese Domains das normale DNS des Netzes.");
  const [port, lPort] = f("DoH-Port von außen", "443", "Steht in der Adresse, wenn nicht 443 (von außen 443 → intern " + d.doh_port + " weiterleiten).");
  port.value = String(last ? last.doh_url_port : 443);
  if (last) {
    addrs.value = (last.addresses || []).join(", ");
    ssids.value = (last.exclude_ssids || []).join(", ");
    doms.value = (last.exclude_domains || []).join(", ");
    lanDns.value = (last.home_lan_dns || []).join(", ");
    lanDoms.value = (last.home_lan_domains || []).join(", ");
  }
  paintSsid();
  const cb = (t, on = true) => { const x = el("input", { type: "checkbox", checked: on }); return [x, el("label", { class: "cat-item" }, x, el("span", { text: t }))]; };
  const was = (k, dflt) => last && k in last ? !!last[k] : dflt;
  const [wifi, lW] = cb("WLAN", was("wifi", true)), [cell, lC] = cb("Mobilfunk", was("cellular", true)),
    [eth, lE] = cb("Ethernet", was("ethernet", true)), [prohibit, lP] = cb("Nicht abschaltbar (nur betreute Geräte)", was("prohibit", false));
  const host = cid ? `${cid}.${d.server_name}` : d.server_name;
  // vorhandenes Profil laden (25.11.2026): .mobileconfig (signiert oder nicht) lesen und die Felder füllen
  const loadState = el("small", { class: "client-sub", "aria-live": "polite" });
  const loadInput = el("input", { type: "file", accept: ".mobileconfig,application/x-apple-aspen-config", hidden: true });
  loadInput.addEventListener("change", async () => {
    const file = loadInput.files && loadInput.files[0];
    loadInput.value = "";
    if (!file) return;
    try {
      const p = readAppleProfile(await file.arrayBuffer());
      const r = radios.find(([v]) => v === p.proto); if (r) r[1].checked = true;
      for (const [v, x] of devs) x.checked = v === p.device;
      paintDev();
      addrs.value = p.addresses.join(", "); ssids.value = p.ssids.join(", "); doms.value = p.domains.join(", ");
      lanDns.value = p.lanDns.join(", "); lanDoms.value = p.lanDoms.join(", ");
      if (p.port) port.value = String(p.port);
      wifi.checked = p.wifi; cell.checked = p.cellular; eth.checked = p.ethernet; prohibit.checked = p.prohibit;
      paintSsid();
      const sn = String(d.server_name || "").toLowerCase(), h = String(p.host || "").toLowerCase().replace(/:\d+$/, "");
      const pcid = p.proto === "https" ? p.cid : h === sn ? "" : h.endsWith("." + sn) ? h.slice(0, -sn.length - 1) : null;
      const other = pcid === null ? ` – Achtung: anderer Server (${p.host})` : pcid !== (cid || "") ? ` – Achtung: gehört zu Client-ID „${pcid || "ohne"}“` : "";
      loadState.textContent = ` ${file.name} übernommen (${p.host || "?"})${other}. Erst mit „Profil erstellen“ gibt es ein neues.`;
    } catch (x) { loadState.textContent = ` ${file.name}: ${x.message || x}`; }
  });
  const loadRow = el("p", { class: "note" }, el("button", { type: "button", class: "btn btn-small", text: "Vorhandenes Profil laden",
    onclick: () => loadInput.click() }), loadInput, loadState);
  const d2 = el("dialog", { class: "dlg dlg-wide", "aria-label": "Apple-Profil" });
  const close = () => { d2.close(); d2.remove(); };
  d2.append(el("form", { method: "dialog", onsubmit: async (ev) => {
    ev.preventDefault(); err.textContent = "";
    const proto = (radios.find(([, r]) => r.checked) || [])[0];
    const device = (devs.find(([, r]) => r.checked) || ["ios"])[0];
    if (device === "mac" && !askMac()) return;
    const body = { client_id: cid, device, server_name: d.server_name, proto, addresses: addrs.value, exclude_ssids: ssids.value, exclude_domains: doms.value,
      home_lan_dns: lanDns.value, home_lan_domains: lanDoms.value, doh_url_port: Number(port.value) || 443, wifi: wifi.checked, cellular: cell.checked, ethernet: eth.checked, prohibit: prohibit.checked };
    try {
      // Rhiza legt die Datei 10 min bereit; geladen wird über eine echte Adresse (Content-Disposition) – ein Blob, der erst
      // nach der Antwort per Skript „geklickt“ wird, verwerfen Safari und der OPNsense-iframe still.
      const f = await api("/rhiza/tls/apple", { method: "POST", body: JSON.stringify({ ...body, link: true }) });
      const href = EMBED ? "/api/rhiza/proxy/call?p=" + encodeURIComponent(f.url) : f.url;
      const a = el("a", { class: "btn btn-primary", href, download: f.name, text: "Profil speichern" });
      saved.replaceChildren(el("span", { text: `${f.name} (${(f.size / 1024).toFixed(1)} KB) ist fertig. ` }), a,
        el("small", { class: "client-sub", text: " Startet der Download nicht von selbst: auf „Profil speichern“ klicken." }));
      saved.hidden = false;
      a.click();
    } catch (x) { if (x.message !== "auth") err.textContent = String(x.message || x); }
  } },
    el("div", { class: "dlg-head" }, el("h2", { text: `Apple-Profil – ${host || "Servername fehlt"}` }),
      el("button", { type: "button", class: "dlg-x", "aria-label": "Schließen", text: "×", onclick: close })),
    el("div", { class: "dlg-body" },
      d.status && d.status.cert && !certCovers(d.status.cert.hostnames, host)
        ? el("p", { class: "time-err", text: `${host} steht nicht im Zertifikat (${d.status.cert.hostnames.join(", ")}) – das Gerät würde die Verbindung ablehnen.` }) : null,
      d.status && d.status.ok && d.status.cert.self_signed
        ? el("p", { class: "note", text: `Wird signiert mit dem selbst signierten Zertifikat (${d.status.cert.subject}). Es wird mitgeliefert und muss auf dem Gerät unter „Allgemein → Info → Zertifikatsvertrauenseinstellungen“ freigegeben werden – bis dahin zeigt das Gerät „Nicht überprüft“.` })
        : d.status && d.status.ok
        ? el("p", { class: "note", text: `Wird signiert mit dem Server-Zertifikat (${d.status.cert.subject}, ausgestellt von ${((d.status.cert.issuer || "").match(/O=([^,]+)/) || (d.status.cert.issuer || "").match(/CN=([^,]+)/) || [, "einer öffentlichen Stelle"])[1]}) – Gerät zeigt „Überprüft“, sonst nichts nötig.` })
        : el("p", { class: "time-err", text: "Das Profil wird signiert – dafür erst Zertifikat und Schlüssel unter „Zertifikat“ speichern." }),
      last ? el("p", { class: "note", text: "Angaben vom letzten Profil für dieses Gerät übernommen." }) : null,
      loadRow,
      el("p", { class: "note", text: "Für iPhone/iPad (iOS 14+) und Mac (macOS 11+). Datei aufs Gerät (AirDrop, Safari, Mail) → Einstellungen → Profil installieren → in „VPN & Netzwerk → DNS“ auswählen." }),
      // 25.11.2026: mit Verbindungshilfe an fragte iOS 67–94 % der gesperrten Namen über Mobilfunk noch einmal, aus: 0 von 58
      el("p", { class: "note ap-wifi", text: "Wichtig: Auf dem iPhone „Verbindungshilfe verwenden“ ausschalten – je WLAN einzeln (Einstellungen → WLAN → ⓘ beim WLAN; bei älterem iOS „WLAN-Assist“ unter Mobilfunk), auf jeden Fall in den ausgenommenen WLANs. Sonst fragt iOS gesperrte Namen über Mobilfunk noch einmal – in ausgenommenen WLANs beim DNS des Providers. Der Hinweis steht auch in der Profilbeschreibung auf dem Gerät." }),
      el("div", { class: "rw-block" }, el("div", { class: "rw-h", text: "Gerät" }),
        devs.map(([v, r, t]) => el("label", { class: "cat-item" }, r, el("span", {}, t, v === "mac"
          ? el("small", { class: "client-sub", text: " – für das ganze Gerät (fragt beim Installieren das Admin-Passwort)" }) : null))), macWarn),
      el("div", { class: "rw-block" }, el("div", { class: "rw-h", text: "Art" }),
        radios.map(([, r, t, on]) => el("label", { class: "cat-item" }, r, el("span", {}, t, on ? null : el("small", { class: "client-sub", text: " – unter „Server“ noch aus: Profil geht, Rhiza antwortet erst, wenn er an ist" }))))),
      el("div", { class: "up-grid" }, lAddrs, lPort, lSsids, lDoms, lLanDns, lLanDoms),
      el("div", { class: "rw-block" }, el("div", { class: "rw-h", text: "Verschlüsselt über" }), lW, lC, lE),
      lP,
      null),
    err, saved,
    el("div", { class: "dlg-foot" }, el("button", { type: "button", class: "btn", text: "Schließen", onclick: close }),
      el("button", { type: "submit", class: "btn btn-primary", text: "Profil erstellen" }))));
  document.body.append(d2); d2.showModal();
}

async function pageReceive() {
  const [d, sender, webgui] = await Promise.all([api("/rhiza/tls"), senderCard(), webguiCard()]);
  const ro = !d.editable;
  const cb = (on, text, sub) => { const b = el("input", { type: "checkbox", checked: on, disabled: ro });
    return [b, el("label", { class: "geo-opt" }, b, el("span", {}, text, el("br"), el("small", { text: sub })))]; };
  const inp = (val, label, attrs = {}) => el("input", { type: "text", value: val ?? "", "aria-label": label, readonly: ro, spellcheck: "false", ...attrs });
  const server = inp(d.server_name, "Servername", { placeholder: "dns.deine-domain.de" });
  const port = (v, label) => inp(String(v), label, { type: "number", min: "1", max: "65535" });
  const doh = port(d.doh_port, "HTTPS-Port (DoH)"), dot = port(d.dot_port, "DoT-Port"), doq = port(d.doq_port, "DoQ-Port");
  // je Server ein Schalter: einfaches DNS, DoH, DoT, DoQ
  const sw = (on, label) => el("input", { type: "checkbox", checked: on, disabled: ro, "aria-label": `${label} an` });
  const plain = sw(true, "Einfaches DNS"), sDoh = sw(d.doh, "DNS-over-HTTPS"), sDot = sw(d.dot, "DNS-over-TLS"), sDoq = sw(d.doq, "DNS-over-QUIC");
  // einfaches DNS: UDP/TCP je mit Port (leer = TOML), Adressen als Chips – wirkt sofort beim Speichern
  plain.disabled = true; plain.title = "bleibt an, bis DoH/DoT/DoQ laufen";
  const pPort = (v, label) => inp(v ?? "", label, { type: "number", min: "1", max: "65535", placeholder: String(d.config_port) });
  const udpPort = pPort(d.plain_udp_port, "UDP-Port DNS (einfach)"), tcpPort = pPort(d.plain_tcp_port, "TCP-Port DNS (einfach)");
  const pUdp = el("input", { type: "checkbox", checked: d.plain_udp, disabled: ro, "aria-label": "UDP" });
  const pTcp = el("input", { type: "checkbox", checked: d.plain_tcp, disabled: ro, "aria-label": "TCP" });
  const proto = (box, name, portEl) => el("div", { class: "rx-proto" },
    el("label", { class: "rx-check" }, box, el("span", { text: name })), el("span", { class: "rx-unit", text: "Port" }), portEl);
  const isIp = (v) => /^(\d{1,3})(\.\d{1,3}){3}$/.test(v) && v.split(".").every((n) => Number(n) <= 255) || /^[0-9a-f:]+$/i.test(v) && v.includes(":");
  // Netz (24.11.2026): 192.168.0.0/16 = alle eigenen Adressen darin; /32 bzw. /128 = genau eine Adresse
  // Kurzform 192.168.0/19, 10/8 (nur mit Präfix) -> 192.168.0.0/19
  const pad4 = (v) => { const [a, m] = v.split("/"); return m !== undefined && /^\d{1,3}(\.\d{1,3}){0,2}$/.test(a) ? `${[...a.split("."), "0", "0", "0"].slice(0, 4).join(".")}/${m}` : v; };
  const isEntry = (v) => { const [a, m, x] = pad4(v).split("/"); return x === undefined && isIp(a) && (m === undefined || /^\d{1,3}$/.test(m) && Number(m) <= (a.includes(":") ? 128 : 32)); };
  const normEntry = (v) => { const [a, m] = pad4(v).split("/"); if (m === undefined || Number(m) === (a.includes(":") ? 128 : 32)) return a;
    if (a.includes(":")) return `${a}/${m}`;
    const n = a.split(".").reduce((x, y) => x * 256 + Number(y), 0), mask = Number(m) === 0 ? 0 : 2 ** 32 - 2 ** (32 - Number(m));
    const net = Number((BigInt(n) & BigInt(mask)));
    return `${[24, 16, 8, 0].map((sh) => (net / 2 ** sh) % 256 | 0).join(".")}/${m}`; };
  const v4 = (a) => a.split(".").reduce((x, y) => x * 256 + Number(y), 0);
  const inNet = (h, net) => { const [a, m] = net.split("/"); if (m === undefined) return h === a;
    if (a.includes(":") || h.includes(":")) return false;
    const size = 2 ** (32 - Number(m)); return Math.floor(v4(h) / size) === Math.floor(v4(a) / size); };
  let localAddrs = d.local_addrs || [];
  const hostOf = (s) => { const a = s.split(" ")[0]; return a.slice(0, a.lastIndexOf(":")).replace(/^\[|\]$/g, ""); };
  const WILD = ["0.0.0.0", "::"];
  /* Adressen als Chips (24.11.2026) – für DNS (einfach) und je verschlüsseltem Server. Eigene Liste oder die
     Vorgabe (base(): TOML bzw. die Adressen von DNS (einfach)); grüner Punkt = lauscht gerade. */
  // local = Adressen dieses Geräts (Punkt „lauscht“, Zahl je Netz); sonst Absender-Netze („Zugriff von“, leer = alle)
  const hostEditor = ({ own, base, lock127, srcOwn, srcBase, resetText, onChange, local = true, placeholder = "+ Adresse oder Netz" }) => {
    let mine = (own || []).length > 0, list = [...(own || [])], live = new Set();
    const chips = el("div", { class: "rx-chips" });
    const add = el("input", { type: "text", class: "rx-add", placeholder, "aria-label": "Adresse hinzufügen", spellcheck: "false", readonly: ro });
    const err = el("small", { class: "time-err", "aria-live": "polite" });
    const src = el("small", { class: "client-sub" });
    const reset = el("button", { type: "button", class: "btn btn-small", text: resetText, disabled: ro });
    const shown = () => {
      const l = mine ? list : base();
      return mine && lock127 && !l.includes("127.0.0.1") && !l.some((h) => WILD.includes(h)) ? ["127.0.0.1", ...l] : l;
    };
    const paint = () => {
      chips.replaceChildren(...shown().map((h) => {
        const fixed = lock127 && mine && h === "127.0.0.1";
        const net = h.includes("/"), inside = net ? localAddrs.filter((a) => inNet(a, h)) : [h];
        const on = local && inside.some((a) => live.has(a));
        return el("span", { class: "rx-chip" + (on ? " on" : "") + (net ? " net" : "") + (local ? "" : " from"),
          title: !local ? (net ? "Absender aus diesem Netz dürfen" : "dieser Absender darf") : (net ? (inside.length ? `Netz – alle Adressen dieses Geräts darin:\n${inside.join("\n")}` : "Netz – dieses Gerät hat (noch) keine Adresse darin")
            + "\n" : "") + (on ? "lauscht" : "lauscht nicht (noch nicht gespeichert oder Server aus)") },
          local ? el("span", { class: "rx-dot", "aria-hidden": "true" }) : null, el("span", { text: h }),
          net && local ? el("span", { class: "rx-n", text: `${inside.length} Adr.` }) : null,
          fixed || ro ? null : el("button", { type: "button", class: "rx-x", "aria-label": `${h} entfernen`, text: "×", onclick: () => {
            if (!mine) { mine = true; list = [...base()]; }
            list = list.filter((x) => x !== h); paint(); onChange && onChange(); } }));
      }), add);
      src.replaceChildren(...(!local ? [mine && list.length ? srcOwn : srcBase] : [mine ? srcOwn : srcBase,
        " · Netz (z. B. 192.168.0.0/16) = alle Adressen darin · ",
        el("span", { class: "rx-legend" }, el("span", { class: "rx-chip on rx-dotonly" }, el("span", { class: "rx-dot" })), "lauscht")]));
      reset.hidden = !mine || ro || (!local && !list.length);
    };
    const addNow = () => {
      const vals = add.value.split(/[\s,;]+/).filter(Boolean);
      const bad = vals.find((v) => !isEntry(v));
      err.textContent = bad ? `„${bad}“ ist keine IP-Adresse und kein Netz (z. B. 192.168.5.1 oder 192.168.0.0/16)` : "";
      add.classList.toggle("bad", !!bad);
      if (bad || !vals.length) return;
      if (!mine) { mine = true; list = [...base()]; }
      for (const v of vals.map(normEntry)) if (!list.includes(v)) list.push(v);
      // alle Adressen (0.0.0.0 bzw. ::) deckt die einzelnen derselben Art ab – sonst stoßen sie sich beim Binden
      if (list.includes("0.0.0.0")) list = list.filter((h) => h === "0.0.0.0" || h.includes(":"));
      if (list.includes("::")) list = list.filter((h) => h === "::" || !h.includes(":"));
      add.value = ""; paint(); add.focus(); onChange && onChange();
    };
    add.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === ",") { e.preventDefault(); addNow(); } });
    add.addEventListener("blur", () => { if (add.value.trim()) addNow(); });
    add.addEventListener("input", () => { if (!add.value.trim()) { err.textContent = ""; add.classList.remove("bad"); } });
    reset.onclick = () => { mine = false; list = []; paint(); onChange && onChange(); };
    // vor dem Speichern: Eingetipptes übernehmen; ungültig oder eigene Liste leer -> nicht speichern (sonst käme still
    // die Vorgabe zurück – 24.11.2026)
    const problem = () => {
      if (add.value.trim()) addNow();
      if (add.value.trim()) return err.textContent;
      if (local && mine && !list.length) { err.textContent = `Keine Adresse – eine eintragen oder „${resetText}“`; return err.textContent; }
      return "";
    };
    return { node: el("div", { class: "rx-hosts" }, chips, el("div", { class: "rx-foot" }, src, reset), err),
      value: () => (mine ? list : []), shown, paint, problem,
      setLive: (hosts) => { live = new Set(hosts); paint(); },
      load: (o) => { mine = (o || []).length > 0; list = [...(o || [])]; paint(); } };
  };
  let configHosts = d.config_hosts || [];
  const encEditors = [];
  const plainHosts = hostEditor({ own: d.plain_hosts, base: () => configHosts, lock127: true,
    srcOwn: "Eigene Liste · 127.0.0.1 ist immer dabei", srcBase: "Aus der Konfiguration (rhiza.toml) · ändern = eigene Liste",
    resetText: "Wie in der Konfiguration", onChange: () => encEditors.forEach((x) => x.paint()) });
  const plainState = el("span", { class: "rx-state" });
  const paintPlain = (r) => {
    const hosts = [...new Set((r.listening || []).map(hostOf))];
    plainHosts.setLive(hosts);
    plainState.className = "rx-state" + (hosts.length ? " on" : "");
    plainState.textContent = hosts.length ? `läuft · ${hosts.length} Adresse${hosts.length === 1 ? "" : "n"}` : "aus";
  };
  const head = (box, title, sub, state) => el("div", { class: "rx-head" },
    el("label", { class: "tls-srv" }, box, el("span", {}, el("strong", { text: title }), el("small", { class: "client-sub", text: sub }))), state);
  const plainRow = el("div", { class: "rx-plain" },
    head(plain, "DNS (einfach)", "unverschlüsselt, fürs Heimnetz", plainState),
    el("div", { class: "rx-grid" },
      el("span", { class: "rx-label", text: "Protokoll" }),
      el("div", { class: "rx-protos" }, proto(pUdp, "UDP", udpPort), proto(pTcp, "TCP", tcpPort)),
      el("span", { class: "rx-label", text: "Adressen" }), plainHosts.node));
  // DoH, DoT, DoQ: gleiche Karte – Port und eigene Adressen (leer = wie DNS (einfach)); Einzelheiten nur, wenn an
  const encRow = (box, key, title, sub, portEl) => {
    const ed = hostEditor({ own: d[`${key}_hosts`], base: () => plainHosts.shown(), lock127: false,
      srcOwn: "Eigene Liste", srcBase: "Wie DNS (einfach) · ändern = eigene Liste", resetText: "Wie DNS (einfach)" });
    encEditors.push(ed);
    // Absender-Filter (24.11.2026) – z. B. nur der Tunnel; andere trennt Rhiza vor TLS
    const from = hostEditor({ own: d[`${key}_from`], base: () => [], lock127: false, local: false, placeholder: "+ Absender oder Netz",
      srcOwn: "Nur diese Absender – andere werden vor TLS getrennt",
      srcBase: "Alle Absender · eintragen = nur diese (z. B. 10.9.0.0/24 für einen Tunnel)", resetText: "Alle zulassen" });
    from.paint();
    const state = el("span", { class: "rx-state" });
    const grid = el("div", { class: "rx-grid" },
      el("span", { class: "rx-label", text: "Port" }), el("div", { class: "rx-protos" }, el("div", { class: "rx-proto" }, portEl)),
      el("span", { class: "rx-label", text: "Adressen" }), ed.node,
      el("span", { class: "rx-label", text: "Zugriff von" }), from.node);
    const showGrid = () => { grid.hidden = !box.checked; };
    box.addEventListener("change", showGrid); showGrid();
    const paint = (x) => {
      ed.setLive(x && x.running ? x.listening.map((a) => hostOf(a + " ")) : []);
      state.className = "rx-state" + (x && x.error ? " err" : x && x.running ? " on" : "");
      state.textContent = !x ? "" : x.running ? `läuft · ${x.listening.length} Adresse${x.listening.length === 1 ? "" : "n"} · ${nf.format(x.served)} Anfragen`
        + (x.refused ? ` · ${nf.format(x.refused)} abgewiesen` : "") : x.error ? x.error : "aus";
    };
    return { key, ed, from, paint, title, on: () => box.checked, node: el("div", { class: "rx-plain" }, head(box, title, sub, state), grid) };
  };
  const enc = [
    encRow(sDoh, "doh", "DNS-over-HTTPS (DoH)", "Pfad /dns-query, Client-ID /dns-query/id – HTTP/2 und HTTP/1.1 · 443 hat die OPNsense-Oberfläche, von außen 443 → diesen Port", doh),
    encRow(sDot, "dot", "DNS-over-TLS (DoT)", "TCP, Standard 853 – z. B. Android „Privates DNS“, iPhone/Mac per Apple-Profil", dot),
    encRow(sDoq, "doq", "DNS-over-QUIC (DoQ)", "UDP, Standard 853 – Client-ID wie bei DoT im Servernamen (z. B. AdGuard-Apps)", doq)];
  const paintDot = (r) => { for (const x of enc) x.paint(r[`${x.key}_status`]); };
  paintPlain(d); paintDot(d);
  const servers = el("div", { class: "cs-rows" }, plainRow, ...enc.map((x) => x.node));
  // Adress-Arten (06.12.2026): IPv4 (A) / IPv6 (AAAA) an/aus – aus = leere Antwort (NODATA), gilt für alle Server
  const [tA, lA] = cb(d.answer_a, "IPv4 (A)", "aus = keine IPv4-Adressen – fast nichts geht mehr");
  const [tAAAA, lAAAA] = cb(d.answer_aaaa, "IPv6 (AAAA)", "aus = Geräte nehmen gleich IPv4, fragen nicht nach");
  const typesWarn = el("small", { class: "time-err", "aria-live": "polite" });
  const paintTypes = () => { typesWarn.textContent = !tA.checked && !tAAAA.checked ? "Beide aus: Rhiza liefert keine Adressen mehr"
    : !tA.checked ? "IPv4 aus: ohne IPv6 im Netz erreicht dann kein Gerät mehr etwas" : ""; };
  tA.addEventListener("change", paintTypes); tAAAA.addEventListener("change", paintTypes); paintTypes();
  const typesBlock = el("div", { class: "rw-block" }, el("div", { class: "rw-h", text: "Antworten mit Adressen" }),
    el("p", { class: "note", text: "Gilt für alle Geräte und alle Server oben (Schritt 1, vor allem anderen). Aus = leere Antwort (NODATA), wie AdGuards „IPv6 abschalten“." }),
    el("div", { class: "rx-types" }, lA, lAAAA), typesWarn);
  // Client-IDs: welche erlaubt sind, Gruppe, Einstieg vor/nach Schritt 2
  const ENTRY = [["after", "nach 2 (öffentlich)"], ["before", "vor 2 (wie zu Hause)"]];   // nach 2 = ohne Umschreibungen/Overrides/Kea
  const ID_ENTRY = [...ENTRY, ["home", "zu Hause wie Port 53, sonst nach 2"]];          // 25.11.2026: Handy immer verschlüsselt
  const idRows = [];
  let saveAll = async () => true;                    // unten gesetzt (braucht die Felder)
  const idList = el("div", { class: "time-rows" });
  const idErr = el("p", { class: "time-err", "aria-live": "polite" });
  const sel = (opts, val, label) => { const x = el("select", { "aria-label": label, disabled: ro }, opts.map(([v, t]) => el("option", { value: String(v), text: t }))); x.value = String(val); return x; };
  const addId = (x) => {
    const row = { id: el("input", { type: "text", value: x.id || "", placeholder: "handy", "aria-label": "Client-ID", spellcheck: "false", readonly: ro, class: "cid-in" }),
      suffix: el("span", { class: "client-sub mono" }),
      group: sel([["", "Standard"], ...d.groups.map((g) => [g.id, g.name])], x.group ?? "", "Gruppe"),
      entry: sel(ID_ENTRY, x.entry || "after", "Einstieg"),
      home: el("input", { type: "text", value: (x.home || ["192.168.0.0/16"]).join(", "), placeholder: "192.168.0.0/16",
        "aria-label": "Heimnetz", title: "Aus diesen Netzen gilt die ID wie Port 53 (mit Overrides/Umschreibungen)", spellcheck: "false", readonly: ro, class: "cid-home mono" }),
      comment: el("input", { type: "text", value: x.comment || "", placeholder: "Bemerkung", "aria-label": "Bemerkung", readonly: ro, class: "cid-com" }) };
    // 11.12.2026: Zufall (Buchstaben + Zahlen an den Namen) und Kopieren der ganzen Adresse je Zeile
    const saved = (x.id || "").trim().toLowerCase();
    const dice = el("button", { type: "button", class: "btn btn-small", text: "Zufall", disabled: ro,
      title: "Name behalten, zufällige Buchstaben und Zahlen anhängen – schwer zu erraten", onclick: () => {
        const cur = row.id.value.trim().toLowerCase();
        if (saved && cur === saved && !confirm(`Neue Client-ID statt „${saved}“? Installierte Profile und Geräte mit der alten ID gehen nach dem Speichern nicht mehr – sie brauchen ein neues Profil.`)) return;
        row.id.value = randomCid(cur); checkIds(); } });
    // Kopieren = neuer Eintrag direkt darunter: gleiche Gruppe, Einstieg, Heimnetz, Bemerkung, Apple-Profil-Einstellungen – neue Zufalls-ID
    const copy = el("button", { type: "button", class: "btn btn-small", text: "Kopieren", disabled: ro,
      title: "Neuer Eintrag mit denselben Einstellungen und neuer Zufalls-ID", onclick: () => {
        const n = addId({ id: randomCid(row.id.value.trim().toLowerCase()), group: row.group.value || null, entry: row.entry.value,
          home: row.home.value.split(",").map((v) => v.trim()).filter(Boolean), comment: row.comment.value });
        n.from = row.id.value.trim().toLowerCase() || row.from;   // Apple-Profil-Einstellungen der Vorlage übernehmen
        row.node.after(n.node); idRows.splice(idRows.indexOf(n), 1); idRows.splice(idRows.indexOf(row) + 1, 0, n);
        n.comment.focus(); n.comment.select(); } });
    row.node = el("div", { class: "time-row cid-row" }, row.id, row.suffix, dice, copy, row.group, row.entry, row.home, row.comment,
      el("button", { type: "button", class: "btn btn-small", text: "Apple-Profil", title: "Profil für iPhone, iPad, Mac",
        onclick: () => openAppleProfile(row.id.value.trim().toLowerCase(), server.value.trim().toLowerCase().replace(/\.$/, ""), row.from) }),
      el("button", { type: "button", class: "dlg-x", "aria-label": "Client-ID entfernen", text: "×", disabled: ro, onclick: () => {
        row.node.remove(); idRows.splice(idRows.indexOf(row), 1); checkIds(); } }));
    row.id.addEventListener("input", checkIds);
    row.home.addEventListener("input", checkIds);
    const paintHome = () => { row.home.hidden = row.entry.value !== "home"; checkIds(); };
    row.entry.addEventListener("change", paintHome);
    row.home.hidden = row.entry.value !== "home";
    idRows.push(row); idList.append(row.node); checkIds();
    return row;
  };
  function checkIds() {
    const sn = server.value.trim() || "servername";
    const seen = new Set(); let msg = "";
    for (const r of idRows) {
      const v = r.id.value.trim().toLowerCase();
      r.suffix.textContent = `.${sn}`;
      const bad = !v ? "fehlt – ausfüllen oder Zeile entfernen" : !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(v) ? `„${v}“: nur a–z, 0–9 und -`
        : seen.has(v) ? `„${v}“ doppelt` : "";
      r.id.classList.toggle("bad", !!bad); if (bad && !msg) msg = `Client-ID ${bad}`;
      seen.add(v);
      const hb = r.entry.value === "home" && !r.home.value.trim() ? `${v || "?"}: Heimnetz eintragen (z. B. 192.168.0.0/16)` : "";
      r.home.classList.toggle("bad", !!hb); if (hb && !msg) msg = `Client-ID ${hb}`;
    }
    const seenDev = new Set();
    for (const r of skipRows) {
      const v = r.dev.value.trim();
      const ipOk = /^(\d{1,3})(\.\d{1,3}){3}$/.test(v) && v.split(".").every((n) => Number(n) <= 255) || /^[0-9a-f:]+$/i.test(v) && v.includes(":");
      const bad = !v ? "IP eintragen oder Zeile entfernen" : !ipOk ? `„${v}“ ist keine IP-Adresse` : seenDev.has(v) ? `${v} doppelt` : "";
      r.dev.classList.toggle("bad", !!bad); if (bad && !msg) msg = `Gerät ohne Schritt 2: ${bad}`;
      seenDev.add(v);
    }
    idErr.textContent = msg;
    save.disabled = ro || !!msg;
  }
  const onlyKnown = el("input", { type: "checkbox", checked: d.only_known_ids, disabled: ro });
  const extEntry = sel(ENTRY, d.external_entry || "after", "Einstieg ohne Client-ID von außen");
  const extRow = el("label", { class: "cat-item cid-ext" }, el("span", { text: "Ohne Client-ID von außen: Einstieg" }), extEntry);
  const paintExt = () => { extRow.hidden = onlyKnown.checked; };   // nur erlaubte IDs: ohne ID wird ohnehin abgelehnt
  onlyKnown.addEventListener("change", paintExt); paintExt();
  const idsBlock = el("div", { class: "rw-block" }, el("div", { class: "rw-h", text: "Client-IDs" }),
    el("p", { class: "note", text: "Jedes Gerät bekommt eine eigene Adresse: DoT/DoQ id.servername, DoH /dns-query/id. Damit gelten Gruppe, Filter und Zeiten auch unterwegs – und du legst fest, ob es vor oder nach Schritt 2 einsteigt." }),
    idList, idErr,
    el("button", { type: "button", class: "btn btn-small", text: "+ Client-ID", disabled: ro, onclick: () => addId({}).id.focus() }),
    el("label", { class: "cat-item" }, onlyKnown, el("span", { text: "Nur diese Client-IDs zulassen (andere werden abgelehnt)" })),
    el("p", { class: "note", text: "„nach 2“ = ohne Umschreibungen, Unbound-Overrides und Kea-Namen → öffentliche Adressen (deine Domain unterwegs). „vor 2“ = wie im Heimnetz." }),
    extRow);
  // Geräte im Heimnetz ohne Schritt 2 (19.11.2026): wie Client-ID „nach 2“ – keine Umschreibungen/Overrides
  const skipRows = [];
  const skipList = el("div", { class: "time-rows" });
  const devLabel = (v) => v.name ? `${v.name.split(".")[0]} · ${v.ip}` : v.ip;
  // IP eintippen oder aus den bekannten Geräten wählen (z. B. ein Cache-Server, der selbst kaum fragt)
  const devList = el("datalist", { id: "skip2-devices" }, (d.devices || []).map((v) => el("option", { value: v.ip, label: devLabel(v) })));
  const addSkip = (x) => {
    const dev = el("input", { type: "text", list: "skip2-devices", placeholder: "IP-Adresse", "aria-label": "Gerät (IP-Adresse)",
      spellcheck: "false", readonly: ro, class: "cid-in", value: x.ip || "" });
    const name = el("span", { class: "client-sub" });
    const paintName = () => { const v = (d.devices || []).find((y) => y.ip === dev.value.trim()); name.textContent = v && v.name ? v.name.split(".")[0] : ""; };
    dev.addEventListener("input", paintName); paintName();
    const row = { dev, comment: el("input", { type: "text", value: x.comment || "", placeholder: "Bemerkung", "aria-label": "Bemerkung",
      readonly: ro, class: "cid-com" }) };
    row.node = el("div", { class: "time-row cid-row" }, dev, name, row.comment,
      el("button", { type: "button", class: "dlg-x", "aria-label": "Gerät entfernen", text: "×", disabled: ro, onclick: () => {
        row.node.remove(); skipRows.splice(skipRows.indexOf(row), 1); checkIds(); } }));
    dev.addEventListener("input", checkIds);
    skipRows.push(row); skipList.append(row.node); checkIds();
    return row;
  };
  const skipBlock = el("div", { class: "rw-block" }, el("div", { class: "rw-h", text: "Geräte im Heimnetz ohne Schritt 2" }),
    el("p", { class: "note", text: "Diese Geräte bekommen wie „nach 2“ keine Umschreibungen und keine Unbound-Overrides – also die öffentlichen Adressen, auch zu Hause. Filter, Dienste und Zeiten gelten weiter." }),
    skipList, devList,
    el("button", { type: "button", class: "btn btn-small", text: "+ Gerät", disabled: ro, onclick: () => addSkip({}).dev.focus() }));
  server.addEventListener("input", checkIds);
  // Zertifikat / Schlüssel: Pfad oder Inhalt
  const pemBlock = (what, title, path, ph) => {
    const rPath = el("input", { type: "radio", name: `${what}-mode`, value: "path", checked: true, disabled: ro });
    const rText = el("input", { type: "radio", name: `${what}-mode`, value: "text", disabled: ro });
    const p = inp(path, `${title} – Pfad`, { placeholder: ph, class: "tls-path" });
    const t = el("textarea", { class: "rules up-text", rows: "5", spellcheck: "false", "aria-label": `${title} – Inhalt`, readonly: ro,
      placeholder: "-----BEGIN …-----" });
    t.hidden = true;
    const paint = () => { p.hidden = !rPath.checked; t.hidden = !rText.checked; };
    rPath.onchange = rText.onchange = () => { paint(); later(); };
    const status = el("ul", { class: "tls-status" });
    return { what, rPath, rText, p, t, status, node: el("section", { class: "card" }, el("h2", { text: title }),
      el("label", { class: "cat-item" }, rPath, el("span", { text: "Pfad zur Datei" })),
      el("label", { class: "cat-item" }, rText, el("span", { text: "Inhalt einfügen" })), p, t, el("div", { class: "rw-h", text: "Status" }), status) };
  };
  const cert = pemBlock("cert", "Zertifikat", d.cert_path, "/var/etc/acme-client/…/fullchain.pem");
  const key = pemBlock("key", "Privater Schlüssel", d.key_path, "/var/etc/acme-client/…/privkey.pem");
  const portVal = (x) => x.value.trim() === "" ? null : Number(x.value);
  const body = () => ({ plain_dns: true, plain_udp_port: portVal(udpPort), plain_tcp_port: portVal(tcpPort),
    plain_hosts: plainHosts.value(), ...Object.fromEntries(enc.map((x) => [`${x.key}_hosts`, x.ed.value()])),
    ...Object.fromEntries(enc.map((x) => [`${x.key}_from`, x.from.value()])),
    answer_a: tA.checked, answer_aaaa: tAAAA.checked,
    plain_udp: pUdp.checked, plain_tcp: pTcp.checked, doh: sDoh.checked, dot: sDot.checked, doq: sDoq.checked, server_name: server.value.trim(),
    client_ids: idRows.map((r) => ({ id: r.id.value.trim().toLowerCase(), group: r.group.value === "" ? null : Number(r.group.value),
      entry: r.entry.value, ...(r.entry.value === "home" ? { home: r.home.value.split(/[\s,;]+/).filter(Boolean) } : {}),
      comment: r.comment.value.trim(), ...(r.from ? { copy_of: r.from } : {}) })), only_known_ids: onlyKnown.checked, external_entry: extEntry.value,
    skip_rewrites: skipRows.map((r) => ({ ip: r.dev.value.trim(), comment: r.comment.value.trim() })),
    doh_port: Number(doh.value), dot_port: Number(dot.value), doq_port: Number(doq.value),
    ...Object.fromEntries([cert, key].flatMap((b) => [[`${b.what}_mode`, b.rText.checked ? "text" : "path"],
      [`${b.what}_path`, b.p.value.trim()], [`${b.what}_text`, b.t.value]])) });
  const line = (cls, text) => el("li", { class: cls, text });
  const paintStatus = (st) => {
    const c = st.cert, k = st.key;
    cert.status.replaceChildren(...(c ? [
      line(c.chain_ok && c.days_left > 0 ? "ok" : "bad", c.chain_ok ? `Zertifikatskette ist gültig (${c.chain} Zertifikat${c.chain === 1 ? "" : "e"})` : "Kette passt nicht"),
      line("", `Ausgestellt für: CN=${c.subject}`), line("", `Ausgestellt von: ${c.issuer}`),
      line(c.days_left < 14 ? "warn" : "", `Gültig bis: ${new Date(c.not_after).toLocaleString(LOC)} (${nf.format(Math.floor(c.days_left))} Tage)`),
      line("", `Hostnamen: ${c.hostnames.join(", ") || "–"}`)] : [line("", "kein Zertifikat")]),
      ...st.errors.filter((e) => !/^Schlüssel/.test(e)).map((e) => line("bad", e)),
      ...st.warnings.map((w) => line("warn", w)));
    key.status.replaceChildren(...(k ? [line(k.matches === false ? "bad" : "ok", `Gültiger ${k.type ? k.type + "-" : ""}Schlüssel` +
      (k.matches === true ? " – passt zum Zertifikat" : k.matches === false ? " – passt NICHT zum Zertifikat" : ""))] : [line("", "kein Schlüssel")]),
      ...st.errors.filter((e) => /^Schlüssel/.test(e)).map((e) => line("bad", e)));
  };
  paintStatus(d.status);
  let tmr = null;
  const check = async () => { try { paintStatus(await api("/rhiza/tls/check", { method: "POST", body: JSON.stringify(body()) })); } catch (x) { /* beim Tippen */ } };
  function later() { clearTimeout(tmr); tmr = setTimeout(check, 400); }
  for (const x of [server, cert.p, cert.t, key.p, key.t]) x.addEventListener("input", later);
  const msg = el("span", { class: "client-sub", "aria-live": "polite" });
  saveAll = async (why = "") => {
    msg.textContent = "";
    const bad = [["DNS (einfach)", plainHosts], ...enc.filter((x) => x.on()).flatMap((x) => [[x.title, x.ed], [`${x.title} – Zugriff von`, x.from]])]
      .map(([t, ed]) => [t, ed.problem()]).find(([, p]) => p);
    msg.className = bad ? "time-err" : "client-sub";
    if (bad) { msg.textContent = `Nicht gespeichert – ${bad[0]}: ${bad[1]}`; msg.scrollIntoView({ block: "center" }); return false; }
    try {
      const r = await api("/rhiza/tls", { method: "PUT", body: JSON.stringify(body()) });
      paintStatus(r.status); msg.textContent = "gespeichert";
      configHosts = r.config_hosts || configHosts; localAddrs = r.local_addrs || localAddrs;
      plainHosts.load(r.plain_hosts); for (const x of enc) { x.ed.load(r[`${x.key}_hosts`]); x.from.load(r[`${x.key}_from`]); }
      paintPlain(r); paintDot(r);
      for (const b of [cert, key]) if (b.rText.checked && b.t.value.trim()) { b.p.value = r[`${b.what}_path`]; b.rPath.checked = true; b.t.value = ""; b.p.hidden = false; b.t.hidden = true; }
      return true;
    } catch (x) {
      if (x.message !== "auth") { msg.textContent = "Fehler: " + (x.message || x) + why; msg.scrollIntoView({ block: "center" }); }
      return false;
    }
  };
  // Zertifikat von einer SMB-Freigabe (z. B. NAS): holt es bei Änderung selbst – SMB 3.1.1, immer verschlüsselt
  const sm = await api("/rhiza/tls/smb");
  const smRo = ro || !sm.editable;
  const sOn = el("input", { type: "checkbox", checked: sm.enabled, disabled: smRo, "aria-label": "Zertifikat von SMB-Freigabe holen" });
  const sHost = inp(sm.host, "SMB-Server", { placeholder: "Name oder IP-Adresse des NAS" });
  const sShare = inp(sm.share, "Freigabe", { placeholder: "Name der Freigabe" });
  const sCert = inp(sm.cert_file, "Zertifikat-Datei in der Freigabe", { placeholder: "fullchain.pem" });
  const sKey = inp(sm.key_file, "Schlüssel-Datei in der Freigabe", { placeholder: "privkey.pem" });
  const sUser = inp(sm.user, "SMB-Benutzer", { autocomplete: "off" });
  const sPass = el("input", { type: "password", "aria-label": "SMB-Passwort", readonly: smRo, autocomplete: "new-password",
    placeholder: sm.password_set ? "gespeichert – leer lassen = bleibt" : "Passwort" });
  const sDom = inp(sm.domain, "Domäne/Arbeitsgruppe", { placeholder: "leer lassen (meist richtig)" });
  const sEvery = sel([[5, "5 Minuten"], [15, "15 Minuten"], [30, "30 Minuten"], [60, "1 Stunde"], [360, "6 Stunden"], [1440, "1 Tag"]],
    [5, 15, 30, 60, 360, 1440].includes(sm.interval) ? sm.interval : 15, "Prüfen alle");
  sEvery.disabled = smRo;
  const sStatus = el("ul", { class: "tls-status" });
  const sMsg = el("span", { class: "client-sub", "aria-live": "polite" });
  const when = (t) => t ? new Date(t * 1000).toLocaleString(LOC) : "–";
  const paintSmb = (v) => {
    const x = v.status;
    sStatus.replaceChildren(...(!v.enabled ? [line("", "aus – Zertifikat kommt aus Pfad oder Einfügen (unten)")] : !x.last_check ? [line("", "noch nicht geprüft")] : [
      line(x.ok ? "ok" : "bad", x.ok ? `zuletzt geholt: ${when(x.last_check)} (${x.ms} ms, ${x.cipher})` : `Fehler (${when(x.last_check)}): ${x.error}`),
      x.remote_mtime ? line("", `Dateien auf der Freigabe geändert: ${when(x.remote_mtime)}`) : null,
      x.changed_at ? line("ok", `neues Zertifikat übernommen: ${when(x.changed_at)}`) : null,
      x.not_after ? line("", `gültig bis: ${new Date(x.not_after).toLocaleString(LOC)}`) : null].filter(Boolean)));
  };
  paintSmb(sm);
  const smbBody = () => ({ enabled: sOn.checked, host: sHost.value.trim(), share: sShare.value.trim(), cert_file: sCert.value.trim(),
    key_file: sKey.value.trim(), user: sUser.value.trim(), password: sPass.value, domain: sDom.value.trim(), interval: Number(sEvery.value) });
  const afterSmb = async (v) => {
    paintSmb(v);
    sPass.value = ""; sPass.placeholder = v.password_set ? "gespeichert – leer lassen = bleibt" : "Passwort";
    if (v.status.ok) {                               // Pfade/Status der Zertifikat-Karten nachziehen
      const t = await api("/rhiza/tls");
      cert.p.value = t.cert_path; key.p.value = t.key_path;
      for (const b of [cert, key]) { b.rPath.checked = true; b.p.hidden = false; b.t.hidden = true; }
      paintStatus(t.status); paintDot(t);
    }
  };
  const smbRun = async (how) => {
    sMsg.textContent = how === "PUT" ? "speichere …" : "hole …";
    try {
      const v = how === "PUT" ? await api("/rhiza/tls/smb", { method: "PUT", body: JSON.stringify(smbBody()) })
        : await api("/rhiza/tls/smb/fetch", { method: "POST", body: "{}" });
      sMsg.textContent = how === "PUT" ? "gespeichert" : "";
      await afterSmb(v);
    } catch (x) { if (x.message !== "auth") sMsg.textContent = "Fehler: " + (x.message || x); }
  };
  const smbCard = el("section", { class: "card" }, el("h2", { text: "Zertifikat von einer Freigabe holen (SMB)" }),
    el("label", { class: "cat-item" }, sOn, el("span", { text: "Zertifikat und Schlüssel von einer SMB-Freigabe holen – bei Änderung automatisch übernehmen" })),
    el("div", { class: "up-grid" },
      el("label", {}, el("span", { text: "Server" }), sHost),
      el("label", {}, el("span", { text: "Freigabe" }), sShare),
      el("label", {}, el("span", { text: "Zertifikat (Datei in der Freigabe)" }), sCert),
      el("label", {}, el("span", { text: "Schlüssel (Datei in der Freigabe)" }), sKey),
      el("label", {}, el("span", { text: "Benutzer" }), sUser),
      el("label", {}, el("span", { text: "Passwort" }), sPass),
      el("label", {}, el("span", { text: "Domäne/Arbeitsgruppe (optional)" }), sDom),
      el("label", {}, el("span", { text: "Prüfen alle" }), sEvery)),
    el("p", { class: "note", text: "SMB 3.1.1, immer verschlüsselt (AES) – sonst bricht Rhiza ab, denn der private Schlüssel geht übers Netz. Nur lesen, Gast-Zugang wird abgelehnt. Übernommen wird nur, was die Prüfung besteht (Kette, Schlüssel passt, Servername); bei Fehlern bleibt das laufende Zertifikat. Neues Zertifikat und Fehler meldet Gotify." }),
    el("div", { class: "rw-h", text: "Status" }), sStatus,
    el("div", { class: "form-row" },
      el("button", { type: "button", class: "btn btn-primary", text: "Speichern", disabled: smRo, onclick: () => smbRun("PUT") }),
      el("button", { type: "button", class: "btn", text: "Jetzt holen", disabled: smRo, onclick: () => smbRun("POST") }), sMsg));
  const save = el("button", { type: "button", class: "btn btn-primary", text: "Konfiguration speichern", disabled: ro, onclick: () => saveAll() });
  setMain(
    el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Empfang" }),
      el("p", { text: "Schritt 1: wie Anfragen ankommen – einfaches DNS und verschlüsselt (DNS-over-TLS, -HTTPS, -QUIC). Hier erkennt Rhiza auch, wer fragt (Client-ID)." }))),
    d.server_ready ? null : el("div", { class: "chip chip-warn", text: "Noch kein verschlüsselter Server an – DoT, DoH und DoQ laufen, sobald sie eingeschaltet und gespeichert sind." }),
    el("section", { class: "card" }, el("h2", { text: "Server" }),
      el("p", { class: "note", text: "Jeden einzeln an- und ausschalten. Für DoH, DoT und DoQ braucht es Servername und Zertifikat." }), servers, typesBlock,
      el("div", { class: "up-grid" },
        el("label", {}, el("span", { text: "Servername" }), server, el("small", { class: "client-sub", text: "Muss im Zertifikat stehen. Client-IDs: gerät.servername (z. B. handy.dns.deine-domain.de)." }))),
      idsBlock, skipBlock),
    sender, smbCard, webgui, cert.node, key.node,
    el("p", { class: "note", text: `Pfade nur aus: ${d.allowed_dirs.join(", ")} – Rhiza läuft als root und liest keine beliebigen Dateien. Eingefügte Zertifikate legt Rhiza dort selbst ab (nur root lesbar).` }),
    el("div", { class: "form-row" }, save, msg));
  for (const x of d.client_ids || []) addId(x);    // erst jetzt: checkIds braucht den Speichern-Knopf
  for (const x of d.skip_rewrites || []) addSkip(x);
  checkIds();
}

async function pageRewrites() {
  const d = await api("/rhiza/rewrites");
  const reload = () => pageRewrites();
  const msg = el("span", { class: "client-sub", "aria-live": "polite" });
  const who = (r) => el("div", { class: "rw-who" }, r.target_labels.map((t) =>
    el("span", { class: "grp-kind " + (t.kind === "client" ? "k-ip" : "k-net"), text: t.label })));
  const rows = d.rewrites.map((r) => {
    const sw = el("button", { type: "button", class: "switch", role: "switch", "aria-checked": String(r.enabled),
      "aria-label": `${r.name} aktiv`, disabled: !d.editable, onclick: async () => {
        try { await api(`/rhiza/rewrites/${r.id}`, { method: "PATCH", body: JSON.stringify({ enabled: !r.enabled }) }); await reload(); }
        catch (x) { if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); }
      } });
    return el("tr", { class: r.enabled ? "" : "off" },
      el("td", { class: "c" }, sw),
      el("td", { class: "mono l-name", text: r.name }),
      el("td", { class: "mono", text: r.answer_text }),
      el("td", {}, who(r)),
      el("td", { class: "client-sub", text: r.comment || "" }),
      el("td", {}, d.editable ? el("div", { class: "sched-act" },
        el("button", { type: "button", class: "btn btn-small", text: "Bearbeiten", "aria-label": `${r.name} bearbeiten`,
          onclick: () => openRewrite(r, d, reload).catch(fail) }),
        el("button", { type: "button", class: "btn btn-small", text: "Löschen", "aria-label": `${r.name} löschen`, onclick: async () => {
          if (!confirm(`Umschreibung ${r.name} (${r.target_labels.map((t) => t.label).join(", ")}) löschen?`)) return;
          try { await api(`/rhiza/rewrites/${r.id}`, { method: "DELETE" }); await reload(); }
          catch (x) { if (x.message !== "auth") msg.textContent = "Fehler: " + (x.message || x); }
        } })) : null));
  });
  const own = el("section", { class: "card" },
    el("div", { class: "chart-head" }, el("h2", {}, "Eigene Umschreibungen ", el("span", { class: "cat-count", text: `${d.rewrites.filter((r) => r.enabled).length} aktiv` })), msg),
    d.rewrites.length ? el("div", { class: "table-wrap" }, el("table", { class: "lists" },
      el("thead", {}, el("tr", {}, ["Aktiv", "Name", "Antwort", "Für wen", "Bemerkung", "Aktionen"].map((t) => el("th", { scope: "col", text: t })))),
      el("tbody", {}, rows))) : el("p", { class: "empty", text: "Noch keine eigenen Umschreibungen." }),
    d.editable ? el("div", { class: "form-row" }, el("button", { type: "button", class: "btn btn-primary", text: "Umschreibung hinzufügen",
      onclick: () => openRewrite(null, d, reload).catch(fail) })) : null);

  // Testen: was bekommt ein Gerät für einen Namen?
  const tName = el("input", { type: "text", placeholder: "nas.lan", "aria-label": "Name zum Testen", autocomplete: "off", spellcheck: "false" });
  const tClient = el("input", { type: "text", placeholder: "IP des Geräts (leer = ohne Gerät)", "aria-label": "Gerät (IP) zum Testen", list: "rw-clients", autocomplete: "off" });
  const dl = el("datalist", { id: "rw-clients" }, d.choices.clients.map((c) => el("option", { value: c.ip, label: `${c.label} (${c.group})` })));
  const tOut = el("div", { class: "check-out", "aria-live": "polite" });
  const test = async () => {
    tOut.replaceChildren();
    try {
      const r = await api(`/rhiza/rewrites/test?name=${encodeURIComponent(tName.value.trim())}&client=${encodeURIComponent(tClient.value.trim())}`);
      tOut.append(el("p", {}, el("strong", { class: "mono", text: r.name }), ` für ${r.client || "ohne Gerät"} (Gruppe ${r.group}): `,
        el("span", { class: "mono", text: r.answer }), el("small", { class: "client-sub", text: ` – ${r.source}${r.via ? `, gilt über ${r.via}` : ""}${r.pattern && r.pattern !== r.name ? ` (${r.pattern})` : ""}` })));
    } catch (x) { if (x.message !== "auth") tOut.append(el("p", { class: "err", text: String(x.message || x) })); }
  };
  for (const x of [tName, tClient]) x.addEventListener("keydown", (ev) => { if (ev.key === "Enter") test(); });
  const tester = el("section", { class: "card" }, el("h2", { text: "Testen" }),
    el("p", { class: "note", text: "Was bekommt ein Gerät für einen Namen? Zeigt die Regel, ohne aufzulösen." }),
    el("div", { class: "form-row" }, tName, tClient, dl, el("button", { type: "button", class: "btn", text: "Testen", onclick: test })), tOut);

  // Nur lesen: TOML [[local]] + Unbound-Overrides der OPNsense
  const iq = el("input", { type: "search", placeholder: "suchen", "aria-label": "Übernommene Einträge durchsuchen" });
  const irows = d.imported.map((x) => el("tr", { "data-q": `${x.name} ${x.value}`.toLowerCase() },
    el("td", { class: "mono", text: x.name }), el("td", { text: x.type }), el("td", { class: "mono", text: x.value }),
    el("td", { class: "client-sub", text: x.source + (x.except.length ? ` · außer ${x.except.join(", ")}` : "") + (x.only.length ? ` · nur ${x.only.join(", ")}` : "") })));
  iq.addEventListener("input", () => { const q = iq.value.trim().toLowerCase(); for (const r of irows) r.hidden = !!q && !r.dataset.q.includes(q); });
  const imported = el("section", { class: "card" },
    el("details", {}, el("summary", {}, el("strong", { text: "Aus OPNsense und Konfiguration" }),
      el("span", { class: "client-sub", text: ` · ${nf.format(d.imported.length)} Einträge, nur lesen` + (d.kea_names != null ? ` · dazu ${nf.format(d.kea_names)} DHCP-Namen aus Kea` : "") })),
      el("p", { class: "note", text: "Eigene Umschreibungen gehen vor. Mit „Normal auflösen“ lässt sich ein Eintrag für einzelne Geräte aufheben." }),
      d.imported.length > 10 ? el("div", { class: "form-row" }, iq) : null,
      d.imported.length ? el("div", { class: "table-wrap" }, el("table", { class: "lists" },
        el("thead", {}, el("tr", {}, ["Name", "Typ", "Wert", "Herkunft"].map((t) => el("th", { scope: "col", text: t })))),
        el("tbody", {}, irows))) : el("p", { class: "empty", text: "Keine." })));

  setMain(
    el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Lokale Umschreibungen" }),
      el("p", { text: "Eigene Antworten für Namen – für alle oder nur für Gruppen und Geräte. Vorrang: Gerät → Gruppe → alle Geräte; genauer Name vor *.Platzhalter. Gilt vor Filtern und Unbound-Overrides." }))),
    !d.editable ? el("div", { class: "chip chip-warn", text: "Bearbeiten ist aus – settings_db in der Konfiguration setzen." }) : null,
    own, tester, imported);
}

async function route() {
  clearInterval(timer);
  for (const dl of document.querySelectorAll("dialog")) { dl.close(); dl.remove(); }   // Seitenwechsel aus einem Dialog heraus
  if (VIEW) {                                      // nur Weltkarte: #/weltkarte?ansicht=live|dns|ziele
    if (location.hash.split("?")[0] !== "#/weltkarte") history.replaceState(null, "", location.pathname + location.search + "#/weltkarte");
    const v = new URLSearchParams(location.hash.split("?")[1] || "").get("ansicht");
    if (v && ["dns", "ziele", "live"].includes(v)) geo.mode = v;
    try { await pageGeo(); } catch (e) { fail(e); }
    return;
  }
  const page = (location.hash.replace(/^#\//, "") || "uebersicht").split("?")[0];
  for (const a of document.querySelectorAll(".nav-item")) {
    if (a.dataset.page === page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  helpUpdate(page);
  try {
    const auth = await apiFetch("/auth");
    if (EMBED && !auth.ok) { if (auth.status === 401) { opnsenseLogin(); return; } throw new Error("Rhiza antwortet nicht (läuft der Dienst?) – HTTP " + auth.status); }
    const a = await auth.json();
    if (!a.session.valid) { SID = null; sessionStorage.removeItem("rhiza-sid"); showLogin(); return; }
    const lo = document.getElementById("logout");
    if (lo) lo.hidden = a.session.validity === -1;
    navUpdate();
    if (page === "einstellungen") {
      await pageSettings();
    } else if (page === "update") {
      await pageUpdate();
    } else if (page === "auffaellig") {
      await pageAnomaly();
    } else if (page === "empfang") {
      await pageReceive();
    } else if (page === "umschreibungen") {
      await pageRewrites();
    } else if (page === "zeitfilter") {
      await pageCurfew();
    } else if (page === "aufloesung") {
      await pageResolve();
    } else if (page === "clients") {
      await pageClients();
    } else if (page === "weltkarte") {
      const v = new URLSearchParams(location.hash.split("?")[1] || "").get("ansicht");   // #/weltkarte?ansicht=live
      if (v && ["dns", "ziele", "live"].includes(v)) geo.mode = v;
      await pageGeo();
    } else if (page === "cache") {
      await pageCache();
    } else if (page === "domain") {
      await pageDomain();
    } else if (page === "dienste") {
      await pageServices();
    } else if (page === "filter") {
      const hp = new URLSearchParams(location.hash.split("?")[1] || "");   // aus dem Query-Log: ?pruefen=&client= / ?ziel=
      pageFilter.want = hp.toString() ? { pruefen: hp.get("pruefen"), client: hp.get("client"), ziel: hp.get("ziel") } : null;
      if (pageFilter.want) history.replaceState(null, "", "#/filter");
      await pageFilter();
    } else if (page === "abfragen") {
      ql.ui = null;
      const su = hashParam("suche"), fi = hashParam("filter");          // aus der Übersicht: #/abfragen?suche=…&filter=…
      if (su !== null) { ql.search = su; ql.pill = PILLS.some((p) => p[0] === fi) ? fi : "alle"; }
      await pageQueries();
      timer = setInterval(async () => {
        if (!ql.live || document.hidden) return;
        try { await refreshQueries(true); } catch (e) { /* nächster Versuch */ }
      }, 5000);
    } else {
      await pageOverview();
      timer = setInterval(() => {
        // nicht neu zeichnen, während jemand im Diagramm zeigt, die Tabelle offen hat oder klickt
        if (document.hidden || document.querySelector(".vl-plot:hover, .vl-bar:hover, .vl-plot:focus-visible, .vl-range input:focus, details[open], .seg:not(.vl-spans):not(.vl-btns) button:focus")) return;
        pageOverview().catch(() => {});
      }, 15000);
    }
  } catch (e) { fail(e); }
}

window.addEventListener("hashchange", route);
route();

/* Domain bei netcup (netcup.py, 17.11.2026). Zugang (nie zurück), je Domain
   Zone mit DNSSEC-Schalter + Live-Prüfung (DNSKEY bei den Nameservern, DS bei .de), Einträge bearbeiten, Sicherungen.
   Alles live bei netcup; vor jeder Änderung an den Einträgen sichert Rhiza den bisherigen Stand. */
const dom = { current: null };
async function pageDomain() {
  const a = await api("/rhiza/netcup");
  const ro = !a.editable;
  const msg = el("span", { class: "client-sub", "aria-live": "polite" });
  const inp = (props) => el("input", { type: "text", spellcheck: "false", autocomplete: "off", readonly: ro, ...props });
  const cust = inp({ value: a.customer, inputmode: "numeric", placeholder: "Kundennummer", "aria-label": "Kundennummer" });
  const key = inp({ type: "password", placeholder: a.apikey_set ? "gesetzt – leer lassen = bleibt" : "API-Key", "aria-label": "API-Key" });
  const pw = inp({ type: "password", placeholder: a.apipassword_set ? "gesetzt – leer lassen = bleibt" : "API-Passwort", "aria-label": "API-Passwort" });
  const doms = inp({ value: a.domains.join(", "), placeholder: "beispiel.de", "aria-label": "Domains" });
  const access = el("section", { class: "card" }, el("h2", { text: "Zugang (netcup-DNS-API)" }),
    el("p", { class: "note", text: "Im netcup-CCP unter „Stammdaten → API“ einen API-Key anlegen und ein API-Passwort setzen. Rhiza meldet sich beim Speichern einmal an – klappt das nicht, wird nichts gespeichert. Key und Passwort zeigt Rhiza nie wieder an." }),
    el("div", { class: "up-grid" },
      el("label", {}, el("span", { text: "Kundennummer" }), cust),
      el("label", {}, el("span", { text: "API-Key" }), key),
      el("label", {}, el("span", { text: "API-Passwort" }), pw),
      el("label", {}, el("span", { text: "Domains (mehrere mit Komma)" }), doms)),
    el("div", { class: "form-row" }, el("button", { type: "button", class: "btn btn-primary", text: "Speichern", disabled: ro, onclick: async () => {
      msg.textContent = "melde an …";
      try {
        await api("/rhiza/netcup", { method: "PUT", body: JSON.stringify({ customer: cust.value.trim(), apikey: key.value, apipassword: pw.value, domains: doms.value }) });
        await pageDomain();
      } catch (e) { if (e.message !== "auth") msg.textContent = "Fehler: " + (e.message || e); }
    } }), msg));
  const head = el("header", { class: "page-head" }, el("div", {}, el("h1", { text: "Domain" }),
    el("p", { text: "DNS-Einträge und DNSSEC der eigenen Domain bei netcup – direkt aus Rhiza. Änderungen gehen sofort an netcup." })));
  if (!a.ready || !a.domains.length) { setMain(head, access); return; }
  if (!a.domains.includes(dom.current)) dom.current = a.domains[0];
  const pick = a.domains.length > 1 ? el("div", { class: "seg", role: "group", "aria-label": "Domain" }, a.domains.map((d) =>
    el("button", { type: "button", "aria-pressed": String(d === dom.current), text: d, onclick: () => { dom.current = d; pageDomain().catch(fail); } }))) : null;
  const body = el("div", {}, el("p", { class: "muted", text: `Lade ${dom.current} von netcup …` }));
  setMain(head, pick, body, access);
  try { body.replaceChildren(...(await domainCards(dom.current, ro))); }
  catch (e) { if (e.message !== "auth") body.replaceChildren(el("div", { class: "chip chip-bad", text: "netcup: " + (e.message || e) })); }
}

async function domainCards(d, ro) {
  const z = await api("/rhiza/netcup/zone?domain=" + encodeURIComponent(d));
  const reload = () => pageDomain().catch(fail);
  const err = (m, e) => { if (e.message !== "auth") m.textContent = "Fehler: " + (e.message || e); };
  // ---------- Zone + DNSSEC
  const zmsg = el("span", { class: "client-sub", "aria-live": "polite" });
  const num = (k, label) => { const i = el("input", { type: "number", value: z.zone[k], min: 60, readonly: ro, "aria-label": label }); return [k, label, i]; };
  const fields = [num("ttl", "TTL (s)"), num("refresh", "Refresh (s)"), num("retry", "Retry (s)"), num("expire", "Expire (s)")];
  const sec = el("input", { type: "checkbox", checked: z.zone.dnssecstatus, disabled: ro, "aria-label": "DNSSEC" });
  const live = el("div", { class: "up-check" }, el("p", { class: "client-sub", text: "Prüfe DNSSEC live …" }));
  const check = async () => {
    live.replaceChildren(el("p", { class: "client-sub", text: "Prüfe DNSSEC live …" }));
    try {
      const s = await api("/rhiza/netcup/dnssec?domain=" + encodeURIComponent(d));
      const cls = { aktiv: "chip-ok", halb: "chip-warn", fehler: "chip-bad", aus: "chip-warn" }[s.state] || "chip-warn";
      live.replaceChildren(el("div", { class: "chip " + cls, text: "DNSSEC: " + s.text }),
        el("ul", { class: "client-sub" }, s.ns.map((n) => el("li", { class: "mono", text: n.error ? `${n.name} (${n.ip}): ${n.error}`
          : `${n.name} (${n.ip}): Serial ${n.serial ?? "–"} · DNSKEY ${n.dnskey.length ? n.dnskey.map((k) => `${k.key_tag}${k.ksk ? " KSK" : ""} ${k.algorithm}`).join(", ") : "keiner"} · RRSIG ${n.rrsig ? "ja" : "nein"}` })),
          el("li", { class: "mono", text: s.ds.length ? `DS bei ${s.parent} (${s.ds_from}): ${s.ds.map((x) => `${x.key_tag} ${x.algorithm}`).join(", ")}`
            : `DS bei ${s.parent}: keiner${s.ds_error ? " (" + s.ds_error + ")" : ""}` })),
        el("p", { class: "client-sub", text: "Direkt bei den Nameservern gefragt, ohne Cache. netcup signiert nach dem Einschalten im Hintergrund; den DS bei der Elternzone trägt netcup danach ein – zusammen kann das Stunden dauern." }));
    } catch (e) { if (e.message !== "auth") live.replaceChildren(el("div", { class: "chip chip-bad", text: "DNSSEC-Prüfung: " + (e.message || e) })); }
  };
  const zone = el("section", { class: "card" }, el("h2", { text: `Zone ${d}` }),
    el("p", { class: "client-sub mono", text: `Serial ${z.zone.serial}` }),
    el("label", { class: "cat-item" }, sec, el("span", { text: "DNSSEC – netcup signiert die Zone und meldet den Schlüssel an die Elternzone (.de)" })),
    live,
    el("div", { class: "up-grid" }, fields.map(([, label, i]) => el("label", {}, el("span", { text: label }), i))),
    el("div", { class: "form-row" },
      el("button", { type: "button", class: "btn btn-primary", text: "Zone speichern", disabled: ro, onclick: async () => {
        const b = { domain: d, dnssecstatus: sec.checked };
        for (const [k, , i] of fields) b[k] = Number(i.value);
        if (sec.checked !== z.zone.dnssecstatus && !confirm(`DNSSEC für ${d} ${sec.checked ? "einschalten" : "AUSSCHALTEN"}?` +
          (sec.checked ? "" : "\n\nVorher muss netcup den DS bei der Elternzone entfernen, sonst scheitern validierende Resolver."))) return;
        zmsg.textContent = "speichere …";
        try { await api("/rhiza/netcup/zone", { method: "PUT", body: JSON.stringify(b) }); await reload(); } catch (e) { err(zmsg, e); }
      } }),
      el("button", { type: "button", class: "btn", text: "DNSSEC neu prüfen", onclick: () => check() }), zmsg));
  check();
  // ---------- Einträge
  const rmsg = el("span", { class: "client-sub", "aria-live": "polite" });
  const tbody = el("tbody", {});
  const rows = [];
  const typeSel = (v) => el("select", { disabled: ro, "aria-label": "Typ" }, z.types.map((t) => el("option", { value: t, text: t, selected: t === v })));
  const addRow = (r) => {
    const host = el("input", { type: "text", value: r.hostname, readonly: ro, spellcheck: "false", "aria-label": "Host", class: "mono" });
    const typ = typeSel(r.type || "A");
    const prio = el("input", { type: "text", value: r.priority, readonly: ro, inputmode: "numeric", "aria-label": "Priorität", class: "mono dom-prio" });
    const dest = el("input", { type: "text", value: r.destination, readonly: ro, spellcheck: "false", "aria-label": "Ziel", class: "mono" });
    const del = el("input", { type: "checkbox", disabled: ro || !r.id, "aria-label": "löschen" });
    const tr = el("tr", {}, el("td", {}, host), el("td", {}, typ), el("td", {}, prio), el("td", {}, dest), el("td", { class: "c" }, del));
    const row = { r, host, typ, prio, dest, del, tr };
    const mark = () => {
      const pr = ["MX", "SRV"].includes(typ.value);
      prio.disabled = !pr; if (!pr) prio.value = "";
      tr.className = del.checked ? "dom-del" : (state(row) ? "dom-chg" : "");
    };
    for (const x of [host, typ, prio, dest, del]) x.addEventListener("input", mark);
    mark(); rows.push(row); tbody.append(tr);
    return row;
  };
  const cur = (row) => ({ id: row.r.id || undefined, hostname: row.host.value.trim(), type: row.typ.value, priority: row.prio.value.trim(), destination: row.dest.value.trim() });
  const state = (row) => {
    if (row.del.checked) return "del";
    const c = cur(row);
    if (!row.r.id) return c.hostname || c.destination ? "new" : null;
    return (c.hostname !== row.r.hostname || c.type !== row.r.type || c.priority !== row.r.priority || c.destination !== row.r.destination) ? "chg" : null;
  };
  for (const r of z.records) addRow(r);
  const records = el("section", { class: "card" }, el("h2", { text: `Einträge (${z.records.length})` }),
    el("p", { class: "note", text: "Host: @ = die Domain selbst, * = alle anderen Namen, sonst ohne Domain (www, _dmarc). Geänderte Zeilen sind markiert; gespeichert wird erst mit dem Knopf – vorher sichert Rhiza den bisherigen Stand." }),
    el("div", { class: "table-wrap" }, el("table", { class: "lists dom-table" },
      el("thead", {}, el("tr", {}, ["Host", "Typ", "Prio", "Ziel", "löschen"].map((t) => el("th", { scope: "col", text: t })))), tbody)),
    el("div", { class: "form-row" },
      el("button", { type: "button", class: "btn", text: "+ Eintrag", disabled: ro, onclick: () => addRow({ id: "", hostname: "", type: "A", priority: "", destination: "" }).host.focus() }),
      el("button", { type: "button", class: "btn btn-primary", text: "Änderungen speichern", disabled: ro, onclick: async () => {
        const ch = rows.map((row) => [state(row), row]).filter(([s]) => s);
        if (!ch.length) { rmsg.textContent = "keine Änderungen"; return; }
        const line = ([s, row]) => { const c = cur(row); return `${{ new: "neu", chg: "ändern", del: "löschen" }[s]}: ${c.hostname} ${c.type}${c.priority ? " " + c.priority : ""} ${c.destination}`; };
        if (!confirm(`Diese ${ch.length} Änderung(en) an ${d} jetzt zu netcup schicken?\n\n${ch.map(line).join("\n")}`)) return;
        rmsg.textContent = "speichere …";
        try {
          await api("/rhiza/netcup/records", { method: "POST", body: JSON.stringify({ domain: d,
            records: ch.map(([s, row]) => s === "del" ? { ...row.r, delete: true } : cur(row)) }) });
          await reload();
        } catch (e) { err(rmsg, e); }
      } }), rmsg));
  // ---------- Sicherungen
  const b = await api("/rhiza/netcup/backups?domain=" + encodeURIComponent(d));
  const bmsg = el("span", { class: "client-sub", "aria-live": "polite" });
  const backups = el("section", { class: "card" }, el("h2", { text: "Sicherungen" }),
    el("p", { class: "note", text: "Vor jeder Änderung an den Einträgen legt Rhiza den bisherigen Stand ab (je Domain die letzten 10). „Zurückholen“ stellt genau diesen Stand wieder her – und sichert vorher wieder." }),
    b.backups.length ? el("div", { class: "table-wrap" }, el("table", { class: "lists" },
      el("thead", {}, el("tr", {}, ["Zeit", "Anlass", "Einträge", ""].map((t) => el("th", { scope: "col", text: t })))),
      el("tbody", {}, b.backups.map((x, i) => el("tr", {},
        el("td", { class: "mono", text: new Date(x.time * 1000).toLocaleString(LOC) }), el("td", { text: x.why }),
        el("td", { class: "num", text: String(x.count) }),
        el("td", {}, el("button", { type: "button", class: "btn btn-small", text: "Zurückholen", disabled: ro, onclick: async () => {
          if (!confirm(`Einträge von ${d} auf den Stand vom ${new Date(x.time * 1000).toLocaleString(LOC)} zurücksetzen?`)) return;
          bmsg.textContent = "stelle wieder her …";
          try { const r = await api("/rhiza/netcup/restore", { method: "POST", body: JSON.stringify({ domain: d, index: i }) });
            if (r.unchanged) bmsg.textContent = "schon gleich – nichts zu tun"; else await reload(); } catch (e) { err(bmsg, e); }
        } }))))))) : el("p", { class: "empty", text: "Noch keine – die erste entsteht bei der ersten Änderung." }), bmsg);
  return [zone, records, backups];
}
