/* Rhiza – Sprache der Oberfläche (Deutsch | Englisch).
   Die Oberfläche ist deutsch geschrieben. Bei Englisch übersetzt dieser Teil jeden Text, der ins Dokument kommt
   (Textknoten + placeholder/title/aria-label/alt, confirm/alert), über das Wörterbuch RHIZA_EN aus en.js:
   1. genau, 2. Muster mit {} (Zahlen, Namen, Meldungen des Servers), 3. bekannte Satzteile im Text.
   Eingaben und Code (textarea, input, pre, code, [data-notr]) bleiben, wie sie sind. Ausgegeben wird nur per
   Textknoten/Attribut – nie als HTML.
   Wahl: localStorage „rhiza-lang“ (Einstellungen bzw. Knopf im Menü), sonst Sprache von OPNsense (eingebettet)
   bzw. des Browsers. Neue Texte in app.js/api.py brauchen einen Eintrag in en.js (Test test_ui_englisch). */
"use strict";

const LANG = (() => {
  try { const v = localStorage.getItem("rhiza-lang"); if (v === "de" || v === "en") return v; } catch (e) { /* gesperrt */ }
  let l = "";
  try { if (document.documentElement.dataset.embed) l = window.parent.document.documentElement.lang || ""; } catch (e) { /* anderer Ursprung */ }
  l = l || navigator.language || "de";
  return /^de/i.test(l) ? "de" : "en";
})();
const LOC = LANG === "en" ? "en-GB" : "de-DE";

function setLang(l) {
  try { localStorage.setItem("rhiza-lang", l); } catch (e) { /* gesperrt */ }
  location.reload();
}

const T = (() => {
  const D = LANG === "en" ? (window.RHIZA_EN || {}) : null;
  if (!D) return (s) => s;
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const exact = new Map();
  const pats = [];
  const frags = [];
  // „ · aufgebaut {} in {} ms“ steht im Code als Anhang – im Text kommt es auch als eigenes Stück (nach „ · “) vor
  const SEP = /^[·–,;]\s*|\s*[·–,;]$/g;
  const entries = [];
  for (const [k, v] of Object.entries(D)) {
    if (typeof v !== "string" || !v.trim()) continue;
    entries.push([k.trim(), v.trim()]);
    const k2 = k.trim().replace(SEP, ""), v2 = v.trim().replace(SEP, "");
    if (k2 && k2 !== k.trim() && !(k2 in D)) entries.push([k2, v2]);
  }
  for (const [key, v] of entries) {
    if (key.includes("{}")) {
      const parts = key.split("{}");
      pats.push({ re: new RegExp("^" + parts.map(esc).join("(.*?)") + "$", "sd"), v,
        need: parts.reduce((a, b) => (b.length > a.length ? b : a), ""), lit: parts.join("").length,
        // Lücke direkt hinter einem Buchstaben = Mehrzahl-Endung („Gerät{}“) – passt nur auf e/en/n/er/s oder nichts
        head: parts[0].length >= 12 ? parts[0] : "",
        plural: parts.slice(0, -1).map((x, i) => (/\p{L}$/u.test(x) ? i : -1)).filter((i) => i >= 0) });
    } else {
      if (!exact.has(key)) exact.set(key, v);
      if (key.length >= 4 || /[^\x00-\x7F]/.test(key)) frags.push(key);
    }
  }
  // Wortgrenzen nur dort, wo der Satzteil mit einem Buchstaben/einer Ziffer beginnt bzw. endet („nur dieses Gerät (“)
  const W = /[\p{L}\p{N}]/u;
  const bound = (k) => (W.test(k[0]) ? "(?<![\\p{L}\\p{N}])" : "") + esc(k) + (W.test(k[k.length - 1]) ? "(?![\\p{L}\\p{N}])" : "");
  const fragRe = frags.length
    ? new RegExp(frags.sort((a, b) => b.length - a.length).map(bound).join("|"), "gu") : null;
  const spans = frags.filter((k) => k.includes(" · "));
  const spanRe = spans.length ? new RegExp(spans.map(bound).join("|"), "gu") : null;
  const cache = new Map();

  /* Ganzer Text: genau, sonst das Muster, dessen feste Teile am meisten abdecken. Ein Muster, das nur wenig
     abdeckt und dessen Lücken selbst bekannte Wörter enthalten, hat einen halben Satz geschluckt – dann nicht. */
  function whole(s) {
    if (exact.has(s)) return exact.get(s);
    let best = null;
    for (const p of pats) {
      if (p.need && !s.includes(p.need)) continue;
      const m = p.re.exec(s);
      if (!m || p.plural.some((i) => !/^(e|en|n|er|s)?$/.test(m[i + 1]))) continue;
      const cov = p.lit / s.length;
      if (!best || cov > best.cov) best = { p, m, cov };
    }
    if (!best) return null;
    const caps = best.m.slice(1), p = best.p;
    // ein bekannter Satzteil deckt mehr ab als die festen Teile des Musters („nur {}“ gegen „nur dieses Gerät (“)
    // – nur, wenn er in die festen Teile hineinreicht; liegt er ganz in einer Lücke, wird die Lücke selbst übersetzt
    if (fragRe && best.cov < 1) {
      const gaps = best.m.indices.slice(1).filter(Boolean);
      const inGap = (a, b) => gaps.some(([x, y]) => a >= x && b <= y);
      for (const f of s.matchAll(fragRe)) {
        if (f[0].length > p.lit && !inGap(f.index, f.index + f[0].length)) return null;
      }
    }
    let i = 0;
    // `${n} Gerät${n === 1 ? "" : "e"}`: deutsche Mehrzahl-Endung direkt am Wort → englisch „s“
    return p.v.replace(/\{\}/g, (_, at, v) => {
      const x = caps[i++];
      if (x === undefined) return "";
      if (/^(e|en|n|er|s)$/.test(x) && /\p{L}$/u.test(v.slice(0, at))) return "s";
      return tr(x);
    });
  }

  function core(s) {
    const w = whole(s);
    if (w !== null) return w;
    if (s.includes("\n")) return s.split("\n").map((x) => tr(x)).join("\n");
    let t = s;
    // Satzteile über „ · “ hinweg zuerst („Letzte 24 Stunden · Stand “ + Uhrzeit), dann Stück für Stück
    if (spanRe && s.includes(" · ")) t = t.replace(spanRe, (x) => exact.get(x) || x);
    if (t.includes(" · ")) {
      t = t.split(" · ").map((x) => { const k = x.trim(); const y = k ? whole(k) : null; return y === null ? x : x.replace(k, y); }).join(" · ");
    }
    // angehängter Satz mit Zahl/Namen („… Vom Hauptprozess für Helfer beantwortet: 12.“): Muster ab seinem Anfang
    if (/\s/.test(t)) for (const p of pats) {
      if (!p.head) continue;
      const i = t.lastIndexOf(p.head);
      if (i <= 0) continue;
      const r = whole(t.slice(i));
      if (r !== null) { t = t.slice(0, i) + r; break; }
    }
    // Satzteile nur in Texten mit Leerzeichen oder Umlaut – DNS-Namen und IPs bleiben unberührt
    if (fragRe && /[\s\u00C0-\u024F]/.test(t)) t = t.replace(fragRe, (x) => exact.get(x) || x);
    return t;
  }

  function tr(s) {
    if (typeof s !== "string" || !s.trim()) return s;
    let r = cache.get(s);
    if (r !== undefined) return r;
    const lead = s.match(/^\s*/)[0], trail = s.slice(lead.length).match(/\s*$/)[0];
    r = lead + core(s.slice(lead.length, s.length - trail.length)) + trail;
    if (cache.size > 20000) cache.clear();
    cache.set(s, r);
    return r;
  }
  return tr;
})();

if (LANG === "en") {
  document.documentElement.lang = "en";
  const ATTRS = ["placeholder", "title", "aria-label", "alt"];
  const KEEP = "textarea, input, pre, code, script, style, [data-notr], [contenteditable]";
  const done = new Set();          // schon übersetzte Ausgaben – nicht noch einmal anfassen
  const mark = (t) => { if (done.size > 20000) done.clear(); done.add(t); };
  const text = (n) => {
    const p = n.parentElement;
    if (!p || p.closest(KEEP)) return;
    const s = n.data;
    if (done.has(s) || !s.trim()) return;
    const t = T(s);
    if (t !== s) { mark(t); n.data = t; }
  };
  const attrs = (e) => {
    if (e.closest("[data-notr]")) return;
    for (const a of ATTRS) {
      const s = e.getAttribute(a);
      if (!s || done.has(s)) continue;
      const t = T(s);
      if (t !== s) { mark(t); e.setAttribute(a, t); }
    }
    if (e.tagName === "INPUT" && (e.type === "button" || e.type === "submit") && e.value) {
      const t = T(e.value);
      if (t !== e.value) e.value = t;
    }
  };
  const walk = (root) => {
    if (root.nodeType === 3) { text(root); return; }
    if (root.nodeType !== 1 && root.nodeType !== 11) return;
    if (root.nodeType === 1) { if (root.closest(KEEP) && root.tagName !== "INPUT") return; attrs(root); }
    const w = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    for (let n = w.nextNode(); n; n = w.nextNode()) { if (n.nodeType === 3) text(n); else attrs(n); }
  };
  const start = () => {
    document.title = T(document.title);
    walk(document.body);
    new MutationObserver((ms) => {
      for (const m of ms) {
        if (m.type === "childList") m.addedNodes.forEach(walk);
        else if (m.type === "characterData") text(m.target);
        else if (m.type === "attributes") attrs(m.target);
      }
    }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  };
  if (document.body) start(); else document.addEventListener("DOMContentLoaded", start);
  const c = window.confirm.bind(window), a = window.alert.bind(window);
  window.confirm = (m) => c(T(String(m)));
  window.alert = (m) => a(T(String(m)));
}

// Knopf im Menü (eigene Oberfläche) – eingebettet stellt man es unter Einstellungen um
document.addEventListener("DOMContentLoaded", () => {
  const lo = document.getElementById("logout");
  if (!lo) return;
  const b = document.createElement("button");
  b.type = "button";
  b.className = "nav-lang";
  b.dataset.notr = "";
  b.textContent = LANG === "en" ? "Deutsch" : "English";
  b.title = LANG === "en" ? "Oberfläche auf Deutsch" : "Switch the interface to English";
  b.addEventListener("click", () => setLang(LANG === "en" ? "de" : "en"));
  lo.before(b);
});
