#!/usr/bin/env python3
"""Anleitung als PDF: docs/anleitung.md + einstellungen.md + Anhänge (Apple-Profil, Echter Absender) + Neuerungen -> rhiza/ui/anleitung.pdf.

Das PDF liegt bei der Oberfläche: „? Hilfe“ öffnet es an der Stelle der Seite (anleitung.pdf#seite-filter …).
Sprungmarke = Überschrift mit {#id} (sonst ASCII-Kurzform des Textes); Chrome legt Sprungmarken nur für
Überschriften an, auf die etwas verweist – darum stehen alle #- und ##-Überschriften im Inhaltsverzeichnis.

    python3 contrib/tools/anleitung_pdf.py            # PDF bauen (Chrome/Chromium im Hintergrund)
    python3 contrib/tools/anleitung_pdf.py --html     # nur HTML (docs/rhiza-anleitung.html, nicht im Git)

Nur Standardbibliothek. Kleiner Markdown-Leser für das, was die Dokumente benutzen: Überschriften, Absätze,
Listen (auch verschachtelt, mit Code darin), Tabellen, Code-Blöcke, Zitate, `code`, **fett**, [Links](…),
Bilder ![Text](bilder/x.jpg) (Pfad relativ zu docs/).
Version und Datum kommen aus git (0.1.<Commits>, wie contrib/pack.sh). Nach neuen Funktionen: anleitung.md und
neuerungen.md nachziehen, dann dieses Skript laufen lassen und das PDF mit einchecken.
"""
from __future__ import annotations

import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = os.path.join(ROOT, "docs")
PARTS = [  # (Datei, Überschrift ersetzen durch – None = erste Überschrift weglassen (Deckblatt))
    ("anleitung.md", None),
    ("einstellungen.md", "Teil 7 – Alle Einstellungen im Detail"),
    ("apple-profil.md", "Anhang – iPhone, iPad, Mac: immer über Rhiza (Apple-Profil)"),
    ("echter-absender.md", "Anhang – Echter Absender: Erweiterung für den Server im Internet"),
    ("neuerungen.md", "Neuerungen"),
]
OUT_PDF = os.path.join(ROOT, "rhiza", "ui", "anleitung.pdf")
OUT_HTML = os.path.join(DOCS, "rhiza-anleitung.html")
CHROMES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "google-chrome", "chromium", "chromium-browser",
]


# ------------------------------------------------------------------ Markdown -> HTML
def slug(text: str, used: set) -> str:
    s = text.lower()
    for a, b in (("ä", "ae"), ("ö", "oe"), ("ü", "ue"), ("ß", "ss")):
        s = s.replace(a, b)
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-") or "abschnitt"
    base, n = s, 2
    while s in used:
        s, n = f"{base}-{n}", n + 1
    used.add(s)
    return s


def inline(text: str) -> str:
    keep: list[str] = []

    def stash(h: str) -> str:
        keep.append(h)
        return f"\x00{len(keep) - 1}\x00"

    text = re.sub(r"`([^`]+)`", lambda m: stash("<code>" + html.escape(m.group(1).replace("\\|", "|")) + "</code>"), text)
    text = html.escape(text, quote=False)
    text = text.replace("\\|", "|")
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", lambda m: stash(
        f'<img src="file://{html.escape(os.path.join(DOCS, m.group(2)))}" alt="{html.escape(m.group(1))}">'), text)
    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)",
                  lambda m: f'<a href="{html.escape(m.group(2))}">{m.group(1)}</a>', text)
    text = re.sub(r"&lt;(https?://[^\s&]+)&gt;", r'<a href="\1">\1</a>', text)      # <https://…> wie auf GitHub
    return re.sub(r"\x00(\d+)\x00", lambda m: keep[int(m.group(1))], text)


def split_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    cells, cur, i = [], "", 0
    while i < len(line):
        if line[i] == "\\" and i + 1 < len(line) and line[i + 1] == "|":
            cur += "\\|"
            i += 2
            continue
        if line[i] == "`":                       # Code-Spanne: | darin nicht trennen
            j = line.find("`", i + 1)
            if j > i:
                cur += line[i:j + 1]
                i = j + 1
                continue
        if line[i] == "|":
            cells.append(cur.strip())
            cur = ""
        else:
            cur += line[i]
        i += 1
    cells.append(cur.strip())
    return cells


LIST_RE = re.compile(r"^(\s*)([-*]|\d+\.)\s+(.*)$")


# Teil 7 (einstellungen.md): „## Einstellungen: <Menüpunkt>“ -> Seite der Oberfläche (Schlüssel wie HELP in app.js)
PAGE_OF = {"Übersicht": "uebersicht", "Query-Log": "abfragen", "Empfang": "empfang", "Umschreibungen": "umschreibungen", "Zeitfilter": "zeitfilter", "Filter": "filter",
           "Gesperrte Dienste": "dienste", "Auflösung": "aufloesung", "Weltkarte": "weltkarte",
           "Clients & Gruppen": "clients", "Cache": "cache", "Auffällig": "auffaellig", "Domain (netcup)": "domain",
           "Menüpunkt Einstellungen": "einstellungen", "Update": "update"}
OUT_HELP = os.path.join(ROOT, "rhiza", "ui", "hilfe.json")
# Füllwörter, die beim Zuordnen Feld <-> Oberfläche nicht zählen (app.js helpWords, Umlaute ausgeschrieben)
STOP = ("der die das den dem des und oder von vom mit fuer ein eine einer eines zum zur auf nur wie bei nach vor "
        "ist sind wird").split()
# Knöpfe ohne eigenes Feld (Rechtsklick darauf -> Karte statt Feld)
GENERIC = "speichern anwenden abbrechen schliessen loeschen entfernen hinzufuegen pruefen jetzt".split()


def plain(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[`*]|\\", "", text)).strip()


class Doc:
    def __init__(self) -> None:
        self.ids: set = set()
        self.toc: list[tuple[int, str, str]] = []
        # Rechtsklick „Hilfe zu …“: je Seite Abschnitt, Karten (###) und Felder (Tabellenzeilen) mit Sprungmarke
        self.help: dict = {}
        self.page: str | None = None
        self.card = -1
        self.index: list[tuple[str, str, str]] = []        # (Feld, Sprungmarke, wo) fürs Stichwortverzeichnis

    def heading(self, level: int, text: str) -> str:
        m = re.search(r"\s*\{#([a-z0-9-]+)\}\s*$", text)
        if m:                                           # feste Sprungmarke (Hilfe-Knopf der Oberfläche)
            text = text[:m.start()]
            if m.group(1) in self.ids:
                raise SystemExit(f"Sprungmarke doppelt: {m.group(1)}")
            hid = m.group(1)
            self.ids.add(hid)
        else:
            t = plain(text)
            pg = PAGE_OF.get(t.split(": ", 1)[1]) if level == 2 and t.startswith("Einstellungen: ") else None
            if level == 2:
                self.page = pg
            if pg:                                      # feste Sprungmarke je Menüpunkt in Teil 7
                hid = slug("einst-" + pg, self.ids)
                self.help[pg] = {"sec": hid, "cards": [], "fields": []}
                self.card = -1
            else:
                hid = slug(t, self.ids)
        if level == 1:
            self.page = None
        if level == 3 and self.page:
            self.help[self.page]["cards"].append([plain(text), hid])
            self.card = len(self.help[self.page]["cards"]) - 1
            self.index.append((plain(text), hid, self.where()))
        if level <= 2:
            self.toc.append((level, re.sub(r"[`*]|\\", "", text), hid))
        return f'<h{level} id="{hid}">{inline(text)}</h{level}>'

    def where(self) -> str:
        names = {v: k for k, v in PAGE_OF.items()}
        return names[self.page].replace("Menüpunkt ", "")

    def row(self, r: list[str]) -> str:
        """Tabellenzeile; in Teil 7 mit Sprungmarke je Feld (f-<seite>-<feld>)."""
        tds = "".join(f"<td>{inline(c)}</td>" for c in r)
        if not self.page or not r or not plain(r[0]):
            return f"<tr>{tds}</tr>"
        label = plain(r[0])
        rid = slug(f"f-{self.page}-{label}", self.ids)
        self.help[self.page]["fields"].append([label, rid, self.card])
        self.index.append((label, rid, self.where()))
        return f'<tr id="{rid}">{tds}</tr>'

    def render(self, lines: list[str]) -> str:
        out: list[str] = []
        i, n = 0, len(lines)
        while i < n:
            line = lines[i]
            s = line.strip()
            if not s:
                i += 1
                continue
            if s.startswith("```"):
                j = i + 1
                while j < n and not lines[j].strip().startswith("```"):
                    j += 1
                ind = len(line) - len(line.lstrip())
                body = "\n".join(l[ind:] if l[:ind].strip() == "" else l for l in lines[i + 1:j])
                out.append(f"<pre><code>{html.escape(body)}</code></pre>")
                i = j + 1
                continue
            m = re.match(r"^(#{1,4})\s+(.*)$", s)
            if m:
                out.append(self.heading(len(m.group(1)), m.group(2).strip()))
                i += 1
                continue
            if re.match(r"^-{3,}$", s):
                out.append("<hr>")
                i += 1
                continue
            if s.startswith(">"):
                j = i
                inner = []
                while j < n and lines[j].strip().startswith(">"):
                    inner.append(re.sub(r"^\s*>\s?", "", lines[j]))
                    j += 1
                out.append(f'<blockquote>{self.render(inner)}</blockquote>')
                i = j
                continue
            if s.startswith("|") and i + 1 < n and re.match(r"^\|?\s*:?-{2,}", lines[i + 1].strip()):
                head = split_row(s)
                j = i + 2
                rows = []
                while j < n and lines[j].strip().startswith("|"):
                    rows.append(split_row(lines[j]))
                    j += 1
                th = "".join(f"<th>{inline(c)}</th>" for c in head)
                trs = "".join(self.row(r) for r in rows)
                cls = ' class="kv"' if not any(h.strip() for h in head) else ""
                thead = f"<thead><tr>{th}</tr></thead>" if not cls else ""
                out.append(f"<table{cls}>{thead}<tbody>{trs}</tbody></table>")
                i = j
                continue
            lm = LIST_RE.match(line)
            if lm:
                i = self.render_list(lines, i, out)
                continue
            j = i
            para = []
            while j < n and lines[j].strip() and not re.match(r"^(#{1,4}\s|```|>|\||-{3,}$)", lines[j].strip()) \
                    and not LIST_RE.match(lines[j]):
                para.append(lines[j].strip())
                j += 1
            out.append(f"<p>{inline(' '.join(para))}</p>")
            i = j
        return "\n".join(out)

    def render_list(self, lines: list[str], i: int, out: list[str]) -> int:
        first = LIST_RE.match(lines[i])
        base = len(first.group(1))
        ordered = first.group(2)[0].isdigit()
        items: list[list[str]] = []
        n = len(lines)
        while i < n:
            m = LIST_RE.match(lines[i])
            if m and len(m.group(1)) == base:
                if m.group(2)[0].isdigit() != ordered:
                    break
                ind = len(lines[i]) - len(m.group(3))        # Einzug des Inhalts
                items.append([m.group(3)])
                i += 1
                while i < n:
                    l = lines[i]
                    if not l.strip():
                        k = i + 1
                        while k < n and not lines[k].strip():
                            k += 1
                        if k < n and len(lines[k]) - len(lines[k].lstrip()) > base:
                            items[-1].extend([""] * (k - i))
                            i = k
                            continue
                        break
                    lead = len(l) - len(l.lstrip())
                    if lead <= base and (LIST_RE.match(l) or lead < base or l.strip().startswith(("#", "|", "```", ">"))):
                        break
                    items[-1].append(l[ind:] if l[:ind].strip() == "" else l.strip())
                    i += 1
                continue
            break
        tag = "ol" if ordered else "ul"
        li = []
        for it in items:
            body = self.render(it)
            if body.startswith("<p>") and body.count("<p>") == 1 and body.endswith("</p>"):
                body = body[3:-4]
            li.append(f"<li>{body}</li>")
        out.append(f"<{tag}>{''.join(li)}</{tag}>")
        return i


# ------------------------------------------------------------------ Seite
CSS = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm;
  @bottom-left { content: "Rhiza – Anleitung · Version __V__"; font: 8pt Helvetica, Arial, sans-serif; color: #777; }
  @bottom-right { content: "Seite " counter(page) " von " counter(pages); font: 8pt Helvetica, Arial, sans-serif; color: #777; } }
@page :first { @bottom-left { content: none; } @bottom-right { content: none; } }
html { font: 10pt/1.45 "IBM Plex Sans", "Helvetica Neue", Helvetica, Arial, sans-serif; color: #1d2128; }
body { margin: 0; }
h1, h2, h3, h4 { color: #0E1014; line-height: 1.2; break-after: avoid; }
h1 { font-size: 20pt; border-bottom: 3px solid #44C2A8; padding-bottom: 4pt; margin: 0 0 10pt; break-before: page; }
h2 { font-size: 14pt; margin: 18pt 0 6pt; color: #1f6f60; }
h3 { font-size: 11.5pt; margin: 14pt 0 4pt; }
h4 { font-size: 10.5pt; margin: 10pt 0 4pt; }
p { margin: 0 0 7pt; }
a { color: #1f6f60; text-decoration: none; }
code { font: 8.6pt "IBM Plex Mono", Menlo, Consolas, monospace; background: #eef3f2; padding: 0 2px; border-radius: 2px; }
pre { background: #f3f5f6; border-left: 3px solid #44C2A8; padding: 6pt 8pt; margin: 4pt 0 9pt; white-space: pre-wrap; overflow-wrap: anywhere;
  word-break: break-word; break-inside: avoid; }
pre code { background: none; padding: 0; font-size: 8.3pt; line-height: 1.35; }
table { border-collapse: collapse; width: 100%; margin: 4pt 0 10pt; font-size: 9pt; }
thead { display: table-header-group; }
tr { break-inside: avoid; }
th { text-align: left; background: #e3efec; color: #0E1014; }
th, td { border: 1px solid #cfd8d6; padding: 3pt 5pt; vertical-align: top; }
table.kv td:first-child { width: 28%; font-weight: 600; }
ul, ol { margin: 0 0 8pt; padding-left: 16pt; }
li { margin: 0 0 3pt; }
li > ul, li > ol, li > pre { margin-top: 3pt; }
blockquote { margin: 6pt 0 10pt; padding: 6pt 10pt; border-left: 4px solid #D4772B; background: #fbf1e8; }
blockquote h2 { margin-top: 0; color: #8a3f0b; }
hr { display: none; }
p > img:only-child { display: block; max-width: 100%; max-height: 92mm; margin: 4pt auto 2pt;
  border: 1px solid #cfd8d6; border-radius: 4px; }
figure, p:has(> img:only-child) { break-inside: avoid; }
ul.idx { columns: 2; column-gap: 10mm; list-style: none; padding: 0; font-size: 8.5pt; line-height: 1.35; }
ul.idx li { break-inside: avoid; margin: 0; }
ul.idx a { color: inherit; text-decoration: none; }
ul.idx span { color: #6b7a78; }
.cover { height: 250mm; display: flex; flex-direction: column; justify-content: center; align-items: center; text-align: center; }
.cover img { width: 120mm; }
.cover .t { font-size: 26pt; font-weight: 700; margin: 14mm 0 3mm; }
.cover .s { font-size: 12pt; color: #555; margin-bottom: 18mm; }
.cover table { width: auto; font-size: 10pt; }
.cover td { border: none; padding: 2pt 8pt; text-align: left; }
.toc h1 { break-before: page; }
.toc ol { list-style: none; padding-left: 0; }
.toc li.l1 { font-weight: 700; margin-top: 7pt; }
.toc li.l2 { padding-left: 14pt; }
"""


def git(*args: str) -> str:
    try:
        return subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def build_html() -> tuple[str, str]:
    count = int(git("rev-list", "--count", "HEAD") or "0")
    if git("status", "--porcelain", "--untracked-files=no"):
        count += 1                                     # PDF wird mit der Änderung eingecheckt -> Version des nächsten Commits
    version = f"0.1.{count}"
    commit = git("rev-parse", "--short=7", "HEAD")
    date = git("log", "-1", "--format=%cs", "HEAD")
    if date:
        y, m, d = date.split("-")
        date = f"{d}.{m}.{y}"
    doc = Doc()
    body = []
    for name, title in PARTS:
        if not os.path.exists(os.path.join(DOCS, name)):
            continue
        with open(os.path.join(DOCS, name), encoding="utf-8") as f:
            lines = f.read().splitlines()
        k = next(i for i, l in enumerate(lines) if l.startswith("# "))
        lines = lines[:k] + ([f"# {title}"] if title else []) + lines[k + 1:]
        body.append(doc.render(lines))
    if doc.index:                                       # Stichwortverzeichnis – zugleich Sprungmarken für „Hilfe zu …“
        key = lambda e: plain(e[0]).casefold().translate(str.maketrans({"ä": "a", "ö": "o", "ü": "u", "ß": "s"}))
        items = "".join(f'<li><a href="#{rid}">{html.escape(lab)}</a> <span>{html.escape(w)}</span></li>'
                        for lab, rid, w in sorted(doc.index, key=key))
        body.append(f'<h1 id="stichwortverzeichnis">Stichwortverzeichnis – Einstellungen</h1><ul class="idx">{items}</ul>')
        doc.toc.append((1, "Stichwortverzeichnis – Einstellungen", "stichwortverzeichnis"))
        with open(OUT_HELP, "w", encoding="utf-8") as f:
            json.dump({"stop": STOP, "generic": GENERIC, "pages": doc.help}, f, ensure_ascii=False, separators=(",", ":"))
    toc = "".join(f'<li class="l{lv}"><a href="#{hid}">{html.escape(t)}</a></li>' for lv, t, hid in doc.toc)
    logo = "file://" + os.path.join(DOCS, "logo", "rhiza-logo-light-bg.svg")
    cover = f"""<section class="cover">
<img src="{logo}" alt="Rhiza">
<div class="t">Anleitung</div>
<div class="s">DNS ab Root · Filter · Gruppen · verschlüsseltes DNS<br>OPNsense · Debian/Ubuntu · Docker</div>
<table><tr><td>Version</td><td><strong>{version}</strong></td></tr>
<tr><td>Stand</td><td>{date}</td></tr><tr><td>Commit</td><td>{commit}</td></tr></table>
</section>
<section class="toc"><h1 id="inhalt">Inhalt</h1><ol>{toc}</ol></section>"""
    page = f"""<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Rhiza – Anleitung {version}</title>
<style>{CSS.replace("__V__", version)}</style></head><body>{cover}{''.join(body)}</body></html>"""
    return page, version


def chrome() -> str:
    for c in CHROMES:
        p = c if os.path.isabs(c) else shutil.which(c)
        if p and os.path.exists(p):
            return p
    sys.exit("Chrome/Chromium nicht gefunden – nur HTML: --html")


def main() -> None:
    page, version = build_html()
    with open(OUT_HTML, "w", encoding="utf-8") as f:
        f.write(page)
    if "--html" in sys.argv:
        print(OUT_HTML)
        return
    with tempfile.TemporaryDirectory() as prof:
        subprocess.run([chrome(), "--headless", "--disable-gpu", "--no-pdf-header-footer", "--allow-file-access-from-files",
                        f"--user-data-dir={prof}", f"--print-to-pdf={OUT_PDF}", "file://" + OUT_HTML],
                       check=True, capture_output=True, timeout=120)
    os.remove(OUT_HTML)
    print(f"{OUT_PDF} (Version {version}, {os.path.getsize(OUT_PDF) // 1024} KB)")


if __name__ == "__main__":
    main()
