"""Texte der Oberfläche für die englische Übersetzung (rhiza/ui/en.js).

Sammelt deutsche Texte aus app.js, index.html/embed.html und den Meldungen der Python-Module, die in der
Oberfläche erscheinen (ohne Log-Aufrufe, Docstrings, CLI). Platzhalter: `${…}` bzw. f-String-Felder = `{}`.

    python3 contrib/tools/i18n_keys.py            # fehlende Einträge in en.js als JSON-Liste
    python3 contrib/tools/i18n_keys.py --all      # alle gefundenen Texte

Ein Eintrag mit gleichem Text auf beiden Seiten heißt „bleibt so“ (Produktname, schon englisch).
"""
from __future__ import annotations

import ast
import html.parser
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
UI = ROOT / "rhiza" / "ui"
EN = UI / "en.js"
HEAD = "window.RHIZA_EN = "

# deutlich deutsch: Umlaut/ß oder typische Wörter
GERMAN = re.compile(
    r"[äöüÄÖÜß]|\b(der|die|das|und|nicht|mit|für|ist|ein|eine|kein|keine|nur|oder|auf|aus|von|bei|nach|alle|"
    r"wird|werden|sind|noch|Gerät|Geräte|Gruppe|Liste|Listen|Regel|Regeln|Sperre|gesperrt|Speichern|Löschen|"
    r"Abbrechen|Einstellungen|Fehler|Zeile|Neu|neu|Anfragen|Antwort|Dienst|Dienste|Zeit|Zeiten|bis|heute|"
    r"Stunden|Minuten|Sekunden|Tage|aktiv|Prüfen|prüfen|Testen|Ausnahmen|Standard|fehlt|unbekannt|ungültig|"
    r"erlaubt|Eintrag|Land|Filter)\b")
SKIP_PY = {"__main__.py", "shadow.py", "health.py", "filterproc.py", "config.py"}
LOGS = {"debug", "info", "warning", "error", "exception", "critical"}


def js_strings(src: str) -> list[str]:
    """String-Literale aus JavaScript ('…', "…", `…` mit ${…} → {}); Kommentare und Regex übersprungen."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in "'\"`":
            q, j, buf = c, i + 1, []
            while j < n:
                d = src[j]
                if d == "\\":
                    nx = src[j + 1:j + 2]
                    buf.append({"n": "\n", "t": "\t"}.get(nx, nx))
                    j += 2
                    continue
                if q == "`" and src.startswith("${", j):
                    k, dep = j + 2, 1
                    while k < n and dep:
                        dep += {"{": 1, "}": -1}.get(src[k], 0)
                        k += 1
                    buf.append("{}")
                    j = k
                    continue
                if d == q or (d == "\n" and q != "`"):
                    break
                buf.append(d)
                j += 1
            out.append("".join(buf))
            i = j + 1
            continue
        if c == "/" and re.search(r"[=(,:;!&|?{}\[\n]\s*$", src[max(0, i - 20):i] or "\n"):
            j = i + 1
            while j < n and src[j] not in "/\n":
                j += 2 if src[j] == "\\" else 1
            i = j + 1
            continue
        i += 1
    return out


def keep(s: str) -> bool:
    t = s.strip()
    return 2 <= len(t) < 400 and "<" not in t and bool(GERMAN.search(t)) \
        and not t.startswith(("/api", "#/", "http", "SELECT", "CREATE", "INSERT", "UPDATE", "DELETE", "PRAGMA"))


def py_strings(src: str):
    tree = ast.parse(src)
    skip: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in LOGS:
            skip.update(id(a) for a in ast.walk(node))
        if isinstance(node, ast.Expr):                                     # Docstrings, lose Ausdrücke
            skip.update(id(a) for a in ast.walk(node))
    for node in ast.walk(tree):
        if id(node) in skip:
            continue
        if isinstance(node, ast.JoinedStr):
            skip.update(id(a) for a in ast.walk(node) if a is not node)
            yield "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.value


class _Html(html.parser.HTMLParser):
    def __init__(self, out):
        super().__init__()
        self.out = out

    def handle_data(self, d):
        self.out.append(d)

    def handle_starttag(self, tag, attrs):
        self.out.extend(v for k, v in attrs if k in ("title", "aria-label", "placeholder", "alt") and v)


def keys() -> list[str]:
    found: dict[str, None] = {}
    for s in js_strings((UI / "app.js").read_text(encoding="utf-8")):
        if keep(s) and "\n" not in s.strip():
            found.setdefault(s.strip())
    for f in ("index.html", "embed.html"):
        out: list[str] = []
        _Html(out).feed((UI / f).read_text(encoding="utf-8"))
        for s in out:
            if keep(s):
                found.setdefault(s.strip())
    for f in sorted((ROOT / "rhiza").glob("*.py")):
        if f.name in SKIP_PY:
            continue
        for s in py_strings(f.read_text(encoding="utf-8")):
            if keep(s) and "\n" not in s.strip():
                found.setdefault(s.strip())
    return list(found)


def load_en(path: pathlib.Path = EN) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    body = text[text.index(HEAD) + len(HEAD):].rstrip().rstrip(";")
    return json.loads(body)


def write_en(d: dict[str, str], path: pathlib.Path = EN) -> None:
    lines = ",\n".join(f"{json.dumps(k, ensure_ascii=False)}: {json.dumps(v, ensure_ascii=False)}"
                       for k, v in sorted(d.items(), key=lambda kv: kv[0].lower()))
    path.write_text("/* Rhiza – Wörterbuch Deutsch → Englisch für i18n.js. Gleicher Text = bleibt so.\n"
                    "   Fehlende Einträge: python3 contrib/tools/i18n_keys.py */\n"
                    f"{HEAD}{{\n{lines}\n}};\n", encoding="utf-8")


def missing() -> list[str]:
    en = load_en() if EN.exists() else {}
    have = {k.strip() for k in en}
    return [k for k in keys() if k not in have]


if __name__ == "__main__":
    print(json.dumps(keys() if "--all" in sys.argv else missing(), ensure_ascii=False, indent=1))
