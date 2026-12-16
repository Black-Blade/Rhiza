"""Filter nach der AdGuard-DNS-Regelsyntax.

Nachgebaut nach der Spezifikation (adguard-dns.io/kb/general/dns-filtering-syntax),
nicht nach dem AdGuard-Code (GPL-3). Unterstützt:

  ||example.org^        Domain + Subdomains        example.org      nur exakt (Domain-Liste)
  0.0.0.0 a.test b.test hosts: exakt; 0.0.0.0/127.0.0.1/::/::1 = sperren, andere IP = umschreiben
  |a.test^  a.test|     Anker Anfang/Ende          *  ^             Platzhalter, Ende des Namens
  /regex/               regulärer Ausdruck         @@...            Ausnahme
  ! # [Adblock …]       Kommentare/Kopfzeilen
  $important $badfilter $client=IP|CIDR|~… $dnstype=A|~AAAA $denyallow=a.de|b.de
  $dnsrewrite=1.2.3.4 | ziel.de | REFUSED | NOERROR;MX;10 mail.de

Eine Regel mit unbekanntem Modifikator wird ganz ignoriert (Spezifikation).
Client-Namen in $client brauchen Gruppen/Clients (Teil 1.4) – bis dahin wird die
Regel mit Warnung übersprungen. $dnstype prüft den Anfragetyp; CNAME-Ziele einer Antwort
prüft der Listener als Typ CNAME (wie AdGuard: ||amazonaws.com^$dnstype=~CNAME sperrt nur
direkte Anfragen, nicht Seiten, die per CNAME bei AWS liegen).

Vorrang: $dnsrewrite > @@…$important > …$important > @@ > Sperren > hosts-Umschreibung.

Speicher/Tempo (gemessen, 1 Mio. Regeln): als Python-Objekte ~1,1 GB – zu viel. Deshalb
liegen einfache Sperrregeln (||x^, reine Domain, hosts-Sperre ohne Modifikator) in SQLite
(eine indizierte Abfrage für alle Namensenden), nur Regeln mit Modifikatoren, Ausnahmen
und Muster im Speicher. Muster liegen nach Dreiergruppen ihres festen Stücks im Index –
geprüft werden nur die, deren Gruppe im Namen vorkommt.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import pickle
import re
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field, replace

import dns.name
import dns.rcode
import dns.rdatatype

log = logging.getLogger("rhiza.filter")

RECHECK = 5.0


def _code_hash() -> str:
    """Fingerabdruck des Filter-Codes: anderer Code -> abgelegter Zustand passt nicht mehr (pickle)."""
    import hashlib
    h = hashlib.sha256()
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("filter.py", "filterproc.py"):
        try:
            with open(os.path.join(here, name), "rb") as fh:
                h.update(fh.read())
        except OSError:
            pass
    return h.hexdigest()


CODE_HASH = _code_hash()


def gil_pause() -> None:
    """GIL wirklich abgeben. time.sleep(0) reicht NICHT: derselbe Thread holt sie sofort zurück,
    und jeder Wechsel setzt die 5-ms-Wartezeit des DNS-Threads neu – gemessen (OPNsense) kam ein
    zweiter Thread bei sleep(0) jede Millisekunde 269 ms lang gar nicht dran."""
    time.sleep(0.0005)
SUPPORTED = {"important", "badfilter", "client", "dnstype", "dnsrewrite", "denyallow"}
BLOCK_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}
# Standardzeilen in hosts-Dateien – keine Sperren
HOSTS_IGNORE = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
                "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
                "ip6-allhosts", "0.0.0.0"}
_DOMAIN = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")
_RCODES = {"NOERROR", "NXDOMAIN", "REFUSED", "SERVFAIL"}


@dataclass(eq=False)
class Rule:
    text: str
    source: str
    allow: bool = False
    important: bool = False
    hosts: bool = False
    clients: list = field(default_factory=list)          # [(Netz, negiert)]
    types_in: set = field(default_factory=set)
    types_out: set = field(default_factory=set)
    denyallow: list = field(default_factory=list)        # Domains (Text, klein)
    rewrites: list | None = None                         # [(rcode, rdtype|None, wert|None)]
    rewrite_rule: bool = False                           # $dnsrewrite (auch Ausnahme ohne Wert)
    regex: re.Pattern | None = None
    literal: str = ""                                    # festes Stück für den Dreiergruppen-Index

    def applies(self, host: str, qtype: int, client) -> bool:
        if self.denyallow and any(host == d or host.endswith("." + d) for d in self.denyallow):
            return False
        if self.types_in and qtype not in self.types_in:
            return False
        if qtype in self.types_out:
            return False
        if self.clients:
            pos = [n for n, neg in self.clients if not neg]
            neg = [n for n, ng in self.clients if ng]
            if client is None:
                return not pos
            if any(client in n for n in neg):
                return False
            if pos and not any(client in n for n in pos):
                return False
        return True


@dataclass
class Match:
    action: str                       # "block" | "allow" | "rewrite"
    rule: Rule
    rewrites: list = field(default_factory=list)
    label: str = "Filter"             # für EDE/Log: "Filter" oder "Dienst YouTube"

    @property
    def text(self) -> str:
        return self.rule.text


def _split_mods(s: str) -> list[str]:
    """Modifikatoren an Kommas trennen – Anführungszeichen und \\-Escapes beachten."""
    out, cur, quote, esc = [], [], None, False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch == ",":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return [m.strip() for m in out if m.strip()]


def _split_pipe(s: str) -> list[str]:
    out, cur, quote, esc = [], [], None, False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif quote:
            if ch == quote:
                quote = None
            else:
                cur.append(ch)
        elif ch in "'\"":
            quote = ch
        elif ch == "|":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]


def _abp_regex(p: str) -> re.Pattern:
    start = end = ""
    if p.startswith("||"):
        start, p = r"(?:^|\.)", p[2:]
    elif p.startswith("|"):
        start, p = "^", p[1:]
    if p.endswith("|"):
        end, p = "$", p[:-1]
    parts = []
    for ch in p:
        if ch == "*":
            parts.append(".*")
        elif ch == "^":
            parts.append(r"(?:$|[^a-z0-9._%-])")       # in Namen bleibt nur das Ende
        else:
            parts.append(re.escape(ch))
    return re.compile(start + "".join(parts) + end)


def _literal_abp(p: str) -> str:
    """Längstes feste Stück eines Musters – muss im Namen vorkommen, wenn es passt."""
    return max(re.split(r"[*^|]+", p), key=len, default="")


def _literal_regex(p: str) -> str:
    """Vorsichtig: längste Folge fester Zeichen auf oberster Ebene; bei | (Alternativen)
    oder Unsicherheit leer -> Regel wird immer geprüft."""
    if "|" in p:
        return ""
    best, cur, i, depth = "", "", 0, 0
    while i < len(p):
        ch = p[i]
        if ch == "\\" and i + 1 < len(p):
            nxt = p[i + 1]
            if nxt in ".-_":
                cur += nxt if depth == 0 else ""
            else:
                cur = ""                                     # \d, \w … : keine feste Stelle
            i += 2
            continue
        if ch in "[(":
            depth += 1
            cur = ""
        elif ch in "])":
            depth = max(0, depth - 1)
            cur = ""
        elif ch in "?*{":
            cur = cur[:-1]                                   # vorheriges Zeichen ist optional
            best = max(best, cur, key=len)
            cur = ""
            if ch == "{":                                    # {2,3} überspringen
                end = p.find("}", i)
                i = end if end > i else len(p)
        elif ch in ".+^$":
            best = max(best, cur, key=len)
            cur = ""
        elif depth == 0:
            cur += ch
        if depth == 0 and ch not in "?*{.+^$[]()":
            best = max(best, cur, key=len)
        i += 1
    return max(best, cur, key=len).lower()


def _parse_rewrite(v: str):
    v = v.strip()
    if ";" in v:
        rc, _, rest = v.partition(";")
        rt, _, val = rest.partition(";")
        rcode = dns.rcode.from_text(rc.strip() or "NOERROR")
        rdtype = dns.rdatatype.from_text(rt.strip()) if rt.strip() else None
        return rcode, rdtype, (val.strip() or None)
    if v in _RCODES:
        return dns.rcode.from_text(v), None, None
    try:
        ip = ipaddress.ip_address(v)
        return dns.rcode.NOERROR, (dns.rdatatype.A if ip.version == 4 else dns.rdatatype.AAAA), v
    except ValueError:
        pass
    dns.name.from_text(v)                               # muss ein Name sein
    return dns.rcode.NOERROR, dns.rdatatype.CNAME, v


class SimpleIndex:
    """Einfache Sperrregeln in SQLite: (Domain, Art) -> Quelle, Form.
    Art 0 = exakt, 1 = mit Subdomains. Form: 0 Domain-Liste, 1 ||x^, 2 hosts (0.0.0.0 x)."""

    FORMS = ("{d}", "||{d}^", "0.0.0.0 {d}")

    def __init__(self, path: str = "", create: bool = True):
        self.path = path or ":memory:"
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        if create:
            self.db.executescript("""
                PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
                DROP TABLE IF EXISTS simple;
                CREATE TABLE simple (d TEXT NOT NULL, k INTEGER NOT NULL, src INTEGER NOT NULL,
                                     form INTEGER NOT NULL, PRIMARY KEY (d, k)) WITHOUT ROWID;
            """)
        else:                                              # fertige Datei aus dem Aufbau-Prozess
            self.db.execute("PRAGMA cache_size=-4000")
        self._pending: list[tuple] = []
        self._sql: dict[int, str] = {}

    def add(self, d: str, k: int, src: int, form: int) -> None:
        self._pending.append((d, k, src, form))
        if len(self._pending) >= 50_000:
            self._flush()

    def _flush(self) -> None:
        if self._pending:
            self.db.executemany("INSERT OR IGNORE INTO simple VALUES (?,?,?,?)", self._pending)
            self._pending = []

    def remove(self, d: str, k: int) -> None:
        self._flush()
        self.db.execute("DELETE FROM simple WHERE d=? AND k=?", (d, k))

    def finish(self) -> int:
        self._flush()
        self.db.commit()
        self.db.execute("PRAGMA cache_size=-4000")          # ~4 MB Seiten-Cache
        return self.db.execute("SELECT count(*) FROM simple").fetchone()[0]

    def lookup(self, host: str, suffixes: list[str]):
        n = len(suffixes)
        sql = self._sql.get(n)
        if sql is None:
            sql = self._sql[n] = f"SELECT d, k, src, form FROM simple WHERE d IN ({','.join('?' * n)})"
        return [row for row in self.db.execute(sql, suffixes) if row[1] == 1 or row[0] == host]

    def close(self) -> None:
        try:
            self.db.close()
        except sqlite3.Error:
            pass


class FilterEngine:
    def __init__(self, db_path: str = "", cooperative: bool = False):
        self.cooperative = cooperative                     # im Hintergrund-Neuaufbau: GIL regelmäßig abgeben
        self.simple = SimpleIndex(db_path)
        self.exact: dict[str, list[Rule]] = {}
        self.suffix: dict[str, list[Rule]] = {}
        self.generic: list[Rule] = []
        self._tri: dict[str, list[Rule]] = {}             # Dreiergruppe -> Muster-Regeln
        self._always: list[Rule] = []                      # Muster ohne festes Stück
        self.sources: list[str] = []
        self.rule_count = 0
        self.skipped = 0
        self.warnings: list[str] = []
        self._badfilter: set[str] = set()
        self._all: list[tuple[str, Rule, str]] = []        # (Schlüssel, Regel, Art) – nur komplexe
        # Regeln je Quelle wie AdGuard gezählt („Regeln total“, auch wenn eine andere Liste sie schon hat)
        self.parsed: dict[str, int] = {}
        self._counts: dict[str, int] | None = None

    def _simple(self, d: str, k: int, src: int, form: int) -> None:
        name = self.sources[src]
        self.parsed[name] = self.parsed.get(name, 0) + 1
        self.simple.add(d, k, src, form)

    # ------------------------------------------------------------- Aufbau
    @classmethod
    def from_lines(cls, lines, source: str = "", db_path: str = "") -> "FilterEngine":
        e = cls(db_path)
        e.add_lines(lines, source)
        e.finish()
        return e

    def _src(self, source: str) -> int:
        if not self.sources or self.sources[-1] != source:
            if source in self.sources:
                return self.sources.index(source)
            self.sources.append(source)
        return len(self.sources) - 1

    def add_lines(self, lines, source: str) -> None:
        src = self._src(source)
        coop = self.cooperative
        for no, line in enumerate(lines, 1):
            try:
                self._add(line, source, src)
            except Exception as ex:                        # eine kaputte Zeile kippt nie die Liste
                self._warn(f"{source}:{no}: {type(ex).__name__}: {line.strip()[:80]}")
            if coop and no % 2000 == 0:
                gil_pause()                                # DNS-Thread kommt dran

    def _warn(self, msg: str) -> None:
        self.skipped += 1
        if len(self.warnings) < 200:
            self.warnings.append(msg)

    def _add(self, raw: str, source: str, src: int) -> None:
        line = raw.strip()
        if not line or line[0] in "!#" or (line[0] == "[" and line.endswith("]")):
            return
        low = line.lower()
        # schneller Weg für die allermeisten Zeilen – kein Python-Objekt je Regel
        if low.startswith("||") and low.endswith("^") and _DOMAIN.match(low[2:-1]):
            self._simple(low[2:-1], 1, src, 1)
            return
        if " " in line or "\t" in line:
            first = line.split(None, 1)[0]
            try:                                           # hosts-Zeile: IP name name …
                ipaddress.ip_address(first.split("%")[0])
                self._add_hosts(line, source, src)
                return
            except ValueError:
                pass
        elif _DOMAIN.match(low.strip(".")) and "." in low:
            self._simple(low.strip("."), 0, src, 0)     # Domain-Liste: nur exakt
            return
        rule = Rule(text=line, source=source)
        body = line
        if body.startswith("@@"):
            rule.allow, body = True, body[2:]
        if body.startswith("/") and body.rfind("/") > 0 and (
                body.rfind("/") == len(body) - 1 or body[body.rfind("/") + 1] == "$"):
            cut = body.rfind("/")
            pattern, mods = body[:cut + 1], body[cut + 2:]
        else:
            pattern, _, mods = body.partition("$")
        modlist = _split_mods(mods) if mods else []
        names = [m.split("=", 1)[0].strip().lower() for m in modlist]
        unknown = [n for n in names if n not in SUPPORTED]
        if unknown:
            self._warn(f"{source}: unbekannter Modifikator {unknown[0]} – Regel ignoriert: {line[:80]}")
            return
        if "badfilter" in names:
            rest = [m for m, n in zip(modlist, names) if n != "badfilter"]
            self._badfilter.add(("@@" if rule.allow else "") + pattern + ("$" + ",".join(rest) if rest else ""))
            return
        for m, n in zip(modlist, names):
            val = m.split("=", 1)[1] if "=" in m else ""
            if n == "important":
                rule.important = True
            elif n == "client":
                for item in _split_pipe(val):
                    neg = item.startswith("~")
                    item = item[1:].strip().strip("'\"") if neg else item
                    try:
                        rule.clients.append((ipaddress.ip_network(item, strict=False), neg))
                    except ValueError:
                        self._warn(f"{source}: Client-Name '{item}' noch nicht unterstützt (kommt mit "
                                   f"Gruppen) – Regel übersprungen: {line[:80]}")
                        return
            elif n == "dnstype":
                for item in _split_pipe(val):
                    neg = item.startswith("~")
                    t = dns.rdatatype.from_text(item.lstrip("~").upper())
                    (rule.types_out if neg else rule.types_in).add(t)
            elif n == "denyallow":
                rule.denyallow = [d.lower().strip(".") for d in _split_pipe(val)]
            elif n == "dnsrewrite":
                rule.rewrite_rule = True
                rule.rewrites = [_parse_rewrite(val)] if val else []
        self._index(rule, pattern.strip().lower(), src)

    def _add_hosts(self, line: str, source: str, src: int) -> None:
        line = line.split("#", 1)[0]
        ip, *names = line.split()
        block = ip in BLOCK_IPS
        for name in names:
            name = name.lower().strip(".")
            if name in HOSTS_IGNORE or not _DOMAIN.match(name):
                continue
            if block:
                self._simple(name, 0, src, 2)
                continue
            rule = Rule(text=f"{ip} {name}", source=source, hosts=True)
            v = ipaddress.ip_address(ip)
            rule.rewrites = [(dns.rcode.NOERROR, dns.rdatatype.A if v.version == 4
                              else dns.rdatatype.AAAA, ip)]
            self._all.append((name, rule, "exact"))

    def _is_plain(self, r: Rule) -> bool:
        return not (r.allow or r.important or r.clients or r.types_in or r.types_out
                    or r.denyallow or r.rewrite_rule)

    def _index(self, rule: Rule, p: str, src: int) -> None:
        if p.startswith("/") and p.endswith("/") and len(p) > 2:
            rule.regex = re.compile(p[1:-1])
            rule.literal = _literal_regex(p[1:-1])
            self._all.append(("", rule, "generic"))
            return
        if p.startswith("||") and p.endswith("^") and _DOMAIN.match(p[2:-1]):
            key, kind = p[2:-1], "suffix"
        elif p.startswith("|") and not p.startswith("||") and p.endswith(("^", "|")) and _DOMAIN.match(p[1:-1]):
            key, kind = p[1:-1], "exact"
        elif _DOMAIN.match(p.strip(".")):
            key, kind = p.strip("."), "exact"
        else:
            rule.regex = _abp_regex(p) if p not in ("", "*") else re.compile("")
            rule.literal = _literal_abp(p)
            self._all.append(("", rule, "generic"))
            return
        if self._is_plain(rule) and rule.text == p:         # z. B. |a.test^ ohne Modifikator
            self._simple(key, 1 if kind == "suffix" else 0, src, 1 if kind == "suffix" else 0)
            return
        self._all.append((key, rule, kind))

    def finish(self) -> None:
        for text in self._badfilter:                       # $badfilter auch für einfache Regeln
            t = text.lower()
            if t.startswith("||") and t.endswith("^") and _DOMAIN.match(t[2:-1]):
                self.simple.remove(t[2:-1], 1)
            elif _DOMAIN.match(t.strip(".")):
                self.simple.remove(t.strip("."), 0)
        complex_count = 0
        for _, rule, _ in self._all:
            self.parsed[rule.source] = self.parsed.get(rule.source, 0) + 1
        for key, rule, kind in self._all:
            if rule.text in self._badfilter:
                continue
            complex_count += 1
            if kind == "exact":
                self.exact.setdefault(key, []).append(rule)
            elif kind == "suffix":
                self.suffix.setdefault(key, []).append(rule)
            else:
                self.generic.append(rule)
        self._all = []
        self.rule_count = self.simple.finish() + complex_count
        for r in self.generic:                             # Muster nach Dreiergruppen ablegen
            lit = r.literal
            if len(lit) < 3:
                self._always.append(r)
                continue
            grams = {lit[i:i + 3] for i in range(len(lit) - 2)}
            best = min(grams, key=lambda g: len(self._tri.get(g, ())))   # seltenste Gruppe
            self._tri.setdefault(best, []).append(r)

    def close(self) -> None:
        self.simple.close()

    # Zustand ohne SQLite – geht vom Aufbau-Prozess per pickle an den Dienst (nur die komplexen
    # Regeln, bei 22 Listen ~3.100; die 2,3 Mio. einfachen liegen in der Datei).
    # Gemessen (OPNsense): alles in einem pickle.loads = 265 ms am Stück, davon 235 ms für das
    # Neukompilieren der 1.996 Muster – DNS-Antworten bis 41 ms. Deshalb: Muster als Text, Regeln
    # in Paketen zu 50, und restore() gibt alle paar Schritte die GIL ab.
    _SCALARS = ("sources", "rule_count", "skipped", "warnings", "parsed", "_counts")
    _INDEX = ("exact", "suffix", "_tri")

    def export(self) -> dict:
        self.source_counts()                               # Zählung gleich mitliefern
        rules: list[Rule] = []
        ids: dict[int, int] = {}

        def ref(r: Rule) -> int:
            i = ids.get(id(r))
            if i is None:
                i = ids[id(r)] = len(rules)
                rules.append(r)
            return i
        idx = {k: {key: [ref(r) for r in v] for key, v in getattr(self, k).items()} for k in self._INDEX}
        idx["generic"] = [ref(r) for r in self.generic]
        idx["_always"] = [ref(r) for r in self._always]
        plain = [replace(r, regex=None) for r in rules]
        return {"scalars": {k: getattr(self, k) for k in self._SCALARS}, "index": idx,
                "patterns": [None if r.regex is None else r.regex.pattern for r in rules],
                "chunks": [pickle.dumps(plain[i:i + 50], protocol=pickle.HIGHEST_PROTOCOL)
                           for i in range(0, len(plain), 50)]}

    @classmethod
    def restore(cls, state: dict, path: str, pause=gil_pause) -> "FilterEngine":
        """Engine aus export() – in kleinen Schritten, damit der DNS-Thread dazwischen drankommt."""
        rules: list[Rule] = []
        for c in state["chunks"]:
            rules += pickle.loads(c)                       # eigener Aufbau-Prozess, eigene Pipe
            pause()
        for i, (r, p) in enumerate(zip(rules, state["patterns"])):
            if p is not None:
                r.regex = re.compile(p)
                if i % 5 == 0:
                    pause()
        e = cls.__new__(cls)
        e.cooperative, e._badfilter, e._all = False, set(), []
        e.__dict__.update(state["scalars"])
        idx = state["index"]
        for k in cls._INDEX:
            setattr(e, k, {key: [rules[i] for i in v] for key, v in idx[k].items()})
        e.generic = [rules[i] for i in idx["generic"]]
        e._always = [rules[i] for i in idx["_always"]]
        e.simple = SimpleIndex(path, create=False)
        return e

    def source_counts(self) -> dict[str, int]:
        """Regeln je Quelle (Liste, eigene Regeln) – für Oberfläche/API. Einmal gerechnet und
        gemerkt: das GROUP BY über 2,3 Mio. Zeilen kostet sonst bei jedem Aufruf der Filter-Seite."""
        if self._counts is not None:
            return dict(self._counts)
        out: dict[str, int] = {}
        for src, n in self.simple.db.execute("SELECT src, count(*) FROM simple GROUP BY src"):
            out[self.sources[src]] = out.get(self.sources[src], 0) + n
        for rules in (*self.exact.values(), *self.suffix.values(), self.generic):
            for r in rules:
                out[r.source] = out.get(r.source, 0) + 1
        self._counts = out
        return dict(out)

    # ------------------------------------------------------------- Abfrage
    def check(self, qname, qtype: int, client_ip: str | None, allowed: set | None = None,
              denied: set | None = None) -> Match | None:
        """allowed: nur Regeln aus diesen Quellen (Listen-Auswahl); denied: Quellen ausnehmen (Ausnahmen)."""
        host = (qname.to_text() if isinstance(qname, dns.name.Name) else str(qname)).lower().rstrip(".")
        parts = host.split(".")
        suffixes = [".".join(parts[i:]) for i in range(len(parts))]
        cands = list(self.exact.get(host, ()))
        for s in suffixes:
            hit = self.suffix.get(s)
            if hit:
                cands += hit
        for d, k, src, form in self.simple.lookup(host, suffixes):
            if allowed is not None and self.sources[src] not in allowed:
                continue
            cands.append(Rule(text=SimpleIndex.FORMS[form].format(d=d), source=self.sources[src],
                              hosts=(form == 2)))
        if self.generic:
            seen = set()
            for i in range(len(host) - 2):
                for r in self._tri.get(host[i:i + 3], ()):
                    if id(r) not in seen:
                        seen.add(id(r))
                        if r.regex.search(host):
                            cands.append(r)
            for r in self._always:
                if r.regex.search(host):
                    cands.append(r)
        if allowed is not None:
            cands = [r for r in cands if r.source in allowed]
        if denied:
            cands = [r for r in cands if r.source not in denied]
        if not cands:
            return None
        client = None
        if client_ip:
            client = ipaddress.ip_address(client_ip.split("%")[0])
            if isinstance(client, ipaddress.IPv6Address) and client.ipv4_mapped:
                client = client.ipv4_mapped
        rules = [r for r in cands if r.applies(host, qtype, client)]
        if not rules:
            return None

        rw = [r for r in rules if r.rewrite_rule and not r.allow]
        if rw:
            exc = [r for r in rules if r.rewrite_rule and r.allow]
            if any(not r.rewrites for r in exc):
                rw = []
            else:
                gone = {v for r in exc for v in r.rewrites}
                rw = [r for r in rw if not set(r.rewrites) <= gone]
            if rw:
                vals = []
                for r in rw:
                    vals += [v for v in r.rewrites if v not in vals]
                return Match("rewrite", rw[0], vals)
        normal = [r for r in rules if not r.rewrite_rule]
        for allow, important in ((True, True), (False, True), (True, False)):
            hit = next((r for r in normal if r.allow == allow and r.important == important), None)
            if hit is not None:
                return Match("allow" if allow else "block", hit)
        block = next((r for r in normal if not r.allow and r.rewrites is None), None)
        if block is not None:
            return Match("block", block)
        hosts_rw = [r for r in normal if r.hosts and r.rewrites]
        if hosts_rw:
            vals = []
            for r in hosts_rw:
                vals += [v for v in r.rewrites if v not in vals]
            return Match("rewrite", hosts_rw[0], vals)
        return None


def build_engine(spec: dict, path: str, cooperative: bool = False) -> tuple[FilterEngine, list[str]]:
    """Eine Engine aus Regeln + Listendateien – im Dienst (Fallback, RAM) oder im Aufbau-Prozess."""
    e = FilterEngine(path, cooperative=cooperative)
    e.add_lines(spec["rules"], spec["rules_source"])
    e.add_lines(spec["ui_rules"], "eigene Regeln")
    notes = []
    for p in spec["lists"]:
        name = spec["names"].get(p, os.path.basename(p))
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                e.add_lines(fh, name)
        except OSError as ex:
            notes.append(f"Filterliste {name} nicht lesbar: {ex}")
    e.finish()
    return e, notes


class FilterSet:
    """Eigene Regeln + Listen (Dateien oder URLs). Ändern sich Dateien oder Einstellungen, wird
    im Hintergrund neu aufgebaut und dann umgeschaltet – der DNS-Dienst läuft währenddessen
    mit dem alten Stand weiter (1 Mio. Regeln brauchen einige Sekunden). db_path leer = RAM."""

    def __init__(self, rules: list[str], lists: list[str], db_path: str = "", clock=time.time,
                 background: bool = True, list_dir: str = "lists", refresh: int = 86_400,
                 ui_rules: list[str] | None = None, rules_source: str = "eigene Regeln",
                 process: bool = True, share_state: bool = False):
        self.db_path, self.clock, self.background = db_path, clock, background
        self.share_state = share_state and bool(db_path)  # fertigen Stand für Helfer-Prozesse ablegen
        self.process = process                            # Neuaufbau in eigenem Prozess (braucht db_path)
        self.rules_source = rules_source                  # Name der Quelle für `rules` (Zählung/Anzeige)
        self.list_dir, self.refresh = list_dir, refresh
        self.fetcher = None
        self._engine: FilterEngine | None = None
        self._sig = None
        self._checked = 0.0
        self._builds = 0                                  # laufende/wartende Neuaufbauten
        self._count_lock = threading.Lock()
        self._gen = 0
        self._lock = threading.Lock()                     # nie zwei Neuaufbauten gleichzeitig
        self.thread: threading.Thread | None = None
        self.build_ms = 0.0
        self.built_at = None
        self._configure(rules, lists, fetch_missing=True, ui_rules=ui_rules)
        sig = self._signature()
        if not self._restore(sig):        # Start: fertigen Stand übernehmen (0,3 s statt ~15 s Aufbau, Port 53 früher da)
            self._rebuild(sig)

    def _spec(self) -> dict:
        return {"rules": self.rules, "rules_source": self.rules_source, "ui_rules": self.ui_rules,
                "lists": self.lists, "names": self.names}

    @staticmethod
    def _key(spec: dict, sig) -> str:
        import hashlib
        raw = json.dumps([spec, list(sig), CODE_HASH], sort_keys=True, default=str)
        return hashlib.sha256(raw.encode()).hexdigest()

    def _restore(self, sig) -> bool:
        """Gleiche Regeln, gleiche Listendateien, gleicher Code wie beim letzten Aufbau -> filter.db + Zustand weiter
        nutzen statt neu bauen. Jeder Zweifel (fehlt, alt, kaputt) -> False = neu bauen."""
        if not (self.share_state and self.db_path):
            return False
        t0 = time.perf_counter()
        try:
            if not os.path.isfile(self.db_path):
                return False
            with open(self.db_path + ".state", "rb") as fh:
                data = pickle.load(fh)                     # eigener Stand, eigener Ordner (root, 0600-Ordner)
            if data.get("key") != self._key(self._spec(), sig):
                return False
            e = FilterEngine.restore(data["engine"], self.db_path, lambda: None)
        except FileNotFoundError:
            return False
        except Exception as ex:
            log.warning("Fertiger Filter-Stand nicht nutzbar (%s) – baue neu", ex)
            return False
        self._sig, self._engine = sig, e
        self.built_at, self.build_ms = data.get("built_at"), data.get("build_ms", 0.0)
        log.info("Filter: %d Regeln aus %d Listen – fertigen Stand übernommen in %.0f ms (Listen unverändert)",
                 e.rule_count, len(self.lists), (time.perf_counter() - t0) * 1000)
        return True

    def _configure(self, rules: list[str], lists: list[str], fetch_missing: bool = False,
                   ui_rules: list[str] | None = None) -> None:
        from .lists import ListFetcher, is_url
        urls = [x for x in lists if is_url(x)]
        if urls and self.fetcher is None:
            self.fetcher = ListFetcher(urls, self.list_dir, self.refresh, self.clock, self.background,
                                       fetch_missing=fetch_missing)
        elif urls:
            self.fetcher.urls = urls
            if fetch_missing:
                self.fetcher.fetch_missing()
        else:
            self.fetcher = None
        path = (lambda x: self.fetcher.path(x) if is_url(x) else x)
        self.rules = list(rules)                           # aus der TOML-Konfiguration
        self.ui_rules = list(ui_rules or [])               # aus der Oberfläche
        self.configured = list(lists)
        self.lists = [path(x) for x in lists]
        self.names = {path(x): x for x in lists}

    def _signature(self):
        sig = []
        for p in self.lists:
            try:
                st = os.stat(p)
                sig.append((st.st_mtime_ns, st.st_size))
            except OSError:
                sig.append(None)
        return tuple(sig)

    def _rebuild(self, sig) -> None:
        self._sig = sig
        self._gen += 1
        path = ""
        if self.db_path:
            path = f"{self.db_path}.{os.getpid()}.{self._gen}"
        # Gemessen (OPNsense, 22 Listen, 2,3 Mio. Regeln, ~17 s Aufbau): im Dienst-Thread brauchen
        # Cache-Treffer währenddessen typisch 2–14 ms statt 1–2 ms, Spitzen 25–60 ms – der Aufbau teilt
        # sich die GIL mit DNS. Deshalb baut im laufenden Dienst ein eigener Prozess (eigene GIL); er
        # schreibt die SQLite-Datei und schickt die komplexen Regeln zurück. Beim Start (Hauptthread,
        # DNS läuft noch nicht) und ohne db_path (RAM) wird wie bisher hier gebaut.
        bg = threading.current_thread() is not threading.main_thread()
        t0 = time.perf_counter()
        spec = self._spec()
        e, raw = None, None
        if bg and path and self.process:
            try:
                e, notes, raw = self._build_process(spec, path)
                how = "eigener Prozess"
            except Exception as ex:
                log.warning("Filter-Aufbau im eigenen Prozess fehlgeschlagen (%s) – baue im Dienst", ex)
        if e is None:
            e, notes = build_engine(spec, path, cooperative=bg)
            how = "im Dienst"
        for n in notes:
            log.warning("%s", n)
        if path:                                           # fertig gebaut -> an festen Namen
            os.replace(path, self.db_path)
        self.build_ms = (time.perf_counter() - t0) * 1000
        self.built_at = time.time()
        if self.share_state:                               # erst Datenbank, dann Zustand – Helfer folgen
            try:
                self._write_state(raw if raw is not None else e.export(), self._key(spec, sig))
            except Exception:
                log.exception("Filter-Zustand für Helfer-Prozesse nicht geschrieben")
        for w in e.warnings[:20]:
            log.warning("Filter: %s", w)
        log.info("Filter: %d Regeln (%d übersprungen) aus %d Listen in %.0f ms (%s)",
                 e.rule_count, e.skipped, len(self.lists), self.build_ms, how)
        # alte Engine NICHT hier schließen: der DNS-Thread kann gerade darauf lesen.
        # Python schließt die Verbindung, sobald niemand sie mehr hält.
        self._engine = e

    @staticmethod
    def _build_process(spec: dict, path: str) -> tuple[FilterEngine, list[str]]:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # Ordner über rhiza/
        env = dict(os.environ)
        env["PYTHONPATH"] = root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        try:
            r = subprocess.run([sys.executable, "-m", "rhiza.filterproc", path], cwd=root, env=env,
                               input=json.dumps(spec).encode(), capture_output=True, timeout=900)
            if r.returncode != 0:
                raise RuntimeError(f"Exit {r.returncode}: {r.stderr.decode(errors='replace').strip()[-300:]}")
            state = pickle.loads(r.stdout)                  # eigener Code, eigene Pipe
        except BaseException:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return FilterEngine.restore(state["engine"], path), state["notes"], state["engine"]

    def _write_state(self, raw: dict, key: str = "") -> None:
        tmp = f"{self.db_path}.state.{os.getpid()}"
        with open(tmp, "wb") as fh:
            pickle.dump({"engine": raw, "built_at": self.built_at, "build_ms": self.build_ms,
                         "lists": len(self.lists), "key": key}, fh, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(tmp, self.db_path + ".state")

    def _run(self, work) -> None:
        """Arbeit unter der Sperre – im Hintergrund oder (Tests) sofort."""
        def job():
            try:
                with self._lock:
                    work()
            except Exception:
                log.exception("Filter-Neuaufbau fehlgeschlagen – alter Stand bleibt")
            finally:
                with self._count_lock:
                    self._builds -= 1
        with self._count_lock:                             # zwei Änderungen kurz nacheinander: erst
            self._builds += 1                             # wenn beide fertig sind, ist „building“ aus
        if not self.background:
            job()
            return
        self.thread = threading.Thread(target=job, daemon=True, name="rhiza-filter")
        self.thread.start()

    @property
    def building(self) -> bool:
        return self._builds > 0

    def update(self, rules: list[str], lists: list[str], ui_rules: list[str] | None = None) -> None:
        """Neue Einstellungen (z. B. aus der Oberfläche): fehlende Listen laden, neu aufbauen."""
        def work():
            self._configure(rules, lists, fetch_missing=True, ui_rules=ui_rules)
            self._rebuild(self._signature())
        self._run(work)

    def refresh_now(self) -> None:
        """Alle URL-Listen sofort erneuern (statt auf den Tagestakt zu warten), dann neu aufbauen."""
        def work():
            if self.fetcher is not None:
                for url in self.fetcher.urls:
                    self.fetcher.fetch(url)
            self._rebuild(self._signature())
        self._run(work)

    def engine(self) -> FilterEngine:
        if self.fetcher is not None:
            self.fetcher.poll()                            # Listen fällig? -> Download im Hintergrund
        now = self.clock()
        if not self._builds and now - self._checked >= RECHECK:
            self._checked = now
            sig = self._signature()
            if sig != self._sig:
                self._run(lambda: self._rebuild(self._signature()))
        return self._engine


class FilterFollower:
    """Für Helfer-Prozesse (dns_processes > 1): baut nichts selbst, sondern lädt den vom Hauptprozess
    gebauten Filter – SQLite-Index (filter.db, nur lesen) + Zustand (filter.db.state: komplexe Regeln,
    Zählungen). Neuer Aufbau beim Hauptprozess -> Datei-Zeitstempel ändert sich -> im Hintergrund neu laden."""

    def __init__(self, db_path: str, wait: float = 180.0, clock=time.time):
        self.db_path, self.state_path, self.clock = db_path, db_path + ".state", clock
        self._engine = FilterEngine.from_lines([], "")     # leer, bis der Stand da ist
        self._mtime = None
        self._checked = 0.0
        self._loading = False
        self.built_at, self.build_ms, self.fetcher, self.thread = None, 0.0, None, None
        self.building = False
        t_end = time.time() + wait
        while not self._load(lambda: None):
            if time.time() > t_end:
                log.warning("Kein Filter-Zustand in %s – Helfer filtert erst, wenn er da ist", self.state_path)
                break
            time.sleep(1)

    def _load(self, pause=gil_pause) -> bool:
        try:
            m = os.stat(self.state_path).st_mtime_ns
        except OSError:
            return False
        with open(self.state_path, "rb") as fh:
            data = pickle.load(fh)                          # vom eigenen Hauptprozess geschrieben
        self._engine = FilterEngine.restore(data["engine"], self.db_path, pause)
        self._mtime, self.built_at, self.build_ms = m, data.get("built_at"), data.get("build_ms", 0.0)
        log.info("Filter vom Hauptprozess übernommen: %d Regeln", self._engine.rule_count)
        return True

    def _bg(self) -> None:
        try:
            self._load()
        except Exception:
            log.exception("Filter-Zustand nicht geladen – alter Stand bleibt")
        finally:
            self._loading = False

    def engine(self) -> FilterEngine:
        now = self.clock()
        if not self._loading and now - self._checked >= RECHECK:
            self._checked = now
            try:
                m = os.stat(self.state_path).st_mtime_ns
            except OSError:
                m = None
            if m is not None and m != self._mtime:
                self._loading = True
                self.thread = threading.Thread(target=self._bg, daemon=True, name="rhiza-filter-follow")
                self.thread.start()
        return self._engine

    def update(self, *a, **k) -> None:                     # Einstellungen ändert nur der Hauptprozess
        pass

    def refresh_now(self) -> None:
        pass
