"""Abfrageprotokoll und Statistik in SQLite.

Protokoll (`queries`): jede Client-Anfrage mit Herkunft der Antwort – für Query-Log, Weltkarte, Suche.
Statistik (`stat_slot`, `stat_name`, `stat_client`): Summen je 10 Minuten bzw. Stunde – für Übersicht und
Pi-hole-API. Getrennt wie bei AdGuard (05.11.2026): eigenes an/aus, eigene Aufbewahrung, eigene ignorierte
Domains, Client-IP anonymisieren (IPv4 letztes Byte, IPv6 letzte 80 Bit = wie AdGuard).

Geschrieben wird gepuffert (der Listener ruft add(), ein Hintergrund-Takt flush()), damit
keine Anfrage auf die Platte warten muss. Alte Einträge löscht prune() nach `days` Tagen.
Grundlage für Statistik, Pi-hole-API (Teil 1.4b) und Oberfläche (1.6).

Status (= Answer.origin): upstream (ab Root aufgelöst), cache, local (eigene Einträge, Kea,
lokale Zonen), special (Umgehungsschutz), stale (Notnagel aus altem Cache), servfail,
blocked (Filter), service (gesperrter Dienst), rewritten ($dnsrewrite/hosts), error.
"""

from __future__ import annotations

import ipaddress
import os
import sqlite3
import threading
import time

import dns.name
import dns.rcode
import dns.rdatatype

STATUS = ["upstream", "cache", "local", "special", "stale", "servfail", "blocked", "service",
          "rewritten", "error", "geo", "curfew", "forward"]   # neue Status nur hinten anhängen (Zahl in der DB)
_CODE = {s: i for i, s in enumerate(STATUS)}
BLOCKED = ("blocked", "service", "geo", "curfew")
CACHED = ("cache", "local", "stale")
FORWARDED = ("upstream", "servfail", "forward")      # „forward“ = an Upstream-DNS-Server weitergeleitet
# Antworttyp wie Pi-hole (IP, CNAME, NODATA, NXDOMAIN …) – aus rcode und gespeicherter Antwort
REPLY_SQL = """CASE WHEN rcode = 3 THEN 'NXDOMAIN' WHEN rcode = 2 THEN 'SERVFAIL'
    WHEN rcode = 5 THEN 'REFUSED' WHEN rcode = 4 THEN 'NOTIMP' WHEN rcode <> 0 THEN 'OTHER'
    WHEN answer IS NULL OR answer = '' THEN 'NODATA' WHEN answer LIKE 'CNAME %' THEN 'CNAME'
    WHEN answer LIKE 'A %' OR answer LIKE 'AAAA %' THEN 'IP' WHEN answer LIKE 'PTR %' THEN 'DOMAIN'
    ELSE 'OTHER' END"""


def _codes(names) -> str:
    return ",".join(str(_CODE[n]) for n in names)


STEPS = (5, 10, 60, 300, 600, 1800, 3600, 10800, 21600, 86400)   # Schritte des Verlaufs in Sekunden; unter 600 nur aus dem Protokoll


def step_edges(lo: float, hi: float, step: int) -> list[int]:
    """Grenzen der Zeitschritte, die [lo, hi) ganz überdecken. Über 1 h an der Ortszeit ausgerichtet (0, 3, 6 … Uhr bzw.
    Mitternacht): der Schritt mit der Zeitumstellung ist dann 1 h länger oder kürzer, kein 1-Stunden-Rest."""
    if step <= 3600:
        first = int(lo // step) * step
        return list(range(first, int(-(-hi // step)) * step + 1, step))
    out, t, h = [], time.localtime(lo), 0
    while not out or out[-1] < hi:
        out.append(int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday, h, 0, 0, 0, 0, -1))))
        h += step // 3600
    while out[1] <= lo:
        out.pop(0)
    return out


def _like(glob: str) -> str:
    """Pi-hole-Platzhalter * -> SQL LIKE, alles andere wörtlich."""
    esc = glob.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return esc.replace("*", "%")

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS queries (
    id     INTEGER PRIMARY KEY,
    ts     REAL    NOT NULL,
    client TEXT    NOT NULL,
    name   TEXT    NOT NULL,
    type   INTEGER NOT NULL,
    status INTEGER NOT NULL,
    rcode  INTEGER NOT NULL,
    answer TEXT,
    ms     REAL,
    reason TEXT,
    origin TEXT                  -- echter Absender „IP:Port“ hinter einer Weiterleitung (absender.py), meist NULL
);
CREATE INDEX IF NOT EXISTS queries_ts ON queries (ts);
-- Merkliste (absender.py): „tcp 10.9.0.1 57550“ -> echter Absender; „beat 10.9.0.1“ = letzte Meldung von dort
-- ts = seit wann diese Zuordnung gilt, seen = zuletzt bestätigt
CREATE TABLE IF NOT EXISTS origin (k TEXT PRIMARY KEY, real TEXT NOT NULL, ts REAL NOT NULL, seen REAL NOT NULL) WITHOUT ROWID;
-- je Client die letzte Anfrage: „Clients gesamt“ ohne Durchlauf über alle Zeilen (beim Schreiben
-- mitgepflegt, prune() löscht mit derselben Grenze -> gleich count(DISTINCT client) FROM queries)
CREATE TABLE IF NOT EXISTS clients (client TEXT PRIMARY KEY, last REAL NOT NULL) WITHOUT ROWID;
-- Anfragen nach draußen je Stunde und Server (Weltkarte „DNS-Server“): Zahl, Ausfälle, Laufzeit
CREATE TABLE IF NOT EXISTS upstream (hour INTEGER NOT NULL, ip TEXT NOT NULL, n INTEGER NOT NULL,
    fails INTEGER NOT NULL, ms_sum REAL NOT NULL, ms_min REAL, PRIMARY KEY (hour, ip)) WITHOUT ROWID;
-- Statistik (unabhängig vom Protokoll): je 10 Minuten (slot = ts // 600) bzw. Stunde
CREATE TABLE IF NOT EXISTS stat_slot (slot INTEGER NOT NULL, status INTEGER NOT NULL, type INTEGER NOT NULL,
    reply TEXT NOT NULL, cname INTEGER NOT NULL, n INTEGER NOT NULL, ms_sum REAL NOT NULL,
    PRIMARY KEY (slot, status, type, reply, cname)) WITHOUT ROWID;
-- out = davon musste Rhiza ins Internet (ab Root/weitergeleitet) – Übersicht „rein : raus“
CREATE TABLE IF NOT EXISTS stat_name (hour INTEGER NOT NULL, name TEXT NOT NULL, blocked INTEGER NOT NULL,
    n INTEGER NOT NULL, out INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (hour, name, blocked)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stat_client (slot INTEGER NOT NULL, client TEXT NOT NULL, blocked INTEGER NOT NULL,
    n INTEGER NOT NULL, PRIMARY KEY (slot, client, blocked)) WITHOUT ROWID;
"""


def _reply(rcode: int, answer: str) -> str:
    """Antworttyp wie REPLY_SQL – beim Zählen in Python."""
    if rcode:
        return {3: "NXDOMAIN", 2: "SERVFAIL", 5: "REFUSED", 4: "NOTIMP"}.get(rcode, "OTHER")
    if not answer:
        return "NODATA"
    if answer.startswith("CNAME "):
        return "CNAME"
    if answer.startswith(("A ", "AAAA ")):
        return "IP"
    return "DOMAIN" if answer.startswith("PTR ") else "OTHER"


def anonymize(client: str) -> str:
    """IPv4 a.b.c.d -> a.b.c.0, IPv6 -> /48 (letzte 80 Bit 0) – wie AdGuard. Client-IDs (DoT) bleiben."""
    try:
        a = ipaddress.ip_address(client)
    except ValueError:
        return client
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False).network_address)


class IgnoreList:
    """Ignorierte Domains: `x.de` genau, `*.x.de` nur Subdomains, `||x.de^` x.de und alle Subdomains, `#` Kommentar."""

    def __init__(self, lines=()):
        self.exact, self.suffix, self.lines = set(), [], []
        for raw in lines:
            ln = str(raw).strip().lower()
            if not ln or ln.startswith("#"):
                continue
            self.lines.append(ln)
            if ln.startswith("||") and ln.endswith("^"):
                d = ln[2:-1].rstrip(".")
                self.exact.add(d)
                self.suffix.append("." + d)
            elif ln.startswith("*."):
                self.suffix.append(ln[1:].rstrip("."))
            else:
                self.exact.add(ln.rstrip("."))
        self.suffix = tuple(self.suffix)

    def __bool__(self):
        return bool(self.exact or self.suffix)

    def match(self, name: str) -> bool:
        return name in self.exact or (bool(self.suffix) and name.endswith(self.suffix))


def check_ignore(text) -> list[str]:
    """Zeilen prüfen (Oberfläche) -> gültige Zeilen; ValueError mit Zeilennummer."""
    import re
    out = []
    lines = text if isinstance(text, list) else str(text or "").splitlines()
    for i, raw in enumerate(lines, 1):
        ln = str(raw).strip()
        if not ln or ln.startswith("#"):
            continue
        d = ln.lower()
        core = d[2:-1] if d.startswith("||") and d.endswith("^") else d[2:] if d.startswith("*.") else d
        if not re.fullmatch(r"([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.?", core):
            raise ValueError(f"Zeile {i}: „{ln}“ – erlaubt: x.de, *.x.de, ||x.de^")
        out.append(ln)
    return out


def _answer_text(rrsets, limit: int = 4) -> str:
    out = []
    for rr in rrsets:
        for rd in rr:
            out.append(f"{dns.rdatatype.to_text(rr.rdtype)} {rd.to_text()}")
            if len(out) >= limit:
                return ", ".join(out) + " …"
    return ", ".join(out)


# Echter Absender (absender.py): so lange zählt eine Meldung. UDP kurz, weil Ports schnell neu vergeben werden.
ORIGIN_MAX = {"tcp": 86400.0, "udp": 600.0}
ORIGIN_SILENT = 45.0             # länger nichts gehört: nichts mehr zuordnen – lieber leer als falsch
ORIGIN_WAIT = 1.5                # so lange warten Zeilen im Puffer auf die Meldung (kommt zeitgleich mit der Anfrage)


class _Batch(list):
    """Puffer aus take(): Zeilen fürs Protokoll + Upstream-Zählung (.up)."""
    up: dict | None = None


def private(path: str, *extra: str) -> None:
    """Datei nur für den Eigentümer (0600) – Protokoll/Schatten/Cache enthalten Geräte und Namen. Fehlt sie, leer anlegen
    (SQLite gibt -wal/-shm dieselben Rechte wie der Hauptdatei). extra = Endungen, die nur angepasst werden, wenn da."""
    if not path or path == ":memory:":
        return
    try:
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        os.chmod(path, 0o600)
    except OSError:
        return
    for ext in extra:
        try:
            os.chmod(path + ext, 0o600)
        except OSError:
            pass


class QueryLog:
    def __init__(self, path: str, days: int = 30, clock=time.time):
        self.path, self.days, self.clock = path, days, clock
        private(path, "-wal", "-shm", "-journal")
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(_SCHEMA)
        if self.db.execute("PRAGMA user_version").fetchone()[0] < 1:   # ältere Datei: einmal nachtragen
            self.db.execute("INSERT OR REPLACE INTO clients SELECT client, max(ts) FROM queries GROUP BY client")
            self.db.execute("PRAGMA user_version = 1")
            self.db.commit()
        if self.db.execute("PRAGMA user_version").fetchone()[0] < 2:   # Statistik aus dem vorhandenen Protokoll
            self._migrate_stats()
        if self.db.execute("PRAGMA user_version").fetchone()[0] < 3:   # stat_name.out nachtragen
            self._migrate_out()
        if self.db.execute("PRAGMA user_version").fetchone()[0] < 4:   # Spalte queries.origin
            self._migrate_origin()

        # Schreiben über eine eigene Verbindung – der Dienst schreibt im Hintergrund-Thread (WAL:
        # Lesen läuft parallel weiter). Gemessen (OPNsense/ZFS): ein Commit im DNS-Thread hielt
        # die Event-Loop bis 67 ms an.
        self.wdb = self.db if path == ":memory:" else sqlite3.connect(path, check_same_thread=False)
        self._wlock = threading.Lock()
        # Lesen (Auswertungen der API) in Arbeits-Threads, je Thread eine eigene Verbindung –
        # die 30-Tage-Auswertung dauert 3,6 s, im DNS-Thread stünde DNS so lange still.
        self._local = threading.local()
        self._readers: list[sqlite3.Connection] = []
        # gemerkte Trefferzahlen fürs Query-Log: Bedingung -> (höchste id, Zahl); nur neue Zeilen kommen dazu
        self._counts: dict[tuple, tuple[int, int]] = {}
        self._gen = 0                                      # steigt bei jedem Löschen -> gemerkte Zahlen ungültig
        self._count_lock = threading.Lock()
        self._buf: list[tuple] = []
        self._up: dict[tuple[int, str], list] = {}         # (Stunde, IP) -> [n, Ausfälle, ms-Summe, ms-min]
        self._st: tuple[dict, dict, dict] = ({}, {}, {})   # Statistik-Summen bis zum nächsten Schreiben
        # Einstellungen (configure): Protokoll/Statistik an, Aufbewahrung in Stunden, ignorierte Domains, anonym
        self.log_on = self.stats_on = True
        self.anon = False
        self.log_hours = self.stats_hours = days * 24
        self.log_ignore = self.stats_ignore = IgnoreList()
        self.origin_on = False                             # echter Absender: an (kv absender)
        self._reporters: dict[str, float] = {}             # Adressen, für die jemand meldet -> letzte Meldung

    def _migrate_stats(self) -> None:
        """Einmal: Statistik-Tabellen aus dem vorhandenen Protokoll füllen (gesperrt – nur ein Prozess macht es)."""
        self.db.execute("BEGIN IMMEDIATE")
        if self.db.execute("PRAGMA user_version").fetchone()[0] >= 2:
            self.db.rollback()
            return
        blocked = _codes(BLOCKED)
        self.db.execute(f"""INSERT OR REPLACE INTO stat_slot SELECT CAST(ts / 600 AS INTEGER) s, status, type,
            {REPLY_SQL} r, (status IN ({blocked}) AND reason LIKE '%(CNAME %') c, count(*), coalesce(sum(ms), 0)
            FROM queries GROUP BY s, status, type, r, c""")
        self.db.execute(f"""INSERT OR REPLACE INTO stat_name (hour, name, blocked, n) SELECT
            CAST(ts / 3600 AS INTEGER) h, name, status IN ({blocked}) b, count(*) FROM queries GROUP BY h, name, b""")
        self.db.execute(f"""INSERT OR REPLACE INTO stat_client SELECT CAST(ts / 600 AS INTEGER) s, client,
            status IN ({blocked}) b, count(*) FROM queries GROUP BY s, client, b""")
        self.db.execute("PRAGMA user_version = 2")
        self.db.commit()

    def _migrate_out(self) -> None:
        """Einmal: Spalte stat_name.out anlegen und aus dem vorhandenen Protokoll füllen (gesperrt wie oben)."""
        self.db.execute("BEGIN IMMEDIATE")
        if self.db.execute("PRAGMA user_version").fetchone()[0] >= 3:
            self.db.rollback()
            return
        if "out" not in [r[1] for r in self.db.execute("PRAGMA table_info(stat_name)")]:
            self.db.execute("ALTER TABLE stat_name ADD COLUMN out INTEGER NOT NULL DEFAULT 0")
        self.db.execute(f"""UPDATE stat_name SET out = o.c FROM (SELECT CAST(ts / 3600 AS INTEGER) h, name, count(*) c
            FROM queries WHERE status IN ({_codes(FORWARDED)}) GROUP BY h, name) o
            WHERE stat_name.hour = o.h AND stat_name.name = o.name AND stat_name.blocked = 0""")
        self.db.execute("PRAGMA user_version = 3")
        self.db.commit()

    def _migrate_origin(self) -> None:
        """Einmal: Spalte queries.origin anlegen (nur ein Eintrag im Schema, auch bei Millionen Zeilen sofort fertig)."""
        self.db.execute("BEGIN IMMEDIATE")
        if "origin" not in [r[1] for r in self.db.execute("PRAGMA table_info(queries)")]:
            self.db.execute("ALTER TABLE queries ADD COLUMN origin TEXT")
        self.db.execute("PRAGMA user_version = 4")
        self.db.commit()

    # ------------------------------------------------------------- Echter Absender (absender.py)
    def set_origins(self, ip: str, entries, reset: bool = False) -> None:
        """Meldung von `ip`: entries = [(tcp|udp, Port dort, „echte IP:Port“, Zeit)]; reset = alles Bisherige vergessen."""
        with self._wlock:
            if reset:
                self.wdb.execute("DELETE FROM origin WHERE k LIKE ? OR k LIKE ?", (f"tcp {ip} %", f"udp {ip} %"))
            now = self.clock()
            self.wdb.executemany("INSERT INTO origin VALUES (?,?,?,?) ON CONFLICT(k) DO UPDATE SET "
                                 "ts = CASE WHEN real = excluded.real THEN min(ts, excluded.ts) ELSE excluded.ts END, "
                                 "real = excluded.real, seen = excluded.seen",
                                 [(f"{proto} {ip} {port}", real, ts, now) for proto, port, real, ts in entries]
                                 + [(f"beat {ip}", "", now, now)])
            self.wdb.commit()
        self._reporters = {**self._reporters, ip: now}

    def clear_origins(self) -> None:
        with self._wlock:
            self.wdb.execute("DELETE FROM origin")
            self.wdb.commit()
        self._reporters = {}

    def _origins(self, buf) -> list[str | None]:
        """Echter Absender je Zeile – None, wenn es keine frische, eindeutige Meldung gibt. Im Schreib-Thread (_wlock)."""
        beats = {k[5:]: ts for k, ts in self.wdb.execute("SELECT k, seen FROM origin WHERE k >= 'beat ' AND k < 'beat!'")}
        self._reporters = beats
        out = []
        for row in buf:
            ts, via = row[0], row[9]
            real = None
            if via is not None and ts <= beats.get(via[1], -1e18) + ORIGIN_SILENT:
                hit = self.wdb.execute("SELECT real, ts, seen FROM origin WHERE k = ?", (f"{via[0]} {via[1]} {via[2]}",)).fetchone()
                if hit is not None and hit[1] - 2 <= ts <= hit[2] + ORIGIN_MAX[via[0]]:
                    real = anonymize(hit[0].rpartition(":")[0].strip("[]")) if self.anon else hit[0]
            out.append(real)
        return out

    def configure(self, d: dict) -> None:
        """Einstellungen aus der Oberfläche (kv logging) – wirkt ab der nächsten Anfrage."""
        self.log_on, self.stats_on = bool(d.get("log_enabled", True)), bool(d.get("stats_enabled", True))
        self.anon = bool(d.get("anonymize", False))
        self.log_hours = float(d.get("log_hours") or self.days * 24)
        self.stats_hours = float(d.get("stats_hours") or self.days * 24)
        self.log_ignore, self.stats_ignore = IgnoreList(d.get("log_ignore", [])), IgnoreList(d.get("stats_ignore", []))

    # ------------------------------------------------------------- Schreiben
    def add(self, client: str, name, qtype: int, status: str, rcode: int, answer, ms: float,
            reason: str = "", via: tuple | None = None) -> None:
        """via = (tcp|udp, IP, Port), woher das Paket kam – daraus wird beim Schreiben der echte Absender."""
        n = (name.to_text() if isinstance(name, dns.name.Name) else str(name)).lower().rstrip(".") or "."
        log = self.log_on and not (self.log_ignore and self.log_ignore.match(n))
        stat = self.stats_on and not (self.stats_ignore and self.stats_ignore.match(n))
        if not (log or stat):
            return
        if self.anon:
            client = anonymize(client)
        ts, code, text = self.clock(), _CODE.get(status, _CODE["error"]), _answer_text(answer)
        if log:
            self._buf.append((ts, client, n, int(qtype), code, int(rcode), text, round(ms, 2), reason or None,
                              via if self.origin_on else None))
        if stat:
            blk = status in BLOCKED
            slot, hour = int(ts // 600), int(ts // 3600)
            k = (slot, code, int(qtype), _reply(int(rcode), text), int(blk and "(CNAME " in (reason or "")))
            a = self._st[0].get(k)
            if a is None:
                self._st[0][k] = [1, ms]
            else:
                a[0] += 1
                a[1] += ms
            kn, kc = (hour, n, int(blk)), (slot, client, int(blk))
            b = self._st[1].get(kn)
            if b is None:
                b = self._st[1][kn] = [0, 0]
            b[0] += 1
            b[1] += status in FORWARDED
            self._st[2][kc] = self._st[2].get(kc, 0) + 1

    def add_upstream(self, ip: str, rtt: float | None) -> None:
        """Eine Anfrage nach draußen (vom Resolver, im DNS-Thread). rtt None = keine Antwort."""
        key = (int(self.clock() // 3600), ip)
        a = self._up.get(key)
        if a is None:
            a = self._up[key] = [0, 0, 0.0, None]
        a[0] += 1
        if rtt is None:
            a[1] += 1
        else:
            ms = rtt * 1000
            a[2] += ms
            a[3] = ms if a[3] is None or ms < a[3] else a[3]

    def take(self, everything: bool = False) -> list[tuple]:
        """Puffer übernehmen (im DNS-Thread, wo auch add() läuft). Ganz frische Zeilen, auf deren echten Absender noch
        gewartet wird, bleiben bis zum nächsten Mal liegen (samt allem danach – die Reihenfolge bleibt)."""
        keep: list[tuple] = []
        if self.origin_on and self._reporters and not everything:
            young = self.clock() - ORIGIN_WAIT
            i = next((i for i, r in enumerate(self._buf) if r[0] > young and r[9] is not None and r[9][1] in self._reporters), None)
            if i is not None:
                keep = self._buf[i:]
                del self._buf[i:]
        buf, self._buf = _Batch(self._buf), keep
        buf.up, self._up = self._up, {}
        buf.st, self._st = self._st, ({}, {}, {})
        return buf

    def write(self, buf: list[tuple]) -> int:
        """Puffer auf die Platte – darf in einem anderen Thread laufen."""
        st = getattr(buf, "st", None)
        if st and any(st):
            with self._wlock:
                self.wdb.executemany("INSERT INTO stat_slot VALUES (?,?,?,?,?,?,?) ON CONFLICT(slot, status, type, "
                                     "reply, cname) DO UPDATE SET n = n + excluded.n, ms_sum = ms_sum + excluded.ms_sum",
                                     [(*k, a[0], a[1]) for k, a in st[0].items()])
                self.wdb.executemany("INSERT INTO stat_name VALUES (?,?,?,?,?) ON CONFLICT(hour, name, blocked) "
                                     "DO UPDATE SET n = n + excluded.n, out = out + excluded.out",
                                     [(*k, *v) for k, v in st[1].items()])
                self.wdb.executemany("INSERT INTO stat_client VALUES (?,?,?,?) ON CONFLICT(slot, client, blocked) "
                                     "DO UPDATE SET n = n + excluded.n", [(*k, v) for k, v in st[2].items()])
                self.wdb.commit()
        up = getattr(buf, "up", None)
        if up:
            with self._wlock:
                self.wdb.executemany(
                    "INSERT INTO upstream VALUES (?,?,?,?,?,?) ON CONFLICT(hour, ip) DO UPDATE SET "
                    "n = n + excluded.n, fails = fails + excluded.fails, ms_sum = ms_sum + excluded.ms_sum, "
                    "ms_min = CASE WHEN ms_min IS NULL OR excluded.ms_min < ms_min THEN coalesce(excluded.ms_min, ms_min) "
                    "ELSE ms_min END", [(h, ip, *a) for (h, ip), a in up.items()])
                self.wdb.commit()
        if buf:
            with self._wlock:
                real = self._origins(buf) if any(r[9] is not None for r in buf) else [None] * len(buf)
                self.wdb.executemany("INSERT INTO queries (ts, client, name, type, status, rcode, answer, ms, "
                                     "reason, origin) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                     [(*r[:9], o) for r, o in zip(buf, real)])
                last: dict[str, float] = {}
                for row in buf:
                    if row[0] > last.get(row[1], -1.0):
                        last[row[1]] = row[0]
                self.wdb.executemany("INSERT INTO clients VALUES (?,?) ON CONFLICT(client) "
                                     "DO UPDATE SET last = max(last, excluded.last)", last.items())
                self.wdb.commit()
        return len(buf)

    def flush(self) -> int:
        return self.write(self.take())

    def prune(self) -> int:
        """Protokoll nach log_hours, Statistik (und Upstream-Summen der Weltkarte) nach stats_hours löschen."""
        with self._wlock:
            now = self.clock()
            cutoff = now - self.log_hours * 3600
            cur = self.wdb.execute("DELETE FROM queries WHERE ts < ?", (cutoff,))
            self.wdb.execute("DELETE FROM clients WHERE last < ?", (cutoff,))
            self.wdb.execute("DELETE FROM origin WHERE seen < ?", (now - ORIGIN_MAX["tcp"],))
            sc = now - self.stats_hours * 3600
            self.wdb.execute("DELETE FROM upstream WHERE hour < ?", (int(sc // 3600),))
            self.wdb.execute("DELETE FROM stat_slot WHERE slot < ?", (int(sc // 600),))
            self.wdb.execute("DELETE FROM stat_name WHERE hour < ?", (int(sc // 3600),))
            self.wdb.execute("DELETE FROM stat_client WHERE slot < ?", (int(sc // 600),))
            self.wdb.commit()
            if cur.rowcount:
                self._forget_counts()
        return cur.rowcount

    def clear(self, what: str) -> None:
        """„Abfrageprotokolle leeren“ (log) bzw. „Statistiken leeren“ (stats)."""
        tables = {"log": ("queries", "clients"), "stats": ("stat_slot", "stat_name", "stat_client", "upstream")}[what]
        with self._wlock:
            for t in tables:
                self.wdb.execute(f"DELETE FROM {t}")
            self.wdb.commit()
            self._forget_counts()

    def _r(self) -> sqlite3.Connection:
        """Lese-Verbindung des aktuellen Threads (WAL: viele Leser neben dem Schreiber)."""
        if self.path == ":memory:":
            return self.db
        c = getattr(self._local, "db", None)
        if c is None:
            c = sqlite3.connect(self.path, check_same_thread=False)
            c.execute("PRAGMA query_only=1")
            self._local.db = c
            with self._wlock:
                self._readers.append(c)
        return c

    # Zählen: 3,6 Mio. Zeilen dauerten auf der OPNsense 340 ms, je Abruf des Query-Logs zweimal (16.12.2026). Zeilen ändern
    # sich nie und die id steigt – darum genügt es, seit dem letzten Mal dazugekommene Zeilen zu zählen.
    def _forget_counts(self) -> None:
        with self._count_lock:
            self._gen += 1
            self._counts.clear()

    def _count(self, where: list[str], args: list, upto: int | None = None) -> int:
        """Zeilen, die alle Bedingungen erfüllen (upto: nur bis zu dieser id – „Ältere laden“)."""
        key = (tuple(where), tuple(args))
        with self._count_lock:
            gen, (last, n) = self._gen, self._counts.get(key, (0, 0))
        cond = where + (["id > ?"] if last else [])
        w = " WHERE " + " AND ".join(cond) if cond else ""
        # eine Anweisung = ein Stand: Zahl und höchste id passen auch zusammen, wenn gerade geschrieben wird
        new, top = self._r().execute(f"SELECT count(*), (SELECT max(id) FROM queries) FROM queries{w}",
                                     args + ([last] if last else [])).fetchone()
        n, top = n + new, top or 0
        with self._count_lock:
            if gen == self._gen:
                self._counts.pop(key, None)                # zuletzt benutzt ans Ende
                self._counts[key] = (top, n)
                while len(self._counts) > 32:
                    self._counts.pop(next(iter(self._counts)))
        if upto is not None and upto < top:
            w = " WHERE " + " AND ".join(where + ["id > ?", "id <= ?"])
            n -= self._r().execute(f"SELECT count(*) FROM queries{w}", args + [upto, top]).fetchone()[0]
        return n

    def warm(self) -> None:
        """Gesamtzahl vorab zählen (Arbeits-Thread, nach dem Aufräumen) – sonst wartet der nächste Aufruf der Seite darauf."""
        self._count([], [])

    def earliest(self) -> float | None:
        return self._r().execute("SELECT min(ts) FROM queries").fetchone()[0]

    def close(self) -> None:
        self.write(self.take(everything=True))
        for c in self._readers:
            c.close()
        if self.wdb is not self.db:
            self.wdb.close()
        self.db.close()

    # ------------------------------------------------------------- Lesen
    _COLS = f"id, ts, client, name, type, status, rcode, answer, ms, reason, {REPLY_SQL}, origin"

    @staticmethod
    def _row(r) -> dict:
        return {"id": r[0], "ts": r[1], "client": r[2], "name": r[3], "type": dns.rdatatype.to_text(r[4]),
                "status": STATUS[r[5]], "rcode": dns.rcode.to_text(r[6]), "answer": r[7] or "",
                "ms": r[8], "reason": r[9] or "", "reply": r[10], "origin": r[11]}

    def search(self, limit: int = 100, offset: int = 0, cursor: int | None = None,
               since: float | None = None, until: float | None = None, domain: str | None = None,
               client: str | None = None, qtype: int | None = None, statuses=None,
               reply: str | None = None, text: str | None = None,
               text_clients=()) -> tuple[list[dict], int, int]:
        """Für /api/queries: Platzhalter * in domain/client. text = Teil von Domain oder Client (IP/Client-ID),
        text_clients = Clients, deren Gerätename passt. -> (Zeilen, gefiltert, gesamt)."""
        where, args = [], []
        if text:
            pat = _like(text if "*" in text else f"*{text}*")
            cond = "name LIKE ? ESCAPE '\\' OR client LIKE ? ESCAPE '\\'"
            args += [pat, pat]
            if text_clients:
                cond += f" OR client IN ({','.join('?' * len(text_clients))})"
                args += list(text_clients)
            if text.strip("0123456789.:") == "":       # Teil einer IP: auch der echte Absender
                cond += " OR origin LIKE ?"
                args.append(f"{text}%")
            where.append(f"({cond})")
        for col, val in (("name", domain), ("client", client)):
            if val:
                if "*" in val:
                    where.append(f"{col} LIKE ? ESCAPE '\\'")
                    args.append(_like(val))
                else:
                    where.append(f"{col} = ?")
                    args.append(val.lower().rstrip("."))
        if qtype is not None:
            where.append("type = ?")
            args.append(int(qtype))
        if statuses:
            where.append(f"status IN ({_codes(statuses)})")
        if reply:
            where.append(f"({REPLY_SQL}) = ?")
            args.append(reply.upper())
        for cond, val in (("ts >= ?", since), ("ts < ?", until)):
            if val is not None:
                where.append(cond)
                args.append(val)
        filtered = self._count(where, args, cursor) if where or cursor is not None else None
        total = self._count([], [])                        # danach: „gefiltert“ ist nie größer als „gesamt“
        if filtered is None:
            filtered = total
        if cursor is not None:
            where.append("id <= ?")
            args.append(cursor)
        w = " WHERE " + " AND ".join(where) if where else ""
        rows = self._r().execute(f"SELECT {self._COLS} FROM queries{w} ORDER BY id DESC LIMIT ? OFFSET ?",
                               args + [limit, offset]).fetchall()
        return [self._row(r) for r in rows], filtered, total

    # Auswertungen (Übersicht, Pi-hole-API) aus der Statistik, nicht aus dem Protokoll
    @staticmethod
    def _since(since: float | None, per: int) -> int:
        return int(since // per) if since is not None else -1

    def stats(self, since: float | None = None) -> dict:
        """Zählungen für /api/stats/summary: Status, Typen, Antworttypen, Namen, Clients."""
        r, s = self._r(), self._since(since, 600)
        by, types, replies, via, n_up, ms_up = {}, {}, {}, {}, 0, 0.0
        for status, typ, reply, cname, n, ms in r.execute(
                "SELECT status, type, reply, cname, sum(n), sum(ms_sum) FROM stat_slot WHERE slot >= ? "
                "GROUP BY status, type, reply, cname", (s,)):
            by[status] = by.get(status, 0) + n
            t = dns.rdatatype.to_text(typ)
            types[t] = types.get(t, 0) + n
            replies[reply] = replies.get(reply, 0) + n
            if cname:
                via[STATUS[status]] = via.get(STATUS[status], 0) + n
            if status in (_CODE["upstream"], _CODE["forward"]):
                n_up, ms_up = n_up + n, ms_up + ms
        names = r.execute("SELECT count(DISTINCT name) FROM stat_name WHERE hour >= ?",
                          (self._since(since, 3600),)).fetchone()[0]
        clients = r.execute("SELECT count(DISTINCT client) FROM stat_client WHERE slot >= ?", (s,)).fetchone()[0]
        return {"by_status": {x: by.get(_CODE[x], 0) for x in STATUS}, "types": types, "replies": replies,
                "unique_domains": names, "clients": clients, "upstream_ms": ms_up / n_up if n_up else 0.0,
                "via_cname": via}

    def known_clients(self) -> list[str]:
        """Alle Clients im Protokoll (Tabelle clients, klein) – für die Suche nach Gerätenamen."""
        return [r[0] for r in self._r().execute("SELECT client FROM clients")]

    def clients_total(self) -> int:
        """Verschiedene Clients in der ganzen Statistik."""
        return self._r().execute("SELECT count(DISTINCT client) FROM stat_client").fetchone()[0]

    def upstream_totals(self, since: float) -> dict:
        """Fragen nach draußen (an Nameserver/Upstreams, je Paket inkl. Wiederholung) seit `since` (stundengenau)."""
        n, fails, servers = self._r().execute(
            "SELECT coalesce(sum(n), 0), coalesce(sum(fails), 0), count(DISTINCT ip) FROM upstream WHERE hour >= ?",
            (int(since // 3600),)).fetchone()
        return {"n": n, "fails": fails, "servers": servers}

    def history(self, since: float, until: float, step: int = 600) -> list[dict]:
        step = max(600, step // 600 * 600)
        start = int(since // step * step)
        k = step // 600
        rows = {int(b) * step: (t, c, bl, f) for b, t, c, bl, f in self._r().execute(
            f"""SELECT slot / {k} b, sum(n), sum(n * (status IN ({_codes(CACHED)}))),
                       sum(n * (status IN ({_codes(BLOCKED)}))), sum(n * (status IN ({_codes(FORWARDED)})))
                FROM stat_slot WHERE slot >= ? AND slot < ? GROUP BY b""", (start // 600, int(until // 600) + 1))}
        out = []
        for b in range(start, int(until) + 1, step):
            t, c, bl, f = rows.get(b, (0, 0, 0, 0))
            out.append({"timestamp": b, "total": t, "cached": c, "blocked": bl, "forwarded": f})
        return out

    _SERIES = ("total", "cache", "out", "local", "blocked", "nx", "fail")

    def timeline(self, lo: float | None = None, hi: float | None = None, step: int = 3600) -> dict:
        """Verlauf für die Übersicht, Fenster [lo, hi) – dazu je eine Fensterbreite davor und danach, damit Schieben sofort
        Werte zeigt. Je Zeitschritt alle Reihen: cache | out (ab Root/weitergeleitet) | local | blocked teilen die Anfragen
        auf; nx (NXDOMAIN) und fail (SERVFAIL) sind Antworten quer dazu, ohne Gesperrtes. Schritte unter 10 min aus dem
        Protokoll, sonst aus der Statistik (10-Minuten-Summen) – reicht das Protokoll nicht so weit zurück, gilt 10 min.
        Schritte vor dem ersten Eintrag: total None (keine Daten) statt 0. clients = Geräte im Fenster."""
        r, now = self._r(), self.clock()
        hi = now if hi is None else min(hi, now)
        lo = hi - 86400 if lo is None else lo
        if step not in STEPS or not hi > lo >= 0:
            raise ValueError("Zeitraum oder Schritt ungültig")
        log_from = r.execute("SELECT min(ts) FROM queries").fetchone()[0] if self.log_on else None
        data_from = r.execute("SELECT min(slot) * 600 FROM stat_slot").fetchone()[0]
        if step < 600 and (log_from is None or lo < log_from - 600 and (data_from or log_from) < log_from - 600):
            step = 600
        if (hi - lo) / step > 400:
            raise ValueError("Zu viele Zeitschritte – größeren Schritt wählen")
        log = step < 600
        table, col, unit, n, nx, fail, first = (("queries", "ts", 1, "1", "rcode = 3", "rcode = 2", log_from) if log else
                                                ("stat_slot", "slot", 600, "n", "reply = 'NXDOMAIN'", "reply = 'SERVFAIL'", data_from))
        free = f"status NOT IN ({_codes(BLOCKED)})"
        parts = [f"status IN ({_codes(x)})" for x in (("cache", "stale"), FORWARDED, ("local", "special", "rewritten"), BLOCKED)]
        parts += [f"{nx} AND {free}", f"{fail} AND {free}"]
        sql = (f"SELECT coalesce(sum({n}), 0), " + ", ".join(f"coalesce(sum({n} * ({p})), 0)" for p in parts)
               + f" FROM {table} WHERE {col} >= ? AND {col} < ?")
        points = []
        edges = step_edges(max(0, lo - (hi - lo)), min(now + 1, hi + (hi - lo)), step)
        for a, b in zip(edges, edges[1:]):
            row = (None,) if first is None or b <= first else r.execute(sql, (a // unit, b // unit)).fetchone()
            points.append({"ts": a, "end": b, **dict(zip(self._SERIES, row))})
        ctab, ccol, cu = ("queries", "ts", 1) if log else ("stat_client", "slot", 600)
        clients = r.execute(f"SELECT count(DISTINCT client) FROM {ctab} WHERE {ccol} >= ? AND {ccol} < ?",
                            (int(lo // cu), -int(-(now + 1 if hi == now else hi) // cu))).fetchone()[0]
        return {"from": lo, "to": hi, "step": step, "now": now, "points": points, "clients": clients, "data_from": data_from,
                "log_from": log_from, "keep_hours": self.stats_hours, "stats_on": self.stats_on}

    def client_history(self, since: float, until: float, step: int = 600, n: int = 20):
        """Top-n-Clients und je Zeitschritt ihre Anfragen; der Rest als 0.0.0.0 ("andere")."""
        step = max(600, step // 600 * 600)
        k = step // 600
        lo, hi = int(since // 600), int(until // 600) + 1
        totals = dict(self._r().execute("SELECT client, sum(n) FROM stat_client WHERE slot >= ? AND slot < ? "
                                        "GROUP BY client", (lo, hi)))
        top = [c for c, _ in sorted(totals.items(), key=lambda x: -x[1])[:n]]
        start = int(since // step * step)
        buckets: dict[int, dict[str, int]] = {}
        for b, c, cnt in self._r().execute(
                f"SELECT slot / {k} b, client, sum(n) FROM stat_client WHERE slot >= ? AND slot < ? GROUP BY b, client",
                (lo, hi)):
            key = c if c in top else "0.0.0.0"
            d = buckets.setdefault(int(b) * step, {})
            d[key] = d.get(key, 0) + cnt
        keys = top + (["0.0.0.0"] if len(totals) > len(top) else [])
        hist = [{"timestamp": b, "data": {x: buckets.get(b, {}).get(x, 0) for x in keys}}
                for b in range(start, int(until) + 1, step)]
        others = sum(v for c, v in totals.items() if c not in top)
        return top, {c: totals.get(c, 0) for c in top}, others, hist

    def top(self, col: str, since: float | None, count: int, blocked: bool | None = None,
            out: bool = False, by_out: bool = False) -> list[tuple]:
        """Häufigste Werte von name/client; blocked True/False/None = nur gesperrt/nur erlaubt/alle.
        out=True (nur name): dazu, wie oft davon ins Internet gefragt wurde -> (name, n, raus);
        by_out=True: nach „raus“ sortiert statt nach Anzahl."""
        assert col in ("name", "client")
        table, unit, tcol = ("stat_name", 3600, "hour") if col == "name" else ("stat_client", 600, "slot")
        where, args = [f"{tcol} >= ?"], [self._since(since, unit)]
        if blocked is not None:
            where.append("blocked = ?")
            args.append(int(blocked))
        return [tuple(r) for r in self._r().execute(
            f"SELECT {col}, sum(n) c{', sum(out)' if out and col == 'name' else ''} FROM {table} WHERE {' AND '.join(where)} GROUP BY {col} "
            f"ORDER BY {'sum(out) DESC, ' if by_out and col == 'name' else ''}c DESC, {col} LIMIT ?", args + [count])]

    def cross(self, by: str, value: str, since: float | None, count: int) -> list[tuple]:
        """Aus dem Protokoll (nicht der Statistik – die hat Name × Client nicht): by="name" -> welche Clients diesen
        Namen fragten, by="client" -> wohin dieser Client fragte. -> [(wert, anfragen, davon gefiltert)]"""
        assert by in ("name", "client")
        other = "client" if by == "name" else "name"
        where, args = [f"{by} = ?"], [value]
        if since is not None:
            where.append("ts >= ?")
            args.append(since)
        return [tuple(r) for r in self._r().execute(
            f"SELECT {other}, count(*) c, sum(status IN ({_codes(BLOCKED)})) b FROM queries "
            f"WHERE {' AND '.join(where)} GROUP BY {other} ORDER BY c DESC, {other} LIMIT ?", args + [count])]

    def recent_blocked(self, n: int = 1) -> list[str]:
        return [r[0] for r in self._r().execute(
            f"SELECT name FROM queries WHERE status IN ({_codes(BLOCKED)}) ORDER BY id DESC LIMIT ?", (n,))]

    def query(self, limit: int = 100, client: str | None = None, name: str | None = None,
              status: list[str] | str | None = None, since: float | None = None,
              until: float | None = None, before_id: int | None = None) -> list[dict]:
        """Neueste zuerst. name = Teilstring, status = ein oder mehrere Status-Namen."""
        where, args = [], []
        if client:
            where.append("client = ?")
            args.append(client)
        if name:
            where.append("name LIKE ? ESCAPE '\\'")
            args.append("%" + name.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        if status:
            codes = [_CODE[s] for s in ([status] if isinstance(status, str) else status)]
            where.append(f"status IN ({','.join('?' * len(codes))})")
            args += codes
        if since is not None:
            where.append("ts >= ?")
            args.append(since)
        if until is not None:
            where.append("ts < ?")
            args.append(until)
        if before_id is not None:
            where.append("id < ?")
            args.append(before_id)
        sql = ("SELECT id, ts, client, name, type, status, rcode, answer, ms, reason FROM queries"
               + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?")
        rows = self._r().execute(sql, args + [limit]).fetchall()
        return [{"id": r[0], "ts": r[1], "client": r[2], "name": r[3], "type": dns.rdatatype.to_text(r[4]),
                 "status": STATUS[r[5]], "rcode": dns.rcode.to_text(r[6]), "answer": r[7] or "",
                 "ms": r[8], "reason": r[9] or ""} for r in rows]

    def summary(self, since: float | None = None, top: int = 10) -> dict:
        """Zahlen für Übersicht/CLI aus der Statistik; ohne since: alles."""
        st = self.stats(since)
        by_status = st["by_status"]
        resolved = by_status["cache"] + by_status["upstream"] + by_status["forward"]
        return {
            "total": sum(by_status.values()),
            "blocked": sum(by_status[s] for s in BLOCKED),
            "by_status": by_status,
            "cache_ratio": round(by_status["cache"] / resolved, 3) if resolved else 0.0,
            "top_domains": self.top("name", since, top, False),
            "top_blocked": self.top("name", since, top, True),
            "top_clients": self.top("client", since, top),
            "clients": st["clients"],
        }

def format_rows(rows: list[dict]) -> str:
    """Tabelle für `rhiza queries` – älteste oben."""
    lines = []
    for r in reversed(rows):
        t = time.strftime("%d.%m. %H:%M:%S", time.localtime(r["ts"]))
        detail = r["reason"] or r["answer"]
        lines.append(f"{t}  {r['client']:<15} {r['type']:<5} {r['name']:<40} {r['status']:<9} "
                     f"{r['rcode']:<8} {r['ms']:>7.1f} ms  {detail}")
    return "\n".join(lines)
