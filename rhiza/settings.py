"""Einstellungen aus der Oberfläche – getrennt von der TOML-Grundkonfiguration.

Die TOML-Datei bleibt die Basis. Was in der Oberfläche eingestellt wird, liegt hier: Filterlisten (nur http/https –
Rhiza läuft als root, ein Dateipfad aus der Oberfläche könnte sonst beliebige Dateien lesen), eigene Regeln, Gruppen,
Umschreibungen, Zeiten, Zugänge …

Gespeichert als XML (xmlstore.py, seit 18.11.2026 –): auf der OPNsense
im Knoten OPNsense/rhiza/settings der config.xml (Sicherung, Verlauf, Wiederherstellen wie jede OPNsense-Einstellung),
sonst in einer eigenen Datei neben `settings_db` (<name>.xml). Gelesen wird aus dem Speicher; Änderungen anderer
(Helfer-Prozesse sehen die des Hauptprozesses, OPNsense stellt eine Sicherung wieder her) erkennt `refresh()` an der
Datei. Die alte SQLite-Datei settings.db wird beim ersten Start einmal übernommen und bleibt liegen.
"""

from __future__ import annotations

import atexit
import copy
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
import xml.etree.ElementTree as ET

from .lists import is_url
from .xmlstore import FileStore, OpnsenseStore, dump, parse

log = logging.getLogger("rhiza.settings")

MAX_TARGET_RULES = 256 * 1024
MAX_RULES_TEXT = 2 * 1024 * 1024
TABLES = ("lists", "groups", "rewrites")
# nur Laufzeit-Daten, keine Einstellungen – bleiben trotzdem im Dokument (klein), außer netcup_backup (Datei daneben)
DATA_KEYS = ("netcup_backup",)


class SettingsError(ValueError):
    pass


_OPEN: dict = {}


def open_settings(cfg) -> "Settings | None":
    """Aus der Konfiguration: settings_xml (OPNsense-config.xml) oder Datei neben settings_db. None = aus.
    Je Prozess eine Instanz je Ort (sonst übernähmen zwei die alte settings.db doppelt)."""
    xml = getattr(cfg, "settings_xml", "") or None
    if not cfg.settings_db and not xml:
        return None
    key = (os.path.abspath(cfg.settings_db) if cfg.settings_db else "", xml)
    st = _OPEN.get(key)
    if st is None:
        st = _OPEN[key] = Settings(cfg.settings_db or "", config_xml=xml,
                                   writer=getattr(cfg, "settings_xml_writer", "") or None)
    return st


def _xml_path(path: str) -> str:
    base, ext = os.path.splitext(path)
    return base + ".xml" if ext.lower() in (".db", ".sqlite", ".sqlite3") else path + ".xml"


def read_sqlite(path: str) -> dict:
    """Alte settings.db (SQLite) -> Dokument. Werte in kv sind JSON – außer 'rules' (reiner Text)."""
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "kv" not in tables:
            raise SettingsError("keine Rhiza-Einstellungen (Tabelle kv fehlt)")
        kv = {}
        for k, v in con.execute("SELECT key, value FROM kv"):
            if k == "rules":
                kv[k] = v
                continue
            try:
                kv[k] = json.loads(v)
            except ValueError:
                kv[k] = v
        doc = {"kv": kv, "lists": [], "groups": [], "rewrites": [], "seq": {}}
        if "lists" in tables:
            cols = {r[1] for r in con.execute("PRAGMA table_info(lists)")}
            name = "name" if "name" in cols else "''"
            for i, a, e, c, t, n in con.execute(f"SELECT id, address, enabled, comment, added, {name} FROM lists ORDER BY id"):
                doc["lists"].append({"id": i, "address": a, "enabled": bool(e), "comment": c, "added": t, "name": n})
        if "groups" in tables:
            for i, n, m, d, t in con.execute("SELECT id, name, members, data, added FROM groups ORDER BY id"):
                doc["groups"].append({"id": i, "name": n, "members": json.loads(m), "data": json.loads(d), "added": t})
        if "rewrites" in tables:
            for i, n, a, tg, e, c, t in con.execute(
                    "SELECT id, name, answer, targets, enabled, comment, added FROM rewrites ORDER BY id"):
                doc["rewrites"].append({"id": i, "name": n, "answer": json.loads(a), "targets": json.loads(tg),
                                        "enabled": bool(e), "comment": c, "added": t})
        for t in TABLES:
            doc["seq"][t] = max([x["id"] for x in doc[t]], default=0)
        return doc
    finally:
        con.close()


def _empty() -> dict:
    return {"kv": {}, "lists": [], "groups": [], "rewrites": [], "seq": {t: 0 for t in TABLES}}


class Settings:
    def __init__(self, path: str, clock=time.time, config_xml: str | None = None, writer: str | None = None):
        """path: settings_db aus der TOML (alte SQLite-Datei; die XML-Datei liegt daneben als <name>.xml).
        config_xml + writer: OPNsense – Knoten in der config.xml, geschrieben über writer (PHP)."""
        self.path, self.clock = path, clock
        self._lock = threading.RLock()
        if config_xml:
            if not writer:
                raise SettingsError("settings_xml braucht settings_xml_writer")
            self.store = OpnsenseStore(config_xml, writer)
        else:
            self.store = FileStore(_xml_path(path))
        self._ext = 0                             # Zähler: von außen geändert (data_version)
        self._dirty = False
        self._pending: bytes | None = None
        self._loud = False                        # seit dem letzten Schreiben eine echte Einstellung geändert?
        self._wake = threading.Event()
        self._flusher: threading.Thread | None = None
        self._error: str | None = None
        self._ver = self.store.version()
        self._rev: str | None = None              # Stand, der gerade gilt (gleicher rev in der Datei = nichts neu)
        root = self._load_root()
        if root is not None:
            self._doc, self._rev = parse(root)
            self._fix()
        else:
            self._doc = self._migrate()
        self._netcup_path = os.path.join(os.path.dirname(os.path.abspath(path)), "netcup-backup.json") if path else ""

    # ------------------------------------------------------------- Speicher
    def _load_root(self):
        for n in range(20):                           # OPNsense schreibt die config.xml an Ort und Stelle
            try:
                return self.store.load()
            except (ET.ParseError, BlockingIOError) as e:
                if n == 19:
                    raise SettingsError(f"Einstellungen in {self.store} nicht lesbar: {e}") from None
                time.sleep(0.25)

    def _fix(self) -> None:
        for t in TABLES:
            self._doc.setdefault(t, [])
        self._doc.setdefault("kv", {})
        seq = self._doc.setdefault("seq", {})
        for t in TABLES:
            seq[t] = max([seq.get(t, 0)] + [x["id"] for x in self._doc[t]])

    def _migrate(self) -> dict:
        """Erster Start mit XML: alte settings.db (SQLite) übernehmen, falls da – sonst leer."""
        p = self.path
        if p and os.path.isfile(p):
            with open(p, "rb") as fh:
                is_sqlite = fh.read(16) == b"SQLite format 3\0"
            if is_sqlite:
                self._doc = read_sqlite(p)
                self._fix()
                log.info("Einstellungen aus %s übernommen -> %s (%d Listen, %d Gruppen, %d Umschreibungen, %d Werte)",
                         p, self.store, len(self._doc["lists"]), len(self._doc["groups"]), len(self._doc["rewrites"]),
                         len(self._doc["kv"]))
                self._commit()
                return self._doc
        return _empty()

    def _commit(self, quiet: bool = False) -> None:
        """Nach jeder Änderung (Sperre gehalten): Dokument schreiben – Datei sofort, config.xml im Hintergrund.
        quiet = nur Laufzeit-Stand (Auffällig): ohne Verlaufseintrag/Sicherung, solange nichts anderes dazukam."""
        rev = secrets.token_hex(8)
        data = dump(self._doc, rev)
        self._rev = rev
        if not quiet:
            self._loud = True
        if self.store.sync:
            self.store.save(data, quiet=quiet)
            self._loud = False
            self._ver = self.store.version()
            return
        self._pending = data
        self._dirty = True
        if self._flusher is None:
            self._flusher = threading.Thread(target=self._flush_loop, name="settings-xml", daemon=True)
            self._flusher.start()
            atexit.register(self.flush, 30)
        self._wake.set()

    def _flush_loop(self) -> None:
        while True:
            self._wake.wait()
            time.sleep(0.3)                           # mehrere Änderungen kurz hintereinander = ein Schreibvorgang
            with self._lock:
                self._wake.clear()
                data, loud = self._pending, self._loud
                self._loud = False
            if data is None:
                continue
            try:
                self.store.save(data, quiet=not loud)
                with self._lock:
                    if self._pending is data:
                        self._pending, self._dirty = None, False
                if self._error:
                    log.info("Einstellungen wieder in %s gespeichert", self.store)
                self._error = None
            except Exception as e:                    # z. B. OPNsense gerade gesperrt -> gleich noch einmal
                if loud:
                    with self._lock:
                        self._loud = True
                if str(e) != self._error:
                    log.error("Einstellungen nicht gespeichert: %s – neuer Versuch in 5 s", e)
                self._error = str(e)
                time.sleep(5)
                self._wake.set()

    def flush(self, timeout: float = 30) -> bool:
        """Warten, bis alles geschrieben ist (Beenden, Tests). -> True = nichts mehr offen."""
        end = time.monotonic() + timeout
        while self._dirty and time.monotonic() < end:
            time.sleep(0.05)
        return not self._dirty

    def refresh(self) -> bool:
        """Hat jemand anderes geschrieben (Hauptprozess, OPNsense-Wiederherstellung)? Dann neu laden. -> True = neu."""
        v = self.store.version()
        if v == self._ver:
            return False
        try:
            root = self.store.load()
        except (ET.ParseError, OSError, BlockingIOError):
            return False                              # gerade im Schreiben – beim nächsten Mal
        self._ver = v
        if root is None:
            return False
        try:
            doc, rev = parse(root)
        except ValueError as e:
            log.error("Einstellungen in %s nicht übernommen: %s", self.store, e)
            return False
        with self._lock:
            # gleicher Stand (oder eigener noch unterwegs) -> nichts. Bewusst kein Abgleich mit früheren eigenen revs:
            # eine zurückgeholte OPNsense-Sicherung trägt genau so einen und muss gelten.
            if rev == self._rev or self._dirty:
                return False
            self._doc, self._rev = doc, rev
            self._fix()
            self._ext += 1
        return True

    def data_version(self) -> int:
        """Ändert sich, wenn jemand ANDERES die Einstellungen geändert hat (Datei bzw. config.xml)."""
        self.refresh()
        return self._ext

    def status(self) -> dict:
        return {"store": str(self.store), "pending": self._dirty, "error": self._error}

    def _get(self, key, default=None):
        with self._lock:
            v = self._doc["kv"].get(key, default)
            return copy.deepcopy(v)

    def _put(self, key, value, quiet: bool = False) -> None:
        with self._lock:
            self._doc["kv"][key] = copy.deepcopy(value)
            self._commit(quiet)

    def _rows(self, table: str) -> list[dict]:
        with self._lock:
            return copy.deepcopy(self._doc[table])

    def _next_id(self, table: str) -> int:
        self._doc["seq"][table] = self._doc["seq"].get(table, 0) + 1
        return self._doc["seq"][table]

    # ------------------------------------------------------------- Listen
    def lists(self) -> list[dict]:
        return [{k: x.get(k, d) for k, d in (("id", 0), ("address", ""), ("enabled", True), ("comment", ""),
                                             ("added", 0.0), ("name", ""))} for x in self._rows("lists")]

    @staticmethod
    def _check_address(address: str) -> str:
        address = (address or "").strip()
        if not is_url(address) or any(ch.isspace() for ch in address) or len(address) > 2048:
            raise SettingsError("Nur http(s)-Adressen ohne Leerzeichen")
        return address

    def add_list(self, address: str, comment: str = "", name: str = "", enabled: bool = True) -> dict:
        return self.add_lists([{"address": address, "comment": comment, "name": name, "enabled": enabled}])[0]

    def add_lists(self, items: list[dict]) -> list[dict]:
        """Mehrere Listen in einem Schritt (Dialog „Blocklisten auswählen“) – alles oder nichts."""
        rows = [{"address": self._check_address(x.get("address", "")), "enabled": bool(x.get("enabled", True)),
                 "comment": str(x.get("comment") or "")[:500], "added": self.clock(), "name": str(x.get("name") or "")[:200]}
                for x in items]
        with self._lock:
            have = {x["address"] for x in self._doc["lists"]}
            new = [r["address"] for r in rows]
            if have & set(new) or len(set(new)) != len(new):
                raise SettingsError("Mindestens eine dieser Listen gibt es schon")
            ids = []
            for r in rows:
                r["id"] = self._next_id("lists")
                ids.append(r["id"])
                self._doc["lists"].append(r)
            self._commit()
        by_id = {x["id"]: x for x in self.lists()}
        return [by_id[i] for i in ids]

    def update_list(self, list_id: int, enabled: bool | None = None, comment: str | None = None,
                    name: str | None = None, address: str | None = None) -> dict:
        with self._lock:
            hit = next((x for x in self._doc["lists"] if x["id"] == list_id), None)
            if hit is None:
                raise KeyError(list_id)
            if address is not None:
                address = self._check_address(address)
                if any(x["address"] == address and x["id"] != list_id for x in self._doc["lists"]):
                    raise SettingsError("Diese Adresse gibt es schon")
                hit["address"] = address
            if enabled is not None:
                hit["enabled"] = bool(enabled)
            if comment is not None:
                hit["comment"] = comment[:500]
            if name is not None:
                hit["name"] = name[:200]
            self._commit()
        return next(x for x in self.lists() if x["id"] == list_id)

    def delete_list(self, list_id: int) -> None:
        with self._lock:
            n = len(self._doc["lists"])
            self._doc["lists"] = [x for x in self._doc["lists"] if x["id"] != list_id]
            if len(self._doc["lists"]) == n:
                raise KeyError(list_id)
            self._commit()

    # ------------------------------------------------------------- eigene Regeln
    def rules_text(self) -> str:
        return self._get("rules", "")

    def set_rules_text(self, text: str) -> None:
        if len(text.encode("utf-8")) > MAX_RULES_TEXT:
            raise SettingsError("Zu viele eigene Regeln (max. 2 MB) – dafür eine Liste verwenden")
        self._put("rules", text)

    def rules(self) -> list[str]:
        return [line for line in self.rules_text().splitlines() if line.strip()]

    # ------------------------------------------------------------- eigene Regeln je Ziel (18.11.2026)
    # {"standard" | "group:<id>" | "client:<IP>": Regeltext} – gelten vor Listen/Diensten, Gerät vor Gruppe.
    def target_rules(self) -> dict:
        return self._get("target_rules", {})

    def set_target_rules(self, target: str, text: str) -> None:
        if len(text.encode("utf-8")) > MAX_TARGET_RULES:
            raise SettingsError("Zu viele Regeln für ein Ziel (max. 256 KB) – dafür eine Liste verwenden")
        with self._lock:
            d = self.target_rules()
            if text.strip():
                d[target] = text
            else:
                d.pop(target, None)
            self._put("target_rules", d)

    # ------------------------------------------------------------- Client-Gruppen
    # Negative Logik: alles Gesperrte gilt für alle; Gruppen speichern nur ihre AUSNAHMEN.
    # data: {"filtering": bool, "lists_except": [Adressen], "services_except": [IDs],
    #        "countries_except": ["RU", ...], "pause": None (= Zeitplan wie Standard) | {...}}
    GROUP_DEFAULTS = {"filtering": True, "lists_except": [], "services_except": [], "countries_except": [],
                      "pause": None}

    def groups(self) -> list[dict]:
        out = []
        for g in self._rows("groups"):
            raw = g.get("data") or {}
            d = {k: raw.get(k, copy.deepcopy(v)) for k, v in self.GROUP_DEFAULTS.items()}   # alte Felder fallen weg
            out.append({"id": g["id"], "name": g["name"], "members": list(g.get("members") or []),
                        "added": g.get("added", 0.0), **d})
        return out

    def group(self, gid: int) -> dict:
        hit = next((g for g in self.groups() if g["id"] == gid), None)
        if hit is None:
            raise KeyError(gid)
        return hit

    @staticmethod
    def _check_group_name(name) -> str:
        name = str(name or "").strip()
        if not name or len(name) > 60:
            raise SettingsError("Name fehlt oder ist länger als 60 Zeichen")
        if name.lower() == "standard":
            raise SettingsError("„Standard“ ist für alle übrigen Geräte reserviert")
        return name

    def add_group(self, name: str, members: list[str], data: dict | None = None) -> dict:
        name = self._check_group_name(name)
        with self._lock:
            if any(g["name"] == name for g in self._doc["groups"]):
                raise SettingsError(f"Gruppe „{name}“ gibt es schon")
            gid = self._next_id("groups")
            self._doc["groups"].append({"id": gid, "name": name, "members": list(members),
                                        "data": copy.deepcopy(data or {}), "added": self.clock()})
            self._commit()
        return self.group(gid)

    def update_group(self, gid: int, name: str | None = None, members: list[str] | None = None,
                     data: dict | None = None) -> dict:
        cur = self.group(gid)
        with self._lock:
            g = next(x for x in self._doc["groups"] if x["id"] == gid)
            if name is not None:
                name = self._check_group_name(name)
                if any(x["name"] == name and x["id"] != gid for x in self._doc["groups"]):
                    raise SettingsError(f"Gruppe „{name}“ gibt es schon")
                g["name"] = name
            if members is not None:
                g["members"] = list(members)
            if data is not None:
                merged = {k: cur[k] for k in self.GROUP_DEFAULTS}
                merged.update(copy.deepcopy(data))
                g["data"] = merged
            self._commit()
        return self.group(gid)

    def delete_group(self, gid: int) -> None:
        with self._lock:
            n = len(self._doc["groups"])
            self._doc["groups"] = [x for x in self._doc["groups"] if x["id"] != gid]
            if len(self._doc["groups"]) == n:
                raise KeyError(gid)
            self._commit()

    # ------------------------------------------------------------- Zeitfilter (Sperrzeiten für Gruppen/Geräte)
    def curfew(self) -> dict:
        """{"home": bool (Heimnetz bleibt erreichbar), "times": [{"target": "standard" | "group:<id>" |
        "client:<IP>", "pause": {Tag: [Zeiten]}}]} – in diesen Zeiten ist das Internet gesperrt."""
        d = self._get("curfew", {})
        return {"home": bool(d.get("home", True)), "times": list(d.get("times", []))}

    def set_curfew(self, home: bool, times: list[dict]) -> None:
        self._put("curfew", {"home": bool(home), "times": times})

    # ------------------------------------------------------------- Upstream-DNS-Server
    def upstream(self) -> dict | None:
        """{"mode", "text", "strategy", "fallback", "bootstrap", "timeout"} aus der Oberfläche – None = TOML gilt."""
        return self._get("upstream")

    def set_upstream(self, u: dict) -> None:
        self._put("upstream", u)

    # ------------------------------------------------------------- Lokale Umschreibungen
    def rewrites(self) -> list[dict]:
        rows = sorted(self._rows("rewrites"), key=lambda r: (r["name"], r["id"]))
        return [{"id": r["id"], "name": r["name"], "answer": r["answer"], "targets": r["targets"],
                 "enabled": bool(r.get("enabled", True)), "comment": r.get("comment", ""), "added": r.get("added", 0.0)}
                for r in rows]

    def rewrite(self, rid: int) -> dict:
        hit = next((r for r in self.rewrites() if r["id"] == rid), None)
        if hit is None:
            raise KeyError(rid)
        return hit

    def add_rewrite(self, e: dict) -> dict:
        """e ist schon geprüft (rewrites.normalize)."""
        with self._lock:
            rid = self._next_id("rewrites")
            self._doc["rewrites"].append({"id": rid, "name": e["name"], "answer": copy.deepcopy(e["answer"]),
                                          "targets": list(e["targets"]), "enabled": bool(e["enabled"]),
                                          "comment": e["comment"], "added": self.clock()})
            self._commit()
        return self.rewrite(rid)

    def update_rewrite(self, rid: int, e: dict) -> dict:
        with self._lock:
            r = next((x for x in self._doc["rewrites"] if x["id"] == rid), None)
            if r is None:
                raise KeyError(rid)
            r.update(name=e["name"], answer=copy.deepcopy(e["answer"]), targets=list(e["targets"]),
                     enabled=bool(e["enabled"]), comment=e["comment"])
            self._commit()
        return self.rewrite(rid)

    def delete_rewrite(self, rid: int) -> None:
        with self._lock:
            n = len(self._doc["rewrites"])
            self._doc["rewrites"] = [x for x in self._doc["rewrites"] if x["id"] != rid]
            if len(self._doc["rewrites"]) == n:
                raise KeyError(rid)
            self._commit()

    # ------------------------------------------------------------- System: Zahl der DNS-Prozesse
    def dns_processes(self) -> int | None:
        """Aus der Oberfläche gewählt (Vorrang vor dns_processes in der TOML); None = nicht gesetzt."""
        v = self._get("dns_processes")
        return int(v) if v is not None else None

    def set_dns_processes(self, n: int) -> None:
        self._put("dns_processes", int(n))

    # ------------------------------------------------------------- Protokoll und Statistik (wie AdGuard)
    def logging(self, default_hours: float = 720) -> dict:
        d = {"log_enabled": True, "anonymize": False, "log_hours": default_hours, "log_ignore": [],
             "stats_enabled": True, "stats_hours": default_hours, "stats_ignore": []}
        return dict(d, **self._get("logging", {}))

    def set_logging(self, d: dict) -> None:
        self._put("logging", d)

    # ------------------------------------------------------------- Gotify (notify.py)
    def gotify(self) -> dict:
        return dict({"enabled": False, "url": "", "token": "", "events": {}}, **self._get("gotify", {}))

    def set_gotify(self, d: dict) -> None:
        self._put("gotify", d)

    # ------------------------------------------------------------- „Auffällig“ (anomaly.py) – nur Schalter + ausgeblendete
    def anomaly(self) -> dict:
        """{enabled, ignore} + was die Seite „Auffällig“ einstellt (checks, every, dhcp_every, fire_min, servfail_min,
        repeat_days) – geprüft und mit Vorgaben ergänzt in anomaly.options()."""
        d = dict(self._get("anomaly", {}))
        d["enabled"] = bool(d.get("enabled", True))
        d["ignore"] = list(d.get("ignore", []))
        return d

    def set_anomaly(self, enabled: bool | None = None, ignore: list | None = None, **more) -> None:
        with self._lock:
            cur = self.anomaly()
            if enabled is not None:
                cur["enabled"] = bool(enabled)
            if ignore is not None:
                cur["ignore"] = sorted(set(ignore))
            cur.update({k: v for k, v in more.items() if v is not None})
            self._put("anomaly", cur)

    # ------------------------------------------------------------- Einbetten (IP-Symcon): Weltkarte nur lesen per Schlüssel
    def embed(self) -> dict:
        return dict({"enabled": False, "key": ""}, **self._get("embed", {}))

    def set_embed(self, d: dict) -> None:
        self._put("embed", d)

    # ------------------------------------------------------------- Update (update.py): Kanal, Repo, Token (nie in GET)
    def update_cfg(self) -> dict:
        return self._get("update", {})

    def set_update_cfg(self, d: dict) -> None:
        self._put("update", d)

    # ------------------------------------------------------------- Zertifikat von einer SMB-Freigabe (Unraid/NAS)
    CERT_SMB_DEFAULTS = {"enabled": False, "host": "", "port": 445, "share": "", "cert_file": "fullchain.pem",
                         "key_file": "privkey.pem", "user": "", "domain": "", "password": "", "interval": 15}

    def cert_smb(self) -> dict:
        """Holen des Zertifikats per SMB (certsync.py). Passwort steht mit drin – die API gibt es nie zurück."""
        return dict(self.CERT_SMB_DEFAULTS, **self._get("cert_smb", {}))

    def set_cert_smb(self, d: dict) -> None:
        self._put("cert_smb", d)

    def webgui_cert(self) -> dict:
        """Zertifikat auch für die OPNsense-Oberfläche (webguicert.py): applied = Rhizas Eintrag ist dort eingestellt,
        previous = Kennung des früheren Zertifikats, failed = Fingerabdruck eines, mit dem sie nicht lief."""
        return dict({"enabled": False, "applied": False, "previous": "", "failed": None}, **self._get("webgui_cert", {}))

    def set_webgui_cert(self, d: dict) -> None:
        self._put("webgui_cert", d)

    # ------------------------------------------------------------- Domain bei netcup (netcup.py)
    NETCUP_DEFAULTS = {"customer": "", "apikey": "", "apipassword": "", "domains": []}

    def netcup(self) -> dict:
        """Zugang zur netcup-DNS-API. API-Key/-Passwort stehen mit drin – die API gibt sie nie zurück."""
        return dict(self.NETCUP_DEFAULTS, **self._get("netcup", {}))

    def set_netcup(self, d: dict) -> None:
        self._put("netcup", d)

    # Sicherungen der netcup-Zone: seit 06.12.2026 in der config.xml (kv netcup_backup);
    # die frühere Datei netcup-backup.json im Datenordner wird beim ersten Lesen übernommen und umbenannt
    def _read_netcup(self) -> dict:
        with self._lock:
            d = self._doc["kv"].get("netcup_backup")
            if d is not None:
                return copy.deepcopy(d)
        try:
            with open(self._netcup_path, encoding="utf-8") as fh:
                d = json.load(fh)
        except (FileNotFoundError, ValueError, OSError):
            return {}
        self._write_netcup(d)
        try:
            os.replace(self._netcup_path, self._netcup_path + ".in-config-xml")
        except OSError:
            pass
        return d

    def _write_netcup(self, d: dict) -> None:
        self._put("netcup_backup", d)

    def netcup_backups(self, domain: str) -> list:
        return self._read_netcup().get(domain, [])

    def add_netcup_backup(self, domain: str, entry: dict, keep: int = 10) -> None:
        """Stand vor einer Änderung (neueste zuerst, je Domain höchstens `keep`)."""
        with self._lock:
            d = self._read_netcup()
            d[domain] = ([entry] + d.get(domain, []))[:keep]
            self._write_netcup(d)

    # ------------------------------------------------------------- alles in die config.xml (06.12.2026)
    def toml_values(self) -> dict | None:
        """Werte, die früher in der rhiza.toml standen (ohne die Startpfade) – None = noch nie übernommen."""
        return self._get("toml")

    def set_toml_values(self, d: dict) -> None:
        self._put("toml", d)

    def tls_files(self) -> dict:
        """{Dateiname: PEM-Text} der Zertifikate/Schlüssel im Datenordner tls/ (eingefügt oder von der Freigabe)."""
        return self._get("tls_files", {})

    def set_tls_file(self, name: str, pem: bytes | str) -> None:
        with self._lock:
            files = dict(self._doc["kv"].get("tls_files") or {})
            text = pem.decode("ascii", "replace") if isinstance(pem, bytes) else pem
            if files.get(name) == text:
                return
            files[name] = text
            self._doc["kv"]["tls_files"] = files
            self._commit()

    def anomaly_state(self) -> dict | None:
        return self._get("anomaly_state")

    def set_anomaly_state(self, d: dict) -> None:
        """Stand von „Auffällig“ – leise (ohne Verlaufseintrag), der Aufrufer schreibt höchstens alle 10 min."""
        self._put("anomaly_state", d, quiet=True)

    # ------------------------------------------------------------- Einstellungen statt TOML (sysconfig.FIELDS)
    def config_overrides(self) -> dict:
        return self._get("config", {})

    def set_config_overrides(self, d: dict) -> None:
        self._put("config", d)

    # ------------------------------------------------------------- Verschlüsselung (Schritt 1 „Empfang“)
    TLS_DEFAULTS = {"plain_dns": True, "doh": False, "dot": False, "doq": False, "server_name": "", "doh_port": 8443,
                    "dot_port": 853, "doq_port": 853, "cert_path": "", "key_path": "",
                    # einfaches DNS: Port (None = aus der TOML `listen`), UDP und TCP einzeln
                    "plain_udp_port": None, "plain_tcp_port": None, "plain_udp": True, "plain_tcp": True,
                    # Adressen für einfaches DNS und DoT/DoH/DoQ (24.11.2026): [] = aus der TOML `listen`
                    "plain_hosts": [],
                    # je verschlüsseltem Server eigene Adressen (24.11.2026): [] = wie DNS (einfach)
                    "doh_hosts": [], "dot_hosts": [], "doq_hosts": [],
                    # Zugriff nur von diesen Netzen (Absender), [] = alle (24.11.2026)
                    "doh_from": [], "dot_from": [], "doq_from": [],
                    # Client-IDs (gerät.servername bzw. /dns-query/gerät): [{"id", "group": id|None, "entry": "before"|"after",
                    # "comment", "home": [Netze] nur bei entry "home"}]; Einstieg vor/nach Schritt 2 (nach 2 = ohne Umschreibungen/
                    # Overrides/Kea, öffentliche IPs); "home" = aus diesen Netzen wie Port 53, sonst nach 2 (25.11.2026)
                    "client_ids": [], "only_known_ids": False, "external_entry": "after",
                    # Geräte im Heimnetz (IP), die wie „nach 2“ einsteigen – ohne Umschreibungen/Overrides (19.11.2026):
                    # [{"ip", "comment"}]
                    "skip_rewrites": [],
                    # Antworten je Adress-Art (06.12.2026): aus = leer (NODATA), wie AdGuard „IPv6 abschalten“
                    "answer_a": True, "answer_aaaa": True}

    def tls(self) -> dict:
        """Je Server einzeln an/aus: einfaches DNS, DoH, DoT, DoQ – dazu Servername, Ports, Zertifikat."""
        d = self._get("tls", {})
        if "enabled" in d and not any(k in d for k in ("doh", "dot", "doq")):   # alter gemeinsamer Schalter
            d.update(doh=d["enabled"], dot=d["enabled"], doq=d["enabled"])
        d.pop("enabled", None)
        if "plain_port" in d:                         # früher ein Port für UDP und TCP -> getrennt
            p = d.pop("plain_port")
            d.setdefault("plain_udp_port", p)
            d.setdefault("plain_tcp_port", p)
        return dict(copy.deepcopy(self.TLS_DEFAULTS), **d)

    def set_tls(self, d: dict) -> None:
        self._put("tls", d)

    # ------------------------------------------------------------- Apple-Profil: Angaben je Client-ID merken
    def apple_profiles(self) -> dict:
        """{Client-ID oder "": {proto, addresses, exclude_ssids, exclude_domains, doh_url_port, wifi, cellular, ethernet,
        prohibit}} – zuletzt erstelltes Profil, der Dialog füllt damit vor."""
        return self._get("apple_profiles", {})

    def set_apple_profile(self, cid: str, opts: dict) -> None:
        with self._lock:
            d = self._get("apple_profiles", {})
            if d.get(cid) == opts:
                return                                 # unverändert: kein neuer Stand in der config.xml
            d[cid] = opts
            self._put("apple_profiles", d)

    # ------------------------------------------------------------- Cache: Haltedauer und Größe
    def cache_settings(self) -> dict | None:
        """{"min_ttl", "max_ttl", "negative_max_ttl", "stale_max_age", "max_entries"} – None = TOML gilt."""
        return self._get("cache")

    def set_cache_settings(self, d: dict) -> None:
        self._put("cache", d)

    # ------------------------------------------------------------- Cache bei mehreren DNS-Prozessen
    def absender(self) -> dict:
        """{"enabled", "key_hash", "created"} – echter Absender hinter einer Weiterleitung (absender.py), nur der Hash."""
        return dict({"enabled": False, "key_hash": "", "created": 0}, **self._get("absender", {}))

    def set_absender(self, d: dict) -> None:
        self._put("absender", d)

    def rootzone(self) -> dict:
        """{"enabled", "hours"} – Root-Liste lokal halten (rootzone.py), Standard aus."""
        return dict({"enabled": False, "hours": 24}, **self._get("rootzone", {}))

    def set_rootzone(self, d: dict) -> None:
        self._put("rootzone", d)

    def shared_cache(self) -> bool:
        """True = ein gemeinsamer Cache (Hauptprozess, Standard), False = je Prozess ein eigener (wie bis 05.11.2026)."""
        return bool(self._get("shared_cache", True))

    def set_shared_cache(self, on: bool) -> None:
        self._put("shared_cache", bool(on))

    # ------------------------------------------------------------- Schalter „Sperre aus“ (für alle Prozesse)
    def blocking(self) -> dict | None:
        return self._get("blocking")

    def set_blocking(self, on: bool, until: float | None) -> None:
        self._put("blocking", {"on": bool(on), "until": until})

    # ------------------------------------------------------------- Sicherung (Kopie über den API-Socket)
    def export_xml(self) -> bytes:
        """Ganzer Stand als XML (<settings>…</settings>)."""
        with self._lock:
            return dump(self._doc, "export")       # fest: gleicher Stand = gleiche Kopie

    def import_xml(self, raw: bytes) -> str:
        """Stand aus einer Kopie ersetzen (XML, oder alte settings.db als SQLite); der jetzige geht vorher nach
        <settings_db>.bak-<zeit>.xml (0600). Gilt sofort im Speicher; Rhiza startet danach neu. -> Pfad der Sicherung"""
        if raw.startswith(b"SQLite format 3\0"):
            import tempfile
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "s.db")
                with open(p, "wb") as fh:
                    fh.write(raw)
                try:
                    doc = read_sqlite(p)
                except sqlite3.DatabaseError as e:
                    raise SettingsError(f"Kopie ist beschädigt: {e}") from None
        else:
            try:
                doc, _ = parse(ET.fromstring(raw))
            except (ET.ParseError, ValueError) as e:
                raise SettingsError(f"keine Rhiza-Einstellungen: {e}") from None
        if not isinstance(doc.get("kv"), dict):
            raise SettingsError("keine Rhiza-Einstellungen (kv fehlt)")
        base = self.path or os.path.join(os.path.dirname(getattr(self.store, "config_xml", "")) or ".", "rhiza-settings")
        keep = f"{base}.bak-{time.strftime('%Y%m%d-%H%M%S', time.localtime(self.clock()))}.xml"
        fd = os.open(keep, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(self.export_xml())
        with self._lock:
            self._doc = doc
            self._doc["kv"].pop("netcup_backup", None)
            self._fix()
            self._commit()
        return keep

    # ------------------------------------------------------------- Ausnahmen: Standard, einzelne Geräte
    def standard_except(self) -> dict:
        """Ausnahmen für Standard (Geräte ohne Gruppe): {"lists": [...], "services": [...], "countries": [...]}."""
        d = self._get("standard_except", {})
        return {k: list(d.get(k, [])) for k in ("lists", "services", "countries")}

    def set_standard_except(self, d: dict) -> None:
        self._put("standard_except", {k: sorted(set(d.get(k, []))) for k in ("lists", "services", "countries")})

    def client_extras(self) -> dict:
        """{IP: {"lists_except": [...], "services_except": [...], "countries_except": [...]}} – Ausnahmen
        für einzelne Geräte (zusätzlich zu den Ausnahmen ihrer Gruppe)."""
        return self._get("client_extras", {})

    def set_client_extras(self, extras: dict) -> None:
        clean = {ip: {k: sorted(set(v)) for k, v in e.items() if v} for ip, e in extras.items()}
        self._put("client_extras", {ip: e for ip, e in clean.items() if e})

    # ------------------------------------------------------------- Zeitliche Ausnahmen je Dienst
    def service_times(self) -> dict:
        """{Dienst-ID: [{"target": "all" | "standard" | "group:<id>" | "client:<IP>",
        "pause": {"all": [...], "mon": [...], …}}]} – zu diesen Zeiten ist der Dienst für das Ziel frei."""
        return self._get("service_times", {})

    def set_service_times(self, sid: str, times: list[dict]) -> None:
        """Zeiten eines Dienstes ersetzen (leere Liste = keine)."""
        with self._lock:
            data = self.service_times()
            if times:
                data[sid] = [{"target": t["target"], "pause": dict(t["pause"])} for t in times]
            else:
                data.pop(sid, None)
            self._put("service_times", data)

    # ------------------------------------------------------------- Länder-Sperre (Weltkarte)
    def geo(self) -> dict:
        """{"blocked": {"RU": {"since": ts}, …}, "home": {"name", "lat", "lon"} | None}.
        blocked: Antworten mit Adressen dort werden gefiltert. home: Standort aus der Oberfläche
        (schlägt home_* aus der TOML und die automatische Erkennung)."""
        data = self._get("geo", {})
        return {"blocked": dict(data.get("blocked", {})), "home": data.get("home"),
                "avoid_ns": bool(data.get("avoid_ns", False))}

    _KEEP = object()

    def set_geo(self, blocked: dict | None = None, home=_KEEP, avoid_ns: bool | None = None) -> None:
        """Nur was übergeben wird, ändert sich (home=None löscht den Standort aus der Oberfläche).
        avoid_ns: Nameserver in gesperrten Ländern nicht fragen (Weltkarte Stufe 2)."""
        with self._lock:
            cur = self.geo()
            if blocked is not None:
                cur["blocked"] = blocked
            if avoid_ns is not None:
                cur["avoid_ns"] = bool(avoid_ns)
            if home is not Settings._KEEP:
                cur["home"] = home
            self._put("geo", cur)

    # ------------------------------------------------------------- eigene Dienste (Hersteller, 19.11.2026)
    def custom_services(self) -> list[dict]:
        """[{"id": "own_…", "name", "group", "rules": [AdGuard-Regeln]}]"""
        return [dict(c) for c in self._get("custom_services", [])]

    def set_custom_services(self, items: list[dict]) -> None:
        with self._lock:
            self._put("custom_services", [{"id": c["id"], "name": c["name"], "group": c.get("group", ""),
                                           "rules": list(c["rules"])} for c in items])

    # ------------------------------------------------------------- gesperrte Dienste
    def services(self) -> dict:
        """{"blocked": [IDs], "pause": {…}, "known": [IDs] | None, "auto": {ID: Zeit}} – gilt für alle Geräte.
        known = Dienste, die Rhiza schon kannte (None = noch nie gemerkt); auto = neu dazugekommen und darum
        automatisch gesperrt (05.11.2026)."""
        data = self._get("services", {})
        known = data.get("known")
        return {"blocked": list(data.get("blocked", [])), "pause": dict(data.get("pause", {})),
                "known": list(known) if known is not None else None, "auto": dict(data.get("auto", {}))}

    def set_services(self, blocked: list[str], pause: dict, known=_KEEP, auto=_KEEP) -> None:
        with self._lock:
            cur = self.services()
            self._put("services", {"blocked": sorted(set(blocked)), "pause": pause,
                                   "known": sorted(set(known)) if known is not Settings._KEEP and known is not None
                                   else cur["known"],
                                   "auto": dict(auto) if auto is not Settings._KEEP else cur["auto"]})
