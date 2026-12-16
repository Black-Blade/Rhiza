"""Gesperrte Dienste (YouTube, TikTok, Steam …) mit Zeitplan.

Die Dienste-Liste ist AdGuards HostlistsRegistry services.json (GPL-3) – sie wird zur
Laufzeit geladen, nie ins Repo kopiert: beim Start und dann alle `refresh` Sekunden im
Hintergrund, zwischengespeichert in `services_file`. Fällt der Download aus, gilt die
gespeicherte Kopie. Format: {"blocked_services": [{id, name, group, rules, icon_svg}],
"groups": [{id}]}. Die Regeln sind AdGuard-Syntax und laufen durch rhiza.filter.

Konfiguration (je Sperre ein Eintrag):

    [[blocked_services]]
    services = ["youtube", "tiktok", "group:gaming"]   # IDs oder ganze Gruppen
    clients  = ["192.168.27.0/24"]                      # leer = alle
    rules    = ["||roblox.com^"]                        # eigene Regeln zusätzlich
    pause    = { mon = "15:00-19:00", all = "22:00-06:00" }   # Sperre ruht (wie AdGuard)

Zeiten über Mitternacht laufen am nächsten Morgen weiter. Ohne `timezone` gilt die
Ortszeit des Systems.

Eigene Dienste (19.11.2026): aus der Oberfläche, kv
`custom_services` [{id "own_…", name, group, rules}] – laufen wie Dienste aus der Liste (sperren, Ausnahmen,
Zeiten), werden aber nie automatisch gesperrt.
"""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import json
import logging
import os
import re
import threading
import time
import urllib.request
from dataclasses import dataclass, field

from .filter import FilterEngine, Match

log = logging.getLogger("rhiza.services")

DEFAULT_URL = "https://adguardteam.github.io/HostlistsRegistry/assets/services.json"
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
CUSTOM_GROUP = "manufacturer"                             # „Hersteller“ in der Oberfläche


def _minutes(hhmm: str) -> int:
    h, m = hhmm.split(":")
    h, m = int(h), int(m)
    if not (0 <= h <= 24 and 0 <= m < 60) or (h == 24 and m):
        raise ValueError(f"Uhrzeit {hhmm!r} ungültig")
    return h * 60 + m


def parse_pause(spec: dict | None) -> dict[int, list[tuple[int, int]]]:
    """{"mon": "15:00-19:00", "all": "22:00-06:00"} -> {Wochentag: [(von, bis) in Minuten]}."""
    out: dict[int, list[tuple[int, int]]] = {d: [] for d in range(7)}
    for key, val in (spec or {}).items():
        key = key.lower()
        if key == "all":
            days = list(range(7))
        elif key in DAYS:
            days = [DAYS.index(key)]
        else:
            raise ValueError(f"Wochentag {key!r} unbekannt – erlaubt: {', '.join(DAYS)}, all")
        for v in ([val] if isinstance(val, str) else list(val)):
            m = re.fullmatch(r"\s*(\d{1,2}:\d{2})\s*-\s*(\d{1,2}:\d{2})\s*", v)
            if not m:
                raise ValueError(f"Zeitraum {v!r} ungültig – Form HH:MM-HH:MM")
            a, b = _minutes(m.group(1)), _minutes(m.group(2))
            if a == b:
                raise ValueError(f"Zeitraum {v!r} ist leer")
            for d in days:
                if a < b:
                    out[d].append((a, b))
                else:                                     # über Mitternacht
                    out[d].append((a, 1440))
                    out[(d + 1) % 7].append((0, b))
    return {d: sorted(v) for d, v in out.items()}


def paused(pause: dict, now) -> bool:
    """Liegt `now` in einem Zeitraum aus parse_pause() (Sperre ruht)?"""
    minute = now.hour * 60 + now.minute
    return any(a <= minute < b for a, b in pause.get(now.weekday(), ()))


@dataclass
class _Group:
    services: list[str]
    clients: list = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    pause: dict = field(default_factory=dict)
    engine: FilterEngine | None = None
    source: str = "Konfiguration"                       # oder "Oberfläche"
    group: object = None                                # None = nach clients (TOML); "*" = Standard; sonst Gruppen-ID


def make_groups(groups: list[dict], source: str = "Konfiguration") -> list[_Group]:
    return [_Group(services=list(g.get("services", [])),
                   clients=[ipaddress.ip_network(c, strict=False) for c in g.get("clients", [])],
                   rules=list(g.get("rules", [])),
                   pause=parse_pause(g.get("pause")), source=g.get("source", source),
                   group=g.get("group")) for g in groups]


class ServiceBlocker:
    def __init__(self, groups: list[dict], services_file: str = "", services_url: str = DEFAULT_URL,
                 refresh: int = 86_400, timezone: str = "", now=None, clock=time.time, custom=None):
        self.file, self.url, self.refresh, self.clock = services_file, services_url, refresh, clock
        if now is not None:
            self.now = now
        elif timezone:
            from zoneinfo import ZoneInfo
            tz = ZoneInfo(timezone)
            self.now = lambda: dt.datetime.now(tz)
        else:
            self.now = dt.datetime.now
        self.groups = make_groups(groups)
        self.custom: list[dict] = list(custom or [])     # eigene Dienste aus der Oberfläche
        self.names: dict[str, str] = {}                   # id -> Name (für Oberfläche/Log)
        self._data: dict | None = None
        self._fetched = clock()
        self._fetching = False
        self._lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.on_catalog = None                            # Rückruf mit allen Dienst-IDs nach jedem Laden (neue sperren)
        data = self._download() if self.url else None
        if data is None:
            data = self._read_cache()
        self._build(data)

    # ------------------------------------------------------------- Laden
    def _download(self) -> dict | None:
        try:
            req = urllib.request.Request(self.url, headers={"User-Agent": "rhiza-dns"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if not isinstance(data.get("blocked_services"), list):
                raise ValueError("kein blocked_services")
        except Exception as e:
            log.warning("Dienste-Liste %s nicht geladen (%s) – nehme Zwischenspeicher", self.url, e)
            return None
        if self.file:
            try:
                os.makedirs(os.path.dirname(self.file) or ".", exist_ok=True)
                tmp = self.file + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
                os.replace(tmp, self.file)
            except OSError as e:
                log.warning("Dienste-Liste nicht gespeichert: %s", e)
        return data

    def _read_cache(self) -> dict | None:
        if not self.file:
            return None
        try:
            with open(self.file, encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            log.warning("Keine Dienste-Liste (%s fehlt, Download aus) – nur eigene Regeln", self.file)
        except (OSError, ValueError) as e:
            log.warning("Dienste-Liste %s unlesbar: %s", self.file, e)
        return None

    def catalog(self) -> list[dict]:
        """Alle bekannten Dienste für die Oberfläche (Icon als data:-URI – im <img> läuft kein Skript)."""
        out = []
        for s in (self._data or {}).get("blocked_services", []):
            icon = s.get("icon_svg")
            out.append({"id": s.get("id"), "name": s.get("name", s.get("id")), "group": s.get("group", ""),
                        "rules": len(s.get("rules", [])),
                        "icon": ("data:image/svg+xml;base64," + base64.b64encode(icon.encode()).decode())
                        if isinstance(icon, str) and icon.lstrip().startswith("<svg") else None})
        for c in self.custom:
            out.append({"id": c["id"], "name": c["name"], "group": c.get("group") or CUSTOM_GROUP,
                        "rules": len(c["rules"]), "icon": None, "own": True, "domains": list(c["rules"])})
        return out

    def catalog_ids(self) -> set[str]:
        """Nur die Dienste aus AdGuards Liste (für „neue Dienste gleich sperren“)."""
        return {s.get("id") for s in (self._data or {}).get("blocked_services", [])}

    def known(self) -> set[str]:
        """Alle gültigen Dienst-IDs: Liste + eigene."""
        return self.catalog_ids() | {c["id"] for c in self.custom}

    _KEEP = object()

    def update(self, groups: list[dict], background: bool = True, custom=_KEEP) -> None:
        """Neue Sperren (z. B. aus der Oberfläche): im Hintergrund aufbauen, dann umschalten.
        custom: eigene Dienste neu (sonst bleiben sie)."""
        new = make_groups(groups)
        cust = None if custom is ServiceBlocker._KEEP else list(custom or [])

        def job():
            with self._lock:
                if cust is not None:
                    self.custom = cust
                self._build(self._data, new)
        if not background:
            job()
            return
        self.thread = threading.Thread(target=job, daemon=True, name="rhiza-services-build")
        self.thread.start()

    def _build(self, data: dict | None, groups: list[_Group] | None = None) -> None:
        groups = self.groups if groups is None else groups
        self._data = data
        services = {s["id"]: s for s in (data or {}).get("blocked_services", []) if "id" in s}
        listed = set(services)
        for c in self.custom:                               # eigene Dienste wie Dienste aus der Liste
            services[c["id"]] = {"id": c["id"], "name": c["name"], "group": c.get("group") or CUSTOM_GROUP,
                                 "rules": c["rules"]}
        self.names = {sid: s.get("name", sid) for sid, s in services.items()}
        for g in groups:
            ids: list[str] = []
            for sid in g.services:
                if sid.startswith("group:"):
                    ids += [i for i, s in services.items() if s.get("group") == sid[6:]]
                elif sid in services:
                    ids.append(sid)
                elif data is not None:
                    log.warning("Dienst %r gibt es in der Dienste-Liste nicht", sid)
            e = FilterEngine()
            for sid in dict.fromkeys(ids):
                s = services[sid]
                e.add_lines(s.get("rules", []), f"Dienst {s.get('name', sid)}")
            e.add_lines(g.rules, "Dienst-Sperre (eigene Regeln)")
            e.finish()
            for w in e.warnings[:10]:
                log.warning("Dienste: %s", w)
            g.engine = e
        self.groups = groups                                # erst fertig gebaut, dann umschalten
        log.info("Gesperrte Dienste: %d Sperren, %d Dienste bekannt", len(groups), len(services))
        if self.on_catalog is not None and listed:
            try:
                self.on_catalog(listed)
            except Exception:                               # noqa: BLE001 – Sperren laufen weiter
                log.exception("Neue Dienste übernehmen fehlgeschlagen")

    def _refresh_bg(self) -> None:
        try:
            data = self._download()
            if data is not None:
                with self._lock:
                    self._build(data)
        finally:
            self._fetching = False

    # ------------------------------------------------------------- Abfrage
    def check(self, qname, qtype: int, client_ip: str | None, group="*", except_ids=None) -> Match | None:
        """group: Schlüssel der Client-Gruppe – "*" (Standard bzw. „wie Standard“) oder ID einer Gruppe
        mit eigener Dienste-Auswahl. Sperren aus der TOML (group None) gelten nach ihren clients.
        except_ids: Dienste, für die dieses Gerät eine Ausnahme hat."""
        denied = {f"Dienst {self.names.get(i, i)}" for i in except_ids} if except_ids else None
        if self.url and not self._fetching and self.clock() - self._fetched >= self.refresh:
            self._fetched, self._fetching = self.clock(), True
            threading.Thread(target=self._refresh_bg, daemon=True, name="rhiza-services").start()
        now = self.now()
        day, minute = now.weekday(), now.hour * 60 + now.minute
        client = None
        if client_ip:
            client = ipaddress.ip_address(client_ip.split("%")[0])
            if isinstance(client, ipaddress.IPv6Address) and client.ipv4_mapped:
                client = client.ipv4_mapped
        for g in list(self.groups):
            if g.group is not None and g.group != group:
                continue
            if g.clients and (client is None or not any(client in n for n in g.clients)):
                continue
            if any(a <= minute < b for a, b in g.pause.get(day, ())):
                continue                                   # Pause laut Zeitplan
            m = g.engine.check(qname, qtype, client_ip, denied=denied) if g.engine is not None else None
            if m is not None and m.action in ("block", "rewrite"):
                m.label = m.rule.source
                return m
        return None
