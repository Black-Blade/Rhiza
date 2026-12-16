"""„Auffällig“: stündliche Durchsicht des Abfrageprotokolls (Meldungen + Gotify).

Gesucht wird, was man im Query-Log sonst nur zufällig sieht:
  fire     – ein Gerät fragt denselben Namen sehr oft (≥ FIRE_MIN je Stunde, z. B. Alexa alle 3,4 s,
             Samsung-Monitor alle 12 s nach einem gesperrten Namen)
  servfail – ein Name scheitert oft (≥ SERVFAIL_MIN je Stunde)
  device   – ein Gerät (Client-IP/Client-ID), das Rhiza noch nie gesehen hat
  country – Antwort-Adressen in einem Land, in das bisher nichts ging (Ort laut GeoIP)
  dhcp     – neue MAC-Adresse in Kea (Lease), sofort: alle DHCP_EVERY s, nicht stündlich (30.11.2026:
             fremdes Handy im Gäste-WLAN). Auch Geräte ohne DNS-Anfrage; Reservierungen gelten als bekannt;
             zufällige MAC (lokal verwaltet, Bit 0x02) steht dabei – Handys wechseln sie je Netz.
  vlan     – bekannte MAC bekommt eine Lease in einem anderen Netz (Kea-Subnetz) als zuletzt (30.11.2026:
             Drucker von LAN in VLAN 2 umgezogen, keine Meldung). Erster Blick auf eine MAC merkt nur das Netz.

Überwachte Netze (06.12.2026), kv anomaly `watch_nets`:
  back     – bekanntes Gerät ist wieder da: neue Lease, nachdem die alte abgelaufen war und seit der letzten
             Verlängerung mindestens `watch_pause_h` vergangen sind – jedes Mal (Schlüssel je Besuch)
  gone     – Lease abgelaufen = Gerät weg, mit Bilanz des Besuchs (da von–bis, DNS-Anfragen, gesperrt, meist gefragt)
  dazu eigene, niedrigere Schwellen für fire/servfail (`watch_fire_min`, `watch_servfail_min`) und Gotify mit
  `watch_priority` für alles aus diesen Netzen. Ein Besuch beginnt mit der ersten Lease im Netz; Leases laufen
  z. B. 4.000 s, Verlängerung alle ~33 min – „weg“ merkt Rhiza also spätestens ~67 min nach dem Gehen.

Jeder Fund hat einen Schlüssel (Art|Gerät|Name bzw. Land); derselbe Schlüssel wird höchstens alle
REPEAT Sekunden wieder gemeldet, „ausblenden“ (Oberfläche) unterdrückt ihn ganz. Beim ersten Lauf
merken sich device/country nur den Stand (sonst wäre jedes Gerät „neu“).

Zustand (bekannte Geräte/Länder, schon gemeldet, letzte Funde) liegt in einer eigenen Datei im
Datenordner – nicht in den Einstellungen: die stehen auf der OPNsense in der config.xml, und jede
Stunde ein neuer Sicherungsstand würde die echten aus /conf/backup verdrängen.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import logging
import os
import threading
import time

from .geoview import _FIRST_IP
from .querylog import BLOCKED, _CODE

log = logging.getLogger("rhiza.anomaly")

FIRE_MIN = 300               # je Stunde = alle 12 s oder öfter
SERVFAIL_MIN = 20
REPEAT = 7 * 86400           # gleicher Fund frühestens nach 7 Tagen wieder
KEEP_EVENTS = 200
EVERY = 3600.0
DHCP_EVERY = 30.0            # Kea-Leases nachsehen
KEEP_MACS = 20000
KINDS = ("dhcp", "vlan", "back", "gone", "device", "country", "fire", "servfail")
KEEP_SEEN = 5000
MAX_WATCH_NETS = 64
# Einstellbar auf der Seite „Auffällig“ (kv anomaly) – Name: (Vorgabe, kleinster, größter Wert)
LIMITS = {"every": (60, 5, 1440),            # Durchsicht alle n Minuten (sieht immer die letzte Stunde an)
          "dhcp_every": (30, 10, 60),        # Kea alle n Sekunden
          "fire_min": (FIRE_MIN, 20, 100000),
          "servfail_min": (SERVFAIL_MIN, 1, 100000),
          "repeat_days": (7, 1, 90),
          # überwachte Netze
          "watch_pause_h": (2, 1, 168),      # „wieder da“ erst nach so langer Pause
          "watch_fire_min": (60, 5, 100000),
          "watch_servfail_min": (5, 1, 100000),
          "watch_priority": (8, 1, 10)}      # Gotify-Priorität (Ereignis „Auffällig“ sonst 4)


def parse_nets(v) -> list[str]:
    """Liste von Netzen (CIDR, auch einzelne IP) prüfen -> normalisiert, ohne Doppelte (ValueError sonst)."""
    if not isinstance(v, list) or len(v) > MAX_WATCH_NETS or not all(isinstance(x, str) for x in v):
        raise ValueError(f'"watch_nets" muss eine Liste von höchstens {MAX_WATCH_NETS} Netzen sein (z. B. "192.0.2.0/24")')
    out: list[str] = []
    for x in v:
        try:
            n = str(ipaddress.ip_network(x.strip(), strict=False))
        except ValueError:
            raise ValueError(f"Kein Netz: {x!r} (Schreibweise 192.0.2.0/24 oder 192.0.2.7)") from None
        if n not in out:
            out.append(n)
    return out


def check_options(body: dict) -> dict:
    """Eingaben der Seite prüfen -> nur gültige Felder (ValueError mit deutschem Text sonst)."""
    out: dict = {}
    for k, (_, lo, hi) in LIMITS.items():
        if k in body:
            v = body[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v != int(v) or not lo <= v <= hi:
                raise ValueError(f'"{k}" muss eine ganze Zahl von {lo} bis {hi} sein')
            out[k] = int(v)
    if "checks" in body:
        c = body["checks"]
        if not isinstance(c, dict) or not all(k in KINDS and isinstance(v, bool) for k, v in c.items()):
            raise ValueError('"checks" muss {Art: true|false} sein, Arten: ' + ", ".join(KINDS))
        out["checks"] = c
    if "watch_nets" in body:
        out["watch_nets"] = parse_nets(body["watch_nets"])
    return out


_BLOCKED_CODES = tuple(_CODE[s] for s in BLOCKED)
_SERVFAIL = _CODE["servfail"]


def _interval(n: int, span: float) -> str:
    s = span / max(n - 1, 1) if span > 0 else 3600 / n
    return f"{s:.1f} s".replace(".", ",") if s < 60 else f"{s / 60:.0f} min"


def _since(row: dict) -> float:
    """Beginn der Lease (letzte Vergabe/Verlängerung) = expire − valid_lifetime – je Netz kann die Laufzeit anders sein."""
    try:
        return float(row.get("expire") or 0) - float(row.get("valid_lifetime") or 0)
    except ValueError:
        return 0.0


def _dur(s: float) -> str:
    s = max(0, int(s))
    if s >= 2 * 86400:
        return f"{s // 86400} Tagen"
    if s >= 3600:
        return f"{s // 3600} h {s % 3600 // 60} min" if s % 3600 >= 60 else f"{s // 3600} h"
    return f"{max(1, s // 60)} min"


def _at(t: float) -> str:
    return time.strftime("%d.%m. %H:%M", time.localtime(t))


def random_mac(mac: str) -> bool:
    """Lokal verwaltete MAC (zweites Bit des ersten Bytes) = vom Gerät ausgedacht, z. B. privates WLAN."""
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except ValueError:
        return False


class Watch:
    def __init__(self, querylog, path: str, geoip=None, settings=None, clock=time.time,
                 kea_leases: str = "", kea_config: str = ""):
        self.ql, self.path, self.geoip, self.settings, self.clock = querylog, path, geoip, settings, clock
        self.kea_leases, self.kea_config = kea_leases, kea_config
        self.namer = None                            # ip -> Name (setzt die API: PTR aus Overrides/Kea)
        self.checked_at: float | None = None
        self.dhcp_checked_at: float | None = None
        self._kea_sig = None
        self._lock = threading.Lock()                # run() und dhcp() laufen je im Arbeits-Thread
        self.state = self._load()

    # ------------------------------------------------------------------ Zustand (Datei, 0600)
    STATE_TO_SETTINGS = 600                          # Kopie in die config.xml höchstens alle 10 min (leise)

    def _load(self) -> dict:
        """Datei im Datenordner; die Kopie in den Einstellungen (config.xml) gewinnt, wenn sie neuer ist oder die Datei
        fehlt – z. B. nach dem Zurückspielen einer OPNsense-Sicherung (06.12.2026)."""
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            d = {}
        kv = None
        if self.settings is not None and hasattr(self.settings, "anomaly_state"):
            kv = self.settings.anomaly_state()
        if isinstance(kv, dict) and (kv.get("saved_at") or 0) > (d.get("saved_at") or 0):
            d = kv
        self._to_settings_at = 0.0 if not isinstance(kv, dict) else self.clock()
        self._dirty_settings = False
        return {"known_clients": d.get("known_clients"), "known_countries": d.get("known_countries"),
                "known_macs": d.get("known_macs"), "mac_nets": dict(d.get("mac_nets") or {}),
                "visits": dict(d.get("visits") or {}), "last_seen": dict(d.get("last_seen") or {}),
                "reported": dict(d.get("reported", {})), "events": list(d.get("events", [])),
                "saved_at": d.get("saved_at") or 0}

    def _save(self) -> None:
        self.state["saved_at"] = self.clock()
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.state, f, ensure_ascii=False)
        os.replace(tmp, self.path)
        self._save_settings()

    def _save_settings(self, force: bool = False) -> None:
        """Kopie in die config.xml – leise (ohne Verlaufseintrag/Sicherung) und höchstens alle 10 min, sonst folgten
        die Helfer-Prozesse jeder Lease-Verlängerung. Was dazwischen liegt, holt der nächste Lauf nach (dirty)."""
        if self.settings is None or not hasattr(self.settings, "set_anomaly_state"):
            return
        now = self.clock()
        if not force and now - self._to_settings_at < self.STATE_TO_SETTINGS:
            self._dirty_settings = True
            return
        self._to_settings_at, self._dirty_settings = now, False
        try:
            self.settings.set_anomaly_state(json.loads(json.dumps(self.state)))
        except Exception as e:                       # noqa: BLE001 – Melden darf nie am Speichern scheitern
            log.warning("Auffällig: Stand nicht in die Einstellungen geschrieben: %s", e)

    def options(self) -> dict:
        o = self.settings.anomaly() if self.settings is not None else {}
        out = {"enabled": o.get("enabled", True), "ignore": set(o.get("ignore", []))}
        for k, (dflt, lo, hi) in LIMITS.items():
            v = o.get(k, dflt)
            out[k] = v if isinstance(v, int) and lo <= v <= hi else dflt
        checks = o.get("checks") if isinstance(o.get("checks"), dict) else {}
        out["checks"] = {k: bool(checks.get(k, True)) for k in KINDS}
        try:
            out["watch_nets"] = parse_nets(o.get("watch_nets") or [])
        except ValueError:
            out["watch_nets"] = []
        out["_nets"] = [ipaddress.ip_network(n) for n in out["watch_nets"]]
        return out

    @staticmethod
    def watched(opt: dict, client: str | None) -> bool:
        """Liegt die Client-IP in einem überwachten Netz? (Client-IDs und Unsinn: nein)"""
        if not opt["_nets"] or not client:
            return False
        try:
            ip = ipaddress.ip_address(client)
        except ValueError:
            return False
        return any(ip in n for n in opt["_nets"])

    def subnets(self) -> list[dict]:
        """Kea-Netze für die Auswahl auf der Seite: [{net, name}]."""
        if not self.kea_config:
            return []
        _, subnets, _ = self._read_kea(with_leases=False)
        return sorted(({"net": net, "name": desc} for net, desc in subnets.values() if net),
                      key=lambda x: tuple(int(p) if p.isdigit() else 0 for p in x["net"].replace("/", ".").split(".")))

    def _name(self, client: str) -> str:
        try:
            n = self.namer(client) if self.namer is not None else None
        except Exception:                            # noqa: BLE001 – ein Name ist nie wichtig genug
            n = None
        return f"{n} ({client})" if n else client

    # ------------------------------------------------------------------ Durchsicht
    def run(self, now: float | None = None) -> list[dict]:
        """Letzte Stunde durchsehen (Arbeits-Thread). -> neue Funde (auch ins Log -> Gotify „anomaly“)."""
        now = self.clock() if now is None else now
        opt = self.options()
        self.checked_at = now
        if not opt["enabled"]:
            return []
        kea_ips: dict[str, str] = {}
        if self.kea_leases:                          # IP gehört zu einer bekannten MAC -> kein „Neues Gerät“ (nur neue IP)
            leases, _, _ = self._read_kea()
            kea_ips = {row["address"]: mac for mac, row in leases.items()}
        with self._lock:
            return self._report(self._hour(now, opt, kea_ips), now, opt)

    def _hour(self, now: float, opt: dict, kea_ips: dict | None = None) -> list[dict]:
        db = self.ql._r()
        since = now - 3600
        found: list[dict] = []
        st = self.state

        # fire: ein Gerät, ein Name, sehr oft (überwachte Netze: eigene Schwelle)
        low = min(opt["fire_min"], opt["watch_fire_min"]) if opt["_nets"] else opt["fire_min"]
        for client, name, n, t0, t1, blocked in db.execute(
                "SELECT client, name, count(*), min(ts), max(ts), max(status IN (%s)) FROM queries WHERE ts >= ? "
                "GROUP BY client, name HAVING count(*) >= ? ORDER BY count(*) DESC LIMIT 200"
                % ",".join("?" * len(_BLOCKED_CODES)), (*_BLOCKED_CODES, since, low)):
            if n < (opt["watch_fire_min"] if self.watched(opt, client) else opt["fire_min"]):
                continue
            found.append({"kind": "fire", "key": f"fire|{client}|{name}", "client": client, "name": name, "n": n,
                          "text": f"{self._name(client)} fragt {name} alle {_interval(n, t1 - t0)} "
                                  f"({n}× in 1 h{', gesperrt' if blocked else ''})"})

        # servfail: ein Name scheitert oft (überwachte Netze: eigene Schwelle, nur ihre Anfragen gezählt)
        per: dict[str, list] = {}
        for name, client, n in db.execute("SELECT name, client, count(*) FROM queries WHERE ts >= ? AND status = ? "
                                          "GROUP BY name, client", (since, _SERVFAIL)):
            p = per.setdefault(name, [0, 0, 0, None])
            p[0] += n
            p[1] += 1
            if self.watched(opt, client):
                p[2] += n
                p[3] = p[3] or client
        hits = [(name, p) for name, p in per.items() if p[0] >= opt["servfail_min"] or (p[2] and p[2] >= opt["watch_servfail_min"])]
        for name, (n, k, nw, wc) in sorted(hits, key=lambda x: -x[1][0])[:20]:
            f = {"kind": "servfail", "key": f"servfail|{name}", "name": name, "n": n,
                 "text": f"{name} scheitert oft: {n}× SERVFAIL in 1 h ({k} Gerät{'e' if k != 1 else ''})"}
            if n < opt["servfail_min"]:
                f["client"] = wc
            found.append(f)

        # device: neues Gerät
        clients = {c for (c,) in db.execute("SELECT DISTINCT client FROM queries WHERE ts >= ?", (since,))}
        if st["known_clients"] is None:              # erster Lauf: nur merken (alle der letzten 24 h)
            st["known_clients"] = sorted({c for (c,) in db.execute(
                "SELECT client FROM clients WHERE last >= ?", (now - 86400,))} | clients)
        else:
            known = set(st["known_clients"])
            macs = set(st["known_macs"] or [])
            for c in sorted(clients - known):
                if kea_ips and kea_ips.get(c) in macs:   # bekannte MAC, nur neue IP (privates WLAN, Lease gewechselt)
                    continue
                first = db.execute("SELECT name FROM queries WHERE ts >= ? AND client = ? ORDER BY ts LIMIT 1",
                                   (since, c)).fetchone()
                found.append({"kind": "device", "key": f"device|{c}", "client": c,
                              "text": f"Neues Gerät: {self._name(c)}" + (f" – erste Frage {first[0]}" if first else "")})
            st["known_clients"] = sorted(known | clients)

        # country: Antwort-Adressen in einem neuen Land
        if self.geoip is not None and getattr(self.geoip, "db", None) is not None:
            seen: dict[str, tuple[str, str, str]] = {}
            first_run = st["known_countries"] is None
            rows = db.execute("SELECT client, name, answer FROM queries WHERE ts >= ? AND answer IS NOT NULL "
                              "AND status NOT IN (%s)" % ",".join("?" * len(_BLOCKED_CODES)),
                              (now - (86400 if first_run else 3600), *_BLOCKED_CODES))
            for client, name, answer in rows:
                m = _FIRST_IP.search(answer or "")
                if not m:
                    continue
                loc = self.geoip.locate(m.group(1))
                if loc is not None and loc[0] and loc[0] not in seen:
                    seen[loc[0]] = (loc[1], client, name)
            if first_run:
                st["known_countries"] = sorted(seen)
            else:
                known = set(st["known_countries"])
                for cc in sorted(set(seen) - known):
                    country, client, name = seen[cc]
                    found.append({"kind": "country", "key": f"country|{cc}", "cc": cc, "client": client, "name": name,
                                  "text": f"Neues Land: {country} ({cc}) – {name} für {self._name(client)}"})
                st["known_countries"] = sorted(known | set(seen))
        return found

    def _report(self, found: list[dict], now: float, opt: dict) -> list[dict]:
        """Funde melden – abgeschaltete Arten nicht (gelernt ist trotzdem), Ausgeblendete nicht, gleicher Schlüssel
        erst nach repeat_days wieder."""
        st = self.state
        repeat = opt["repeat_days"] * 86400
        new = []
        for f in found:
            if not opt["checks"].get(f["kind"], True) or f["key"] in opt["ignore"] \
                    or now - st["reported"].get(f["key"], -1e18) < repeat:
                continue
            st["reported"][f["key"]] = now
            f["ts"] = now
            if f.get("watch") or self.watched(opt, f.get("client")):
                f["watch"] = True
            new.append(f)
            if f.get("watch"):                       # Gotify mit eigener Priorität (notify liest gotify_priority)
                log.warning("Auffällig: %s", f["text"], extra={"gotify_priority": opt["watch_priority"],
                                                               "gotify_title": "Auffällig – überwachtes Netz"})
            else:
                log.warning("Auffällig: %s", f["text"])
        st["reported"] = {k: t for k, t in st["reported"].items()
                          if now - t < max(repeat, REPEAT) and not k.startswith(("back|", "gone|"))}
        st["events"] = (st["events"] + new)[-KEEP_EVENTS:]
        try:
            self._save()
        except OSError as e:
            log.warning("Auffällig: Zustand nicht gespeichert (%s): %s", self.path, e)
        return new

    # ------------------------------------------------------------------ Kea: neue MAC (alle DHCP_EVERY s)
    def _kea_files(self) -> list[str]:
        return [self.kea_leases + ".2", self.kea_leases, self.kea_config] if self.kea_leases else []

    def _read_kea(self, with_leases: bool = True) -> tuple[dict, dict, dict]:
        """-> (MAC -> letzte Lease-Zeile, Subnetz-ID -> (Netz, Beschreibung), MAC mit Reservierung -> Zeile wie Lease)."""
        subnets: dict[str, tuple[str, str]] = {}
        reserved: dict[str, dict] = {}
        if self.kea_config:
            try:
                with open(self.kea_config, encoding="utf-8") as fh:
                    for sn in json.load(fh)["Dhcp4"].get("subnet4", []):
                        desc = (sn.get("user-context") or {}).get("description") or ""
                        subnets[str(sn.get("id"))] = (sn.get("subnet", ""), desc)
                        for r in sn.get("reservations", []):
                            if r.get("hw-address"):
                                reserved[r["hw-address"].lower()] = {"address": r.get("ip-address"), "hostname": r.get("hostname"),
                                                                     "subnet_id": str(sn.get("id"))}
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
                log.debug("Auffällig: Kea-Konfiguration nicht lesbar: %s", e)
        if not with_leases:
            return {}, subnets, reserved
        leases: dict[str, dict] = {}
        for path in (self.kea_leases + ".2", self.kea_leases):
            try:
                with open(path, newline="", encoding="utf-8", errors="replace") as fh:
                    for row in csv.DictReader(fh):
                        mac = (row.get("hwaddr") or "").strip().lower()
                        if mac and row.get("address"):
                            old = leases.get(mac)
                            if old is not None and _since(old) > _since(row):
                                if not old.get("hostname") and row.get("hostname"):
                                    old["hostname"] = row["hostname"]
                                continue                    # .2 nach Aufräumen: je Adresse eine Zeile, Reihenfolge beliebig
                            if not row.get("hostname") and (old or {}).get("hostname"):
                                row["hostname"] = old["hostname"]   # Freigabe-Zeile ohne Namen
                            leases[mac] = row
            except OSError:
                continue
        return leases, subnets, reserved

    def dhcp(self, now: float | None = None) -> list[dict]:
        """Neue MAC-Adressen in Kea (Arbeits-Thread, alle DHCP_EVERY s). Erster Lauf merkt nur.
        Ist „Auffällig“ aus, lernt es trotzdem weiter – sonst käme beim Einschalten jedes Gerät auf einmal."""
        if not self.kea_leases:
            return []
        now = self.clock() if now is None else now
        self.dhcp_checked_at = now
        if self._dirty_settings and self.clock() - self._to_settings_at >= self.STATE_TO_SETTINGS:
            with self._lock:                         # liegengebliebene Kopie für die config.xml nachholen
                self._save_settings()
        sig = []
        for f in self._kea_files():
            try:
                st_ = os.stat(f)
                sig.append((st_.st_mtime_ns, st_.st_size))
            except OSError:
                sig.append(None)
        changed = sig != self._kea_sig
        due = any(v.get("expire", 0) <= now for v in self.state["visits"].values())
        if not changed and not due:
            return []
        self._kea_sig = sig
        from .kea import clean_hostname
        leases, subnets, reserved = self._read_kea() if changed else ({}, {}, {})
        opt = self.options()
        with self._lock:
            st = self.state
            first = st["known_macs"] is None
            known = set(st["known_macs"] or [])
            found: list[dict] = []
            nets = dict(st["mac_nets"])
            before_watch = json.dumps([st["visits"], st["last_seen"]], sort_keys=True)

            def where(sid) -> str:
                net, desc = subnets.get(str(sid), ("", ""))
                return f"{desc} ({net})" if desc and net else (desc or net or "?")

            def learn_ip(kind: str, ip: str) -> None:
                if st["known_clients"] is not None and opt["enabled"] and opt["checks"][kind]:
                    # die stündliche Durchsicht meldet dieselbe IP nicht noch einmal
                    st["known_clients"] = sorted(set(st["known_clients"]) | {ip})

            def end_visit(mac: str) -> None:
                v = st["visits"].pop(mac)
                seen = self._visit_end(v)
                st["last_seen"][mac] = [seen, v["ip"]]
                found.append(self._gone_event(mac, v, seen))

            for mac, row in sorted(leases.items(), key=lambda x: _since(x[1])):
                ip, sid = row["address"], str(row.get("subnet_id") or "")
                host = clean_hostname(row.get("hostname") or (reserved.get(mac) or {}).get("hostname"))
                before = nets.get(mac)
                nets[mac] = [sid, ip]
                if self.watched(opt, ip):
                    self._visit(st, mac, row, ip, host, where(sid), now, opt, first, found, end_visit)
                if first:
                    continue
                if mac not in known and mac not in reserved:
                    found.append({"kind": "dhcp", "key": f"dhcp|{mac}", "client": ip, "mac": mac, "name": host,
                                  "text": f"Neues Gerät per DHCP: {host or 'ohne Namen'} – {ip} in {where(sid)}, MAC {mac}"
                                          + (" (zufällig)" if random_mac(mac) else "")})
                    learn_ip("dhcp", ip)
                elif before and sid and before[0] and before[0] != sid:
                    found.append({"kind": "vlan", "key": f"vlan|{mac}|{sid}", "client": ip, "mac": mac, "name": host,
                                  "text": f"Gerät wechselt das Netz: {host or 'ohne Namen'} (MAC {mac}) – jetzt {ip} in "
                                          f"{where(sid)}, vorher {before[1]} in {where(before[0])}"})
                    learn_ip("vlan", ip)
            # Lease abgelaufen = Gerät weg (auch ohne Änderung an den Kea-Dateien)
            for mac, v in list(st["visits"].items()):
                if v.get("expire", 0) <= now:
                    end_visit(mac)
                elif not self.watched(opt, v.get("ip")):     # Netz nicht mehr überwacht: still vergessen
                    del st["visits"][mac]
            if len(st["last_seen"]) > KEEP_SEEN:
                st["last_seen"] = dict(sorted(st["last_seen"].items(), key=lambda x: x[1][0])[-KEEP_SEEN:])
            if changed:
                macs = sorted(known | set(leases) | set(reserved))[-KEEP_MACS:]
                keep = set(macs)
                nets = {m: v for m, v in nets.items() if m in keep}
            else:
                macs, nets = st["known_macs"], st["mac_nets"]
            if not opt["enabled"]:
                found = []
            if not found and macs == st["known_macs"] and nets == st["mac_nets"] \
                    and json.dumps([st["visits"], st["last_seen"]], sort_keys=True) == before_watch:
                return []                                # Kea schreibt bei jeder Verlängerung
            st["known_macs"], st["mac_nets"] = macs, nets
            return self._report(found, now, opt)

    # ------------------------------------------------------------------ überwachte Netze: Besuche
    def _visit(self, st, mac, row, ip, host, where, now, opt, first, found, end_visit) -> None:
        """Eine Lease in einem überwachten Netz: Besuch beginnen/fortschreiben; neuer Besuch nach Pause = „wieder da“."""
        start = _since(row)
        try:
            expire = float(row.get("expire") or 0)
        except ValueError:
            return
        v = st["visits"].get(mac)
        if v is not None and start > v["expire"]:        # alte Lease war schon abgelaufen -> alter Besuch zu Ende
            end_visit(mac)
            v = None
        if v is not None:
            if start > v["last"]:
                v.update(last=start, expire=expire, ip=ip, where=where, host=host or v.get("host"))
            return
        if expire <= now:                                 # alte Zeile: nur merken, wann es zuletzt da war
            if start > (st["last_seen"].get(mac) or [0])[0]:
                st["last_seen"][mac] = [start, ip]
            return
        last = st["last_seen"].get(mac)
        st["visits"][mac] = {"ip": ip, "where": where, "host": host, "start": start, "last": start, "expire": expire}
        if not first and last and start - last[0] >= opt["watch_pause_h"] * 3600:
            found.append({"kind": "back", "key": f"back|{mac}|{int(start)}", "client": ip, "mac": mac, "name": host,
                          "watch": True,
                          "text": f"Wieder da nach {_dur(start - last[0])}: {host or 'ohne Namen'} – {ip} in {where}, "
                                  f"MAC {mac}" + (" (zufällig)" if random_mac(mac) else "") + f" · zuletzt da {_at(last[0])}"})

    def _visit_end(self, v: dict) -> float:
        """Zuletzt gesehen = letzte Verlängerung oder letzte DNS-Anfrage, je nachdem was später war."""
        seen = v["last"]
        try:
            r = self.ql._r().execute("SELECT max(ts) FROM queries WHERE client = ? AND ts BETWEEN ? AND ?",
                                     (v["ip"], v["start"], v["expire"])).fetchone()
            seen = max(seen, r[0] or 0)
        except Exception:                                 # noqa: BLE001 – ohne Protokoll eben nur Kea
            pass
        return seen

    def _gone_event(self, mac: str, v: dict, seen: float) -> dict:
        """Bilanz eines Besuchs: da von–bis, DNS-Anfragen, gesperrt, meist gefragte Namen."""
        n = blocked = 0
        top: list = []
        try:
            db = self.ql._r()
            args = (v["ip"], v["start"], v["expire"])
            n, blocked = db.execute("SELECT count(*), coalesce(sum(status IN (%s)), 0) FROM queries WHERE client = ? "
                                    "AND ts BETWEEN ? AND ?" % ",".join("?" * len(_BLOCKED_CODES)),
                                    (*_BLOCKED_CODES, *args)).fetchone()
            top = db.execute("SELECT name, count(*) k FROM queries WHERE client = ? AND ts BETWEEN ? AND ? "
                             "GROUP BY name ORDER BY k DESC, name LIMIT 5", args).fetchall()
        except Exception:                                 # noqa: BLE001
            pass
        host = v.get("host")
        dns = (f"{n} DNS-Anfrage{'n' if n != 1 else ''}" + (f", {blocked} gesperrt" if blocked else "")
               + (" · meist: " + ", ".join(f"{name} {k}" for name, k in top) if top else "")) if n else "keine DNS-Anfrage"
        return {"kind": "gone", "key": f"gone|{mac}|{int(v['start'])}", "client": v["ip"], "mac": mac, "name": host,
                "watch": True, "n": n, "blocked": blocked, "start": v["start"], "end": seen,
                "text": f"Gegangen: {host or 'ohne Namen'} – {v['ip']} in {v.get('where') or '?'}, MAC {mac} · da "
                        f"{_at(v['start'])} – {_at(seen)} ({_dur(seen - v['start'])}) · {dns}"}

    def known(self) -> dict:
        """Bekannte Geräte: MACs (mit dem, was Kea gerade über sie weiß) und Client-IPs/-IDs."""
        leases, subnets, reserved = self._read_kea() if self.kea_leases else ({}, {}, {})
        from .kea import clean_hostname
        macs = []
        for mac in self.state["known_macs"] or []:
            row = leases.get(mac) or reserved.get(mac) or {}
            net, desc = subnets.get(str(row.get("subnet_id")), ("", ""))
            try:
                expire = float(row.get("expire") or 0) or None
            except ValueError:
                expire = None
            macs.append({"mac": mac, "ip": row.get("address"), "name": clean_hostname(row.get("hostname")),
                         "net": desc or net, "expire": expire, "reserved": mac in reserved, "random": random_mac(mac)})
        return {"macs": macs, "clients": list(self.state["known_clients"] or [])}

    def forget(self, mac: str | None = None, client: str | None = None) -> bool:
        """Gerät wieder als unbekannt führen – meldet es beim nächsten Auftauchen (Kea: gleich bei der nächsten Prüfung,
        wenn die Lease noch in der Datei steht)."""
        with self._lock:
            st, hit = self.state, False
            if mac:
                mac = mac.strip().lower()
                st["mac_nets"].pop(mac, None)
                if st["known_macs"] and mac in st["known_macs"]:
                    st["known_macs"] = [m for m in st["known_macs"] if m != mac]
                    hit = True
                st["reported"].pop(f"dhcp|{mac}", None)
                self._kea_sig = None                    # nächste Prüfung liest Kea neu
            if client:
                if st["known_clients"] and client in st["known_clients"]:
                    st["known_clients"] = [c for c in st["known_clients"] if c != client]
                    hit = True
                st["reported"].pop(f"device|{client}", None)
            if hit:
                self._save()
            return hit

    def events(self, days: float = 7, now: float | None = None) -> list[dict]:
        now = self.clock() if now is None else now
        ignore = self.options()["ignore"]
        return [e for e in reversed(self.state["events"]) if now - e["ts"] < days * 86400 and e["key"] not in ignore]
