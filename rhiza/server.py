"""DNS-Listener (UDP + TCP) für Clients im eigenen Netz."""

from __future__ import annotations

import asyncio
import collections
import gc
import ipaddress
import os
import socket
import sys
import logging
import struct
import threading
import time
import datetime as dt

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .config import Config
from .filter import FilterEngine, FilterFollower, FilterSet, Match
from .absender import Absender
from .geoip import GeoIP
from .groups import ClientGroups
from .querylog import BLOCKED as _BLOCKED_ORIGINS, QueryLog
from .services import ServiceBlocker, parse_pause, paused
from .local import LocalRecords
from .rewrites import PASS, Rewrites
from .resolver import Answer, Resolver
from .rootzone import Keeper
from .catalog import Catalog
from .settings import open_settings
from .shadow import Shadow
from .unbound import HostEntries, OpnsenseHostSync
from .web import close_servers

_GC: collections.deque = collections.deque(maxlen=50)      # (Ende, Generation, ms) – für den Wächter
_gc_t0 = [0.0]


def _gc_watch(phase: str, info: dict) -> None:
    if phase == "start":
        _gc_t0[0] = time.perf_counter()
    else:
        now = time.perf_counter()
        ms = (now - _gc_t0[0]) * 1000
        if ms >= 10:
            _GC.append((now, info.get("generation"), ms))


log = logging.getLogger("rhiza.server")

TCP_IDLE = 10.0
# Plugin os-rhiza liest hier, auf welchen Ports Rhiza wirklich lauscht (rhiza_dns_ports) – Port 53 -> OPNsense trägt
# nameserver 127.0.0.1 in /etc/resolv.conf ein. Nur auf der OPNsense (OPNSENSE_CORE da).
PORTS_FILE = "/var/run/rhiza.dns_ports"
OPNSENSE_CORE = "/usr/local/opnsense/version/core"
DNS_RELOAD = ["/usr/local/sbin/configctl", "dns", "reload"]
BLOCKING_MODES = ("default", "null_ip", "nxdomain", "refused", "custom_ip")
CNAME = dns.rdatatype.CNAME


def _times_index(raw: dict) -> list[tuple[str, str, dict]]:
    """Zeitliche Ausnahmen je Dienst -> [(Dienst-ID, Ziel, parse_pause(...))] – kaputte Einträge überspringen."""
    out = []
    for sid, entries in (raw or {}).items():
        for e in entries or ():
            try:
                out.append((sid, str(e["target"]), parse_pause(e["pause"])))
            except (KeyError, TypeError, ValueError) as ex:
                log.warning("Zeiten für Dienst %s ungültig: %s", sid, ex)
    return out


def _curfew_index(raw: dict) -> tuple[bool, list[tuple[str, dict]]]:
    """Zeitfilter -> (Heimnetz bleibt?, [(Ziel, parse_pause(...))])."""
    out = []
    for e in raw.get("times", []):
        try:
            out.append((str(e["target"]), parse_pause(e["pause"])))
        except (KeyError, TypeError, ValueError) as ex:
            log.warning("Zeitfilter-Eintrag ungültig: %s", ex)
    return bool(raw.get("home", True)), out


def parse_listen(spec: str) -> tuple[str, int]:
    host, _, port = spec.rpartition(":")
    return host.strip("[]"), int(port)


WILDCARD = ("0.0.0.0", "::")
_LOCAL: tuple[float, list[str]] = (0.0, [])


def local_addrs(max_age: float = 10.0) -> list[str]:
    """Eigene IP-Adressen der Maschine (ohne fe80::, die brauchen eine Schnittstelle) – für Netze wie 192.168.0.0/16 in
    den Empfangs-Adressen (24.11.2026). stdlib hat kein getifaddrs: FreeBSD/macOS `ifconfig -a`, Linux `ip -o addr`.
    10 s gemerkt (Prüfung je Minute und beim Speichern)."""
    global _LOCAL
    if time.monotonic() - _LOCAL[0] < max_age:
        return _LOCAL[1]
    import re
    import subprocess
    out: list[str] = []
    for cmd in (["ifconfig", "-a"], ["/sbin/ifconfig", "-a"], ["ip", "-o", "addr", "show"]):
        try:
            text = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for m in re.finditer(r"\binet6?\s+([0-9a-fA-F.:]+)(?:%\S+)?(?:/\d+)?", text):
            try:
                a = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            if not a.is_link_local and str(a) not in out:
                out.append(str(a))
        if out:
            break
    _LOCAL = (time.monotonic(), out)
    return out


def expand_hosts(entries) -> list[str]:
    """Einträge -> Adressen zum Binden: IP bleibt, Netz (192.168.0.0/16) = alle eigenen Adressen darin, sortiert."""
    out: list[str] = []
    for e in entries:
        if "/" not in e:
            hosts = [e]
        else:
            net = ipaddress.ip_network(e, strict=False)
            hosts = sorted((h for h in local_addrs() if ipaddress.ip_address(h) in net), key=lambda h: ipaddress.ip_address(h))
        out += [h for h in hosts if h not in out]
    return out


def plain_hosts(hosts) -> list[str]:
    """Adressen aus der Oberfläche (kv tls plain_hosts): 127.0.0.1 immer dabei (health, Monit, resolv.conf der Firewall),
    außer es lauscht ohnehin auf allen Adressen; doppelte raus, Reihenfolge bleibt."""
    out = expand_hosts(hosts)
    if "127.0.0.1" not in out and not any(h in WILDCARD for h in out):
        out.insert(0, "127.0.0.1")
    return out


def listen_hosts(cfg, settings) -> list[str]:
    """Adressen für einfaches DNS und DoT/DoH/DoQ: aus der Oberfläche (Empfang, 24.11.2026), sonst `listen` (TOML)."""
    t = settings.tls() if settings is not None else {}
    if t.get("plain_hosts"):
        return plain_hosts(t["plain_hosts"])
    return [parse_listen(x)[0] for x in cfg.listen]


def effective_listen(cfg, settings) -> list[tuple[str, int, bool, bool]]:
    """Wo einfaches DNS lauscht: Adressen aus der Oberfläche (kv tls plain_hosts) oder `listen` (TOML), Ports und UDP/TCP
    aus der Oberfläche (Schritt 1 „Empfang“, kv tls plain_udp/plain_tcp + plain_udp_port/plain_tcp_port, getrennt)
    – ohne Eintrag wie in der TOML.
    -> [(host, port, udp, tcp)]; gleicher Port für beide = ein Eintrag."""
    t = settings.tls() if settings is not None else {}
    udp, tcp = t.get("plain_udp", True), t.get("plain_tcp", True)
    if not (udp or tcp):                              # API verhindert das; alte/kaputte Daten -> wie TOML
        udp = tcp = True
    old = t.get("plain_port")                         # früher ein Port für beide
    pu, pt = t.get("plain_udp_port") or old, t.get("plain_tcp_port") or old
    toml = [parse_listen(x) for x in cfg.listen]
    if t.get("plain_hosts"):                          # eigene Adressen: Port aus der Oberfläche, sonst der erste der TOML
        base = toml[0][1] if toml else 53
        pairs = [(h, base) for h in plain_hosts(t["plain_hosts"])]
    else:
        pairs = toml
    out = []
    for h, p in pairs:
        u, c = pu or p, pt or p
        if udp and tcp and u == c:
            out.append((h, u, True, True))
        else:
            if udp:
                out.append((h, u, True, False))
            if tcp:
                out.append((h, c, False, True))
    return out


def port_free(host: str, port: int, udp: bool, tcp: bool, own: tuple[str, ...] = ()) -> str | None:
    """Belegt? Exklusiv (ohne Teilen) binden – so fällt auch ein Unbound mit so-reuseport auf, statt dass Rhiza sich
    still den Port mit ihm teilt. `own` = Protokolle ("UDP"/"TCP"), auf denen Rhiza selbst diesen Port schon auf
    anderen Adressen hält: dann mit SO_REUSEADDR prüfen – sonst scheitert der Wechsel 192.168.x.1:53 <-> 0.0.0.0:53
    an Rhizas eigenen Sockets (BSD sucht ohne SO_REUSEADDR auch über Platzhalter; gemessen OPNsense 24.11.2026: „Address
    already in use“, obwohl nur Rhiza auf 53 lauschte). Ein fremder Lauscher auf genau dieser Adresse fällt weiter auf
    (dafür bräuchte der Test SO_REUSEPORT). -> Fehlertext oder None."""
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    for kind, name, on in ((socket.SOCK_DGRAM, "UDP", udp), (socket.SOCK_STREAM, "TCP", tcp)):
        if not on:
            continue
        s = socket.socket(fam, kind)
        try:
            # TCP: alte Verbindungen im Abbau (TIME_WAIT/FIN_WAIT nach Neustart) zählen nicht, ein anderer Lauscher schon
            if kind == socket.SOCK_STREAM or name in own:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
        except OSError as e:
            return f"{host}:{port} ({name}) ist belegt oder nicht nutzbar – {e.strerror or e}"
        finally:
            s.close()
    return None


SO_REUSEPORT_LB = 0x00010000          # FreeBSD: Pakete gleichmäßig auf alle gebundenen Sockets verteilen


def shared_socket(host: str, port: int, kind: int) -> socket.socket:
    """Socket, den mehrere Rhiza-Prozesse gleichzeitig binden (Lastverteilung durch den Kernel)."""
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    opt = SO_REUSEPORT_LB if sys.platform.startswith("freebsd") else getattr(socket, "SO_REUSEPORT", None)
    if opt:
        s.setsockopt(socket.SOL_SOCKET, opt, 1)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((host, port))
    if kind == socket.SOCK_STREAM:
        s.listen(128)
    s.setblocking(False)
    return s


RECHECK_HOSTS = 5.0                 # so oft schaut Rhiza, ob sich die Unbound-Overrides in der config.xml geändert haben


class DnsServer:
    def __init__(self, resolver: Resolver, cfg: Config, shadow: Shadow | None = None, follower: bool = False):
        self.resolver, self.cfg, self.shadow = resolver, cfg, shadow
        self.follower = follower                  # Helfer-Prozess (dns_processes > 1): baut keinen Filter selbst
        self.helpers = None                       # Hauptprozess: rhiza.__main__.Helpers (für die Einstellungen)
        self.allow = [ipaddress.ip_network(n, strict=False) for n in cfg.allow]
        self.host_entries = HostEntries(cfg.unbound_host_entries) if cfg.unbound_host_entries else None
        self.records = self._build_records()
        self._records_building = False
        self._records_thread: threading.Thread | None = None
        self.settings = open_settings(cfg)
        self.groups = ClientGroups(self.settings.groups() if self.settings is not None else [])
        self._std_except = (self.settings.standard_except() if self.settings is not None
                            else {"lists": [], "services": [], "countries": []})
        self._client_extras = self.settings.client_extras() if self.settings is not None else {}
        self._svc_times = _times_index(self.settings.service_times()) if self.settings is not None else []
        self.rewrites = Rewrites(self.settings.rewrites() if self.settings is not None else [])
        self.apply_skip_rewrites()
        self._curfew_home, self._curfew = _curfew_index(self.settings.curfew() if self.settings is not None else {})
        self._target_rules = self._build_target_rules()
        self.apply_cache_settings()
        self._upstream_key = None
        self.upstream_errors: list[str] = []
        self.upstream_flushed: str | None = None
        self.apply_upstreams()
        self._tz = None
        if cfg.timezone:
            from zoneinfo import ZoneInfo
            self._tz = ZoneInfo(cfg.timezone)
        self.catalog = (Catalog(cfg.catalog_url, cfg.catalog_file)      # nur für die Oberfläche (Hauptprozess)
                        if not follower and self.settings is not None and (cfg.catalog_url or cfg.catalog_file)
                        else None)
        rules, lists, ui_rules = self.filter_sources()
        wants = cfg.filter_enabled and bool(rules or lists or ui_rules or self.settings is not None)
        if wants and follower and cfg.filter_db:
            self.filters = FilterFollower(cfg.filter_db)
        else:
            self.filters = (FilterSet(rules, lists, cfg.filter_db, list_dir=cfg.filter_list_dir,
                                      refresh=cfg.filter_refresh, ui_rules=ui_rules, rules_source="Konfiguration",
                                      share_state=True)     # Helfer können jederzeit dazukommen
                            if wants else None)
        if cfg.blocking_mode not in BLOCKING_MODES:
            raise ValueError(f"blocking_mode {cfg.blocking_mode!r} – erlaubt: {', '.join(BLOCKING_MODES)}")
        self.services = (ServiceBlocker(self.service_groups(), cfg.services_file,
                                        "" if follower else cfg.services_url,   # Helfer: nur Zwischenspeicher
                                        cfg.services_refresh, cfg.timezone,
                                        custom=self.settings.custom_services() if self.settings is not None else None)
                         if cfg.filter_enabled and (cfg.blocked_services or self.settings is not None) else None)
        if self.services is not None and self.settings is not None and not follower:
            self.services.on_catalog = self.adopt_new_services        # neue Dienste aus der Liste gleich sperren
            self.adopt_new_services(self.services.catalog_ids())
        self.querylog = QueryLog(cfg.query_log, cfg.query_log_days) if cfg.query_log else None
        self.absender = Absender(self.querylog, self.settings)     # echter Absender hinter einer Weiterleitung
        self.apply_logging()
        if self.querylog is not None:
            resolver.on_upstream = self._on_upstream              # Weltkarte „DNS-Server“ + Erdkugel live
        self.geoip = GeoIP(cfg.geoip_file, "" if follower else cfg.geoip_url) if cfg.geoip_file else None
        self.geo_blocked: set[str] = set(self.settings.geo()["blocked"]) if self.settings is not None else set()
        # Weltkarte Stufe 2: Nameserver in gesperrten Ländern nicht fragen (nach gemessenem Ort, nicht nur Datenbank)
        self.geo_avoid_ns = bool(self.settings.geo().get("avoid_ns")) if self.settings is not None else False
        self.auto_home: dict | None = None         # automatisch erkannter Standort (setzt die API)
        self.ns_avoided: dict[str, list] = {}      # ip -> [Land, Anzahl, zuletzt] – für die Weltkarte
        resolver.ns_filter = self._ns_filter
        self.anomaly = None                        # „Auffällig“: stündliche Durchsicht (nur Hauptprozess)
        if self.querylog is not None and not follower and cfg.query_log != ":memory:":
            from .anomaly import Watch
            self.anomaly = Watch(self.querylog, os.path.join(os.path.dirname(os.path.abspath(cfg.query_log)), "anomaly.json"),
                                 self.geoip, self.settings, kea_leases=cfg.kea_leases, kea_config=cfg.kea_config)
        sdb = getattr(cfg, "settings_db", "") or ""
        self.rootzone = Keeper(os.path.join(os.path.dirname(os.path.abspath(sdb)), "rootzone.json.gz")
                               if sdb and sdb != ":memory:" else None,
                               resolver, cfg, self.settings, follower)
        self.stats = {"blocked": 0, "rewritten": 0, "allowed": 0}
        self.started = time.time()
        self.selftest = None                       # (SelftestResult, Zeitpunkt) – für Oberfläche/API
        self._blocking = True                      # Schalter der API (dns/blocking)
        self._blocking_until: float | None = None  # Uhrzeit (Epoch) – danach kippt der Schalter zurück
        self._load_blocking()
        self._settings_version = self.settings.data_version() if self.settings is not None else None
        self._transports, self._servers = [], []
        self._conns: set = set()                   # offene TCP-Verbindungen (für sauberes Beenden)
        self.live_ns: collections.deque = collections.deque(maxlen=2000)   # (seq, Zeit, IP, rtt) – Erdkugel
        self.live_seq = 0
        self._tasks: set[asyncio.Task] = set()
        from .doh import DohServer
        from .dot import DotServer
        self.dot = DotServer(self)                 # DNS-over-TLS (nur Hauptprozess, an/aus über die Oberfläche)
        self.doh = DohServer(self)                 # DNS-over-HTTPS (dito)
        from .doq import DoqServer
        self.doq = DoqServer(self)                 # DNS-over-QUIC (dito)
        from .certsync import CertSync
        self.certsync = CertSync(self)             # Zertifikat von SMB-Freigabe holen (dito)
        from .webguicert import WebguiCert
        self.webguicert = WebguiCert(self)         # dasselbe Zertifikat für die OPNsense-Oberfläche (dito)
        from .update import Updater
        sdb = getattr(cfg, "settings_db", "") or ""
        self.updater = Updater(self.settings, os.path.join(os.path.dirname(os.path.abspath(sdb)), "update") if sdb else None)

    def apply_logging(self) -> None:
        """Protokoll/Statistik-Einstellungen (kv logging) – alle Prozesse, auch nach Änderung (data_version)."""
        if self.querylog is not None and self.settings is not None:
            self.querylog.configure(self.settings.logging(self.cfg.query_log_days * 24))
            self.querylog.origin_on = bool(self.settings.absender()["enabled"])

    def _on_upstream(self, ip: str, rtt: float | None) -> None:
        """Jede Frage nach draußen: Protokoll (Stunden-Summe) und Ring für die Erdkugel (live, letzte 2.000)."""
        if self.querylog is not None:
            self.querylog.add_upstream(ip, rtt)
        self.live_seq += 1
        self.live_ns.append((self.live_seq, time.time(), ip, rtt))

    # --------------------------------------------------------------- Filter-Quellen
    def filter_sources(self) -> tuple[list[str], list[str], list[str]]:
        """(Regeln aus TOML, Listen aus TOML + aktivierte aus der Oberfläche, eigene Regeln
        aus der Oberfläche) – getrennt, damit die Oberfläche richtig zählt."""
        rules, lists, ui_rules = list(self.cfg.filter_rules), list(self.cfg.filter_lists), []
        if self.settings is not None:
            ui_rules = self.settings.rules()
            ui_lists = self.settings.lists()
            lists += [x["address"] for x in ui_lists if x["enabled"] and x["address"] not in lists]
            # Quelle einer Regel ist die Adresse der Liste – im Query-Log soll ihr Name stehen
            self._list_names = {x["address"]: x["name"] for x in ui_lists if x.get("name")}
        return rules, lists, ui_rules

    def list_name(self, source: str) -> str:
        return getattr(self, "_list_names", {}).get(source) or source

    def service_groups(self) -> list[dict]:
        """Dienst-Sperren: TOML (nach clients) + die Auswahl aus der Oberfläche, die für ALLE gilt –
        je Standard/Gruppe abzüglich ihrer Ausnahmen, mit eigenem Zeitplan der Gruppe (sonst Standard).
        Einzelne Geräte nimmt _check() über services_except aus."""
        groups = [dict(g, source="Konfiguration") for g in self.cfg.blocked_services]
        if self.settings is not None:
            ui = self.settings.services()
            allx = list(ui["blocked"])
            std_ex = set(self.settings.standard_except()["services"])
            std = [x for x in allx if x not in std_ex]
            if std:
                groups.append({"services": std, "pause": ui["pause"], "source": "Oberfläche", "group": "*"})
            for g in self.settings.groups():
                mine = [x for x in allx if x not in set(g["services_except"])]
                if mine:
                    groups.append({"services": mine, "pause": g["pause"] if g["pause"] is not None else ui["pause"],
                                   "source": f"Gruppe {g['name']}", "group": g["id"]})
        return groups

    def reload_groups(self) -> None:
        """Nach Änderungen an Gruppen/Ausnahmen: Zuordnung neu, Dienste neu aufbauen."""
        if self.settings is not None:
            self.groups = ClientGroups(self.settings.groups())
            self._std_except = self.settings.standard_except()
            self._client_extras = self.settings.client_extras()
            self._svc_times = _times_index(self.settings.service_times())
            self.rewrites = Rewrites(self.settings.rewrites())
            self.apply_skip_rewrites()
            self._curfew_home, self._curfew = _curfew_index(self.settings.curfew())
            self._target_rules = self._build_target_rules()
            self.apply_cache_settings()
            self.apply_upstreams()
        self.apply_service_settings()

    def apply_skip_rewrites(self) -> None:
        """Geräte im Heimnetz ohne Schritt 2 (kv tls skip_rewrites) – wie Client-ID „nach 2“."""
        t = self.settings.tls() if self.settings is not None else {}
        self._skip2 = frozenset(x["ip"] for x in t.get("skip_rewrites", []))
        # Schritt 1: Adress-Arten aus (06.12.2026) – IPv4 (A) / IPv6 (AAAA), Antwort leer
        self._types_off = frozenset(rt for rt, k in ((dns.rdatatype.A, "answer_a"), (dns.rdatatype.AAAA, "answer_aaaa"))
                                    if not t.get(k, True))

    @staticmethod
    def target_label(target: str, groups: list[dict]) -> str:
        """„standard“ / „group:3“ / „client:192.168.5.133“ -> Text für Log/EDE."""
        if target == "standard":
            return "Standard"
        kind, _, val = target.partition(":")
        if kind == "group":
            g = next((g for g in groups if str(g["id"]) == val), None)
            return f"Gruppe {g['name']}" if g else f"Gruppe {val}"
        return f"Gerät {val}"

    def _build_target_rules(self) -> dict:
        """Eigene Regeln je Standard/Gruppe/Gerät (18.11.2026) – je Ziel eine kleine Engine im Speicher.
        Gelten vor Listen und Diensten, Gerät vor Gruppe; „@@“ dort gibt auch Dienste und Länder frei."""
        if self.settings is None:
            return {}
        groups = self.settings.groups()
        out = {}
        for target, text in self.settings.target_rules().items():
            label = self.target_label(target, groups)
            e = FilterEngine.from_lines(text.splitlines(), f"Regeln {label}")
            if e.rule_count:
                out[target] = (f"Eigene Regel ({label})", e)
        return out

    def target_engines(self, client_ip: str | None, grp: dict | None) -> list:
        """[(Bezeichnung, Engine)] in Vorrang-Reihenfolge: Gerät, dann Gruppe bzw. Standard."""
        tr = self._target_rules
        if not tr:
            return []
        keys = ([f"client:{client_ip}"] if client_ip else []) + [f"group:{grp['id']}" if grp is not None else "standard"]
        return [tr[k] for k in keys if k in tr]

    def policy(self, client_ip: str | None, who=None) -> dict:
        """Was gilt für diesen Client? Alles Gesperrte gilt für alle – abzüglich der Ausnahmen seiner
        Gruppe (bzw. von Standard) und seiner eigenen Ausnahmen. Client-ID (DoT): ihre Gruppe statt der IP."""
        grp, how = (who.group, "Client-ID") if who is not None and who.has_group else self.groups.lookup(client_ip)
        gx = ({"lists": grp["lists_except"], "services": grp["services_except"], "countries": grp["countries_except"]}
              if grp is not None else self._std_except)
        cx = self._client_extras.get(client_ip, {}) if client_ip else {}
        lists_ex = set(gx["lists"]) | set(cx.get("lists_except", []))
        allowed = None
        if lists_ex:
            allowed = (set(self.filter_sources()[1]) - lists_ex) | {"Konfiguration", "eigene Regeln"}
        countries = set(self.geo_blocked) - set(gx["countries"]) - set(cx.get("countries_except", []))
        return {"group": grp, "how": how, "filtering": grp is None or grp.get("filtering", True),
                "allowed": allowed, "service_key": grp["id"] if grp is not None else "*", "countries": countries,
                "service_except": set(cx.get("services_except", [])), "own": self.target_engines(client_ip, grp)}

    CACHE_KEYS = ("min_ttl", "max_ttl", "negative_max_ttl", "stale_max_age", "max_entries")

    def cache_config(self) -> dict:
        """Haltedauer/Größe des Caches: Oberfläche (settings_db) vor TOML. min_ttl_except = Namen ohne Mindest-TTL."""
        c = self.cfg
        base = {"min_ttl": c.min_ttl, "max_ttl": c.max_ttl, "negative_max_ttl": c.negative_max_ttl,
                "stale_max_age": c.stale_max_age, "max_entries": c.cache_max_entries}
        ui = self.settings.cache_settings() if self.settings is not None else None
        out = dict(base, **{k: int(v) for k, v in (ui or {}).items() if k in base})
        out["min_ttl_except"] = [str(x) for x in (ui or {}).get("min_ttl_except") or []]
        return dict(out, source="Oberfläche" if ui else "Konfiguration")

    def apply_cache_settings(self) -> int:
        """Sofort wirksam für neue Einträge (die TTL wird beim Speichern eines Eintrags begrenzt). Neue Ausnahmen von der
        Mindest-TTL: passende Einträge raus, damit gleich die TTL des Nameservers gilt. -> Zahl gelöschter Einträge."""
        from .querylog import IgnoreList
        u, cache = self.cache_config(), self.resolver.cache
        cache.min_ttl, cache.max_ttl = u["min_ttl"], u["max_ttl"]
        cache.negative_max_ttl, cache.stale_max_age, cache.max_entries = u["negative_max_ttl"], u["stale_max_age"], u["max_entries"]
        lines = u["min_ttl_except"]
        if lines == getattr(self, "_ttl_except_lines", None):
            return 0
        first = not hasattr(self, "_ttl_except_lines")
        old = IgnoreList(getattr(self, "_ttl_except_lines", None) or [])
        self._ttl_except_lines = lines
        cache.min_ttl_except = IgnoreList(lines) or None
        if first or cache.min_ttl_except is None:
            return 0                                   # Start / Ausnahmen entfernt: nichts löschen (gilt beim Erneuern)
        new = cache.min_ttl_except
        return cache.delete(cache.keys_matching(lambda n: new.match(n) and not old.match(n)))

    def upstream_config(self) -> dict:
        """Upstream-Einstellungen: Oberfläche (settings_db) vor TOML."""
        from .upstreams import split_text
        u = self.settings.upstream() if self.settings is not None else None
        if u is not None:
            u = dict(u, source="Oberfläche")
        else:
            c = self.cfg
            u = {"mode": c.upstream_mode, "text": "\n".join(c.upstream_dns), "strategy": c.upstream_strategy,
                 "fallback": "\n".join(c.fallback_dns), "bootstrap": "\n".join(c.bootstrap_dns),
                 "timeout": c.upstream_timeout, "source": "Konfiguration"}
        if "rules" not in u:                                  # altes gemischtes Feld / TOML: aufteilen
            u["text"], u["rules"] = split_text(u.get("text", ""))
        return u

    def apply_upstreams(self) -> None:
        """Nur bei Änderung neu aufbauen (offene DoH-Verbindungen bleiben sonst)."""
        u = self.upstream_config()
        key = repr(sorted((k, v) for k, v in u.items() if k != "source"))
        if key == self._upstream_key:
            return
        changed = self._upstream_key is not None             # beim Start nicht – der gesicherte Cache bleibt
        self._upstream_key = key
        before = self._upstream_path()
        self.upstream_errors = self.resolver.configure_upstreams(
            u.get("mode", "recursive"), u.get("text", "") + "\n" + u.get("rules", ""), u.get("strategy", "load_balance"),
            u.get("fallback", ""), u.get("bootstrap", ""), float(u.get("timeout", 3.0)))
        self.upstream_flushed = self._flush_changed(before, self._upstream_path()) if changed else None
        if self.upstream_flushed:
            log.info("Auflösung geändert – %s", self.upstream_flushed)
        if changed and before[0] and not self.resolver.forwarding and not self.follower:
            self._spawn(self._root_again())                  # zurück auf „ab Root“: jetzt primen + Selbsttest
        how = "Weiterleiten an Upstream-DNS-Server" if self.resolver.forwarding else "Rekursion ab Root"
        log.info("Auflösung: %s (%s)%s", how, u["source"],
                 f" – {len(self.resolver.upstream_spec.rules)} Domain-Regeln" if self.resolver.upstream_spec.rules else "")
        for e in self.upstream_errors:
            log.warning("Upstream-Einstellung: %s", e)

    async def _root_again(self) -> None:
        """Nach dem Umschalten Weiterleiten -> ab Root: Root-Liste holen und die Leitung prüfen (beim Weiterleiten ruhte beides)."""
        from . import selftest
        try:
            if await self.resolver.prime():
                log.info("Priming ok – Root-NS-Liste aktuell (ab Root)")
            if self.cfg.selftest_on_start or self.cfg.selftest_interval > 0:
                res = await selftest.run(self.cfg)
                (log.info if res.status == selftest.OK else log.error)(str(res))
                self.selftest = (res, time.time())
        except Exception:                                    # noqa: BLE001 – Auflösung läuft auch ohne
            log.exception("Priming/Selbsttest nach dem Umschalten fehlgeschlagen")

    def _upstream_path(self) -> tuple:
        """Woher Antworten kommen: (weiterleiten?, Standard-Server, {Domain-Regel: Server}). Timeout, Verteilung,
        Fallback, Bootstrap ändern den Weg nicht."""
        r = self.resolver
        rules = {(rule.zone, rule.wildcard): tuple(u.text for u in rule.servers) if rule.servers else "#"
                 for rule in r.upstream_spec.rules}
        return r.forwarding, tuple(u.text for u in r.upstream_spec.default) if r.forwarding else (), rules

    def _flush_changed(self, old: tuple, new: tuple) -> str | None:
        """Cache nur leeren, wo sich der Weg geändert hat (nicht bei jedem Anwenden). -> Beschreibung oder None."""
        cache = self.resolver.cache
        if old[:2] != new[:2]:                               # ab Root <-> Weiterleiten oder andere Upstreams
            n = len(cache)
            cache.flush()
            return f"Cache geleert ({n} Einträge) – anderer Weg"
        zones = {k[0] for k in set(old[2]) ^ set(new[2])} | {k[0] for k in old[2] if k in new[2] and old[2][k] != new[2][k]}
        if not zones:
            return None
        items = cache.entries()
        n = sum(cache.delete(cache.under(items, z)) for z in zones)
        return f"Cache für {', '.join(sorted(z.to_text(omit_final_dot=True) for z in zones))} geleert ({n} Einträge)"

    def now(self):
        """Uhrzeit für Zeitpläne (Zeitzone aus der Konfiguration) – dieselbe Uhr wie bei den Diensten."""
        return self.services.now() if self.services is not None else dt.datetime.now(self._tz)

    def curfew_active(self, client_ip: str | None, grp: dict | None) -> str | None:
        """Zeitfilter: liegt dieser Client gerade in einer Sperrzeit? -> Ziel (für den Grund) oder None.
        Alle passenden Einträge zählen (Gerät, seine Gruppe bzw. Standard)."""
        if not self._curfew:
            return None
        mine = {"standard" if grp is None else f"group:{grp['id']}"}
        if client_ip:
            mine.add(f"client:{client_ip}")
        now = self.now()
        for target, p in self._curfew:
            if target in mine and paused(p, now):
                return target
        return None

    @staticmethod
    def curfew_label(target: str, grp: dict | None) -> str:
        """„Kinder“, „Standard“, „Gerät 192.168.27.14“ – für den Sperrgrund (EDE, Protokoll, Prüfung)."""
        if target.startswith("group:"):
            return f"Gruppe {grp['name']}" if grp is not None and f"group:{grp['id']}" == target else target
        if target.startswith("client:"):
            return f"Gerät {target[7:]}"
        return "Standard"

    def _is_home(self, qname, rdtype) -> bool:
        """Heimnetz-Name? Lokale Zonen (Kea, privater PTR, home.arpa …) und Forward-Zonen."""
        r = self.resolver
        return (getattr(r, "local", None) is not None and r.local.answer(qname, rdtype) is not None) or \
            (getattr(r, "forward", None) is not None and r.forward.match(qname) is not None)

    def time_free(self, client_ip: str | None, grp: dict | None) -> set[str]:
        """Dienste, die für diesen Client gerade laut Zeitplan frei sind (Ziel: alle, Standard bzw. seine
        Gruppe, das Gerät selbst)."""
        mine = {"all", "standard" if grp is None else f"group:{grp['id']}"}
        if client_ip:
            mine.add(f"client:{client_ip}")
        now = self.services.now()
        return {sid for sid, target, p in self._svc_times if target in mine and paused(p, now)}

    def adopt_new_services(self, ids: set[str]) -> list[str]:
        """Neue Dienste in AdGuards Dienste-Liste werden sofort gesperrt (05.11.2026) – freigeben geht
        bewusst in der Oberfläche. Beim ersten Mal wird nur der heutige Stand gemerkt (Auswahl bleibt)."""
        if self.settings is None or not ids:
            return []
        cur = self.settings.services()
        if cur["known"] is None:
            self.settings.set_services(cur["blocked"], cur["pause"], known=sorted(ids))
            return []
        new = sorted(set(ids) - set(cur["known"]))
        if not new:
            return []
        auto = dict(cur["auto"])
        auto.update({i: time.time() for i in new})
        self.settings.set_services(sorted(set(cur["blocked"]) | set(new)), cur["pause"],
                                   known=sorted(set(cur["known"]) | set(ids)), auto=auto)
        log.info("Neue Dienste in der Dienste-Liste – gleich gesperrt: %s", ", ".join(new))
        self.apply_service_settings()
        return new

    def apply_service_settings(self) -> None:
        if self.services is not None:
            if self.settings is not None:
                self.services.update(self.service_groups(), custom=self.settings.custom_services())
            else:
                self.services.update(self.service_groups())

    def apply_filter_settings(self) -> None:
        """Nach einer Änderung in der Oberfläche: im Hintergrund neu laden und aufbauen."""
        if self.filters is not None:
            self.filters.update(*self.filter_sources())

    # --------------------------------------------------------------- Sperre an/aus
    def blocking(self) -> tuple[bool, float | None]:
        """(an?, Restsekunden des Timers oder None). Läuft der Timer ab, kippt der Zustand."""
        if self._blocking_until is not None and time.time() >= self._blocking_until:
            self._blocking, self._blocking_until = not self._blocking, None
            log.info("Sperre per Timer wieder %s", "an" if self._blocking else "aus")
        left = None if self._blocking_until is None else max(0.0, self._blocking_until - time.time())
        return self._blocking, left

    def _load_blocking(self) -> None:
        b = self.settings.blocking() if self.settings is not None else None
        if b is not None:
            self._blocking, self._blocking_until = bool(b.get("on", True)), b.get("until")

    def set_blocking(self, enabled: bool, timer: float | None = None) -> None:
        self._blocking = bool(enabled)
        self._blocking_until = time.time() + float(timer) if timer else None
        if self.settings is not None:                 # alle DNS-Prozesse sehen denselben Schalter
            self.settings.set_blocking(self._blocking, self._blocking_until)
        log.info("Sperre %s%s", "an" if enabled else "aus", f" für {timer:g} s" if timer else "")

    # --------------------------------------------------------------- Lokale Einträge
    def _build_records(self) -> LocalRecords:
        """[[local]] aus der Konfiguration + importierte Unbound-Overrides. Bei gleichem
        Namen gilt nur die Konfiguration (z. B. LANCache mit Ausnahme für den Cache selbst)."""
        if self.host_entries is None:
            return LocalRecords(self.cfg.local)
        own = {dns.name.from_text(e["name"].strip()) for e in self.cfg.local}
        imported = [e for e in self.host_entries.entries() if dns.name.from_text(e["name"]) not in own]
        return LocalRecords(list(self.cfg.local) + imported)

    def local_records(self) -> LocalRecords:
        """Aktueller Stand der lokalen Einträge. Hat sich host_entries.conf geändert, wird im
        Hintergrund neu gelesen und aufgebaut – keine Anfrage wartet darauf."""
        he = self.host_entries
        if he is not None and not self._records_building and he.changed():
            self._records_building = True
            self._records_thread = threading.Thread(target=self._rebuild_records_bg, daemon=True,
                                                    name="rhiza-local")
            self._records_thread.start()
        return self.records

    def _rebuild_records_bg(self) -> None:
        try:
            if self.host_entries.refresh(force=True):
                self.records = self._build_records()
        except Exception:
            log.exception("Unbound-Overrides: Neuaufbau fehlgeschlagen – alter Stand bleibt")
        finally:
            self._records_building = False

    # --------------------------------------------------------------- Start/Stop
    async def start(self, listen: list[str] | None = None) -> None:
        loop = asyncio.get_running_loop()
        specs = ([(*parse_listen(x), True, True) for x in listen] if listen is not None
                 else effective_listen(self.cfg, self.settings))
        self._fixed_listen = listen is not None
        await self._bind(specs)
        self.listening = specs
        if not self.follower and not self._fixed_listen:
            await asyncio.to_thread(self.publish_ports)
        if self.querylog is not None:
            self._log_task = loop.create_task(self._log_writer())
        if self.anomaly is not None and not self._fixed_listen:
            self._anomaly_task = loop.create_task(self._anomaly_watch())
            if self.anomaly.kea_leases:
                self._dhcp_task = loop.create_task(self._dhcp_watch())
        self._lag_task = loop.create_task(self._lag_watch())
        if self.settings is not None and not self._fixed_listen:
            self._rootzone_task = loop.create_task(self.rootzone.watch())
        if self.settings is not None and not self._fixed_listen:   # Helfer folgen dem Hauptprozess, alle einer
            self._follow_task = loop.create_task(self._follow_settings())   # Wiederherstellung in OPNsense (config.xml)
        if not self.follower and not self._fixed_listen and self.settings is not None:   # DoT nur im Hauptprozess
            self._net_task = loop.create_task(self._follow_nets())
            await self.apply_encrypted()
            self._dot_task = loop.create_task(self.dot.watch())
            self._doh_task = loop.create_task(self.doh.watch())
            self._doq_task = loop.create_task(self.doq.watch())
            self._cert_task = loop.create_task(self.certsync.watch())
            self._webgui_task = loop.create_task(self.webguicert.watch())
            self._update_task = loop.create_task(self.updater.watch())     # Update: Ergebnis melden, täglich prüfen
        if (not self.follower and not self._fixed_listen and self.host_entries is not None
                and OpnsenseHostSync.usable(getattr(self.cfg, "unbound_config_xml", ""))):
            self._hosts_task = loop.create_task(self._sync_unbound_hosts())   # Unbound aus: Overrides aus der config.xml

    async def _bind(self, specs) -> None:
        loop = asyncio.get_running_loop()
        for host, port, udp, tcp in specs:
            # immer teilbar: Helfer-Prozesse lassen sich im laufenden Betrieb dazu nehmen (Einstellungen)
            if udp:
                tr, _ = await loop.create_datagram_endpoint(lambda: _Udp(self),
                                                            sock=shared_socket(host, port, socket.SOCK_DGRAM))
                self._transports.append(tr)
            if tcp:
                srv = await asyncio.start_server(self._tcp_client, sock=shared_socket(host, port, socket.SOCK_STREAM))
                self._servers.append(srv)
            log.info("lausche auf %s:%d (%s)%s", host, port, "+".join(n for n, on in (("UDP", udp), ("TCP", tcp)) if on),
                     " – Helfer-Prozess" if self.follower else "")

    async def rebind(self) -> bool:
        """Einfaches DNS neu binden (Port/UDP/TCP aus der Oberfläche) – ohne Neustart. Erst die neuen Sockets, dann die
        alten zu; klappt etwas nicht, bleibt alles wie es war (ValueError). -> True, wenn sich etwas geändert hat."""
        specs = effective_listen(self.cfg, self.settings)
        if getattr(self, "listening", None) is None or specs == self.listening or self._fixed_listen:   # nicht gestartet
            return False
        old = {(h, p, k) for h, p, u, t in self.listening for k, on in (("udp", u), ("tcp", t)) if on}
        ours = {(p, k) for _, p, k in old}            # Port, den Rhiza schon hält (andere Adresse, z. B. -> 0.0.0.0)
        for h, p, udp, tcp in specs:                  # neuer Port je Protokoll: niemand sonst darf ihn haben (Unbound!)
            err = port_free(h, p, udp and (h, p, "udp") not in old, tcp and (h, p, "tcp") not in old,
                            own=tuple(n for n, k in (("UDP", "udp"), ("TCP", "tcp")) if (p, k) in ours))
            if err:
                raise ValueError(err)
        old_t, old_s = self._transports, self._servers
        self._transports, self._servers = [], []
        try:
            await self._bind(specs)
        except OSError as e:
            for tr in self._transports:
                tr.close()
            for srv in self._servers:
                srv.close()
            self._transports, self._servers = old_t, old_s
            raise ValueError(f"Lauschen geht nicht: {e.strerror or e}") from None
        for tr in old_t:
            tr.close()
        for srv in old_s:
            srv.close()                               # offene TCP-Verbindungen laufen aus
        self.listening = specs
        if not self.follower:
            await asyncio.to_thread(self.publish_ports)
        return True

    def publish_ports(self, path: str = PORTS_FILE, core: str = OPNSENSE_CORE, reload=DNS_RELOAD) -> bool:
        """OPNsense: Ports von einfachem DNS für das Plugin ablegen; anders als vorher (bzw. als die TOML, solange die
        Datei fehlt) -> resolv.conf neu schreiben lassen (configctl dns reload). -> True, wenn neu geschrieben."""
        if not os.path.isfile(core):
            return False
        ports = sorted({p for _, p, _, _ in self.listening})
        text = "".join(f"{p}\n" for p in ports)
        try:
            with open(path) as f:
                before = f.read()
        except OSError:
            before = "".join(f"{p}\n" for p in sorted({parse_listen(x)[1] for x in self.cfg.listen}))
        if os.path.isfile(path) and before == text:
            return False
        try:
            tmp = f"{path}.tmp"
            with open(tmp, "w") as f:
                f.write(text)
            os.replace(tmp, path)
        except OSError as e:
            log.warning("Ports für das Plugin nicht abgelegt (%s): %s", path, e)
            return False
        if before != text and reload:
            import subprocess
            try:
                r = subprocess.run(reload, capture_output=True, timeout=60)
                log.info("DNS-Ports %s -> resolv.conf neu (%s)", ",".join(map(str, ports)) or "-",
                         "ok" if r.returncode == 0 else f"Exit {r.returncode}")
            except (OSError, subprocess.SubprocessError) as e:
                log.warning("resolv.conf nicht neu geschrieben: %s", e)
        return True

    async def _follow_nets(self, every: float = 60.0) -> None:
        """Netze in den Adressen von DNS (einfach) (z. B. 192.168.0.0/16): neue oder weggefallene Schnittstelle ->
        neu binden, Helfer neu starten. DoT/DoH/DoQ prüfen das selbst in watch()."""
        while True:
            await asyncio.sleep(every)
            try:
                if not any("/" in h for h in self.settings.tls().get("plain_hosts") or []):
                    continue
                await asyncio.to_thread(local_addrs)
                before = getattr(self, "listening", None)
                if await self.rebind():
                    log.info("Adressen im Netz geändert: %s -> %s", len(before or []), len(self.listening))
                    if self.helpers is not None:
                        await asyncio.to_thread(self.helpers.restart_all)
            except ValueError as e:
                log.warning("Adressen im Netz: neu binden geht nicht – %s", e)
            except Exception:
                log.exception("Adressen im Netz nicht geprüft")

    async def _follow_settings(self, every: float = 2.0) -> None:
        """Mehrere DNS-Prozesse: Änderungen eines anderen Prozesses (Oberfläche läuft im Hauptprozess)
        an settings_db übernehmen – Gruppen, Ausnahmen, Dienste, Länder, Schalter „Sperre aus“."""
        while True:
            await asyncio.sleep(every)
            try:
                v = await asyncio.to_thread(self.settings.data_version)     # config.xml lesen ≠ DNS-Thread
                if v == self._settings_version:
                    continue
                self._settings_version = v
                from . import sysconfig
                sysconfig.refresh(self, sysconfig.apply(self.cfg, self.settings.config_overrides()))
                self.geo_blocked = set(self.settings.geo()["blocked"])
                self.geo_avoid_ns = bool(self.settings.geo().get("avoid_ns"))
                self.apply_logging()
                self._load_blocking()
                self.reload_groups()                  # auch Dienste neu (im Hintergrund)
                if not self.follower:                 # Hauptprozess: von außen geändert (z. B. OPNsense-Sicherung zurück)
                    log.info("Einstellungen von außen geändert (%s) – übernommen", self.settings.store)
                    self.apply_filter_settings()
                    await self.apply_encrypted()
            except Exception:
                log.exception("Einstellungen nicht übernommen")

    async def _sync_unbound_hosts(self, every: float = RECHECK_HOSTS) -> None:
        """Overrides in der OPNsense geändert -> host_entries.conf neu schreiben lassen (Unbound tut es nicht, wenn aus)."""
        sync = self.unbound_sync = OpnsenseHostSync(self.cfg.unbound_config_xml)
        while True:
            try:
                await asyncio.to_thread(sync.check)   # Datei + PHP ≠ DNS-Thread
            except Exception:
                log.exception("Unbound-Overrides aus der config.xml: Prüfung fehlgeschlagen")
            await asyncio.sleep(every)

    async def _lag_watch(self, every: float = 0.1, limit: float = 0.05) -> None:
        """Meldet, wenn der DNS-Thread (Event-Loop) hängt – mit Speicherbereinigung, falls eine lief.
        Kriterium vor dem Umschalten: Cache-Treffer < 1 ms; hier sieht man, was das stört."""
        if _gc_watch not in gc.callbacks:
            gc.callbacks.append(_gc_watch)
        while True:
            t = time.perf_counter()
            await asyncio.sleep(every)
            late = time.perf_counter() - t - every
            if late >= limit:
                now = time.perf_counter()
                hits = [f"GC gen{g} {ms:.0f} ms" for end, g, ms in _GC if end >= now - late - every]
                log.warning("DNS-Thread hing %.0f ms (%s)", late * 1000,
                            ", ".join(hits) if hits else "keine Speicherbereinigung")

    async def _log_writer(self) -> None:
        """Protokoll alle 2 s auf die Platte, einmal pro Stunde alte Einträge löschen."""
        n = 0
        while True:
            await asyncio.sleep(2)
            try:
                t = time.perf_counter()
                k = await asyncio.to_thread(self.querylog.write, self.querylog.take())   # Platte ≠ DNS-Thread
                ms = (time.perf_counter() - t) * 1000
                if ms >= 500:
                    log.warning("Abfrageprotokoll: %d Zeilen schreiben dauerte %.0f ms", k, ms)
                n += 1
                if n % 1800 == 1 and not self.follower:           # aufräumen nur im Hauptprozess
                    gone = await asyncio.to_thread(self.querylog.prune)
                    if gone:
                        log.info("Abfrageprotokoll: %d alte Einträge gelöscht", gone)
                    await asyncio.to_thread(self.querylog.warm)
            except Exception:
                log.exception("Abfrageprotokoll: Schreiben fehlgeschlagen")

    async def _anomaly_watch(self, first: float = 300.0) -> None:
        """„Auffällig“: 5 min nach dem Start, dann alle `every` Minuten (Seite „Auffällig“, Std. 60) – im Arbeits-Thread.
        Neuer Takt gilt ohne Neustart (alle 30 s nachgesehen)."""
        await asyncio.sleep(first)
        last = -1e18
        while True:
            if time.monotonic() - last >= self.anomaly.options()["every"] * 60:
                last = time.monotonic()
                try:
                    await asyncio.to_thread(self.querylog.flush)
                    await asyncio.to_thread(self.anomaly.run)
                except Exception:
                    log.exception("Auffällig: Durchsicht fehlgeschlagen")
            await asyncio.sleep(30)

    async def _dhcp_watch(self) -> None:
        """„Auffällig“: neue MAC in Kea – gleich beim Start (erster Lauf merkt nur), dann alle `dhcp_every` s (Std. 30)."""
        while True:
            try:
                await asyncio.to_thread(self.anomaly.dhcp)
            except Exception:
                log.exception("Auffällig: Kea-Prüfung fehlgeschlagen")
            await asyncio.sleep(self.anomaly.options()["dhcp_every"])

    async def stop(self) -> None:
        for name in ("_anomaly_task", "_dhcp_task", "_log_task", "_lag_task", "_follow_task", "_net_task", "_dot_task", "_doh_task", "_doq_task", "_cert_task", "_webgui_task", "_update_task",
                     "_hosts_task", "_rootzone_task"):
            task = getattr(self, name, None)
            if task is not None:
                task.cancel()
        if self.querylog is not None:
            self.querylog.flush()
        for tr in self._transports:
            tr.close()
        await close_servers(self._servers, self._conns)
        await self.dot.close()
        await self.doh.close()
        await self.doq.close()

    async def apply_encrypted(self) -> None:
        """DoT und DoH nach den Einstellungen (an/aus, Port, Zertifikat) – ohne Neustart."""
        await self.dot.apply()
        await self.doh.apply()
        await self.doq.apply()

    def _spawn(self, coro) -> None:
        t = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    # --------------------------------------------------------------- Zugriff
    def allowed(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip.split("%")[0])
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return any(addr in n for n in self.allow)

    # --------------------------------------------------------------- Kern
    async def handle(self, wire: bytes, client_ip: str, udp: bool, who=None, via: tuple | None = None) -> bytes | None:
        """via = (tcp|udp, IP, Port) des Pakets – nur fürs Protokoll (echter Absender, absender.py)."""
        try:
            q = dns.message.from_wire(wire)
        except dns.exception.DNSException:
            return _formerr(wire)
        if q.flags & dns.flags.QR:
            return None                                  # war eine Antwort – ignorieren
        r = dns.message.make_response(q, recursion_available=True,
                                      our_payload=self.cfg.edns_payload)
        if who is not None and who.refuse:               # DoT: Client-ID fehlt/unbekannt („nur erlaubte“)
            r.set_rcode(dns.rcode.REFUSED)
            if q.edns >= 0:
                r.use_edns(0, payload=self.cfg.edns_payload, options=[dns.edns.EDEOption(18, who.refuse)])
            return r.to_wire()
        if not self.allowed(client_ip) and not (who is not None and who.has_group):   # von außen nur mit DoT-Zuordnung
            r.set_rcode(dns.rcode.REFUSED)
            return r.to_wire()
        if q.opcode() != dns.opcode.QUERY:
            r.set_rcode(dns.rcode.NOTIMP)
            return r.to_wire()
        if len(q.question) != 1:
            r.set_rcode(dns.rcode.FORMERR)
            return r.to_wire()
        qn = q.question[0]
        if qn.rdclass != dns.rdataclass.IN or qn.rdtype in (dns.rdatatype.AXFR, dns.rdatatype.IXFR):
            r.set_rcode(dns.rcode.REFUSED)
            return r.to_wire()

        t0 = asyncio.get_running_loop().time()
        try:
            ans: Answer = await self.answer_for(qn.name, qn.rdtype, client_ip, who)
        except Exception:
            log.exception("Fehler bei %s %s", qn.name, dns.rdatatype.to_text(qn.rdtype))
            ans = Answer(dns.rcode.SERVFAIL, origin="error")
        if self.querylog is not None and not ans.nolog:
            ms = (asyncio.get_running_loop().time() - t0) * 1000
            reason = ans.note or next((text for _, text in ans.ede if text), "")
            self.querylog.add(who.cid if who is not None and who.cid else client_ip, qn.name, qn.rdtype, ans.origin or "error", ans.rcode,
                              ans.answer, ms, reason, via=via)

        r.set_rcode(ans.rcode)
        r.answer.extend(ans.answer)
        r.authority.extend(ans.authority)
        if q.edns >= 0 and self._send_ede(ans, qn.rdtype):
            r.use_edns(0, payload=self.cfg.edns_payload,
                       options=[dns.edns.EDEOption(code, text or None) for code, text in ans.ede])

        if self.shadow is not None:
            self._spawn(self.shadow.check(qn.name, qn.rdtype, ans))

        limit = 65535
        if udp:
            limit = max(512, min(q.payload, self.cfg.edns_payload)) if q.edns >= 0 else 512
        try:
            return r.to_wire(max_size=limit)
        except dns.exception.TooBig:
            r.answer.clear()
            r.authority.clear()
            r.additional.clear()
            r.flags |= dns.flags.TC
            return r.to_wire()

    async def answer_for(self, qname, rdtype, client_ip: str | None, who=None) -> Answer:
        """Reihenfolge: Umschreibungen aus der Oberfläche -> Zeitfilter -> eigene Einträge (nie gefiltert) -> Filter -> Resolver -> Filter
        auf CNAME-Ziele der Antwort (Tarnung per CNAME). Alles Clientabhängige liegt hier,
        hinter dem neutralen Cache."""
        if rdtype in self._types_off:                  # 1 Empfang: IPv4/IPv6 aus -> leer (NODATA), für alle
            return Answer(dns.rcode.NOERROR, [], [self._block_rr(qname, "SOA")], cached=True, origin="special",
                          note=f"Empfang: {'IPv4 (A)' if rdtype == dns.rdatatype.A else 'IPv6 (AAAA)'} aus",
                          nolog=True)          # nicht protokollieren (06.12.2026)
        byid = who is not None and who.has_group        # DoT mit Client-ID: deren Gruppe statt der IP
        grp = (who.group if byid else self.groups.lookup(client_ip)[0]) if (self.rewrites or self._curfew) else None
        # Einstieg nach 2: ohne Umschreibungen/eigene Einträge – Client-ID „nach 2“ oder Gerät auf der Liste (Empfang)
        public = who.public if who is not None and who.has_group else client_ip in self._skip2
        rw = self.rewrites.answer(qname, rdtype, client_ip, grp) if self.rewrites and not public else None
        if rw is not None and rw is not PASS:          # 2 Umschreibung aus der Oberfläche: Gerät > Gruppe > alle
            return await self._local_answer(rw, rdtype)
        local = self.local_records().answer(qname, rdtype, client_ip) if rw is None and not public else None
        if self._curfew and self.blocking()[0]:        # 2 Zeitfilter: Sperrzeit für Gruppe/Gerät
            hit = self.curfew_active(client_ip, grp)
            if hit is not None:
                if self._curfew_home:                  # Heimnetz bleibt: eigene Einträge, Kea, lokale Zonen
                    if local is not None:
                        return await self._local_answer(local, rdtype)
                    if self._is_home(qname, rdtype):
                        return await self.resolver.resolve(qname, rdtype)
                return self._blocked(qname, rdtype, None, text=f"Zeitfilter: Sperrzeit ({self.curfew_label(hit, grp)})",
                                     origin="curfew")
        if local is not None:
            return await self._local_answer(local, rdtype)
        engine = self.filters.engine() if self.filters is not None else None
        pol = self.policy(client_ip, who)
        filtering = (engine is not None or self.services is not None or bool(pol["own"])) and self.blocking()[0] and pol["filtering"]
        m = self._check(engine, qname, rdtype, client_ip, pol) if filtering else None
        if m is not None and m.action == "block":
            self.stats["blocked"] += 1
            return self._blocked(qname, rdtype, m)
        if m is not None and m.action == "rewrite":
            self.stats["rewritten"] += 1
            return await self._rewritten(qname, rdtype, m)
        if m is not None:
            self.stats["allowed"] += 1
        ans = await self.resolver.resolve(qname, rdtype)
        if ans.origin == "geo_ns":                    # nur Nameserver in gesperrten Ländern (für alle)
            self.stats["blocked"] += 1
            return self._blocked(qname, rdtype, None, text=ans.ede[0][1] if ans.ede else "Land gesperrt", origin="geo")
        if (pol["countries"] and self.geoip is not None and self.blocking()[0] and pol["filtering"]
                and (m is None or m.action != "allow")):
            ans = self._geo_filter(qname, rdtype, ans, pol["countries"])
            if ans.origin == "geo":
                self.stats["blocked"] += 1
                return ans
        if filtering and m is None:
            for rr in ans.answer:
                if rr.rdtype == CNAME:
                    target = rr[0].target
                    # Ziel als CNAME-Eintrag prüfen (wie AdGuard): $dnstype=~CNAME greift nicht
                    m2 = self._check(engine, target, CNAME, client_ip, pol)
                    if m2 is not None and m2.action == "block":
                        self.stats["blocked"] += 1
                        return self._blocked(qname, rdtype, m2, via=target)
                    if m2 is not None and m2.action == "allow":
                        break
        return ans

    def geo_home(self) -> tuple[float, float] | None:
        """Standort für die Anycast-Prüfung: Oberfläche (manuell; automatisch = zuletzt erkannt) > TOML > keiner."""
        h = self.settings.geo()["home"] if self.settings is not None else None
        if h and h.get("auto"):
            h = self.auto_home
        if h and h.get("lat") is not None:
            return float(h["lat"]), float(h["lon"])
        if self.cfg.home_lat or self.cfg.home_lon:
            return float(self.cfg.home_lat), float(self.cfg.home_lon)
        return None

    def _ns_filter(self, ips: list[str], infra) -> tuple[list[str], dict[str, str], dict[str, str]]:
        """Weltkarte Stufe 2: Nameserver, die in einem gesperrten Land stehen, nicht mehr fragen. Ort laut
        GeoIP; widerspricht die gemessene Laufzeit (Anycast in der Nähe: weiter weg als RTT × 100 km + 300 km), zählt
        der Server als nah und bleibt. Ohne Messung gilt die Datenbank. Gilt für alle (der Cache ist neutral);
        „Sperre aus“ schaltet es mit ab. -> (erlaubte IPs in gleicher Reihenfolge, {übergangene IP: Land},
        {noch nie gemessene IP: Land laut Datenbank} – der Resolver misst sie mit einer neutralen Frage)."""
        blocked = self.geo_blocked
        if not (self.geo_avoid_ns and blocked and self.geoip is not None and self.blocking()[0]):
            return ips, {}, {}
        from .geoview import KM_PER_MS_RTT, SLACK_KM, distance_km
        home = self.geo_home()
        ok, avoided, unknown = [], {}, {}
        for ip in ips:
            loc = self.geoip.locate(ip)
            if loc is None or loc[0] not in blocked:
                ok.append(ip)
                continue
            info = infra.get(ip) if infra is not None else None
            if home is not None and loc[3] is not None and info is not None:
                if not info.samples:
                    unknown[ip] = loc[0]          # erst messen
                    continue
                if distance_km(home[0], home[1], loc[3], loc[4]) > info.srtt * 1000 * KM_PER_MS_RTT + SLACK_KM:
                    ok.append(ip)                 # Anycast: antwortet schneller, als es von dort ginge
                    continue
            avoided[ip] = loc[0]
            e = self.ns_avoided.setdefault(ip, [loc[0], 0, 0.0])
            e[1] += 1
            e[2] = time.time()
        return ok, avoided, unknown

    def _geo_filter(self, qname, rdtype, ans: Answer, blocked: set | None = None) -> Answer:
        """Länder-Sperre: Adressen (A/AAAA) in gesperrten Ländern aus der Antwort nehmen. Bleibt für
        die gefragte Art nichts übrig -> wie eine Sperre (0.0.0.0/::, EDE 15). Nach dem Cache, weil
        clientabhängig werden kann (Gruppen); private Adressen haben kein Land und bleiben."""
        blocked = self.geo_blocked if blocked is None else blocked
        out, hit, had = [], set(), False
        for rr in ans.answer:
            if rr.rdtype not in (dns.rdatatype.A, dns.rdatatype.AAAA):
                out.append(rr)
                continue
            keep = []
            for rd in rr:
                loc = self.geoip.locate(rd.address)
                if loc is not None and loc[0] in blocked:
                    hit.add(loc[0])
                else:
                    keep.append(rd)
            if rr.rdtype == rdtype:
                had = True
            if len(keep) == len(rr):
                out.append(rr)
            elif keep:
                out.append(dns.rrset.from_rdata_list(rr.name, rr.ttl, keep))
        if not hit:
            return ans
        text = "Land gesperrt: " + ", ".join(sorted(hit))
        if had and not any(rr.rdtype == rdtype for rr in out):
            return self._blocked(qname, rdtype, None, text=text, origin="geo")
        return Answer(ans.rcode, out, ans.authority, stale=ans.stale, cached=ans.cached,
                      ede=ans.ede + [(dns.edns.EDECode.FILTERED, f"Adressen entfernt – {text}")], origin=ans.origin)

    def _check(self, engine, name, rdtype, client_ip, pol: dict | None = None) -> Match | None:
        """Filterregeln (nur die Listen der Gruppe), dann gesperrte Dienste (der Gruppe bzw. Standard).
        Eine ausdrückliche Ausnahme (@@) in den Filterregeln schlägt die Dienst-Sperre."""
        pol = pol if pol is not None else self.policy(client_ip)
        for label, own in pol.get("own", ()):               # eigene Regeln: Gerät, dann Gruppe/Standard – vor allem anderen
            m = own.check(name, rdtype, client_ip)
            if m is not None:
                m.label = label
                return m
        m = engine.check(name, rdtype, client_ip, pol["allowed"]) if engine is not None else None
        if m is not None and m.action == "allow":
            return m
        if self.services is not None:
            exc = pol.get("service_except")
            if self._svc_times:
                free = self.time_free(client_ip, pol["group"])
                if free:
                    exc = set(exc or ()) | free
            s = self.services.check(name, rdtype, client_ip, pol["service_key"], exc)
            if s is not None:
                return s
        return m

    def _send_ede(self, ans: Answer, rdtype) -> bool:
        """EDE (RFC 8914) nur bei Sperren und Antworten ohne Adresse/Fehlern – nie an eine gültige Antwort.
        iOS wertet EDE aus: an einer echten Antwort kann es die als gesperrt behandeln (Blocky #1273, iOS 17.2
        „blocked by (null)“). Betrifft Serve-Stale (EDE 3), $dnsrewrite und teilweise Länder-Sperre (EDE 17);
        im Query-Log steht der Grund trotzdem. Sperrgrund abschaltbar (`blocked_ede`, 25.11.2026)."""
        if not ans.ede:
            return False
        if ans.origin in _BLOCKED_ORIGINS:
            return getattr(self.cfg, "blocked_ede", True)
        return ans.rcode != dns.rcode.NOERROR or not any(rr.rdtype == rdtype for rr in ans.answer)

    def _who(self, m: Match, plain: str = "Filter") -> str:
        """Wer gesperrt hat, für EDE und Query-Log: „Filter (HaGeZi Pro)“, „Dienst Samsung“, „Eigene Regel (Gruppe
        Kinder)“. Bei einer Regel, die in mehreren Listen steht, die erste Liste, die sie hat (25.11.2026)."""
        if m.label != "Filter":
            return m.label
        src = self.list_name(m.rule.source)
        return f"{plain} ({src})" if src else plain

    def _blocked(self, qname, rdtype, m: Match | None, via=None, text: str | None = None,
                 origin: str | None = None) -> Answer:
        cfg, ttl = self.cfg, self.cfg.blocked_response_ttl
        if text is None:
            text = f"{self._who(m)}: {m.text}" + (f" (CNAME {via.to_text().rstrip('.')})" if via is not None else "")
        ede = [(dns.edns.EDECode.BLOCKED, text[:200])]
        if origin is None:
            origin = "service" if m.label.startswith("Dienst") else "blocked"
        # Bausteine einmal parsen, nicht je Anfrage (Lasttest: from_text kostete ~0,9 ms je Sperre)
        if cfg.blocking_mode == "refused":
            return Answer(dns.rcode.REFUSED, ede=ede, cached=True, origin=origin)
        if cfg.blocking_mode == "nxdomain":
            return Answer(dns.rcode.NXDOMAIN, [], [self._block_rr(qname, "SOA")], ede=ede, cached=True, origin=origin)
        if rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            return Answer(dns.rcode.NOERROR, [self._block_rr(qname, rdtype)], ede=ede, cached=True, origin=origin)
        return Answer(dns.rcode.NOERROR, [], [self._block_rr(qname, "SOA")], ede=ede, cached=True,
                      origin=origin)   # NODATA

    def _block_rr(self, qname, kind) -> dns.rrset.RRset:
        """RRset der Sperr-Antwort aus vorgefertigter RDATA (0.0.0.0 / :: / eigene IP / SOA)."""
        cfg, ttl = self.cfg, self.cfg.blocked_response_ttl
        cache = self.__dict__.setdefault("_block_rd", {})
        rd = cache.get(kind)
        if rd is None:
            custom = cfg.blocking_mode == "custom_ip"
            if kind == "SOA":
                rd = dns.rdata.from_text("IN", "SOA", f"rhiza. hostmaster.rhiza. 1 3600 600 86400 {ttl}")
            elif kind == dns.rdatatype.A:
                rd = dns.rdata.from_text("IN", "A", cfg.blocking_ipv4 if custom else "0.0.0.0")
            else:
                rd = dns.rdata.from_text("IN", "AAAA", cfg.blocking_ipv6 if custom else "::")
            cache[kind] = rd
        return dns.rrset.from_rdata(qname, ttl, rd)

    async def _rewritten(self, qname, rdtype, m: Match) -> Answer:
        """$dnsrewrite / hosts-Umschreibung: rcode-Schlüsselwort, CNAME (Ziel wird
        normal aufgelöst) oder Werte vom gefragten Typ – sonst NODATA."""
        ttl = self.cfg.blocked_response_ttl
        label = self._who(m, "Umschreibung")
        ede = [(dns.edns.EDECode.FILTERED, f"{label}: {m.text}"[:200])]
        for rcode, rt, _ in m.rewrites:
            if rcode != dns.rcode.NOERROR:
                return Answer(rcode, ede=ede, cached=True, origin="rewritten")
        cname = next((v for _, rt, v in m.rewrites if rt == CNAME and v), None)
        if cname is not None and rdtype != CNAME:
            target = dns.name.from_text(cname)
            chain = [dns.rrset.from_text(qname, ttl, "IN", "CNAME", target.to_text())]
            rest = await self.resolver.resolve(target, rdtype)
            return Answer(rest.rcode, chain + rest.answer, rest.authority, ede=ede + rest.ede,
                          origin="rewritten")
        vals = [v for _, rt, v in m.rewrites if rt == rdtype and v]
        if not vals:
            return Answer(dns.rcode.NOERROR, [], [], ede=ede, cached=True, origin="rewritten")
        rr = dns.rrset.from_text_list(qname, ttl, "IN", rdtype,
                                      [v if rdtype not in (dns.rdatatype.MX, CNAME, dns.rdatatype.PTR,
                                                          dns.rdatatype.SRV) or v.endswith(".")
                                       else v + "." for v in vals])
        return Answer(dns.rcode.NOERROR, [rr], ede=ede, cached=True, origin="rewritten")

    async def _local_answer(self, local, rdtype) -> Answer:
        """Zeigt ein lokaler Eintrag per CNAME woanders hin, wird das Ziel normal weiter aufgelöst."""
        chain = list(local.answer)
        last = chain[-1] if chain else None
        if (last is not None and last.rdtype == dns.rdatatype.CNAME
                and rdtype not in (dns.rdatatype.CNAME, dns.rdatatype.ANY)):
            rest = await self.resolver.resolve(last[0].target, rdtype)
            return Answer(rest.rcode, chain + rest.answer, rest.authority, cached=rest.cached, ede=rest.ede,
                          origin="local")
        return Answer(local.rcode, chain, local.authority, cached=True, origin="local")

    async def _tcp_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer, port = writer.get_extra_info("peername")[:2]
        self._conns.add(writer)
        lock = asyncio.Lock()

        async def answer(data):
            resp = await self.handle(data, peer, udp=False, via=("tcp", peer, port))
            if resp is not None:
                async with lock:
                    writer.write(struct.pack("!H", len(resp)) + resp)
                    await writer.drain()
        try:
            while True:                    # mehrere Anfragen pro Verbindung, RFC 7766
                hdr = await asyncio.wait_for(reader.readexactly(2), TCP_IDLE)
                data = await asyncio.wait_for(reader.readexactly(struct.unpack("!H", hdr)[0]), TCP_IDLE)
                self._spawn(answer(data))  # Antworten dürfen außer der Reihe kommen
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            self._conns.discard(writer)
            writer.close()


def _formerr(wire: bytes) -> bytes | None:
    if len(wire) < 12:
        return None
    qid = struct.unpack("!H", wire[:2])[0]
    return struct.pack("!HHHHHH", qid, 0x8000 | 0x0080 | dns.rcode.FORMERR, 0, 0, 0, 0)


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, server: DnsServer):
        self.server = server

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        async def run():
            resp = await self.server.handle(data, addr[0], udp=True, via=("udp", addr[0], addr[1]))
            if resp is not None:
                self.transport.sendto(resp, addr)
        self.server._spawn(run())
