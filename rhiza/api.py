"""Pi-hole-API v6 kompatibel – Stufe 1: auth, dns/blocking, stats, history, queries, info/version.

Nach der veröffentlichten OpenAPI-Beschreibung von Pi-hole FTL (nur zum Testen geladen, nicht
im Repo – EUPL). Antworten haben die Felder der Spezifikation plus `took`; Rhiza-eigene
Angaben (echte Herkunft, Sperrgrund) stehen zusätzlich unter `rhiza`.

Anmeldung wie Pi-hole: POST /api/auth {"password"} -> Sitzung (sid, csrf, 30 min, bei jeder
Nutzung verlängert). sid per Header X-FTL-SID oder sid, Query ?sid= oder Cookie sid; bei
Cookie braucht jede Änderung den Header X-FTL-CSRF. Ohne gesetztes Passwort ist keine
Anmeldung nötig. Das Passwort liegt nur als PBKDF2-Hash in der Konfiguration (`rhiza passwd`).

Status-Zuordnung Rhiza -> Pi-hole: upstream/servfail -> FORWARDED, cache/local -> CACHE,
stale -> CACHE_STALE, special/rewritten -> SPECIAL_DOMAIN, blocked -> GRAVITY(_CNAME),
service -> DENYLIST(_CNAME), error -> UNKNOWN.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import gzip
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import time
import urllib.parse
from dataclasses import dataclass

import dns.exception
import dns.name
import dns.rdatatype
import dns.reversename

from . import __version__, cacheview, geoview
from .querylog import BLOCKED, CACHED, FORWARDED, STATUS, QueryLog
from .web import LOCAL, Request, Response

log = logging.getLogger("rhiza.api")

UI_DIR = os.path.join(os.path.dirname(__file__), "ui")
UI_FILES = {"/": ("index.html", "text/html; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
            "/i18n.js": ("i18n.js", "text/javascript; charset=utf-8"),     # Sprache (Deutsch | Englisch)
            "/en.js": ("en.js", "text/javascript; charset=utf-8"),         # Wörterbuch Englisch
            "/app.css": ("app.css", "text/css; charset=utf-8"),
            "/favicon.svg": ("favicon.svg", "image/svg+xml"),
            "/view.html": ("view.html", "text/html; charset=utf-8"),     # Weltkarte zum Einbetten (IP-Symcon), nur lesen
            "/world.json": ("world.json", "application/json"),       # Natural Earth 110m, gemeinfrei
            "/anleitung.pdf": ("anleitung.pdf", "application/pdf"),  # Anleitung, „? Hilfe“ springt per #id an die Stelle
            "/hilfe.json": ("hilfe.json", "application/json")}       # Rechtsklick „Hilfe zu …“: Feld -> Sprungmarke
# Oberfläche: nur eigene Dateien, keine Inline-Skripte, nichts von fremden Servern, nicht einbettbar
UI_HEADERS = [("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; "
               "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
               "form-action 'self'"),
              ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
              ("X-Frame-Options", "DENY")]
PDF_HEADERS = [("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")]
# view.html darf überall eingebettet werden: sie zeigt nur, ändern geht mit dem Lese-Schlüssel nicht (kein Klickfang möglich)
VIEW_HEADERS = [(k, v.replace("frame-ancestors 'none'", "frame-ancestors *")) for k, v in UI_HEADERS if k != "X-Frame-Options"]
# was der Lese-Schlüssel darf: nur diese GETs (Weltkarte, Erdkugel)
VIEW_PATHS = {"/api/rhiza/geo", "/api/rhiza/globe"}
PBKDF2_ROUNDS = 200_000
OPNSENSE_CORE = "/usr/local/opnsense/version/core"   # da = OPNsense (Plugin-Oberfläche über den Unix-Socket)
LOGIN_FAILS_PER_MIN = 5
LOCAL_SUFFIXES = {"localhost", "localdomain", "home.arpa", "internal", "lan", "local", "home"}   # gibt es im Internet nicht
TYPES = ["A", "AAAA", "ANY", "SRV", "SOA", "PTR", "TXT", "NAPTR", "MX", "DS", "RRSIG", "DNSKEY", "NS",
         "SVCB", "HTTPS"]
PIHOLE_STATUS = ["UNKNOWN", "GRAVITY", "FORWARDED", "CACHE", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED_IP",
                 "EXTERNAL_BLOCKED_NULL", "EXTERNAL_BLOCKED_NXRA", "GRAVITY_CNAME", "REGEX_CNAME",
                 "DENYLIST_CNAME", "RETRIED", "RETRIED_DNSSEC", "IN_PROGRESS", "DBBUSY", "SPECIAL_DOMAIN",
                 "CACHE_STALE", "EXTERNAL_BLOCKED_EDE15"]
REPLIES = ["UNKNOWN", "NODATA", "NXDOMAIN", "CNAME", "IP", "DOMAIN", "RRNAME", "SERVFAIL", "REFUSED",
           "NOTIMP", "OTHER", "DNSSEC", "NONE", "BLOB"]
TO_PIHOLE = {"upstream": "FORWARDED", "forward": "FORWARDED", "servfail": "FORWARDED", "cache": "CACHE", "local": "CACHE",
             "stale": "CACHE_STALE", "special": "SPECIAL_DOMAIN", "rewritten": "SPECIAL_DOMAIN",
             "blocked": "GRAVITY", "service": "DENYLIST", "error": "UNKNOWN", "geo": "DENYLIST",
             "curfew": "DENYLIST"}
FROM_PIHOLE = {"FORWARDED": ["upstream", "forward", "servfail"], "CACHE": ["cache", "local"],
               "CACHE_STALE": ["stale"], "SPECIAL_DOMAIN": ["special", "rewritten"],
               "GRAVITY": ["blocked"], "GRAVITY_CNAME": ["blocked"], "DENYLIST": ["service", "geo", "curfew"],
               "DENYLIST_CNAME": ["service"], "UNKNOWN": ["error"]}


# ----------------------------------------------------------------- Passwort
def hash_password(password: str, rounds: int = PBKDF2_ROUNDS) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return f"pbkdf2_sha256${rounds}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt, dk = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), base64.b64decode(salt), int(rounds))
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


@dataclass
class Session:
    sid: str
    csrf: str
    remote: str
    expires: float


def _pihole_status(status: str, reason: str) -> str:
    st = TO_PIHOLE.get(status, "UNKNOWN")
    if status in BLOCKED and "(CNAME " in reason:
        st += "_CNAME"
    return st


def _int(v, default: int) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _bool(v) -> bool:
    return str(v).lower() in ("1", "true", "yes")


async def _bg(fn, *args, **kw):
    """Auswertung des Abfrageprotokolls in einem Arbeits-Thread – nie im DNS-Thread (Event-Loop).
    Gemessen (OPNsense, 1,35 Mio. Zeilen): 24 h 99 ms, 30 Tage 3,6 s."""
    return await asyncio.to_thread(fn, *args, **kw)

class Api:
    def __init__(self, server, cfg, clock=time.time):
        self.srv, self.cfg, self.clock = server, cfg, clock
        if getattr(server, "anomaly", None) is not None:
            server.anomaly.namer = self.client_name          # „Auffällig“: Gerätenamen aus PTR/Kea
        self.sessions: dict[str, Session] = {}
        self._fails: dict[str, list[float]] = {}
        self.routes = {
            ("GET", "/api/auth"): self.get_auth, ("POST", "/api/auth"): self.post_auth,
            ("DELETE", "/api/auth"): self.delete_auth,
            ("GET", "/api/dns/blocking"): self.get_blocking, ("POST", "/api/dns/blocking"): self.post_blocking,
            ("GET", "/api/stats/summary"): self.summary, ("GET", "/api/stats/top_domains"): self.top_domains,
            ("GET", "/api/stats/top_clients"): self.top_clients, ("GET", "/api/stats/query_types"): self.query_types,
            ("GET", "/api/stats/upstreams"): self.upstreams, ("GET", "/api/stats/recent_blocked"): self.recent_blocked,
            ("GET", "/api/history"): self.history, ("GET", "/api/history/clients"): self.history_clients,
            ("GET", "/api/queries"): self.queries, ("GET", "/api/info/version"): self.version,
            ("GET", "/api/rhiza/status"): self.rhiza_status,
            ("GET", "/api/rhiza/filter"): self.filter_get,
            ("POST", "/api/rhiza/filter/lists"): self.filter_list_add,
            ("PUT", "/api/rhiza/filter/rules"): self.filter_rules_put,
            ("GET", "/api/rhiza/targets"): self.targets_get,
            ("PUT", "/api/rhiza/targets"): self.targets_put,
            ("POST", "/api/rhiza/filter/refresh"): self.filter_refresh,
            ("GET", "/api/rhiza/filter/check"): self.filter_check,
            ("GET", "/api/rhiza/filter/own"): self.own_rules_get,
            ("PUT", "/api/rhiza/filter/own"): self.own_rules_put,
            ("POST", "/api/rhiza/filter/own/rule"): self.own_rule_add,
            ("GET", "/api/rhiza/services"): self.services_get,
            ("PUT", "/api/rhiza/services"): self.services_put,
            ("PUT", "/api/rhiza/services/times"): self.service_times_put,
            ("POST", "/api/rhiza/services/custom"): self.custom_service_put,
            ("DELETE", "/api/rhiza/services/custom"): self.custom_service_delete,
            ("GET", "/api/rhiza/curfew"): self.curfew_get,
            ("PUT", "/api/rhiza/curfew"): self.curfew_put,
            ("GET", "/api/rhiza/cache"): self.cache_get,
            ("DELETE", "/api/rhiza/cache"): self.cache_delete,
            ("GET", "/api/rhiza/rewrites"): self.rewrites_get,
            ("POST", "/api/rhiza/rewrites"): self.rewrite_add,
            ("GET", "/api/rhiza/rewrites/test"): self.rewrite_test,
            ("GET", "/api/rhiza/upstream"): self.upstream_get,
            ("PUT", "/api/rhiza/upstream"): self.upstream_put,
            ("POST", "/api/rhiza/upstream/check"): self.upstream_check,
            ("POST", "/api/rhiza/upstream/test"): self.upstream_test,
            ("POST", "/api/rhiza/query"): self.query_post,
            ("GET", "/api/rhiza/rootzone"): self.rootzone_get,
            ("PUT", "/api/rhiza/rootzone"): self.rootzone_put,
            ("POST", "/api/rhiza/rootzone/fetch"): self.rootzone_fetch,
            ("POST", "/api/rhiza/rootzone/measure"): self.rootzone_measure,
            ("GET", "/api/rhiza/tls"): self.tls_get,
            ("POST", "/api/rhiza/tls/check"): self.tls_check,
            ("PUT", "/api/rhiza/tls"): self.tls_put,
            ("POST", "/api/rhiza/tls/apple"): self.tls_apple,
            ("GET", "/api/rhiza/tls/apple/file"): self.tls_apple_file,
            ("GET", "/api/rhiza/tls/smb"): self.tls_smb_get,
            ("PUT", "/api/rhiza/tls/smb"): self.tls_smb_put,
            ("POST", "/api/rhiza/tls/smb/fetch"): self.tls_smb_fetch,
            ("GET", "/api/rhiza/tls/webgui"): self.tls_webgui_get,
            ("PUT", "/api/rhiza/tls/webgui"): self.tls_webgui_put,
            ("GET", "/api/rhiza/netcup"): self.netcup_get,
            ("PUT", "/api/rhiza/netcup"): self.netcup_put,
            ("GET", "/api/rhiza/netcup/zone"): self.netcup_zone_get,
            ("PUT", "/api/rhiza/netcup/zone"): self.netcup_zone_put,
            ("POST", "/api/rhiza/netcup/records"): self.netcup_records_post,
            ("GET", "/api/rhiza/netcup/dnssec"): self.netcup_dnssec,
            ("GET", "/api/rhiza/netcup/backups"): self.netcup_backups,
            ("POST", "/api/rhiza/netcup/restore"): self.netcup_restore,
            ("GET", "/api/rhiza/cache/settings"): self.cache_settings_get,
            ("PUT", "/api/rhiza/cache/settings"): self.cache_settings_put,
            ("GET", "/api/rhiza/system"): self.system_get,
            ("GET", "/api/rhiza/settings/export"): self.settings_export,
            ("POST", "/api/rhiza/settings/import"): self.settings_import,
            ("GET", "/api/rhiza/config"): self.config_get,
            ("PUT", "/api/rhiza/config"): self.config_put,
            ("POST", "/api/rhiza/password"): self.password_post,
            ("GET", "/api/rhiza/logging"): self.logging_get,
            ("PUT", "/api/rhiza/logging"): self.logging_put,
            ("POST", "/api/rhiza/logging/clear"): self.logging_clear,
            ("GET", "/api/rhiza/gotify"): self.gotify_get,
            ("PUT", "/api/rhiza/gotify"): self.gotify_put,
            ("POST", "/api/rhiza/gotify/test"): self.gotify_test,
            ("GET", "/api/rhiza/update"): self.update_get,
            ("PUT", "/api/rhiza/update"): self.update_put,
            ("POST", "/api/rhiza/update/check"): self.update_check,
            ("POST", "/api/rhiza/update/install"): self.update_install,
            ("POST", "/api/rhiza/update/upload"): self.update_upload,
            ("POST", "/api/rhiza/monit/event"): self.monit_event,
            ("PUT", "/api/rhiza/system"): self.system_put,
            ("GET", "/api/rhiza/groups"): self.groups_get,
            ("POST", "/api/rhiza/groups"): self.group_add,
            ("GET", "/api/rhiza/clients"): self.clients_get,
            ("PUT", "/api/rhiza/clients/group"): self.client_assign,
            ("GET", "/api/rhiza/anomalies"): self.anomalies_get, ("PUT", "/api/rhiza/anomalies"): self.anomalies_put,
            ("POST", "/api/rhiza/anomalies/check"): self.anomalies_check,
            ("POST", "/api/rhiza/anomalies/ignore"): self.anomalies_ignore,
            ("GET", "/api/rhiza/anomalies/known"): self.anomalies_known,
            ("POST", "/api/rhiza/anomalies/forget"): self.anomalies_forget,
            ("GET", "/api/rhiza/geo"): self.geo_get,
            ("GET", "/api/rhiza/globe"): self.globe_get, ("GET", "/api/rhiza/timeline"): self.timeline,
            ("PUT", "/api/rhiza/geo"): self.geo_put,
            ("PUT", "/api/rhiza/geo/home"): self.geo_home_put,
            ("GET", "/api/rhiza/absender"): self.absender_get, ("PUT", "/api/rhiza/absender"): self.absender_put,
            ("POST", "/api/rhiza/absender"): self.absender_report,
            ("GET", "/api/rhiza/embed"): self.embed_get,
            ("PUT", "/api/rhiza/embed"): self.embed_put,
            ("POST", "/api/rhiza/geo/home/detect"): self.geo_home_detect,
        }
        # Pfade mit Kennung: /api/rhiza/filter/lists/<id>
        self.param_routes = [
            (("PATCH", re.compile(r"/api/rhiza/filter/lists/(\d+)")), self.filter_list_patch),
            (("DELETE", re.compile(r"/api/rhiza/filter/lists/(\d+)")), self.filter_list_delete),
            (("PATCH", re.compile(r"/api/rhiza/groups/(\d+)")), self.group_patch),
            (("DELETE", re.compile(r"/api/rhiza/groups/(\d+)")), self.group_delete),
            (("PATCH", re.compile(r"/api/rhiza/rewrites/(\d+)")), self.rewrite_patch),
            (("DELETE", re.compile(r"/api/rhiza/rewrites/(\d+)")), self.rewrite_delete),
        ]
        # Apple-Profil zum Abholen: Kennung = Berechtigung (zufällig, 10 min), damit ein normaler Link reicht
        self.public = {("GET", "/api/auth"), ("POST", "/api/auth"), ("DELETE", "/api/auth"), ("GET", "/api/rhiza/tls/apple/file"),
                       ("POST", "/api/rhiza/absender")}       # eigener Schlüssel, kann nur melden (absender.py)
        self._apple_files: dict[str, tuple[float, bytes, str]] = {}

    # ------------------------------------------------------------- Rahmen
    @property
    def log(self) -> QueryLog | None:
        return self.srv.querylog

    async def handle(self, req: Request) -> Response:
        t0 = time.perf_counter()
        path = req.path.rstrip("/") or "/"
        if not path.startswith("/api"):
            return self._ui(req, path)
        fn = self.routes.get((req.method, path))
        if fn is None:
            for (method, pat), handler in self.param_routes:
                m = pat.fullmatch(path)
                if m and method == req.method:
                    fn = (lambda h, arg: (lambda r: h(r, int(arg))))(handler, m.group(1))
                    break
        if fn is None:
            known = any(p == path for _, p in self.routes) or any(
                pat.fullmatch(path) for (_, pat), _ in self.param_routes)
            return self._error(405 if known else 404, "not_found" if not known else "method_not_allowed",
                               "Not found" if not known else "Method not allowed", path, t0)
        req.view = False
        why = self._foreign(req)
        if why:
            log.warning("API %s %s von %s abgelehnt: %s", req.method, path, req.client, why)
            return self._error(403, "forbidden", "Forbidden", why, t0)
        if (req.method, path) not in self.public and req.client != LOCAL and \
                self._session(req, require_csrf=True) is None and not self._view_ok(req, path):
            if req.method != "GET":                   # Änderung ohne gültige Sitzung – sonst unsichtbar
                log.info("API %s %s abgelehnt: nicht angemeldet (Sitzung abgelaufen?)", req.method, path)
            return self._error(401, "unauthorized", "Unauthorized", None, t0)
        try:
            status, data, headers = await fn(req)
        except ValueError as e:
            log.info("API %s %s abgelehnt: %s", req.method, path, e)
            return self._error(400, "bad_request", "Invalid request", str(e), t0)
        if status >= 400 and req.method != "GET" and path != "/api/rhiza/absender":     # kommt im Takt, meldet absender.py selbst
            log.info("API %s %s abgelehnt (%d): %s", req.method, path, status,
                     (data.get("error") or {}).get("message") if isinstance(data, dict) else "")
        if status == 204:
            return Response(204, b"", headers=headers)
        if isinstance(data, Response):                 # Datei (z. B. Apple-Profil) statt JSON
            return data
        data["took"] = round(time.perf_counter() - t0, 6)
        return Response.json(data, status, headers)

    def _foreign(self, req: Request) -> str | None:
        """Ohne Passwort gibt es keine Sitzung, die eine fremde Webseite im Browser eines Geräts aus dem Netz aufhält –
        dann prüft Rhiza, woher die Anfrage kommt. -> Grund der Ablehnung oder None. Mit Passwort schützt die Sitzung."""
        if req.client == LOCAL or self.cfg.api_password_hash:
            return None
        host = req.headers.get("host", "").lower()
        if host and not self._own_host(host):         # fremder Name, der auf Rhiza zeigt (DNS-Rebinding)
            return "Ohne Passwort nur über die IP-Adresse oder einen Namen aus dem Heimnetz – oder erst ein Passwort setzen"
        if req.method in ("GET", "HEAD"):             # lesen kann eine fremde Seite die Antwort nicht (kein CORS)
            return None
        origin = req.headers.get("origin")
        site = req.headers.get("sec-fetch-site", "same-origin")
        if site not in ("same-origin", "none") or (
                origin is not None and origin.lower() not in (f"http://{host}", f"https://{host}")):
            return "Änderung von einer fremden Webseite – ohne Passwort abgelehnt"
        return None

    def _own_host(self, host: str) -> bool:
        """Host-Kopf: IP-Adresse, Name ohne Punkt, Endung nur fürs Heimnetz. Nicht private_domains:
        die sind vom Rebind-Schutz ausgenommen, also genau die Namen, die auf Rhiza zeigen könnten."""
        try:
            name = (urllib.parse.urlsplit("//" + host).hostname or "").rstrip(".")
        except ValueError:
            return False
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            pass
        return bool(name) and ("." not in name or any(name.endswith("." + d) for d in LOCAL_SUFFIXES))

    def _view_ok(self, req: Request, path: str) -> bool:
        """Lese-Schlüssel (Einbetten, z. B. IP-Symcon): nur GET auf VIEW_PATHS, nur wenn eingeschaltet."""
        key = req.headers.get("x-rhiza-view", "")
        st = self.srv.settings
        if not key or req.method != "GET" or path not in VIEW_PATHS or st is None:
            return False
        e = st.embed()
        if not (e["enabled"] and e["key"] and hmac.compare_digest(key.encode(), e["key"].encode())):
            return False
        req.view = True
        return True

    async def embed_get(self, req):
        st = self._need_settings()
        e = st.embed()
        return 200, {"enabled": e["enabled"], "key": e["key"], "path": "/view.html"}, []

    async def embed_put(self, req):
        """{enabled, new_key}: an/aus; neuer Schlüssel macht alte Links ungültig."""
        st = self._need_settings()
        body = self._body(req)
        e = st.embed()
        if "enabled" in body:
            if not isinstance(body["enabled"], bool):
                raise ValueError("enabled: an oder aus")
            e["enabled"] = body["enabled"]
        if body.get("new_key") or (e["enabled"] and not e["key"]):
            e["key"] = secrets.token_urlsafe(24)
        st.set_embed(e)
        log.info("Einbetten (Weltkarte): %s", "an" if e["enabled"] else "aus")
        return 200, {"enabled": e["enabled"], "key": e["key"], "path": "/view.html"}, []

    def _ui(self, req: Request, path: str) -> Response:
        """Oberfläche: feste Liste von Dateien – kein Pfad aus der Anfrage geht ans Dateisystem."""
        hit = UI_FILES.get(path)
        if path == "/" and not getattr(self.cfg, "web_ui", True) and req.client != LOCAL:
            # Oberfläche gesperrt (06.12.2026): nur über die OPNsense – API (IP-Symcon) und view.html bleiben
            return Response(403, "Rhizas Oberfläche ist hier abgeschaltet – bitte über die OPNsense öffnen: "
                            "Dienste → Rhiza DNS.\n".encode(), "text/plain; charset=utf-8", list(UI_HEADERS))
        if hit is None or req.method not in ("GET", "HEAD"):
            return Response(404, b"Nicht gefunden\n", "text/plain; charset=utf-8", list(UI_HEADERS))
        name, ctype = hit
        with open(os.path.join(UI_DIR, name), "rb") as fh:
            body = fh.read()
        # PDF ohne CSP: der PDF-Betrachter des Browsers braucht eigene Skripte/Plugins (default-src 'self' legte ihn lahm)
        heads = VIEW_HEADERS if path == "/view.html" else PDF_HEADERS if ctype == "application/pdf" else UI_HEADERS
        return Response(200, b"" if req.method == "HEAD" else body, ctype, list(heads))

    def _error(self, status, key, message, hint, t0) -> Response:
        return Response.json({"error": {"key": key, "message": message, "hint": hint},
                              "took": round(time.perf_counter() - t0, 6)}, status)

    # ------------------------------------------------------------- Anmeldung
    def _sid_from(self, req: Request) -> tuple[str | None, bool]:
        for v in (req.headers.get("x-ftl-sid"), req.headers.get("sid"), req.query.get("sid")):
            if v:
                return v, False
        c = req.cookies.get("sid")
        return (c, True) if c else (None, False)

    def _session(self, req: Request, require_csrf: bool = False):
        """Gültige Sitzung (wird verlängert) – True ohne Passwort, None wenn nicht angemeldet."""
        if not self.cfg.api_password_hash:
            return True
        now = self.clock()
        for sid in [s for s, x in self.sessions.items() if x.expires <= now]:
            del self.sessions[sid]
        sid, from_cookie = self._sid_from(req)
        sess = self.sessions.get(sid) if sid else None
        if sess is None:
            return None
        if from_cookie and require_csrf and req.method != "GET" and \
                not hmac.compare_digest(req.headers.get("x-ftl-csrf", "").encode(), sess.csrf.encode()):
            return None
        sess.expires = now + self.cfg.api_session_timeout
        return sess

    def _session_obj(self, valid: bool, sess: Session | None = None, message: str | None = None) -> dict:
        validity = -1 if sess is None else round(sess.expires - self.clock())
        return {"session": {"valid": valid, "totp": False, "sid": sess.sid if sess else None,
                            "csrf": sess.csrf if sess else None, "validity": validity, "message": message}}

    async def get_auth(self, req):
        if req.client == LOCAL:                       # OPNsense-Oberfläche: dort schon angemeldet
            return 200, self._session_obj(True, None, "local socket"), []
        if not self.cfg.api_password_hash:
            return 200, self._session_obj(True, None, "no password set"), []
        sess = self._session(req)
        if sess is None:
            sid, _ = self._sid_from(req)
            return 401, self._session_obj(False, None, "session invalid" if sid else "no SID provided"), []
        return 200, self._session_obj(True, sess, None), []

    async def _check_password(self, req: Request, pw: str) -> bool | None:
        """Passwort prüfen mit Bremse je Absender -> True | False | None (gesperrt: 5 Fehlversuche in 1 min).
        Der Versuch zählt schon VOR der Prüfung (die läuft im Thread) – sonst kämen gleichzeitige Versuche alle durch."""
        now = self.clock()
        fails = [t for t in self._fails.get(req.client, []) if now - t < 60]
        self._fails[req.client] = fails
        if len(fails) >= LOGIN_FAILS_PER_MIN:
            log.warning("API: Anmeldung von %s gesperrt nach Fehlversuchen (%d in 1 min)", req.client, len(fails))
            return None
        fails.append(now)
        ok = await asyncio.to_thread(verify_password, pw, self.cfg.api_password_hash)
        if ok:                                        # richtig: zählt nicht (die Liste kann inzwischen eine neue sein)
            with contextlib.suppress(ValueError):
                self._fails[req.client].remove(now)
        return ok

    async def _need_password(self, req: Request, pw, wrong: str) -> None:
        ok = await self._check_password(req, str(pw or ""))
        if ok is None:
            raise ValueError("Zu viele falsche Passwörter – bitte eine Minute warten")
        if not ok:
            raise ValueError(wrong)

    async def post_auth(self, req):
        if not self.cfg.api_password_hash:
            return 200, self._session_obj(True, None, "no password set"), []
        try:
            body = req.json() or {}
        except ValueError:
            body = {}
        pw = body.get("password") if isinstance(body, dict) else None
        if not isinstance(pw, str):
            raise ValueError("No password found in JSON payload")
        ok = await self._check_password(req, pw)
        if ok is None:
            return 429, {"error": {"key": "too_many_requests", "message": "Too many requests",
                                   "hint": "login rate limit"}}, []
        if not ok:
            return 401, self._session_obj(False, None, "password incorrect"), []
        sess = Session(secrets.token_urlsafe(18), secrets.token_urlsafe(18), req.client,
                       self.clock() + self.cfg.api_session_timeout)
        self.sessions[sess.sid] = sess
        cookie = f"sid={sess.sid}; SameSite=Strict; Path=/; Max-Age={self.cfg.api_session_timeout}; HttpOnly"
        return 200, self._session_obj(True, sess, "correct password"), [("Set-Cookie", cookie)]

    async def delete_auth(self, req):
        if not self.cfg.api_password_hash:
            return 404, {}, []
        sess = self._session(req, require_csrf=True)
        if sess is None:
            return 401, self._session_obj(False, None, "no SID provided"), []
        del self.sessions[sess.sid]
        return 204, {}, []

    # ------------------------------------------------------------- DNS-Steuerung
    async def get_blocking(self, req):
        on, timer = self.srv.blocking()
        return 200, {"blocking": "enabled" if on else "disabled", "timer": timer}, []

    async def post_blocking(self, req):
        try:
            body = req.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            raise ValueError("Invalid request body data (no valid JSON)")
        if not isinstance(body.get("blocking"), bool):
            return 400, {"error": {"key": "body_error", "message": 'No "blocking" boolean in body data',
                                   "hint": None}}, []
        timer = body.get("timer")
        if timer is not None and not isinstance(timer, (int, float)):
            raise ValueError('"timer" must be a number or null')
        self.srv.set_blocking(body["blocking"], timer)
        return await self.get_blocking(req)

    # ------------------------------------------------------------- Statistik
    async def _need_log(self) -> QueryLog:
        if self.log is None:
            raise ValueError("Abfrageprotokoll ist aus (query_log in der Konfiguration setzen)")
        await _bg(self.log.write, self.log.take())         # Neuestes mit auswerten, Platte im Arbeits-Thread
        return self.log

    def _blocked_rules(self) -> int:
        n = 0
        if self.srv.filters is not None:
            n += self.srv.filters.engine().rule_count
        if self.srv.services is not None:
            n += sum(g.engine.rule_count for g in self.srv.services.groups if g.engine is not None)
        return n

    async def summary(self, req):
        q = await self._need_log()
        now = self.clock()
        st = await _bg(q.stats, since=now - 86400)
        by = st["by_status"]
        total = sum(by.values())
        blocked = sum(by[s] for s in BLOCKED)
        last10 = await _bg(q.stats, since=now - 600)
        status = {k: 0 for k in PIHOLE_STATUS}
        for ours, n in by.items():
            status[TO_PIHOLE.get(ours, "UNKNOWN")] += n
        for ours, n in st["via_cname"].items():          # wie /api/queries: Sperre über CNAME-Ziel
            status[TO_PIHOLE[ours]] -= n
            status[TO_PIHOLE[ours] + "_CNAME"] += n
        types = {k: st["types"].get(k, 0) for k in TYPES}
        types["OTHER"] = sum(n for k, n in st["types"].items() if k not in TYPES)
        replies = {k: st["replies"].get(k, 0) for k in REPLIES}
        all_clients = await _bg(q.clients_total)
        out = await _bg(q.upstream_totals, now - 86400)
        built = getattr(self.srv.filters, "built_at", None) if self.srv.filters is not None else None
        return 200, {
            "queries": {"total": total, "blocked": blocked,
                        "percent_blocked": round(blocked / total * 100, 2) if total else 0.0,
                        "unique_domains": st["unique_domains"],
                        "forwarded": sum(by[s] for s in FORWARDED), "cached": sum(by[s] for s in CACHED),
                        "frequency": round(sum(last10["by_status"].values()) / 600, 3),
                        "types": types, "status": status, "replies": replies},
            "clients": {"active": st["clients"], "total": all_clients},
            "gravity": {"domains_being_blocked": self._blocked_rules(), "last_update": int(built or 0)},
            "rhiza": {"status": by, "upstream_ms": round(st["upstream_ms"], 1), "out": out},
        }, []

    async def top_domains(self, req):
        q = await self._need_log()
        since = self.clock() - 86400
        client = (req.query.get("client") or "").strip()
        if client:                                    # Rhiza: wohin fragt dieser Client (Übersicht, aufklappbar)
            await _bg(q.flush)
            rows = await _bg(q.cross, "client", client, since, _int(req.query.get("count"), 10))
            return 200, {"client": client, "domains": [{"domain": d, "count": n, "blocked": b} for d, n, b in rows]}, []
        items = await _bg(q.top, "name", since, _int(req.query.get("count"), 10), _bool(req.query.get("blocked")),
                          True, req.query.get("sort") == "out")
        st = (await _bg(q.stats, since=since))["by_status"]
        # rhiza_out: davon ins Internet gefragt (ab Root/weitergeleitet), der Rest kam aus Cache/lokal/Filter
        return 200, {"domains": [{"domain": d, "count": n, "rhiza_out": o} for d, n, o in items],
                     "total_queries": sum(st.values()), "blocked_queries": sum(st[s] for s in BLOCKED)}, []

    def client_name(self, ip: str) -> str | None:
        """Name eines Clients aus eigenen PTR-Einträgen (Unbound-Overrides, [[local]]) oder Kea."""
        try:
            rev = dns.reversename.from_address(ip)
        except (ValueError, dns.exception.SyntaxError):
            return None
        local = self.srv.local_records().answer(rev, dns.rdatatype.PTR, None)
        if local is None and self.srv.resolver.local.kea is not None:
            local = self.srv.resolver.local.kea.answer(rev, dns.rdatatype.PTR)
        for rr in (local.answer if local is not None else []):
            if rr.rdtype == dns.rdatatype.PTR:
                return rr[0].target.to_text().rstrip(".")
        return None

    async def top_clients(self, req):
        q = await self._need_log()
        since = self.clock() - 86400
        domain = (req.query.get("domain") or "").strip().lower().rstrip(".")
        if domain:                                    # Rhiza: wer fragt diesen Namen (Übersicht, aufklappbar)
            await _bg(q.flush)
            rows = await _bg(q.cross, "name", domain, since, _int(req.query.get("count"), 10))
            return 200, {"domain": domain, "clients": [{"ip": ip, "name": self.client_name(ip) or "", "count": n,
                                                        "blocked": b} for ip, n, b in rows]}, []
        blocked = True if _bool(req.query.get("blocked")) else None
        rows = await _bg(q.top, "client", since, _int(req.query.get("count"), 10), blocked)
        st = (await _bg(q.stats, since=since))["by_status"]
        return 200, {"clients": [{"ip": ip, "name": self.client_name(ip) or "", "count": n} for ip, n in rows],
                     "total_queries": sum(st.values()), "blocked_queries": sum(st[s] for s in BLOCKED)}, []

    async def query_types(self, req):
        st = await _bg((await self._need_log()).stats, since=self.clock() - 86400)
        types = {k: st["types"].get(k, 0) for k in TYPES}
        types["OTHER"] = sum(n for k, n in st["types"].items() if k not in TYPES)
        return 200, {"types": types}, []

    async def upstreams(self, req):
        st = await _bg((await self._need_log()).stats, since=self.clock() - 86400)
        by = st["by_status"]
        fwd = sum(by[s] for s in FORWARDED)
        z = {"response": 0.0, "variance": 0.0}
        return 200, {"upstreams": [
            {"ip": "blocklist", "name": "blocklist", "port": -1, "count": sum(by[s] for s in BLOCKED),
             "statistics": z},
            {"ip": "cache", "name": "cache", "port": -1, "count": sum(by[s] for s in CACHED), "statistics": z},
            {"ip": "root", "name": "Rekursion ab Root (Rhiza)", "port": 53, "count": fwd,
             "statistics": {"response": round(st["upstream_ms"] / 1000, 6), "variance": 0.0}},
        ], "forwarded_queries": fwd, "total_queries": sum(by.values())}, []

    async def recent_blocked(self, req):
        return 200, {"blocked": await _bg((await self._need_log()).recent_blocked, _int(req.query.get("count"), 1))}, []

    async def history(self, req):
        now = self.clock()
        return 200, {"history": await _bg((await self._need_log()).history, now - 86400, now)}, []

    async def timeline(self, req):
        """Verlauf der Übersicht: ?from=&to= (Unix-Zeit, Vorgabe letzte 24 h) &step= (Sekunden, querylog.STEPS)."""
        q = req.query
        try:
            lo, hi = (float(q[k]) if q.get(k) else None for k in ("from", "to"))
            step = int(q.get("step") or 3600)
        except ValueError:
            raise ValueError("Zeitraum oder Schritt ungültig") from None
        return 200, await _bg((await self._need_log()).timeline, lo, hi, step), []

    async def history_clients(self, req):
        now = self.clock()
        top, totals, others, hist = await _bg((await self._need_log()).client_history, now - 86400, now,
                                              n=_int(req.query.get("N"), 20))
        clients = {ip: {"name": self.client_name(ip), "total": totals[ip]} for ip in top}
        if others:
            clients["0.0.0.0"] = {"name": "other clients", "total": others}
        return 200, {"clients": clients, "history": hist}, []

    FROM_CACHE = {"cache", "upstream", "forward", "stale"}     # Antworten, die im Cache liegen (können)

    def _cache_left(self, rows, limit: int = 200) -> dict:
        """(Name, Typ) -> {"left", "ttl"} in s: wie lange die Antwort JETZT noch aus dem Cache kommt | None = nicht mehr drin.
        Läuft im DNS-Thread (dort lebt der Cache) – darum höchstens `limit` Zeilen. Hat jeder DNS-Prozess seinen eigenen Cache,
        gäbe es keine eindeutige Antwort -> leer."""
        h = self.srv.helpers
        if h is not None and not h.shared and h.total > 1:
            return {}
        out = {}
        for r in rows[:limit]:
            key = (r["name"], r["type"])
            if key in out or r["status"] not in self.FROM_CACHE:
                continue
            try:
                t = self.srv.resolver.cache.lifetime(dns.name.from_text(r["name"]), dns.rdatatype.from_text(r["type"]))
            except (dns.exception.DNSException, ValueError):
                continue
            out[key] = None if t is None else {"left": round(t[0]), "ttl": t[1]}
        return out

    async def queries(self, req):
        q = await self._need_log()
        a = req.query
        statuses = None
        if a.get("rhiza_status"):                       # Erweiterung: Rhiza-Status, Komma-Liste
            statuses = [s for s in a["rhiza_status"].split(",") if s]
            bad = [s for s in statuses if s not in STATUS]
            if bad:
                raise ValueError(f"unknown rhiza_status {bad[0]!r}")
        elif a.get("status"):
            statuses = FROM_PIHOLE.get(a["status"].upper())
            if statuses is None:
                raise ValueError(f"unknown status {a['status']!r}")
        qtype = None
        if a.get("type"):
            qtype = dns.rdatatype.from_text(a["type"].upper())
        text = (a.get("q") or "").strip().lower().rstrip(".") or None     # Erweiterung: Domain, Client-ID, IP oder Gerätename
        text_clients = []
        if text:
            needle = text.replace("*", "")
            for ip in await _bg(q.known_clients):
                n = self.client_name(ip)
                if n and needle and needle in n.lower():
                    text_clients.append(ip)
        rows, filtered, total = await _bg(
            q.search,
            limit=min(_int(a.get("length"), 100), 10_000), offset=_int(a.get("start"), 0),
            cursor=_int(a.get("cursor"), 0) or None,
            since=float(a["from"]) if a.get("from") else None, until=float(a["until"]) if a.get("until") else None,
            domain=a.get("domain") or None, client=a.get("client_ip") or None, qtype=qtype,
            statuses=statuses, reply=a.get("reply") or None, text=text, text_clients=text_clients)
        names: dict[str, str | None] = {}
        out = []
        left = self._cache_left(rows)
        for r in rows:
            if r["client"] not in names:
                names[r["client"]] = self.client_name(r["client"])
            cname = None
            if "(CNAME " in r["reason"]:
                cname = r["reason"].rsplit("(CNAME ", 1)[1].rstrip(")")
            out.append({
                "id": r["id"], "time": r["ts"], "type": r["type"], "domain": r["name"], "cname": cname,
                "status": _pihole_status(r["status"], r["reason"]),
                "client": {"ip": r["client"], "name": names[r["client"]]},
                "dnssec": "UNKNOWN", "reply": {"type": r["reply"], "time": round((r["ms"] or 0) / 1000, 6)},
                "list_id": None, "upstream": ("root#53" if r["status"] == "upstream" else "upstream#53") if r["status"] in FORWARDED else None,
                "ede": {"code": 15 if r["status"] in BLOCKED else 0, "text": r["reason"] or None},
                "rhiza": {"status": r["status"], "answer": r["answer"], "reason": r["reason"], "origin": self._origin(r["origin"]),
                          "cache": left.get((r["name"], r["type"]), False) if r["status"] in self.FROM_CACHE else False},
            })
        cursor = _int(a.get("cursor"), 0) or (rows[0]["id"] if rows else None)
        earliest = await _bg(q.earliest)
        return 200, {"queries": out, "cursor": cursor, "recordsTotal": total, "recordsFiltered": filtered,
                     "draw": _int(a.get("draw"), 0), "earliest_timestamp": earliest or 0,
                     "earliest_timestamp_disk": earliest or 0}, []

    # ------------------------------------------------------------- System (Einstellungen)
    # Gemessen auf der eigenen OPNsense (Mini-PC, 4 Kerne, Lasttest 05.11.2026, Live-Konfiguration):
    # OPNsense (Mini-PC, 4 Kerne), nur Cache-Treffer, 50 parallel – je Cache-Art (05.11.2026)
    # 3 Prozesse: gemeinsam 952–1.755/s (4 Läufe, Mitte 1.370), je Prozess 2.247–2.282/s (3 Läufe)
    MEASURED = {"shared": {1: 1203, 2: 1511, 3: 1370}, "separate": {1: 1214, 2: 2011, 3: 2260}}

    @staticmethod
    def _cpu_model() -> str:
        import platform
        import subprocess
        for cmd in (["sysctl", "-n", "hw.model"], ["sysctl", "-n", "machdep.cpu.brand_string"]):
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=2).stdout.strip()
                if out:
                    return out
            except (OSError, subprocess.SubprocessError):
                pass
        try:
            for line in open("/proc/cpuinfo", encoding="utf-8"):
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
        return platform.processor() or "unbekannt"

    @staticmethod
    def _rss_kb(pids: list[int]) -> dict[int, int]:
        import subprocess
        if not pids:
            return {}
        try:
            out = subprocess.run(["ps", "-o", "pid=", "-o", "rss=", "-p", ",".join(map(str, pids))],
                                 capture_output=True, text=True, timeout=3).stdout
            return {int(a): int(b) for a, b in (line.split() for line in out.splitlines() if line.strip())}
        except (OSError, subprocess.SubprocessError, ValueError):
            return {}

    # ------------------------------------------------------------- Einstellungen statt TOML
    # ------------------------------------------------------------- Sicherung für OPNsense (nur über den Unix-Socket)
    async def monit_event(self, req):
        """Meldung eines Wächters der OPNsense (phplock_fix.sh) -> Rhiza-Log + Gotify. Nur über den API-Socket."""
        if req.client != LOCAL:
            return 403, {"error": {"key": "forbidden", "message": "Forbidden", "hint": "nur über den API-Socket"}}, []
        msg = " ".join(str((req.json() or {}).get("message") or "").split())[:500]
        if not msg:
            raise ValueError("message fehlt")
        logging.getLogger("rhiza.monit").warning("%s", msg)
        return 200, {"ok": True}, []

    async def settings_export(self, req):
        """Einstellungen als XML, gzip+base64 – enthält Zugänge (netcup, Gotify, SMB), darum nur für root über den Socket."""
        if req.client != LOCAL:
            return 403, {"error": {"key": "forbidden", "message": "Forbidden", "hint": "nur über den API-Socket"}}, []
        st = self._need_settings()
        raw = await asyncio.to_thread(st.export_xml)
        packed = gzip.compress(raw, mtime=0)
        return 200, {"data": base64.b64encode(packed).decode(), "size": len(raw),
                     "sha256": hashlib.sha256(raw).hexdigest()}, []

    async def settings_import(self, req):
        if req.client != LOCAL:
            return 403, {"error": {"key": "forbidden", "message": "Forbidden", "hint": "nur über den API-Socket"}}, []
        st = self._need_settings()
        try:
            raw = gzip.decompress(base64.b64decode(str((req.json() or {}).get("data") or ""), validate=True))
        except (ValueError, OSError, EOFError) as e:
            raise ValueError(f"Kopie nicht lesbar: {e}") from None
        keep = await asyncio.to_thread(st.import_xml, raw)
        log.warning("Einstellungen aus der OPNsense-Sicherung zurückgeholt (%d Byte), vorheriger Stand: %s – "
                    "Neustart nötig", len(raw), keep)
        return 200, {"restored": len(raw), "previous": keep, "restart": True}, []

    @staticmethod
    def _via(req):
        """Adresse, über die der Browser verbunden ist: (IP, Port, Text) – None über den Unix-Socket (OPNsense)."""
        if req.client == LOCAL or not req.local:
            return None
        ip, port = req.local[0].split("%")[0], int(req.local[1])
        a = ipaddress.ip_address(ip)
        if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
            a = a.ipv4_mapped
        return a, port, (f"[{a}]:{port}" if a.version == 6 else f"{a}:{port}")

    @staticmethod
    def _listen_has(spec: str, via) -> bool:
        host, _, port = spec.rpartition(":")
        a = ipaddress.ip_address(host.strip("[]"))
        return int(port) in (via[1], 0) and (a == via[0] or a.is_unspecified)

    @staticmethod
    def _client_ip(req) -> str | None:
        """IP des Browsers. Über den Unix-Socket (OPNsense-Plugin) reicht der Proxy sie als X-Rhiza-Client mit –
        nur zur Anzeige/Vorgabe, nie zur Anmeldung; fehlt sie, None."""
        if req.client != LOCAL:
            return req.client.split("%")[0]
        v = req.headers.get("x-rhiza-client", "").strip()
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return None

    async def config_get(self, req):
        from . import sysconfig
        st = self.srv.settings
        ov = st.config_overrides() if st is not None else {}
        return 200, {"editable": st is not None, "values": {k: getattr(self.cfg, k) for k in sysconfig.FIELDS},
                     "from_ui": sorted(k for k in ov if k in sysconfig.FIELDS),
                     "limits": {k: {"kind": v[0], "lim": v[1]} for k, v in sysconfig.FIELDS.items()},
                     "password_set": bool(self.cfg.api_password_hash), "client": self._client_ip(req),
                     "via": (self._via(req) or (None, None, None))[2]}, []

    async def config_put(self, req):
        """Mehrere Felder auf einmal; alle geprüft, sonst nichts gespeichert. Wirkt sofort (auch in den Helfern)."""
        from . import sysconfig
        st = self._need_settings()
        body = self._body(req)
        new = {k: sysconfig.check(k, v) for k, v in body.items()}
        if "allow" in new:                            # sich nicht selbst aussperren
            nets = [ipaddress.ip_network(n) for n in new["allow"]]
            me = self._client_ip(req)                 # über den Socket (OPNsense) gilt die Netz-Prüfung nicht
            me = ipaddress.ip_address(me) if me is not None else None
            if isinstance(me, ipaddress.IPv6Address) and me.ipv4_mapped:
                me = me.ipv4_mapped
            if me is not None and not any(me in n for n in nets):
                raise ValueError(f"Erlaubte Netze: deine Adresse {me} wäre ausgesperrt – Netz dafür mit eintragen")
        if new.get("web_ui") is False and req.client != LOCAL and not os.path.exists(OPNSENSE_CORE):
            raise ValueError("Oberfläche im Browser: abschalten geht nur auf der OPNsense (dort bleibt Dienste → Rhiza DNS)"
                             " – sonst gäbe es keine Oberfläche mehr")
        if "api_listen" in new:                       # eigene Oberfläche: Adressen ohne Neustart (25.11.2026)
            lst = new["api_listen"]
            if lst and not self.cfg.api_password_hash:
                raise ValueError("Oberfläche lauscht auf: erst ein Passwort festlegen – sonst kann jeder aus den "
                                 "erlaubten Netzen alles ändern")
            via = self._via(req)
            if via is not None and not any(self._listen_has(x, via) for x in lst):
                raise ValueError(f"Oberfläche lauscht auf: du bist über {via[2]} verbunden – diese Adresse muss "
                                 "dabei bleiben")
            http = getattr(self.srv, "http", None)
            if http is None:
                raise ValueError("Oberfläche lauscht auf: geht nur im laufenden Dienst")
            await http.rebind(lst)
        ov = dict(st.config_overrides(), **new)
        st.set_config_overrides(ov)
        changed = sysconfig.apply(self.cfg, ov)
        sysconfig.refresh(self.srv, changed)
        return 200, {"changed": changed, "values": {k: getattr(self.cfg, k) for k in sysconfig.FIELDS}}, []

    # ------------------------------------------------------------- Protokoll und Statistik (wie AdGuard)
    def _logging_view(self) -> dict:
        st, q = self.srv.settings, self.srv.querylog
        d = st.logging(self.cfg.query_log_days * 24) if st is not None else {}
        sizes = None
        if q is not None:
            r = q._r()
            sizes = {"log_rows": r.execute("SELECT count(*) FROM queries").fetchone()[0],
                     "stats_rows": r.execute("SELECT coalesce(sum(n), 0) FROM stat_slot").fetchone()[0],
                     "log_first": r.execute("SELECT min(ts) FROM queries").fetchone()[0],
                     "stats_first": (lambda x: x * 600 if x is not None else None)(
                         r.execute("SELECT min(slot) FROM stat_slot").fetchone()[0])}
        return {"editable": st is not None and q is not None, **d, "sizes": sizes}

    async def logging_get(self, req):
        return 200, await _bg(self._logging_view), []

    async def logging_put(self, req):
        from .querylog import check_ignore
        st = self._need_settings()
        if self.srv.querylog is None:
            raise ValueError("query_log ist in der Konfiguration nicht gesetzt")
        body = self._body(req)
        d = st.logging(self.cfg.query_log_days * 24)
        for k in ("log_enabled", "anonymize", "stats_enabled"):
            if k in body:
                if not isinstance(body[k], bool):
                    raise ValueError(f'"{k}" muss true oder false sein')
                d[k] = body[k]
        for k, label in (("log_hours", "Protokoll"), ("stats_hours", "Statistik")):
            if k in body:
                v = body[k]
                if isinstance(v, bool) or not isinstance(v, (int, float)) or not 1 <= v <= 365 * 24:
                    raise ValueError(f"{label} aufbewahren: 1 Stunde bis 365 Tage")
                d[k] = v
        for k, label in (("log_ignore", "Protokoll"), ("stats_ignore", "Statistik")):
            if k in body:
                try:
                    d[k] = check_ignore(body[k])
                except ValueError as e:
                    raise ValueError(f"Ignorierte Domains ({label}): {e}") from None
        st.set_logging(d)
        self.srv.apply_logging()
        await _bg(self.srv.querylog.prune)            # kürzere Aufbewahrung gilt sofort
        return 200, await _bg(self._logging_view), []

    async def logging_clear(self, req):
        q = await self._need_log()
        what = (self._body(req) or {}).get("what")
        if what not in ("log", "stats"):
            raise ValueError('"what": "log" (Abfrageprotokoll) oder "stats" (Statistik)')
        await _bg(q.flush)
        await _bg(q.clear, what)
        log.info("API: %s geleert", "Abfrageprotokoll" if what == "log" else "Statistik")
        return 200, await _bg(self._logging_view), []

    # ------------------------------------------------------------- Gotify
    def _gotify_view(self) -> dict:
        from .notify import EVENTS
        st = self.srv.settings
        g = st.gotify() if st is not None else {"enabled": False, "url": "", "token": "", "events": {}}
        n = getattr(self.srv, "notifier", None)
        return {"editable": st is not None, "enabled": g["enabled"], "url": g["url"], "token_set": bool(g["token"]),
                "events": [{"id": k, "title": t, "priority": p, "text": d, "on": g["events"].get(k, default)}
                           for k, (t, p, d, default) in EVENTS.items()],
                "recent": n.recent if n is not None else [], "running": n is not None}

    async def gotify_get(self, req):
        return 200, self._gotify_view(), []

    async def gotify_put(self, req):
        """Gotify an/aus, Server, App-Token (leer = bleibt), Ereignisse. Token wird nie zurückgegeben."""
        from .notify import EVENTS, valid_url
        st = self._need_settings()
        body = self._body(req)
        g = st.gotify()
        if "url" in body:
            g["url"] = valid_url(body["url"]) if str(body["url"] or "").strip() else ""
        if str(body.get("token") or "").strip():
            tok = str(body["token"]).strip()
            if not re.fullmatch(r"[A-Za-z0-9._\-]{8,128}", tok):
                raise ValueError("App-Token: 8–128 Zeichen aus Buchstaben, Ziffern, . _ -")
            g["token"] = tok
        if "enabled" in body:
            if not isinstance(body["enabled"], bool):
                raise ValueError('"enabled" muss true oder false sein')
            g["enabled"] = body["enabled"]
        if isinstance(body.get("events"), dict):
            g["events"] = {k: bool(v) for k, v in body["events"].items() if k in EVENTS}
        if g["enabled"] and not (g["url"] and g["token"]):
            raise ValueError("Zum Einschalten Server-Adresse und App-Token eintragen")
        st.set_gotify(g)
        n = getattr(self.srv, "notifier", None)
        if n is not None:
            n.changed()
        return 200, self._gotify_view(), []

    async def gotify_test(self, req):
        """Eine Test-Meldung sofort senden – mit den gespeicherten Werten (oder Adresse/Token aus dem Formular)."""
        from .notify import post, valid_url
        st = self._need_settings()
        body = self._body(req) or {}
        g = st.gotify()
        cfg = {"url": valid_url(body.get("url") or g["url"]), "token": str(body.get("token") or "").strip() or g["token"]}
        if not cfg["token"]:
            raise ValueError("App-Token fehlt")
        ok, err = await asyncio.to_thread(post, cfg, "Test", "Test aus der Rhiza-Oberfläche – Meldungen kommen an.", 5)
        return 200, {"ok": ok, "error": err}, []

    # ------------------------------------------------------------- Update (update.py)
    async def _confirm(self, req, body: dict, what: str) -> None:
        """Code-Quelle ändern / Archiv einspielen: über die OPNsense (Socket) schon angemeldet, sonst Passwort nötig."""
        if req.client == LOCAL:
            return
        if not self.cfg.api_password_hash:            # das ist fremder Code mit den Rechten des Dienstes – nie ohne Anmeldung
            raise ValueError(f"{what}: erst ein Passwort für die Oberfläche setzen (Einstellungen)")
        await self._need_password(req, body.get("password"), f"{what}: Passwort der Oberfläche zur Bestätigung eingeben")

    def _updater(self):
        u = getattr(self.srv, "updater", None)
        if u is None:
            raise ValueError("Update gibt es nur im Hauptprozess")
        return u

    async def update_get(self, req):
        return 200, await _bg(self._updater().view), []

    async def update_put(self, req):
        """Kanal (stable|beta), Repo-Adresse, Branch, Token (leer = bleibt, nie zurückgegeben). Quelle ändern = Passwort."""
        from .update import CHANNELS, DEFAULTS, parse_repo
        st = self._need_settings()
        u = self._updater()
        body = self._body(req)
        c = u.cfg()
        new = dict(st.update_cfg())
        if "channel" in body:
            if body["channel"] not in CHANNELS:
                raise ValueError("Kanal: stable oder beta")
            new["channel"] = body["channel"]
        if "url" in body:
            url = str(body["url"] or "").strip()
            if url:
                parse_repo(url)
            new["url"] = url
        if "branch" in body:
            b = str(body["branch"] or "").strip() or "main"
            if not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", b) or ".." in b:
                raise ValueError("Branch: Buchstaben, Ziffern, . _ / -")
            new["branch"] = b
        tok = str(body.get("token") or "").strip()
        if tok:
            if not re.fullmatch(r"[A-Za-z0-9._\-]{8,200}", tok):
                raise ValueError("Token: 8–200 Zeichen aus Buchstaben, Ziffern, . _ -")
            new["token"] = tok
        if body.get("clear_token"):
            new["token"] = ""
        n = dict(DEFAULTS, **new)
        source = any(n[k] != c[k] for k in ("url", "branch", "token"))
        if source:
            await self._confirm(req, body, "Update-Quelle ändern")
        st.set_update_cfg(new)
        if source or new.get("channel") != c.get("channel"):
            u.last = {"checked": None, "error": None, "channels": {}}
            if new.get("url"):
                await _bg(u.check_now)
        if source:
            log.warning("Update-Quelle geändert: %s (Branch %s)", new.get("url") or "–", new.get("branch") or "main")
        return 200, await _bg(u.view), []

    async def update_check(self, req):
        u = self._updater()
        await _bg(u.check_now)
        return 200, await _bg(u.view), []

    async def update_install(self, req):
        """Kanal einspielen ({channel?, force?}) oder ein gespeichertes Archiv ({file, force?})."""
        u = self._updater()
        body = self._body(req)
        await _bg(u.install, channel=body.get("channel"), file=body.get("file") or None, force=bool(body.get("force")))
        return 200, await _bg(u.view), []

    async def update_upload(self, req):
        """Archiv hochladen ({data: base64, name, force?, password}) – beliebiger Code, darum immer mit Bestätigung."""
        from .update import decode_upload
        u = self._updater()
        body = self._body(req)
        await self._confirm(req, body, "Archiv einspielen")
        raw = decode_upload(str(body.get("data") or ""))
        name = re.sub(r"[^A-Za-z0-9._-]", "_", str(body.get("name") or "hochgeladen"))[:80]
        await _bg(u.install, raw=raw, force=bool(body.get("force")), source=f"hochgeladen ({name})")
        return 200, await _bg(u.view), []

    async def password_post(self, req):
        """Passwort der Oberfläche ändern (Hash in settings_db, gilt vor der TOML). Altes Passwort nötig, wenn eins gesetzt ist."""
        st = self._need_settings()
        body = self._body(req)
        new = str(body.get("new") or "")
        if len(new) < 8:
            raise ValueError("Neues Passwort: mindestens 8 Zeichen")
        if self.cfg.api_password_hash:
            await self._need_password(req, body.get("current"), "Bisheriges Passwort stimmt nicht")
        h = await asyncio.to_thread(hash_password, new)
        st.set_config_overrides(dict(st.config_overrides(), api_password_hash=h))
        self.cfg.api_password_hash = h
        log.info("API: Passwort geändert")
        return 200, {"ok": True}, []

    async def system_get(self, req):
        srv, h = self.srv, self.srv.helpers
        cpus = os.cpu_count() or 1
        if not hasattr(self, "_cpu_model_cache"):
            self._cpu_model_cache = await _bg(self._cpu_model)
        helpers = h.status() if h is not None else []
        pids = [os.getpid()] + [x["pid"] for x in helpers if x["running"]]
        rss = await _bg(self._rss_kb, pids)
        procs = [{"role": "Hauptprozess", "pid": os.getpid(), "running": True, "rss_kb": rss.get(os.getpid())}]
        procs += [{"role": f"Helfer {x['index']}", "pid": x["pid"], "running": x["running"], "rss_kb": rss.get(x["pid"])}
                  for x in helpers]
        chosen = srv.settings.dns_processes() if srv.settings is not None else None
        try:
            load = list(os.getloadavg())
        except OSError:
            load = None
        return 200, {"cpus": cpus, "cpu_model": self._cpu_model_cache, "load": load,
                     "dns_processes": h.total if h is not None else 1, "chosen": chosen,
                     "config": self.cfg.dns_processes, "recommended": max(1, cpus - 1),
                     "processes": procs, "measured": self.MEASURED, "editable": srv.settings is not None,
                     "live": h is not None, "shared_cache": h.shared if h is not None else True,
                     "shared_served": getattr(getattr(srv, "resolve_service", None), "served", None)}, []

    async def system_put(self, req):
        st = self._need_settings()
        body = self._body(req)
        h = self.srv.helpers
        out = {}
        if "shared_cache" in body:                    # Cache-Art: gemeinsam (Hauptprozess) oder je Prozess
            v = body["shared_cache"]
            if not isinstance(v, bool):
                raise ValueError('"shared_cache" muss true oder false sein')
            st.set_shared_cache(v)
            if h is not None and h.shared != v:
                h.shared = v
                await _bg(h.restart_all)              # nur die Helfer, der Hauptprozess antwortet weiter
            out["shared_cache"] = v
        if "dns_processes" in body or not out:
            n = body.get("dns_processes")
            cpus = os.cpu_count() or 1
            if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= cpus:
                raise ValueError(f"dns_processes muss eine Zahl von 1 bis {cpus} sein (Kerne dieses Rechners)")
            st.set_dns_processes(n)
            if h is not None:
                await _bg(h.resize, n)                # sofort, ohne Neustart
            out["dns_processes"] = n
        return 200, dict(out, applied=h is not None), []

    # ------------------------------------------------------------- Verschlüsselung (Schritt 1 „Empfang“)
    def _data_dir(self) -> str | None:
        return os.path.dirname(os.path.abspath(self.cfg.settings_db)) if self.cfg.settings_db else None

    def _tls_pem(self, body: dict, what: str) -> tuple[bytes | None, str | None]:
        """Zertifikat/Schlüssel aus dem Formular: als Pfad (nur erlaubte Ordner) oder eingefügt. -> (PEM, Fehler)"""
        from . import tls
        mode = body.get(f"{what}_mode", "path")
        if mode == "text":
            text = str(body.get(f"{what}_text") or "")
            if len(text) > tls.MAX_PEM:
                return None, "zu groß"
            return (text.encode() if text.strip() else None), None
        path = str(body.get(f"{what}_path") or "").strip()
        if not path:
            return None, None
        try:
            return tls.read_allowed(path, self._data_dir()), None
        except ValueError as e:
            return None, str(e)

    def _tls_status(self, cert, key, server_name, read_errors) -> dict:
        from . import tls
        st = tls.inspect(cert, key, server_name)
        st["errors"] = read_errors + st["errors"]
        st["ok"] = st["ok"] and not read_errors
        return st

    async def tls_get(self, req):
        from . import tls
        from .server import local_addrs
        from .settings import Settings
        await _bg(local_addrs)
        st = self.srv.settings
        t = st.tls() if st is not None else dict(Settings.TLS_DEFAULTS)
        body = {"cert_mode": "path", "cert_path": t["cert_path"], "key_mode": "path", "key_path": t["key_path"]}
        cert, e1 = self._tls_pem(body, "cert") if t["cert_path"] else (None, None)
        key, e2 = self._tls_pem(body, "key") if t["key_path"] else (None, None)
        status = await _bg(self._tls_status, cert, key, t["server_name"], [x for x in (e1, e2) if x])
        groups = [{"id": g["id"], "name": g["name"]} for g in st.groups()] if st is not None else []
        devices = await self._known_devices(t) if st is not None else []
        return 200, {**t, "editable": st is not None, "devices": devices, "status": status, "allowed_dirs": list(tls.allowed_dirs(self._data_dir())),
                     "server_ready": any(x.status()["running"] for x in (self.srv.dot, self.srv.doh, self.srv.doq)), "groups": groups,
                     "apple_profiles": st.apple_profiles() if st is not None else {}, **self._listen_info()}, []

    async def tls_check(self, req):
        """Prüfen beim Eingeben – nichts speichern."""
        body = self._body(req)
        cert, e1 = self._tls_pem(body, "cert")
        key, e2 = self._tls_pem(body, "key")
        errs = [f"Zertifikat: {e1}"] * bool(e1) + [f"Schlüssel: {e2}"] * bool(e2)
        return 200, await _bg(self._tls_status, cert, key, str(body.get("server_name") or "").strip().lower(), errs), []

    async def tls_apple(self, req):
        """Apple-Konfigurationsprofil (.mobileconfig) für eine Client-ID – DoT oder DoH, Regeln wie im „DNS Profile
        Creator“ (ausgenommene WLANs/Domains/Schnittstellen). Selbst signiertes Zertifikat wird mitgeliefert."""
        from . import tls
        st = self._need_settings()
        t = st.tls()
        body = self._body(req)
        proto = body.get("proto")
        if proto not in ("tls", "https"):
            raise ValueError('"proto": "tls" (DoT) oder "https" (DoH)')
        # Servername und Client-ID so, wie sie im Formular stehen – auch ungespeichert; nur die Form wird geprüft.
        # DoT/DoH dürfen unter „Server“ noch aus sein. Signiert wird mit dem gespeicherten Zertifikat.
        server = str(body.get("server_name") or t["server_name"] or "").strip().lower().rstrip(".")
        if not re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", server):
            raise ValueError("Servername fehlt oder ist ungültig (z. B. dns.deine-domain.de)")
        cid = str(body.get("client_id") or "").strip().lower()
        if cid and not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", cid):
            raise ValueError(f"Client-ID „{cid}“: nur a–z, 0–9 und -")
        split = lambda v: [x.strip() for x in str(v or "").replace(";", ",").split(",") if x.strip()]
        addrs = []
        for a in split(body.get("addresses")):
            try:
                addrs.append(str(ipaddress.ip_address(a)))
            except ValueError:
                raise ValueError(f"„{a}“ ist keine IP-Adresse") from None
        domains = [d.lower().rstrip(".") for d in split(body.get("exclude_domains"))]
        for d in domains:
            if not re.fullmatch(r"([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?", d):
                raise ValueError(f"„{d}“ ist keine Domain")
        lan_dns = []
        for a in split(body.get("home_lan_dns")):
            try:
                lan_dns.append(str(ipaddress.ip_address(a)))
            except ValueError:
                raise ValueError(f"Heimnetz erkennen: „{a}“ ist keine IP-Adresse") from None
        lan_doms = [d.lower().rstrip(".") for d in split(body.get("home_lan_domains"))]
        for d in lan_doms:
            if not re.fullmatch(r"([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?", d):
                raise ValueError(f"Heimnetz erkennen: „{d}“ ist keine Domain")
        port = body.get("doh_url_port", 443)
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Port 1 bis 65535")
        # signiert wird immer – mit dem gespeicherten Server-Zertifikat und Schlüssel
        if not (t["cert_path"] and t["key_path"]):
            raise ValueError("Zum Signieren erst Zertifikat und Schlüssel speichern")
        pem = tls.read_allowed(t["cert_path"], self._data_dir())
        key = tls.read_allowed(t["key_path"], self._data_dir())
        info = await _bg(tls.inspect, pem, key, "")
        if info["errors"]:
            raise ValueError("Zertifikat: " + "; ".join(info["errors"]))
        root = None
        if info["cert"]["self_signed"]:                # nur selbst signiert: Zertifikat mitliefern
            import ssl as _ssl
            root = _ssl.PEM_cert_to_DER_cert(tls._CERT.findall(pem)[0].decode())
        flags = {k: bool(body.get(k, True)) for k in ("wifi", "cellular", "ethernet")}
        device = body.get("device", "ios")
        if device not in ("ios", "mac"):
            raise ValueError('Gerät: "ios" (iPhone/iPad) oder "mac"')
        data = tls.apple_profile(server, proto, cid, port, addrs, split(body.get("exclude_ssids")), domains,
                                 prohibit=bool(body.get("prohibit", False)), root_der=root,
                                 home_lan_dns=lan_dns, home_lan_domains=lan_doms, mac=device == "mac", **flags)
        data = await _bg(tls.sign_profile, data, pem, key)
        # Angaben merken – beim nächsten Mal füllt der Dialog sie vor
        st.set_apple_profile(cid, {"proto": proto, "addresses": addrs, "exclude_ssids": split(body.get("exclude_ssids")),
                                   "exclude_domains": domains, "doh_url_port": port, "prohibit": bool(body.get("prohibit", False)),
                                   "home_lan_dns": lan_dns, "home_lan_domains": lan_doms, "device": device,
                                   **flags})
        name = f"rhiza-{cid or 'standard'}-{'dot' if proto == 'tls' else 'doh'}{'-NUR-MAC' if device == 'mac' else ''}.mobileconfig"
        if body.get("link"):
            # Oberfläche: Datei kurz bereitlegen, Download über eine echte Adresse. Ein Blob, der per Skript erst NACH
            # der Antwort „geklickt“ wird, verwerfen Safari und der OPNsense-iframe still (18.11.2026).
            now = time.time()
            self._apple_files = {k: v for k, v in self._apple_files.items() if v[0] > now}
            token = secrets.token_urlsafe(24)
            self._apple_files[token] = (now + 600, data, name)
            return 200, {"url": f"/api/rhiza/tls/apple/file?t={token}", "name": name, "size": len(data)}, []
        return 200, Response(200, data, "application/x-apple-aspen-config",
                             [("Content-Disposition", f'attachment; filename="{name}"'), ("Cache-Control", "no-store")]), []

    async def tls_apple_file(self, req):
        hit = self._apple_files.get(str(req.query.get("t", "")))
        if hit is None or hit[0] < time.time():
            return 404, {"error": {"key": "not_found", "message": "Not found",
                                   "hint": "Profil abgelaufen – im Dialog neu erstellen"}}, []
        _, data, name = hit
        return 200, Response(200, data, "application/x-apple-aspen-config",
                             [("Content-Disposition", f'attachment; filename="{name}"'), ("Cache-Control", "no-store")]), []

    # Zertifikat von einer SMB-Freigabe (Unraid/NAS) – certsync.py, smb.py
    def _smb_view(self) -> dict:
        from .settings import Settings
        st = self.srv.settings
        c = st.cert_smb() if st is not None else dict(Settings.CERT_SMB_DEFAULTS)
        return {**{k: v for k, v in c.items() if k != "password"}, "password_set": bool(c.get("password")),
                "editable": st is not None, "status": dict(self.srv.certsync.status)}

    async def tls_smb_get(self, req):
        return 200, self._smb_view(), []

    async def tls_smb_put(self, req):
        """Einstellungen speichern; ist es an, gleich holen (Ergebnis in status). Passwort leer = bleibt, nie zurück."""
        from .certsync import check
        st = self._need_settings()
        body = self._body(req)
        cur = st.cert_smb()
        new = dict(cur, **check({**{k: v for k, v in cur.items() if k != "password"}, **body}))
        pw = body.get("password")
        if isinstance(pw, str) and pw:
            if len(pw) > 256 or "\x00" in pw:
                raise ValueError("Passwort: höchstens 256 Zeichen")
            new["password"] = pw
        if new["enabled"] and not new["password"]:
            raise ValueError("Passwort fehlt")
        st.set_cert_smb(new)
        log.info("API: Zertifikat-Freigabe %s (%s/%s, alle %d min)", "an" if new["enabled"] else "aus",
                 new["host"] or "–", new["share"] or "–", new["interval"])
        if new["enabled"]:
            await self.srv.certsync.run(new)
        self.srv.certsync.kick()
        return 200, self._smb_view(), []

    async def tls_smb_fetch(self, req):
        """„Jetzt holen“ – mit den gespeicherten Einstellungen."""
        st = self._need_settings()
        c = st.cert_smb()
        if not (c["host"] and c["share"] and c["user"] and c["password"]):
            raise ValueError("Erst Server, Freigabe, Benutzer und Passwort speichern")
        await self.srv.certsync.run(c)
        return 200, self._smb_view(), []

    # Dasselbe Zertifikat für die Weboberfläche der OPNsense – webguicert.py
    async def tls_webgui_get(self, req):
        return 200, {**await self.srv.webguicert.view(), "editable": self.srv.settings is not None}, []

    async def tls_webgui_put(self, req):
        """{"enabled": bool} – umgestellt wird danach im Hintergrund (die Antwort läuft evtl. selbst durch diese Oberfläche)."""
        self._need_settings()
        w, on = self.srv.webguicert, self._body(req).get("enabled")
        if not isinstance(on, bool):
            raise ValueError('"enabled": true oder false')
        if not w.available():
            raise ValueError("Geht nur mit dem Plugin auf der OPNsense")
        if on != w.options()["enabled"]:
            log.info("API: Zertifikat für die OPNsense-Oberfläche – %s", "an" if on else "aus")
            w.enable(on)
        return 200, {**await w.view(), "editable": True}, []

    # Domain bei netcup (netcup.py) – Zugang nie zurück, vor jeder Änderung Sicherung
    def _netcup_view(self) -> dict:
        from .settings import Settings
        st = self.srv.settings
        c = st.netcup() if st is not None else dict(Settings.NETCUP_DEFAULTS)
        return {"editable": st is not None, "customer": c["customer"], "domains": c["domains"],
                "apikey_set": bool(c["apikey"]), "apipassword_set": bool(c["apipassword"]),
                "ready": bool(c["customer"] and c["apikey"] and c["apipassword"])}

    def _netcup(self, domain) -> tuple:
        from . import netcup
        st = self._need_settings()
        c = st.netcup()
        d = netcup.check_domain(domain)
        if d not in c["domains"]:
            raise ValueError(f"Domain {d} ist nicht eingetragen")
        return netcup.Client(c["customer"], c["apikey"], c["apipassword"]), d

    async def netcup_get(self, req):
        return 200, self._netcup_view(), []

    async def netcup_put(self, req):
        """Zugang + Domains speichern; API-Key/-Passwort leer = bleibt. Mit vollständigem Zugang gleich anmelden (Prüfung)."""
        from . import netcup
        st = self._need_settings()
        new = netcup.check_access(self._body(req), st.netcup())
        if new["customer"] and new["apikey"] and new["apipassword"]:
            def probe():
                with netcup.Client(new["customer"], new["apikey"], new["apipassword"]):
                    pass
            try:
                await _bg(probe)
            except netcup.NetcupError as e:
                raise ValueError(f"Anmeldung bei netcup klappt nicht – nicht gespeichert: {e}") from None
        st.set_netcup(new)
        log.info("API: netcup-Zugang gespeichert (Kunde %s, Domains %s)", new["customer"] or "–", ", ".join(new["domains"]) or "–")
        return 200, self._netcup_view(), []

    async def netcup_zone_get(self, req):
        """Zone + Einträge live von netcup."""
        from . import netcup
        cl, d = self._netcup(req.query.get("domain"))

        def get():
            with cl as c:
                return c.zone(d), c.records(d)
        try:
            z, recs = await _bg(get)
        except netcup.NetcupError as e:
            raise ValueError(str(e)) from None
        return 200, {"domain": d, "zone": netcup.zone_view(z), "records": netcup.records_view(recs), "types": list(netcup.TYPES)}, []

    async def netcup_zone_put(self, req):
        """TTL/Refresh/Retry/Expire/DNSSEC ändern – netcup will die ganze Zone, also erst lesen, dann schreiben."""
        from . import netcup
        body = self._body(req)
        cl, d = self._netcup(body.get("domain"))

        def put():
            with cl as c:
                cur = c.zone(d)
                new = netcup.check_zone(body, cur)
                c.update_zone(d, new)
                return cur, c.zone(d)
        try:
            old, z = await _bg(put)
        except netcup.NetcupError as e:
            raise ValueError(str(e)) from None
        if netcup._truthy(old.get("dnssecstatus")) != netcup._truthy(z.get("dnssecstatus")):
            log.info("API: netcup %s: DNSSEC %s", d, "an" if netcup._truthy(z.get("dnssecstatus")) else "aus")
        else:
            log.info("API: netcup %s: Zone geändert (Serial %s)", d, z.get("serial"))
        return 200, {"domain": d, "zone": netcup.zone_view(z)}, []

    async def netcup_records_post(self, req):
        """Einträge anlegen/ändern/löschen: {domain, records: [{id?, hostname, type, priority, destination, delete?}]}.
        Vorher wird der ganze bisherige Stand gesichert (kv netcup_backup)."""
        from . import netcup
        body = self._body(req)
        cl, d = self._netcup(body.get("domain"))
        recs = body.get("records")
        if not isinstance(recs, list) or not recs or len(recs) > 200:
            raise ValueError("records: 1 bis 200 Einträge")
        changes = [netcup.check_record(r) for r in recs]
        st = self._need_settings()
        return 200, await self._netcup_apply(cl, d, st, changes, "Änderung"), []

    async def _netcup_apply(self, cl, d, st, changes, why) -> dict:
        from . import netcup

        def run():
            with cl as c:
                before = c.records(d)
                known = {str(r.get("id")) for r in before}
                for x in changes:
                    if x.get("id") and x["id"] not in known:
                        raise netcup.NetcupError(f"Eintrag {x['id']} gibt es nicht mehr – Seite neu laden")
                st.add_netcup_backup(d, {"time": self.clock(), "why": why, "records": netcup.records_view(before)})
                c.update_records(d, changes)
                return c.records(d), c.zone(d)
        try:
            recs, z = await _bg(run)
        except netcup.NetcupError as e:
            raise ValueError(str(e)) from None
        n_del = sum(1 for x in changes if x["deleterecord"])
        n_new = sum(1 for x in changes if not x.get("id"))
        log.info("API: netcup %s: %s – %d neu, %d geändert, %d gelöscht (Serial %s)", d, why, n_new,
                 len(changes) - n_new - n_del, n_del, z.get("serial"))
        return {"domain": d, "zone": netcup.zone_view(z), "records": netcup.records_view(recs)}

    async def netcup_dnssec(self, req):
        """DNSSEC live: Nameserver der Domain direkt nach DNSKEY/RRSIG fragen, Elternzone nach DS (ohne Cache)."""
        from . import netcup
        d = netcup.check_domain(req.query.get("domain"))
        res = self.srv.resolver

        async def addrs(zone: str, limit: int) -> list:
            a = await res.resolve(dns.name.from_text(zone), dns.rdatatype.NS)
            names = sorted({rd.target.to_text() for rr in a.answer if rr.rdtype == dns.rdatatype.NS for rd in rr})[:limit]
            out = []
            for n in names:
                b = await res.resolve(dns.name.from_text(n), dns.rdatatype.A)
                ip = next((rd.address for rr in b.answer if rr.rdtype == dns.rdatatype.A for rd in rr), None)
                if ip:
                    out.append((n.rstrip("."), ip))
            return out
        ns = await addrs(d, 6)
        if not ns:
            raise ValueError(f"Keine Nameserver für {d} gefunden")
        parent = d.split(".", 1)[1] if "." in d else "."
        pns = await addrs(parent, 3)
        out = await _bg(netcup.probe_dnssec, d, ns, pns)
        return 200, {"domain": d, "parent": parent, **out}, []

    async def netcup_backups(self, req):
        from . import netcup
        st = self._need_settings()
        d = netcup.check_domain(req.query.get("domain"))
        return 200, {"domain": d, "backups": [{"time": b["time"], "why": b.get("why", ""), "count": len(b["records"])}
                                               for b in st.netcup_backups(d)]}, []

    async def netcup_restore(self, req):
        """Sicherung zurückholen: {domain, index}. Rechnet die Unterschiede zum jetzigen Stand aus (löschen/anlegen/ändern)."""
        from . import netcup
        body = self._body(req)
        cl, d = self._netcup(body.get("domain"))
        st = self._need_settings()
        backups = st.netcup_backups(d)
        i = body.get("index")
        if not isinstance(i, int) or isinstance(i, bool) or not 0 <= i < len(backups):
            raise ValueError("Diese Sicherung gibt es nicht")
        want = backups[i]["records"]

        def cur():
            with cl as c:
                return netcup.records_view(c.records(d))
        now = await _bg(cur)
        key = lambda r: (r["hostname"], r["type"], r["priority"], r["destination"])
        want_keys = {key(r) for r in want}
        now_keys = {key(r) for r in now}
        changes = [dict(r, deleterecord=True) for r in now if key(r) not in want_keys]
        changes += [{"hostname": r["hostname"], "type": r["type"], "priority": r["priority"], "destination": r["destination"],
                     "deleterecord": False} for r in want if key(r) not in now_keys]
        changes = [{k: v for k, v in x.items() if k != "state"} for x in changes]
        if not changes:
            return 200, {"domain": d, "unchanged": True}, []
        return 200, await self._netcup_apply(cl, d, st, changes, "Sicherung zurückgeholt"), []

    async def tls_put(self, req):
        from . import tls
        from .server import local_addrs
        st = self._need_settings()
        await _bg(local_addrs, 0)                     # eigene Adressen frisch (ifconfig) – nicht im DNS-Thread
        body = self._body(req)
        cur = st.tls()
        new = dict(cur)
        for k in ("plain_dns", "doh", "dot", "doq", "plain_udp", "plain_tcp", "answer_a", "answer_aaaa"):
            if k in body:
                if not isinstance(body[k], bool):
                    raise ValueError(f'"{k}" muss true oder false sein')
                new[k] = body[k]
        for k in ("doh_port", "dot_port", "doq_port"):
            if k in body:
                v = body[k]
                if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 65535:
                    raise ValueError(f"{k}: Port 1 bis 65535")
                new[k] = v
        if "plain_port" in body:                      # alt: ein Port für beide
            body.setdefault("plain_udp_port", body["plain_port"])
            body.setdefault("plain_tcp_port", body["plain_port"])
        for k, what in (("plain_udp_port", "UDP"), ("plain_tcp_port", "TCP")):
            if k in body:                             # leer = Port aus der TOML
                v = body[k]
                if v in (None, "", 0):
                    new[k] = None
                elif not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 65535:
                    raise ValueError(f"DNS (einfach) {what}: Port 1 bis 65535 oder leer (= Konfiguration)")
                else:
                    new[k] = v
        for k, what in (("plain_hosts", "DNS (einfach)"), ("doh_hosts", "DoH"), ("dot_hosts", "DoT"), ("doq_hosts", "DoQ")):
            if k in body:                             # Adressen (24.11.2026): leer = TOML `listen` bzw. wie DNS (einfach)
                new[k] = self._host_list(body[k], what, check=k != "plain_hosts" and body[k] != cur.get(k))
        for k, what in (("doh_from", "DoH"), ("dot_from", "DoT"), ("doq_from", "DoQ")):
            if k in body:                             # Absender-Filter „Zugriff von“: leer = alle
                new[k] = self._net_list(body[k], f"{what} Zugriff von")
        if not new["plain_dns"]:
            raise ValueError("Einfaches DNS bleibt an, bis DoH/DoT/DoQ wirklich laufen (folgt) – sonst wäre DNS aus")
        if not (new["plain_udp"] or new["plain_tcp"]):
            raise ValueError("DNS (einfach): UDP oder TCP muss an sein")
        pu, pt = new["plain_udp_port"] or self._config_port(), new["plain_tcp_port"] or self._config_port()
        for on, proto, pp, other, what in ((new["plain_tcp"] and new["dot"], "TCP", pt, new["dot_port"], "DoT"),
                                           (new["plain_tcp"] and new["doh"], "TCP", pt, new["doh_port"], "DoH"),
                                           (new["plain_udp"] and new["doq"], "UDP", pu, new["doq_port"], "DoQ")):
            if on and pp == other:
                raise ValueError(f"DNS (einfach) und {what} brauchen verschiedene Ports (beide {proto} {pp})")
        copies = []                                   # kopierte Client-IDs: Apple-Profil-Einstellungen der Vorlage (11.12.2026)
        if "client_ids" in body:                      # Client-IDs: erlaubt, Gruppe, Einstieg vor/nach Schritt 2
            ids, seen = [], set()
            groups = {g["id"] for g in st.groups()}
            if not isinstance(body["client_ids"], list):
                raise ValueError('"client_ids" muss eine Liste sein')
            for x in body["client_ids"]:
                cid = str((x or {}).get("id") or "").strip().lower()
                if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", cid):
                    raise ValueError(f"Client-ID „{cid}“: nur a–z, 0–9 und -, 1–63 Zeichen (wird zu {cid or 'id'}.servername)")
                if cid in seen:
                    raise ValueError(f"Client-ID „{cid}“ doppelt")
                seen.add(cid)
                grp = x.get("group")
                if grp is not None and grp not in groups:
                    raise ValueError(f"Client-ID {cid}: Gruppe nicht gefunden")
                entry = x.get("entry", "after")
                if entry not in ("before", "after", "home"):
                    raise ValueError('Einstieg: "before" (vor 2), "after" (nach 2) oder "home" (zu Hause wie Port 53, sonst nach 2)')
                item = {"id": cid, "group": grp, "entry": entry, "comment": str(x.get("comment") or "")[:200]}
                if entry == "home":
                    home = self._net_list(x.get("home"), f"Client-ID {cid}: Heimnetz")
                    if not home:
                        raise ValueError(f"Client-ID {cid}: Heimnetz fehlt (z. B. 192.168.0.0/16)")
                    item["home"] = home
                src = str(x.get("copy_of") or "").strip().lower()
                if src and src != cid:
                    copies.append((cid, src))
                ids.append(item)
            new["client_ids"] = ids
        for k in ("only_known_ids",):
            if k in body:
                if not isinstance(body[k], bool):
                    raise ValueError(f'"{k}" muss true oder false sein')
                new[k] = body[k]
        if "skip_rewrites" in body:                   # Geräte im Heimnetz ohne Schritt 2 (wie „nach 2“)
            if not isinstance(body["skip_rewrites"], list):
                raise ValueError('"skip_rewrites" muss eine Liste sein')
            out, seen = [], set()
            for x in body["skip_rewrites"]:
                try:
                    ip = str(ipaddress.ip_address(str((x or {}).get("ip") or "").strip()))
                except ValueError:
                    raise ValueError("Gerät ohne Schritt 2: IP-Adresse ungültig") from None
                if ip in seen:
                    raise ValueError(f"Gerät {ip} doppelt")
                seen.add(ip)
                out.append({"ip": ip, "comment": str(x.get("comment") or "")[:200]})
            new["skip_rewrites"] = out
        if "external_entry" in body:
            if body["external_entry"] not in ("before", "after"):
                raise ValueError('"external_entry": "before" oder "after"')
            new["external_entry"] = body["external_entry"]
        if "server_name" in body:
            name = str(body["server_name"] or "").strip().lower().rstrip(".")
            if name and not re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", name):
                raise ValueError("Servername ist kein gültiger Name (z. B. dns.example.de)")
            new["server_name"] = name
        if new["doh"] and new["dot"] and new["doh_port"] == new["dot_port"]:
            raise ValueError("DoH und DoT brauchen verschiedene Ports (beide TCP)")
        encrypted = new["doh"] or new["dot"] or new["doq"]
        for what in ("cert", "key"):                  # nicht mitgeschickt: gespeicherten Pfad nehmen
            if body.get(f"{what}_mode", "path") == "path" and f"{what}_path" not in body:
                body[f"{what}_path"] = cur[f"{what}_path"]
        cert, e1 = self._tls_pem(body, "cert")
        key, e2 = self._tls_pem(body, "key")
        status = await _bg(self._tls_status, cert, key, new["server_name"],
                           [f"Zertifikat: {e1}"] * bool(e1) + [f"Schlüssel: {e2}"] * bool(e2))
        if encrypted and not status["ok"]:
            return 400, {"error": {"key": "bad_request", "message": "; ".join(status["errors"]) or "Zertifikat/Schlüssel fehlen",
                                   "hint": None}, "status": status}, []
        if not encrypted and not new["plain_dns"]:
            raise ValueError("Mindestens ein Server muss an sein – einfaches DNS geht nur aus, wenn DoH, DoT oder DoQ an ist")
        data = self._data_dir()
        if body.get("cert_mode") == "text" and cert:
            new["cert_path"] = tls.store_pem(data, "fullchain.pem", cert)
            st.set_tls_file("fullchain.pem", cert)    # auch in die config.xml (Sicherung, 06.12.2026)
        elif body.get("cert_mode", "path") == "path" and "cert_path" in body:
            new["cert_path"] = str(body.get("cert_path") or "").strip()
        if body.get("key_mode") == "text" and key:
            new["key_path"] = tls.store_pem(data, "privkey.pem", key)
            st.set_tls_file("privkey.pem", key)
        elif body.get("key_mode", "path") == "path" and "key_path" in body:
            new["key_path"] = str(body.get("key_path") or "").strip()
        st.set_tls(new)
        self.srv.apply_skip_rewrites()
        try:                                          # Port/UDP/TCP sofort, ohne Neustart
            moved = await self.srv.rebind()
        except ValueError:
            st.set_tls(cur)
            raise
        if moved and self.srv.helpers is not None:
            await _bg(self.srv.helpers.restart_all)   # Helfer binden beim Start neu
        profiles = st.apple_profiles()
        for cid, src in copies:                       # nur, wenn die neue ID noch keine eigenen hat
            if cid not in profiles and src in profiles:
                st.set_apple_profile(cid, dict(profiles[src]))
        if getattr(self.srv, "listening", None) is not None and not self.srv._fixed_listen:
            await self.srv.apply_encrypted()          # DoT/DoH an/aus, Port, Zertifikat – sofort
        return 200, {**new, "status": status, **self._listen_info()}, []

    @staticmethod
    def _net_list(v, what: str) -> list[str]:
        """Absender-Netze (IP oder Netz, Kurzform 10.9.0/24) -> normiert; IP bleibt IP."""
        if v is None:
            v = []
        if isinstance(v, str):
            v = re.split(r"[\s,;]+", v)
        if not isinstance(v, list):
            raise ValueError(f"{what}: Liste von IP-Adressen oder Netzen")
        out = []
        for x in v:
            x = str(x or "").strip().strip("[]")
            if not x:
                continue
            a, _, m = x.partition("/")
            if m and re.fullmatch(r"\d{1,3}(\.\d{1,3}){0,2}", a):
                x = ".".join((a.split(".") + ["0", "0", "0"])[:4]) + "/" + m
            try:
                n = ipaddress.ip_network(x, strict=False)
            except ValueError:
                raise ValueError(f"{what}: „{x}“ ist keine IP-Adresse und kein Netz") from None
            x = str(n.network_address) if n.num_addresses == 1 else str(n)
            if x not in out:
                out.append(x)
        return out

    @staticmethod
    def _host_list(v, what: str, check: bool = False) -> list[str]:
        """IP-Adressen aus Liste oder Text (Komma/Leerzeichen), doppelte raus. check = gibt es sie hier? (Bindeprobe mit
        Port 0 – nur die Adresse, kein Port-Konflikt; einfaches DNS prüft rebind() selbst samt Port)."""
        if v is None:
            v = []
        if isinstance(v, str):
            v = re.split(r"[\s,;]+", v)
        if not isinstance(v, list):
            raise ValueError(f"{what}: Adressen als Liste von IP-Adressen")
        hosts = []
        from .server import local_addrs
        for x in v:
            x = str(x or "").strip().strip("[]")
            if not x:
                continue
            if "/" in x:                              # Netz (24.11.2026): alle eigenen Adressen darin; /32 = eine Adresse
                a, _, m = x.partition("/")
                if re.fullmatch(r"\d{1,3}(\.\d{1,3}){0,2}", a):   # Kurzform 192.168.0/19, 10/8
                    x = ".".join((a.split(".") + ["0", "0", "0"])[:4]) + "/" + m
                try:
                    net = ipaddress.ip_network(x, strict=False)
                except ValueError:
                    raise ValueError(f"{what}: „{x}“ ist kein Netz (z. B. 192.168.0.0/16)") from None
                if net.num_addresses == 1:
                    x = str(net.network_address)
                else:
                    x = str(net)
                    if not any(ipaddress.ip_address(h) in net for h in local_addrs()):
                        raise ValueError(f"{what}: im Netz {x} hat dieses Gerät keine Adresse")
                    if x not in hosts:
                        hosts.append(x)
                    continue
            try:
                a = ipaddress.ip_address(x.split("%")[0])
            except ValueError:
                raise ValueError(f"{what}: Adresse „{x}“ ist keine IP-Adresse") from None
            if a.is_multicast:
                raise ValueError(f"{what}: Adresse {x} – Multicast geht nicht")
            if str(a) not in hosts:
                hosts.append(str(a))
        if check:
            import socket
            for h in (h for h in hosts if "/" not in h):
                s = socket.socket(socket.AF_INET6 if ":" in h else socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s.bind((h, 0))
                except OSError as e:
                    raise ValueError(f"{what}: Adresse {h} gibt es hier nicht – {e.strerror or e}") from None
                finally:
                    s.close()
        return hosts

    def _config_port(self) -> int:
        from .server import parse_listen
        return parse_listen(self.cfg.listen[0])[1] if self.cfg.listen else 53

    def _listen_info(self) -> dict:
        from .server import parse_listen
        now = getattr(self.srv, "listening", None) or [(*parse_listen(x), True, True) for x in self.cfg.listen]
        from .server import local_addrs
        return {"config_port": self._config_port(), "config_hosts": [parse_listen(x)[0] for x in self.cfg.listen],
                "local_addrs": local_addrs(),
                "dot_status": self.srv.dot.status(), "doh_status": self.srv.doh.status(), "doq_status": self.srv.doq.status(),
                "listening": [f"{h}:{p} " + "+".join(n for n, on in (("UDP", u), ("TCP", t)) if on) for h, p, u, t in now]}

    # ------------------------------------------------------------- Cache: Haltedauer und Größe
    CACHE_LIMITS = {"min_ttl": (0, 86_400), "max_ttl": (60, 7 * 86_400), "negative_max_ttl": (0, 86_400),
                    "stale_max_age": (0, 30 * 86_400), "max_entries": (1_000, 2_000_000)}

    async def cache_settings_get(self, req):
        c = self.srv.cache_config()
        return 200, {**c, "editable": self.srv.settings is not None, "entries": len(self.srv.resolver.cache),
                     "limits": self.CACHE_LIMITS}, []

    async def cache_settings_put(self, req):
        """Wie lange Einträge halten (Mindest-/Höchst-TTL, negative Antworten, Serve-Stale) und wie viele."""
        st = self._need_settings()
        body = self._body(req)
        cur = {k: v for k, v in self.srv.cache_config().items() if k in self.CACHE_LIMITS}
        names = {"min_ttl": "Mindest-TTL", "max_ttl": "Höchst-TTL", "negative_max_ttl": "Höchst-TTL für „gibt es nicht“",
                 "stale_max_age": "Serve-Stale", "max_entries": "Einträge höchstens"}
        for k, (lo, hi) in self.CACHE_LIMITS.items():
            if k in body:
                v = body[k]
                if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                    raise ValueError(f"{names[k]}: ganze Zahl von {lo} bis {hi}")
                cur[k] = v
        if cur["min_ttl"] > cur["max_ttl"]:
            raise ValueError("Mindest-TTL darf nicht größer als die Höchst-TTL sein")
        cur["min_ttl_except"] = self.srv.cache_config()["min_ttl_except"]
        if "min_ttl_except" in body:
            from .querylog import check_ignore
            try:
                cur["min_ttl_except"] = check_ignore(body["min_ttl_except"])
            except ValueError as e:
                raise ValueError(f"Ausnahmen von der Mindest-TTL, {e}") from None
        st.set_cache_settings(cur)
        flushed = self.srv.apply_cache_settings()
        return 200, {**self.srv.cache_config(), "flushed": flushed}, []

    # ------------------------------------------------------------- Abfrage über Rhiza (alle Schritte)
    STEPS = {"local": (2, "Umschreibung / eigener Eintrag / lokale Zone"), "special": (2, "Umgehungsschutz"),
             "curfew": (3, "Zeitfilter (Sperrzeit)"), "blocked": (4, "Filter"), "rewritten": (4, "Filter ($dnsrewrite)"),
             "service": (5, "Gesperrter Dienst"), "cache": (6, "Cache"), "upstream": (6, "ab Root aufgelöst"),
             "forward": (6, "an Upstream-DNS-Server weitergeleitet"), "stale": (6, "Cache (abgelaufen, Serve-Stale)"),
             "servfail": (6, "Auflösung fehlgeschlagen"), "geo": (7, "Länder-Sperre"), "error": (0, "Fehler")}

    async def query_post(self, req):
        """Wie eine echte Geräteanfrage durch alle Schritte – Antwort, welcher Schritt, Zeit. Landet im Cache."""
        body = self._body(req)
        name = str(body.get("name") or "").strip().rstrip(".")
        try:
            qname = dns.name.from_text(name + ".")
            rdtype = dns.rdatatype.from_text(str(body.get("type") or "A").upper())
        except dns.exception.DNSException:
            raise ValueError("Name oder Typ ungültig") from None
        if not name or len(name) > 253:
            raise ValueError("Name fehlt oder ist zu lang")
        client = str(body.get("client") or "").strip() or None
        if client is not None:
            try:
                client = str(ipaddress.ip_address(client))
            except ValueError:
                raise ValueError("Gerät: keine IP-Adresse") from None
        srv = self.srv
        t0 = time.perf_counter()
        a = await srv.answer_for(qname, rdtype, client)
        ms = (time.perf_counter() - t0) * 1000
        step, label = self.STEPS.get(a.origin, (0, a.origin or "?"))
        if a.note.startswith("Empfang:"):             # Schritt 1: IPv4/IPv6 aus
            step, label = 1, a.note
        if a.origin == "local":                       # genauer: welche Art lokal?
            grp = srv.groups.lookup(client)[0]
            if srv.rewrites and srv.rewrites.pick(qname, client, grp) is not None:
                label = "Umschreibung"
            elif srv.local_records().answer(qname, rdtype, client) is not None:
                step, label = 2, "eigener Eintrag (Unbound-Override / [[local]])"
            else:
                step, label = 6, "lokale Zone / DHCP-Name (Kea)"
        grp = srv.groups.lookup(client)[0]
        return 200, {"name": name, "type": dns.rdatatype.to_text(rdtype), "client": client,
                     "group": grp["name"] if grp else "Standard", "rcode": dns.rcode.to_text(a.rcode),
                     "answer": [f"{rr.name.to_text(omit_final_dot=True)} {dns.rdatatype.to_text(rr.rdtype)} {rd.to_text()}"
                                for rr in a.answer for rd in rr][:12],
                     "step": step, "label": label, "origin": a.origin, "ms": round(ms, 2),
                     "ede": [t for _, t in a.ede], "cached": a.origin in ("cache", "stale"),
                     "in_cache": a.origin in ("cache", "stale", "upstream", "forward")}, []

    # ------------------------------------------------------------- Ausnahmen (negative Logik)
    # Alles Gesperrte gilt für alle. Ausgenommen werden können: Standard (Geräte ohne Gruppe), Gruppen,
    # einzelne Geräte – je Filterliste, Dienst und Land. Feldnamen: lists / services / countries.
    FIELDS = {"list": "lists", "service": "services", "country": "countries"}

    def _except_summary(self, field: str, key: str) -> dict:
        st = self.srv.settings
        ex = st.client_extras()
        return {"standard": key in st.standard_except()[field],
                "groups": [g["name"] for g in st.groups() if key in g[field + "_except"]],
                "clients": sum(1 for e in ex.values() if key in e.get(field + "_except", []))}

    def _check_target(self, kind, key) -> tuple[str, str]:
        if kind == "list":
            if key not in [x["address"] for x in self._lists_choice()]:
                raise ValueError("Liste nicht gefunden oder nicht aktiv")
        elif kind == "service":
            sb = self.srv.services
            if sb is None or key not in sb.known():
                raise ValueError("Dienst nicht gefunden")
        elif kind == "country":
            key = str(key or "").upper()
            if not re.fullmatch(r"[A-Z]{2}", key):
                raise ValueError("id muss ein Ländercode sein, z. B. RU")
        else:
            raise ValueError("kind = list, service oder country")
        return self.FIELDS[kind], key

    async def targets_get(self, req):
        """?kind=list|service|country&id=… -> wer ist ausgenommen?"""
        st = self._need_settings()
        field, key = self._check_target(req.query.get("kind"), req.query.get("id", ""))
        groups = st.groups()
        gex = {g["id"]: key in g[field + "_except"] for g in groups}
        std_ex = key in st.standard_except()[field]
        extras = st.client_extras()
        clients = []
        for c in await self._client_rows():
            via = std_ex if c["group"] is None else gex.get(c["group"], False)
            clients.append({"ip": c["ip"], "name": c["name"], "group": c["group"], "group_name": c["group_name"],
                            "except": key in extras.get(c["ip"], {}).get(field + "_except", []), "via_group": via})
        return 200, {"kind": req.query.get("kind"), "id": key, "standard": std_ex,
                     "groups": [{"id": g["id"], "name": g["name"], "except": gex[g["id"]]} for g in groups],
                     "clients": clients}, []

    async def targets_put(self, req):
        """{kind, id, standard: bool, groups: [IDs], clients: [IPs]} – vollständige Liste der AUSNAHMEN."""
        st = self._need_settings()
        body = self._body(req)
        field, key = self._check_target(body.get("kind"), body.get("id"))
        want_std, want_g, want_c = body.get("standard", False), body.get("groups", []), body.get("clients", [])
        if not isinstance(want_std, bool) or not isinstance(want_g, list) or not isinstance(want_c, list):
            raise ValueError('"standard" (true/false), "groups" und "clients" (Listen) angeben')
        groups = st.groups()
        if set(want_g) - {g["id"] for g in groups}:
            raise ValueError("Gruppe nicht gefunden")
        try:
            want_c = {str(ipaddress.ip_address(str(x).strip())) for x in want_c}
        except ValueError:
            raise ValueError("clients muss IP-Adressen enthalten") from None
        sx = st.standard_except()
        cur = set(sx[field])
        cur.add(key) if want_std else cur.discard(key)
        sx[field] = sorted(cur)
        st.set_standard_except(sx)
        for g in groups:
            cur = set(g[field + "_except"])
            if (key in cur) != (g["id"] in want_g):
                cur.add(key) if g["id"] in want_g else cur.discard(key)
                st.update_group(g["id"], data={field + "_except": sorted(cur)})
        extras = st.client_extras()
        for ip in set(extras) | want_c:
            e = extras.setdefault(ip, {})
            cur = set(e.get(field + "_except", []))
            cur.add(key) if ip in want_c else cur.discard(key)
            e[field + "_except"] = sorted(cur)
        st.set_client_extras(extras)
        self.srv.reload_groups()
        return 200, {"kind": body.get("kind"), "id": key}, []

    # ------------------------------------------------------------- Clients & Gruppen
    def _lists_choice(self) -> list[dict]:
        """Listen, aus denen eine Gruppe wählen kann (Konfiguration + Oberfläche, nur aktive)."""
        out = [{"address": a, "name": os.path.basename(a) if not a.startswith(("http://", "https://")) else a,
                "source": "config"} for a in self.cfg.filter_lists]
        if self.srv.settings is not None:
            out += [{"address": x["address"], "name": x["name"] or x["address"], "source": "ui"}
                    for x in self.srv.settings.lists() if x["enabled"]]
        return out

    def _group_out(self, g: dict, counts: dict) -> dict:
        return {"id": g["id"], "name": g["name"], "members": g["members"], "filtering": g["filtering"],
                "lists_except": g["lists_except"], "services_except": g["services_except"],
                "countries_except": g["countries_except"], "pause": g["pause"],
                "clients": counts.get(g["id"], 0)}

    async def _known_devices(self, t: dict) -> list[dict]:
        """Bekannte Geräte (nur IP-Adressen) zur Auswahl: letzte 24 h, feste Gruppen-Mitglieder, schon eingetragene.
        -> [{ip, name, group_name}] nach Name."""
        rows = {r["ip"]: r for r in await self._client_rows()}
        out = []
        for ip in set(rows) | {x["ip"] for x in t.get("skip_rewrites", [])}:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue                              # Client-IDs stehen im Protokoll als Client – kein Gerät
            r = rows.get(ip)
            grp = self.srv.groups.lookup(ip)[0]
            out.append({"ip": ip, "name": (r or {}).get("name") or self.client_name(ip),
                        "group_name": grp["name"] if grp else "Standard"})
        return sorted(out, key=lambda d: ((d["name"] or "~").lower(), ipaddress.ip_address(d["ip"])))

    async def _client_rows(self) -> list[dict]:
        q = self.log
        since = self.clock() - 86400
        rows = []
        if q is not None:
            await _bg(q.write, q.take())
            rows = await _bg(lambda: q._r().execute(
                "SELECT client, count(*), max(ts) FROM queries WHERE ts >= ? GROUP BY client ORDER BY 2 DESC",
                (since,)).fetchall())
        seen = {ip for ip, _, _ in rows}
        for g in (self.srv.settings.groups() if self.srv.settings is not None else []):
            for m in g["members"]:
                if "/" not in m and m not in seen:            # feste IP einer Gruppe, heute noch still
                    rows.append((m, 0, None))
                    seen.add(m)
        out = []
        for ip, n, last in rows:
            grp, how = self.srv.groups.lookup(ip)
            out.append({"ip": ip, "name": self.client_name(ip), "count": n, "last": last,
                        "group": grp["id"] if grp else None, "group_name": grp["name"] if grp else "Standard",
                        "how": how or "–"})
        return out

    async def groups_get(self, req):
        st = self.srv.settings
        clients = await self._client_rows()
        counts: dict = {}
        for c in clients:
            counts[c["group"]] = counts.get(c["group"], 0) + 1
        ui = st.services() if st is not None else {"blocked": [], "pause": {}}
        sx = st.standard_except() if st is not None else {"lists": [], "services": [], "countries": []}
        sb = self.srv.services
        names = sb.names if sb is not None else {}
        groups = [self._group_out(g, counts) for g in (st.groups() if st is not None else [])]
        return 200, {"editable": st is not None, "groups": groups,
                     "standard": {"clients": counts.get(None, 0), "lists_except": sx["lists"],
                                  "services_except": sx["services"], "countries_except": sx["countries"]},
                     # was überhaupt gesperrt ist (gilt für alle) – Auswahl für die Ausnahmen im Gruppen-Dialog
                     "lists": self._lists_choice(), "pause": ui["pause"],
                     "services": [{"id": x, "name": names.get(x, x)} for x in sorted(ui["blocked"],
                                                                                      key=lambda i: names.get(i, i).lower())],
                     "countries": sorted(self.srv.geo_blocked)}, []

    def _group_body(self, body: dict, partial: bool) -> tuple:
        from .groups import normalize_members
        members = body.get("members")
        if members is not None or not partial:
            members = normalize_members(members if members is not None else [])
        data = {}
        if "filtering" in body:
            if not isinstance(body["filtering"], bool):
                raise ValueError('"filtering" muss true oder false sein')
            data["filtering"] = body["filtering"]
        for key in ("lists_except", "services_except", "countries_except"):
            if key in body:
                v = body[key]
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    raise ValueError(f'"{key}" muss eine Liste sein')
                if key == "lists_except":
                    known = {x["address"] for x in self._lists_choice()}
                    bad = [x for x in v if x not in known]
                    if bad:
                        raise ValueError(f"unbekannte Liste: {bad[0]}")
                if key == "services_except":
                    sb = self.srv.services
                    bad = [x for x in v if sb is None or x not in sb.known()]
                    if bad:
                        raise ValueError(f"unbekannter Dienst: {bad[0]}")
                if key == "countries_except":
                    v = [x.upper() for x in v]
                    if not all(re.fullmatch(r"[A-Z]{2}", x) for x in v):
                        raise ValueError("Länder als ISO-Codes, z. B. RU")
                data[key] = sorted(set(v))
        if "pause" in body:
            from .services import DAYS, parse_pause
            p = body["pause"]
            if p is not None:
                if not isinstance(p, dict):
                    raise ValueError('"pause" muss null (wie Standard) oder ein Objekt sein')
                p = {k: v for k, v in p.items() if v not in ("", None, [])}
                bad = [k for k in p if k not in DAYS and k != "all"]
                if bad:
                    raise ValueError(f"unbekannter Tag {bad[0]!r}")
                parse_pause(p)
            data["pause"] = p
        return members, data

    async def group_add(self, req):
        from .settings import SettingsError
        st = self._need_settings()
        body = self._body(req)
        members, data = self._group_body(body, partial=False)
        try:
            g = st.add_group(body.get("name"), members, data)
        except SettingsError as e:
            raise ValueError(str(e)) from None
        self.srv.reload_groups()
        return 201, self._group_out(g, {}), []

    async def group_patch(self, req, gid):
        from .settings import SettingsError
        st = self._need_settings()
        body = self._body(req)
        members, data = self._group_body(body, partial=True)
        try:
            g = st.update_group(gid, name=body.get("name"), members=members, data=data or None)
        except KeyError:
            return 404, {"error": {"key": "not_found", "message": "Gruppe nicht gefunden", "hint": None}}, []
        except SettingsError as e:
            raise ValueError(str(e)) from None
        self.srv.reload_groups()
        return 200, self._group_out(g, {}), []

    async def group_delete(self, req, gid):
        st = self._need_settings()
        try:
            st.delete_group(gid)
        except KeyError:
            return 404, {"error": {"key": "not_found", "message": "Gruppe nicht gefunden", "hint": None}}, []
        self.srv.reload_groups()
        return 204, {}, []

    # ------------------------------------------------------------- Upstream-DNS-Server (Weiterleiten)
    def _upstream_body(self, body: dict) -> tuple[dict, list[str]]:
        from . import upstreams
        mode = body.get("mode", "recursive")
        if mode not in ("recursive", "forward"):
            raise ValueError('"mode" = "recursive" oder "forward"')
        strategy = body.get("strategy", "load_balance")
        if strategy not in ("load_balance", "parallel"):
            raise ValueError('"strategy" = "load_balance" oder "parallel"')
        try:
            timeout = float(body.get("timeout", 3))
        except (TypeError, ValueError):
            raise ValueError("Timeout muss eine Zahl sein") from None
        if not 0.5 <= timeout <= 30:
            raise ValueError("Timeout 0,5 bis 30 Sekunden")
        u = {"mode": mode, "strategy": strategy, "timeout": timeout}
        for k in ("text", "rules", "fallback", "bootstrap"):
            v = body.get(k, "")
            if not isinstance(v, str) or len(v) > 200_000:
                raise ValueError(f'"{k}" muss Text sein')
            u[k] = v
        if "rules" not in body:                       # ein gemischtes Feld (ältere Aufrufe): aufteilen
            u["text"], u["rules"] = upstreams.split_text(u["text"])
        spec, errors = upstreams.check_fields(u["text"], u["rules"])
        fb, e1 = upstreams.parse_list(u["fallback"], "Fallback")
        bs, e2 = upstreams.parse_list(u["bootstrap"], "Bootstrap")
        errors = errors + e1 + e2
        errors += [f"Bootstrap: {b.text} – nur IP-Adressen (UDP/TCP)" for b in bs if not (b.kind in ("udp", "tcp") and b.is_ip)]
        if mode == "forward" and not spec.default:
            errors.append("Weiterleiten gewählt, aber kein Upstream-Server eingetragen")
        if mode == "recursive":                       # ab Root zählen nur die Domain-Regeln (andere Felder ruhen)
            errors = [e for e in errors if e.startswith("Domain-Regeln")]
        return u, errors, spec, fb

    async def upstream_get(self, req):
        from . import upstreams
        srv, r = self.srv, self.srv.resolver
        u = srv.upstream_config()
        spec = r.upstream_spec
        known = [up.text for up in spec.default] + [up.text for rule in spec.rules for up in (rule.servers or [])] + \
            [up.text for up in r.upstream_fallback]
        stats = []
        for text in dict.fromkeys(known):
            s = r.pool.stats.get(text)
            kind = upstreams.parse_server(text).kind
            stats.append({"text": text, "kind": upstreams.LABEL[kind], "n": s.n if s else 0, "fails": s.fails if s else 0,
                          "srtt_ms": round(s.srtt * 1000, 1) if s and s.srtt is not None else None,
                          "last_error": s.last_error if s else None})
        return 200, {"editable": srv.settings is not None, **u, "forwarding": r.forwarding,
                     "rule_count": len(spec.rules), "errors": srv.upstream_errors, "stats": stats,
                     "features": {"doh": upstreams.HAVE_DOH, "quic": upstreams.HAVE_QUIC},
                     "selftest": srv.selftest[0].status if srv.selftest is not None else None}, []

    # Echter Absender hinter einer Weiterleitung (absender.py)
    async def absender_get(self, req):
        return 200, {"editable": self.srv.settings is not None, **self.srv.absender.status()}, []

    async def absender_put(self, req):
        """{enabled, new_key}: der Schlüssel steht nur in dieser einen Antwort, gespeichert wird sein Hash."""
        from .absender import new_key
        st, a, body, key = self._need_settings(), self.srv.absender, self._body(req), None
        if not a.status()["available"]:
            raise ValueError("Abfrageprotokoll ist aus (query_log in der Konfiguration setzen)")
        o = a.options()
        if "enabled" in body:
            if not isinstance(body["enabled"], bool):
                raise ValueError("enabled: true oder false")
            o["enabled"] = body["enabled"]
        if body.get("new_key") is True:
            key, o["key_hash"] = new_key()
            o["created"] = int(time.time())
            a.seen.clear()
            a.denied = None
        st.set_absender(o)
        self.srv.apply_logging()
        if not o["enabled"] or key:
            await _bg(self.log.clear_origins)
        log.info("API: Echter Absender – %s%s", "an" if o["enabled"] else "aus", ", neuer Schlüssel" if key else "")
        return 200, {"editable": True, **a.status(), "key": key}, []

    async def absender_report(self, req):
        a = self.srv.absender
        if not a.options()["enabled"]:                 # Schalter aus: die Adresse gibt es nicht – wie jede unbekannte
            return 404, {"error": {"key": "not_found", "message": "Not found", "hint": req.path}}, []
        why = a.check(req.headers.get("x-rhiza-absender", ""), req.client) if req.client != LOCAL else "nur über das Netz"
        if why:
            return 403, {"error": {"key": "forbidden", "message": "Forbidden", "hint": why}}, []
        return 200, await a.report(req.client, self._body(req)), []

    def _origin(self, origin: str | None) -> dict | None:
        """Echter Absender fürs Query-Log: IP, Port, Ort laut GeoIP (Anschluss bzw. Anbieter, nie genau)."""
        if not origin:
            return None
        from .absender import split
        ip, port = split(origin)
        loc = self.srv.geoip.locate(ip) if self.srv.geoip is not None else None
        return {"ip": ip, "port": port, "cc": loc[0] if loc else None, "country": loc[1] if loc else None, "city": loc[2] if loc else None}

    # Root-Liste lokal halten (rootzone.py) + wie schnell die 13 Root-Server gerade antworten
    async def rootzone_get(self, req):
        return 200, {"editable": self.srv.settings is not None, **self.srv.rootzone.status()}, []

    async def rootzone_put(self, req):
        from . import rootzone
        st, k = self._need_settings(), self.srv.rootzone
        o = rootzone.check_options(self._body(req), k.options())
        st.set_rootzone(o)
        log.info("API: Root-Liste lokal halten – %s, alle %d h", "an" if o["enabled"] else "aus", o["hours"])
        k.next_try = 0.0
        self.srv._spawn(k.step())                          # holt im Hintergrund, die Seite fragt den Stand ab
        await asyncio.sleep(0.05)
        return await self.rootzone_get(req)

    async def rootzone_fetch(self, req):
        k = self.srv.rootzone
        if not k.options()["enabled"]:
            raise ValueError("Root-Liste lokal halten ist aus")
        self.srv._spawn(k.fetch())
        await asyncio.sleep(0.05)
        return await self.rootzone_get(req)

    async def rootzone_measure(self, req):
        from . import rootzone
        return 200, {"servers": await rootzone.measure(self.cfg, self.srv.resolver.hints), "at": self.clock()}, []

    async def upstream_check(self, req):
        """Nur prüfen (Gültigkeit beim Tippen) – nichts speichern."""
        u, errors, spec, fb = self._upstream_body(self._body(req))
        return 200, {"errors": errors, "servers": len(spec.default), "rules": len(spec.rules), "fallback": len(fb)}, []

    async def upstream_put(self, req):
        st = self._need_settings()
        u, errors, spec, fb = self._upstream_body(self._body(req))
        if errors:                                    # nichts Halbes speichern
            return 400, {"error": {"key": "bad_request", "message": errors[0], "hint": None}, "errors": errors}, []
        st.set_upstream(u)
        self.srv.upstream_flushed = None
        self.srv.apply_upstreams()
        log.info("API: Auflösung gespeichert – %s", "Weiterleiten" if self.srv.resolver.forwarding else "ab Root")
        return 200, {**u, "forwarding": self.srv.resolver.forwarding, "flushed": self.srv.upstream_flushed}, []

    async def upstream_test(self, req):
        """Wie AdGuards „Upstreams testen“: jeden eingetragenen Server einmal fragen (Name wählbar)."""
        from . import upstreams
        body = self._body(req)
        u, errors, spec, fb = self._upstream_body(dict(body, mode="recursive"))
        name = str(body.get("name") or "example.com").strip().rstrip(".")
        try:
            qname = dns.name.from_text(name + ".")
        except dns.exception.DNSException:
            raise ValueError("Testname ungültig") from None
        pool = upstreams.Pool(timeout=u["timeout"], lookup=self.srv.resolver._bootstrap,
                              edns_payload=self.cfg.edns_payload)
        targets = [(up, "Standard") for up in spec.default] + \
            [(up, "[/" + rule.zone.to_text(omit_final_dot=True) + "/]") for rule in spec.rules for up in (rule.servers or [])] + \
            [(up, "Fallback") for up in fb]
        seen, jobs = set(), []
        for up, where in targets:
            if up.text not in seen:
                seen.add(up.text)
                jobs.append((up, where))

        async def one(up, where):
            try:
                r, rtt, ip = await pool.ask_one(up, qname, dns.rdatatype.A)
                ans = [rd.to_text() for rr in r.answer for rd in rr][:4]
                return {"text": up.text, "kind": upstreams.LABEL[up.kind], "where": where, "ok": True, "ip": ip,
                        "ms": round(rtt * 1000, 1), "rcode": dns.rcode.to_text(r.rcode()), "answer": ans}
            except upstreams.UpstreamError as e:
                return {"text": up.text, "kind": upstreams.LABEL[up.kind], "where": where, "ok": False, "error": str(e)}
        async def root():
            """Bei „ab Root“: den Namen frisch selbst auflösen (am Cache vorbei) – zeigt, ob die Rekursion trägt."""
            from .resolver import Ctx, ResolveError
            res = self.srv.resolver
            ctx = Ctx(trace=[], rootonly=True)
            t0 = time.perf_counter()
            try:
                a = await asyncio.wait_for(res._resolve_name(qname, dns.rdatatype.A, ctx, force=True),
                                           self.cfg.resolve_timeout)
                if any(rr.rdtype == dns.rdatatype.CNAME for rr in a.answer):     # Kette zu Ende (Ziel ggf. aus dem Cache)
                    a = await asyncio.wait_for(res._resolve_chain(qname, dns.rdatatype.A, Ctx(rootonly=True)),
                                               self.cfg.resolve_timeout)
            except (ResolveError, asyncio.TimeoutError) as e:
                return {"text": "ab Root (eigene Rekursion)", "kind": "Rekursion", "where": "Standard", "ok": False,
                        "error": "Gesamt-Timeout" if isinstance(e, asyncio.TimeoutError) else str(e)}
            ms = (time.perf_counter() - t0) * 1000
            ans = [rd.to_text() for rr in a.answer for rd in rr][:4]
            return {"text": "ab Root (eigene Rekursion)", "kind": "Rekursion", "where": "Standard",
                    "ok": a.rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN), "ip": f"{ctx.queries} Anfragen",
                    "ms": round(ms, 1), "rcode": dns.rcode.to_text(a.rcode), "answer": ans,
                    "error": dns.rcode.to_text(a.rcode)}

        try:
            calls = [one(up, w) for up, w in jobs[:30]]
            if body.get("mode", "recursive") == "recursive":
                calls.insert(0, root())
            results = await asyncio.gather(*calls)
        finally:
            await pool.close()
        return 200, {"name": name, "results": list(results), "errors": errors}, []

    # ------------------------------------------------------------- Lokale Umschreibungen
    def _rewrite_out(self, r: dict, groups: dict, names: dict) -> dict:
        from .rewrites import answer_text

        def label(t):
            if t == "all":
                return "Alle Geräte"
            if t == "standard":
                return "Standard"
            if t.startswith("group:"):
                return groups.get(int(t[6:]), f"Gruppe {t[6:]} (gelöscht)")
            ip = t[7:]
            return f"{names.get(ip) or ip}"
        return dict(r, answer_text=answer_text(r["answer"]),
                    target_labels=[{"target": t, "label": label(t), "kind": t.split(":")[0]} for t in r["targets"]])

    def _rewrite_body(self, body: dict, rid: int | None) -> dict:
        from .rewrites import check_conflicts, normalize
        st = self._need_settings()
        e = normalize(body)
        ids = {g["id"] for g in st.groups()}
        for t in e["targets"]:
            if t.startswith("group:") and int(t[6:]) not in ids:
                raise ValueError("Gruppe nicht gefunden")
        check_conflicts(e, [r for r in st.rewrites() if r["id"] != rid])
        return e

    async def rewrites_get(self, req):
        st = self.srv.settings
        rows = await self._client_rows() if st is not None else []
        names = {c["ip"]: c["name"] for c in rows}
        groups = {g["id"]: g["name"] for g in st.groups()} if st is not None else {}
        own = {e["name"].strip().lower().rstrip(".") for e in self.cfg.local}
        imported = []
        for r in self.srv.local_records().records:          # nur lesen: TOML [[local]] + Unbound-Overrides
            n = r.name.to_text(omit_final_dot=True)
            if r.wildcard:
                n = "*." + n
            imported.append({"name": n, "type": dns.rdatatype.to_text(r.rdtype), "value": ", ".join(x.to_text() for x in r.rdatas),
                             "source": "Konfiguration" if n in own else "OPNsense (Unbound)",
                             "only": [str(x) for x in r.only], "except": [str(x) for x in r.exclude]})
        kea = getattr(getattr(self.srv.resolver, "local", None), "kea", None)
        kea_n = len(kea._data[0]) if kea is not None and getattr(kea, "_data", None) else None
        return 200, {"editable": st is not None,
                     "rewrites": [self._rewrite_out(r, groups, names) for r in (st.rewrites() if st is not None else [])],
                     "choices": {"groups": [{"target": f"group:{i}", "label": n} for i, n in groups.items()],
                                 "clients": [{"target": f"client:{c['ip']}", "label": c["name"] or c["ip"], "ip": c["ip"],
                                              "group": c["group_name"]} for c in rows]},
                     "imported": imported, "kea_names": kea_n}, []

    async def rewrite_add(self, req):
        st = self._need_settings()
        e = self._rewrite_body(self._body(req), None)
        r = st.add_rewrite(e)
        self.srv.reload_groups()
        return 201, self._rewrite_out(r, {g["id"]: g["name"] for g in st.groups()}, {}), []

    async def rewrite_patch(self, req, rid):
        st = self._need_settings()
        try:
            cur = st.rewrite(rid)
        except KeyError:
            return 404, {"error": {"key": "not_found", "message": "Umschreibung nicht gefunden", "hint": None}}, []
        body = dict({k: cur[k] for k in ("name", "answer", "targets", "enabled", "comment")}, **self._body(req))
        r = st.update_rewrite(rid, self._rewrite_body(body, rid))
        self.srv.reload_groups()
        return 200, self._rewrite_out(r, {g["id"]: g["name"] for g in st.groups()}, {}), []

    async def rewrite_delete(self, req, rid):
        st = self._need_settings()
        try:
            st.delete_rewrite(rid)
        except KeyError:
            return 404, {"error": {"key": "not_found", "message": "Umschreibung nicht gefunden", "hint": None}}, []
        self.srv.reload_groups()
        return 204, {}, []

    async def rewrite_test(self, req):
        """Was bekommt dieses Gerät für diesen Namen? ?name=nas.lan&client=192.168.5.161 (ohne Auflösung)."""
        from .rewrites import answer_text, check_name, target_text
        name = check_name(req.query.get("name"), wildcard_ok=False)
        client = (req.query.get("client") or "").strip() or None
        if client is not None:
            try:
                client = str(ipaddress.ip_address(client))
            except ValueError:
                raise ValueError("Gerät: keine IP-Adresse") from None
        qname = dns.name.from_text(name + ".")
        grp = self.srv.groups.lookup(client)[0]
        out = {"name": name, "client": client, "group": grp["name"] if grp else "Standard"}
        if client is not None and client in self.srv._skip2:   # Empfang: Gerät ohne Schritt 2
            out.update(source="normal", answer="Gerät ohne Schritt 2 (Empfang) – keine Umschreibung, normal aufgelöst")
            return 200, out, []
        hit = self.srv.rewrites.pick(qname, client, grp)
        if hit is not None:
            lv = [t for t in hit["targets"] if t in ("all", "standard") or t == f"client:{client}"
                  or (grp is not None and t == f"group:{grp['id']}")]
            via = sorted(lv, key=lambda t: ("client:" not in t, "all" == t))[0] if lv else None
            out.update(source="Umschreibung", entry=hit["id"], pattern=hit["name"], answer=answer_text(hit["answer"]),
                       via=(f"Gruppe {grp['name']}" if via and via.startswith("group:") else target_text(via)) if via else None)
            if hit["answer"]["type"] != "pass":
                return 200, out, []
        local = self.srv.local_records().answer(qname, dns.rdatatype.A, client) if hit is None else None
        if local is not None and local.answer:
            out.update(source="OPNsense/Konfiguration", answer=", ".join(x.to_text() for rr in local.answer for x in rr))
        elif hit is None:
            out.update(source="normal", answer="keine Umschreibung – normal aufgelöst (Internet, Kea, lokale Zone)")
        return 200, out, []

    async def clients_get(self, req):
        return 200, {"clients": await self._client_rows()}, []

    async def client_assign(self, req):
        """{"ip": "192.168.5.161", "group": <id> | null}: feste Zuordnung einer IP. null = feste Zuordnung
        lösen (dann gilt wieder das Netz einer Gruppe oder Standard)."""
        st = self._need_settings()
        body = self._body(req)
        try:
            ip = str(ipaddress.ip_address(str(body.get("ip", "")).strip()))
        except ValueError:
            raise ValueError("ip muss eine IP-Adresse sein") from None
        target = self._group_param(body.get("group"))
        for g in st.groups():
            if ip in g["members"] and (target is None or g["id"] != target["id"]):
                st.update_group(g["id"], members=[m for m in g["members"] if m != ip])
        if target is not None and ip not in target["members"]:
            st.update_group(target["id"], members=target["members"] + [ip])
        self.srv.reload_groups()
        grp, how = self.srv.groups.lookup(ip)
        return 200, {"ip": ip, "group": grp["id"] if grp else None,
                     "group_name": grp["name"] if grp else "Standard", "how": how or "–"}, []

    # ------------------------------------------------------------- Weltkarte
    async def _home(self) -> dict | None:
        """Standort: Oberfläche (manuell oder „automatisch“ gewählt) > Konfiguration > keiner.
        Automatisch nur, wenn man es ausdrücklich wählt: GeoIP der eigenen WAN-Adresse liefert meist
        den Provider-Standort (Telekom: Frankfurt/Bonn statt Wohnort) – die Anycast-Prüfung rechnet dann
        mit ungenauen Entfernungen. Erkannt wird höchstens alle 6 h (Providerwechsel, neue Adresse)."""
        st = self.srv.settings
        h = st.geo()["home"] if st is not None else None
        if h and h.get("auto"):
            auto = getattr(self, "_auto_home", None)
            if auto is None or self.clock() - auto[0] > 6 * 3600:
                try:
                    found, err = await self.detect_home(), None
                except ValueError as e:
                    found, err = None, str(e)
                auto = self._auto_home = (self.clock(), found, err)
            if auto[1]:
                self.srv.auto_home = auto[1]          # Anycast-Prüfung beim Fragen (Weltkarte Stufe 2)
                return dict(auto[1], source="auto")
            return {"source": "auto", "error": auto[2], "name": None, "lat": None, "lon": None}
        if h:
            return dict(h, source="ui")
        c = self.cfg
        if c.home_lat or c.home_lon:
            return {"name": c.home_name or "Zuhause", "lat": float(c.home_lat), "lon": float(c.home_lon),
                    "source": "config"}
        return None

    async def globe_get(self, req):
        """Erdkugel live: ?after=<letzte Protokoll-ID>&seq=<letzte Nameserver-Nr.> – erster Abruf ohne beides."""
        from . import geoview
        srv = self.srv
        try:
            after = int(req.query["after"]) if req.query.get("after") not in (None, "") else None
            seq = int(req.query.get("seq") or 0)
        except ValueError:
            raise ValueError("after/seq: Zahl") from None
        now = self.clock()
        if srv.querylog is not None:
            await _bg(srv.querylog.flush)              # eben Beantwortetes schon mitnehmen
        # erster Abruf = Rückblick: Antworten der letzten Stunde (bis 80),
        # Fragen nach draußen der letzten 10 min (bis 40) – die Oberfläche spielt sie nacheinander ab
        ns = [x for x in list(srv.live_ns) if (x[0] > seq if after is not None else x[1] >= now - 600)][-(300 if after is not None else 40):]
        home = await self._home()
        home = home if home and home.get("lat") is not None else None
        out = await _bg(geoview.live, srv.querylog, srv.geoip, home, after, ns, now, 3600.0, 300 if after is not None else 80)
        return 200, {**out, "seq": srv.live_seq, "home": home, "blocked": sorted(srv.geo_blocked),
                     "geoip": srv.geoip is not None and srv.geoip.db is not None}, []

    async def detect_home(self) -> dict:
        """Eigene öffentliche Adresse per DNS (whoami.akamai.net antwortet mit der Adresse, von der die
        Frage kommt – Rhiza fragt selbst ab Root, also die WAN-Adresse) und ihr Ort laut GeoIP.
        Oft der Standort des Providers, nicht der Wohnort."""
        g, name = self.srv.geoip, self.cfg.home_detect_name
        if g is None or g.db is None:
            raise ValueError("GeoIP ist nicht geladen – Standort lässt sich nicht erkennen")
        if not name:
            raise ValueError("Automatische Erkennung ist aus (home_detect_name)")
        ans = await self.srv.resolver.resolve(dns.name.from_text(name.rstrip(".") + "."), dns.rdatatype.A)
        ips = [rd.address for rr in ans.answer if rr.rdtype == dns.rdatatype.A for rd in rr]
        if not ips:
            raise ValueError(f"{name} hat keine Adresse geliefert")
        loc = g.locate(ips[0])
        if loc is None or loc[3] is None:
            raise ValueError(f"Für {ips[0]} kennt die GeoIP-Datenbank keinen Ort")
        cc, country, city, lat, lon, _ = loc
        return {"name": geoview._city(city) or country, "lat": round(lat, 4), "lon": round(lon, 4),
                "ip": ips[0], "cc": cc, "country": country}

    async def geo_home_put(self, req):
        """{"name": "Stuttgart", "lat": 48.78, "lon": 9.18} = manuell; {"auto": true} = automatisch aus der
        WAN-Adresse; {"reset": true} = aus der Oberfläche löschen (dann gilt die Konfiguration)."""
        st = self.srv.settings
        if st is None:
            raise ValueError("Bearbeiten ist aus – settings_db in der Konfiguration setzen")
        body = req.json() or {}
        self._auto_home = None
        if body.get("reset"):
            st.set_geo(home=None)
            return 200, {"home": await self._home()}, []
        if body.get("auto"):
            st.set_geo(home={"auto": True})
            return 200, {"home": await self._home()}, []
        try:
            lat, lon = float(body.get("lat")), float(body.get("lon"))
        except (TypeError, ValueError):
            raise ValueError("lat und lon müssen Zahlen sein") from None
        name = str(body.get("name") or "").strip()[:60]
        if not (-90 <= lat <= 90 and -180 <= lon <= 180) or (lat == 0 and lon == 0):
            raise ValueError("lat -90…90, lon -180…180")
        st.set_geo(home={"name": name or "Zuhause", "lat": round(lat, 4), "lon": round(lon, 4)})
        return 200, {"home": await self._home()}, []

    async def geo_home_detect(self, req):
        return 200, await self.detect_home(), []

    async def geo_get(self, req):
        """?mode=dns (wen Rhiza fragt) | ziele (wohin Geräte sich verbinden), letzte 24 h."""
        mode = req.query.get("mode", "dns")
        if mode not in ("dns", "ziele"):
            raise ValueError("mode = dns oder ziele")
        q = await self._need_log()
        srv, home = self.srv, await self._home()
        calc_home = home if home and home.get("lat") is not None else None
        since = self.clock() - 86400
        blocked = set(srv.geo_blocked)                # gilt für alle – Ausnahmen je Land
        if mode == "dns":
            names = await _bg(geoview.ns_names_from_cache, srv.resolver.cache.entries())
            out = await _bg(geoview.dns_servers, q, srv.geoip, calc_home, since, names, blocked)
        else:
            out = await _bg(geoview.targets, q, srv.geoip, calc_home, since, blocked)
        if srv.settings is not None:                  # wer ist ausgenommen? je Land
            for c in out["countries"]:
                c["except"] = self._except_summary("countries", c["cc"])
        g = srv.geoip
        if getattr(req, "view", False):               # Lese-Schlüssel: nichts ändern, keine WAN-Adresse, keine Gruppen
            home = {k: v for k, v in (home or {}).items() if k != "ip"} or None
            for c in out["countries"]:
                c.pop("except", None)
        day = self.clock() - 86400
        avoided = [{"ip": ip, "cc": cc, "n": n, "last": last} for ip, (cc, n, last) in list(srv.ns_avoided.items())
                   if last >= day]
        out.update(mode=mode, home=home, editable=srv.settings is not None and not getattr(req, "view", False),
                   blocked=sorted(blocked), blocking=srv.blocking()[0], avoid_ns=srv.geo_avoid_ns,
                   ns_avoided=sorted(avoided, key=lambda x: -x["n"])[:50] if not getattr(req, "view", False) else [],
                   geoip={"on": g is not None, "loaded": bool(g and g.db),
                          "built": g.db.build_time if g and g.db else None, "error": g.error if g else None})
        return 200, out, []

    async def geo_put(self, req):
        """{"blocked": ["RU", "CN"]} – ganze Liste der gesperrten Länder (ISO-Codes);
        {"avoid_ns": true} – Nameserver in gesperrten Ländern nicht fragen (allein oder zusammen)."""
        st = self.srv.settings
        if st is None:
            raise ValueError("Bearbeiten ist aus – settings_db in der Konfiguration setzen")
        body = req.json() or {}
        if "avoid_ns" in body:
            if not isinstance(body["avoid_ns"], bool):
                raise ValueError('"avoid_ns" muss true oder false sein')
            st.set_geo(avoid_ns=body["avoid_ns"])
            self.srv.geo_avoid_ns = body["avoid_ns"]
            if "blocked" not in body:
                return 200, {"blocked": sorted(self.srv.geo_blocked), "avoid_ns": body["avoid_ns"]}, []
        ccs = body.get("blocked")
        if not isinstance(ccs, list) or not all(isinstance(c, str) and re.fullmatch(r"[A-Z]{2}", c) for c in ccs):
            raise ValueError('"blocked" muss eine Liste aus Ländercodes sein, z. B. ["RU", "CN"]')
        if "DE" in ccs:
            raise ValueError("Deutschland lässt sich nicht sperren – dort stehen u. a. Root- und .de-Server")
        old = st.geo()["blocked"]
        new = {c: old.get(c, {"since": self.clock()}) for c in sorted(set(ccs))}
        st.set_geo(blocked=new)
        self.srv.geo_blocked = set(new)
        return 200, {"blocked": sorted(new), "avoid_ns": self.srv.geo_avoid_ns}, []

    # ------------------------------------------------------------- „Auffällig“ (anomaly.py)
    def _watch(self):
        w = self.srv.anomaly
        if w is None:
            raise ValueError("„Auffällig“ braucht das Abfrageprotokoll (query_log)")
        return w

    async def anomalies_get(self, req):
        """Funde der letzten 7 Tage (ohne ausgeblendete), Schalter, letzte Durchsicht."""
        from .anomaly import LIMITS
        w = self._watch()
        opt = w.options()
        st = w.state
        return 200, {"enabled": opt["enabled"], "ignored": sorted(opt["ignore"]), "checked_at": w.checked_at,
                     "dhcp": bool(w.kea_leases), "dhcp_checked_at": w.dhcp_checked_at,
                     "checks": opt["checks"], **{k: opt[k] for k in LIMITS},
                     "watch_nets": opt["watch_nets"], "subnets": await _bg(w.subnets),
                     "limits": {k: {"default": d, "min": lo, "max": hi} for k, (d, lo, hi) in LIMITS.items()},
                     "known_macs": len(st["known_macs"] or []), "known_clients": len(st["known_clients"] or []),
                     "events": w.events(), "editable": self.srv.settings is not None}, []

    async def anomalies_put(self, req):
        """{"enabled": bool}, {"ignore": [Schlüssel]} (ganze Liste, z. B. wieder einblenden), {"checks": {Art: bool}},
        Takt/Schwellen (every, dhcp_every, fire_min, servfail_min, repeat_days), überwachte Netze (watch_nets: [CIDR],
        watch_pause_h, watch_fire_min, watch_servfail_min, watch_priority) – Seite „Auffällig“."""
        from .anomaly import check_options
        st = self._need_settings()
        body = self._body(req)
        if "enabled" in body and not isinstance(body["enabled"], bool):
            raise ValueError('"enabled" muss true oder false sein')
        if "ignore" in body and not (isinstance(body["ignore"], list) and all(isinstance(k, str) for k in body["ignore"])):
            raise ValueError('"ignore" muss eine Liste von Schlüsseln sein')
        more = check_options(body)
        if "checks" in more:
            more["checks"] = {**self._watch().options()["checks"], **more["checks"]}
        st.set_anomaly(enabled=body.get("enabled"), ignore=body.get("ignore"), **more)
        return await self.anomalies_get(req)

    async def anomalies_ignore(self, req):
        """{"key": "fire|192.0.2.1|x.example"} – diesen Fund nicht mehr melden."""
        st = self._need_settings()
        key = self._body(req).get("key")
        if not isinstance(key, str) or "|" not in key or len(key) > 300:
            raise ValueError('"key" fehlt')
        st.set_anomaly(ignore=st.anomaly()["ignore"] + [key])
        return await self.anomalies_get(req)

    async def anomalies_known(self, req):
        """Bekannte Geräte: MACs aus Kea (mit aktueller Lease) und Client-IPs/-IDs aus dem Protokoll."""
        w = self._watch()
        return 200, await _bg(w.known), []

    async def anomalies_forget(self, req):
        """{"mac": …} oder {"client": …} – wieder als unbekannt führen (meldet es beim nächsten Auftauchen)."""
        self._need_settings()
        body = self._body(req)
        mac, client = body.get("mac"), body.get("client")
        if mac is not None and not (isinstance(mac, str) and re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}", mac)):
            raise ValueError('"mac" muss eine MAC-Adresse sein (aa:bb:cc:dd:ee:ff)')
        if client is not None and not (isinstance(client, str) and 0 < len(client) <= 100):
            raise ValueError('"client" fehlt')
        if not mac and not client:
            raise ValueError('"mac" oder "client" fehlt')
        w = self._watch()
        hit = await _bg(w.forget, mac, client)
        return 200, {"forgotten": hit, **(await self.anomalies_get(req))[1]}, []

    async def anomalies_check(self, req):
        """Jetzt durchsehen (sonst stündlich) – auch Kea."""
        w = self._watch()
        if self.srv.querylog is not None:
            await _bg(self.srv.querylog.flush)
        new = await _bg(w.run) + await _bg(w.dhcp)
        return 200, {"new": new, **(await self.anomalies_get(req))[1]}, []

    # ------------------------------------------------------------- Cache (wie Technitium)
    async def cache_get(self, req):
        """Eine Ebene des Caches: Einträge dieses Namens + Labels darunter. ?name= leer = Root."""
        node = cacheview.parse_node(req.query.get("name", ""))
        res = self.srv.resolver
        items = res.cache.entries()                      # Kopie im DNS-Thread (~17 ms bei 50.000, OPNsense)
        infra = res.infra.snapshot()
        out = await _bg(cacheview.view, items, node, infra, res.cache.clock(), res.cache.stale_max_age)
        return 200, out, []

    async def cache_delete(self, req):
        """Zweig löschen (Name und alles darunter); Root = ganzer Cache."""
        node = cacheview.parse_node(req.query.get("name", ""))
        cache = self.srv.resolver.cache
        if node == dns.name.root:
            n = len(cache)
            cache.flush()
        else:
            keys = await _bg(cache.under, cache.entries(), node)
            n = cache.delete(keys)                       # im DNS-Thread, wo der Cache lebt
        return 200, {"deleted": n, "name": node.to_text(omit_final_dot=True) or "."}, []

    # ------------------------------------------------------------- Rhiza-eigen
    async def rhiza_status(self, req):
        """Alles, was Pi-hole nicht kennt: Leitungs-Selbsttest, Cache, Rekursion, Filter, Dienste."""
        srv, cfg = self.srv, self.cfg
        st = None
        if srv.selftest is not None:
            res, ts = srv.selftest
            st = {"status": res.status, "time": ts, "details": res.details}
        on, timer = srv.blocking()
        flt = None
        if srv.filters is not None:
            e = srv.filters.engine()
            counts = e.source_counts()
            fetched = {s["url"]: s for s in (srv.filters.fetcher.status() if srv.filters.fetcher else [])}
            lists = []
            for name in cfg.filter_lists:
                item = {"name": name, "rules": counts.get(name, counts.get(os.path.basename(name), 0))}
                if name in fetched:
                    f = fetched[name]
                    item.update(url=name, bytes=f["bytes"], fetched=f["fetched"], changed=f["changed"],
                                error=f["error"])
                lists.append(item)
            flt = {"rules": e.rule_count, "skipped": e.skipped, "build_ms": round(srv.filters.build_ms),
                   "built_at": getattr(srv.filters, "built_at", None),
                   "own_rules": counts.get("eigene Regeln", 0) + counts.get("Konfiguration", 0),
                   "lists": lists}
        services = []
        if srv.services is not None:
            for g in srv.services.groups:
                services.append({"services": [srv.services.names.get(s, s) for s in g.services],
                                 "clients": [str(n) for n in g.clients],
                                 "pause": {k: v for k, v in g.pause.items() if v}})
        kea = srv.resolver.local.kea
        return 200, {
            "version": __version__, "started": srv.started, "now": self.clock(),
            "update": srv.updater.status() if getattr(srv, "updater", None) is not None else None,
            "selftest": st,
            "blocking": {"enabled": on, "timer": timer},
            "cache": {"entries": len(srv.resolver.cache), "max": cfg.cache_max_entries,
                      "file": cfg.cache_file or None},
            "resolver": dict(srv.resolver.stats),
            "server": dict(srv.stats),
            "features": {"qname_minimization": cfg.qname_minimization,
                         "case_randomization": cfg.case_randomization, "ipv6": cfg.ipv6,
                         "rebind_protection": cfg.rebind_protection, "serve_stale": cfg.serve_stale,
                         "prefetch": cfg.prefetch, "kea": kea is not None,
                         "unbound_overrides": cfg.unbound_host_entries or None,
                         "query_log": bool(cfg.query_log), "query_log_days": cfg.query_log_days},
            "filter": flt, "services": services,
        }, []

    # ------------------------------------------------------------- Filter-Einstellungen
    def _need_settings(self):
        if self.srv.settings is None:
            raise ValueError("Einstellungen aus der Oberfläche sind aus (settings_db in der Konfiguration setzen)")
        return self.srv.settings

    def _body(self, req) -> dict:
        try:
            body = req.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            raise ValueError("Invalid request body data (no valid JSON object)")
        return body

    async def filter_get(self, req):
        srv, cfg = self.srv, self.cfg
        fs = srv.filters
        e = fs.engine() if fs is not None else None
        counts = e.source_counts() if e is not None else {}
        parsed = dict(e.parsed) if e is not None else {}
        fetched = {s["url"]: s for s in (fs.fetcher.status() if fs is not None and fs.fetcher else [])}
        ui = {x["address"]: x for x in (srv.settings.lists() if srv.settings is not None else [])}

        def item(address, source, entry=None):
            f = fetched.get(address, {})
            d = {"address": address, "source": source, "enabled": entry["enabled"] if entry else True,
                 "rules": parsed.get(address, parsed.get(os.path.basename(address), 0)),
                 "unique": counts.get(address, counts.get(os.path.basename(address), 0)),
                 "bytes": f.get("bytes"), "fetched": f.get("fetched"), "changed": f.get("changed"),
                 "error": f.get("error")}
            d["name"] = (entry or {}).get("name") or names.get(address) or ""
            if entry:
                d.update(id=entry["id"], comment=entry["comment"], added=entry["added"])
            return d
        catalog = srv.catalog.items() if srv.catalog is not None else []
        names = {c["url"]: c["name"] for c in catalog}
        lists = [item(a, "config") for a in cfg.filter_lists]
        lists += [item(a, "ui", x) for a, x in ui.items() if a not in cfg.filter_lists]
        for x in lists:                       # für wen gilt die Liste? (Standard, Gruppen, einzelne Clients)
            x["except"] = self._except_summary("lists", x["address"]) if x["enabled"] and srv.settings is not None else None
        return 200, {
            "editable": srv.settings is not None, "enabled": fs is not None,
            "building": bool(fs is not None and fs.building),
            "rules_total": e.rule_count if e is not None else 0, "skipped": e.skipped if e is not None else 0,
            "build_ms": round(fs.build_ms) if fs is not None else 0,
            "built_at": fs.built_at if fs is not None else None,
            "own_rules": counts.get("eigene Regeln", 0),
            "config_rule_count": counts.get("Konfiguration", 0),
            "lists": lists,
            "rules_text": srv.settings.rules_text() if srv.settings is not None else "",
            "config_rules": list(cfg.filter_rules),
            "refresh": cfg.filter_refresh,
            "catalog": [dict(c, added=c["url"] in cfg.filter_lists or c["url"] in ui) for c in catalog],
        }, []

    async def filter_list_add(self, req):
        from .settings import SettingsError
        st = self._need_settings()
        body = self._body(req)
        items = body.get("lists") if "lists" in body else [body]
        if not isinstance(items, list) or not items or not all(isinstance(x, dict) for x in items):
            raise ValueError('"lists" must be a non-empty list of objects')
        clean = [{"address": str(x.get("address", "")), "name": str(x.get("name") or ""),
                  "comment": str(x.get("comment") or ""), "enabled": x.get("enabled", True) is not False}
                 for x in items]
        if any(x["address"].strip() in self.cfg.filter_lists for x in clean):
            raise ValueError("Diese Liste steht schon in der Konfiguration")
        try:
            entries = st.add_lists(clean)
        except SettingsError as e:
            raise ValueError(str(e)) from None
        self.srv.apply_filter_settings()
        return 201, ({"lists": entries} if "lists" in body else {"list": entries[0]}), []

    async def filter_list_patch(self, req, list_id):
        st = self._need_settings()
        body = self._body(req)
        enabled = body.get("enabled")
        if enabled is not None and not isinstance(enabled, bool):
            raise ValueError('"enabled" must be true or false')
        comment, name, address = body.get("comment"), body.get("name"), body.get("address")
        for key, val in (("comment", comment), ("name", name), ("address", address)):
            if val is not None and not isinstance(val, str):
                raise ValueError(f'"{key}" must be a string')
        from .settings import SettingsError
        try:
            entry = st.update_list(list_id, enabled, comment, name, address)
        except SettingsError as e:
            raise ValueError(str(e)) from None
        except KeyError:
            return 404, {"error": {"key": "not_found", "message": "Liste nicht gefunden", "hint": None}}, []
        self.srv.apply_filter_settings()
        return 200, {"list": entry}, []

    async def filter_list_delete(self, req, list_id):
        st = self._need_settings()
        try:
            st.delete_list(list_id)
        except KeyError:
            return 404, {"error": {"key": "not_found", "message": "Liste nicht gefunden", "hint": None}}, []
        self.srv.apply_filter_settings()
        return 204, {}, []

    async def filter_rules_put(self, req):
        from .filter import FilterEngine
        from .settings import SettingsError
        st = self._need_settings()
        body = self._body(req)
        text = body.get("text")
        if not isinstance(text, str):
            raise ValueError('"text" must be a string')
        probe = FilterEngine.from_lines(text.splitlines(), "eigene Regeln")   # prüfen, bevor es gilt
        try:
            st.set_rules_text(text)
        except SettingsError as e:
            raise ValueError(str(e)) from None
        self.srv.apply_filter_settings()
        return 200, {"rules": probe.rule_count, "skipped": probe.skipped, "warnings": probe.warnings[:50]}, []

    async def filter_refresh(self, req):
        if self.srv.filters is None:
            raise ValueError("Filter ist aus")
        self.srv.filters.refresh_now()
        return 202, {"status": "started"}, []

    async def filter_check(self, req):
        """Was passiert mit dieser Domain für diesen Client? Umschreibungen, eigene Einträge, Filter, Dienste."""
        domain = (req.query.get("domain") or "").strip().lower().rstrip(".")
        if not domain or len(domain) > 253 or any(ch.isspace() for ch in domain):
            raise ValueError("domain fehlt oder ungültig")
        client = (req.query.get("client") or "").strip() or self._client_ip(req)
        if client is None:
            raise ValueError("Client-IP angeben")
        try:
            ipaddress.ip_address(client)
        except ValueError:
            raise ValueError("client muss eine IP-Adresse sein") from None
        try:
            qtype = dns.rdatatype.from_text((req.query.get("type") or "A").upper())
            name = dns.name.from_text(domain + ".")
        except dns.exception.DNSException as e:
            raise ValueError(f"ungültig: {e}") from None
        srv = self.srv
        out = {"domain": domain, "client": client, "type": dns.rdatatype.to_text(qtype),
               "rule": None, "source": None}
        # Reihenfolge (05.11.2026): erst Umschreibung, dann Filterregeln – wie im Listener
        from .rewrites import PASS
        rw = srv.rewrites.answer(name, qtype, client, srv.groups.lookup(client)[0]) if srv.rewrites else None
        if rw is not None and rw is not PASS:
            return 200, dict(out, result="local", reason=f"{rw.reason} – geht vor Filterregeln"), []
        if srv._curfew and srv.blocking()[0]:
            cgrp = srv.groups.lookup(client)[0]
            hit = srv.curfew_active(client, cgrp)
            local = srv.local_records().answer(name, qtype, client) if rw is None else None
            if hit is not None and not (srv._curfew_home and (local is not None or srv._is_home(name, qtype))):
                return 200, dict(out, result="blocked", reason=f"Zeitfilter: Sperrzeit ({srv.curfew_label(hit, cgrp)})"), []
        if rw is None and srv.local_records().answer(name, qtype, client) is not None:
            return 200, dict(out, result="local", reason="Eigener Eintrag – wird nie gefiltert"), []
        if not srv.blocking()[0]:
            return 200, dict(out, result="off", reason="Filter ist gerade ausgeschaltet"), []
        pol = srv.policy(client)
        out["group"] = pol["group"]["name"] if pol["group"] else "Standard"
        if not pol["filtering"]:
            return 200, dict(out, result="off", reason=f"Filter für Gruppe „{out['group']}“ ausgeschaltet"), []
        engine = srv.filters.engine() if srv.filters is not None else None
        m = srv._check(engine, name, qtype, client, pol)
        if m is None:
            return 200, dict(out, result="allowed", reason="Keine Regel greift"), []
        result = {"block": "blocked", "allow": "exception", "rewrite": "rewritten"}[m.action]
        target = next((t for t, (lab, _) in srv._target_rules.items() if lab == m.label), None)   # eigene Regel: Ziel zum Bearbeiten
        return 200, dict(out, result=result, reason=m.label, rule=m.text, source=srv.list_name(m.rule.source), target=target), []

    # ------------------------------------------------------------- eigene Regeln je Gruppe/Gerät
    def _own_target(self, value) -> str:
        """„standard“ | „group:<id>“ (muss es geben) | „client:<IP>“ – sonst ValueError."""
        t = str(value or "").strip()
        if t == "standard":
            return t
        kind, _, val = t.partition(":")
        if kind == "group":
            self._group_param(val)
            return f"group:{int(val)}"
        if kind == "client":
            try:
                return "client:" + str(ipaddress.ip_address(val.strip()))
            except ValueError:
                raise ValueError("Gerät: keine gültige IP-Adresse") from None
        raise ValueError('"target" muss standard, group:<id> oder client:<IP> sein')

    async def own_rules_get(self, req):
        st = self._need_settings()
        srv = self.srv
        groups = st.groups()
        built = srv._target_rules
        targets = [{"target": t, "label": srv.target_label(t, groups), "text": text,
                    "rules": built[t][1].rule_count if t in built else 0}
                   for t, text in sorted(st.target_rules().items())]
        clients = [{"ip": c["ip"], "name": c["name"], "group_name": c["group_name"]} for c in await self._client_rows()]
        out = {"targets": targets, "groups": [{"id": g["id"], "name": g["name"]} for g in groups], "clients": clients}
        client = (req.query.get("client") or "").strip()
        if client:                                      # Query-Log: welche Ziele hat dieses Gerät?
            ip = self._own_target("client:" + client)[7:]
            grp = srv.groups.lookup(ip)[0]
            out["for_client"] = {"client": f"client:{ip}", "name": self.client_name(ip),
                                 "group": f"group:{grp['id']}" if grp else "standard",
                                 "group_label": f"Gruppe {grp['name']}" if grp else "Standard"}
        return 200, out, []

    def _save_own(self, target: str, text: str) -> dict:
        from .filter import FilterEngine
        from .settings import SettingsError
        probe = FilterEngine.from_lines(text.splitlines(), "Regeln")      # prüfen, bevor es gilt
        try:
            self._need_settings().set_target_rules(target, text)
        except SettingsError as e:
            raise ValueError(str(e)) from None
        self.srv.reload_groups()
        return {"target": target, "label": self.srv.target_label(target, self.srv.settings.groups()),
                "rules": probe.rule_count, "skipped": probe.skipped, "warnings": probe.warnings[:50]}

    async def own_rules_put(self, req):
        body = self._body(req)
        text = body.get("text")
        if not isinstance(text, str):
            raise ValueError('"text" must be a string')
        return 200, self._save_own(self._own_target(body.get("target")), text), []

    async def own_rule_add(self, req):
        """{"target", "domain", "action": "block" | "allow"} – eine Zeile ||domain^ bzw. @@||domain^ dazu
        (aus dem Query-Log). Die gegenteilige Zeile für dieselbe Domain fliegt raus."""
        body = self._body(req)
        target = self._own_target(body.get("target"))
        domain = str(body.get("domain") or "").strip().lower().rstrip(".")
        if not domain or len(domain) > 253 or not re.fullmatch(r"[a-z0-9_.*-]+", domain) or ".." in domain:
            raise ValueError("domain fehlt oder ungültig")
        action = body.get("action")
        if action not in ("block", "allow"):
            raise ValueError('"action" muss block oder allow sein')
        rule, other = (f"||{domain}^", f"@@||{domain}^") if action == "block" else (f"@@||{domain}^", f"||{domain}^")
        lines = [ln for ln in self._need_settings().target_rules().get(target, "").splitlines() if ln.strip() != other]
        if rule not in (ln.strip() for ln in lines):
            lines.append(rule)
        return 200, dict(self._save_own(target, "\n".join(lines) + "\n"), rule=rule), []

    # ------------------------------------------------------------- gesperrte Dienste
    def _group_param(self, value):
        """?group=<id> bzw. "group": <id> – None/""/"0" = Standard."""
        if value in (None, "", 0, "0"):
            return None
        try:
            return self._need_settings().group(int(value))
        except (KeyError, ValueError):
            raise ValueError("Gruppe nicht gefunden") from None

    async def services_get(self, req):
        sb = self.srv.services
        ui = self.srv.settings.services() if self.srv.settings is not None else {"blocked": [], "pause": {}}
        blocked = set(ui["blocked"])                  # gilt für alle – Ausnahmen je Dienst
        config = [{"services": [sb.names.get(x, x) for x in g.get("services", [])] if sb else g.get("services", []),
                   "clients": g.get("clients", []), "pause": g.get("pause", {})} for g in self.cfg.blocked_services]
        in_config = {x for g in self.cfg.blocked_services for x in g.get("services", [])}
        catalog = sb.catalog() if sb is not None else []
        st = self.srv.settings
        times = st.service_times() if st is not None else {}
        auto = ui.get("auto", {}) if st is not None else {}        # neu dazugekommen -> automatisch gesperrt
        groups = st.groups() if st is not None else []           # für except_targets: Ausnahme schlägt Zeit
        std_ex = set(st.standard_except()["services"]) if st is not None else set()
        extras = st.client_extras() if st is not None else {}
        for s in catalog:
            s["blocked"] = s["id"] in blocked
            s["config"] = s["id"] in in_config or f"group:{s['group']}" in in_config
            if st is not None:                        # wer ist ausgenommen? (Kurzinfo; gezeigt nur, wenn gesperrt)
                s["except"] = self._except_summary("services", s["id"])
                s["times"] = times.get(s["id"], [])   # zeitliche Ausnahmen (Untermenü je Dienst)
                if s["id"] in auto and self.clock() - auto[s["id"]] < 30 * 86400:
                    s["new"] = auto[s["id"]]
                s["except_targets"] = (["standard"] if s["id"] in std_ex else []) + \
                    [f"group:{g['id']}" for g in groups if s["id"] in g["services_except"]] + \
                    [f"client:{ip}" for ip, e in extras.items() if s["id"] in e.get("services_except", [])]
        choices = {"groups": [], "clients": []}
        if st is not None:                            # „Für wen“ im Untermenü: alle, Standard, Gruppen, Geräte
            rows = await self._client_rows()
            choices["groups"] = [{"target": f"group:{g['id']}", "label": g["name"]} for g in st.groups()]
            choices["clients"] = [{"target": f"client:{c['ip']}", "label": c["name"] or c["ip"], "ip": c["ip"],
                                   "group": c["group_name"],
                                   "group_target": f"group:{c['group']}" if c["group"] else "standard"} for c in rows]
        mtime = None
        if self.cfg.services_file:
            try:
                mtime = os.path.getmtime(self.cfg.services_file)
            except OSError:
                pass
        return 200, {"editable": self.srv.settings is not None, "enabled": sb is not None,
                     "services": catalog, "pause": ui["pause"], "config_blocks": config,
                     "updated": mtime, "timezone": self.cfg.timezone or None, "time_choices": choices}, []

    def _check_times(self, times, allow_all: bool) -> list[dict]:
        """Zeit-Zeilen prüfen und je Ziel zusammenfassen – für Dienst-Zeiten und den Zeitfilter.
        Gültig: Ziel bekannt, Tag bekannt, „bis“ nach „von“, keine Überschneidung je Ziel und Tag."""
        from .services import DAYS, parse_pause
        st = self._need_settings()
        if not isinstance(times, list):
            raise ValueError('"times" muss eine Liste sein')
        groups = {g["id"] for g in st.groups()}
        merged: dict[str, dict] = {}
        for t in times:
            if not isinstance(t, dict) or not isinstance(t.get("pause"), dict):
                raise ValueError('jeder Eintrag braucht "target" und "pause"')
            target = str(t.get("target") or "")
            if target.startswith("group:"):
                try:
                    if int(target[6:]) not in groups:
                        raise ValueError
                except ValueError:
                    raise ValueError("Gruppe nicht gefunden") from None
            elif target.startswith("client:"):
                try:
                    target = "client:" + str(ipaddress.ip_address(target[7:].strip()))
                except ValueError:
                    raise ValueError("Gerät: IP-Adresse ungültig") from None
            elif target not in (("all", "standard") if allow_all else ("standard",)):
                raise ValueError('target = ' + ('"all", ' if allow_all else '') + '"standard", "group:<id>" oder "client:<IP>"')
            p = merged.setdefault(target, {})
            for day, val in t["pause"].items():
                if day not in DAYS and day != "all":
                    raise ValueError(f"unbekannter Tag {day!r}")
                vals = [val] if isinstance(val, str) else list(val or [])
                for v in vals:                        # eine Zeile gilt innerhalb eines Tages: bis nach von
                    m = re.fullmatch(r"\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*", v) if isinstance(v, str) else None
                    if m and int(m[3]) * 60 + int(m[4]) <= int(m[1]) * 60 + int(m[2]):
                        raise ValueError(f"{v.strip()}: „bis“ muss nach „von“ liegen – über Mitternacht als zwei "
                                         "Zeiten (…-24:00 und am Folgetag 00:00-…)")
                p.setdefault(day, []).extend(v.strip() for v in vals if isinstance(v, str) and v.strip())
        out = []
        names = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]
        for target, p in merged.items():
            p = {k: v for k, v in p.items() if v}
            if p:
                spans = parse_pause(p)                # wirft ValueError bei falschen Zeiten
                for day, iv in spans.items():         # Gültigkeit: keine Überschneidung je Ziel und Tag
                    for (a1, b1), (a2, b2) in zip(iv, iv[1:]):
                        if a2 < b1:
                            raise ValueError(f"Zeiten überschneiden sich ({target}, {names[day]} "
                                             f"{a2 // 60:02d}:{a2 % 60:02d} liegt vor {b1 // 60:02d}:{b1 % 60:02d})")
                out.append({"target": target, "pause": p})
        return out

    async def curfew_get(self, req):
        st = self.srv.settings
        cur = st.curfew() if st is not None else {"home": True, "times": []}
        rows = await self._client_rows() if st is not None else []
        grp_names = {g["id"]: g["name"] for g in st.groups()} if st is not None else {}
        from .services import paused
        now = self.srv.now()
        now_active = list(dict.fromkeys(t for t, p in self.srv._curfew if paused(p, now)))   # wer ist gerade gesperrt?
        label = lambda t: ("Standard" if t == "standard" else grp_names.get(int(t[6:]), t) if t.startswith("group:")
                           else next((c["name"] for c in rows if c["ip"] == t[7:] and c["name"]), t[7:]))
        return 200, {"editable": st is not None, "home": cur["home"], "times": cur["times"],
                     "active": [{"target": t, "label": label(t)} for t in now_active],
                     "timezone": self.cfg.timezone or None,
                     "choices": {"groups": [{"target": f"group:{i}", "label": n} for i, n in grp_names.items()],
                                 "clients": [{"target": f"client:{c['ip']}", "label": c["name"] or c["ip"], "ip": c["ip"],
                                              "group": c["group_name"],
                                              "group_target": f"group:{c['group']}" if c["group"] else "standard"}
                                             for c in rows]}}, []

    async def curfew_put(self, req):
        """{"home": true, "times": [{"target": "standard" | "group:<id>" | "client:<IP>", "pause": {Tag: [Zeiten]}}]}
        – Zeitfilter: in diesen Zeiten ist das Internet für das Ziel gesperrt."""
        st = self._need_settings()
        body = self._body(req)
        home = body.get("home", st.curfew()["home"])
        if not isinstance(home, bool):
            raise ValueError('"home" muss true oder false sein')
        out = self._check_times(body.get("times", st.curfew()["times"]), allow_all=False)
        st.set_curfew(home, out)
        self.srv.reload_groups()
        return 200, {"home": home, "times": out}, []

    async def service_times_put(self, req):
        """Zeitliche Ausnahmen eines Dienstes ersetzen: {"service": "youtube", "times": [{"target": "all" |
        "standard" | "group:<id>" | "client:<IP>", "pause": {"all": "16:00-18:00", "mon": [...]}}]}."""
        st = self._need_settings()
        sb = self.srv.services
        body = self._body(req)
        sid, times = body.get("service"), body.get("times")
        if not isinstance(sid, str) or sb is None or sid not in sb.known():
            raise ValueError("Dienst unbekannt")
        if not isinstance(times, list):
            raise ValueError('"times" muss eine Liste sein')
        out = self._check_times(times, allow_all=True)
        st.set_service_times(sid, out)
        self.srv.reload_groups()
        return 200, {"service": sid, "times": out}, []

    async def services_put(self, req):
        from .services import DAYS, parse_pause
        st = self._need_settings()
        sb = self.srv.services
        body = self._body(req)
        blocked, pause = body.get("blocked"), body.get("pause", {})
        if not isinstance(blocked, list) or not all(isinstance(x, str) for x in blocked):
            raise ValueError('"blocked" must be a list of service IDs')
        unknown = sorted(set(blocked) - (sb.known() if sb is not None else set()))
        if unknown:
            raise ValueError(f"unbekannte Dienste: {', '.join(unknown[:5])}")
        if not isinstance(pause, dict):
            raise ValueError('"pause" must be an object')
        pause = {k: v for k, v in pause.items() if v not in ("", None, [])}
        bad = [k for k in pause if k not in DAYS and k != "all"]
        if bad:
            raise ValueError(f"unbekannter Tag {bad[0]!r}")
        parse_pause(pause)                                  # wirft ValueError bei falschen Zeiten
        st.set_services(blocked, pause)
        self.srv.apply_service_settings()
        return 200, {"blocked": len(set(blocked)), "pause": pause}, []

    # ------------------------------------------------------------- eigene Dienste (Hersteller, 19.11.2026)
    @staticmethod
    def _custom_rules(text) -> list[str]:
        """Eine Domain oder AdGuard-Regel je Zeile; „x.de“ wird zu „||x.de^“ (mit Unterdomains, wie die Dienste-Liste)."""
        from .filter import FilterEngine
        if not isinstance(text, str):
            raise ValueError('"domains" muss Text sein (eine Domain je Zeile)')
        out = []
        for i, ln in enumerate(text.splitlines(), 1):
            ln = ln.strip()
            if not ln or ln.startswith(("#", "!")):
                continue
            core = ln.lower().rstrip(".")
            if re.fullmatch(r"(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}", core):
                ln = "||" + core.removeprefix("*.") + "^"
            e = FilterEngine.from_lines([ln], "Prüfung")
            if e.warnings or not e.rule_count:
                raise ValueError(f"Zeile {i}: „{ln}“ ist keine gültige Domain/Regel")
            if ln not in out:
                out.append(ln)
        if not out:
            raise ValueError("Mindestens eine Domain angeben")
        if len(out) > 500:
            raise ValueError("Höchstens 500 Domains je Dienst")
        return out

    async def custom_service_put(self, req):
        """Eigenen Dienst anlegen ({name, domains}) oder ändern ({id, name, domains}). Neu = erst einmal frei."""
        from .services import CUSTOM_GROUP
        st = self._need_settings()
        body = self._body(req)
        name = str(body.get("name") or "").strip()
        if not name or len(name) > 60:
            raise ValueError("Name fehlt (höchstens 60 Zeichen)")
        rules = self._custom_rules(body.get("domains"))
        items = st.custom_services()
        sid = body.get("id")
        sb = self.srv.services
        if sid:
            cur = next((c for c in items if c["id"] == sid), None)
            if cur is None:
                raise ValueError("Eigenen Dienst nicht gefunden")
            cur.update(name=name, rules=rules)
        else:
            base = "own_" + (re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "dienst")
            taken = {c["id"] for c in items} | (sb.catalog_ids() if sb is not None else set())
            sid, n = base, 2
            while sid in taken:
                sid, n = f"{base}_{n}", n + 1
            items.append({"id": sid, "name": name, "group": CUSTOM_GROUP, "rules": rules})
        if any(c["name"].lower() == name.lower() and c["id"] != sid for c in items):
            raise ValueError(f"Einen eigenen Dienst „{name}“ gibt es schon")
        st.set_custom_services(items)
        self.srv.apply_service_settings()
        return 200, {"id": sid, "name": name, "rules": rules}, []

    async def custom_service_delete(self, req):
        """Eigenen Dienst löschen – samt Sperre und Zeiten."""
        st = self._need_settings()
        sid = req.query.get("id")
        items = st.custom_services()
        if not any(c["id"] == sid for c in items):
            raise ValueError("Eigenen Dienst nicht gefunden")
        st.set_custom_services([c for c in items if c["id"] != sid])
        ui = st.services()
        if sid in ui["blocked"]:
            st.set_services([x for x in ui["blocked"] if x != sid], ui["pause"])
        if sid in st.service_times():
            st.set_service_times(sid, [])
        self.srv.apply_service_settings()
        return 200, {"deleted": sid}, []

    # ------------------------------------------------------------- Info
    async def version(self, req):
        v = {"version": __version__, "branch": "main", "hash": None}
        return 200, {"version": {"core": {"local": v, "remote": {"version": None, "hash": None}},
                                 "web": {"local": v, "remote": {"version": None, "hash": None}},
                                 "ftl": {"local": dict(v, date=None), "remote": {"version": None, "hash": None}},
                                 "rhiza": v}}, []


def allowed_checker(nets: list[str]):
    parsed = [ipaddress.ip_network(n, strict=False) for n in nets]

    def ok(ip: str) -> bool:
        addr = ipaddress.ip_address(ip.split("%")[0])
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return any(addr in n for n in parsed)
    return ok

