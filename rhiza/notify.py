"""Meldungen per Gotify (http://192.0.2.5:8070) – „Auffällig“, Stufe 1.

Rhiza schreibt Wichtiges ohnehin ins Log. Ein Log-Handler im Hauptprozess erkennt daran die Ereignisse (EVENTS) und
schickt sie an Gotify – so braucht nicht jede Stelle eigenen Melde-Code. Gesendet wird in einem eigenen Thread
(urllib, Standardbibliothek), nie im DNS-Thread. Gleiche Meldung höchstens einmal je Stunde.

Einstellungen in settings_db (kv `gotify`): an/aus, Server, App-Token (wird nie zurückgegeben), Ereignisse an/aus.
"""

from __future__ import annotations

import json
import logging
import queue
import re
import threading
import time
import urllib.error
import urllib.request

from .httpsafe import urlopen

log = logging.getLogger("rhiza.notify")

# Ereignis -> (Titel, Priorität, Beschreibung für die Oberfläche, Standard an?)
EVENTS: dict[str, tuple[str, int, str, bool]] = {
    "selftest": ("Selbsttest: Leitung gestört", 8, "Antworten kommen nicht wirklich von Root (Abfang-Box, CUII, Manipulation)", True),
    "upstream": ("Upstream-DNS-Server fällt aus", 6, "Ein Upstream-Server antwortet mehrmals hintereinander nicht", True),
    "helper": ("DNS-Prozess abgestürzt", 6, "Ein Helfer-Prozess hat sich beendet und wurde neu gestartet", True),
    "tls": ("Verschlüsseltes DNS gestört", 6, "DoT/DoH/DoQ: Zertifikat läuft ab, passt nicht, Port belegt, Holen von der Freigabe oder Eintragen in die OPNsense-Oberfläche schlägt fehl", True),
    "cert": ("Neues Zertifikat", 3, "Ein neues Zertifikat wurde von der SMB-Freigabe geholt oder in die OPNsense-Oberfläche übernommen", True),
    "filter": ("Filterliste/Filter-Aufbau", 4, "Eine Filterliste ließ sich nicht laden oder der Aufbau schlug fehl", True),
    "hang": ("DNS hing", 4, "Der DNS-Thread hing länger als 1 Sekunde", True),
    "services": ("Neue Dienste gesperrt", 3, "AdGuards Dienste-Liste hat neue Dienste – sie sind gleich gesperrt", True),
    "security": ("Sicherheit", 7, "Passwort der Oberfläche geändert, viele falsche Anmeldungen", True),
    "opnsense": ("OPNsense-Oberfläche hing", 5, "PHP-Prozesse der OPNsense hingen an einer Modell-Sperre und wurden vom Wächter (Monit) beendet", True),
    "update": ("Update", 3, "Neuer Stand im gewählten Kanal (Menü Update), Update eingespielt oder fehlgeschlagen", True),
    "anomaly": ("Auffällig", 4, "Stündliche Durchsicht: Gerät fragt einen Namen sehr oft, Name scheitert oft, neues Gerät, Antworten in neuem Land; neues Gerät oder Netzwechsel per DHCP sofort; überwachte Netze: wieder da / gegangen, mit eigener Priorität", True),
    "start": ("Rhiza gestartet", 2, "Bei jedem Start – zeigt auch Neustarts nach einem Absturz", True),
}

# (Ereignis, Logger-Anfang, Mindest-Stufe, Muster) – erste passende Regel gewinnt
RULES = [
    ("selftest", "rhiza", logging.ERROR, re.compile(r"^Leitungs-Selbsttest:")),
    ("helper", "rhiza", logging.ERROR, re.compile(r"^DNS-Helfer \d+ beendet")),
    ("upstream", "rhiza.upstreams", logging.WARNING, re.compile(r"fällt aus")),
    ("tls", ("rhiza.dot", "rhiza.doh", "rhiza.doq", "rhiza.certsync", "rhiza.webguicert"), logging.WARNING, re.compile(r".")),
    ("cert", ("rhiza.certsync", "rhiza.webguicert"), logging.INFO, re.compile(r"^Neues Zertifikat")),
    ("filter", "rhiza.lists", logging.WARNING, re.compile(r"nicht geladen")),
    ("filter", "rhiza.filter", logging.WARNING, re.compile(r"fehlgeschlagen")),
    ("hang", "rhiza.server", logging.WARNING, re.compile(r"^DNS-Thread hing (\d{4,}) ms")),
    ("services", "rhiza.server", logging.INFO, re.compile(r"^Neue Dienste in der Dienste-Liste")),
    ("opnsense", "rhiza.monit", logging.WARNING, re.compile(r"^OPNsense-Oberfläche hing")),
    ("security", "rhiza.api", logging.INFO, re.compile(r"Passwort geändert|gesperrt nach Fehlversuchen")),
    ("update", "rhiza.update", logging.INFO, re.compile(r"^Update (verfügbar|eingespielt|fehlgeschlagen)")),
    ("anomaly", "rhiza.anomaly", logging.WARNING, re.compile(r"^Auffällig: ")),
]

DEDUP = 3600.0


class Notifier(logging.Handler):
    def __init__(self, settings, clock=time.time):
        super().__init__(level=logging.INFO)
        self.settings, self.clock = settings, clock
        self._q: queue.Queue = queue.Queue(maxsize=200)
        self._seen: dict[str, float] = {}
        self.recent: list[dict] = []                  # letzte Meldungen (Oberfläche)
        self._cfg = None
        self._cfg_at = 0.0
        threading.Thread(target=self._worker, name="gotify", daemon=True).start()

    # ------------------------------------------------------------------ Einstellungen
    def config(self) -> dict:
        now = time.monotonic()
        if self._cfg is None or now - self._cfg_at > 5:   # nicht je Log-Zeile in SQLite
            self._cfg, self._cfg_at = self.settings.gotify(), now
        return self._cfg

    def changed(self) -> None:
        self._cfg = None

    # ------------------------------------------------------------------ Log -> Ereignis
    def emit(self, record: logging.LogRecord) -> None:
        if record.name == "rhiza.notify":
            return
        try:
            msg = record.getMessage()
            for ev, prefix, level, pat in RULES:
                names = prefix if isinstance(prefix, tuple) else (prefix,)
                if record.levelno >= level and any(record.name == n or record.name.startswith(n + ".") for n in names):
                    if pat.search(msg):     # „Auffällig“ aus überwachten Netzen: eigene Priorität + Titel
                        self.send(ev, msg, getattr(record, "gotify_title", None), getattr(record, "gotify_priority", None))
                        return
        except Exception:                                   # noqa: BLE001 – Melden darf nie etwas stören
            pass

    def send(self, event: str, message: str, title: str | None = None, priority: int | None = None) -> bool:
        """In die Warteschlange (nicht blockierend). -> True, wenn gesendet wird."""
        c = self.config()
        if not (c.get("enabled") and c.get("url") and c.get("token")) or not c.get("events", {}).get(event, EVENTS[event][3]):
            return False
        key = event + ":" + re.sub(r"\d+", "#", message)[:200]
        now = self.clock()
        if now - self._seen.get(key, -1e9) < DEDUP:
            return False
        self._seen[key] = now
        t, prio = title or EVENTS[event][0], EVENTS[event][1] if priority is None else int(priority)
        try:
            self._q.put_nowait((event, t, message[:2000], prio))
        except queue.Full:
            return False
        return True

    def _worker(self) -> None:
        while True:
            event, title, message, prio = self._q.get()
            ok, err = self.post(title, message, prio)
            self.recent = ([{"time": self.clock(), "event": event, "title": title, "message": message[:300],
                             "ok": ok, "error": err}] + self.recent)[:20]
            if not ok:
                log.warning("Gotify: nicht gesendet (%s)", err)

    def post(self, title: str, message: str, priority: int = 5, cfg: dict | None = None) -> tuple[bool, str | None]:
        return post(cfg or self.config(), title, message, priority)


def post(cfg: dict, title: str, message: str, priority: int = 5) -> tuple[bool, str | None]:
    """Synchron an Gotify senden (Worker-Thread bzw. „Test senden“). -> (ok, Fehlertext)."""
    url = str(cfg.get("url") or "").rstrip("/") + "/message"
    data = json.dumps({"title": f"Rhiza: {title}", "message": message, "priority": int(priority)}).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "X-Gotify-Key": cfg.get("token") or ""})
    try:
        with urlopen(req, timeout=5) as r:
            return (200 <= r.status < 300), None if 200 <= r.status < 300 else f"HTTP {r.status}"
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}" + (" – App-Token falsch?" if e.code in (401, 403) else "")
    except (urllib.error.URLError, OSError, ValueError) as e:
        return False, str(getattr(e, "reason", e))

def valid_url(u: str) -> str:
    u = str(u or "").strip()
    if u and "://" not in u:                     # „192.0.2.5:8070“ reicht
        u = "http://" + u
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-\[\]:]+(:\d+)?(/[^\s]*)?", u):
        raise ValueError("Gotify-Adresse: http(s)://server[:port], z. B. http://192.0.2.10:8070")
    return u.rstrip("/")
