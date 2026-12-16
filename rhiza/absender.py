"""Echter Absender hinter einer Weiterleitung (16.12.2026).

Anlass: Geräte von unterwegs kommen über einen Server mit fester Adresse (DNAT + MASQUERADE) durch den Tunnel – bei Rhiza
heißen dann alle gleich, nämlich wie der Server. Dort läuft ein kleiner Dienst (contrib/vps), der in der Verbindungsliste
des Linux-Kerns mitliest und meldet: „mein Port 57550 ist in Wirklichkeit 203.0.113.7:4711“. Port = Bindeglied.

  Weg          POST /api/rhiza/absender (normale API-Adresse), Schlüssel im Kopf X-Rhiza-Absender; gespeichert ist nur der Hash
  Schalter     Empfang → „Echter Absender“; aus = die Adresse gibt es nicht (404)
  Rechte       der Schlüssel kann nur melden, und nur für die Adresse, von der die Meldung selbst kommt
  Zuordnung    querylog.py beim Schreiben der Zeile (Spalte queries.origin) – keine DNS-Antwort wartet darauf
  Wirkung      nur Anzeige: Gruppen, Sperren, „Erlaubte Netze“ hängen weiter an der Adresse, die Rhiza selbst sieht
  Unsicher     Dienst still (45 s), Meldung zu alt, Port neu vergeben -> Feld bleibt leer
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import logging
import secrets
import time

from .querylog import ORIGIN_SILENT

log = logging.getLogger("rhiza.absender")

MAX_ENTRIES = 10_000              # je Meldung (der Dienst schickt höchstens 5.000)


def new_key() -> tuple[str, str]:
    """-> (Schlüssel zum einmaligen Anzeigen, Hash zum Speichern). Zufällig und lang – ein einfacher Hash genügt."""
    key = secrets.token_urlsafe(32)
    return key, key_hash(key)


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _ip(s) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Nur eine blanke Adresse: kein Zusatz hinter „%“ (dort lässt ipaddress beliebigen Text zu), keine Zahl."""
    if not isinstance(s, str) or len(s) > 45 or "%" in s:
        raise ValueError
    return ipaddress.ip_address(s)


def parse(body: dict, now: float) -> list[tuple[str, int, str, float]]:
    """{"verbindungen": [[tcp|udp, IP dort, Port dort, echte IP, echter Port, Alter in s]]} ->
    [(proto, IP dort, Port dort, „IP:Port“, Zeit)]; ValueError bei kaputten Daten."""
    rows = body.get("verbindungen", [])
    if not isinstance(rows, list) or len(rows) > MAX_ENTRIES:
        raise ValueError("verbindungen: Liste erwartet")
    out = []
    for r in rows:
        try:
            proto, nat, nport, ip, port, age = r
            nat, real = str(_ip(nat)), _ip(ip)
            ports = [nport, port]
            if not all(type(p) is int for p in ports) or proto not in ("tcp", "udp") or not all(0 < p < 65536 for p in ports) or not 0 <= float(age) <= 86400:
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError("verbindungen: [tcp|udp, IP, Port, echte IP, echter Port, Alter] erwartet") from None
        out.append((proto, nat, ports[0], f"[{real}]:{ports[1]}" if real.version == 6 else f"{real}:{ports[1]}", now - float(age)))
    return out


def split(origin: str) -> tuple[str, int | None]:
    """„203.0.113.7:4711“ -> (IP, Port); anonymisiert ohne Port."""
    try:
        return str(ipaddress.ip_address(origin)), None
    except ValueError:
        ip, _, port = origin.rpartition(":")
        return ip.strip("[]"), int(port)


class Absender:
    """Nur im Hauptprozess (dort läuft die API); die Merkliste liegt in der Datei des Abfrageprotokolls – für alle Prozesse."""

    def __init__(self, querylog, settings, clock=time.time):
        self.querylog, self.settings, self.clock = querylog, settings, clock
        self.seen: dict[str, dict] = {}                    # Adresse -> {last, n, foreign}
        self.denied: dict | None = None                    # letzte Meldung mit falschem Schlüssel

    def options(self) -> dict:
        return self.settings.absender() if self.settings is not None else {"enabled": False, "key_hash": "", "created": 0}

    def check(self, key: str, client: str) -> str | None:
        """-> Grund der Ablehnung oder None."""
        o = self.options()
        if not o["key_hash"] or not hmac.compare_digest(key_hash(key).encode(), o["key_hash"].encode()):
            if self.denied is None or self.clock() - self.denied["ts"] > 3600:
                log.warning("Echter Absender: Meldung von %s mit falschem Schlüssel abgelehnt", client)
            self.denied = {"ip": client, "ts": self.clock()}
            return "Schlüssel falsch"
        return None

    async def report(self, client: str, body: dict) -> dict:
        rows = parse(body, self.clock())
        mine = [(proto, port, real, ts) for proto, nat, port, real, ts in rows if nat == client]
        s = self.seen.get(client)
        if s is None or self.clock() - s["last"] > ORIGIN_SILENT:
            log.info("Echter Absender: Meldungen von %s kommen an", client)
        s = self.seen.setdefault(client, {"last": 0.0, "n": 0, "foreign": 0})
        if self.denied is not None and self.denied["ip"] == client:
            self.denied = None
        await asyncio.to_thread(self.querylog.set_origins, client, mine, body.get("neu") is True)
        s["last"], s["n"], s["foreign"] = self.clock(), s["n"] + len(mine), s["foreign"] + len(rows) - len(mine)
        return {"angenommen": len(mine), "fremd": len(rows) - len(mine)}

    def status(self) -> dict:
        o, now = self.options(), self.clock()
        return {"enabled": o["enabled"], "has_key": bool(o["key_hash"]), "created": o["created"] or None,
                "available": self.querylog is not None and self.settings is not None,
                "senders": [{"ip": ip, "last": s["last"], "ok": now - s["last"] <= ORIGIN_SILENT, "n": s["n"], "foreign": s["foreign"]}
                            for ip, s in sorted(self.seen.items())],
                "denied": self.denied}
