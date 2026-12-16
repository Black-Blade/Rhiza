"""Unbound-Overrides der OPNsense übernehmen (/var/unbound/host_entries.conf).

Für den Umstieg: Die Host-Overrides bleiben in der OPNsense-Oberfläche (Dienste → Unbound
→ Overrides) gepflegt, Rhiza liest die Datei, die OPNsense daraus erzeugt, und lädt sie
bei Änderung neu. Gelesen werden

  local-data:     "name [ttl] [IN] TYP RDATA"   -> lokaler Eintrag (TTL-Vorgabe 3600 wie Unbound)
  local-data-ptr: "IP NAME"                      -> PTR

local-zone-Zeilen werden übersprungen: OPNsense schreibt nur "transparent", und genau so
verhalten sich Rhizas lokale Einträge ohnehin (Name bekannt, Typ nicht -> NODATA; alles
andere normal auflösen). Einträge aus Rhizas eigener Konfiguration ([[local]]) haben
Vorrang vor importierten mit gleichem Namen – z. B. LANCache mit Ausnahme für den Cache.

Ist Unbound aus, schreibt OPNsense die Datei nicht mehr neu (25.11.2026: gelöschte Overrides kamen bei Rhiza nie
an). `OpnsenseHostSync` (nur Hauptprozess) achtet deshalb auf den Unbound-Teil der config.xml und lässt bei Änderung
OPNsenses eigene Funktion `unbound_add_host_entries()` laufen (Plugin-Skript unbound_hosts.php) – Inhalt genau wie für
Unbound. Alle Prozesse lesen die neue Datei dann wie bisher.
"""

from __future__ import annotations

import fcntl
import hashlib
import logging
import os
import re
import subprocess
import time

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.reversename

log = logging.getLogger("rhiza.unbound")

RECHECK = 5.0
DEFAULT_TTL = 3600


def _absolute(name: str) -> str:
    return name if name.endswith(".") else name + "."


def parse_host_entries(text: str) -> tuple[list[dict], list[str]]:
    """Liefert Einträge im Format von [[local]] und Warnungen zu unlesbaren Zeilen."""
    entries: list[dict] = []
    warnings: list[str] = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, _, val = line.partition(":")
        key, val = key.strip(), val.strip()
        if key not in ("local-data", "local-data-ptr"):
            continue
        if len(val) < 2 or not (val.startswith('"') and val.endswith('"')):
            warnings.append(f"Zeile {no}: ohne Anführungszeichen – {line}")
            continue
        val = val[1:-1].strip()
        try:
            if key == "local-data-ptr":
                ip, target = val.split()[:2]
                entry = {"name": dns.reversename.from_address(ip).to_text(), "type": "PTR",
                         "value": _absolute(target), "ttl": DEFAULT_TTL}
            else:
                tok = val.split()
                name, i, ttl = tok[0], 1, DEFAULT_TTL
                if tok[i].isdigit():
                    ttl, i = int(tok[i]), i + 1
                if tok[i].upper() == "IN":
                    i += 1
                rdtype = tok[i].upper()
                value = " ".join(tok[i + 1:])
                entry = {"name": _absolute(name), "type": rdtype, "value": value, "ttl": ttl}
            # prüfen, ob RDATA lesbar ist – sonst lieber warnen als beim Antworten scheitern
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(entry["type"]),
                                entry["value"], origin=dns.name.root, relativize=False)
            dns.name.from_text(entry["name"])
        except (IndexError, ValueError, dns.exception.DNSException) as e:
            warnings.append(f"Zeile {no}: {type(e).__name__} – {line}")
            continue
        entries.append(entry)
    return entries, warnings


class HostEntries:
    """host_entries.conf mit Neuladen bei Änderung (höchstens alle RECHECK s geprüft)."""

    def __init__(self, path: str, clock=time.time):
        self.path, self.clock = path, clock
        self._entries: list[dict] = []
        self._sig = None
        self._checked = 0.0
        self.refresh(force=True)

    def entries(self) -> list[dict]:
        return list(self._entries)

    def _signature(self):
        try:
            st = os.stat(self.path)
            return st.st_mtime_ns, st.st_size
        except OSError:
            return None

    def changed(self) -> bool:
        """Billige Prüfung (nur stat, höchstens alle RECHECK s) – für den Anfragepfad.
        Gelesen wird erst mit refresh(), das der Listener im Hintergrund aufruft."""
        now = self.clock()
        if now - self._checked < RECHECK:
            return False
        self._checked = now
        return self._signature() != self._sig

    def refresh(self, force: bool = False) -> bool:
        """True, wenn neu gelesen wurde und sich die Einträge geändert haben können."""
        now = self.clock()
        if not force and now - self._checked < RECHECK:
            return False
        self._checked = now
        sig = self._signature()
        if not force and sig == self._sig:
            return False
        self._sig = sig
        if sig is None:
            log.warning("Unbound-Overrides %s fehlen", self.path)
            self._entries = []
            return True
        try:
            with open(self.path, encoding="utf-8", errors="replace") as fh:
                entries, warnings = parse_host_entries(fh.read())
        except OSError as e:
            log.warning("Unbound-Overrides %s nicht lesbar: %s", self.path, e)
            return False
        for w in warnings:
            log.warning("%s: %s", self.path, w)
        self._entries = entries
        log.info("Unbound-Overrides: %d Einträge aus %s", len(entries), self.path)
        return True


GENERATOR = "/usr/local/opnsense/scripts/OPNsense/Rhiza/unbound_hosts.php"
# Was in host_entries.conf einfließt: Unbound-Einstellungen/Overrides/Aliase, Name + Domain der Firewall, DHCP
# (Domains, feste Zuordnungen), Schnittstellen. Ändert sich nur anderes (Firewall-Regeln …), läuft nichts.
_PARTS = [re.compile(rb"<unboundplus\b.*?</unboundplus>", re.S), re.compile(rb"<system>.*?<hostname>.*?</hostname>", re.S),
          re.compile(rb"<system>.*?<domain>.*?</domain>", re.S), re.compile(rb"<interfaces>.*?</interfaces>", re.S),
          re.compile(rb"<dhcpd>.*?</dhcpd>", re.S), re.compile(rb"<Kea\b.*?</Kea>", re.S)]


def unbound_key(xml: bytes) -> str | None:
    """Fingerabdruck der Teile, aus denen OPNsense host_entries.conf baut; None = kein Unbound-Teil."""
    if b"<unboundplus" not in xml:
        return None
    h = hashlib.sha256()
    for rx in _PARTS:
        m = rx.search(xml)
        h.update(m.group(0) if m else b"-")
    return h.hexdigest()


class OpnsenseHostSync:
    """config.xml beobachten (stat, höchstens alle RECHECK s) und host_entries.conf bei Änderung neu schreiben lassen."""

    def __init__(self, config_xml: str, generator: str = GENERATOR, run=None, clock=time.time):
        self.config_xml, self.generator, self.clock = config_xml, generator, clock
        self._run = run or self._php
        self._sig = None
        self._key = None               # None = noch nie geschrieben -> erster Lauf bringt die Datei auf Stand
        self._checked = 0.0
        self.runs = 0

    @staticmethod
    def usable(config_xml: str, generator: str = GENERATOR) -> bool:
        return bool(config_xml) and os.path.isfile(config_xml) and os.path.isfile(generator)

    def _php(self) -> None:
        r = subprocess.run(["/usr/local/bin/php", self.generator], capture_output=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout).decode(errors="replace").strip()[-300:] or f"Exit {r.returncode}")

    def _read(self) -> bytes | None:
        """OPNsense schreibt an Ort und Stelle unter flock(LOCK_EX) -> mit LOCK_SH lesen; gesperrt = später nochmal."""
        try:
            with open(self.config_xml, "rb") as fh:
                try:
                    fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except OSError:
                    return None
                try:
                    return fh.read()
                finally:
                    fcntl.flock(fh, fcntl.LOCK_UN)
        except OSError:
            return None

    def check(self) -> bool:
        """-> True, wenn host_entries.conf neu geschrieben wurde. Blockiert (Datei + PHP) – im Arbeits-Thread aufrufen."""
        now = self.clock()
        if now - self._checked < RECHECK:
            return False
        self._checked = now
        try:
            st = os.stat(self.config_xml)
        except OSError:
            return False
        sig = (st.st_mtime_ns, st.st_size)
        if sig == self._sig:
            return False
        xml = self._read()
        if xml is None:
            return False                # gesperrt/fehlt: _sig nicht merken -> nächster Durchlauf versucht es wieder
        self._sig = sig
        key = unbound_key(xml)
        if key is None or key == self._key:
            return False
        try:
            self._run()
        except Exception as e:          # alter Stand bleibt, nächste Änderung versucht es neu
            log.warning("Unbound-Overrides aus der config.xml: Schreiben fehlgeschlagen – %s", e)
            self._sig = None
            return False
        first, self._key = self._key is None, key
        self.runs += 1
        log.info("Unbound-Overrides aus der config.xml %s", "übernommen (Start)" if first else "geändert – neu geschrieben")
        return True
