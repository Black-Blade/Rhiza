"""Zertifikat von einer SMB-Freigabe holen (06.11.2026).

Alle `interval` Minuten (Standard 15): beide Dateien per SMB 3.1.1 (verschlüsselt, smb.py) lesen. Weicht der Inhalt von
der Kopie im Datenordner ab, wird erst geprüft (Kette, Schlüssel passt, nicht abgelaufen, Servername) und nur dann
übernommen: Datenordner/tls/fullchain.pem + privkey.pem (0600), Pfade in kv `tls`, DoT/DoH/DoQ laden neu – ohne Neustart.
Fehler lassen das laufende Zertifikat stehen. Log nur bei Wechseln (Fehler/wieder gut, neues Zertifikat) → Gotify.
Läuft nur im Hauptprozess, SMB im Arbeits-Thread.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import time

log = logging.getLogger("rhiza.certsync")

_HOST = re.compile(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|\d{1,3}(\.\d{1,3}){3}")
_SHARE = re.compile(r"[^\\/:*?\"<>|\x00-\x1f]{1,80}")
_FILE = re.compile(r"[^:*?\"<>|\x00-\x1f]{1,240}")


def check(d: dict) -> dict:
    """Formular prüfen -> bereinigte Einstellungen; ValueError mit deutschem Text."""
    out = {}
    host = str(d.get("host") or "").strip().lower().rstrip(".")
    if host.startswith("\\\\") or host.startswith("smb://"):    # \\server\freigabe bzw. smb://server/freigabe eingefügt
        rest = host[2:] if host.startswith("\\\\") else host[6:]
        parts = re.split(r"[\\/]", rest, maxsplit=1)
        host = parts[0]
        if len(parts) > 1 and parts[1] and not d.get("share"):
            d = dict(d, share=parts[1].strip("\\/"))
    if d.get("enabled") and not host:
        raise ValueError("Server fehlt (Name oder IP-Adresse des NAS)")
    if host and not _HOST.fullmatch(host):
        raise ValueError(f"Server „{host}“ ist kein Name und keine IPv4-Adresse")
    out["host"] = host
    port = d.get("port", 445)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("Port 1 bis 65535")
    out["port"] = port
    share = str(d.get("share") or "").strip().strip("\\/")
    if d.get("enabled") and not share:
        raise ValueError("Freigabe fehlt (z. B. letsencrypt)")
    if share and not _SHARE.fullmatch(share):
        raise ValueError("Freigabe: nur der Name, ohne / oder \\")
    out["share"] = share
    for k, label in (("cert_file", "Zertifikat-Datei"), ("key_file", "Schlüssel-Datei")):
        f = str(d.get(k) or "").strip().replace("\\", "/").strip("/")
        if not f or not _FILE.fullmatch(f) or ".." in f.split("/"):
            raise ValueError(f"{label}: Pfad in der Freigabe, z. B. fullchain.pem oder ordner/fullchain.pem")
        out[k] = f
    user = str(d.get("user") or "").strip()
    if d.get("enabled") and not user:
        raise ValueError("Benutzer fehlt (Gast-Zugang wird abgelehnt)")
    if len(user) > 104 or re.search(r"[\x00-\x1f\\/@\[\]:;|=,+*?<>\"]", user):
        raise ValueError("Benutzer: ungültige Zeichen")
    out["user"] = user
    domain = str(d.get("domain") or "").strip()
    if len(domain) > 64 or re.search(r"[\x00-\x1f\\/@:]", domain):
        raise ValueError("Domäne/Arbeitsgruppe: ungültige Zeichen")
    out["domain"] = domain
    interval = d.get("interval", 15)
    if not isinstance(interval, int) or isinstance(interval, bool) or not 1 <= interval <= 1440:
        raise ValueError("Prüfen alle: 1 bis 1440 Minuten")
    out["interval"] = interval
    out["enabled"] = bool(d.get("enabled"))
    return out


class CertSync:
    def __init__(self, srv):
        self.srv = srv
        self.status: dict = {"last_check": None, "ok": None, "error": None, "changed_at": None, "remote_mtime": None,
                             "cipher": None, "not_after": None, "ms": None}
        self._lock = asyncio.Lock()
        self._failing = False
        self._wake = asyncio.Event()

    def _data_dir(self) -> str | None:
        db = self.srv.cfg.settings_db
        return os.path.dirname(os.path.abspath(db)) if db else None

    def config(self) -> dict | None:
        st = self.srv.settings
        return st.cert_smb() if st is not None else None

    @staticmethod
    def _fetch(c: dict) -> dict:
        from . import smb
        return smb.fetch(c["host"], c["share"], [c["cert_file"], c["key_file"]], c["user"], c["password"],
                         c.get("domain", ""), c.get("port", 445))

    async def run(self, cfg: dict | None = None) -> dict:
        """Einmal holen und ggf. übernehmen (auch „Jetzt holen“). -> Status"""
        from . import tls
        c = cfg or self.config()
        if not c or not (c.get("host") and c.get("share") and c.get("user")):
            return dict(self.status, error="nicht eingerichtet")
        async with self._lock:
            t0 = time.perf_counter()
            self.status["last_check"] = time.time()
            try:
                got = await asyncio.to_thread(self._fetch, c)
            except Exception as e:                              # noqa: BLE001 – SmbError, OSError, Zeitüberschreitung
                return self._fail(f"{c['host']}/{c['share']}: {e}")
            self.status["ms"] = round((time.perf_counter() - t0) * 1000)
            (cert, cmt), (key, kmt) = got["files"][c["cert_file"]], got["files"][c["key_file"]]
            self.status.update(cipher=got["cipher"], remote_mtime=max(cmt, kmt))
            t = self.srv.settings.tls()
            info = await asyncio.to_thread(tls.inspect, cert, key, t.get("server_name") or "")
            if info["errors"]:
                return self._fail("Zertifikat auf der Freigabe nicht übernommen: " + "; ".join(info["errors"]))
            self.status["not_after"] = info["cert"]["not_after"]
            data = self._data_dir()
            cur_cert, cur_key = os.path.join(data, "tls", "fullchain.pem"), os.path.join(data, "tls", "privkey.pem")
            same = (t.get("cert_path") == cur_cert and t.get("key_path") == cur_key
                    and _digest(cur_cert) == hashlib.sha256(cert).digest() and _digest(cur_key) == hashlib.sha256(key).digest())
            if not same:
                tls.store_pem(data, "privkey.pem", key)
                tls.store_pem(data, "fullchain.pem", cert)
                self.srv.settings.set_tls_file("privkey.pem", key)     # auch in die config.xml (06.12.2026)
                self.srv.settings.set_tls_file("fullchain.pem", cert)
                t = self.srv.settings.tls()
                t.update(cert_path=cur_cert, key_path=cur_key)
                self.srv.settings.set_tls(t)
                self.status["changed_at"] = time.time()
                log.info("Neues Zertifikat von %s/%s übernommen: %s, gültig bis %s", c["host"], c["share"],
                         info["cert"]["subject"], info["cert"]["not_after"][:10])
                if getattr(self.srv, "listening", None) is not None:
                    await self.srv.apply_encrypted()
            if self._failing:
                log.info("Zertifikat-Freigabe %s/%s wieder erreichbar", c["host"], c["share"])
            self._failing = False
            self.status.update(ok=True, error=None)
            return dict(self.status)

    def _fail(self, msg: str) -> dict:
        if not self._failing:                                 # nur beim Wechsel ins Log (→ Gotify), nicht alle 15 min
            log.warning("Zertifikat holen fehlgeschlagen: %s – das bisherige bleibt", msg)
        self._failing = True
        self.status.update(ok=False, error=msg)
        return dict(self.status)

    def kick(self) -> None:
        """Einstellungen geändert: gleich prüfen."""
        self._wake.set()

    async def watch(self) -> None:
        while True:
            c = self.config() or {}
            if c.get("enabled"):
                try:
                    await self.run(c)
                except Exception:                               # noqa: BLE001
                    log.exception("Zertifikat holen: Fehler")
            wait = max(1, int(c.get("interval") or 15)) * 60
            self._wake.clear()
            try:
                await asyncio.wait_for(self._wake.wait(), wait)
            except asyncio.TimeoutError:
                pass


def _digest(path: str) -> bytes | None:
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).digest()
    except OSError:
        return None
