"""Rhizas Zertifikat auch für die Weboberfläche der OPNsense (16.12.2026).

Anlass: Das gültige Zertifikat liegt schon im Datenordner (certsync.py, ACME oder eingefügt), die OPNsense-Oberfläche liest
ihres aber nur aus dem eigenen Speicher in der config.xml. An (Empfang, Vorgabe aus): Rhiza trägt es dort ein – immer in
denselben Eintrag –, wählt ihn für die Oberfläche aus und startet nur die Weboberfläche neu. Danach bei jeder Erneuerung.

  Vorher     Kette, Schlüssel passt, nicht abgelaufen; ein Name der OPNsense steht im Zertifikat; HTTPS ist an; Oberfläche antwortet
  Nachher    Verbindung zu 127.0.0.1: neues Zertifikat wird ausgeliefert und die Seite antwortet – sonst zurück auf das alte
  Notizzettel  <Datenordner>/webgui-undo.json (0600), solange eine Umstellung läuft: endet Rhiza mittendrin (Neustart,
             Stromausfall), prüft der nächste Start und stellt nötigenfalls zurück. Er verschwindet erst, wenn in der
             config.xml nachgelesen ist, was wirklich gespeichert wurde – eine Fehlermeldung beim Speichern beweist nichts
  Hände weg  wählt jemand in der OPNsense ein anderes Zertifikat, lässt Rhiza es so; ein abgelehntes wird nicht neu versucht
  Aus        das frühere Zertifikat kommt zurück, Rhizas Eintrag verschwindet (außer etwas anderes benutzt ihn)

Schreiben macht webgui_cert.php über OPNsenses Config-Klasse (Sperre, Verlauf, Sicherung). Nur Hauptprozess, nur OPNsense.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import fcntl
import hashlib
import json
import logging
import os
import ssl
import time
import xml.etree.ElementTree as ET

from . import tls
from .xmlstore import run_writer

log = logging.getLogger("rhiza.webguicert")

REF = "rhizawebgui01"                     # Kennung von Rhizas Eintrag im Zertifikatsspeicher
SCRIPT = "/usr/local/opnsense/scripts/OPNsense/Rhiza/webgui_cert.php"
CONFIGCTL = "/usr/local/sbin/configctl"
EVERY = 60.0                              # so oft nachsehen, ob es ein neues Zertifikat gibt
WAIT = 40.0                               # so lange darf die Oberfläche nach dem Neustart brauchen
SAVE = 60.0                               # so lange darf das Speichern in der OPNsense brauchen


class Problem(Exception):
    """Verständlicher Grund für die Oberfläche."""


def leaf_digest(pem: bytes) -> str | None:
    """SHA-256 des ersten Zertifikats (das der Server ausliefert)."""
    m = tls._CERT.search(pem or b"")
    try:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(m.group(0).decode("ascii"))).hexdigest() if m else None
    except (ValueError, binascii.Error):
        return None


def read_config(path: str) -> dict:
    """Was die Weboberfläche betrifft: {https, port, ref, names, certs: {Kennung: {crt, prv}}}. Blockiert – im Arbeits-Thread."""
    with open(path, "rb") as fh:          # OPNsense schreibt an Ort und Stelle unter LOCK_EX
        for n in range(50):
            try:
                fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)
                break
            except OSError:
                if n == 49:
                    raise Problem("config.xml ist gesperrt") from None
                time.sleep(0.1)
        try:
            data = fh.read()
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        raise Problem(f"config.xml nicht lesbar: {e}") from None
    text = lambda p: (root.findtext(p) or "").strip()        # noqa: E731
    names = [f"{text('system/hostname')}.{text('system/domain')}"] + text("system/webgui/althostnames").split()
    certs = {}
    for c in root.findall("cert"):
        try:
            certs[(c.findtext("refid") or "").strip()] = {k: base64.b64decode(c.findtext(k) or "") for k in ("crt", "prv")}
        except (ValueError, binascii.Error):
            pass
    port = text("system/webgui/port")
    https = text("system/webgui/protocol") == "https"
    return {"https": https, "port": int(port) if port.isdigit() else 443, "ref": text("system/webgui/ssl-certref"),
            "names": [n.lower().strip(".") for n in names if n.strip(".")], "certs": certs}


class WebguiCert:
    def __init__(self, srv, config_xml: str | None = None, script: str = SCRIPT, clock=time.time):
        self.srv, self.script, self.clock = srv, script, clock
        self.config_xml = config_xml or getattr(srv.cfg, "unbound_config_xml", "") or ""
        self.wait, self.pause = WAIT, 1.0
        self.status: dict = {"ok": None, "error": None, "not_after": None, "changed_at": None, "last_check": None}
        self._lock = asyncio.Lock()
        self._wake = asyncio.Event()
        self._failing = False
        self._read = None
        self._done = None                 # (Zertifikat, config.xml) beim letzten erfolgreichen Durchgang – unverändert = nichts tun

    # ------------------------------------------------------------- Einstellungen, Dateien
    def available(self) -> bool:
        return self.srv.settings is not None and bool(self.config_xml) and os.path.isfile(self.config_xml) and os.path.isfile(self.script)

    def options(self) -> dict:
        return self.srv.settings.webgui_cert()

    def _conf(self) -> dict:
        """config.xml, neu gelesen nur bei Änderung (die Karte fragt alle paar Sekunden)."""
        s = os.stat(self.config_xml)
        sig = (s.st_mtime_ns, s.st_size)
        if self._read is None or self._read[0] != sig:
            self._read = (sig, read_config(self.config_xml))
        return self._read[1]

    def _save(self, **kw) -> None:
        self.srv.settings.set_webgui_cert(dict(self.options(), **kw))

    def _data_dir(self) -> str:
        return os.path.dirname(os.path.abspath(self.srv.cfg.settings_db))

    @property
    def undo_file(self) -> str:
        return os.path.join(self._data_dir(), "webgui-undo.json")

    def _note(self, d: dict | None) -> None:
        if d is None:
            try:
                os.unlink(self.undo_file)
            except FileNotFoundError:
                pass
            return
        tmp = self.undo_file + ".neu"
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
            json.dump(d, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.undo_file)

    def _pending(self) -> dict | None:
        try:
            with open(self.undo_file, encoding="utf-8") as fh:
                d = json.load(fh)
            d.setdefault("until", 0)                          # Notizzettel von 0.1.417–0.1.426 kennt diese beiden Felder nicht
            d.setdefault("now", self.options()["previous"] if d["remove"] else REF)
            return d
        except FileNotFoundError:
            return None
        except (OSError, ValueError, KeyError, AttributeError):
            log.warning("OPNsense-Oberfläche: %s nicht lesbar – übergangen", self.undo_file)
            self._note(None)
            return None

    def _material(self) -> tuple[bytes, bytes, dict]:
        t, d = self.srv.settings.tls(), self._data_dir()
        if not (t.get("cert_path") and t.get("key_path")):
            raise Problem("Noch kein Zertifikat unter Empfang eingetragen")
        try:
            cert, key = tls.read_allowed(t["cert_path"], d), tls.read_allowed(t["key_path"], d)
        except ValueError as e:
            raise Problem(str(e)) from None
        info = tls.inspect(cert, key)
        if info["errors"]:
            raise Problem("; ".join(info["errors"]))
        return cert, key, info["cert"]

    @staticmethod
    def usable_names(conf: dict, cert: dict) -> list[str]:
        return [n for n in conf["names"] if any(tls._matches(n, h) for h in cert["hostnames"])]

    # ------------------------------------------------------------- nach draußen: Skript, Neustart, Nachsehen
    async def _exec(self, args: list[str], data: bytes = b"", until: bool = False) -> bytes:
        try:
            return await asyncio.to_thread(run_writer, args, data, SAVE, until)
        except OSError as e:
            raise Problem(f"OPNsense: {e}") from None

    async def _write(self, entry: dict | None, use: str | None, remove: bool = False) -> None:
        body = {"ref": REF, "entry": entry, "use": use, "remove": remove}
        await self._exec(["/usr/local/bin/php", self.script], json.dumps(body).encode(), until=True)

    async def _restart(self) -> None:
        """Über configd: die Weboberfläche läuft danach unabhängig von Rhiza."""
        await self._exec([CONFIGCTL, "webgui", "restart"])

    async def _served(self, port: int, page: bool = False) -> str | None:
        """Welches Zertifikat liefert die Oberfläche gerade aus? (page: und antwortet sie auch) -> SHA-256 | None"""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)         # nur nachsehen, wer antwortet – verglichen wird der Fingerabdruck
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        w = None
        try:
            async with asyncio.timeout(5):
                r, w = await asyncio.open_connection("127.0.0.1", port, ssl=ctx)
                der = w.get_extra_info("ssl_object").getpeercert(binary_form=True)
                if page:
                    w.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    line = (await r.readline()).split()
                    if len(line) < 2 or not line[0].startswith(b"HTTP/") or not line[1].isdigit() or int(line[1]) >= 500:
                        return None
                return hashlib.sha256(der).hexdigest()
        except (OSError, ValueError, asyncio.TimeoutError):   # ssl.SSLError ist ein OSError
            return None
        finally:
            if w is not None:
                w.close()

    async def _comes_up(self, port: int, want: str) -> bool:
        end = time.monotonic() + self.wait
        while True:
            if await self._served(port, page=True) == want:
                return True
            if time.monotonic() >= end:
                return False
            await asyncio.sleep(self.pause)

    # ------------------------------------------------------------- Umstellen und Zurückstellen
    async def _switch(self, conf: dict, before: str, want: str, entry: dict | None, use: str, after: dict) -> bool:
        """Eintragen, neu starten, nachsehen. -> False = ging nicht, altes Zertifikat läuft wieder."""
        old = conf["certs"].get(REF)
        undo = {"use": conf["ref"], "entry": {k: v.decode("latin-1") for k, v in old.items()} if old and entry else None,
                "new": old is None, "now": use, "before": before, "want": want, "port": conf["port"], "after": after,
                "remove": entry is None, "until": self.clock() + SAVE}
        await asyncio.to_thread(self._note, undo)
        try:
            await self._write(entry, use)
        except Problem as e:                                  # trotzdem gespeichert? Nicht lesbar -> Notizzettel bleibt
            if await self._stored(undo) != "new":
                await asyncio.to_thread(self._note, None)
                raise
            log.warning("OPNsense-Oberfläche: Speichern meldet einen Fehler, gespeichert ist es aber: %s", e)
        undo["until"] = 0                                     # das Skript ist fertig, darauf muss niemand mehr warten
        await asyncio.to_thread(self._note, undo)
        await self._restart_soft()
        return await self._finish(undo)

    async def _restart_soft(self) -> None:
        try:
            await self._restart()
        except Problem as e:                                  # ob sie läuft, zeigt gleich das Nachsehen
            log.warning("OPNsense-Oberfläche: Neustart gemeldet mit Fehler: %s", e)

    async def _stored(self, undo: dict) -> str:
        """Was steht jetzt in der config.xml? new = umgestellt, old = wie vorher, other = jemand anderes hat etwas gewählt."""
        conf = await asyncio.to_thread(read_config, self.config_xml)
        mine = conf["certs"].get(REF)
        if conf["ref"] == undo["now"] and (undo["remove"] or (mine and leaf_digest(mine["crt"]) == undo["want"])):
            return "new"
        same = undo["remove"] or (undo["new"] and mine is None) or (
            mine is not None and undo["entry"] is not None and mine["crt"] == undo["entry"]["crt"].encode("latin-1"))
        return "old" if conf["ref"] == undo["use"] and same else "other"

    async def _resume(self, undo: dict) -> None:
        """Rest einer Umstellung von vorher (Rhiza endete mittendrin oder das Speichern blieb unklar) zu Ende bringen."""
        left = undo["until"] + 2 - self.clock()
        if 0 < left < SAVE + 5:                               # so lange könnte das Skript von damals noch speichern
            await asyncio.sleep(left)
        state = await self._stored(undo)
        if state == "new":
            if await self._served(undo["port"]) != undo["want"]:
                await self._restart_soft()
            await self._finish(undo)                          # ging es schief, gleich noch ein Versuch
            return
        if state == "old" and await self._served(undo["port"], page=True) != undo["before"]:
            await self._restart_soft()                        # schon zurückgestellt, aber noch nicht neu gestartet
            if not await self._comes_up(undo["port"], undo["before"]):
                self._down()
        await asyncio.to_thread(self._note, None)

    @staticmethod
    def _down():
        raise Problem("Die OPNsense-Oberfläche antwortet auch mit dem alten Zertifikat nicht – bitte auf der Konsole „configctl webgui "
                      "restart“ eingeben")

    async def _finish(self, undo: dict) -> bool:
        """Läuft die Oberfläche mit dem neuen Zertifikat? Sonst zurück."""
        if await self._comes_up(undo["port"], undo["want"]):
            self._save(**undo["after"])
            if undo["remove"]:
                await self._write(None, None, remove=True)
            await asyncio.to_thread(self._note, None)
            return True
        log.warning("OPNsense-Oberfläche antwortet mit dem neuen Zertifikat nicht – stelle das alte wieder ein")
        try:
            await self._write(undo["entry"], undo["use"], remove=undo["new"])
        except Problem as e:
            if await self._stored(undo) != "old":             # Notizzettel bleibt, der nächste Durchgang versucht es wieder
                raise Problem(f"Das alte Zertifikat ließ sich noch nicht wieder einstellen, neuer Versuch folgt: {e}") from None
        await self._restart_soft()
        if not await self._comes_up(undo["port"], undo["before"]):
            self._save(failed=undo["want"])
            self._down()                                      # Notizzettel bleibt: nachsehen, bis sie wieder da ist
        await asyncio.to_thread(self._note, None)
        return False

    # ------------------------------------------------------------- ein Durchgang
    async def run(self) -> dict:
        async with self._lock:
            if not self.available():
                return self.status
            try:
                undo = await asyncio.to_thread(self._pending)
                if undo is not None:
                    await self._resume(undo)
                o = self.options()
                await (self._on(o) if o["enabled"] else self._off(o))
            except Problem as e:
                self._fail(str(e))
            except Exception as e:                            # noqa: BLE001
                log.exception("OPNsense-Oberfläche: Fehler")
                self._fail(f"{type(e).__name__}: {e}")
            finally:
                self.status["last_check"] = self.clock()
            return self.status

    async def _look(self) -> tuple[dict, str]:
        """config.xml lesen und sicherstellen, dass die Oberfläche jetzt antwortet – sonst nichts anfassen."""
        conf = await asyncio.to_thread(self._conf)
        if not conf["https"]:
            raise Problem("Die OPNsense-Oberfläche läuft ohne HTTPS (System → Einstellungen → Verwaltung)")
        for n in range(5):                                    # startet vielleicht gerade selbst neu
            before = await self._served(conf["port"], page=True)
            if before is not None:
                return conf, before
            await asyncio.sleep(self.pause * 3)
        raise Problem("Die OPNsense-Oberfläche antwortet gerade nicht – nichts geändert")

    def _stamp(self, cert: bytes, key: bytes):
        s = os.stat(self.config_xml)
        return hashlib.sha256(cert + b"\0" + key).digest(), s.st_mtime_ns, s.st_size

    async def _on(self, o: dict) -> None:
        cert, key, info = await asyncio.to_thread(self._material)
        want, stamp = leaf_digest(cert), self._stamp(cert, key)
        self.status["not_after"] = info["not_after"]
        if stamp == self._done:
            return
        if o.get("failed") == want:
            raise Problem("Die Oberfläche lief mit diesem Zertifikat nicht, das alte ist wieder eingestellt. Neuer Versuch beim nächsten "
                          "Zertifikat oder nach Aus- und Einschalten")
        conf, before = await self._look()
        if not self.usable_names(conf, info):
            raise Problem(f"Im Zertifikat steht kein Name dieser OPNsense ({', '.join(conf['names'])}) – den Namen unter System → "
                          "Einstellungen → Verwaltung bei „Alternative Hostnamen“ eintragen")
        ours = conf["ref"] == REF
        if o["applied"] and not ours:
            raise Problem("In der OPNsense ist inzwischen ein anderes Zertifikat ausgewählt – Rhiza lässt es so. Zum Übernehmen "
                          "hier aus- und wieder einschalten")
        if conf["ref"] not in conf["certs"]:
            raise Problem("In der OPNsense ist kein gültiges Zertifikat ausgewählt (System → Einstellungen → Verwaltung) – ohne das gäbe es "
                          "keinen Weg zurück")
        have = conf["certs"].get(REF)
        if not (ours and before == want and have == {"crt": cert, "prv": key}):
            after = {"applied": True, "failed": None}
            if not ours:
                after["previous"] = conf["ref"]
            if not await self._switch(conf, before, want, {"crt": cert.decode("latin-1"), "prv": key.decode("latin-1")}, REF, after):
                self._save(failed=want)
                raise Problem("Die Oberfläche lief mit dem neuen Zertifikat nicht – das alte ist wieder eingestellt")
            self.status["changed_at"] = self.clock()
            log.info("Neues Zertifikat für die OPNsense-Oberfläche übernommen: %s, gültig bis %s", info["subject"], info["not_after"][:10])
        elif not o["applied"]:
            self._save(applied=True)
        self._done = self._stamp(cert, key)
        self._good()

    async def _off(self, o: dict) -> None:
        self._done = None
        if not o["applied"]:
            self.status.update(ok=None, error=None, not_after=None)
            self._failing = False
            return
        conf, before = await self._look()
        if conf["ref"] == REF:                                # sonst hat jemand selbst umgestellt: nur noch aufräumen
            old = conf["certs"].get(o["previous"] or "")
            want = leaf_digest(old["crt"]) if old else None
            if want is None:
                raise Problem("Das frühere Zertifikat gibt es nicht mehr – bitte in der OPNsense unter System → Einstellungen → "
                              "Verwaltung eines auswählen")
            after = {"applied": False, "previous": "", "failed": None}
            if not await self._switch(conf, before, want, None, o["previous"], after):
                raise Problem("Die Oberfläche lief mit dem früheren Zertifikat nicht – Rhizas Zertifikat bleibt eingestellt")
            log.info("OPNsense-Oberfläche: früheres Zertifikat wieder eingestellt")
        else:
            self._save(applied=False, previous="", failed=None)
            await self._write(None, None, remove=True)
        self.status.update(ok=None, error=None, not_after=None, changed_at=self.clock())
        self._failing = False

    def _good(self) -> None:
        if self._failing:
            log.info("OPNsense-Oberfläche: Zertifikat wieder in Ordnung")
        self._failing = False
        self.status.update(ok=True, error=None)

    def _fail(self, msg: str) -> None:
        if not self._failing:                                 # nur beim Wechsel ins Log (→ Gotify)
            log.warning("Zertifikat für die OPNsense-Oberfläche: %s", msg)
        self._failing = True
        self.status.update(ok=False, error=msg)

    # ------------------------------------------------------------- Oberfläche, Takt
    async def view(self) -> dict:
        if not self.available():
            return {"available": False}
        out = {"available": True, "enabled": self.options()["enabled"], "running": self._lock.locked() or self._wake.is_set(),
               "urls": [], "status": dict(self.status)}
        try:
            conf = await asyncio.to_thread(self._conf)
            _, _, info = await asyncio.to_thread(self._material)
            port = "" if conf["port"] == 443 else f":{conf['port']}"
            out["urls"] = [f"https://{n}{port}" for n in self.usable_names(conf, info)]
        except (Problem, OSError) as e:
            out["hint"] = str(e)
        return out

    def enable(self, on: bool) -> None:
        self._save(enabled=on, failed=None, **({"applied": False} if on else {}))
        self._done = None
        self.kick()

    def kick(self) -> None:
        self._wake.set()

    async def watch(self) -> None:
        if not self.available():
            return
        await asyncio.sleep(0 if os.path.exists(self.undo_file) else 5)
        while True:
            self._wake.clear()
            await self.run()
            try:
                await asyncio.wait_for(self._wake.wait(), EVERY)
                await asyncio.sleep(1)                        # Antwort an den Browser läuft evtl. durch diese Oberfläche
            except asyncio.TimeoutError:
                pass
