"""Update unter Einstellungen (23./24.11.2026) – Kanäle stabil / beta aus dem Git-Repo, oder Archiv hochladen.

Quelle: GitLab-Repo (URL + Token nur lesen, Rolle Reporter). Rhiza liest zuerst nur `dist/channels.json` (wenige Byte,
beim Start und täglich), lädt beim Einspielen das Archiv des Kanals über die Datei-API
(`/api/v4/projects/<pfad>/repository/files/<datei>/raw?ref=<branch>`, Token im Kopf `PRIVATE-TOKEN`, nie in der URL)
und vergleicht sha256 und Größe mit channels.json. Gebaut werden die Archive von `contrib/pack.sh`.

Einspielen (nur OPNsense, Rhiza läuft dort als root): Archiv prüfen (nur Dateien/Ordner, keine Links, keine Pfade
nach draußen, install.sh + rhiza/VERSION da), nach `<Datenordner>/update/src` entpacken und `install.sh` als eigenen
Prozess starten (`daemon -f`, überlebt den Neustart von Rhiza), Ausgabe in /var/log/rhiza-update.log. Der neu
gestartete Rhiza findet `pending.json` und meldet „Update eingespielt: …“; endet install.sh, ohne dass die neue
Version läuft, meldet der alte „Update fehlgeschlagen: …“ (Log-Zeilen → Gotify-Ereignis „update“).
Die letzten 3 Archive bleiben liegen (wieder einspielen = zurück).

Hochladen nimmt neben den eigenen Archiven auch die Downloads von GitHub („Source code“ als zip oder tar.gz): dort steckt alles
in einem Ordner `Rhiza-<Version>/`. `unify()` macht daraus ein gewöhnliches Archiv, danach gilt für alle dieselbe Prüfung.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import io
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

from . import BUILD, __version__
from .httpsafe import urlopen
from .web import MAX_UPLOAD

log = logging.getLogger("rhiza.update")

CHANNELS = {"stable": "stabil", "beta": "beta"}
DEFAULTS = {"channel": "stable", "url": "", "branch": "main", "token": "", "notified": ""}
CHANNELS_FILE = "dist/channels.json"
MAX_ARCHIVE = 50 * 1024 * 1024
MAX_UNPACKED = 200 * 1024 * 1024
MAX_CHANNELS = 64 * 1024
KEEP = 3
LOG_FILE = "/var/log/rhiza-update.log"
CHECK_EVERY = 24 * 3600.0
_REQUIRED = ("install.sh", "rhiza/__init__.py", "rhiza/VERSION")


# ---------------------------------------------------------------------------------------------- Hilfen
def vkey(v: str) -> tuple:
    """„0.1.214“ -> (0, 1, 214); Endungen (-dev, -beta) zählen kleiner als ohne."""
    m = re.fullmatch(r"(\d+(?:\.\d+)*)(.*)", str(v or "").strip())
    if not m:
        return (-1,)
    return tuple(int(x) for x in m.group(1).split(".")) + ((0,) if m.group(2) else (1,))


def newer(a: str, b: str) -> bool:
    return vkey(a) > vkey(b)


def parse_repo(url: str) -> tuple[str, str]:
    """https://host[:port]/gruppe/projekt(.git) -> ("https://host[:port]", "gruppe/projekt")."""
    url = str(url or "").strip()
    u = urllib.parse.urlsplit(url if "://" in url else "https://" + url)   # ohne Schema = https
    if u.scheme not in ("https", "http") or not u.hostname:
        raise ValueError("Repo-Adresse: https://server/gruppe/projekt")
    if u.scheme == "http" and u.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Repo-Adresse: nur https (der Token ginge sonst im Klartext übers Netz)")
    if u.query or u.fragment or u.username or u.password:
        raise ValueError("Repo-Adresse ohne ?…, #… und ohne Zugangsdaten – der Token gehört ins Feld Token")
    path = re.sub(r"\.git$", "", u.path.strip("/"))
    path = re.sub(r"/-/.*$", "", path)                   # …/projekt/-/tree/main aus dem Browser
    if not re.fullmatch(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+", path):
        raise ValueError("Repo-Adresse: Pfad gruppe/projekt fehlt (z. B. https://git.example.org/gruppe/rhiza)")
    return f"{u.scheme}://{u.netloc}", path


def raw_url(base: str, project: str, path: str, branch: str) -> str:
    q = urllib.parse.quote
    return (f"{base}/api/v4/projects/{q(project, safe='')}/repository/files/{q(path, safe='')}/raw"
            f"?ref={q(branch or 'main', safe='')}")


def fetch(url: str, token: str, limit: int, timeout: float = 20.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"rhiza/{__version__}", "Accept": "*/*"})
    if token:
        req.add_header("PRIVATE-TOKEN", token)
    try:
        with urlopen(req, timeout=timeout) as r:     # Token bleibt bei Umleitungen hier
            data = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        why = {401: "Token ungültig oder abgelaufen", 403: "Token darf das Repo nicht lesen (read_repository, Rolle Reporter)",
               404: "nicht gefunden – Repo-Adresse, Branch, Token (ohne Zugriff meldet GitLab auch 404)"}.get(e.code, e.reason)
        raise ValueError(f"HTTP {e.code}: {why}") from None
    except (urllib.error.URLError, OSError) as e:
        raise ValueError(f"nicht erreichbar: {getattr(e, 'reason', e)}") from None
    if len(data) > limit:
        raise ValueError(f"zu groß (über {limit // 1024} KB)")
    return data


def check_channels(raw: bytes) -> dict:
    try:
        d = json.loads(raw)
    except ValueError:
        raise ValueError("channels.json ist kein JSON (falsche Datei? Anmeldeseite?)") from None
    out = {}
    for ch in CHANNELS:
        e = d.get(ch) if isinstance(d, dict) else None
        if not isinstance(e, dict):
            continue
        if not (isinstance(e.get("version"), str) and re.fullmatch(r"[0-9a-f]{64}", str(e.get("sha256")))
                and isinstance(e.get("size"), int) and re.fullmatch(r"dist/[A-Za-z0-9_.-]+\.tar\.gz", str(e.get("file")))):
            raise ValueError(f"channels.json: Eintrag {ch} unvollständig")
        out[ch] = {k: e.get(k) for k in ("version", "commit", "date", "sha256", "size", "file")}
    if not out:
        raise ValueError("channels.json: weder stable noch beta")
    return out


def _safe(name: str, plain: bool) -> None:
    if name.startswith(("/", "\\")) or ".." in name.split("/") or "\\" in name:
        raise ValueError(f"Archiv: unzulässiger Pfad {name!r}")
    if not plain:
        raise ValueError(f"Archiv: {name!r} ist weder Datei noch Ordner (Links sind nicht erlaubt)")


def _safe_members(tf: tarfile.TarFile) -> list[tarfile.TarInfo]:
    ms, size = [], 0
    for m in tf:
        _safe(m.name, m.isfile() or m.isdir())
        size += m.size
        if size > MAX_UNPACKED:
            raise ValueError("Archiv zu groß")
        ms.append(m)
    return ms


def _zip_files(raw: bytes):
    """(Name, Rechte, Inhalt) aller Dateien. Was macOS beim Packen dazulegt, zählt nicht."""
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = [i for i in z.infolist() if not i.filename.startswith("__MACOSX/") and not i.filename.endswith("/.DS_Store")]
        if sum(i.file_size for i in infos) > MAX_UNPACKED:
            raise ValueError("Archiv zu groß")
        for i in infos:
            mode = i.external_attr >> 16
            _safe(i.filename, i.is_dir() or stat.S_IFMT(mode) in (0, stat.S_IFREG))
            if i.flag_bits & 1:
                raise ValueError("Archiv ist mit einem Passwort geschützt")
        for i in infos:
            if not i.is_dir():
                yield i.filename, i.external_attr >> 16, z.read(i)


def _tar_files(raw: bytes):
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for m in _safe_members(tf):
            if m.isfile():
                yield m.name, m.mode, tf.extractfile(m).read()


def unify(raw: bytes) -> bytes:
    """Hochgeladenes (eigenes tar.gz, zip oder tar.gz von GitHub) -> tar.gz ohne den äußeren Ordner. Ein eigenes bleibt, wie es ist."""
    if len(raw) > MAX_ARCHIVE:
        raise ValueError("Archiv zu groß")
    try:
        files = list(_zip_files(raw) if raw[:2] == b"PK" else _tar_files(raw))
    except (tarfile.TarError, zipfile.BadZipFile, zlib.error, NotImplementedError, OSError, EOFError):
        raise ValueError("Archiv nicht lesbar (kein .tar.gz oder .zip?)") from None
    tops = {n.split("/", 1)[0] for n, _, _ in files}
    top = f"{tops.pop()}/" if len(tops) == 1 else ""
    if not any(n == top + "install.sh" for n, _, _ in files):
        top = ""                                                # kein Rhiza: die Prüfung danach sagt, was fehlt
    if not top and raw[:2] != b"PK":
        return raw
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz", compresslevel=6) as tf:
        for name, mode, data in files:
            ti = tarfile.TarInfo(name[len(top):])
            ti.size, ti.mode, ti.mtime = len(data), 0o755 if mode & 0o100 else 0o644, int(time.time())
            tf.addfile(ti, io.BytesIO(data))
    return out.getvalue()


def check_archive(raw: bytes) -> dict:
    """Archiv lesen und prüfen -> Inhalt von rhiza/VERSION. ValueError mit Grund."""
    if len(raw) > MAX_ARCHIVE:
        raise ValueError("Archiv zu groß")
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            ms = _safe_members(tf)
            names = {m.name.rstrip("/") for m in ms}
            miss = [n for n in _REQUIRED if n not in names]
            if miss:
                raise ValueError("Archiv: es fehlt " + ", ".join(miss) + (" – mit contrib/pack.sh gebaut?" if "rhiza/VERSION" in miss else ""))
            f = tf.extractfile("rhiza/VERSION")
            d = json.loads(f.read(4096)) if f else None
    except (tarfile.TarError, zlib.error, OSError, EOFError):
        raise ValueError("Archiv nicht lesbar (kein .tar.gz oder .zip?)") from None
    except json.JSONDecodeError:
        raise ValueError("Archiv: rhiza/VERSION nicht lesbar") from None
    if not isinstance(d, dict) or not isinstance(d.get("version"), str):
        raise ValueError("Archiv: rhiza/VERSION ohne Version")
    return {"version": d["version"], "commit": d.get("commit"), "date": d.get("date")}


def extract(raw: bytes, dest: str) -> None:
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        ms = _safe_members(tf)
        if hasattr(tarfile, "data_filter"):
            tf.extractall(dest, members=ms, filter="data")
        else:                                                   # pragma: no cover – Python < 3.11.4
            tf.extractall(dest, members=ms)


def platform() -> str:
    if os.path.exists("/usr/local/opnsense/version/core"):
        return "opnsense"
    if os.path.exists("/.dockerenv"):
        return "docker"
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            if re.search(r"^ID(_LIKE)?=.*\b(debian|ubuntu)\b", f.read(), re.M):
                return "debian"
    except OSError:
        pass
    return "other"


HINTS = {
    "debian": "Hier nur prüfen – einspielen: Archiv laden, entpacken, sudo sh install.sh",
    "docker": "Hier nur prüfen – einspielen: neues Archiv, sh install.sh (baut das Bild neu)",
    "other": "Hier nur prüfen – Einspielen gibt es nur auf der OPNsense",
}


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


# ---------------------------------------------------------------------------------------------- Updater
class Updater:
    def __init__(self, settings, workdir: str | None, *, plat: str | None = None, launcher=None, log_file: str = LOG_FILE,
                 clock=time.time):
        self.settings, self.workdir, self.clock = settings, workdir, clock
        self.plat = plat or platform()
        self.launcher = launcher or self._launch
        self.log_file = log_file
        self.last: dict = {"checked": None, "error": None, "channels": {}}
        self.result: dict | None = None             # letztes Einspielen {ok, version, from, text, at}
        self.busy = False
        self.root = os.geteuid() == 0

    # ------------------------------------------------------------------ Einstellungen
    def cfg(self) -> dict:
        return dict(DEFAULTS, **(self.settings.update_cfg() if self.settings is not None else {}))

    @property
    def can_install(self) -> bool:
        return self.plat == "opnsense" and self.workdir is not None and self.root

    def _path(self, *p) -> str:
        return os.path.join(self.workdir, *p)

    # ------------------------------------------------------------------ Prüfen
    def check_now(self) -> dict:
        """channels.json holen (blockiert – im Thread aufrufen)."""
        c = self.cfg()
        try:
            if not c["url"]:
                raise ValueError("Repo-Adresse fehlt")
            base, proj = parse_repo(c["url"])
            ch = check_channels(fetch(raw_url(base, proj, CHANNELS_FILE, c["branch"]), c["token"], MAX_CHANNELS))
            self.last = {"checked": self.clock(), "error": None, "channels": ch}
        except ValueError as e:
            self.last = {"checked": self.clock(), "error": str(e), "channels": self.last.get("channels") or {}}
        return self.last

    def available(self, channel: str | None = None) -> dict | None:
        e = (self.last.get("channels") or {}).get(channel or self.cfg()["channel"])
        return e if e and newer(e["version"], __version__) else None

    def _announce(self) -> None:
        """Gotify-Ereignis „update“ einmal je neuer Version (gemerkt in kv update.notified)."""
        c = self.cfg()
        a = self.available()
        if a and c.get("notified") != a["version"] and self.settings is not None:
            log.info("Update verfügbar: %s (%s, Kanal %s) – installiert %s", a["version"], a.get("commit") or "?",
                     CHANNELS[c["channel"]], __version__)
            self.settings.set_update_cfg(dict(self.settings.update_cfg(), notified=a["version"]))

    async def watch(self, first: float = 60.0) -> None:
        """Hauptprozess: Ergebnis eines Updates melden, dann beim Start (+1 min) und täglich prüfen."""
        await asyncio.to_thread(self.poll_pending)
        await asyncio.sleep(first)
        while True:
            if self.cfg()["url"]:
                await asyncio.to_thread(self.check_now)
                self._announce()
            for _ in range(int(CHECK_EVERY // 30)):
                await asyncio.to_thread(self.poll_pending)
                await asyncio.sleep(30)

    # ------------------------------------------------------------------ Einspielen
    def pending(self) -> dict | None:
        if self.workdir is None:
            return None
        try:
            with open(self._path("pending.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def _log_tail(self, n: int = 3) -> str:
        try:
            with open(self.log_file, "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 4096))
                lines = [re.sub(r"\x1b\[[0-9;]*m", "", x).strip() for x in f.read().decode("utf-8", "replace").splitlines()]
        except OSError:
            return ""
        return " · ".join([x for x in lines if x][-n:])

    def poll_pending(self) -> None:
        """Läuft die neue Version -> eingespielt; ist install.sh zu Ende und die alte läuft noch -> fehlgeschlagen."""
        p = self.pending()
        if not p:
            return
        same = p.get("by") == os.getpid()            # noch der Prozess, der das Einspielen gestartet hat (gleiche Version noch einmal)
        if not same and p.get("version") == __version__ and p.get("commit") in (None, BUILD.get("commit")):
            self.result = {"ok": True, "version": __version__, "from": p.get("from"), "at": self.clock(), "text": ""}
            log.info("Update eingespielt: %s (vorher %s)", __version__, p.get("from") or "?")
        elif not _alive(int(p.get("pid") or 0)) or self.clock() - float(p.get("started") or 0) > 1800:
            if not p.get("pid") and self.clock() - float(p.get("started") or 0) < 60:
                return                                   # gerade erst gestartet, PID-Datei noch nicht da
            why = self._log_tail() or "install.sh ohne Ausgabe beendet"
            self.result = {"ok": False, "version": p.get("version"), "from": __version__, "at": self.clock(), "text": why}
            log.warning("Update fehlgeschlagen: %s – läuft weiter %s (%s)", p.get("version"), __version__, why)
        else:
            return
        try:
            os.unlink(self._path("pending.json"))
        except OSError:
            pass

    def archives(self) -> list[dict]:
        if self.workdir is None:
            return []
        out = []
        try:
            names = os.listdir(self._path("archives"))
        except OSError:
            return []
        for n in names:
            m = re.fullmatch(r"rhiza-([0-9][0-9A-Za-z.+-]*)\.tar\.gz", n)
            if m:
                st = os.stat(self._path("archives", n))
                out.append({"file": n, "version": m.group(1), "size": st.st_size, "mtime": st.st_mtime})
        return sorted(out, key=lambda x: vkey(x["version"]), reverse=True)

    def _keep(self, raw: bytes, version: str) -> None:
        d = self._path("archives")
        os.makedirs(d, mode=0o700, exist_ok=True)
        with open(os.path.join(d, f"rhiza-{version}.tar.gz"), "wb") as f:
            f.write(raw)
        for x in self.archives()[KEEP:]:
            if x["version"] != version:
                os.unlink(os.path.join(d, x["file"]))

    def download(self, channel: str) -> tuple[bytes, dict]:
        c = self.cfg()
        e = (self.check_now().get("channels") or {}).get(channel)
        if self.last["error"]:
            raise ValueError(self.last["error"])
        if not e:
            raise ValueError(f"Kanal {CHANNELS.get(channel, channel)} gibt es im Repo nicht")
        base, proj = parse_repo(c["url"])
        raw = fetch(raw_url(base, proj, e["file"], c["branch"]), c["token"], MAX_ARCHIVE, timeout=60)
        if len(raw) != e["size"] or hashlib.sha256(raw).hexdigest() != e["sha256"]:
            raise ValueError("Archiv passt nicht zu channels.json (sha256/Größe) – nicht eingespielt")
        return raw, e

    def install(self, *, channel: str | None = None, raw: bytes | None = None, file: str | None = None,
                force: bool = False, source: str = "") -> dict:
        """Prüfen, entpacken, install.sh starten (blockiert – im Thread). ValueError mit Grund."""
        if not self.can_install:
            raise ValueError(HINTS.get(self.plat, HINTS["other"]) if self.plat != "opnsense"
                             else "Einspielen braucht root und einen Datenordner (settings_db)")
        if self.busy or (self.pending() and _alive(int(self.pending().get("pid") or 0))):
            raise ValueError("Ein Update läuft schon")
        self.busy = True
        expect = None
        try:
            if file is not None:
                if not re.fullmatch(r"rhiza-[0-9][0-9A-Za-z.+-]*\.tar\.gz", file):
                    raise ValueError("Archiv-Name ungültig")
                with open(self._path("archives", file), "rb") as f:
                    raw = f.read(MAX_ARCHIVE + 1)
                source = source or "gespeichertes Archiv"
            elif raw is None:
                channel = channel or self.cfg()["channel"]
                if channel not in CHANNELS:
                    raise ValueError("Kanal: stable oder beta")
                raw, expect = self.download(channel)
                source = source or f"Kanal {CHANNELS[channel]}"
            else:
                raw = unify(raw)
            build = check_archive(raw)
            if expect is not None and build["version"] != expect["version"]:
                raise ValueError("Version im Archiv passt nicht zu channels.json")
            if not force and not newer(build["version"], __version__):
                raise ValueError(f"{build['version']} ist nicht neuer als {__version__} – „trotzdem einspielen“ wählen")
            self._keep(raw, build["version"])
            src = self._path("src")
            extract(raw, src)
            pend = {"version": build["version"], "commit": build.get("commit"), "from": __version__, "source": source,
                    "started": self.clock(), "pid": None, "by": os.getpid()}
            with open(self.log_file, "w", encoding="utf-8") as f:
                f.write(f"Rhiza-Update {__version__} -> {build['version']} ({source}) {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            pidfile = self._path("install.pid")
            with contextlib.suppress(OSError):
                os.unlink(pidfile)
            self._write_pending(pend)
            self.launcher(src, pidfile, self.log_file)
            for _ in range(30):                          # daemon schreibt die PID gleich
                try:
                    with open(pidfile, encoding="ascii") as f:
                        pend["pid"] = int(f.read().strip() or 0) or None
                    break
                except (OSError, ValueError):
                    time.sleep(0.1)
            self._write_pending(pend)
            self.result = None
            log.warning("Update wird eingespielt: %s -> %s (%s)", __version__, build["version"], source)
            return pend
        finally:
            self.busy = False

    def _write_pending(self, p: dict) -> None:
        os.makedirs(self.workdir, mode=0o700, exist_ok=True)
        tmp = self._path("pending.json.neu")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(p, f)
        os.replace(tmp, self._path("pending.json"))

    @staticmethod
    def _launch(src: str, pidfile: str, log_file: str) -> None:
        """install.sh als eigenen Prozess (daemon -f: eigene Sitzung, überlebt den Neustart von Rhiza)."""
        env = {"PATH": "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin", "HOME": "/root", "LANG": "C.UTF-8"}
        subprocess.run(["/usr/sbin/daemon", "-f", "-p", pidfile, "-o", log_file, "/bin/sh", os.path.join(src, "install.sh")],
                       cwd=src, env=env, check=True, timeout=10, stdin=subprocess.DEVNULL)

    # ------------------------------------------------------------------ Ansicht
    def view(self) -> dict:
        c = self.cfg()
        p = self.pending()
        running = bool(p and (_alive(int(p.get("pid") or 0)) or not p.get("pid")))
        return {"installed": dict(BUILD), "platform": self.plat, "can_install": self.can_install, "max_upload": MAX_UPLOAD,
                "hint": None if self.can_install else HINTS.get(self.plat, "Einspielen braucht root und einen Datenordner"),
                "channel": c["channel"], "channels": CHANNELS, "url": c["url"], "branch": c["branch"],
                "token_set": bool(c["token"]), "checked": self.last["checked"], "error": self.last["error"],
                "remote": self.last.get("channels") or {}, "available": self.available(),
                "pending": p if running else None, "result": self.result, "archives": self.archives(),
                "log": self._log_tail(12) if (running or self.result) else ""}

    def status(self) -> dict:
        """Kurzform für /api/rhiza/status (auch das IP-Symcon-Modul)."""
        a = self.available()
        return {"channel": self.cfg()["channel"], "installed": __version__, "available": a["version"] if a else None}


def decode_upload(data: str) -> bytes:
    try:
        raw = base64.b64decode(data, validate=True)
    except ValueError:
        raise ValueError("Datei nicht lesbar (base64)") from None
    if len(raw) > MAX_UPLOAD:
        raise ValueError("Archiv zu groß")
    return raw
