"""Update unter Einstellungen: Kanäle aus dem Repo (GitLab-Datei-API nachgebaut), Archiv prüfen, Einspielen, Ergebnis."""

import asyncio
import base64
import hashlib
import http.server
import io
import json
import logging
import os
import re
import subprocess
import sys
import tarfile
import threading
import urllib.parse
import zipfile

import pytest

from rhiza import __version__, update
from rhiza.settings import Settings
from rhiza.web import BIG, MAX_BODY, MAX_UPLOAD
from tests.test_api import PW, PW_HASH, api_setup

TOKEN = "glpat-AbCdEfGh123"


def make_archive(version="9.9.9", *, extra=None, version_file=True, link=False) -> bytes:
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w:gz") as tf:
        files = {"install.sh": b"#!/bin/sh\necho installiert\n", "rhiza/__init__.py": b""}
        if version_file:
            files["rhiza/VERSION"] = json.dumps({"version": version, "commit": "abc1234", "date": "2026-11-24"}).encode()
        files.update(extra or {})
        for n, data in files.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        if link:
            ti = tarfile.TarInfo("rhiza/boese")
            ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tf.addfile(ti)
    return bio.getvalue()


class FakeGitlab:
    """GET /api/v4/projects/<pfad>/repository/files/<datei>/raw?ref=<branch> mit PRIVATE-TOKEN."""

    def __init__(self, files: dict[str, bytes]):
        self.files, self.seen = files, []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                outer.seen.append((u.path, self.headers.get("PRIVATE-TOKEN")))
                pre = "/api/v4/projects/" + urllib.parse.quote("gruppe/rhiza", safe="") + "/repository/files/"
                name = urllib.parse.unquote(u.path[len(pre):-len("/raw")]) if u.path.startswith(pre) and u.path.endswith("/raw") else None
                if self.headers.get("PRIVATE-TOKEN") != TOKEN:
                    self.send_response(401)
                    self.end_headers()
                    return
                ref = urllib.parse.parse_qs(u.query).get("ref", [""])[0]
                data = outer.files.get(name) if ref == "main" else None
                self.send_response(200 if data is not None else 404)
                self.end_headers()
                self.wfile.write(data or b'{"message":"404 File Not Found"}')

            def log_message(self, *a):
                pass
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/gruppe/rhiza.git"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


def channels(**arch) -> bytes:
    out = {}
    for ch, (ver, raw) in arch.items():
        out[ch] = {"version": ver, "commit": "abc1234", "date": "2026-11-24", "sha256": hashlib.sha256(raw).hexdigest(),
                   "size": len(raw), "file": f"dist/rhiza-{ch}.tar.gz"}
    return json.dumps(out).encode()


def test_versionen_und_adresse():
    assert update.newer("0.1.214", "0.1.99") and update.newer("0.1.1", "0.1.1-dev") and not update.newer("0.1.5", "0.1.5")
    assert update.parse_repo("https://git.example.org/gruppe/sub/rhiza.git") == ("https://git.example.org", "gruppe/sub/rhiza")
    assert update.parse_repo("https://git.example.org/gruppe/rhiza/-/tree/main")[1] == "gruppe/rhiza"
    assert update.parse_repo("git.example.org/gruppe/rhiza") == ("https://git.example.org", "gruppe/rhiza")
    for bad in ("http://git.example.org/g/r", "https://git.example.org/rhiza", "https://u:p@git.example.org/g/r",
                "ftp://x/g/r", "", "https://git.example.org/g/r?private_token=x"):
        with pytest.raises(ValueError):
            update.parse_repo(bad)


def test_archiv_pruefen():
    assert update.check_archive(make_archive("0.1.300"))["version"] == "0.1.300"
    for raw, why in ((make_archive(version_file=False), "rhiza/VERSION"), (make_archive(link=True), "Links"),
                     (make_archive(extra={"../raus": b"x"}), "unzulässiger Pfad"), (b"kein tar", "nicht lesbar")):
        with pytest.raises(ValueError, match=why):
            update.check_archive(raw)


def make_zip(files: dict, link: str = "") -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for n, data in files.items():
            zi = zipfile.ZipInfo(n)
            zi.external_attr = (0o120777 if n == link else 0o100755 if n.endswith(".sh") else 0o100644) << 16
            z.writestr(zi, data, zipfile.ZIP_DEFLATED)
    return bio.getvalue()


def contents(raw: bytes) -> dict:
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        return {m.name: (m.mode & 0o777, tf.extractfile(m).read()) for m in tf if m.isfile()}


def test_download_von_github(tmp_path):
    """GitHub packt alles in einen Ordner „Rhiza-<Version>/“ – zip wie tar.gz müssen dasselbe ergeben wie ein eigenes Archiv."""
    ver = json.dumps({"version": "9.9.9", "commit": "abc1234", "date": "2026-12-16"}).encode()
    files = {"install.sh": b"#!/bin/sh\n", "rhiza/__init__.py": b"", "rhiza/VERSION": ver, "docs/a b.md": "ä".encode()}
    want = {n: (0o755 if n.endswith(".sh") else 0o644, d) for n, d in files.items()}
    own = make_archive()
    assert update.unify(own) is own                                                     # eigenes Archiv bleibt Byte für Byte
    for top in ("Rhiza-9.9.9/", "Rhiza-main/", ""):
        inner = {top + n: d for n, d in files.items()}
        mac = dict(inner, **{"__MACOSX/" + top + "._install.sh": b"x", top + "docs/.DS_Store": b"x"})   # in macOS neu gepackt
        for raw in (make_zip(inner), make_zip(mac)):
            got = update.unify(raw)
            assert contents(got) == want and update.check_archive(got)["version"] == "9.9.9"
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": "0" * 40}) as tf:
        d = tarfile.TarInfo("Rhiza-9.9.9")
        d.type, d.mode = tarfile.DIRTYPE, 0o775
        tf.addfile(d)
        for n, data in files.items():
            ti = tarfile.TarInfo("Rhiza-9.9.9/" + n)
            ti.size, ti.mode = len(data), 0o775 if n.endswith(".sh") else 0o664
            tf.addfile(ti, io.BytesIO(data))
    assert contents(update.unify(bio.getvalue())) == want
    # genauso streng wie bisher
    t = "Rhiza-9.9.9/"
    for raw, why in ((make_zip({t + "install.sh": b"", t + "../../raus": b""}), "unzulässiger Pfad"),
                     (make_zip({"/install.sh": b""}), "unzulässiger Pfad"),
                     (make_zip({t + "install.sh": b"", t + "rhiza/boese": b"/etc/passwd"}, link=t + "rhiza/boese"), "Links"),
                     (make_archive(link=True), "Links"), (b"PK kein zip", "nicht lesbar"), (b"quatsch", "nicht lesbar"),
                     (own[:-40], "nicht lesbar"), (make_zip(files)[:-30], "nicht lesbar"),
                     (make_zip({"gross": bytes(update.MAX_UNPACKED + 1)}), "zu groß")):
        with pytest.raises(ValueError, match=why):
            update.unify(raw)
    with pytest.raises(ValueError, match="es fehlt install.sh"):                        # zip von etwas anderem
        update.check_archive(update.unify(make_zip({"projekt/README.md": b"x"})))
    # ganzer Weg: entpackt liegt install.sh oben, aufgehoben wird das umgebaute Archiv (Zurück geht damit genauso)
    u = update.Updater(Settings(str(tmp_path / "s.db")), str(tmp_path / "upd"), plat="opnsense",
                       launcher=lambda src, pid, logf: open(pid, "w").write("0"), log_file=str(tmp_path / "u.log"))
    u.root = True
    assert u.install(raw=make_zip({t + n: d for n, d in files.items()}), source="hochgeladen")["version"] == "9.9.9"
    assert os.path.isfile(tmp_path / "upd" / "src" / "install.sh")
    with open(tmp_path / "upd" / "archives" / "rhiza-9.9.9.tar.gz", "rb") as f:
        assert contents(f.read()) == want


@pytest.mark.skipif(sys.platform != "darwin" and not sys.platform.startswith("freebsd"), reason="build.sh braucht BSD-sed")
def test_plugin_dateien_fuer_alle_lesbar(tmp_path):
    """Aus Rhiza gestartet kommt umask 027 mit – die OPNsense-Oberfläche läuft nicht überall als root und muss alles lesen können."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    (tmp_path / "plugins" / "Mk").mkdir(parents=True)
    (tmp_path / "plugins" / "Mk" / "plugins.mk").write_text("")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "make").write_text("#!/bin/sh\nmkdir -p work/pkg\n")
    (tmp_path / "bin" / "make").chmod(0o755)
    env = dict(os.environ, PLUGINS=str(tmp_path / "plugins"), PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    subprocess.run(["sh", "-c", 'umask 027; exec sh "$0" "$1"', os.path.join(root, "contrib/os-rhiza/build.sh"), root], env=env, check=True,
                   capture_output=True)
    n = 0
    for d, _, files in os.walk(tmp_path / "plugins" / "dns"):
        assert os.stat(d).st_mode & 0o005 == 0o005, d
        for f in files:
            n += 1
            assert os.stat(os.path.join(d, f)).st_mode & 0o004, f
    assert n > 80
    with open(os.path.join(root, "install.sh"), encoding="utf-8") as f:
        assert re.search(r"^set -eu\numask 022\b", f.read(), re.M)


def test_pruefen_und_einspielen(tmp_path, caplog):
    beta, stable = make_archive("9.9.9"), make_archive("9.9.8")
    gl = FakeGitlab({"dist/channels.json": channels(beta=("9.9.9", beta), stable=("9.9.8", stable)),
                     "dist/rhiza-beta.tar.gz": beta, "dist/rhiza-stable.tar.gz": stable})
    st = Settings(str(tmp_path / "s.db"))
    st.set_update_cfg({"url": gl.url, "token": "falsch-falsch"})
    started = []

    def launcher(src, pidfile, logf):                 # statt daemon: ein kurzer Prozess, dessen PID wir notieren
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])
        started.append((src, p))
        with open(pidfile, "w") as f:
            f.write(str(p.pid))
    u = update.Updater(st, str(tmp_path / "upd"), plat="opnsense", launcher=launcher, log_file=str(tmp_path / "u.log"))
    u.root = True
    assert "401" in u.check_now()["error"]
    st.set_update_cfg({"url": gl.url, "token": TOKEN})
    last = u.check_now()
    assert last["error"] is None and last["channels"]["beta"]["version"] == "9.9.9"
    assert all(t == TOKEN for _, t in gl.seen[1:]) and not any("glpat" in p for p, _ in gl.seen)   # Token nur im Kopf
    assert u.available()["version"] == "9.9.8" and u.status()["available"] == "9.9.8"   # Standard: stabil
    caplog.set_level(logging.INFO, "rhiza.update")
    u._announce()
    u._announce()
    assert sum("Update verfügbar: 9.9.8" in r.message for r in caplog.records) == 1     # einmal je Version
    assert st.update_cfg()["notified"] == "9.9.8"

    p = u.install(channel="beta")
    assert p["version"] == "9.9.9" and p["pid"] and os.path.isfile(os.path.join(started[0][0], "install.sh"))
    assert [a["version"] for a in u.archives()] == ["9.9.9"]
    with pytest.raises(ValueError, match="läuft schon"):
        u.install(channel="beta")
    started[0][1].wait()
    with open(tmp_path / "u.log", "a") as f:
        f.write("\x1b[31mFEHLER: Plugin-Bau fehlgeschlagen\x1b[0m\n")
    u.poll_pending()                                   # install.sh zu Ende, alte Version läuft -> fehlgeschlagen
    assert u.result["ok"] is False and "Plugin-Bau fehlgeschlagen" in u.result["text"] and u.pending() is None
    assert any(r.message.startswith("Update fehlgeschlagen: 9.9.9") for r in caplog.records)

    with pytest.raises(ValueError, match="nicht neuer"):
        u.install(raw=make_archive(__version__), source="hochgeladen")
    u.install(raw=make_archive(__version__), force=True, source="hochgeladen")   # „trotzdem“ (zurück)
    u._write_pending(dict(u.pending(), commit=None))
    u.poll_pending()                                   # gleiche Version noch einmal: solange install.sh läuft, ist nichts fertig
    assert u.result is None and u.pending()["by"] == os.getpid()
    u._write_pending(dict(u.pending(), by=1))          # der neue Prozess läuft mit der Version -> eingespielt
    u.poll_pending()
    started[-1][1].wait()
    assert u.result["ok"] is True and any(r.message.startswith("Update eingespielt:") for r in caplog.records)

    # falsches Archiv im Repo -> nicht eingespielt
    gl.files["dist/rhiza-beta.tar.gz"] = make_archive("9.9.9", extra={"x": b"anders"})
    with pytest.raises(ValueError, match="sha256"):
        u.install(channel="beta")
    # gespeichertes Archiv wieder einspielen, ungültiger Name abgelehnt
    with pytest.raises(ValueError, match="ungültig"):
        u.install(file="../../etc/passwd")
    u.install(file="rhiza-9.9.9.tar.gz")
    started[-1][1].wait()

    # nicht auf der OPNsense: nur prüfen
    u2 = update.Updater(st, str(tmp_path / "upd2"), plat="debian")
    with pytest.raises(ValueError, match="nur prüfen"):
        u2.install(channel="beta")


def test_api(tmp_path):
    gl = FakeGitlab({"dist/channels.json": channels(stable=("9.9.8", make_archive("9.9.8")))})

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db"), api_password_hash=PW_HASH) as (srv, cl):
            sid = (await cl("POST", "/api/auth", {"password": PW}))[1]["session"]["sid"]
            h = {"X-FTL-SID": sid}
            st, d, _ = await cl("GET", "/api/rhiza/update", headers=h)
            assert st == 200 and d["installed"]["version"] == __version__ and d["channel"] == "stable" and not d["token_set"]
            # Quelle ändern ohne Passwort -> abgelehnt
            st, d, _ = await cl("PUT", "/api/rhiza/update", {"url": gl.url, "token": TOKEN}, h)
            assert st == 400 and "Passwort" in d["error"]["hint"]
            st, d, _ = await cl("PUT", "/api/rhiza/update", {"url": gl.url, "token": TOKEN, "password": PW}, h)
            assert st == 200 and d["token_set"] and TOKEN not in json.dumps(d) and d["remote"]["stable"]["version"] == "9.9.8"
            assert d["available"]["version"] == "9.9.8"
            # Kanal wechseln braucht kein Passwort
            st, d, _ = await cl("PUT", "/api/rhiza/update", {"channel": "beta"}, h)
            assert st == 200 and d["channel"] == "beta" and d["available"] is None
            assert (await cl("PUT", "/api/rhiza/update", {"channel": "nightly"}, h))[0] == 400
            st, d, _ = await cl("GET", "/api/rhiza/status", headers=h)
            assert d["update"] == {"channel": "beta", "installed": __version__, "available": None}
            # Hochladen: Passwort nötig; hier (kein root/keine OPNsense) dann „nur prüfen“
            data = base64.b64encode(make_archive("9.9.9")).decode()
            st, d, _ = await cl("POST", "/api/rhiza/update/upload", {"data": data, "name": "x.tar.gz"}, h)
            assert st == 400 and "Passwort" in d["error"]["hint"]
            st, d, _ = await cl("POST", "/api/rhiza/update/upload", {"data": data, "password": PW}, h)
            assert st == 400 and ("prüfen" in d["error"]["hint"] or "root" in d["error"]["hint"])
            # Größe: genau 6 MB kommen durch bis zum Prüfen, ein Byte mehr nicht; alles andere bleibt bei 4 MB
            async def up(size, path="/api/rhiza/update/upload"):
                return await cl("POST", path, {"data": base64.b64encode(bytes(size)).decode(), "name": "x" * 80, "force": True, "password": PW}, h)
            assert (await cl("GET", "/api/rhiza/update", headers=h))[1]["max_upload"] == MAX_UPLOAD == 6 * 1024 * 1024
            st, d, _ = await up(MAX_UPLOAD)
            assert st == 400 and "groß" not in d["error"]["hint"]
            st, d, _ = await up(MAX_UPLOAD + 1)
            assert st == 400 and "Archiv zu groß" in d["error"]["hint"]
            for path, size in (("/api/rhiza/update/upload", BIG["/api/rhiza/update/upload"] + 1), ("/api/rhiza/update", MAX_BODY + 1)):
                r, w = await asyncio.open_connection("127.0.0.1", cl.port)
                w.write(f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {size}\r\n\r\n".encode())
                assert (await asyncio.wait_for(r.readline(), 5)).split()[1] == b"413"
                w.close()
    asyncio.run(t())
