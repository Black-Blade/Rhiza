"""Plugin os-rhiza: API über den Unix-Socket (OPNsense-Oberfläche) – ohne Rhiza-Anmeldung, nur für root."""

import asyncio
import json
import os
import stat
import tempfile

from rhiza.__main__ import api_socket_path
from rhiza.api import Api, allowed_checker
from rhiza.config import Config
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from rhiza.web import HttpServer
from tests.lab import lab, lab_config
from tests.test_api import PW, PW_HASH, Client


async def unix_call(path, method, url, body=None, headers=None):
    r, w = await asyncio.open_unix_connection(path)
    data = json.dumps(body).encode() if body is not None else b""
    extra = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
    w.write(f"{method} {url} HTTP/1.1\r\nHost: rhiza\r\n{extra}Content-Length: {len(data)}\r\nConnection: close\r\n\r\n"
            .encode() + data)
    await w.drain()
    raw = await r.read()
    w.close()
    head, _, payload = raw.partition(b"\r\n\r\n")
    return int(head.split()[1]), json.loads(payload) if payload else None


def test_api_socket_ohne_anmeldung(tmp_path):
    sock_dir = tempfile.mkdtemp(prefix="rz-")             # kurz: Unix-Sockets ≤ 104 Zeichen
    sock = os.path.join(sock_dir, "api.sock")

    async def t():
        async with lab():
            # allow ohne 127.0.0.1: der Socket umgeht die Netz-Prüfung, TCP nicht
            cfg = lab_config(api_password_hash=PW_HASH, allow=["192.168.0.0/16"],
                             query_log=str(tmp_path / "q.db"), settings_db=str(tmp_path / "s.db"))
            srv = DnsServer(Resolver(cfg), cfg)
            http = HttpServer(Api(srv, cfg).handle, allowed_checker(cfg.allow))
            await http.start(["127.0.0.1:0"])
            await http.start_unix(sock)
            try:
                assert stat.S_IMODE(os.stat(sock).st_mode) == 0o600
                st, d = await unix_call(sock, "GET", "/api/auth")
                assert st == 200 and d["session"]["valid"]
                st, d = await unix_call(sock, "GET", "/api/rhiza/status")
                assert st == 200 and "filter" in d
                st, d = await unix_call(sock, "PUT", "/api/rhiza/config", {"timeout": 2.5})
                assert st == 200, d
                # TCP: weiterhin Netz-Prüfung + Anmeldung
                c = Client(http.ports[0])
                assert (await c("GET", "/api/rhiza/status"))[0] == 403
                c.close()

                # Sicherung: Kopie holen, ändern, zurückholen
                await unix_call(sock, "POST", "/api/rhiza/rewrites", {"name": "nas.test", "answer": {"type": "ip", "values": ["192.0.2.7"]}, "targets": ["all"]})
                st, exp = await unix_call(sock, "GET", "/api/rhiza/settings/export")
                assert st == 200 and exp["size"] > 0 and len(exp["sha256"]) == 64
                st, exp2 = await unix_call(sock, "GET", "/api/rhiza/settings/export")
                assert exp2["data"] == exp["data"]                 # unverändert = gleiche Kopie (kein neuer Eintrag)
                rid = (await unix_call(sock, "GET", "/api/rhiza/rewrites"))[1]["rewrites"][0]["id"]
                assert (await unix_call(sock, "DELETE", f"/api/rhiza/rewrites/{rid}"))[0] in (200, 204)
                assert (await unix_call(sock, "GET", "/api/rhiza/rewrites"))[1]["rewrites"] == []
                st, d = await unix_call(sock, "POST", "/api/rhiza/settings/import", {"data": exp["data"]})
                assert st == 200 and d["restart"] and os.path.exists(d["previous"])
                assert stat.S_IMODE(os.stat(d["previous"]).st_mode) == 0o600
                names = [r["name"] for r in (await unix_call(sock, "GET", "/api/rhiza/rewrites"))[1]["rewrites"]]
                assert names == ["nas.test"]
                # kaputte Kopie -> 400, nichts geändert
                assert (await unix_call(sock, "POST", "/api/rhiza/settings/import", {"data": "eHh4"}))[0] == 400
                # über TCP nie – auch nicht angemeldet
                cfg.allow = ["127.0.0.0/8"]
                http.allowed = allowed_checker(cfg.allow)
                c = Client(http.ports[0])
                st, d, _ = await c("POST", "/api/auth", {"password": PW})
                c.sid = d["session"]["sid"]
                assert (await c("GET", "/api/rhiza/settings/export"))[0] == 403
                assert (await c("POST", "/api/rhiza/settings/import", {"data": exp["data"]}))[0] == 403
                c.close()
            finally:
                await http.stop()
    try:
        asyncio.run(t())
    finally:
        if os.path.exists(sock):
            os.unlink(sock)
        os.rmdir(sock_dir)


def test_api_socket_pfad():
    c = Config()
    assert api_socket_path(c) == ""                        # ohne Datenordner kein Socket
    c.settings_db = "/var/db/rhiza/settings.db"
    assert api_socket_path(c) == "/var/db/rhiza/api.sock"
    c.api_socket = ""
    assert api_socket_path(c) == ""
    c.api_socket = "/var/run/x.sock"
    assert api_socket_path(c) == "/var/run/x.sock"


def test_monit_neustart_grund(tmp_path):
    """Monit schreibt den Grund neben settings_db; Rhiza liest ihn beim Start einmal (Gotify „Rhiza gestartet“)."""
    from rhiza.__main__ import take_restart_reason
    c = Config(settings_db=str(tmp_path / "settings.db"))
    assert take_restart_reason(c) == ""
    (tmp_path / "restart-reason").write_text("keine Antwort auf DNS-Anfragen (Monit)\n")
    assert take_restart_reason(c) == "keine Antwort auf DNS-Anfragen (Monit)"
    assert not (tmp_path / "restart-reason").exists()        # nur einmal melden
    assert take_restart_reason(Config(settings_db="")) == ""


def test_monit_skripte():
    """Skripte ausführbar; der harte Abbruch trifft Hauptprozess, Helfer und Filter-Aufbau, nie „rhiza health“."""
    import re
    d = os.path.join(os.path.dirname(__file__), "..", "contrib", "os-rhiza", "src", "opnsense", "scripts", "OPNsense", "Rhiza")
    for f in ("monit_check.sh", "monit_restart.sh", "monit_sync.php", "phplock_fix.sh", "mdl_cache_warm.php"):
        assert os.stat(os.path.join(d, f)).st_mode & 0o111, f
    src = open(os.path.join(d, "monit_restart.sh"), encoding="utf-8").read()
    pat = re.compile(re.search(r"pkill -9 -f '([^']+)'", src).group(1))
    py = "/usr/local/bin/python3.13 -m rhiza"
    assert pat.search(py + " -c /usr/local/etc/rhiza.toml serve")
    assert pat.search(py + " -c /usr/local/etc/rhiza.toml dns-worker 2")
    assert pat.search("/usr/local/bin/python3.13 -m rhiza.filterproc /var/db/rhiza/filter.db")
    assert not pat.search(py + " -c /usr/local/etc/rhiza.toml health")
    # Schonfrist: Neustart setzt den Merker, die Prüfung achtet darauf (sonst Neustart-Schleife alle 30 s)
    chk = open(os.path.join(d, "monit_check.sh"), encoding="utf-8").read()
    assert "touch /var/run/rhiza.monit-restart" in src and "rhiza.monit-restart" in chk and "-mtime -60s" in chk
    php = open(os.path.join(d, "..", "..", "..", "mvc", "app", "models", "OPNsense", "Rhiza", "General.php"), encoding="utf-8").read()
    assert "monit_check.sh" in php and "monit_restart.sh monit" in php and "status != 0 for 3 cycles" in php


def test_monit_event_ueber_socket(tmp_path, caplog):
    """Wächter (phplock_fix.sh) meldet über den Socket -> Log rhiza.monit -> Gotify-Ereignis „opnsense“; TCP nie."""
    import logging
    from rhiza.notify import RULES
    sock_dir = tempfile.mkdtemp(prefix="rz-")
    sock = os.path.join(sock_dir, "api.sock")
    msg = "OPNsense-Oberfläche hing: 2 PHP-Prozesse warteten bis 3 min auf eine Modell-Sperre (x) – beendet."

    async def t():
        async with lab():
            cfg = lab_config(api_password_hash=PW_HASH, allow=["127.0.0.0/8"], settings_db=str(tmp_path / "s.db"))
            srv = DnsServer(Resolver(cfg), cfg)
            http = HttpServer(Api(srv, cfg).handle, allowed_checker(cfg.allow))
            await http.start(["127.0.0.1:0"])
            await http.start_unix(sock)
            try:
                with caplog.at_level(logging.WARNING, logger="rhiza.monit"):
                    st, d = await unix_call(sock, "POST", "/api/rhiza/monit/event", {"message": msg + "\n  zweite Zeile"})
                assert st == 200 and d["ok"]
                assert [r.getMessage() for r in caplog.records if r.name == "rhiza.monit"] == [msg + " zweite Zeile"]
                assert (await unix_call(sock, "POST", "/api/rhiza/monit/event", {}))[0] == 400
                c = Client(http.ports[0])
                st, d, _ = await c("POST", "/api/auth", {"password": PW})
                c.sid = d["session"]["sid"]
                assert (await c("POST", "/api/rhiza/monit/event", {"message": msg}))[0] == 403
                c.close()
            finally:
                await http.stop()
    try:
        asyncio.run(t())
    finally:
        if os.path.exists(sock):
            os.unlink(sock)
        os.rmdir(sock_dir)
    ev = [e for e, pre, lvl, pat in RULES if pre == "rhiza.monit" and lvl <= logging.WARNING and pat.search(msg)]
    assert ev == ["opnsense"]


def test_phplock_waechter(tmp_path):
    """Nur PHP in lockf MIT offener mdl_cache-Datei, und erst nach LIMIT s Warten desselben Prozesses -> beenden + vorwärmen."""
    import subprocess
    import time
    d = os.path.join(os.path.dirname(__file__), "..", "contrib", "os-rhiza", "src", "opnsense", "scripts", "OPNsense", "Rhiza")
    for f in ("phplock_fix.sh", "mdl_cache_warm.php"):
        assert os.stat(os.path.join(d, f)).st_mode & 0o111, f
    b = tmp_path / "bin"
    b.mkdir()
    shims = {
        "ps": "printf '  101 lockf php-cgi\\n  102 lockf php\\n  103 accept php-cgi\\n  104 lockf python3.13\\n'",
        "procstat": 'case "$2" in 101|104) echo "$2 php 6 v r rw------ 1 0 - /var/lib/php/tmp/mdl_cache_OPNsense_Wireguard_Server.json";; '
                    '*) echo "$2 php 4 v r rw------ 1 0 - /conf/config.xml";; esac',
        "kill": f'[ "$1" = -0 ] && exit 1; echo "$@" >> {tmp_path}/killed',
        "logger": "exit 0", "curl": "exit 7", "sleep": "exit 0",
        "timeout": 'shift; exec "$@"',
    }
    for name, body in shims.items():
        (b / name).write_text("#!/bin/sh\n" + body + "\n")
        os.chmod(b / name, 0o755)
    warm = tmp_path / "warm"
    warm.write_text("#!/bin/sh\necho 'Modell-Zwischenspeicher vorgewärmt: 9 Modelle in 50 ms'\n")
    os.chmod(warm, 0o755)
    state, log = tmp_path / "state", tmp_path / "rhiza.log"
    env = {"PATH": f"{b}:/usr/bin:/bin", "PHPLOCK_STATE": str(state), "PHPLOCK_LOG": str(log),
           "PHPLOCK_WARM": str(warm), "PHPLOCK_KILL": str(b / "kill"), "PHPLOCK_SOCK": str(tmp_path / "x.sock")}

    def run():
        subprocess.run(["sh", os.path.join(d, "phplock_fix.sh")], env=env, check=True, timeout=20)

    run()                                                   # zum ersten Mal gesehen: nur merken
    assert not (tmp_path / "killed").exists()
    pid, first = state.read_text().split()
    assert pid == "101" and abs(int(first) - time.time()) < 5
    run()                                                   # wartet noch keine 120 s: Zeitpunkt bleibt
    assert state.read_text().split() == ["101", first] and not (tmp_path / "killed").exists()
    state.write_text(f"101 {int(time.time()) - 200}\n")     # derselbe Prozess wartet schon 200 s
    run()
    assert (tmp_path / "killed").read_text().split() == ["101"]
    assert state.read_text() == ""
    text = log.read_text()
    assert "rhiza.monit: OPNsense-Oberfläche hing: 1 PHP-Prozesse warteten bis 3 min" in text
    assert "OPNsense_Wireguard_Server" in text and "vorgewärmt: 9 Modelle" in text


def test_socket_client_ip(tmp_path):
    """Über den Socket ist req.client „@local“ – Erlaubte Netze speichern ging schief („'@local' does not appear to be
    an IPv4 or IPv6 address“). Jetzt: Browser-IP aus X-Rhiza-Client (vom PHP-Proxy), sonst keine Aussperr-Prüfung."""
    sock_dir = tempfile.mkdtemp(prefix="rz-")
    sock = os.path.join(sock_dir, "api.sock")

    async def t():
        async with lab():
            cfg = lab_config(allow=["192.168.0.0/16"], query_log=str(tmp_path / "q.db"),
                             settings_db=str(tmp_path / "s.db"))
            srv = DnsServer(Resolver(cfg), cfg)
            http = HttpServer(Api(srv, cfg).handle, allowed_checker(cfg.allow))
            await http.start_unix(sock)
            try:
                st, d = await unix_call(sock, "GET", "/api/rhiza/config")
                assert st == 200 and d["client"] is None
                st, d = await unix_call(sock, "GET", "/api/rhiza/config", headers={"X-Rhiza-Client": "192.0.2.5"})
                assert d["client"] == "192.0.2.5"
                assert (await unix_call(sock, "GET", "/api/rhiza/config", headers={"X-Rhiza-Client": "@x"}))[1]["client"] is None
                # ohne Browser-IP: speichern geht (Socket sperrt sich nie aus)
                st, d = await unix_call(sock, "PUT", "/api/rhiza/config", {"allow": ["10.0.0.0/8", "192.168.0.0/16"]})
                assert st == 200, d
                # mit Browser-IP: Aussperr-Prüfung wie über TCP
                st, d = await unix_call(sock, "PUT", "/api/rhiza/config", {"allow": ["10.0.0.0/8"]},
                                        headers={"X-Rhiza-Client": "192.168.20.14"})
                assert st == 400 and "ausgesperrt" in str(d)
                st, d = await unix_call(sock, "PUT", "/api/rhiza/config", {"allow": ["10.0.0.0/8"]},
                                        headers={"X-Rhiza-Client": "10.1.2.3"})
                assert st == 200, d
                # Filter prüfen: „leer = dieses Gerät“
                st, d = await unix_call(sock, "GET", "/api/rhiza/filter/check?domain=example.com")
                assert st == 400 and "Client-IP" in str(d)
                st, d = await unix_call(sock, "GET", "/api/rhiza/filter/check?domain=example.com",
                                        headers={"X-Rhiza-Client": "10.1.2.3"})
                assert st == 200, d
            finally:
                await http.stop()
    try:
        asyncio.run(t())
    finally:
        if os.path.exists(sock):
            os.unlink(sock)
        os.rmdir(sock_dir)


def test_oberflaeche_im_browser_aus(tmp_path):
    """Einstellungen → Zugriff → „Oberfläche im Browser“ aus (06.12.2026): Startseite über TCP 403, über den
    Socket (OPNsense) weiter da; API (IP-Symcon) und view.html (eingebettete Weltkarte) bleiben. Abschalten nur auf der
    OPNsense bzw. über den Socket – sonst bliebe keine Oberfläche."""
    sock_dir = tempfile.mkdtemp(prefix="rz-")
    sock = os.path.join(sock_dir, "api.sock")

    async def t():
        async with lab():
            cfg = lab_config(allow=["127.0.0.0/8"], query_log=str(tmp_path / "q.db"), settings_db=str(tmp_path / "s.db"))
            srv = DnsServer(Resolver(cfg), cfg)
            http = HttpServer(Api(srv, cfg).handle, allowed_checker(cfg.allow))
            await http.start(["127.0.0.1:0"])
            await http.start_unix(sock)
            c = Client(http.ports[0])
            try:
                assert (await c("GET", "/"))[0] == 200
                st, d, _ = await c("PUT", "/api/rhiza/config", {"web_ui": False})      # nicht OPNsense, über TCP
                assert st == 400 and "OPNsense" in d["error"]["hint"]
                st, d = await unix_call(sock, "PUT", "/api/rhiza/config", {"web_ui": False})
                assert st == 200 and d["values"]["web_ui"] is False
                st, body, _ = await c("GET", "/")
                assert st == 403 and "OPNsense" in body.decode()
                for p in ("/view.html", "/app.js", "/world.json"):                       # Einbettung braucht sie
                    assert (await c("GET", p))[0] == 200, p
                assert (await c("GET", "/api/rhiza/status"))[0] == 200                   # API bleibt
                r, w = await asyncio.open_unix_connection(sock)                          # Socket: Seite da
                w.write(b"GET / HTTP/1.1\r\nHost: rhiza\r\nConnection: close\r\n\r\n")
                await w.drain()
                assert (await r.read()).split()[1] == b"200"
                w.close()
                st, d = await unix_call(sock, "PUT", "/api/rhiza/config", {"web_ui": True})
                assert (await c("GET", "/"))[0] == 200
            finally:
                c.close()
                await http.stop()
    try:
        asyncio.run(t())
    finally:
        if os.path.exists(sock):
            os.unlink(sock)
        os.rmdir(sock_dir)
