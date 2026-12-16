"""Härtung der Oberfläche (16.12.2026): Anmelde-Bremse bei gleichzeitigen Versuchen, fremde Webseiten ohne Passwort,
Token bei Umleitungen, kaputte HTTP-Anfragen."""

import asyncio
import http.server
import logging
import threading

import pytest

from rhiza import notify, update
from tests.test_api import PW, PW_HASH, Client, api_setup


def go(coro):
    return asyncio.run(coro)


async def parallel(port, n, path, body, sid=None):
    async def one(i):
        c = Client(port)
        c.sid = sid
        try:
            return await c("POST", path, body(i))
        finally:
            c.close()
    return await asyncio.gather(*(one(i) for i in range(n)))


# ---------------------------------------------------------------- Anmelde-Bremse
def test_bremse_gilt_auch_gleichzeitig(tmp_path):
    async def t():
        async with api_setup(tmp_path, api_password_hash=PW_HASH) as (srv, c):
            res = await parallel(c.port, 60, "/api/auth", lambda i: {"password": f"falsch-{i}"})
            codes = [st for st, _, _ in res]
            assert codes.count(401) == 5 and codes.count(429) == 55
            assert (await c("POST", "/api/auth", {"password": PW}))[0] == 429       # auch das richtige wartet die Minute ab
    go(t())


def test_richtige_anmeldungen_zaehlen_nicht(tmp_path):
    async def t():
        async with api_setup(tmp_path, api_password_hash=PW_HASH) as (srv, c):
            for _ in range(12):
                assert (await c("POST", "/api/auth", {"password": PW}))[0] == 200
            for _ in range(4):
                assert (await c("POST", "/api/auth", {"password": "falsch"}))[0] == 401
            assert (await c("POST", "/api/auth", {"password": PW}))[0] == 200
    go(t())


def test_bremse_beim_passwort_aendern(tmp_path):
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db"), api_password_hash=PW_HASH) as (srv, c):
            c.sid = (await c("POST", "/api/auth", {"password": PW}))[1]["session"]["sid"]
            path = "/api/rhiza/password"
            res = await parallel(c.port, 20, path, lambda i: {"current": f"x{i}", "new": "ganz-neu-123"}, c.sid)
            hints = [b["error"]["hint"] for _, b, _ in res]
            assert sum("stimmt nicht" in h for h in hints) == 5 and sum("Zu viele" in h for h in hints) == 15
            st, b, _ = await c("POST", path, {"current": PW, "new": "ganz-neu-123"})
            assert st == 400 and "Zu viele" in b["error"]["hint"]
    go(t())


# ---------------------------------------------------------------- ohne Passwort: fremde Webseiten
def test_ohne_passwort_keine_fremden_webseiten(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            me = f"127.0.0.1:{c.port}"
            off = {"blocking": False}

            async def post(**h):
                return (await c("POST", "/api/dns/blocking", off, {k.replace("_", "-"): v for k, v in h.items()}))[0]
            assert await post(Host=me, Origin="https://boese.example", Content_Type="text/plain") == 403
            assert await post(Host=me, Origin="null") == 403
            assert await post(Host=me, Origin="http://127.0.0.1:1") == 403                 # anderer Dienst, gleicher Rechner
            assert await post(Host=me, Sec_Fetch_Site="cross-site") == 403
            assert await post(Host=me, Sec_Fetch_Site="same-site") == 403
            assert srv.blocking()[0] is True                                                # nichts hat gewirkt
            # DNS-Rebinding: der Name der fremden Seite zeigt auf Rhiza – dann passt Origin zu Host
            st, b, _ = await c("GET", "/api/dns/blocking", None, {"Host": f"boese.example:{c.port}"})
            assert st == 403 and "Passwort" in b["error"]["hint"]
            assert await post(Host="boese.example", Origin="http://boese.example", Sec_Fetch_Site="same-origin") == 403
            assert srv.blocking()[0] is True
            # eigene Oberfläche und Programme ohne Browser (curl, IP-Symcon) gehen weiter
            for host in (me, "[::1]:8053", "localhost:8053", "rhiza", "fw.localdomain:8053", "fw.home.arpa"):
                assert await post(Host=host, Origin=f"http://{host}", Sec_Fetch_Site="same-origin") == 200, host
            assert await post(Host=me) == 200
    go(t())


def test_mit_passwort_bleibt_jeder_name_erlaubt(tmp_path):
    """Mit Passwort schützt die Sitzung (eigener Kopf bzw. CSRF) – ein Proxy mit anderem Namen davor geht weiter."""
    async def t():
        async with api_setup(tmp_path, api_password_hash=PW_HASH) as (srv, c):
            h = {"Host": "127.0.0.1:8053", "Origin": "https://dns.example.de"}
            c.sid = (await c("POST", "/api/auth", {"password": PW}, h))[1]["session"]["sid"]
            assert (await c("POST", "/api/dns/blocking", {"blocking": True}, dict(h, **{"X-FTL-SID": c.sid})))[0] == 200
    go(t())


def test_ohne_passwort_kein_fremder_code(tmp_path):
    """Archiv hochladen und Update-Quelle ändern laufen als root – ohne Passwort nur über die OPNsense."""
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            srv.updater = update.Updater(srv.settings, str(tmp_path / "u"))
            for m, p, b in (("POST", "/api/rhiza/update/upload", {"data": "AAAA", "name": "x"}),
                            ("PUT", "/api/rhiza/update", {"url": "https://git.example.org/a/b"})):
                st, d, _ = await c(m, p, b)
                assert st == 400 and "erst ein Passwort" in d["error"]["hint"], p
            assert srv.settings.update_cfg().get("url", "") == ""
    go(t())


# ---------------------------------------------------------------- Umleitungen
class Web:
    """Mini-Webserver: leitet um (to) oder antwortet 200; merkt sich die Köpfe."""

    def __init__(self, to=None):
        self.seen = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.seen.append({k.lower(): v for k, v in self.headers.items()})
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                target = to(self.path) if to else None
                self.send_response(302 if target else 200)
                if target:
                    self.send_header("Location", target)
                self.send_header("Content-Length", "0" if target else "2")
                self.end_headers()
                if not target:
                    self.wfile.write(b"{}")
            do_POST = do_GET

            def log_message(self, *a):
                pass
        self.s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.s.server_port}"
        threading.Thread(target=self.s.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.s.shutdown()
        self.s.server_close()


def test_token_geht_bei_umleitung_nicht_mit():
    with Web() as fremd, Web(to=lambda p: fremd.url + "/x") as eigen:
        assert update.fetch(eigen.url + "/a", "geheim-token", 100) == b"{}"
        assert eigen.seen[0]["private-token"] == "geheim-token" and "private-token" not in fremd.seen[0]
        notify.post({"url": eigen.url, "token": "gotify-token"}, "T", "M", 1)
        assert eigen.seen[1]["x-gotify-key"] == "gotify-token" and "x-gotify-key" not in fremd.seen[1]


def test_token_bleibt_auf_demselben_server():
    with Web(to=lambda p: "/neu" if p == "/alt" else None) as eigen:
        assert update.fetch(eigen.url + "/alt", "geheim-token", 100) == b"{}"
        assert [h.get("private-token") for h in eigen.seen] == ["geheim-token"] * 2


def test_keine_umleitung_von_https_auf_http():
    from rhiza.httpsafe import SafeRedirect
    import urllib.request
    req = urllib.request.Request("https://git.example.org/a", headers={"PRIVATE-TOKEN": "t"})
    with pytest.raises(ValueError, match="https auf http"):
        SafeRedirect().redirect_request(req, None, 302, "Found", {}, "http://git.example.org/a")


# ---------------------------------------------------------------- kaputte Anfragen
@pytest.mark.parametrize("raw", [
    b"POST /api/auth HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n",
    b"POST /api/auth HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n",
    b"POST /api/auth HTTP/1.1\r\nHost: x\r\nContent-Length: 1_0\r\n\r\n",
    b"POST /api/auth HTTP/1.1\r\nHost: x\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\n",
    b"GET http://[ HTTP/1.1\r\nHost: x\r\n\r\n",
    b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n",
    b"GET / HTTP/1.1\r\nX: " + b"a" * 70000 + b"\r\n\r\n",
    b"nur quatsch\r\n\r\n",
])
def test_kaputte_anfrage_gibt_saubere_antwort(tmp_path, caplog, raw):
    async def t():
        fehler = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, ctx: fehler.append(ctx))
        async with api_setup(tmp_path) as (srv, c):
            r, w = await asyncio.open_connection("127.0.0.1", c.port)
            w.write(raw)
            line = await asyncio.wait_for(r.readline(), 5)
            w.close()
            assert line.split()[1] in (b"400", b"413", b"431"), line
            assert (await c("GET", "/api/auth"))[0] == 200              # Dienst läuft weiter
            await asyncio.sleep(0.05)
        assert not fehler
    with caplog.at_level(logging.ERROR):
        go(t())
    assert not [x for x in caplog.records if x.exc_info]


def test_umlaut_im_schluessel_ist_nur_falsch(tmp_path):
    """hmac.compare_digest wirft bei Text mit Umlauten TypeError – das war ein Fehler 500 statt „nicht angemeldet“."""
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db"), api_password_hash=PW_HASH) as (srv, c):
            srv.settings.set_embed({"enabled": True, "key": "abc"})
            assert (await c("GET", "/api/rhiza/globe", None, {"X-Rhiza-View": "äöü"}))[0] == 401
            sid = (await c("POST", "/api/auth", {"password": PW}))[1]["session"]["sid"]
            h = {"Cookie": f"sid={sid}", "X-FTL-CSRF": "äöü"}
            assert (await c("POST", "/api/dns/blocking", {"blocking": False}, h))[0] == 401
    go(t())


def test_alte_vorlage_ohne_offene_oberflaeche():
    """Eine Vorlage, die die Oberfläche öffnet, muss beim Einrichten ein Passwort setzen (Linux/Docker: rhiza init)."""
    from rhiza.config import Config
    cfg = Config.load("contrib/opnsense/rhiza.toml")
    assert cfg.api_listen == [] and cfg.api_password_hash == ""
