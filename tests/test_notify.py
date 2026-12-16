"""Gotify-Meldungen: Log-Ereignis -> Meldung, einmal je Stunde, Test-Knopf, Token nie zurück."""

import asyncio
import http.server
import json
import logging
import threading
import time

from rhiza.notify import Notifier
from rhiza.settings import Settings
from tests.test_api import api_setup


class FakeGotify:
    def __init__(self):
        self.got = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.got.append((self.path, self.headers.get("X-Gotify-Key"), body))
                ok = self.headers.get("X-Gotify-Key") == "AbCdEfGh123"
                self.send_response(200 if ok else 401)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *a):
                pass
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def wait(self, n, t=3.0):
        end = time.time() + t
        while len(self.got) < n and time.time() < end:
            time.sleep(0.02)
        return self.got


def test_log_wird_meldung(tmp_path):
    g = FakeGotify()
    st = Settings(str(tmp_path / "s.db"))
    st.set_gotify({"enabled": True, "url": g.url, "token": "AbCdEfGh123", "events": {"hang": False}})
    n = Notifier(st)
    lg = logging.getLogger("rhiza.test_notify_x")
    root = logging.getLogger("rhiza")
    root.addHandler(n)
    try:
        logging.getLogger("rhiza").error("DNS-Helfer 2 beendet (Exit 1) – starte neu")
        logging.getLogger("rhiza").error("DNS-Helfer 3 beendet (Exit 1) – starte neu")   # gleich bis auf Zahlen: einmal
        logging.getLogger("rhiza.server").warning("DNS-Thread hing 2500 ms (keine)")          # Ereignis aus
        logging.getLogger("rhiza.lists").warning("Filterliste https://x nicht geladen (404) – alte Kopie")
        logging.getLogger("rhiza.dot").error("DoT: Zertifikat/Schlüssel passen nicht: x")
        lg.info("irgendwas")                                                                  # kein Ereignis
        got = g.wait(3)
        time.sleep(0.2)
        titles = sorted(b["title"] for _, _, b in g.got)
        assert titles == ["Rhiza: DNS-Prozess abgestürzt", "Rhiza: Filterliste/Filter-Aufbau", "Rhiza: Verschlüsseltes DNS gestört"]
        assert all(p == "/message" and k == "AbCdEfGh123" for p, k, _ in got)
        assert len(n.recent) == 3 and all(r["ok"] for r in n.recent)
    finally:
        root.removeHandler(n)


def test_api(tmp_path):
    g = FakeGotify()

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            st, d, _ = await cl("GET", "/api/rhiza/gotify")
            assert st == 200 and not d["enabled"] and not d["token_set"] and len(d["events"]) >= 8
            assert (await cl("PUT", "/api/rhiza/gotify", {"enabled": True}))[0] == 400          # ohne Adresse/Token
            assert (await cl("PUT", "/api/rhiza/gotify", {"url": "ftp://x"}))[0] == 400
            st, d, _ = await cl("PUT", "/api/rhiza/gotify", {"enabled": True, "url": g.url + "/", "token": "AbCdEfGh123",
                                                             "events": {"start": False}})
            assert st == 200 and d["token_set"] and "AbCdEfGh123" not in json.dumps(d) and d["url"] == g.url
            assert [e["on"] for e in d["events"] if e["id"] == "start"] == [False]
            st, d, _ = await cl("POST", "/api/rhiza/gotify/test", {})
            assert d["ok"] is True and d["error"] is None and g.got[-1][2]["title"] == "Rhiza: Test"
            st, d, _ = await cl("POST", "/api/rhiza/gotify/test", {"token": "falschfalsch"})
            assert d["ok"] is False and "401" in d["error"]
            st, d, _ = await cl("PUT", "/api/rhiza/gotify", {"token": ""})                     # leer = bleibt
            assert srv.settings.gotify()["token"] == "AbCdEfGh123"
    asyncio.run(t())


def test_adresse_ohne_schema():
    from rhiza.notify import valid_url
    assert valid_url("192.0.2.5:8070") == "http://192.0.2.5:8070" and valid_url("https://g.x/") == "https://g.x"
