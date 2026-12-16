"""Filterlisten per URL: laden, zwischenspeichern, 304, Ausfall, HTML-Fehlerseite, Aktualisierung."""

import asyncio
import http.server
import json
import os
import threading

import dns.rdatatype as T

from rhiza.api import Api
from rhiza.filter import FilterSet
from rhiza.lists import ListFetcher
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from rhiza.web import HttpServer
from tests.lab import lab, lab_config
from tests.test_api import Client


class Handler(http.server.BaseHTTPRequestHandler):
    """Antwortet je nach Klassen-Zustand: Liste mit ETag, 304, HTML oder 500."""
    body = b"! Titel\n||ads.test^\n0.0.0.0 tracker.test\n"
    mode = "ok"
    hits: list = []

    def do_GET(self):
        type(self).hits.append((self.path, self.headers.get("If-None-Match")))
        etag = '"v-%d"' % len(self.body)
        if self.mode == "fail":
            self.send_response(500)
            self.end_headers()
            return
        if self.mode == "html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<!DOCTYPE html><html><body>Bitte anmelden</body></html>")
            return
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("ETag", etag)
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *a):
        pass


def serve():
    Handler.body, Handler.mode, Handler.hits = b"! Titel\n||ads.test^\n0.0.0.0 tracker.test\n", "ok", []
    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/liste.txt"


def act(fs, host):
    m = fs.engine().check(host, T.A, "192.168.5.161")
    return m.action if m else None


def test_laden_und_filtern(tmp_path):
    srv, url = serve()
    try:
        fs = FilterSet(["||eigen.test^"], [url], list_dir=str(tmp_path), background=False)
        assert act(fs, "x.ads.test") == "block" and act(fs, "tracker.test") == "block"
        assert act(fs, "eigen.test") == "block" and act(fs, "ok.test") is None
        m = fs.engine().check("ads.test", T.A, None)
        assert m.rule.source == url                                    # Quelle = URL, nicht Dateiname
        counts = fs.engine().source_counts()
        assert counts[url] == 2 and counts["eigene Regeln"] == 1
        meta = json.load(open(next(p for p in tmp_path.iterdir() if p.suffix == ".json")))
        assert meta["etag"] and meta["error"] is None
    finally:
        srv.shutdown()


def test_aktualisierung_mit_304_und_neuem_inhalt(tmp_path):
    srv, url = serve()
    clock = [1000.0]
    try:
        fs = FilterSet([], [url], list_dir=str(tmp_path), background=False, refresh=3600,
                       clock=lambda: clock[0])
        assert act(fs, "ads.test") == "block" and len(Handler.hits) == 1
        clock[0] += 3601                                                # fällig, Liste unverändert
        fs.engine()
        assert len(Handler.hits) == 2 and Handler.hits[1][1]            # mit If-None-Match -> 304
        Handler.body = b"||neu.test^\n"                                 # Liste ändert sich
        clock[0] += 3601
        fs.engine()                                                     # lädt neu ...
        clock[0] += 10
        assert act(fs, "neu.test") == "block" and act(fs, "ads.test") is None   # ... und baut neu auf
    finally:
        srv.shutdown()


def test_ausfall_und_html_behalten_die_kopie(tmp_path):
    srv, url = serve()
    try:
        f = ListFetcher([url], str(tmp_path), background=False)
        path = f.path(url)
        original = open(path, "rb").read()
        Handler.mode = "html"
        assert f.fetch(url) is False and open(path, "rb").read() == original
        assert "HTML" in f.meta(url)["error"]
        Handler.mode = "fail"
        assert f.fetch(url) is False and open(path, "rb").read() == original
        assert f.meta(url)["error"] == "HTTP 500"
        Handler.mode = "ok"
        Handler.body = b"||ganz-neu.test^\n"
        assert f.fetch(url) is True and f.meta(url)["error"] is None
    finally:
        srv.shutdown()


def test_nicht_erreichbar_beim_ersten_start(tmp_path):
    fs = FilterSet(["||eigen.test^"], ["http://127.0.0.1:9/gibtsnicht.txt"], list_dir=str(tmp_path),
                   background=False)
    assert act(fs, "eigen.test") == "block"                             # eigene Regeln laufen weiter
    st = fs.fetcher.status()[0]
    assert st["bytes"] is None and st["error"]


def test_status_der_listen_in_der_api(tmp_path):
    srv, url = serve()

    async def t():
        async with lab():
            cfg = lab_config(filter_rules=["||eigen.test^"], filter_lists=[url],
                             filter_list_dir=str(tmp_path / "lists"))
            dns_srv = DnsServer(Resolver(cfg), cfg)
            http = HttpServer(Api(dns_srv, cfg).handle)
            await http.start(["127.0.0.1:0"])
            c = Client(http.ports[0])
            st, d, _ = await c("GET", "/api/rhiza/status")
            lst = d["filter"]["lists"][0]
            assert st == 200 and lst["url"] == url and lst["rules"] == 2 and lst["bytes"] > 0
            assert lst["error"] is None and d["filter"]["own_rules"] == 1 and d["filter"]["rules"] == 3
            c.close()
            await http.stop()
    try:
        asyncio.run(t())
    finally:
        srv.shutdown()
    assert os.path.isdir(tmp_path / "lists")
