"""Gesperrte Dienste über die API (für die Oberfläche): Katalog, Auswahl, Zeitplan."""

import asyncio
import contextlib

import dns.message

from rhiza.api import Api, allowed_checker, hash_password
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from rhiza.web import HttpServer
from tests.lab import lab, lab_config
from tests.test_api import Client
from tests.test_services import write


def go(coro):
    return asyncio.run(coro)


@contextlib.asynccontextmanager
async def instance(tmp_path, **over):
    opts = dict(settings_db=str(tmp_path / "settings.db"), services_file=write(tmp_path))
    opts.update(over)
    cfg = lab_config(**opts)
    srv = DnsServer(Resolver(cfg), cfg)
    http = HttpServer(Api(srv, cfg).handle, allowed_checker(cfg.allow))
    await http.start(["127.0.0.1:0"])
    c = Client(http.ports[0])
    try:
        yield srv, c
    finally:
        c.close()
        await http.stop()


async def answer(srv, name, client="192.168.5.161"):
    q = dns.message.make_query(name, "A", use_edns=0)
    r = dns.message.from_wire(await srv.handle(q.to_wire(), client, udp=True))
    return [rd.to_text() for rr in r.answer for rd in rr]


def built(srv):
    if srv.services.thread is not None:
        srv.services.thread.join(5)


def test_katalog_auswahl_und_sperre(tmp_path):
    async def t():
        async with lab():
            async with instance(tmp_path) as (srv, c):
                st, d, _ = await c("GET", "/api/rhiza/services")
                assert st == 200 and d["editable"] and d["enabled"] and len(d["services"]) == 5
                yt = next(s for s in d["services"] if s["id"] == "youtube")
                assert yt["name"] == "YouTube" and yt["group"] == "streaming" and yt["rules"] == 3
                assert yt["icon"].startswith("data:image/svg+xml;base64,") and yt["blocked"] is False
                st, d, _ = await c("PUT", "/api/rhiza/services", {"blocked": ["youtube", "tiktok"], "pause": {}})
                assert st == 200 and d["blocked"] == 2
                built(srv)
                assert await answer(srv, "www.youtube.com.") == ["0.0.0.0"]
                assert await answer(srv, "www.example.de.") == ["192.0.2.80"]
                st, d, _ = await c("GET", "/api/rhiza/filter/check?domain=www.tiktok.com")
                assert d["result"] == "blocked" and d["reason"] == "Dienst TikTok"
                st, d, _ = await c("GET", "/api/rhiza/services")
                assert {s["id"] for s in d["services"] if s["blocked"]} == {"youtube", "tiktok"}
                st, d, _ = await c("PUT", "/api/rhiza/services", {"blocked": [], "pause": {}})
                built(srv)
                assert await answer(srv, "www.youtube.com.") != ["0.0.0.0"]
    go(t())


def test_zeitplan_und_pruefung(tmp_path):
    async def t():
        async with lab():
            async with instance(tmp_path) as (srv, c):
                body = {"blocked": ["youtube"], "pause": {"mon": "15:00-19:00", "all": "22:00-06:00", "tue": ""}}
                st, d, _ = await c("PUT", "/api/rhiza/services", body)
                assert st == 200 and d["pause"] == {"mon": "15:00-19:00", "all": "22:00-06:00"}   # leere fallen weg
                st, d, _ = await c("GET", "/api/rhiza/services")
                assert d["pause"] == {"mon": "15:00-19:00", "all": "22:00-06:00"}
                for bad in [{"blocked": ["gibtsnicht"]}, {"blocked": "youtube"}, {"blocked": [], "pause": {"mon": "15-19"}},
                            {"blocked": [], "pause": {"xyz": "10:00-11:00"}}, {"blocked": [], "pause": []}]:
                    assert (await c("PUT", "/api/rhiza/services", bad))[0] == 400, bad
                st, d, _ = await c("GET", "/api/rhiza/services")
                assert {s["id"] for s in d["services"] if s["blocked"]} == {"youtube"}      # nichts kaputtgeschrieben
    go(t())


def test_konfiguration_und_oberflaeche_zusammen(tmp_path):
    async def t():
        async with lab():
            cfgblock = [{"services": ["steam"], "clients": ["192.168.27.0/24"]}]
            async with instance(tmp_path, blocked_services=cfgblock) as (srv, c):
                st, d, _ = await c("GET", "/api/rhiza/services")
                assert d["config_blocks"] == [{"services": ["Steam"], "clients": ["192.168.27.0/24"], "pause": {}}]
                assert next(s for s in d["services"] if s["id"] == "steam")["config"] is True
                await c("PUT", "/api/rhiza/services", {"blocked": ["youtube"], "pause": {}})
                built(srv)
                assert await answer(srv, "store.steampowered.com.", "192.168.27.9") == ["0.0.0.0"]   # Konfig
                assert await answer(srv, "www.youtube.com.", "192.168.27.9") == ["0.0.0.0"]          # Oberfläche
    go(t())


def test_bleibt_nach_neustart_und_braucht_anmeldung(tmp_path):
    async def t():
        async with lab():
            async with instance(tmp_path) as (srv, c):
                await c("PUT", "/api/rhiza/services", {"blocked": ["tiktok"], "pause": {}})
                built(srv)
            async with instance(tmp_path) as (srv, c):
                assert await answer(srv, "www.tiktok.com.") == ["0.0.0.0"]
            async with instance(tmp_path, api_password_hash=hash_password("pw", rounds=1000)) as (srv, c):
                assert (await c("PUT", "/api/rhiza/services", {"blocked": [], "pause": {}}))[0] == 401
                assert (await c("GET", "/api/rhiza/services"))[0] == 401
            async with instance(tmp_path, settings_db="") as (srv, c):
                st, d, _ = await c("GET", "/api/rhiza/services")
                assert d["editable"] is False
                assert (await c("PUT", "/api/rhiza/services", {"blocked": [], "pause": {}}))[0] == 400
    go(t())


def test_eigene_dienste_hersteller(tmp_path):
    """Kategorie „Hersteller“ (19.11.2026): eigene Dienste anlegen, sperren, ändern, löschen.
    Neu = frei (nie automatisch gesperrt), Domains mit Unterdomains, Fehler je Zeile."""
    async def t():
        async with lab():
            async with instance(tmp_path) as (srv, c):
                st, d, _ = await c("POST", "/api/rhiza/services/custom", {"name": "Beispiel AG", "domains": "example.de\n\n# Kommentar\n*.example.de"})
                assert st == 200 and d["id"] == "own_beispiel_ag" and d["rules"] == ["||example.de^"]
                built(srv)
                st, d, _ = await c("GET", "/api/rhiza/services")
                own = next(s for s in d["services"] if s["id"] == "own_beispiel_ag")
                assert own["own"] and own["group"] == "manufacturer" and own["blocked"] is False and "new" not in own
                assert len(d["services"]) == 6 and srv.settings.services()["blocked"] == []
                assert await answer(srv, "www.example.de.") == ["192.0.2.80"]          # neu = frei
                st, d, _ = await c("PUT", "/api/rhiza/services", {"blocked": ["own_beispiel_ag"], "pause": {}})
                assert st == 200
                built(srv)
                assert await answer(srv, "www.example.de.") == ["0.0.0.0"]
                st, d, _ = await c("GET", "/api/rhiza/filter/check?domain=www.example.de")
                assert d["result"] == "blocked" and d["reason"] == "Dienst Beispiel AG"
                # Ändern: andere Domain, Sperre bleibt
                st, d, _ = await c("POST", "/api/rhiza/services/custom", {"id": "own_beispiel_ag", "name": "Beispiel AG", "domains": "tracker.test"})
                assert st == 200
                built(srv)
                assert await answer(srv, "www.example.de.") == ["192.0.2.80"]
                assert srv.settings.services()["blocked"] == ["own_beispiel_ag"]
                # Fehler: Name doppelt, kaputte Zeile, leer
                st, d, _ = await c("POST", "/api/rhiza/services/custom", {"name": "beispiel ag", "domains": "x.test"})
                assert st == 400 and "gibt es schon" in str(d)
                st, d, _ = await c("POST", "/api/rhiza/services/custom", {"name": "Y", "domains": "ok.test\nkaputt$$$unbekannt=1"})
                assert st == 400 and "Zeile 2" in str(d)
                st, d, _ = await c("POST", "/api/rhiza/services/custom", {"name": "Y", "domains": "  \n"})
                assert st == 400
                # Löschen: Sperre fällt mit weg
                st, d, _ = await c("DELETE", "/api/rhiza/services/custom?id=own_beispiel_ag")
                assert st == 200 and srv.settings.services()["blocked"] == [] and srv.settings.custom_services() == []
                built(srv)
                st, d, _ = await c("GET", "/api/rhiza/services")
                assert len(d["services"]) == 5
    go(t())
