"""Filter-Einstellungen über die API (für die Oberfläche): Listen, eigene Regeln, Prüfen."""

import asyncio
import contextlib

from rhiza.api import Api, allowed_checker, hash_password
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from rhiza.web import HttpServer
from tests.lab import lab, lab_config
from tests.test_api import Client
from tests.test_lists import Handler, serve


def go(coro):
    return asyncio.run(coro)


@contextlib.asynccontextmanager
async def instance(tmp_path, **over):
    """Eine Rhiza-Instanz mit API – innerhalb eines laufenden Labs."""
    opts = dict(settings_db=str(tmp_path / "settings.db"), filter_list_dir=str(tmp_path / "lists"),
                local=[{"name": "nas.test", "type": "A", "value": "192.168.5.143"}])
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


@contextlib.asynccontextmanager
async def setup(tmp_path, **over):
    async with lab():
        async with instance(tmp_path, **over) as x:
            yield x


def wait_build(srv):
    if srv.filters.thread is not None:
        srv.filters.thread.join(10)


def test_listen_hinzufuegen_schalten_loeschen(tmp_path):
    web, url = serve()

    async def t():
        async with setup(tmp_path, filter_rules=["||config.test^"]) as (srv, c):
            st, d, _ = await c("GET", "/api/rhiza/filter")
            assert st == 200 and d["editable"] and d["lists"] == [] and d["config_rules"] == ["||config.test^"]
            assert d["own_rules"] == 0 and d["config_rule_count"] == 1      # Konfig zählt nicht als „eigene“
            for bad in ["/etc/passwd", "file:///etc/passwd", "ftp://x/y", "https://a b", ""]:
                st, d, _ = await c("POST", "/api/rhiza/filter/lists", {"address": bad})
                assert st == 400, bad
            st, d, _ = await c("POST", "/api/rhiza/filter/lists", {"address": url, "comment": "Test"})
            assert st == 201 and d["list"]["enabled"] and d["list"]["comment"] == "Test"
            lid = d["list"]["id"]
            assert (await c("POST", "/api/rhiza/filter/lists", {"address": url}))[0] == 400   # doppelt
            wait_build(srv)
            st, d, _ = await c("GET", "/api/rhiza/filter")
            lst = d["lists"][0]
            assert lst["source"] == "ui" and lst["rules"] == 2 and lst["bytes"] > 0 and lst["error"] is None
            assert d["rules_total"] == 3 and not d["building"]
            st, d, _ = await c("GET", "/api/rhiza/filter/check?domain=x.ads.test&client=192.168.5.161")
            assert d["result"] == "blocked" and d["rule"] == "||ads.test^" and d["source"] == url

            st, d, _ = await c("PATCH", f"/api/rhiza/filter/lists/{lid}", {"enabled": False})
            assert st == 200 and d["list"]["enabled"] is False
            wait_build(srv)
            st, d, _ = await c("GET", "/api/rhiza/filter/check?domain=x.ads.test")
            assert d["result"] == "allowed"
            assert (await c("PATCH", f"/api/rhiza/filter/lists/{lid}", {"enabled": "ja"}))[0] == 400
            assert (await c("DELETE", f"/api/rhiza/filter/lists/{lid}"))[0] == 204
            assert (await c("DELETE", f"/api/rhiza/filter/lists/{lid}"))[0] == 404
            assert (await c("PATCH", "/api/rhiza/filter/lists/999", {"enabled": True}))[0] == 404
            assert (await c("GET", "/api/rhiza/filter/lists/1"))[0] == 405
    try:
        go(t())
    finally:
        web.shutdown()


def test_eigene_regeln_und_pruefen(tmp_path):
    async def t():
        async with setup(tmp_path) as (srv, c):
            text = "! Kommentar\n||eigen.test^\n@@||gut.eigen.test^\n||quatsch.test^$third-party\n"
            st, d, _ = await c("PUT", "/api/rhiza/filter/rules", {"text": text})
            assert st == 200 and d["rules"] == 2 and d["skipped"] == 1 and "third-party" in d["warnings"][0]
            wait_build(srv)
            st, d, _ = await c("GET", "/api/rhiza/filter")
            assert d["rules_text"] == text and d["own_rules"] == 2
            check = lambda dom, **q: c("GET", "/api/rhiza/filter/check?domain=" + dom +
                                       "".join(f"&{k}={v}" for k, v in q.items()))
            assert (await check("x.eigen.test"))[1]["result"] == "blocked"
            r = (await check("gut.eigen.test"))[1]
            assert r["result"] == "exception" and r["rule"] == "@@||gut.eigen.test^"
            assert (await check("nas.test"))[1]["result"] == "local"
            assert (await check("frei.test"))[1]["result"] == "allowed"
            assert (await check("frei.test", type="AAAA"))[1]["type"] == "AAAA"
            assert (await check("a%20b"))[0] == 400 and (await check("x.test", client="kaputt"))[0] == 400
            await c("POST", "/api/dns/blocking", {"blocking": False, "timer": 60})
            assert (await check("x.eigen.test"))[1]["result"] == "off"
            assert (await c("PUT", "/api/rhiza/filter/rules", {"text": 5}))[0] == 400
            assert (await c("POST", "/api/rhiza/filter/refresh"))[0] == 202
    go(t())


def test_ohne_settings_db_nur_lesend(tmp_path):
    async def t():
        async with setup(tmp_path, settings_db="", filter_rules=["||x.test^"]) as (srv, c):
            st, d, _ = await c("GET", "/api/rhiza/filter")
            assert st == 200 and d["editable"] is False and d["rules_total"] == 1
            st, d, _ = await c("POST", "/api/rhiza/filter/lists", {"address": "https://example.org/l.txt"})
            assert st == 400 and "settings_db" in d["error"]["hint"]
    go(t())


def test_aenderungen_brauchen_anmeldung(tmp_path):
    async def t():
        async with setup(tmp_path, api_password_hash=hash_password("pw", rounds=1000)) as (srv, c):
            assert (await c("PUT", "/api/rhiza/filter/rules", {"text": "||x^"}))[0] == 401
            assert (await c("POST", "/api/rhiza/filter/lists", {"address": "https://e.org/x"}))[0] == 401
            assert (await c("DELETE", "/api/rhiza/filter/lists/1"))[0] == 401
            assert srv.settings.rules_text() == "" and srv.settings.lists() == []
    go(t())


def test_einstellungen_ueberleben_neustart(tmp_path):
    web, url = serve()

    async def t():
        async with lab():
            async with instance(tmp_path) as (srv, c):
                await c("POST", "/api/rhiza/filter/lists", {"address": url})
                await c("PUT", "/api/rhiza/filter/rules", {"text": "||eigen.test^"})
                wait_build(srv)
            Handler.mode = "fail"                              # Liste jetzt nicht erreichbar
            async with instance(tmp_path) as (srv, c):         # neuer Start, gleiche settings.db
                st, d, _ = await c("GET", "/api/rhiza/filter/check?domain=ads.test")
                assert d["result"] == "blocked"                # aus der gespeicherten Kopie
                assert (await c("GET", "/api/rhiza/filter/check?domain=eigen.test"))[1]["result"] == "blocked"
    try:
        go(t())
    finally:
        web.shutdown()


CATALOG = {"groups": [{"groupId": 1, "groupName": "General"}, {"groupId": 4, "groupName": "Security"}],
           "filters": [
               {"filterKey": "adguard_dns_filter", "filterId": 1, "groupId": 1, "name": "AdGuard DNS filter",
                "description": "Werbung", "homepage": "https://github.com/AdguardTeam/AdGuardSDNSFilter",
                "downloadUrl": "URL1", "deprecated": False, "displayNumber": 1},
               {"filterKey": "hagezi_pro", "filterId": 48, "groupId": 1, "name": "HaGeZi's Pro Blocklist",
                "description": "Pro", "downloadUrl": "URL2", "deprecated": False, "displayNumber": 2},
               {"filterKey": "alt", "filterId": 9, "groupId": 4, "name": "Alt", "downloadUrl": "https://x/alt.txt",
                "deprecated": True},
               {"filterKey": "phishing", "filterId": 30, "groupId": 4, "name": "Phishing Army",
                "downloadUrl": "https://phishing.example/list.txt", "deprecated": False, "displayNumber": 1},
           ]}


def test_katalog_mehrere_hinzufuegen_und_bearbeiten(tmp_path):
    import json

    from rhiza.catalog import Catalog
    web, url = serve()
    url2 = url.replace("liste.txt", "zwei.txt")
    cat = json.loads(json.dumps(CATALOG).replace("URL1", url).replace("URL2", url2))
    (tmp_path / "filters.json").write_text(json.dumps(cat))

    async def t():
        async with lab():
            async with instance(tmp_path, catalog_file=str(tmp_path / "filters.json")) as (srv, c):
                st, d, _ = await c("GET", "/api/rhiza/filter")
                assert [x["key"] for x in d["catalog"]] == ["adguard_dns_filter", "hagezi_pro", "phishing"]  # ohne veraltete
                assert d["catalog"][0]["group"] == "general" and d["catalog"][2]["group"] == "security"
                assert not any(x["added"] for x in d["catalog"])
                body = {"lists": [{"address": url, "name": "AdGuard DNS filter"},
                                  {"address": url2, "name": "HaGeZi's Pro Blocklist", "enabled": False}]}
                st, d, _ = await c("POST", "/api/rhiza/filter/lists", body)
                assert st == 201 and [x["name"] for x in d["lists"]] == ["AdGuard DNS filter", "HaGeZi's Pro Blocklist"]
                assert d["lists"][1]["enabled"] is False
                wait_build(srv)
                st, d, _ = await c("GET", "/api/rhiza/filter")
                assert [x["added"] for x in d["catalog"]] == [True, True, False]
                rows = {x["name"]: x for x in d["lists"]}
                assert rows["AdGuard DNS filter"]["rules"] == 2 and rows["HaGeZi's Pro Blocklist"]["rules"] == 0
                assert len(Handler.hits) == 1                                   # deaktivierte nicht geladen
                assert (await c("POST", "/api/rhiza/filter/lists", body))[0] == 400   # doppelt: nichts angelegt
                assert len((await c("GET", "/api/rhiza/filter"))[1]["lists"]) == 2
                lid = rows["AdGuard DNS filter"]["id"]
                st, d, _ = await c("PATCH", f"/api/rhiza/filter/lists/{lid}", {"name": "Mein Name"})
                assert st == 200 and d["list"]["name"] == "Mein Name"
                assert (await c("PATCH", f"/api/rhiza/filter/lists/{lid}", {"address": "ftp://x"}))[0] == 400
                assert (await c("PATCH", f"/api/rhiza/filter/lists/{lid}", {"address": url2}))[0] == 400  # gibt's schon
                assert (await c("PATCH", f"/api/rhiza/filter/lists/{lid}", {"name": 5}))[0] == 400
    try:
        go(t())
    finally:
        web.shutdown()
    assert Catalog("", str(tmp_path / "filters.json")).items()[0]["homepage"].startswith("https://github.com")


def test_liste_aus_konfiguration_nicht_doppelt(tmp_path):
    async def t():
        async with lab():
            async with instance(tmp_path, filter_lists=["http://127.0.0.1:9/l.txt"],
                                filter_list_dir=str(tmp_path / "l")) as (srv, c):
                st, d, _ = await c("POST", "/api/rhiza/filter/lists", {"address": "http://127.0.0.1:9/l.txt"})
                assert st == 400 and "Konfiguration" in d["error"]["hint"]
    go(t())
