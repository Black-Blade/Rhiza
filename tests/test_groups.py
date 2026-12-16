"""Clients & Gruppen: Zuordnung, Listen-Auswahl, Filter aus, Dienste und Länder je Gruppe (sonst Standard)."""

import asyncio

import dns.rdatatype

from rhiza.groups import ClientGroups, normalize_members
from tests.mmdbwriter import place, write as write_mmdb
from tests.test_api import api_setup, dns_ask
from tests.test_services import write as write_services

KIND, ELTERN, ANDERE = "192.168.27.14", "192.168.27.9", "192.168.5.47"


def go(coro):
    return asyncio.run(coro)


def ips(r):
    return [x.to_text() for rr in r.answer if rr.rdtype == dns.rdatatype.A for x in rr]


def test_zuordnung_genauestes_netz_gewinnt():
    g = ClientGroups([{"id": 1, "name": "Kinder", "members": ["192.168.27.0/24"]},
                      {"id": 2, "name": "Eltern", "members": ["192.168.27.9", "2001:db8::5"]},
                      {"id": 3, "name": "LAN", "members": ["192.168.0.0/16"]}])
    name = lambda ip: (g.lookup(ip)[0] or {"name": "Standard"})["name"]
    assert name(ELTERN) == "Eltern" and g.lookup(ELTERN)[1] == "IP"
    assert name(KIND) == "Kinder" and g.lookup(KIND)[1] == "Subnetz"
    assert name("192.168.13.1") == "LAN" and name("10.0.0.1") == "Standard" and name(None) == "Standard"
    assert name("::ffff:192.168.27.9") == "Eltern" and name("2001:db8::5") == "Eltern"
    assert normalize_members(["192.168.27.58/24", " 192.168.5.161 ", "", "192.168.27.0/24"]) == ["192.168.27.0/24", "192.168.5.161"]
    try:
        normalize_members(["tablet"])
        raise AssertionError("Name statt IP muss scheitern")
    except ValueError as e:
        assert "keine IP-Adresse" in str(e)


def setup(tmp_path, **more):
    liste = tmp_path / "liste.txt"
    liste.write_text("||www.example.de^\n")
    mmdb = str(tmp_path / "geo.mmdb")
    write_mmdb(mmdb, [("192.0.2.0/24", place("RU", "Russland", "Moscow", 55.75, 37.62, False))])
    kw = dict(settings_db=str(tmp_path / "s.db"), filter_lists=[str(liste)], services_file=write_services(tmp_path),
              geoip_file=mmdb, geoip_url="")
    kw.update(more)
    return kw, str(liste)


def built(srv):
    if srv.services.thread is not None:
        srv.services.thread.join(5)


def test_gruppen_api_zuordnung_und_filter_aus(tmp_path):
    async def t():
        kw, liste = setup(tmp_path)
        async with api_setup(tmp_path, **kw) as (srv, c):
            assert ips(await dns_ask(srv, "www.example.de.", KIND)) == ["0.0.0.0"]          # Liste gilt für alle
            for bad in [{"name": "Standard", "members": []}, {"name": "", "members": []},
                        {"name": "X", "members": ["kein-netz"]}, {"name": "X", "members": [], "lists_except": ["/nix"]},
                        {"name": "X", "members": [], "filtering": "nein"}, {"name": "X", "members": [], "pause": {"mon": "15-19"}},
                        {"name": "X", "members": [], "services_except": ["gibtsnicht"]},
                        {"name": "X", "members": [], "countries_except": ["Russland"]}]:
                assert (await c("POST", "/api/rhiza/groups", bad))[0] == 400, bad
            st, kinder, _ = await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"]})
            assert st == 201 and kinder["lists_except"] == [] and kinder["pause"] is None
            assert (await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": []}))[0] == 400   # doppelt
            st, server, _ = await c("POST", "/api/rhiza/groups", {"name": "Server", "members": []})
            st, d, _ = await c("PUT", "/api/rhiza/clients/group", {"ip": ELTERN, "group": server["id"]})
            assert d["group_name"] == "Server" and d["how"] == "IP"
            assert ips(await dns_ask(srv, "www.example.de.", ELTERN)) == ["0.0.0.0"]          # auch Server: alles gilt
            await c("PATCH", f"/api/rhiza/groups/{kinder['id']}", {"filtering": False})
            assert ips(await dns_ask(srv, "blocked.test.", KIND)) != ["0.0.0.0"]
            st, d, _ = await c("GET", f"/api/rhiza/filter/check?domain=blocked.test&client={KIND}")
            assert d["result"] == "off" and "Kinder" in d["reason"]
            st, d, _ = await c("GET", "/api/rhiza/clients")
            by = {x["ip"]: x for x in d["clients"]}
            assert by[ELTERN]["group_name"] == "Server" and by[KIND]["how"] == "Subnetz"
            st, d, _ = await c("PUT", "/api/rhiza/clients/group", {"ip": ELTERN, "group": None})
            assert d["group_name"] == "Kinder"
            assert (await c("DELETE", f"/api/rhiza/groups/{server['id']}"))[0] == 204
            assert (await c("DELETE", f"/api/rhiza/groups/{server['id']}"))[0] == 404
    go(t())


def test_ausnahmen_listen(tmp_path):
    """Negative Logik: Liste gilt für alle; ausgenommen werden Standard, Gruppen, einzelne Geräte."""
    async def t():
        kw, liste = setup(tmp_path)
        async with api_setup(tmp_path, **kw) as (srv, c):
            st, kinder, _ = await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"]})
            await dns_ask(srv, "a.example.", ANDERE)
            st, d, _ = await c("GET", f"/api/rhiza/targets?kind=list&id={liste}")
            assert d["standard"] is False and d["groups"][0]["except"] is False               # niemand ausgenommen
            # Gerät KIND ausnehmen
            await c("PUT", "/api/rhiza/targets", {"kind": "list", "id": liste, "standard": False, "groups": [], "clients": [KIND]})
            assert ips(await dns_ask(srv, "www.example.de.", KIND)) == ["192.0.2.80"]
            assert ips(await dns_ask(srv, "www.example.de.", "192.168.27.24")) == ["0.0.0.0"]
            assert ips(await dns_ask(srv, "blocked.test.", KIND)) == ["0.0.0.0"]               # Konfig-Regeln immer
            # Standard ausnehmen, Kinder nicht
            await c("PUT", "/api/rhiza/targets", {"kind": "list", "id": liste, "standard": True, "groups": [], "clients": []})
            assert ips(await dns_ask(srv, "www.example.de.", ANDERE)) == ["192.0.2.80"]
            assert ips(await dns_ask(srv, "www.example.de.", KIND)) == ["0.0.0.0"]
            # Gruppe über ihren Dialog ausnehmen
            await c("PATCH", f"/api/rhiza/groups/{kinder['id']}", {"lists_except": [liste]})
            assert ips(await dns_ask(srv, "www.example.de.", KIND)) == ["192.0.2.80"]
            st, d, _ = await c("GET", "/api/rhiza/filter")
            assert d["lists"][0]["except"] == {"standard": True, "groups": ["Kinder"], "clients": 0}
            st, d, _ = await c("GET", f"/api/rhiza/targets?kind=list&id={liste}")
            by = {x["ip"]: x for x in d["clients"]}
            assert by[KIND]["via_group"] is True and by[ANDERE]["via_group"] is True
    go(t())


def test_ausnahmen_dienste_und_zeitplan(tmp_path):
    async def t():
        kw, _ = setup(tmp_path)
        async with api_setup(tmp_path, **kw) as (srv, c):
            await c("PUT", "/api/rhiza/services", {"blocked": ["youtube", "tiktok"], "pause": {}})      # gilt für alle
            st, kinder, _ = await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"]})
            built(srv)
            assert ips(await dns_ask(srv, "www.youtube.com.", KIND)) == ["0.0.0.0"]
            await c("PUT", "/api/rhiza/targets", {"kind": "service", "id": "youtube", "standard": True,
                                                  "groups": [], "clients": [KIND]})
            built(srv)
            assert ips(await dns_ask(srv, "www.youtube.com.", KIND)) != ["0.0.0.0"]            # Gerät ausgenommen
            assert ips(await dns_ask(srv, "www.youtube.com.", ANDERE)) != ["0.0.0.0"]          # Standard ausgenommen
            assert ips(await dns_ask(srv, "www.youtube.com.", "192.168.27.24")) == ["0.0.0.0"] # Kinder nicht
            assert ips(await dns_ask(srv, "www.tiktok.com.", KIND)) == ["0.0.0.0"]             # nur YouTube ausgenommen
            await c("PATCH", f"/api/rhiza/groups/{kinder['id']}", {"services_except": ["tiktok"], "pause": {"all": "00:00-24:00"}})
            built(srv)
            assert ips(await dns_ask(srv, "www.tiktok.com.", "192.168.27.24")) != ["0.0.0.0"]
            assert ips(await dns_ask(srv, "www.youtube.com.", "192.168.27.24")) != ["0.0.0.0"]  # Zeitplan: ruht immer
            st, d, _ = await c("GET", "/api/rhiza/services")
            yt = next(s for s in d["services"] if s["id"] == "youtube")
            assert yt["except"] == {"standard": True, "groups": [], "clients": 1}
            steam = next(s for s in d["services"] if s["id"] == "steam")
            assert steam["blocked"] is False and steam["except"]["clients"] == 0             # Info da, Oberfläche zeigt sie nur bei gesperrt
    go(t())


def test_ausnahmen_laender(tmp_path):
    async def t():
        kw, liste = setup(tmp_path)
        async with api_setup(tmp_path, **kw) as (srv, c):
            st, kinder, _ = await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"],
                                                                  "lists_except": [liste]})
            await c("PUT", "/api/rhiza/targets", {"kind": "list", "id": liste, "standard": True, "groups": [kinder["id"]], "clients": []})
            await c("PUT", "/api/rhiza/geo", {"blocked": ["RU"]})                              # gilt für alle
            assert ips(await dns_ask(srv, "www.example.de.", KIND)) == ["0.0.0.0"]
            assert ips(await dns_ask(srv, "www.example.de.", ANDERE)) == ["0.0.0.0"]
            await c("PUT", "/api/rhiza/targets", {"kind": "country", "id": "ru", "standard": False,
                                                  "groups": [], "clients": [KIND]})
            assert ips(await dns_ask(srv, "www.example.de.", KIND)) == ["192.0.2.80"]          # Gerät ausgenommen
            assert ips(await dns_ask(srv, "www.example.de.", "192.168.27.24")) == ["0.0.0.0"]
            await c("PATCH", f"/api/rhiza/groups/{kinder['id']}", {"countries_except": ["ru"]})
            assert ips(await dns_ask(srv, "www.example.de.", "192.168.27.24")) == ["192.0.2.80"]
            assert ips(await dns_ask(srv, "www.example.de.", ANDERE)) == ["0.0.0.0"]
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=ziele")
            ru = next(x for x in d["countries"] if x["cc"] == "RU")
            assert ru["except"] == {"standard": False, "groups": ["Kinder"], "clients": 1}
            assert (await c("PUT", "/api/rhiza/geo", {"blocked": ["DE"]}))[0] == 400
            for bad in [{"kind": "x", "id": "RU"}, {"kind": "country", "id": "Russland"},
                        {"kind": "list", "id": "/gibts/nicht"}, {"kind": "country", "id": "RU", "groups": [999]},
                        {"kind": "country", "id": "RU", "clients": ["kein-ip"]}, {"kind": "country", "id": "RU", "standard": "ja"}]:
                assert (await c("PUT", "/api/rhiza/targets", bad))[0] == 400, bad
    go(t())


def test_zeitliche_ausnahmen_je_dienst(tmp_path):
    """Untermenü je Dienst: wer (alle, Standard, Gruppe, Gerät) ist wann für genau diesen Dienst frei."""
    import datetime as dt

    async def t():
        kw, _ = setup(tmp_path)
        async with api_setup(tmp_path, **kw) as (srv, c):
            srv.services.now = lambda: dt.datetime(2026, 11, 2, 17, 0)               # Montag 17:00
            await c("PUT", "/api/rhiza/services", {"blocked": ["youtube", "tiktok"], "pause": {}})
            st, kinder, _ = await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"]})
            built(srv)
            yt = "www.youtube.com."
            assert ips(await dns_ask(srv, yt, KIND)) == ["0.0.0.0"]
            st, d, _ = await c("PUT", "/api/rhiza/services/times", {"service": "youtube", "times": [
                {"target": f"group:{kinder['id']}", "pause": {"mon": "16:00-18:00"}},
                {"target": f"client:{ANDERE}", "pause": {"all": "20:00-21:00"}}]})
            assert st == 200 and len(d["times"]) == 2
            assert ips(await dns_ask(srv, yt, KIND)) != ["0.0.0.0"]                   # Kinder: Mo 16–18 frei
            assert ips(await dns_ask(srv, "www.tiktok.com.", KIND)) == ["0.0.0.0"]    # nur YouTube
            assert ips(await dns_ask(srv, yt, ANDERE)) == ["0.0.0.0"]                 # Gerät erst ab 20 Uhr
            srv.services.now = lambda: dt.datetime(2026, 11, 2, 20, 30)
            assert ips(await dns_ask(srv, yt, ANDERE)) != ["0.0.0.0"]
            assert ips(await dns_ask(srv, yt, KIND)) == ["0.0.0.0"]
            assert ips(await dns_ask(srv, yt, "192.168.5.159")) == ["0.0.0.0"]         # anderes Gerät ohne Gruppe
            await c("PUT", "/api/rhiza/services/times", {"service": "tiktok", "times": [
                {"target": "all", "pause": {"all": ["20:00-22:00"]}}]})
            assert ips(await dns_ask(srv, "www.tiktok.com.", "192.168.5.159")) != ["0.0.0.0"]
            st, d, _ = await c("GET", "/api/rhiza/services")
            by = {s["id"]: s for s in d["services"]}
            assert by["tiktok"]["times"] == [{"target": "all", "pause": {"all": ["20:00-22:00"]}}]
            assert by["youtube"]["times"][0]["pause"] == {"mon": ["16:00-18:00"]}
            assert by["steam"]["times"] == []
            assert any(g["label"] == "Kinder" for g in d["time_choices"]["groups"])
            ok = {"service": "tiktok", "times": [{"target": "all", "pause": {"mon": "16:00-18:00"}},     # grenzt an: gültig
                                                 {"target": "all", "pause": {"mon": "18:00-20:00"}},
                                                 {"target": f"group:{kinder['id']}", "pause": {"mon": "17:00-19:00"}}]}
            assert (await c("PUT", "/api/rhiza/services/times", ok))[0] == 200     # anderes Ziel darf sich überschneiden
            ende = {"service": "tiktok", "times": [{"target": "all", "pause": {"mon": "22:00-24:00", "tue": "00:00-06:00"}}]}
            assert (await c("PUT", "/api/rhiza/services/times", ende))[0] == 200   # über Mitternacht = zwei Zeiten
            await c("PUT", "/api/rhiza/services/times", {"service": "tiktok", "times": []})       # löschen
            assert ips(await dns_ask(srv, "www.tiktok.com.", "192.168.5.159")) == ["0.0.0.0"]
            for bad in [{"service": "gibtsnicht", "times": []}, {"service": "youtube", "times": "x"},
                        {"service": "youtube", "times": [{"target": "group:999", "pause": {"all": "10:00-11:00"}}]},
                        {"service": "youtube", "times": [{"target": "client:kein", "pause": {"all": "10:00-11:00"}}]},
                        {"service": "youtube", "times": [{"target": "all", "pause": {"xyz": "10:00-11:00"}}]},
                        {"service": "youtube", "times": [{"target": "all", "pause": {"all": "25:00-26:00"}}]},
                        {"service": "youtube", "times": [{"target": "all", "pause": {"all": "10:00-10:00"}}]},
                        {"service": "youtube", "times": [{"target": "all", "pause": {"mon": "16:00-18:00"}},     # überschneidet
                                                         {"target": "all", "pause": {"all": "17:00-19:00"}}]},
                        {"service": "youtube", "times": [{"target": "all", "pause": {"mon": "22:00-06:00"}}]},  # bis vor von
                        {"service": "youtube", "times": [{"target": "all", "pause": {"all": "02:00-00:00"}}]}]:
                assert (await c("PUT", "/api/rhiza/services/times", bad))[0] == 400, bad
    go(t())


def test_reihenfolge_frei_ausnahme_zeit(tmp_path):
    """Reihenfolge: frei -> Ausnahme (Gerät, Gruppe) -> Zeit (Gerät, Gruppe). Eine Ausnahme macht
    immer frei – eigene Zeiten schränken sie nicht ein; Zeiten machen nur zusätzlich frei."""
    import datetime as dt

    async def t():
        kw, _ = setup(tmp_path)
        async with api_setup(tmp_path, **kw) as (srv, c):
            srv.services.now = lambda: dt.datetime(2026, 11, 2, 12, 0)               # Montag 12:00
            await c("PUT", "/api/rhiza/services", {"blocked": ["youtube"], "pause": {}})
            st, kinder, _ = await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"]})
            yt, kind2 = "www.youtube.com.", "192.168.27.24"
            await c("PUT", "/api/rhiza/services/times", {"service": "youtube", "times": [
                {"target": f"client:{KIND}", "pause": {"all": "16:00-18:00"}},
                {"target": f"group:{kinder['id']}", "pause": {"all": "16:00-18:00"}}]})
            built(srv)
            assert ips(await dns_ask(srv, yt, KIND)) == ["0.0.0.0"]                   # 12 Uhr: nur Zeit -> gesperrt
            await c("PUT", "/api/rhiza/targets", {"kind": "service", "id": "youtube", "standard": False,
                                                  "groups": [], "clients": [KIND]})
            built(srv)
            assert ips(await dns_ask(srv, yt, KIND)) != ["0.0.0.0"]                   # Gerät ausgenommen schlägt Zeit
            assert ips(await dns_ask(srv, yt, kind2)) == ["0.0.0.0"]                  # Rest der Gruppe: Zeit
            await c("PUT", "/api/rhiza/targets", {"kind": "service", "id": "youtube", "standard": False,
                                                  "groups": [kinder["id"]], "clients": []})
            built(srv)
            assert ips(await dns_ask(srv, yt, kind2)) != ["0.0.0.0"]                  # Gruppe ausgenommen schlägt Zeit
            assert ips(await dns_ask(srv, yt, KIND)) != ["0.0.0.0"]                   # Gerät erbt Ausnahme der Gruppe
            assert ips(await dns_ask(srv, yt, ANDERE)) == ["0.0.0.0"]                 # Standard: gesperrt
            st, d, _ = await c("GET", "/api/rhiza/services")
            y = next(s for s in d["services"] if s["id"] == "youtube")
            assert y["except_targets"] == [f"group:{kinder['id']}"]
            cl = {x["ip"]: x for x in d["time_choices"]["clients"]}
            assert cl[KIND]["group_target"] == f"group:{kinder['id']}" and cl[ANDERE]["group_target"] == "standard"
    go(t())


def test_neue_dienste_werden_gleich_gesperrt(tmp_path):
    """05.11.2026: kommt ein Dienst neu in die Dienste-Liste, ist er erst einmal gesperrt. Beim ersten Mal
    merkt sich Rhiza nur den Stand – die bisherige Auswahl bleibt."""
    import copy
    from tests.test_services import SERVICES

    async def t():
        kw, _ = setup(tmp_path)
        async with api_setup(tmp_path, **kw) as (srv, c):
            st = srv.settings
            assert set(st.services()["known"]) == {"youtube", "tiktok", "steam", "anbieter", "private_relay"}
            await c("PUT", "/api/rhiza/services", {"blocked": ["youtube"], "pause": {}})
            built(srv)
            assert ips(await dns_ask(srv, "www.tiktok.com.", KIND)) != ["0.0.0.0"]          # bekannt + frei: bleibt frei
            data = copy.deepcopy(SERVICES)
            data["blocked_services"].append({"id": "neuapp", "name": "NeuApp", "group": "social_network",
                                             "icon_svg": "<svg/>", "rules": ["||neuapp.example^"]})
            with srv.services._lock:                                                           # wie _refresh_bg
                srv.services._build(data)                                                      # Liste wurde erneuert
            built(srv)
            assert ips(await dns_ask(srv, "www.neuapp.example.", KIND)) == ["0.0.0.0"]        # neu -> gesperrt
            assert "neuapp" in st.services()["blocked"] and "neuapp" in st.services()["known"]
            assert ips(await dns_ask(srv, "www.tiktok.com.", KIND)) != ["0.0.0.0"]
            st_, d, _ = await c("GET", "/api/rhiza/services")
            neu = next(s for s in d["services"] if s["id"] == "neuapp")
            assert neu["blocked"] is True and neu.get("new")
            assert "new" not in next(s for s in d["services"] if s["id"] == "tiktok")
            # freigeben bleibt freigegeben – auch wenn die Liste erneut geladen wird
            await c("PUT", "/api/rhiza/services", {"blocked": ["youtube"], "pause": {}})
            built(srv)
            with srv.services._lock:
                srv.services._build(data)
            built(srv)
            assert ips(await dns_ask(srv, "www.neuapp.example.", KIND)) != ["0.0.0.0"]
    go(t())
