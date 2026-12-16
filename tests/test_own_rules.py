"""Eigene Regeln je Standard/Gruppe/Gerät (18.11.2026): Vorrang Gerät > Gruppe/Standard > Listen/Dienste,
Sperren/Freigeben aus dem Query-Log (eine Zeile dazu, Gegenteil raus)."""

import asyncio

from tests.test_api import api_setup, dns_ask

KIND, ELTERN, GAST = "192.168.27.9", "192.168.5.161", "192.168.13.14"


def ips(r):
    return [rd.to_text() for rr in r.answer for rd in rr if rr.rdtype == 1]


def test_eigene_regeln_je_gruppe_und_geraet(tmp_path):
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            st, kinder, _ = await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"]})
            gk = f"group:{kinder['id']}"
            # ungültige Ziele / Domains
            for bad in [{"target": "alle", "text": ""}, {"target": "group:999", "text": ""},
                        {"target": "client:kein", "text": ""}, {"target": "standard", "text": 5}]:
                assert (await c("PUT", "/api/rhiza/filter/own", bad))[0] == 400, bad
            assert (await c("POST", "/api/rhiza/filter/own/rule", {"target": "standard", "domain": "a b", "action": "block"}))[0] == 400
            assert (await c("POST", "/api/rhiza/filter/own/rule", {"target": "standard", "domain": "x.de", "action": "weg"}))[0] == 400

            # Gruppe sperrt www.example.de – nur für Kinder
            assert ips(await dns_ask(srv, "www.example.de.", KIND)) != ["0.0.0.0"]
            st, d, _ = await c("PUT", "/api/rhiza/filter/own", {"target": gk, "text": "||example.de^\n! Kommentar\n"})
            assert st == 200 and d["rules"] == 1 and d["label"] == "Gruppe Kinder"
            assert ips(await dns_ask(srv, "www.example.de.", KIND)) == ["0.0.0.0"]
            assert ips(await dns_ask(srv, "www.example.de.", ELTERN)) != ["0.0.0.0"]
            st, d, _ = await c("GET", f"/api/rhiza/filter/check?domain=www.example.de&client={KIND}")
            assert d["result"] == "blocked" and d["reason"] == "Eigene Regel (Gruppe Kinder)" and d["rule"] == "||example.de^"

            # Gerät gibt frei – schlägt Gruppe und die Liste (blocked.test steht in filter_rules)
            st, d, _ = await c("POST", "/api/rhiza/filter/own/rule", {"target": f"client:{KIND}", "domain": "www.example.de", "action": "allow"})
            assert st == 200 and d["rule"] == "@@||www.example.de^"
            assert ips(await dns_ask(srv, "www.example.de.", KIND)) != ["0.0.0.0"]
            await c("POST", "/api/rhiza/filter/own/rule", {"target": f"client:{ELTERN}", "domain": "blocked.test", "action": "allow"})
            assert ips(await dns_ask(srv, "blocked.test.", ELTERN)) != ["0.0.0.0"]
            assert ips(await dns_ask(srv, "blocked.test.", GAST)) == ["0.0.0.0"]

            # Standard sperrt – gilt für Geräte ohne Gruppe, nicht für Kinder
            await c("POST", "/api/rhiza/filter/own/rule", {"target": "standard", "domain": "example.de", "action": "block"})
            assert ips(await dns_ask(srv, "example.de.", GAST)) == ["0.0.0.0"]
            r = await dns_ask(srv, "example.de.", GAST)
            assert any("Eigene Regel (Standard)" in o.text for o in r.options if hasattr(o, "text"))

            # Gegenteil ersetzt die Zeile, doppelt wird nicht angelegt
            for _ in range(2):
                await c("POST", "/api/rhiza/filter/own/rule", {"target": f"client:{KIND}", "domain": "www.example.de", "action": "block"})
            st, d, _ = await c("GET", f"/api/rhiza/filter/own?client={KIND}")
            by = {x["target"]: x for x in d["targets"]}
            assert by[f"client:{KIND}"]["text"].split() == ["||www.example.de^"]
            assert by[f"client:{KIND}"]["label"] == f"Gerät {KIND}" and by[gk]["rules"] == 1
            assert d["for_client"] == {"client": f"client:{KIND}", "name": None, "group": gk, "group_label": "Gruppe Kinder"}
            # leeren = Ziel weg
            await c("PUT", "/api/rhiza/filter/own", {"target": f"client:{ELTERN}", "text": "  \n"})
            st, d, _ = await c("GET", "/api/rhiza/filter/own")
            assert f"client:{ELTERN}" not in {x["target"] for x in d["targets"]}
            assert ips(await dns_ask(srv, "blocked.test.", ELTERN)) == ["0.0.0.0"]
    asyncio.run(t())
