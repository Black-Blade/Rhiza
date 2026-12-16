"""Zeitfilter (Schritt 3): Sperrzeiten für Gruppen und Geräte – in der Zeit ist das Internet gesperrt,
das Heimnetz bleibt wahlweise erreichbar."""

import asyncio
import datetime as dt

import dns.rdatatype

from tests.lab import PORT
from tests.test_api import api_setup, dns_ask

KIND, KIND2, ELTERN = "192.168.27.14", "192.168.27.24", "192.168.5.47"
MO = dt.datetime(2026, 11, 2)                                 # Montag


def go(coro):
    return asyncio.run(coro)


def addrs(r):
    return sorted(x.to_text() for rr in r.answer if rr.rdtype == dns.rdatatype.A for x in rr)


def at(srv, h, m=0):
    srv.services = None                                       # Uhr des Zeitfilters ohne Dienste-Liste
    srv.now = lambda: MO.replace(hour=h, minute=m)


def test_zeitfilter_gruppe_und_geraet(tmp_path):
    async def t():
        fwd = {"localdomain": f"127.0.0.70:{PORT}"}
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db"), forward_zones=fwd) as (srv, c):
            st, kinder, _ = await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"]})
            g = f"group:{kinder['id']}"
            st, d, _ = await c("PUT", "/api/rhiza/curfew", {"times": [
                {"target": g, "pause": {"all": ["21:00-24:00", "00:00-07:00"]}},
                {"target": f"client:{ELTERN}", "pause": {"sun": "12:00-13:00"}}]})
            assert st == 200 and d["home"] is True and len(d["times"]) == 2
            at(srv, 12)                                              # Mo 12:00: frei
            assert addrs(await dns_ask(srv, "www.example.de.", KIND)) == ["192.0.2.80"]
            at(srv, 22)                                              # Mo 22:00: Kinder gesperrt
            r = await dns_ask(srv, "www.example.de.", KIND2)
            assert addrs(r) == ["0.0.0.0"]
            assert addrs(await dns_ask(srv, "www.example.de.", ELTERN)) == ["192.0.2.80"]     # andere nicht
            assert addrs(await dns_ask(srv, "tablet.localdomain.", KIND)) == ["192.168.5.133"]  # Heimnetz bleibt
            at(srv, 6, 59)
            assert addrs(await dns_ask(srv, "www.example.de.", KIND)) == ["0.0.0.0"]
            at(srv, 7, 0)
            assert addrs(await dns_ask(srv, "www.example.de.", KIND)) == ["192.0.2.80"]
            # Abfrageprotokoll + Filter-Prüfung + „jetzt gesperrt“
            at(srv, 22)
            st, d, _ = await c("GET", f"/api/rhiza/filter/check?domain=www.example.de&client={KIND}")
            assert d["result"] == "blocked" and d["reason"] == "Zeitfilter: Sperrzeit (Gruppe Kinder)"
            st, d, _ = await c("GET", "/api/rhiza/curfew")
            assert [a["label"] for a in d["active"]] == ["Kinder"]
            # Heimnetz auch sperren
            await c("PUT", "/api/rhiza/curfew", {"home": False})
            assert addrs(await dns_ask(srv, "tablet.localdomain.", KIND)) == ["0.0.0.0"]
            # Umschreibung (Schritt 2) geht vor dem Zeitfilter
            await c("POST", "/api/rhiza/rewrites", {"name": "schule.example", "answer": {"type": "ip", "values": ["192.168.5.14"]},
                                                    "targets": [g]})
            assert addrs(await dns_ask(srv, "schule.example.", KIND)) == ["192.168.5.14"]
            # „Sperre aus“ schaltet auch den Zeitfilter ab
            srv.set_blocking(False)
            assert addrs(await dns_ask(srv, "www.example.de.", KIND)) == ["192.0.2.80"]
            srv.set_blocking(True)
            # Gültigkeit
            for bad in [{"times": [{"target": "all", "pause": {"all": "10:00-11:00"}}]},          # alle: nicht hier
                        {"times": [{"target": "group:999", "pause": {"all": "10:00-11:00"}}]},
                        {"times": [{"target": g, "pause": {"all": "22:00-06:00"}}]},              # bis vor von
                        {"times": [{"target": g, "pause": {"mon": "10:00-12:00"}},
                                   {"target": g, "pause": {"all": "11:00-13:00"}}]},              # überschneidet
                        {"home": "ja"}]:
                assert (await c("PUT", "/api/rhiza/curfew", bad))[0] == 400, bad
    go(t())
