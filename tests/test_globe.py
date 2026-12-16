"""Erdkugel live: Antworten aus dem Protokoll, Fragen nach draußen aus dem Ring, Anycast-Prüfung, Länder-Sperre."""

import asyncio
import time

import dns.rrset

from rhiza import geoview
from rhiza.querylog import QueryLog
from tests.test_api import api_setup


class FakeGeo:
    PLACES = {"8.8.8.8": ("US", "USA", "Mountain View", 37.4, -122.1, False),
              "193.99.144.85": ("DE", "Deutschland", "Hannover", 52.4, 9.7, True)}

    def locate(self, ip):
        return self.PLACES.get(ip)


def test_live(tmp_path):
    ql = QueryLog(str(tmp_path / "q.db"))
    now = time.time()
    a = lambda ip: [dns.rrset.from_text("x.", 60, "IN", "A", ip)]
    ql.add("192.168.5.161", "www.heise.de", 1, "upstream", 0, a("193.99.144.85"), 30.0)
    ql.add("192.168.5.161", "privat.x", 1, "cache", 0, a("192.168.13.237"), 1.0)        # ohne Ort -> weg
    ql.add("192.168.5.23", "ads.x", 1, "blocked", 0, a("0.0.0.0"), 1.0)                # Filter -> weg
    ql.add("192.168.5.189", "yandex.ru", 1, "geo", 0, a("0.0.0.0"), 1.0, "Land gesperrt: RU")
    ql.flush()
    home = {"lat": 48.78, "lon": 9.18}
    ns = [(1, now, "8.8.8.8", 0.012), (2, now, "193.99.144.85", 0.02), (3, now, "8.8.8.8", 0.2)]
    out = geoview.live(ql, FakeGeo(), home, None, ns, now)
    assert [(e["name"], e["status"]) for e in out["answers"]] == [("www.heise.de", "upstream"), ("yandex.ru", "geo")]
    assert out["answers"][1]["cc"] == "RU" and out["answers"][0]["city"] == "Hannover"
    assert [e["anycast"] for e in out["ns"]] == [True, False, False]     # 12 ms nach Kalifornien geht nicht
    assert out["last_id"] == 4
    assert geoview.live(ql, FakeGeo(), home, out["last_id"], [], now)["answers"] == []


def test_api(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, cl):
            srv._on_upstream("8.8.8.8", 0.01)
            st, d, _ = await cl("GET", "/api/rhiza/globe")
            assert st == 200 and d["seq"] == 1 and d["answers"] == [] and "last_id" in d
            st, d, _ = await cl("GET", f"/api/rhiza/globe?after={d['last_id']}&seq=1")
            assert st == 200 and d["ns"] == []
            assert (await cl("GET", "/api/rhiza/globe?after=x"))[0] == 400
    asyncio.run(t())
