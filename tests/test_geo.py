"""Weltkarte: eigener MMDB-Leser, Länder-Sperre, Auswertung DNS-Server/Antwort-Ziele, Anycast-Prüfung."""

import asyncio

import dns.edns
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from rhiza.geoip import MMDB, GeoIP
from rhiza.geoview import distance_km
from rhiza.resolver import Answer
from tests.mmdbwriter import place, write
from tests.test_api import api_setup, dns_ask

HEIM = (48.78, 9.18)
ENTRIES = [
    ("192.0.2.0/24", place("RU", "Russland", "Moscow (Zentrum)", 55.75, 37.62, False)),
    ("198.51.100.0/24", place("DE", "Deutschland", "Frankfurt am Main (Innenstadt I)", 50.11, 8.68, True)),
    ("127.0.0.20/32", place("DE", "Deutschland", "Stuttgart", 48.78, 9.18, True)),      # de.-Server: nah, passt
    ("127.0.0.0/8", place("US", "USA", "Lakeside", 32.82, -97.49, False)),            # sonst: „USA“, aber < 1 ms
    ("2001:db8::/32", place("NL", "Niederlande", "Amsterdam", 52.37, 4.9, True)),
]


def go(coro):
    return asyncio.run(coro)


def mmdb(tmp_path) -> str:
    path = str(tmp_path / "geo.mmdb")
    write(path, ENTRIES)
    return path


def test_mmdb_leser(tmp_path):
    db = MMDB(mmdb(tmp_path))
    assert db.meta["database_type"] == "Rhiza-Test" and db.record_size == 24
    assert db.lookup("192.0.2.80")["country"]["iso_code"] == "RU"
    assert db.lookup("::ffff:192.0.2.1")["country"]["iso_code"] == "RU"            # IPv4-mapped
    assert db.lookup("127.0.0.20")["city"]["names"]["en"] == "Stuttgart"            # längster Präfix
    assert db.lookup("127.0.0.21")["country"]["iso_code"] == "US"
    assert db.lookup("2001:db8::1")["country"]["iso_code"] == "NL"
    assert db.lookup("10.0.0.1") is None and db.lookup("2a00::1") is None
    g = GeoIP(str(tmp_path / "geo.mmdb"), url="")
    assert g.locate("198.51.100.9") == ("DE", "Deutschland", "Frankfurt am Main (Innenstadt I)", 50.11, 8.68, True)
    assert g.locate("192.168.5.1") is None


def test_entfernung():
    assert 140 < distance_km(*HEIM, 50.11, 8.68) < 165              # Stuttgart–Frankfurt ~ 153 km Luftlinie
    assert 2000 < distance_km(*HEIM, 55.75, 37.62) < 2150           # Moskau ~ 2.067 km


def setup_kw(tmp_path):
    return dict(geoip_file=mmdb(tmp_path), geoip_url="", home_name="Stuttgart", home_lat=HEIM[0],
                home_lon=HEIM[1], settings_db=str(tmp_path / "s.db"))


def test_laender_sperre(tmp_path):
    async def t():
        async with api_setup(tmp_path, **setup_kw(tmp_path)) as (srv, c):
            r = await dns_ask(srv, "www.example.de.")
            assert [x.to_text() for rr in r.answer for x in rr] == ["192.0.2.80"]   # RU laut Test-DB
            for bad in [{"blocked": ["DE"]}, {"blocked": ["ru"]}, {"blocked": "RU"}, {}]:
                assert (await c("PUT", "/api/rhiza/geo", bad))[0] == 400, bad
            st, d, _ = await c("PUT", "/api/rhiza/geo", {"blocked": ["RU", "CN"]})
            assert st == 200 and d["blocked"] == ["CN", "RU"]
            from rhiza.settings import Settings
            assert set(Settings(str(tmp_path / "s.db")).geo()["blocked"]) == {"CN", "RU"}    # gespeichert
            r = await dns_ask(srv, "www.example.de.")
            assert [x.to_text() for rr in r.answer for x in rr] == ["0.0.0.0"]
            ede = [o for o in r.options if isinstance(o, dns.edns.EDEOption)]
            assert ede and "Land gesperrt: RU" in ede[0].text
            st, d, _ = await c("GET", "/api/queries?length=1")
            assert d["queries"][0]["rhiza"]["status"] == "geo" and d["queries"][0]["status"] == "DENYLIST"
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=ziele")
            ru = next(x for x in d["countries"] if x["cc"] == "RU")
            assert ru["blocked"] and ru["tries"] == 1 and d["kpi"]["tries"] == 1
            await c("POST", "/api/dns/blocking", {"blocking": False})                # „Sperre aus“ gilt auch hier
            r = await dns_ask(srv, "www.example.de.")
            assert [x.to_text() for rr in r.answer for x in rr] == ["192.0.2.80"]
            await c("POST", "/api/dns/blocking", {"blocking": True})
            await c("PUT", "/api/rhiza/geo", {"blocked": []})
            r = await dns_ask(srv, "www.example.de.")
            assert [x.to_text() for rr in r.answer for x in rr] == ["192.0.2.80"]
    go(t())


def test_teilweise_gefiltert(tmp_path):
    async def t():
        async with api_setup(tmp_path, **setup_kw(tmp_path)) as (srv, c):
            srv.geo_blocked = {"RU"}
            q = dns.name.from_text("multi.example.")
            rr = dns.rrset.from_text(q, 60, "IN", "A", "192.0.2.5", "198.51.100.5")
            ans = srv._geo_filter(q, dns.rdatatype.A, Answer(dns.rcode.NOERROR, [rr], origin="upstream"))
            assert [x.to_text() for x in ans.answer[0]] == ["198.51.100.5"] and ans.origin == "upstream"
            assert "Adressen entfernt" in ans.ede[0][1]
            mx = dns.rrset.from_text(q, 60, "IN", "MX", "10 mail.example.")
            same = Answer(dns.rcode.NOERROR, [mx], origin="upstream")
            assert srv._geo_filter(q, dns.rdatatype.MX, same) is same                 # nichts zu tun
    go(t())


def test_weltkarte_dns_server_und_anycast(tmp_path):
    async def t():
        async with api_setup(tmp_path, **setup_kw(tmp_path)) as (srv, c):
            await dns_ask(srv, "www.example.de.")
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=dns")
            assert st == 200 and d["home"]["name"] == "Stuttgart" and d["geoip"]["loaded"]
            assert d["total"] >= 3
            by_ip = {s["ip"]: s for s in d["servers"]}
            assert by_ip["127.0.0.20"]["kind"] == "place" and by_ip["127.0.0.20"]["cc"] == "DE"
            root = by_ip["127.0.0.10"]                                  # „USA“ laut DB, gemessen < 10 ms
            assert root["kind"] == "anycast" and root["km"] > 8000 and root["reach_km"] < 1000
            assert by_ip["127.0.0.20"]["name"] == "ns1.nic.de"              # Name aus dem Glue im Cache
            assert d["kpi"]["anycast"] > 0 and d["kpi"]["de"] > 0 and d["kpi"]["us"] == 0
            any_place = next(p for p in d["places"] if p["kind"] == "anycast")
            assert any_place["lat"] == HEIM[0] and any(" – laut Datenbank USA" in x for x in any_place["detail"])
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=ziele")
            assert d["total"] == 1 and d["places"][0]["cc"] == "RU" and d["places"][0]["city"] == "Moscow"
            assert d["places"][0]["detail"] == ["www.example.de"] and d["kpi"]["non_eu"] == 100.0
            assert (await c("GET", "/api/rhiza/geo?mode=x"))[0] == 400
    go(t())


def test_standort_flexibel(tmp_path):
    """Vorrang: Oberfläche > Konfiguration > keiner. Erkennung nur als Vorschlag, nie still übernommen."""
    async def t():
        kw = setup_kw(tmp_path)
        kw.update(home_name="", home_lat=0.0, home_lon=0.0, home_detect_name="www.example.de")  # Lab: 192.0.2.80
        async with api_setup(tmp_path, **kw) as (srv, c):
            st, d, _ = await c("POST", "/api/rhiza/geo/home/detect")
            assert st == 200 and d["ip"] == "192.0.2.80" and d["name"] == "Moscow" and d["cc"] == "RU"
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=dns")
            assert d["home"] is None                                         # Vorschlag wird nicht übernommen
            for bad in [{"lat": 95, "lon": 9}, {"lat": "x", "lon": 9}, {"lat": 48}, {"lat": 0, "lon": 0}]:
                assert (await c("PUT", "/api/rhiza/geo/home", bad))[0] == 400, bad
            st, d, _ = await c("PUT", "/api/rhiza/geo/home", {"name": "Stuttgart", "lat": 48.78, "lon": 9.18})
            assert st == 200 and d["home"] == {"name": "Stuttgart", "lat": 48.78, "lon": 9.18, "source": "ui"}
            await dns_ask(srv, "www.example.de.")
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=dns")
            assert d["home"]["source"] == "ui"
            by_ip = {s["ip"]: s for s in d["servers"]}
            assert by_ip["127.0.0.20"]["kind"] == "place"                      # nah an Stuttgart
            await c("PUT", "/api/rhiza/geo", {"blocked": ["CN"]})                # Sperre lässt Standort stehen
            st, d, _ = await c("PUT", "/api/rhiza/geo/home", {"name": "Sydney", "lat": -33.87, "lon": 151.21})
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=dns")
            assert d["home"]["name"] == "Sydney" and d["blocked"] == ["CN"]
            by_ip = {s["ip"]: s for s in d["servers"]}
            assert by_ip["127.0.0.20"]["kind"] == "anycast"                    # von Sydney aus unmöglich nah
            st, d, _ = await c("PUT", "/api/rhiza/geo/home", {"auto": True})        # ausdrücklich automatisch
            assert d["home"]["source"] == "auto" and d["home"]["name"] == "Moscow" and d["home"]["ip"] == "192.0.2.80"
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=dns")
            assert d["home"]["source"] == "auto" and d["home"]["lat"] == 55.75
            st, d, _ = await c("PUT", "/api/rhiza/geo/home", {"reset": True})
            assert d["home"] is None
    go(t())


def test_standort_aus_konfiguration_und_ohne_geoip(tmp_path):
    async def t():
        async with api_setup(tmp_path, **setup_kw(tmp_path)) as (srv, c):
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=dns")
            assert d["home"]["source"] == "config" and d["home"]["name"] == "Stuttgart"
            srv.geoip.db = None
            assert (await c("POST", "/api/rhiza/geo/home/detect"))[0] == 400
            st, d, _ = await c("PUT", "/api/rhiza/geo/home", {"auto": True})       # Erkennung scheitert ->
            assert d["home"]["source"] == "auto" and d["home"]["lat"] is None and "GeoIP" in d["home"]["error"]
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=dns")                  # ... Seite läuft trotzdem
            assert st == 200 and d["home"]["error"]
    go(t())


def test_nameserver_in_gesperrten_laendern(tmp_path):
    """Weltkarte Stufe 2: Nameserver in gesperrten Ländern nicht fragen – nach gemessenem Ort. Lab-Server stehen laut
    Test-DB in den USA, antworten aber in < 1 ms (Anycast in der Nähe) -> werden nach einer neutralen Messung (NS der
    Zone) weiter gefragt. Ohne Standort keine Anycast-Prüfung -> alle übergangen -> Sperre wie Länder-Sperre."""
    from rhiza.infra import Infra

    async def t():
        async with api_setup(tmp_path, **setup_kw(tmp_path)) as (srv, c):
            assert (await c("PUT", "/api/rhiza/geo", {"avoid_ns": "ja"}))[0] == 400
            st, d, _ = await c("PUT", "/api/rhiza/geo", {"blocked": ["US"]})
            st, d, _ = await c("PUT", "/api/rhiza/geo", {"avoid_ns": True})
            assert st == 200 and d["blocked"] == ["US"] and d["avoid_ns"] is True and srv.geo_avoid_ns
            from rhiza.settings import Settings
            assert Settings(str(tmp_path / "s.db")).geo()["avoid_ns"] is True
            # Filter direkt: DE bleibt, US ungemessen = erst messen, US gemessen nah = Anycast, RU gemessen fern = weg
            inf = Infra()
            inf.success("127.0.0.31", 0.0004)
            inf.success("192.0.2.9", 0.045)            # 45 ms -> bis 4.800 km, Moskau 2.100 km: kann dort stehen
            ok, avoided, unknown = srv._ns_filter(["127.0.0.20", "127.0.0.30", "127.0.0.31", "192.0.2.9"], inf)
            assert ok == ["127.0.0.20", "127.0.0.31", "192.0.2.9"] and unknown == {"127.0.0.30": "US"} and avoided == {}
            srv.geo_blocked = {"US", "RU"}
            ok, avoided, unknown = srv._ns_filter(["192.0.2.9"], inf)
            assert ok == [] and avoided == {"192.0.2.9": "RU"}
            srv.geo_blocked = {"US"}
            # echte Auflösung im Lab: alles „USA“, aber gemessen nah -> geht
            trace = []
            ans = await srv.resolver.resolve(dns.name.from_text("www.example.de."), dns.rdatatype.A, trace=trace)
            assert ans.rcode == dns.rcode.NOERROR and ans.answer, trace
            assert any("messe Laufzeit" in x for x in trace), trace
            # ohne Standort: keine Anycast-Prüfung -> nur die Datenbank -> alle Nameserver „USA“ -> gesperrt
            srv.cfg.home_lat = srv.cfg.home_lon = 0
            srv.resolver.cache.flush()
            r = await dns_ask(srv, "www.example.de.")
            assert [x.to_text() for rr in r.answer for x in rr] == ["0.0.0.0"]
            ede = [o for o in r.options if isinstance(o, dns.edns.EDEOption)]
            assert ede and "nur in US" in ede[0].text, ede
            st, d, _ = await c("GET", "/api/queries?length=1")
            assert d["queries"][0]["rhiza"]["status"] == "geo"
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=dns")
            assert d["avoid_ns"] is True and any(x["cc"] == "US" and x["ip"].startswith("127.") for x in d["ns_avoided"])
            await c("POST", "/api/dns/blocking", {"blocking": False})          # „Sperre aus“: wieder normal
            r = await dns_ask(srv, "www.example.de.")
            assert [x.to_text() for rr in r.answer for x in rr] == ["192.0.2.80"]
            await c("POST", "/api/dns/blocking", {"blocking": True})
            await c("PUT", "/api/rhiza/geo", {"avoid_ns": False})              # aus: wieder normal
            r = await dns_ask(srv, "www.example.de.")
            assert [x.to_text() for rr in r.answer for x in rr] == ["192.0.2.80"]   # Antwort-Adresse RU, gesperrt nur US
    go(t())
