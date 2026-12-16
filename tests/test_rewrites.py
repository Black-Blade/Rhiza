"""Lokale Umschreibungen aus der Oberfläche: je Gerät/Gruppe, Vorrang, Platzhalter, CNAME, „normal auflösen“."""

import asyncio

import dns.rdatatype

from rhiza.rewrites import normalize
from tests.test_api import api_setup, dns_ask

KIND, KIND2, ELTERN = "192.168.27.14", "192.168.27.24", "192.168.5.47"


def go(coro):
    return asyncio.run(coro)


def addrs(r, t=dns.rdatatype.A):
    return sorted(x.to_text() for rr in r.answer if rr.rdtype == t for x in rr)


def test_normalize_prueft():
    e = normalize({"name": "NAS.Lan.", "answer": {"type": "ip", "values": "192.168.5.9, 192.168.5.138"}})
    assert e["name"] == "nas.lan" and e["answer"]["values"] == ["192.168.5.9", "192.168.5.138"] and e["targets"] == ["all"]
    assert normalize({"name": "*.lan", "answer": {"type": "pass"}, "targets": ["all", "standard"]})["targets"] == ["all"]
    for bad in [{"name": "", "answer": {"type": "pass"}},
                {"name": "a b.de", "answer": {"type": "pass"}},
                {"name": "x.*.de", "answer": {"type": "pass"}},
                {"name": "x.de", "answer": {"type": "ip", "values": ["999.1.1.1"]}},
                {"name": "x.de", "answer": {"type": "ip", "values": []}},
                {"name": "x.de", "answer": {"type": "cname", "value": "x.de"}},
                {"name": "x.de", "answer": {"type": "cname", "value": "*.y.de"}},
                {"name": "x.de", "answer": {"type": "boom"}},
                {"name": "x.de", "answer": {"type": "pass"}, "targets": ["client:kein"]},
                {"name": "x.de", "answer": {"type": "pass"}, "targets": ["gruppe"]}]:
        try:
            normalize(bad)
            raise AssertionError(bad)
        except ValueError:
            pass


def test_umschreibungen_je_geraet_und_gruppe(tmp_path):
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            st, kinder, _ = await c("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"]})
            g = f"group:{kinder['id']}"
            ip = lambda v: {"type": "ip", "values": v}
            st, a, _ = await c("POST", "/api/rhiza/rewrites", {"name": "nas.lan", "answer": ip(["192.168.5.9"])})
            assert st == 201 and a["answer_text"] == "192.168.5.9"
            assert (await c("POST", "/api/rhiza/rewrites", {"name": "nas.lan", "answer": ip(["192.168.5.138"]),
                                                            "targets": [g]}))[0] == 201
            assert (await c("POST", "/api/rhiza/rewrites", {"name": "nas.lan", "answer": ip(["192.168.5.58"]),
                                                            "targets": [f"client:{KIND}"]}))[0] == 201
            assert addrs(await dns_ask(srv, "nas.lan.", ELTERN)) == ["192.168.5.9"]        # alle
            assert addrs(await dns_ask(srv, "nas.lan.", KIND2)) == ["192.168.5.138"]       # Gruppe vor alle
            assert addrs(await dns_ask(srv, "nas.lan.", KIND)) == ["192.168.5.58"]        # Gerät vor Gruppe
            r = await dns_ask(srv, "nas.lan.", ELTERN, dns.rdatatype.AAAA)                  # andere Art: NODATA
            assert r.rcode() == 0 and not r.answer
            # Doppelt für dasselbe Ziel -> abgelehnt; unbekannte Gruppe -> abgelehnt
            assert (await c("POST", "/api/rhiza/rewrites", {"name": "nas.lan", "answer": {"type": "pass"}}))[0] == 400
            assert (await c("POST", "/api/rhiza/rewrites", {"name": "x.lan", "answer": {"type": "pass"},
                                                            "targets": ["group:999"]}))[0] == 400
            # Platzhalter: gilt für Subdomains, genauer Name gewinnt
            await c("POST", "/api/rhiza/rewrites", {"name": "*.lan", "answer": ip(["192.168.5.34"])})
            assert addrs(await dns_ask(srv, "drucker.lan.", ELTERN)) == ["192.168.5.34"]
            assert addrs(await dns_ask(srv, "nas.lan.", ELTERN)) == ["192.168.5.9"]
            # CNAME: Ziel wird weiter aufgelöst (hier über eine andere Umschreibung)
            await c("POST", "/api/rhiza/rewrites", {"name": "speicher.lan", "answer": {"type": "cname", "value": "nas.lan"}})
            r = await dns_ask(srv, "speicher.lan.", KIND)
            assert any(rr.rdtype == dns.rdatatype.CNAME for rr in r.answer)
            # Test-Abfrage in der API
            st, d, _ = await c("GET", f"/api/rhiza/rewrites/test?name=nas.lan&client={KIND2}")
            assert d["source"] == "Umschreibung" and d["answer"] == "192.168.5.138" and d["group"] == "Kinder"
            assert d["via"] == "Gruppe Kinder"
            st, d, _ = await c("GET", "/api/rhiza/rewrites/test?name=www.example.de&client=192.168.5.47")
            assert d["source"] == "normal"
            # Ausschalten, löschen
            st, d, _ = await c("GET", "/api/rhiza/rewrites")
            kid = next(x["id"] for x in d["rewrites"] if x["targets"] == [f"client:{KIND}"])
            assert (await c("PATCH", f"/api/rhiza/rewrites/{kid}", {"enabled": False}))[0] == 200
            assert addrs(await dns_ask(srv, "nas.lan.", KIND)) == ["192.168.5.138"]        # wieder Gruppe
            assert (await c("DELETE", f"/api/rhiza/rewrites/{kid}"))[0] == 204
            assert (await c("DELETE", f"/api/rhiza/rewrites/{kid}"))[0] == 404
    go(t())


def test_normal_aufloesen_schlaegt_lokale_eintraege(tmp_path):
    """LANCache-Fall: alle bekommen den Cache, der Cache selbst die echte Antwort – auch an [[local]] vorbei."""
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            srv.cfg.local.append({"name": "lancache.example", "type": "A", "value": "192.168.13.78"})
            srv.records = srv._build_records()
            assert addrs(await dns_ask(srv, "lancache.example.", "192.168.13.78")) == ["192.168.13.78"]
            await c("POST", "/api/rhiza/rewrites", {"name": "lancache.example", "answer": {"type": "pass"},
                                                    "targets": ["client:192.168.13.78"]})
            assert addrs(await dns_ask(srv, "lancache.example.", "192.168.13.78")) != ["192.168.13.78"]   # nicht lokal
            assert addrs(await dns_ask(srv, "lancache.example.", ELTERN)) == ["192.168.13.78"]
            st, d, _ = await c("GET", "/api/rhiza/rewrites")
            assert any(x["name"] == "lancache.example" and x["source"] == "Konfiguration" for x in d["imported"])
    go(t())


def test_umschreibung_vor_filterregeln(tmp_path):
    """Festgelegt (05.11.2026): erst Umschreibung, dann Filterregeln. blocked.test steht in den Filterregeln
    (api_setup) – mit Umschreibung bekommt das Ziel die eigene Antwort, ohne bleibt es gesperrt."""
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            assert addrs(await dns_ask(srv, "www.blocked.test.", ELTERN)) == ["0.0.0.0"]
            await c("POST", "/api/rhiza/rewrites", {"name": "www.blocked.test", "answer": {"type": "ip", "values": ["192.168.5.9"]},
                                                    "targets": [f"client:{ELTERN}"]})
            assert addrs(await dns_ask(srv, "www.blocked.test.", ELTERN)) == ["192.168.5.9"]     # Umschreibung gewinnt
            assert addrs(await dns_ask(srv, "www.blocked.test.", KIND)) == ["0.0.0.0"]         # andere: Filter
            st, d, _ = await c("GET", f"/api/rhiza/filter/check?domain=www.blocked.test&client={ELTERN}")
            assert d["result"] == "local" and "geht vor Filterregeln" in d["reason"]
            st, d, _ = await c("GET", f"/api/rhiza/filter/check?domain=www.blocked.test&client={KIND}")
            assert d["result"] == "blocked"
            # „normal auflösen“ hebt nur Umschreibungen/lokale Einträge auf – Filterregeln gelten dann wieder
            await c("POST", "/api/rhiza/rewrites", {"name": "www.blocked.test", "answer": {"type": "pass"}, "targets": [f"client:{KIND}"]})
            assert addrs(await dns_ask(srv, "www.blocked.test.", KIND)) == ["0.0.0.0"]
    go(t())


def test_ueber_rhiza_abfragen(tmp_path):
    """Knopf „Über Rhiza abfragen“: durch alle Schritte wie eine Geräteanfrage – Schritt, Antwort, Cache."""
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            st, d, _ = await c("POST", "/api/rhiza/query", {"name": "www.example.de"})
            assert st == 200 and d["step"] == 6 and d["origin"] == "upstream" and d["in_cache"]
            assert any("192.0.2.80" in a for a in d["answer"])
            st, d, _ = await c("POST", "/api/rhiza/query", {"name": "www.example.de"})
            assert d["origin"] == "cache" and d["cached"]
            st, d, _ = await c("POST", "/api/rhiza/query", {"name": "www.blocked.test"})
            assert d["step"] == 4 and d["label"] == "Filter" and not d["in_cache"]
            await c("POST", "/api/rhiza/rewrites", {"name": "nas.lan", "answer": {"type": "ip", "values": ["192.168.5.9"]}})
            st, d, _ = await c("POST", "/api/rhiza/query", {"name": "nas.lan"})
            assert d["step"] == 2 and d["label"] == "Umschreibung" and not d["in_cache"]
            assert (await c("POST", "/api/rhiza/query", {"name": ""}))[0] == 400
    go(t())


def test_geraet_ohne_schritt_2(tmp_path):
    """Empfang → „Geräte im Heimnetz ohne Schritt 2“ (19.11.2026): keine Umschreibung,
    öffentliche Antwort – alle anderen Geräte bekommen die Umschreibung weiter."""
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            st, _, _ = await c("POST", "/api/rhiza/rewrites", {"name": "www.example.de", "answer": {"type": "ip", "values": ["192.168.13.78"]}})
            assert st == 201
            assert addrs(await dns_ask(srv, "www.example.de.", ELTERN)) == ["192.168.13.78"]
            st, d, _ = await c("PUT", "/api/rhiza/tls", {"skip_rewrites": [{"ip": ELTERN, "comment": "Cache-Server"}]})
            assert st == 200 and d["skip_rewrites"] == [{"ip": ELTERN, "comment": "Cache-Server"}]
            assert addrs(await dns_ask(srv, "www.example.de.", ELTERN)) == ["192.0.2.80"]      # öffentlich
            assert addrs(await dns_ask(srv, "www.example.de.", KIND)) == ["192.168.13.78"]    # alle anderen wie bisher
            st, d, _ = await c("GET", f"/api/rhiza/rewrites/test?name=www.example.de&client={ELTERN}")
            assert "ohne Schritt 2" in d["answer"]
            st, d, _ = await c("GET", "/api/rhiza/tls")
            assert d["skip_rewrites"][0]["ip"] == ELTERN and any(x["ip"] == ELTERN for x in d["devices"])
            assert all(":" in x["ip"] or x["ip"][0].isdigit() for x in d["devices"])          # nur IPs, keine Client-IDs
            assert (await c("PUT", "/api/rhiza/tls", {"skip_rewrites": [{"ip": "kein-ip"}]}))[0] == 400
            assert (await c("PUT", "/api/rhiza/tls", {"skip_rewrites": [{"ip": ELTERN}, {"ip": ELTERN}]}))[0] == 400
            st, d, _ = await c("PUT", "/api/rhiza/tls", {"skip_rewrites": []})
            assert addrs(await dns_ask(srv, "www.example.de.", ELTERN)) == ["192.168.13.78"]
    go(t())


def test_empfang_ipv4_ipv6_aus(tmp_path):
    """Empfang → „Antworten mit Adressen“ (06.12.2026): IPv6 (AAAA) bzw. IPv4 (A) aus = leere Antwort (NODATA mit SOA,
    ohne EDE) für alle Geräte, vor allem anderen (auch vor Umschreibungen); nicht im Query-Log ."""
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            await c("POST", "/api/rhiza/rewrites", {"name": "nas.lan", "answer": {"type": "ip", "values": ["192.168.5.9", "fd00::5"]}})
            assert addrs(await dns_ask(srv, "nas.lan.", ELTERN, "AAAA"), dns.rdatatype.AAAA) == ["fd00::5"]
            st, d, _ = await c("GET", "/api/rhiza/tls")
            assert d["answer_a"] is True and d["answer_aaaa"] is True
            st, d, _ = await c("PUT", "/api/rhiza/tls", {"answer_aaaa": False})
            assert st == 200 and d["answer_aaaa"] is False and d["answer_a"] is True
            for name in ("nas.lan.", "www.example.de."):
                r = await dns_ask(srv, name, ELTERN, "AAAA")
                assert r.rcode() == 0 and not r.answer and r.authority[0].rdtype == dns.rdatatype.SOA
                assert not [o for o in r.options if o.otype == 15]                       # kein EDE
            assert addrs(await dns_ask(srv, "nas.lan.", ELTERN)) == ["192.168.5.9"]       # A unverändert
            assert addrs(await dns_ask(srv, "www.example.de.", KIND)) == ["192.0.2.80"]
            st, d, _ = await c("POST", "/api/rhiza/query", {"name": "www.example.de", "type": "AAAA"})
            assert d["step"] == 1 and d["label"] == "Empfang: IPv6 (AAAA) aus" and not d["answer"]
            srv.querylog.flush()
            rows = srv.querylog.search(limit=50)[0]
            hit = [x for x in rows if x["name"].startswith("www.example.de") and x["type"] == "AAAA"]
            assert not hit                                                              # nicht protokolliert
            assert any(x["name"].startswith("www.example.de") and x["type"] == "A" for x in rows)
            st, d, _ = await c("PUT", "/api/rhiza/tls", {"answer_a": False, "answer_aaaa": True})
            r = await dns_ask(srv, "www.example.de.", ELTERN)
            assert r.rcode() == 0 and not r.answer
            assert addrs(await dns_ask(srv, "nas.lan.", ELTERN, "AAAA"), dns.rdatatype.AAAA) == ["fd00::5"]
            assert (await c("PUT", "/api/rhiza/tls", {"answer_a": "nein"}))[0] == 400
            await c("PUT", "/api/rhiza/tls", {"answer_a": True})
            assert addrs(await dns_ask(srv, "www.example.de.", ELTERN)) == ["192.0.2.80"]
    go(t())
