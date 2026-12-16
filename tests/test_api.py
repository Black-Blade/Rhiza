"""Pi-hole-API v6 (Stufe 1) über echtes HTTP auf 127.0.0.1."""

import asyncio
import contextlib
import json

import dns.message

from rhiza.api import Api, allowed_checker, hash_password, verify_password
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from rhiza.web import HttpServer
from tests.lab import lab, lab_config

PW = "geheim-123"
PW_HASH = hash_password(PW, rounds=1000)          # schnell für Tests


def go(coro):
    return asyncio.run(coro)


class Client:
    """Minimaler HTTP/1.1-Client: hält eine Verbindung offen (Keep-Alive)."""

    def __init__(self, port):
        self.port, self.r, self.w = port, None, None
        self.sid = None

    async def __call__(self, method, path, body=None, headers=None):
        if self.w is None:
            self.r, self.w = await asyncio.open_connection("127.0.0.1", self.port)
        data = json.dumps(body).encode() if body is not None else b""
        h = {"Host": "rhiza", "Content-Length": str(len(data)), **(headers or {})}
        if self.sid and "X-FTL-SID" not in h and "Cookie" not in h:
            h["X-FTL-SID"] = self.sid
        self.w.write((f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items())
                      + "\r\n").encode() + data)
        await self.w.drain()
        status = int((await self.r.readline()).split()[1])
        rh = {}
        while (line := await self.r.readline()) not in (b"\r\n", b""):
            k, _, v = line.decode().partition(":")
            rh[k.strip().lower()] = v.strip()
        raw = await self.r.readexactly(int(rh.get("content-length", 0)))
        if rh.get("connection") == "close":
            self.w.close()
            self.w = None
        return status, (json.loads(raw) if raw and "json" in rh.get("content-type", "") else raw), rh

    def close(self):
        if self.w is not None:
            self.w.close()


@contextlib.asynccontextmanager
async def api_setup(tmp_path, **over):
    async with lab():
        cfg = lab_config(query_log=str(tmp_path / "q.db"), filter_rules=["||blocked.test^", "||provider.com^"],
                         local=[{"name": "161.5.168.192.in-addr.arpa", "type": "PTR",
                                 "value": "tablet.localdomain."}], **over)
        srv = DnsServer(Resolver(cfg), cfg)
        http = HttpServer(Api(srv, cfg).handle, allowed_checker(cfg.allow))
        await http.start(["127.0.0.1:0"])
        c = Client(http.ports[0])
        try:
            yield srv, c
        finally:
            c.close()
            await http.stop()


async def dns_ask(srv, name, client="192.168.5.161", rdtype="A"):
    q = dns.message.make_query(name, rdtype, use_edns=0)
    return dns.message.from_wire(await srv.handle(q.to_wire(), client, udp=True))


def test_passwort_hash():
    h = hash_password("x", rounds=1000)
    assert h.startswith("pbkdf2_sha256$1000$") and verify_password("x", h)
    assert not verify_password("y", h) and not verify_password("x", "kaputt")


def test_ohne_passwort_offen(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            st, body, _ = await c("GET", "/api/auth")
            assert st == 200 and body["session"]["valid"] and body["session"]["validity"] == -1
            st, body, _ = await c("GET", "/api/dns/blocking")
            assert st == 200 and body["blocking"] == "enabled" and body["timer"] is None and "took" in body
    go(t())


def test_anmeldung_wie_pihole(tmp_path):
    async def t():
        async with api_setup(tmp_path, api_password_hash=PW_HASH) as (srv, c):
            st, body, _ = await c("GET", "/api/stats/summary")
            assert st == 401 and body["error"]["key"] == "unauthorized"
            st, body, _ = await c("GET", "/api/auth")
            assert st == 401 and body["session"]["valid"] is False
            st, body, _ = await c("POST", "/api/auth", {"password": "falsch"})
            assert st == 401 and body["session"]["message"] == "password incorrect"
            st, body, _ = await c("POST", "/api/auth", {})
            assert st == 400
            st, body, hdr = await c("POST", "/api/auth", {"password": PW})
            assert st == 200 and body["session"]["valid"] and body["session"]["validity"] == 1800
            sid, csrf = body["session"]["sid"], body["session"]["csrf"]
            assert "sid=" in hdr["set-cookie"] and "HttpOnly" in hdr["set-cookie"]
            for h, path in [({"X-FTL-SID": sid}, "/api/dns/blocking"), ({"sid": sid}, "/api/dns/blocking"),
                            ({}, f"/api/dns/blocking?sid={sid}"), ({"Cookie": f"sid={sid}"}, "/api/dns/blocking")]:
                assert (await c("GET", path, headers=h))[0] == 200, h
            # Cookie + Änderung ohne CSRF -> abgelehnt, mit CSRF -> ok
            body = {"blocking": True}
            assert (await c("POST", "/api/dns/blocking", body, {"Cookie": f"sid={sid}"}))[0] == 401
            assert (await c("POST", "/api/dns/blocking", body,
                            {"Cookie": f"sid={sid}", "X-FTL-CSRF": csrf}))[0] == 200
            assert (await c("DELETE", "/api/auth", headers={"X-FTL-SID": sid}))[0] == 204
            assert (await c("GET", "/api/dns/blocking", headers={"X-FTL-SID": sid}))[0] == 401
    go(t())


def test_zu_viele_fehlversuche(tmp_path):
    async def t():
        async with api_setup(tmp_path, api_password_hash=PW_HASH) as (srv, c):
            for _ in range(5):
                assert (await c("POST", "/api/auth", {"password": "falsch"}))[0] == 401
            st, body, _ = await c("POST", "/api/auth", {"password": PW})
            assert st == 429 and body["error"]["key"] == "too_many_requests"
    go(t())


def test_sperre_aus_mit_timer(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            assert [rd.to_text() for rr in (await dns_ask(srv, "blocked.test.")).answer for rd in rr] == ["0.0.0.0"]
            st, body, _ = await c("POST", "/api/dns/blocking", {"blocking": False, "timer": 0.3})
            assert st == 200 and body["blocking"] == "disabled" and 0 < body["timer"] <= 0.3
            r = await dns_ask(srv, "blocked.test.")
            assert r.rcode() != 0 or not r.answer or r.answer[0][0].to_text() != "0.0.0.0"   # nicht gesperrt
            await asyncio.sleep(0.35)
            st, body, _ = await c("GET", "/api/dns/blocking")
            assert body["blocking"] == "enabled" and body["timer"] is None
            st, body, _ = await c("POST", "/api/dns/blocking", {"timer": 5})
            assert st == 400 and body["error"]["key"] == "body_error"
            st, body, _ = await c("POST", "/api/dns/blocking")
            assert st == 400 and body["error"]["key"] == "bad_request"
    go(t())


async def _traffic(srv):
    for name, client in [("www.example.de.", "192.168.5.161"), ("www.example.de.", "192.168.5.161"),
                         ("blocked.test.", "192.168.27.9"), ("extern.example.de.", "192.168.5.161"),
                         ("nope.example.de.", "192.168.27.9"), ("www.example.de.", "192.168.27.9")]:
        await dns_ask(srv, name, client)
    await dns_ask(srv, "www.example.de.", "192.168.5.161", "AAAA")


def test_statistik_und_verlauf(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            await _traffic(srv)
            st, s, _ = await c("GET", "/api/stats/summary")
            q = s["queries"]
            assert st == 200 and q["total"] == 7 and q["blocked"] == 2 and q["percent_blocked"] == 28.57
            assert q["status"]["GRAVITY"] == 1 and q["status"]["GRAVITY_CNAME"] == 1   # wie /api/queries
            assert sum(q["status"].values()) == 7
            assert q["types"]["A"] == 6 and q["types"]["AAAA"] == 1 and "OTHER" in q["types"]
            assert q["replies"]["NXDOMAIN"] == 1 and q["replies"]["IP"] >= 4
            assert s["clients"]["active"] == 2 and s["gravity"]["domains_being_blocked"] == 2
            assert s["gravity"]["last_update"] > 0 and set(q["status"]) >= {"FORWARDED", "CACHE", "DENYLIST"}
            out = s["rhiza"]["out"]                       # Fragen an Nameserver, nicht Anfragen ohne Cache-Treffer
            assert out["n"] >= s["rhiza"]["status"]["upstream"] and out["servers"] >= 2 and out["fails"] == 0, out
            st, d, _ = await c("GET", "/api/stats/top_domains?count=5")
            assert {k: d["domains"][0][k] for k in ("domain", "count")} == {"domain": "www.example.de", "count": 4}
            assert 1 <= d["domains"][0]["rhiza_out"] < 4   # erste Anfrage ab Root, Rest aus dem Cache
            st, d, _ = await c("GET", "/api/stats/top_domains?blocked=true")
            assert {x["domain"] for x in d["domains"]} == {"blocked.test", "extern.example.de"}
            st, d, _ = await c("GET", "/api/stats/top_domains?blocked=false&count=8")   # Übersicht „Meist aufgerufen“
            names = {x["domain"] for x in d["domains"]}
            assert "www.example.de" in names and not names & {"blocked.test", "extern.example.de"}
            st, d, _ = await c("GET", "/api/stats/top_clients")
            assert d["clients"][0] == {"ip": "192.168.5.161", "name": "tablet.localdomain", "count": 4}
            st, d, _ = await c("GET", "/api/stats/query_types")
            assert d["types"]["A"] == 6
            st, d, _ = await c("GET", "/api/stats/upstreams")
            assert [u["ip"] for u in d["upstreams"]] == ["blocklist", "cache", "root"] and d["total_queries"] == 7
            st, d, _ = await c("GET", "/api/stats/recent_blocked?count=2")
            assert d["blocked"] == ["extern.example.de", "blocked.test"]
            st, d, _ = await c("GET", "/api/history")
            assert len(d["history"]) in (144, 145) and sum(h["total"] for h in d["history"]) == 7
            assert sum(h["blocked"] for h in d["history"]) == 2
            st, d, _ = await c("GET", "/api/rhiza/timeline")
            assert st == 200 and d["step"] == 3600 and sum(p["total"] or 0 for p in d["points"]) == 7
            now = d["now"]
            st, d, _ = await c("GET", f"/api/rhiza/timeline?from={now - 600}&to={now}&step=10")
            assert st == 200 and d["step"] == 10 and sum(p.get("blocked", 0) for p in d["points"]) == 2
            for bad in ("step=7", "from=x", "from=nan", "to=-5", "from=5&to=1e9&step=5"):
                assert (await c("GET", "/api/rhiza/timeline?" + bad))[0] == 400, bad
            st, d, _ = await c("GET", "/api/history/clients?N=1")
            assert d["clients"]["192.168.5.161"] == {"name": "tablet.localdomain", "total": 4}
            assert d["clients"]["0.0.0.0"]["total"] == 3
            assert sum(sum(h["data"].values()) for h in d["history"]) == 7
    go(t())


def test_abfragen_liste_mit_filtern(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            await _traffic(srv)
            st, d, _ = await c("GET", "/api/queries?length=3")
            assert st == 200 and len(d["queries"]) == 3 and d["recordsTotal"] == 7 and d["recordsFiltered"] == 7
            first = d["queries"][0]
            assert first["domain"] == "www.example.de" and first["type"] == "AAAA"
            assert set(first) >= {"id", "time", "type", "domain", "cname", "status", "client", "dnssec", "reply",
                                  "list_id", "upstream", "ede", "rhiza"}
            cur = d["cursor"]
            st, d2, _ = await c("GET", f"/api/queries?length=3&start=3&cursor={cur}")
            assert [q["id"] for q in d2["queries"]] == sorted([q["id"] for q in d2["queries"]], reverse=True)
            assert d2["queries"][0]["id"] < d["queries"][-1]["id"]
            st, d, _ = await c("GET", "/api/queries?status=GRAVITY")
            assert {q["domain"] for q in d["queries"]} == {"blocked.test", "extern.example.de"}
            cn = next(q for q in d["queries"] if q["domain"] == "extern.example.de")
            assert cn["status"] == "GRAVITY_CNAME" and cn["cname"] == "cdn.provider.com"
            assert cn["ede"]["code"] == 15 and "provider.com" in cn["ede"]["text"]
            st, d, _ = await c("GET", "/api/queries?domain=*.example.de&client_ip=192.168.27.9")
            assert {q["domain"] for q in d["queries"]} == {"nope.example.de", "www.example.de"}
            st, d, _ = await c("GET", "/api/queries?reply=NXDOMAIN")
            assert [q["domain"] for q in d["queries"]] == ["nope.example.de"]
            st, d, _ = await c("GET", "/api/queries?type=AAAA")
            assert len(d["queries"]) == 1 and d["queries"][0]["client"]["name"] == "tablet.localdomain"
            assert (await c("GET", "/api/queries?status=QUATSCH"))[0] == 400
            # Suchfeld (q): Domain-Teil, Client-ID, Gerätename – nicht nur Domain
            srv.querylog.add("handy-abc", "app.example.org", 1, "upstream", 0, "", 5.0)
            srv.querylog.flush()
            st, d, _ = await c("GET", "/api/queries?q=handy-abc")
            assert [(q["client"]["ip"], q["domain"]) for q in d["queries"]] == [("handy-abc", "app.example.org")]
            st, d, _ = await c("GET", "/api/queries?q=tablet")
            assert d["queries"] and {q["client"]["ip"] for q in d["queries"]} == {"192.168.5.161"}
            st, d, _ = await c("GET", "/api/queries?q=nope.example")
            assert [q["domain"] for q in d["queries"]] == ["nope.example.de"]
    go(t())


def test_info_fehler_keepalive_und_acl(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            st, d, _ = await c("GET", "/api/info/version")
            assert st == 200 and d["version"]["rhiza"]["version"]
            st, d, _ = await c("GET", "/api/gibtsnicht")
            assert st == 404 and d["error"]["key"] == "not_found"
            st, d, _ = await c("PUT", "/api/dns/blocking")
            assert st == 405
            st, body, _ = await c("GET", "/")
            assert st == 200 and b"Rhiza" in body
            w = c.w
            await c("GET", "/api/auth")
            assert c.w is w                                         # dieselbe Verbindung (Keep-Alive)
    go(t())


def test_acl_gilt_auch_fuer_die_api(tmp_path):
    async def t():
        async with api_setup(tmp_path, allow=["10.0.0.0/8"]) as (srv, c):
            st, d, _ = await c("GET", "/api/auth")
            assert st == 403                                        # 127.0.0.1 nicht erlaubt
    go(t())


def test_ohne_protokoll_klare_meldung(tmp_path):
    async def t():
        async with lab():
            cfg = lab_config()
            srv = DnsServer(Resolver(cfg), cfg)
            http = HttpServer(Api(srv, cfg).handle)
            await http.start(["127.0.0.1:0"])
            c = Client(http.ports[0])
            st, d, _ = await c("GET", "/api/stats/summary")
            assert st == 400 and "query_log" in d["error"]["hint"]
            c.close()
            await http.stop()
    go(t())


def test_beenden_trotz_offener_keepalive_verbindung(tmp_path):
    """Gefunden auf der OPNsense: die Oberfläche im Browser hält eine Keep-Alive-Verbindung offen,
    seit Python 3.12 wartete stop() darauf ewig – und DNS war so lange aus."""
    import time as _t

    async def t():
        async with lab():
            cfg = lab_config()
            srv = DnsServer(Resolver(cfg), cfg)
            await srv.start(["127.0.0.2:15358"])
            http = HttpServer(Api(srv, cfg).handle)
            await http.start(["127.0.0.1:0"])
            c = Client(http.ports[0])
            assert (await c("GET", "/api/auth"))[0] == 200            # Verbindung bleibt offen
            from tests import netmap
            r, w = await asyncio.open_connection(*netmap.addr("127.0.0.2", 15358))   # offene DNS-TCP-Verbindung
            t0 = _t.perf_counter()
            await asyncio.wait_for(http.stop(), 5)
            await asyncio.wait_for(srv.stop(), 5)
            assert _t.perf_counter() - t0 < 3
            c.close()
            w.close()
    go(t())


def test_auswertung_haelt_dns_nicht_auf(tmp_path, monkeypatch):
    """30-Tage-Auswertung dauert auf der OPNsense 3,6 s – sie läuft im Arbeits-Thread, DNS antwortet weiter."""
    import time as _t
    from rhiza.querylog import QueryLog
    orig = QueryLog.stats

    def langsam(self, *a, **k):
        _t.sleep(0.6)
        return orig(self, *a, **k)
    monkeypatch.setattr(QueryLog, "stats", langsam)

    async def t():
        async with api_setup(tmp_path) as (srv, c):
            await dns_ask(srv, "www.example.de.")                     # Cache füllen
            api = asyncio.ensure_future(c("GET", "/api/stats/summary"))
            t0 = _t.perf_counter()
            await asyncio.sleep(0.1)                                  # Auswertung läuft jetzt
            r = await dns_ask(srv, "www.example.de.")
            assert _t.perf_counter() - t0 < 0.4 and r.answer          # nicht 3 × 0,6 s hinter der Auswertung
            st, d, _ = await api
            assert st == 200 and d["queries"]["total"] >= 1
    go(t())


def test_uebersicht_aufklappen_wer_und_wohin(tmp_path):
    """18.11.2026 -> welche Clients (IP), „Aktivste Clients“ -> wohin sie fragen."""
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            for name, client in [("blocked.test.", "192.168.5.161"), ("blocked.test.", "192.168.5.161"),
                                 ("blocked.test.", "192.168.27.9"), ("www.example.de.", "192.168.5.161")]:
                await dns_ask(srv, name, client)
            st, d, _ = await c("GET", "/api/stats/top_clients?domain=Blocked.test.")
            assert st == 200 and d["domain"] == "blocked.test"
            assert [(x["ip"], x["count"], x["blocked"]) for x in d["clients"]] == [("192.168.5.161", 2, 2), ("192.168.27.9", 1, 1)]
            assert d["clients"][0]["name"] == "tablet.localdomain"            # PTR aus [[local]]
            st, d, _ = await c("GET", "/api/stats/top_domains?client=192.168.5.161")
            assert [(x["domain"], x["count"], x["blocked"]) for x in d["domains"]] == [("blocked.test", 2, 2), ("www.example.de", 1, 0)]
            st, d, _ = await c("GET", "/api/stats/top_domains?client=10.9.9.9")
            assert d["domains"] == []
    go(t())


def test_cache_restzeit():
    """Cache.lifetime: Restzeit und TTL; bei CNAME-Ketten das Glied, das zuerst abläuft; reines Ansehen."""
    import dns.name
    import dns.rrset

    from rhiza.cache import RANK_ANSWER, Cache
    now = [1000.0]
    c = Cache(clock=lambda: now[0])
    n = dns.name.from_text
    rr = dns.rrset.from_text
    c.put_rrset(rr("a.example.", 300, "IN", "A", "192.0.2.1"), RANK_ANSWER)
    c.put_rrset(rr("www.example.", 3600, "IN", "CNAME", "a.example."), RANK_ANSWER)
    c.put_negative(n("weg.example."), 1, nxdomain=True, soa=rr("example.", 60, "IN", "SOA", ". . 1 1 1 1 60"))
    c.put_rrset(rr("loop.example.", 60, "IN", "CNAME", "loop.example."), RANK_ANSWER)
    now[0] += 40
    assert c.lifetime(n("A.Example."), 1) == (260, 300)
    assert c.lifetime(n("www.example."), 1) == (260, 300)              # Ziel läuft vor dem CNAME ab
    assert c.lifetime(n("www.example."), 5) == (3560, 3600)            # nach dem CNAME selbst gefragt
    assert c.lifetime(n("www.example."), 28) is None                   # AAAA des Ziels liegt nicht im Cache
    assert c.lifetime(n("weg.example."), 28) == (20, 60) == c.lifetime(n("x.weg.example."), 1)
    assert c.lifetime(n("loop.example."), 1) is None and c.lifetime(n("nie.example."), 1) is None
    assert all(e.used == 0 for _, e in c.entries())
    now[0] += 260
    assert c.lifetime(n("www.example."), 1) is None                    # genau abgelaufen


def test_query_log_zeigt_cache_restzeit(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            await _traffic(srv)
            _, d, _ = await c("GET", "/api/queries")
            by = {(q["domain"], q["type"]): q["rhiza"] for q in d["queries"]}
            x = by["www.example.de", "A"]["cache"]
            assert 0 < x["left"] <= x["ttl"]
            assert by["nope.example.de", "A"]["cache"]["ttl"] > 0           # auch „gibt es nicht“ wird gemerkt
            assert by["blocked.test", "A"]["cache"] is False and by["extern.example.de", "A"]["cache"] is False
            srv.resolver.cache.flush()
            _, d, _ = await c("GET", "/api/queries")
            assert {q["domain"]: q["rhiza"]["cache"] for q in d["queries"]}["www.example.de"] is None     # nicht mehr im Cache

            class H:                                                         # Cache je Prozess: keine eindeutige Restzeit
                shared, total = False, 3
            srv.helpers = H()
            _, d, _ = await c("GET", "/api/queries")
            assert all(q["rhiza"]["cache"] is False for q in d["queries"])
    go(t())
