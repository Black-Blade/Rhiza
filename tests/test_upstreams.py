"""Upstream-DNS-Server (Weiterleiten statt Rekursion) – Schreibweise wie AdGuard, Strategien, Fallback,
Domain-Regeln, Rebind-Schutz, API. DoT/DoH/DoQ: Aufruf geprüft (echte Server nur auf der OPNsense)."""

import asyncio
import contextlib
import logging

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype as T
import dns.rrset
import pytest

from rhiza import upstreams
from rhiza.resolver import Resolver
from tests.lab import lab, lab_config
from tests.test_api import api_setup, dns_ask

N = dns.name.from_text


def addrs(ans):
    return sorted(x.to_text() for rr in ans.answer if rr.rdtype == T.A for x in rr)


class FakeUpstream:
    """Mini-Resolver: beantwortet alles mit RA – A = answer_ip, nx.* = NXDOMAIN. UDP und TCP."""

    def __init__(self, answer_ip="192.0.2.99", port=0):
        self.answer_ip, self.port, self.log = answer_ip, port, []

    def reply(self, data: bytes) -> bytes:
        q = dns.message.from_wire(data)
        r = dns.message.make_response(q)
        r.flags |= dns.flags.RA
        name, rdtype = q.question[0].name, q.question[0].rdtype
        self.log.append((name.to_text(), rdtype))
        if name.labels[0].lower() == b"nx":
            r.set_rcode(dns.rcode.NXDOMAIN)
        elif rdtype == T.A:
            r.answer.append(dns.rrset.from_text(name, 60, "IN", "A", self.answer_ip))
        return r.to_wire()

    async def start(self):
        loop = asyncio.get_running_loop()
        me = self

        class P(asyncio.DatagramProtocol):
            def connection_made(self, tr):
                self.tr = tr

            def datagram_received(self, data, addr):
                self.tr.sendto(me.reply(data), addr)
        self.udp, _ = await loop.create_datagram_endpoint(P, local_addr=("127.0.0.1", self.port))
        self.port = self.udp.get_extra_info("sockname")[1]

        async def tcp(reader, writer):
            try:
                while True:
                    n = int.from_bytes(await reader.readexactly(2), "big")
                    out = self.reply(await reader.readexactly(n))
                    writer.write(len(out).to_bytes(2, "big") + out)
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError):
                pass
            finally:
                writer.close()
        self.tcp = await asyncio.start_server(tcp, "127.0.0.1", self.port)
        return self

    async def stop(self):
        self.udp.close()
        self.tcp.close()


@contextlib.asynccontextmanager
async def fakes(*ips):
    ups = [await FakeUpstream(ip).start() for ip in ips]
    try:
        yield ups
    finally:
        for u in ups:
            await u.stop()


def go(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------ Schreibweise
def test_schreibweise_wie_adguard():
    p = upstreams.parse_server
    assert p("94.140.14.140") == upstreams.Upstream("udp", "94.140.14.140", 53, "", "94.140.14.140")
    assert p("94.140.14.140:5353").port == 5353
    assert (p("[2a10:50c0::1:ff]:53").host, p("[2a10:50c0::1:ff]:53").port) == ("2a10:50c0::1:ff", 53)
    assert p("2a10:50c0::1:ff").host == "2a10:50c0::1:ff"
    assert (p("tcp://9.9.9.9").kind, p("tcp://9.9.9.9").port) == ("tcp", 53)
    assert (p("tls://dns.quad9.net").kind, p("tls://dns.quad9.net").port) == ("tls", 853)
    h = p("https://dns.quad9.net/dns-query")
    assert (h.kind, h.host, h.port, h.path, h.url) == ("https", "dns.quad9.net", 443, "/dns-query", "https://dns.quad9.net/dns-query")
    assert p("https://dns.example:8443").url == "https://dns.example:8443/dns-query"
    assert p("quic://dns.adguard-dns.com").port == 853 and p("h3://dns.google/dns-query").kind == "h3"
    assert p("udp://dns.example").host == "dns.example"
    for bad in ["sdns://AQcAAA", "ftp://x", "tls://", "1.2.3.4:99999", "tcp://9.9.9.9/pfad", "bad name!", "[::1", "1.2.3"]:
        with pytest.raises(ValueError):
            p(bad)

    spec = upstreams.parse("""# Kommentar
9.9.9.9
tls://dns.quad9.net
[/fritz.box/]192.168.178.1
[/a.de/b.de/]1.1.1.1 tcp://8.8.8.8
[/*.lan/]192.168.5.1
[/heise.de/]#
sdns://kaputt
[/x.de/
""")
    assert [u.text for u in spec.default] == ["9.9.9.9", "tls://dns.quad9.net"]
    assert len(spec.rules) == 5
    assert spec.errors[0].startswith("Zeile 8:") and "sdns" in spec.errors[0] and spec.errors[1].startswith("Zeile 9:")
    m = lambda n: upstreams.match(spec, N(n))
    assert m("fritz.box.").servers[0].host == "192.168.178.1"
    assert m("www.b.de.").servers[1].kind == "tcp"
    assert m("pc.lan.").servers[0].host == "192.168.5.1" and m("lan.") is None      # Platzhalter: nur darunter
    assert m("www.heise.de.").servers is None                                        # „#“ = normaler Weg
    assert m("example.com.") is None
    deep = upstreams.parse("[/de/]1.1.1.1\n[/x.de/]2.2.2.2")
    assert upstreams.match(deep, N("a.x.de.")).servers[0].host == "2.2.2.2"         # genauere Domain gewinnt


def test_feld_aufteilen():
    srv, rules = upstreams.split_text("# Quad9\ntls://dns.quad9.net\n\n# Fritzbox\n[/fritz.box/]192.168.178.1\n9.9.9.9")
    assert srv == "# Quad9\ntls://dns.quad9.net\n9.9.9.9" and rules == "# Fritzbox\n[/fritz.box/]192.168.178.1"
    spec, errs = upstreams.check_fields(srv, rules)
    assert errs == [] and len(spec.default) == 2 and upstreams.match(spec, N("x.fritz.box.")) is not None


# ------------------------------------------------------------------ Weiterleiten
def test_weiterleiten_statt_rekursion():
    async def t():
        async with lab(), fakes("192.0.2.99") as (f,):
            r = Resolver(lab_config())
            assert addrs(await r.resolve(N("www.example.de."), T.A)) == ["192.0.2.80"]   # ab Root (Lab)
            errs = r.configure_upstreams("forward", f"127.0.0.1:{f.port}", timeout=1)
            assert errs == [] and r.forwarding
            trace = []
            a = await r.resolve(N("www.example.com."), T.A, trace=trace)
            assert addrs(a) == ["192.0.2.99"] and a.origin == "forward"           # Query-Log: „Weitergeleitet“
            assert any("[Upstream UDP]" in line for line in trace)
            assert (await r.resolve(N("nx.example.com."), T.A)).rcode == dns.rcode.NXDOMAIN
            n = len(f.log)
            assert (await r.resolve(N("www.example.com."), T.A)).origin == "cache" and len(f.log) == n
            e = dict(r.cache.entries())[(N("www.example.com."), T.A)]
            assert e.src["proto"] == "UDP" and e.src["forward"] is True
            # TCP
            r.configure_upstreams("forward", f"tcp://127.0.0.1:{f.port}", timeout=1)
            assert addrs(await r.resolve(N("tcp.example.com."), T.A)) == ["192.0.2.99"]
            # zurück auf Rekursion
            r.configure_upstreams("recursive", f"127.0.0.1:{f.port}")
            assert not r.forwarding and addrs(await r.resolve(N("www.example.de."), T.A)) == ["192.0.2.80"]
            assert (await r.resolve(N("www.example.com."), T.A, trace=[])).origin in ("upstream", "cache")   # ab Root
    go(t())


def test_strategie_ausfall_und_fallback(monkeypatch):
    monkeypatch.setattr(upstreams.random, "choices", lambda seq, weights: [0])   # Lastverteilung: immer der erste zuerst

    async def t():
        async with lab(), fakes("192.0.2.1", "192.0.2.2", "192.0.2.3") as (a, b, c):
            tot = "127.0.0.1:9"                                                     # dort antwortet niemand
            r = Resolver(lab_config())
            r.configure_upstreams("forward", f"{tot}\n127.0.0.1:{a.port}", strategy="load_balance", timeout=0.3)
            for i in range(4):
                assert addrs(await r.resolve(N(f"lb{i}.example.com."), T.A)) == ["192.0.2.1"]   # toter Server übersprungen
            assert r.pool.stats[tot].fails >= 1
            r.configure_upstreams("forward", f"127.0.0.1:{a.port} 127.0.0.1:{b.port}", strategy="parallel", timeout=1)
            assert addrs(await r.resolve(N("par.example.com."), T.A)) in (["192.0.2.1"], ["192.0.2.2"])
            assert sum(1 for x in a.log + b.log if x[0] == "par.example.com.") == 2          # beide gefragt
            r.configure_upstreams("forward", tot, fallback=f"127.0.0.1:{c.port}", timeout=0.3)
            assert addrs(await r.resolve(N("fb.example.com."), T.A)) == ["192.0.2.3"]       # Fallback springt ein
            r.configure_upstreams("forward", tot, timeout=0.3)
            assert (await r.resolve(N("weg.example.com."), T.A)).rcode == dns.rcode.SERVFAIL
    go(t())


def test_domain_regeln_auch_bei_rekursion_und_rebind():
    async def t():
        async with lab(), fakes("192.0.2.99", "10.0.0.5") as (f, priv):
            r = Resolver(lab_config())
            r.configure_upstreams("recursive", f"[/example.de/]127.0.0.1:{f.port}\n[/intern.test/]127.0.0.1:{priv.port}")
            assert addrs(await r.resolve(N("www.example.de."), T.A)) == ["192.0.2.99"]     # Regel statt Lab
            assert addrs(await r.resolve(N("www.example.com."), T.A)) != ["192.0.2.99"]    # sonst ab Root
            assert addrs(await r.resolve(N("nas.intern.test."), T.A)) == ["10.0.0.5"]      # Regel: private IP erlaubt
            r.configure_upstreams("forward", f"127.0.0.1:{priv.port}", flush=True)       # Weg geändert -> Cache leer
            assert addrs(await r.resolve(N("router.example.com."), T.A)) == []             # Standard-Upstream: Rebind-Schutz
            # „#“ = Standard-Weg (wie AdGuard): Ausnahme von einer breiteren Regel
            r.configure_upstreams("recursive", f"[/de/]127.0.0.1:{f.port}\n[/example.de/]#", flush=True)
            assert addrs(await r.resolve(N("irgendwas.de."), T.A)) == ["192.0.2.99"]       # [/de/] -> Upstream
            assert addrs(await r.resolve(N("www.example.de."), T.A)) == ["192.0.2.80"]     # [/example.de/]# -> ab Root
    go(t())


def test_dot_doh_doq_aufrufe(monkeypatch):
    """Ohne echte Zertifikate: Aufrufe abfangen – richtige Adresse, Port, Servername, DoH-Verbindung wiederverwendet."""
    calls = []

    def fake(kind):
        async def f(q, where, **kw):
            calls.append((kind, where, kw))
            r = dns.message.make_response(q)
            r.flags |= dns.flags.RA
            r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "192.0.2.42"))
            return r
        return f
    monkeypatch.setattr(upstreams.dns.asyncquery, "tls", fake("tls"))
    monkeypatch.setattr(upstreams.dns.asyncquery, "https", fake("https"))
    monkeypatch.setattr(upstreams.dns.asyncquery, "quic", fake("quic"))

    async def t():
        async with lab():
            r = Resolver(lab_config())
            # Server-Name wird selbst ab Root aufgelöst (Lab: www.example.de = 192.0.2.80)
            r.configure_upstreams("forward", "tls://www.example.de")
            assert addrs(await r.resolve(N("a.example.com."), T.A)) == ["192.0.2.42"]
            kind, where, kw = calls[-1]
            assert (kind, where, kw["port"], kw["server_hostname"]) == ("tls", "192.0.2.80", 853, "www.example.de")
            r.configure_upstreams("forward", "https://dns.example/dns-query", bootstrap="192.0.2.9")
            posts = []

            class FakeClient:                                   # statt httpx: Aufruf merken, Antwort bauen
                async def post(self, url, content, headers, extensions):
                    q = dns.message.from_wire(content)
                    posts.append((url, headers, extensions, id(self)))
                    resp = dns.message.make_response(q)
                    resp.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "192.0.2.43"))
                    return type("R", (), {"status_code": 200, "content": resp.to_wire()})()

                async def aclose(self):
                    pass
            r.pool._addr["dns.example"] = (["192.0.2.7"], 1e18)
            r.pool._clients[("https://dns.example/dns-query", "192.0.2.7")] = FakeClient()
            assert addrs(await r.resolve(N("b.example.com."), T.A)) == ["192.0.2.43"]
            await r.resolve(N("c.example.com."), T.A)
            url, headers, ext, cid = posts[0]
            assert url == "https://192.0.2.7/dns-query" and headers["host"] == "dns.example"
            assert ext == {"sni_hostname": "dns.example"} and posts[1][3] == cid               # SNI, offen gehalten
            assert r.pool._doh_client(upstreams.parse_server("https://x.de"), "1.2.3.4") is \
                r.pool._doh_client(upstreams.parse_server("https://x.de"), "1.2.3.4")
            await r.pool.close()
            r.configure_upstreams("forward", "quic://192.0.2.8:784")
            await r.resolve(N("d.example.com."), T.A)
            assert calls[-1][0] == "quic" and calls[-1][1] == "192.0.2.8" and calls[-1][2]["port"] == 784
            r.configure_upstreams("forward", "tls://9.9.9.9", bootstrap="9.9.9.10\ntls://x.de")
            assert "Bootstrap" in " ".join(r.configure_upstreams("forward", "tls://9.9.9.9", bootstrap="tls://x.de"))
    go(t())


# ------------------------------------------------------------------ API
def test_upstream_api(tmp_path):
    async def t():
        async with fakes("192.0.2.99") as (f,):
            async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
                st, d, _ = await c("GET", "/api/rhiza/upstream")
                assert d["mode"] == "recursive" and d["source"] == "Konfiguration" and not d["forwarding"]
                st, d, _ = await c("POST", "/api/rhiza/upstream/check", {"mode": "forward", "text": "9.9.9.9\nsdns://x\n[/a.de/]1.1.1.1"})
                assert d["servers"] == 1 and d["rules"] == 1 and d["errors"][0].startswith("Upstream-Server, Zeile 2:")
                st, d, _ = await c("POST", "/api/rhiza/upstream/check", {"mode": "forward", "text": "[/x.de/]1.1.1.1", "rules": "9.9.9.9"})
                assert any("Domain-Regeln“" in e for e in d["errors"]) and any("Upstream-Server“" in e for e in d["errors"])
                st, d, _ = await c("POST", "/api/rhiza/upstream/check", {"mode": "recursive", "text": "sdns://x", "rules": ""})
                assert d["errors"] == []                                             # ab Root: Upstream-Feld ruht
                bad = {"mode": "forward", "text": "sdns://x"}
                st, d, _ = await c("PUT", "/api/rhiza/upstream", bad)
                assert st == 400 and srv.settings.upstream() is None                # nichts Halbes gespeichert
                assert (await c("PUT", "/api/rhiza/upstream", {"mode": "forward", "text": ""}))[0] == 400
                ok = {"mode": "forward", "text": f"127.0.0.1:{f.port}", "strategy": "parallel", "timeout": 1}
                st, d, _ = await c("PUT", "/api/rhiza/upstream", ok)
                assert st == 200 and d["forwarding"] is True
                r = await dns_ask(srv, "www.example.com.", "192.168.5.47")
                assert sorted(x.to_text() for rr in r.answer for x in rr) == ["192.0.2.99"]
                st, d, _ = await c("GET", "/api/rhiza/upstream")
                assert d["source"] == "Oberfläche" and d["stats"][0]["n"] >= 1
                st, d, _ = await c("POST", "/api/rhiza/upstream/test",
                                   {"text": f"127.0.0.1:{f.port}\n127.0.0.1:9", "timeout": 0.5, "name": "test.example"})
                res = {x["text"]: x for x in d["results"]}
                assert res[f"127.0.0.1:{f.port}"]["ok"] and res[f"127.0.0.1:{f.port}"]["answer"] == ["192.0.2.99"]
                assert res["127.0.0.1:9"]["ok"] is False and "keine Antwort" in res["127.0.0.1:9"]["error"]
                st, d, _ = await c("POST", "/api/rhiza/upstream/test", {"mode": "recursive", "text": "", "rules": "",
                                                                        "name": "www.example.de"})
                assert d["results"][0]["kind"] == "Rekursion" and d["results"][0]["ok"]          # ab Root: frisch aufgelöst
                assert d["results"][0]["answer"] == ["192.0.2.80"]
                # Cache nur leeren, wenn sich der Weg ändert
                await dns_ask(srv, "www.example.com.", "192.168.5.47")
                n = len(srv.resolver.cache)
                st, d, _ = await c("PUT", "/api/rhiza/upstream", dict(ok, timeout=2))            # nur Timeout
                assert d["flushed"] is None and len(srv.resolver.cache) == n
                st, d, _ = await c("PUT", "/api/rhiza/upstream", dict(ok, rules="[/example.com/]127.0.0.1:9"))
                assert "example.com" in d["flushed"] and len(srv.resolver.cache) < n               # nur dieser Zweig
                await c("PUT", "/api/rhiza/upstream", dict(ok, rules=""))
                st, d, _ = await c("PUT", "/api/rhiza/upstream", {"mode": "recursive", "text": f"127.0.0.1:{f.port}"})
                assert d["flushed"].startswith("Cache geleert") and not srv.resolver.forwarding
    go(t())


def test_so_wenig_root_wie_noetig(tmp_path):
    """Beim Weiterleiten kein Priming/Selbsttest – Root-Einträge erst, wenn auf „ab Root“ umgeschaltet wird."""
    from rhiza import selftest

    def roots(srv):
        return [k for k, _ in srv.resolver.cache.entries() if k[0] == dns.name.root and k[1] == T.NS]

    async def t():
        async with fakes("192.0.2.99") as (f,):
            async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db"), selftest_interval=0) as (srv, c):
                srv.resolver.cache.flush()
                await c("PUT", "/api/rhiza/upstream", {"mode": "forward", "text": f"127.0.0.1:{f.port}"})
                await dns_ask(srv, "www.example.com.", "192.168.5.47")
                assert roots(srv) == []                                     # Weiterleiten: nichts von Root im Cache
                await c("PUT", "/api/rhiza/upstream", {"mode": "recursive", "text": f"127.0.0.1:{f.port}"})
                for _ in range(50):                                        # Priming läuft im Hintergrund
                    if roots(srv):
                        break
                    await asyncio.sleep(0.05)
                assert roots(srv)                                           # ab Root: jetzt geprimt
        ran = []

        async def fake_run(c):                                              # darf nicht laufen
            ran.append(1)
        orig = selftest.run
        selftest.run = fake_run
        try:
            cfg2 = lab_config(selftest_interval=0.01)
            n = {"i": 0}

            def skip():
                n["i"] += 1
                if n["i"] >= 3:
                    cfg2.selftest_interval = 0
                return True
            await selftest.periodic(cfg2, logging.getLogger("t"), skip=skip)
            assert ran == []                                               # Weiterleiten: Selbsttest ruht
        finally:
            selftest.run = orig
    go(t())


def test_bootstrap_ns_ohne_glue_keine_schleife(monkeypatch):
    """OPNsense 05.11.2026: quic://dns.adguard-dns.com hängte den Dienst bis 18 s – die NS von adguard-dns.com haben
    kein Glue, deren Namen gingen beim Bootstrap an den Upstream, der selbst den Bootstrap braucht -> Schleife.
    Lab: www.zweistufig.de hat NS ohne Glue über zwei Stufen (wie netcup)."""
    calls = []

    async def fake_tls(q, where, **kw):
        calls.append(where)
        r = dns.message.make_response(q)
        r.flags |= dns.flags.RA
        r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "192.0.2.42"))
        return r
    monkeypatch.setattr(upstreams.dns.asyncquery, "tls", fake_tls)

    async def t():
        async with lab():
            r = Resolver(lab_config())
            r.configure_upstreams("forward", "tls://www.zweistufig.de")
            t0 = asyncio.get_running_loop().time()
            res = await asyncio.gather(*(r.resolve(N(f"n{i}.example.com."), T.A) for i in range(5)))
            assert all(addrs(a) == ["192.0.2.42"] for a in res)
            assert asyncio.get_running_loop().time() - t0 < 3                      # keine Schleife bis zum Timeout
            assert set(calls) == {"192.0.2.77"}                                     # Server-Name ab Root aufgelöst
            n = sum(1 for k, _ in r.cache.entries() if k[0] == N("www.zweistufig.de."))
            assert n == 1                                                           # Bootstrap einmal, nicht fünfmal
    go(t())


def test_cache_haltedauer_einstellbar(tmp_path):
    """Einstellbar, wie lange der Cache Einträge hält – gilt sofort für neue Einträge."""
    async def t():
        async with fakes("192.0.2.99") as (f,):
            async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
                st, d, _ = await c("GET", "/api/rhiza/cache/settings")
                assert d["source"] == "Konfiguration" and d["max_ttl"] == srv.cfg.max_ttl
                await c("PUT", "/api/rhiza/upstream", {"mode": "forward", "text": f"127.0.0.1:{f.port}"})
                st, d, _ = await c("PUT", "/api/rhiza/cache/settings", {"min_ttl": 600, "max_ttl": 3600})
                assert st == 200 and d["source"] == "Oberfläche" and srv.resolver.cache.min_ttl == 600
                await dns_ask(srv, "kurz.example.com.", "192.168.5.47")              # Fake-Upstream: TTL 60
                r = await dns_ask(srv, "kurz.example.com.", "192.168.5.47")          # aus dem Cache
                assert 590 <= r.answer[0].ttl <= 600                                  # auf Mindest-TTL verlängert
                for bad in [{"min_ttl": -1}, {"max_ttl": 10}, {"min_ttl": 5000, "max_ttl": 3600},
                            {"max_entries": 5}, {"stale_max_age": "1 Tag"}]:
                    assert (await c("PUT", "/api/rhiza/cache/settings", bad))[0] == 400, bad
                assert srv.resolver.cache.min_ttl == 600                              # Fehler ändert nichts
    go(t())


def test_ausnahmen_von_der_mindest_ttl(tmp_path):
    """13.12.2026: Mindest-TTL 1 h, aber eigene Domain/DynDNS sollen die TTL des Servers behalten. Neue Ausnahme
    wirkt sofort (passende Einträge raus), andere Namen behalten die Mindest-TTL, Ausnahmen bleiben beim Speichern
    der übrigen Werte erhalten."""
    async def t():
        async with fakes("192.0.2.99") as (f,):
            async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
                await c("PUT", "/api/rhiza/upstream", {"mode": "forward", "text": f"127.0.0.1:{f.port}"})
                st, d, _ = await c("PUT", "/api/rhiza/cache/settings", {"min_ttl": 3600, "max_ttl": 86400})
                assert st == 200 and d["min_ttl_except"] == []
                for n in ("www.eigene.example.", "andere.example.com.", "eigene.example."):
                    await dns_ask(srv, n, "192.168.5.47")                            # Fake-Upstream: TTL 60
                r = await dns_ask(srv, "www.eigene.example.", "192.168.5.47")
                assert r.answer[0].ttl > 3000                                          # noch verlängert
                st, d, _ = await c("PUT", "/api/rhiza/cache/settings",
                                   {"min_ttl_except": "# eigene Domain\n||eigene.example^\n"})
                assert st == 200 and d["min_ttl_except"] == ["||eigene.example^"] and d["flushed"] == 2
                for n in ("www.eigene.example.", "eigene.example."):
                    await dns_ask(srv, n, "192.168.5.47")                            # neu geholt
                    r = await dns_ask(srv, n, "192.168.5.47")
                    assert r.answer[0].ttl <= 60, n                                    # TTL des Servers
                r = await dns_ask(srv, "andere.example.com.", "192.168.5.47")
                assert r.answer[0].ttl > 3000                                          # Mindest-TTL gilt weiter
                st, d, _ = await c("PUT", "/api/rhiza/cache/settings", {"max_ttl": 43200})
                assert d["min_ttl_except"] == ["||eigene.example^"] and d["flushed"] == 0   # bleibt erhalten
                st, d, _ = await c("PUT", "/api/rhiza/cache/settings", {"min_ttl_except": "kein name!"})
                assert st == 400, (st, d)
                assert "Mindest-TTL" in str(d), d
                assert srv.cache_config()["min_ttl_except"] == ["||eigene.example^"]  # Fehler ändert nichts
    go(t())
