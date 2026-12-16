"""Unbound-Ersatz: lokale Zonen, Forward-Zonen, lokale Einträge, Umgehungsschutz."""

import asyncio

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataset
import dns.rdatatype as T

from rhiza import health
from rhiza.config import Config
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from tests.lab import PORT, lab, lab_config

N = dns.name.from_text
NOERROR, NXDOMAIN = dns.rcode.NOERROR, dns.rcode.NXDOMAIN


def go(coro):
    return asyncio.run(coro)


def addrs(ans, t=T.A):
    return sorted(rd.to_text() for rr in ans.answer if rr.rdtype == t for rd in rr)


def upstream_log(s):
    return [n for srv in s.values() for n in srv.names_received()]


FORWARD = {"localdomain.": [f"127.0.0.70:{PORT}"], "168.192.in-addr.arpa.": [f"127.0.0.70:{PORT}"]}


def test_private_zonen_bleiben_im_haus():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            a = await r.resolve(N("35.16.168.192.in-addr.arpa."), T.PTR)
            assert a.rcode == NXDOMAIN and a.authority[0].rdtype == T.SOA
            assert (await r.resolve(N("drucker.local."), T.A)).rcode == NXDOMAIN
            assert (await r.resolve(N("geheim.onion."), T.A)).rcode == NXDOMAIN
            assert (await r.resolve(N("nas.home.arpa."), T.A)).rcode == NXDOMAIN
            assert (await r.resolve(N("1.0.0.10.in-addr.arpa."), T.PTR)).rcode == NXDOMAIN
            assert (await r.resolve(N("20.0.16.172.in-addr.arpa."), T.PTR)).rcode == NXDOMAIN
            assert addrs(await r.resolve(N("localhost."), T.A)) == ["127.0.0.1"]
            assert addrs(await r.resolve(N("localhost."), T.AAAA), T.AAAA) == ["::1"]
            assert upstream_log(s) == []                       # nichts ging nach draußen
    go(t())


def test_oeffentliche_reverse_zone_wird_normal_aufgeloest():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            await r.resolve(N("1.1.1.1.in-addr.arpa."), T.PTR)
            assert upstream_log(s)                             # 1.1.1.1 ist nicht privat
    go(t())


def test_umgehungsschutz():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            a = await r.resolve(N("use-application-dns.net."), T.A)
            assert a.rcode == NXDOMAIN and a.ede[0][0] == dns.edns.EDECode.BLOCKED
            assert (await r.resolve(N("mask.icloud.com."), T.AAAA)).rcode == NXDOMAIN
            assert (await r.resolve(N("mask-h2.icloud.com."), T.A)).rcode == NXDOMAIN
            d = await r.resolve(N("_dns.resolver.arpa."), T.SVCB)
            assert d.rcode == NOERROR and not d.answer
            assert upstream_log(s) == []
            r2 = Resolver(lab_config(special_domains=False))
            await r2.resolve(N("use-application-dns.net."), T.A)
            assert upstream_log(s)                             # abgeschaltet -> normal gefragt
    go(t())


def test_forward_zonen_an_dnsmasq():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config(forward_zones=FORWARD))
            assert addrs(await r.resolve(N("tablet.localdomain."), T.A)) == ["192.168.5.133"]
            ptr = await r.resolve(N("133.5.168.192.in-addr.arpa."), T.PTR)
            assert addrs(ptr, T.PTR) == ["tablet.localdomain."]  # Forward schlägt lokale Zone
            assert (await r.resolve(N("gibtsnicht.localdomain."), T.A)).rcode == NXDOMAIN
            assert (await r.resolve(N("20.7.168.192.in-addr.arpa."), T.PTR)).rcode == NXDOMAIN
            others = [n for k, srv in s.items() if k != "dnsmasq" for n in srv.names_received()]
            assert others == []                                # nur dnsmasq wurde gefragt
            n = len(s["dnsmasq"].log)
            await r.resolve(N("tablet.localdomain."), T.A)
            assert len(s["dnsmasq"].log) == n                  # zweites Mal aus dem Cache
    go(t())


def test_forward_cname_nach_aussen_wird_weiter_aufgeloest():
    async def t():
        async with lab() as s:
            s["dnsmasq"].zones[0].replace_rdataset(
                N("web.localdomain."),
                dns.rdataset.from_text("IN", "CNAME", 300, "www.example.de."))
            r = Resolver(lab_config(forward_zones=FORWARD))
            a = await r.resolve(N("web.localdomain."), T.A)
            assert a.answer[0].rdtype == T.CNAME and addrs(a) == ["192.0.2.80"]
    go(t())


LANCACHE = [{"name": "lancache.steamcontent.com", "type": "A", "value": "192.168.13.78",
             "except": ["192.168.13.78/32"]},
            {"name": "*.spiel.test", "type": "A", "value": "10.0.0.5"},
            {"name": "git.intern.test", "type": "CNAME", "value": "www.example.de."}]


async def ask(srv, name, rdtype, client):
    q = dns.message.make_query(name, rdtype)
    return dns.message.from_wire(await srv.handle(q.to_wire(), client, udp=True))


def test_lokale_eintraege_mit_client_ausnahme():
    async def t():
        async with lab():
            cfg = lab_config(local=LANCACHE)
            srv = DnsServer(Resolver(cfg), cfg)
            r = await ask(srv, "lancache.steamcontent.com.", "A", "192.168.5.161")
            assert [rd.address for rd in r.answer[0]] == ["192.168.13.78"]
            r = await ask(srv, "lancache.steamcontent.com.", "AAAA", "192.168.5.161")
            assert r.rcode() == NOERROR and not r.answer           # Name lokal, Typ nicht -> NODATA
            r = await ask(srv, "lancache.steamcontent.com.", "A", "192.168.13.78")
            assert r.rcode() == NXDOMAIN                           # der Cache selbst löst normal auf
            r = await ask(srv, "a.spiel.test.", "A", "192.168.5.161")
            assert [rd.address for rd in r.answer[0]] == ["10.0.0.5"]
            r = await ask(srv, "git.intern.test.", "A", "192.168.5.161")
            assert [rr.rdtype for rr in r.answer] == [T.CNAME, T.A]
            assert r.answer[1][0].address == "192.0.2.80"           # CNAME-Ziel weiter aufgelöst
    go(t())


def test_health_check():
    async def t():
        async with lab():
            cfg = lab_config()
            srv = DnsServer(Resolver(cfg), cfg)
            await srv.start(["127.0.0.2:15356"])
            try:
                ok, msg = await health.check("127.0.0.2", 15356)
                assert ok, msg
            finally:
                await srv.stop()
            ok, _ = await health.check("127.0.0.2", 15357, timeout=0.5)   # da läuft nichts
            assert not ok
    go(t())


def test_konfiguration_mit_tabellen(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text("""
[listener]
listen = ["0.0.0.0:5353", "127.0.0.1:5353"]

[forward_zones]
"localdomain." = ["127.0.0.1:53053"]
"168.192.in-addr.arpa." = "127.0.0.1:53053"

[[local]]
name = "lancache.steamcontent.com"
type = "A"
value = "192.168.13.78"
except = ["192.168.13.78/32"]

[cache]
cache_max_entries = 50000
""", encoding="utf-8")
    c = Config.load(str(p))
    assert c.listen == ["0.0.0.0:5353", "127.0.0.1:5353"]
    assert c.forward_zones["localdomain."] == ["127.0.0.1:53053"]
    assert c.local[0]["except"] == ["192.168.13.78/32"] and c.cache_max_entries == 50000
    r = Resolver(c)
    assert r.forward.match(N("x.168.192.in-addr.arpa."))[1] == [("127.0.0.1", 53053)]


def test_passwort_in_konfiguration_schreiben(tmp_path):
    """rhiza passwd --write: nur die eine Zeile ändern, Rest und Rechte bleiben."""
    import os

    from rhiza.__main__ import set_toml_key
    p = tmp_path / "rhiza.toml"
    p.write_text('[api]\n# api_password_hash = "pbkdf2_sha256$…"\napi_session_timeout = 1800\n\n[cache]\nx = 1\n')
    os.chmod(p, 0o600)
    set_toml_key(str(p), "api_password_hash", 'api_password_hash = "pbkdf2_sha256$1$a$b"')
    t = p.read_text()
    assert 'api_password_hash = "pbkdf2_sha256$1$a$b"' in t and "# api_password_hash" not in t
    assert "api_session_timeout = 1800" in t and "[cache]" in t and oct(os.stat(p).st_mode & 0o777) == "0o600"
    q = tmp_path / "ohne.toml"
    q.write_text('listen = ["127.0.0.1:5300"]\n')
    set_toml_key(str(q), "api_password_hash", 'api_password_hash = "h"')
    assert Config.load(str(q)).api_password_hash == "h"


def test_zonen_index_laengste_zone_und_platzhalter():
    """Index statt Durchlauf (Lasttest-Fund): gleiche Ergebnisse, Groß/Klein egal, längste Zone gewinnt."""
    import dns.name
    from rhiza.local import LocalRecords, ZoneIndex
    N = dns.name.from_text
    idx = ZoneIndex([N("arpa."), N("in-addr.arpa."), N("168.192.in-addr.arpa."), N("localdomain.")])
    assert idx.longest(N("1.1.168.192.IN-ADDR.arpa.")) == N("168.192.in-addr.arpa.")
    assert idx.longest(N("8.8.8.8.in-addr.arpa.")) == N("in-addr.arpa.")
    assert idx.longest(N("NAS.LocalDomain.")) == N("localdomain.")
    assert idx.longest(N("example.com.")) is None and ZoneIndex([]).longest(N("a.b.")) is None
    recs = LocalRecords([{"name": "*.lan.test", "type": "A", "value": "10.0.0.1"},
                         {"name": "Host.Lan.Test", "type": "A", "value": "10.0.0.2"},
                         {"name": "host.lan.test", "type": "TXT", "value": "\"x\""}])
    a = recs.answer(N("HOST.lan.test."), dns.rdatatype.A, None)
    assert sorted(rd.to_text() for rr in a.answer for rd in rr) == ["10.0.0.1", "10.0.0.2"]   # exakt + Platzhalter
    assert recs.answer(N("lan.test."), dns.rdatatype.A, None) is None                        # Platzhalter nicht für Basis
    assert recs.answer(N("x.y.lan.test."), dns.rdatatype.A, None).answer[0][0].to_text() == "10.0.0.1"
    assert recs.answer(N("other.test."), dns.rdatatype.A, None) is None
