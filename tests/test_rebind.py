"""Rebind-Schutz wie Unbounds private-address: öffentliche Namen dürfen nicht auf
Adressen im eigenen Netz zeigen. Sonst kann eine fremde Webseite per DNS-Rebinding
Geräte im LAN ansprechen (Router-Oberfläche, Kameras, Shellys …)."""

import asyncio

import dns.edns
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype as T

from rhiza.config import Config
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from tests.lab import PORT, lab, lab_config

N = dns.name.from_text
NOERROR = dns.rcode.NOERROR
BLOCKED = dns.edns.EDECode.BLOCKED


def go(coro):
    return asyncio.run(coro)


def addrs(ans, t=T.A):
    return sorted(rd.to_text() for rr in ans.answer if rr.rdtype == t for rd in rr)


def rebind_ede(ans):
    return [e for e in ans.ede if e[0] == BLOCKED and "Rebind" in e[1]]


def test_vorgaben_wie_unbound_auf_der_opnsense():
    nets = Config().private_addresses
    for n in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
              "fc00::/8", "fd00::/8", "fe80::/10", "::1/128", "0.0.0.0/8", "192.0.2.0/24"]:
        assert n in nets
    assert not any(n.startswith("127.") for n in nets)   # DNSBL-Antworten (127.0.0.x) müssen durch


def test_private_adressen_aus_dem_internet_werden_entfernt():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            for name, typ in [("intern.example.de.", T.A), ("intern6.example.de.", T.AAAA),
                              ("gemappt.example.de.", T.AAAA), ("gemischt.example.de.", T.A)]:
                a = await r.resolve(N(name), typ)
                assert a.rcode == NOERROR and not addrs(a, typ), (name, a.answer)
                assert rebind_ede(a), name
            c = await r.resolve(N("zu-intern.example.de."), T.A)    # CNAME bleibt, Adresse nicht
            assert [rr.rdtype for rr in c.answer] == [T.CNAME] and rebind_ede(c)
            ok = await r.resolve(N("www.example.de."), T.A)          # öffentliche Antworten unberührt
            assert addrs(ok) == ["192.0.2.80"] and not ok.ede
            bl = await r.resolve(N("dnsbl.example.de."), T.A)        # DNSBL-Stil 127.0.0.x
            assert addrs(bl) == ["127.0.0.2"] and not bl.ede
            assert r.stats["rebind"] == 5
    go(t())


def test_auch_aus_dem_cache_und_bei_gleichzeitigen_anfragen():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            res = await asyncio.gather(*(r.resolve(N("intern.example.de."), T.A) for _ in range(5)))
            assert all(not a.answer and rebind_ede(a) for a in res)
            n = len(s["example"].log)
            a = await r.resolve(N("intern.example.de."), T.A)      # jetzt aus dem Cache
            assert a.cached and not a.answer and rebind_ede(a)
            assert len(s["example"].log) == n
    go(t())


def test_ausnahmen_lokale_zonen_forward_zonen_private_domains():
    async def t():
        async with lab():
            fwd = {"localdomain.": [f"127.0.0.70:{PORT}"]}
            r = Resolver(lab_config(forward_zones=fwd, private_domains=["example.de"]))
            assert addrs(await r.resolve(N("tablet.localdomain."), T.A)) == ["192.168.5.133"]
            assert addrs(await r.resolve(N("localhost."), T.A)) == ["127.0.0.1"]
            assert addrs(await r.resolve(N("localhost."), T.AAAA), T.AAAA) == ["::1"]
            a = await r.resolve(N("intern.example.de."), T.A)    # private_domains erlaubt es
            assert addrs(a) == ["192.168.5.9"] and not a.ede
            assert r.stats["rebind"] == 0
    go(t())


def test_abschaltbar():
    async def t():
        async with lab():
            r = Resolver(lab_config(rebind_protection=False))
            assert addrs(await r.resolve(N("intern.example.de."), T.A)) == ["192.168.5.9"]
    go(t())


def test_listener_meldet_ede_und_lokale_eintraege_bleiben():
    async def t():
        async with lab():
            local = [{"name": "nas.example.de", "type": "A", "value": "192.168.5.143"},
                     {"name": "kamera.test", "type": "CNAME", "value": "intern.example.de."}]
            cfg = lab_config(local=local)
            srv = DnsServer(Resolver(cfg), cfg)

            async def ask(name, typ="A"):
                q = dns.message.make_query(name, typ, use_edns=0)
                return dns.message.from_wire(await srv.handle(q.to_wire(), "192.168.5.161", udp=True))

            r = await ask("nas.example.de.")                 # eigener Eintrag: darf privat sein
            assert [rd.address for rd in r.answer[0]] == ["192.168.5.143"]
            r = await ask("intern.example.de.")
            assert r.rcode() == NOERROR and not r.answer
            assert any(o.code == BLOCKED and "Rebind" in o.text for o in r.options)
            r = await ask("kamera.test.")                         # eigener CNAME -> fremde private IP
            assert [rr.rdtype for rr in r.answer] == [T.CNAME]
    go(t())
