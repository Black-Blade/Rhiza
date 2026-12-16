"""Resolver gegen die lokale Test-Hierarchie (echte DNS-Pakete über 127.0.0.x)."""

import asyncio
import time

import dns.edns
import dns.name
import dns.rcode
import dns.rdatatype as T

from tests.lab import lab, lab_config
from rhiza.resolver import Resolver

N = dns.name.from_text
NOERROR, NXDOMAIN, SERVFAIL = dns.rcode.NOERROR, dns.rcode.NXDOMAIN, dns.rcode.SERVFAIL


def ips(ans, t=T.A):
    return sorted(rd.address for rr in ans.answer if rr.rdtype == t for rd in rr)


def go(coro):
    return asyncio.run(coro)


class FakeClock:
    def __init__(self):
        self.t = time.time()

    def __call__(self):
        return self.t


# --------------------------------------------------------------------- Grundlagen
def test_aufloesung_und_qname_minimierung():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            a = await r.resolve(N("www.example.de."), T.A)
            assert a.rcode == NOERROR and ips(a) == ["192.0.2.80"]
            root = [n.lower() for n in s["root_a"].names_received() + s["root_b"].names_received()]
            de = [n.lower() for n in s["de1"].names_received() + s["de2"].names_received()]
            assert root and set(root) == {"de."}, root           # Root sieht nur "de."
            assert de and set(de) == {"example.de."}, de         # .de sieht nur "example.de."
    go(t())


def test_ohne_minimierung_sieht_root_alles():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config(qname_minimization=False))
            await r.resolve(N("www.example.de."), T.A)
            assert "www.example.de." in [n.lower() for n in s["root_a"].names_received()]
    go(t())


def test_0x20_wird_genutzt_aber_nicht_an_clients_weitergereicht():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            a = await r.resolve(N("alias.example.de."), T.A)
            got = s["example"].names_received()
            assert any(n != n.lower() for n in got), got         # gemischte Schreibweise upstream
            assert [rr.name.to_text() for rr in a.answer] == ["alias.example.de.", "www.example.de."]
            assert a.answer[0][0].target.to_text() == "www.example.de."   # auch Rdata sauber
    go(t())


def test_cname_ueber_zonengrenze():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            a = await r.resolve(N("extern.example.de."), T.A)
            assert a.answer[0].rdtype == T.CNAME and ips(a) == ["192.0.2.50"]
    go(t())


def test_ns_ohne_glue_out_of_bailiwick():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            assert ips(await r.resolve(N("www.outside.de."), T.A)) == ["192.0.2.60"]
    go(t())


def test_nxdomain_mit_soa_und_cache_inkl_rfc8020():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            a = await r.resolve(N("nope.example.de."), T.A)
            assert a.rcode == NXDOMAIN and a.authority and a.authority[0].rdtype == T.SOA
            before = len(s["example"].log)
            b = await r.resolve(N("nope.example.de."), T.AAAA)          # NXDOMAIN gilt für alle Typen
            c = await r.resolve(N("tief.unter.nope.example.de."), T.A)  # RFC 8020
            assert b.rcode == NXDOMAIN and c.rcode == NXDOMAIN
            assert len(s["example"].log) == before                      # alles aus dem Cache
    go(t())


def test_nodata():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            a = await r.resolve(N("www.example.de."), T.MX)
            assert a.rcode == NOERROR and not a.answer and a.authority[0].rdtype == T.SOA
    go(t())


def test_aaaa():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            assert ips(await r.resolve(N("www.example.de."), T.AAAA), T.AAAA) == ["2001:db8::80"]
    go(t())


def test_leere_zwischenknoten_mit_minimierung():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            assert ips(await r.resolve(N("deep.a.b.c.example.de."), T.A)) == ["192.0.2.99"]
    go(t())


# --------------------------------------------------------------- Kaputte Server
def test_server_mit_nxdomain_fuer_zwischenknoten_rueckfall():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            assert ips(await r.resolve(N("x.y.ent.de."), T.A)) == ["192.0.2.75"]
    go(t())


def test_toter_server_wird_umgangen():
    async def t():
        async with lab() as s:
            s["de1"].modes["drop"] = True      # der sonst bevorzugte .de-Server ist tot
            s["de2"].modes["drop"] = False
            r = Resolver(lab_config())
            t0 = time.perf_counter()
            a = await r.resolve(N("www.example.de."), T.A)
            dt = time.perf_counter() - t0
            assert ips(a) == ["192.0.2.80"]
            assert dt < 1.5, dt                # gestaffelte Parallelanfrage statt vollem Timeout
    go(t())


def test_latenz_bevorzugt_schnellen_server():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            for i in range(12):
                assert ips(await r.resolve(N(f"w{i}.slow.de."), T.A)) == ["192.0.2.70"]
            slow = len(s["slow_a"].log)
            fast = len(s["slow_b"].log)
            assert fast >= 10 and slow <= 2, (fast, slow)
    go(t())


def test_tc_bit_fuehrt_zu_tcp():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            assert ips(await r.resolve(N("www.tc.de."), T.A)) == ["192.0.2.71"]
            assert any(proto == "tcp" for _, _, proto in s["tc"].log)
    go(t())


def test_server_ohne_0x20_wird_erkannt():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            assert ips(await r.resolve(N("www.nocase.de."), T.A)) == ["192.0.2.72"]
            assert r.infra.get("127.0.0.44").no_case
    go(t())


def test_cache_poisoning_wird_abgewehrt():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            assert ips(await r.resolve(N("www.poison.de."), T.A)) == ["192.0.2.73"]
            assert ips(await r.resolve(N("www.example.de."), T.A)) == ["192.0.2.80"]
            assert ips(await r.resolve(N("ns1.example.de."), T.A)) == ["127.0.0.40"]
            dump = " ".join(e.rrset.to_text() for _, e in r.cache.entries() if e.rrset is not None)
            assert "6.6.6.6" not in dump
    go(t())


def test_lame_server_wird_uebersprungen():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            assert ips(await r.resolve(N("www.lame.de."), T.A)) == ["192.0.2.74"]
    go(t())


def test_servfail_mit_extended_error():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            a = await r.resolve(N("www.broken.de."), T.A)
            assert a.rcode == SERVFAIL
            assert a.ede and a.ede[0][0] == dns.edns.EDECode.NO_REACHABLE_AUTHORITY
    go(t())


def test_cname_schleife_und_glueless_enden_sauber():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            t0 = time.perf_counter()
            assert (await r.resolve(N("loop1.example.de."), T.A)).rcode == SERVFAIL
            assert (await r.resolve(N("www.glueless.de."), T.A)).rcode == SERVFAIL
            assert time.perf_counter() - t0 < 3
    go(t())


# ------------------------------------------------------------------ Cache-Features
def test_gleichzeitige_anfragen_werden_zusammengelegt():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            res = await asyncio.gather(*(r.resolve(N("www.example.de."), T.A) for _ in range(20)))
            assert all(ips(a) == ["192.0.2.80"] for a in res)
            assert [n.lower() for n in s["example"].names_received()] == ["www.example.de."]
    go(t())


def test_ns_ohne_glue_zweistufig_ohne_doppelte_anfragen():
    """Wie example.de -> *.netcup.net -> *.xaas.systems: beide NS-Namen
    werden parallel aufgelöst und brauchen dieselben Zwischenschritte. Gleiche
    Fragen an dieselbe Zone dürfen nur einmal rausgehen (OPNsense-Messung vorher:
    'systems.' 4x an Root, 21 statt ~10 Anfragen)."""
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            a = await r.resolve(N("www.zweistufig.de."), T.A)
            assert a.rcode == NOERROR and ips(a) == ["192.0.2.77"]
            doppelt = {}
            for name, srv in s.items():
                if srv.modes.get("drop"):
                    continue                    # tote Server bekommen Wiederholungen
                fragen = [(n.lower(), typ) for n, typ, _ in srv.log]
                mehrfach = sorted({f for f in fragen if fragen.count(f) > 1})
                if mehrfach:
                    doppelt[name] = mehrfach
            assert not doppelt, doppelt
    go(t())


def test_serve_stale_wenn_server_weg():
    async def t():
        async with lab() as s:
            clock = FakeClock()
            r = Resolver(lab_config(), clock=clock)
            await r.resolve(N("www.example.de."), T.A)
            clock.t += 3601                     # TTL (3600) abgelaufen
            s["example"].modes["drop"] = True   # und der Server ist weg
            a = await r.resolve(N("www.example.de."), T.A)
            assert a.stale and ips(a) == ["192.0.2.80"] and a.answer[0].ttl == 30
            assert a.ede[0][0] == dns.edns.EDECode.STALE_ANSWER
            clock.t += 4 * 86400                # zu alt für Notnagel
            r.cache.flush()
            assert (await r.resolve(N("www.example.de."), T.A)).rcode == SERVFAIL
    go(t())


def test_prefetch_kurz_vor_ablauf():
    async def t():
        async with lab() as s:
            clock = FakeClock()
            r = Resolver(lab_config(), clock=clock)
            await r.resolve(N("www.example.de."), T.A)
            n0 = len(s["example"].log)
            clock.t += 3300                     # nur noch 300 s von 3600 übrig (< 10 %)
            a = await r.resolve(N("www.example.de."), T.A)
            assert a.cached and ips(a) == ["192.0.2.80"]
            await asyncio.sleep(0.3)            # Hintergrund-Erneuerung abwarten
            assert len(s["example"].log) == n0 + 1
            assert r.cache.get_rrset(N("www.example.de."), T.A).rrset.ttl > 3500
    go(t())


def test_cache_ueberlebt_neustart(tmp_path):
    async def t():
        async with lab():
            path = str(tmp_path / "cache.json.gz")
            r1 = Resolver(lab_config())
            await r1.resolve(N("extern.example.de."), T.A)
            await r1.resolve(N("nope.example.de."), T.A)
            assert r1.cache.save(path) > 0
            r2 = Resolver(lab_config())
            r2.cache.load(path)
            a = await r2.resolve(N("extern.example.de."), T.A)
            b = await r2.resolve(N("nope.example.de."), T.A)
            assert ips(a) == ["192.0.2.50"] and b.rcode == NXDOMAIN
            assert r2.stats["upstream"] == 0    # kein einziger Upstream-Kontakt
    go(t())


def test_abgefangene_leitung_liefert_servfail_statt_faelschung():
    async def t():
        async with lab():
            r = Resolver(lab_config(root_hints=["x.=127.0.0.60"]))   # Abfang-Box statt Root
            a = await r.resolve(N("www.example.de."), T.A)
            assert a.rcode == SERVFAIL                                # nicht die gefälschte NXDOMAIN
    go(t())


def test_priming():
    async def t():
        async with lab():
            r = Resolver(lab_config())
            assert await r.prime()
            hit = r.cache.get_rrset(N("."), T.NS)
            assert sorted(rd.target.to_text() for rd in hit.rrset) == ["a.rootsrv.", "b.rootsrv."]
    go(t())
