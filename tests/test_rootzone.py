"""Root-Liste lokal halten (rootzone.py): Prüfung, Holen per Zonentransfer, Auflösung ohne Root-Server."""

import asyncio
import contextlib
import json
import struct
import time

import dns.dnssec
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype as T
import dns.zone
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from rhiza import rootzone as R
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from tests import lab as L
from tests.lab import lab, lab_config
from tests.test_api import api_setup

N = dns.name.from_text
KEY = ec.generate_private_key(ec.SECP256R1())
DNSKEY = dns.dnssec.make_dnskey(KEY.public_key(), "ECDSAP256SHA256", flags=257)
ANCHORS = [(dns.dnssec.key_id(DNSKEY), dns.dnssec.make_ds(".", DNSKEY, "SHA256").digest.hex())]


def go(coro):
    return asyncio.run(coro)


def signed(extra: str = "", serial: int = 7, lifetime: int = 86400, expire: int = 604800):
    """Die Root-Zone des Labs, unterschrieben und mit Prüfsumme (ZONEMD) wie die echte."""
    text = L.ROOT.replace("admin.rootsrv. 1 3600 600 86400 3600", f"admin.rootsrv. {serial} 3600 600 {expire} 3600") + extra
    z = dns.zone.from_text(text, origin=dns.name.root, relativize=False)
    with z.writer() as w:
        w.add(dns.name.root, 86400, dns.rdata.from_text("IN", "ZONEMD", f"{serial} 1 1 " + "00" * 48))
        dns.dnssec.sign_zone(z, w, keys=[(KEY, DNSKEY)], lifetime=lifetime, dnskey_ttl=86400)
    real = z.compute_digest(dns.zone.DigestHashAlgorithm.SHA384)
    rds = dns.rdataset.from_rdata(86400, real)
    node = z.nodes[dns.name.root]
    node.replace_rdataset(rds)
    sigs = node.get_rdataset(1, T.RRSIG, T.ZONEMD)
    sigs.clear()
    sigs.add(dns.dnssec.sign((dns.name.root, rds), KEY, dns.name.root, DNSKEY, lifetime=lifetime))
    return z


def write(path, zone, **over):
    serial, expire, sig = R.verify(zone, ANCHORS)
    d = dict(R.compact(zone), serial=serial, source="test", fetched=time.time(), expire=expire, sig_until=sig)
    d.update(over)
    with R.gzip.open(path, "wb") as fh:
        fh.write(json.dumps(d).encode())


class Xfr:
    """Mini-Server für Zonentransfers (TCP)."""

    def __init__(self, zone):
        self.zone, self.n = zone, 0

    async def __aenter__(self):
        self.srv = await asyncio.start_server(self._one, "127.0.0.1", 0)
        self.port = self.srv.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *a):
        self.srv.close()

    async def _one(self, r, w):
        with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError):
            q = dns.message.from_wire(await r.readexactly(struct.unpack("!H", await r.readexactly(2))[0]))
            self.n += 1
            m = dns.message.make_response(q)
            soa = dns.rrset.from_rdata_list(dns.name.root, 86400, list(self.zone.get_rdataset(".", "SOA")))
            m.answer.append(soa)
            for name, rds in self.zone.iterate_rdatasets():
                if rds.rdtype != T.SOA:
                    rr = dns.rrset.RRset(name, 1, rds.rdtype, rds.covers)
                    rr.update(rds)
                    m.answer.append(rr)
            end = dns.rrset.RRset(dns.name.root, 1, T.SOA)
            end.update(soa)
            m.answer.append(end)
            wire = m.to_wire(max_size=65535)
            w.write(struct.pack("!H", len(wire)) + wire)
            await w.drain()
        w.close()


async def fails(spec):
    return {"ok": False, "error": "Leitung weg"}


def test_pruefung():
    z = signed()
    serial, expire, until = R.verify(z, ANCHORS)
    assert serial == 7 and expire == 604800 and 80000 < until - time.time() < 90000

    def bad(zone, text, **k):
        with pytest.raises(R.RootZoneError, match=text):
            R.verify(zone, k.pop("anchors", ANCHORS), **k)
    bad(z, "Vertrauensanker", anchors=R.ANCHORS)                                   # fremder Schlüssel
    bad(z, "ungültig", now=time.time() + 3 * 86400)                                # Signatur abgelaufen
    for change in (lambda x: x.delete_node("com."),                                # Endung weg
                   lambda x: x.replace_rdataset("ns1.nic.de.", dns.rdataset.from_text("IN", "A", 172800, "192.0.2.66")),
                   lambda x: x.replace_rdataset("boese.", dns.rdataset.from_text("IN", "NS", 60, "ns.boese."))):
        x = signed()
        change(x)
        bad(x, "Prüfsumme")
    x = signed()
    x.nodes[dns.name.root].delete_rdataset(1, T.ZONEMD)
    bad(x, "fehlt")
    x = signed()
    x.nodes[dns.name.root].delete_rdataset(1, T.RRSIG, T.ZONEMD)
    bad(x, "keine Signatur für ZONEMD")


def test_holen_per_zonentransfer(tmp_path):
    async def t():
        path = str(tmp_path / "r.gz")
        x = signed()
        x.delete_node("com.")                                                      # die erste Quelle fälscht
        async with Xfr(signed()) as good, Xfr(x) as forged:
            spec = {"anchors": ANCHORS, "servers": ["127.0.0.1"], "url": ""}
            r = await asyncio.to_thread(R.build, dict(spec, port=forged.port), path)
            assert not r["ok"] and "Prüfsumme" in r["error"] and not (tmp_path / "r.gz").exists()
            r = await asyncio.to_thread(R.build, dict(spec, port=good.port), path)
            assert r["ok"] and r["serial"] == 7 and (tmp_path / "r.gz").stat().st_mode & 0o777 == 0o600
            z = R.RootZone.load(path)
            ns, glue, ds = z.lookup(N("DE."))
            assert {str(rd.target) for rd in ns} == {"ns1.nic.de.", "ns2.nic.de."} and ns.ttl == 172800 and ds is None
            assert {rr[0].address for rr in glue} == {"127.0.0.20", "127.0.0.21"} and z.lookup(N("quatsch.")) is None
            r = await asyncio.to_thread(R.build, dict(spec, port=good.port, serial=8), path)
            assert not r["ok"] and "älter" in r["error"]                            # nie auf einen alten Stand zurück
    go(t())
    assert R.newer(2, 1) and R.newer(1, 1) and not R.newer(1, 2) and R.newer(0, 0xFFFFFFFF)


def test_aufloesung_ohne_root(tmp_path):
    """Mit Kopie: kein Paket an Root, gleiche Antworten; unbekannte Endung = NXDOMAIN ohne Anfrage."""
    async def t():
        z = signed("de. DS 12345 13 2 " + "ab" * 32 + "\n")
        write(str(tmp_path / "r.gz"), z)
        async with lab() as s:
            r = Resolver(lab_config())
            r.rootzone = R.RootZone.load(str(tmp_path / "r.gz"))
            plain = Resolver(lab_config())
            for name, t_ in (("www.example.de.", T.A), ("gibtsnicht.example.de.", T.A), ("www.zweistufig.de.", T.A)):
                a = await r.resolve(N(name), t_)
                assert a.origin == "upstream"
                n_root = len(s["root_a"].log)
                b = await plain.resolve(N(name), t_)
                assert len(s["root_a"].log) >= n_root
                assert (a.rcode, [x.to_text() for x in a.answer]) == (b.rcode, [x.to_text() for x in b.answer]), name
            s["root_a"].log.clear()
            r.cache.flush()
            tr: list[str] = []
            a = await r.resolve(N("WWW.Example.DE."), T.A, trace=tr)
            assert a.rcode == 0 and a.answer and any("lokale Root-Liste" in x for x in tr)
            before = r.stats["upstream"]
            a = await r.resolve(N("drucker.fritzbox."), T.A)
            assert a.rcode == dns.rcode.NXDOMAIN and a.authority and a.origin == "cache"
            assert r.stats["upstream"] == before
            n = r.stats["rootzone"]
            assert (await r.resolve(N("anderer.fritzbox."), T.AAAA)).rcode == dns.rcode.NXDOMAIN
            assert r.stats["rootzone"] == n                                         # RFC 8020: aus dem Cache
            a = await r.resolve(N("de."), T.DS)
            assert a.answer[0].rdtype == T.DS
            a = await r.resolve(N("com."), T.DS)
            assert a.rcode == 0 and not a.answer and a.authority
            assert r.stats["upstream"] == before and s["root_a"].log == []          # nichts davon ging an Root
            assert (await r.resolve(N("."), T.NS)).answer and s["root_a"].log       # Root selbst: wie bisher
    go(t())


def test_keeper_und_api(tmp_path):
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c), Xfr(signed()) as x:
            k = srv.rootzone
            st, d, _ = await c("GET", "/api/rhiza/rootzone")
            assert st == 200 and not d["enabled"] and not d["active"] and d["copy"] is None and d["hours"] == 24
            assert (await c("POST", "/api/rhiza/rootzone/fetch", {}))[0] == 400     # aus
            for bad in ({"hours": 5}, {"hours": 145}, {"hours": "24"}, {"enabled": "ja"}):
                assert (await c("PUT", "/api/rhiza/rootzone", bad))[0] == 400
            k.anchors, k._servers = ANCHORS, lambda: ["127.0.0.1"]
            k.cfg.upstream_port, port = x.port, k.cfg.upstream_port
            st, d, _ = await c("PUT", "/api/rhiza/rootzone", {"enabled": True, "hours": 12})
            assert st == 200 and d["enabled"] and d["busy"]
            for _ in range(200):
                await asyncio.sleep(0.05)
                st, d, _ = await c("GET", "/api/rhiza/rootzone")
                if not d["busy"]:
                    break
            k.cfg.upstream_port = port
            assert d["active"] and d["copy"]["serial"] == 7 and d["copy"]["tlds"] >= 2 and d["error"] is None
            assert srv.resolver.rootzone is k.zone and not k.due()

            now = [time.time() + 11 * 3600]                                         # Takt 12 h
            k.clock = lambda: now[0]
            assert not k.due()
            now[0] += 2 * 3600
            assert k.due()
            k._servers = lambda: ["127.0.0.1"]
            k._run = fails
            assert not await k.fetch() and srv.resolver.rootzone is not None         # alte Kopie gilt weiter …
            assert not k.due() and k.status()["error"] == "Leitung weg"              # … nächster Versuch erst in 30 min
            now[0] = k.zone.until + 1
            k.apply()
            assert srv.resolver.rootzone is None and k.due()                         # abgelaufen: wieder Root fragen
            now[0] = k.zone.fetched + 60
            await k.step()
            assert srv.resolver.rootzone is not None

            # Helfer mit eigenem Cache folgt der Datei, holt aber nie selbst
            h = R.Keeper(k.path, Resolver(srv.cfg), srv.cfg, srv.settings, follower=True)
            await h.step()
            assert h.resolver.rootzone.serial == 7 and not h.due()

            await c("PUT", "/api/rhiza/rootzone", {"enabled": False})
            assert srv.resolver.rootzone is None and srv.settings.rootzone() == {"enabled": False, "hours": 12}

            st, d, _ = await c("POST", "/api/rhiza/rootzone/measure", {})
            by = {r["ip"]: r for r in d["servers"]}
            assert by["127.0.0.10"]["serial"] == 1 and by["127.0.0.10"]["ms"] > 0 and by["127.0.0.11"]["error"] == "keine Antwort"
            srv.resolver.hints = [("x.", "127.0.0.60")]                              # Abfang-Box
            st, d, _ = await c("POST", "/api/rhiza/rootzone/measure", {})
            assert "nicht echt" in d["servers"][0]["error"]
    go(t())


def test_kaputte_kopie_und_ohne_datenordner(tmp_path):
    async def t():
        cfg = lab_config(settings_db=str(tmp_path / "s.db"))
        srv = DnsServer(Resolver(cfg), cfg)
        srv.settings.set_rootzone({"enabled": True, "hours": 24})
        (tmp_path / "rootzone.json.gz").write_bytes(b"kaputt")
        k = srv.rootzone
        k._run = fails
        await k.step()
        assert k.zone is None and srv.resolver.rootzone is None
        ohne = DnsServer(Resolver(lab_config()), lab_config())
        assert not ohne.rootzone.status()["available"]
        await ohne.rootzone.step()
        # beim Weiterleiten ruht es
        k.next_try = 0
        srv.resolver.configure_upstreams("forward", "127.0.0.1:9")
        assert not k.due()
    go(t())


def test_beenden_wartet_nicht_aufs_holen(tmp_path):
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, _):
            conns = []

            async def silent(r, w):                                                # nimmt an, sagt nie etwas
                conns.append((r, w))
            hang = await asyncio.start_server(silent, "127.0.0.1", 0)
            k = srv.rootzone
            k._servers, k.cfg.upstream_port = lambda: ["127.0.0.1"], hang.sockets[0].getsockname()[1]
            task = asyncio.create_task(k.fetch())
            await asyncio.sleep(1.0)
            assert k.busy
            t0 = time.monotonic()
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            assert time.monotonic() - t0 < 0.5 and not k.busy
            for _, w in conns:
                w.close()
            hang.close()
    t0 = time.monotonic()
    go(t())
    assert time.monotonic() - t0 < 4
