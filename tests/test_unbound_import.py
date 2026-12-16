"""Unbound-Overrides der OPNsense (/var/unbound/host_entries.conf) übernehmen.

Testdaten im echten Format der OPNsense 26.1 (Auszug aus die eigene Datei).
"""

import asyncio
import os

import dns.message
import dns.name
import dns.rcode
import dns.rdatatype as T

from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from rhiza.unbound import HostEntries, parse_host_entries
from tests.lab import lab, lab_config

N = dns.name.from_text
NOERROR, NXDOMAIN = dns.rcode.NOERROR, dns.rcode.NXDOMAIN

HOST_ENTRIES = """local-zone: "localdomain" transparent
local-data-ptr: "127.0.0.1 localhost"
local-data: "localhost A 127.0.0.1"
local-data: "OPNsense.localdomain A 192.168.5.1"
local-data: "OPNsense A 192.168.5.1"
local-data-ptr: "192.168.5.1 OPNsense.localdomain"
local-data: "OPNsense.localdomain A 192.168.26.1"
local-data: "OPNsense A 192.168.26.1"
local-data-ptr: "192.168.26.1 OPNsense.localdomain"
local-data: "mqttserver.example.de  IN A 192.168.23.32"
local-data-ptr: "192.168.23.32 mqttserver.example.de"
local-data: "example.de  IN A 192.168.13.237"
local-data: "opensense-server.example.de  IN A 192.168.5.1"
local-data-ptr: "192.168.5.1 opensense-server.example.de"
local-data: "lancache.steamcontent.com  IN A 192.168.13.78"
local-data: "www.example.net  IN A 198.51.100.21"
local-data: "www.example.net  IN A 198.51.100.21"
local-data: "pihole.example.de  IN A 192.168.29.237"
local-data: "pihole.example.de  IN AAAA ::"
local-data: "lang.test 7200 IN A 192.0.2.9"
local-data: "kaputt.test IN A keine-ip"
local-data: ohne Anführungszeichen
"""

LANCACHE_CFG = [{"name": "lancache.steamcontent.com", "type": "A", "value": "192.168.13.78",
                 "except": ["192.168.13.78/32"]}]


def go(coro):
    return asyncio.run(coro)


def write(tmp_path, text=HOST_ENTRIES):
    p = tmp_path / "host_entries.conf"
    p.write_text(text)
    return str(p)


async def ask(srv, name, rdtype="A", client="192.168.5.161"):
    q = dns.message.make_query(name, rdtype)
    return dns.message.from_wire(await srv.handle(q.to_wire(), client, udp=True))


def rdatas(r, t):
    return sorted(rd.to_text() for rr in r.answer if rr.rdtype == t for rd in rr)


def test_formate_werden_gelesen():
    entries, warnings = parse_host_entries(HOST_ENTRIES)
    by = {(e["name"], e["type"]): e for e in entries}
    assert by[("mqttserver.example.de.", "A")]["value"] == "192.168.23.32"
    assert by[("OPNsense.", "A")]["value"] in ("192.168.5.1", "192.168.26.1")    # einteiliger Name
    assert by[("pihole.example.de.", "AAAA")]["value"] == "::"
    assert by[("lang.test.", "A")]["ttl"] == 7200
    assert by[("mqttserver.example.de.", "A")]["ttl"] == 3600            # Unbound-Vorgabe
    ptr = by[("32.23.168.192.in-addr.arpa.", "PTR")]
    assert ptr["value"] == "mqttserver.example.de."
    assert len(warnings) == 2                                                 # kaputt.test + ohne ""
    assert all("Zeile" in w for w in warnings)


def test_overrides_im_listener(tmp_path):
    async def t():
        async with lab():
            cfg = lab_config(unbound_host_entries=write(tmp_path))
            srv = DnsServer(Resolver(cfg), cfg)
            r = await ask(srv, "mqttserver.example.de.")
            assert rdatas(r, T.A) == ["192.168.23.32"]
            r = await ask(srv, "opnsense.localdomain.")                     # 2 Zeilen -> 1 RRset
            assert len(r.answer) == 1 and rdatas(r, T.A) == ["192.168.26.1", "192.168.5.1"]
            r = await ask(srv, "www.example.net.")                     # doppelte Zeile -> 1x
            assert rdatas(r, T.A) == ["198.51.100.21"]
            r = await ask(srv, "1.5.168.192.in-addr.arpa.", "PTR")          # 2 Namen für eine IP
            assert len(r.answer) == 1
            assert rdatas(r, T.PTR) == ["OPNsense.localdomain.", "opensense-server.example.de."]
            r = await ask(srv, "example.de.", "MX")                    # wie Unbound: NODATA
            assert r.rcode() == NOERROR and not r.answer
            r = await ask(srv, "pihole.example.de.", "AAAA")           # :: = kein IPv6, Absicht
            assert rdatas(r, T.AAAA) == ["::"]
    go(t())


def test_eigene_konfiguration_schlaegt_import_lancache(tmp_path):
    """host_entries hat LANCache OHNE Ausnahme – die Rhiza-Konfiguration mit Ausnahme
    muss gewinnen, sonst Proxy-Schleife (HTTP 502) auf 192.168.13.78."""
    async def t():
        async with lab():
            cfg = lab_config(unbound_host_entries=write(tmp_path), local=LANCACHE_CFG)
            srv = DnsServer(Resolver(cfg), cfg)
            r = await ask(srv, "lancache.steamcontent.com.", client="192.168.5.161")
            assert rdatas(r, T.A) == ["192.168.13.78"]
            r = await ask(srv, "lancache.steamcontent.com.", client="192.168.13.78")
            assert r.rcode() == NXDOMAIN                                    # normal aufgelöst (Lab)
    go(t())


def test_aenderungen_werden_nachgeladen(tmp_path):
    clock = [1000.0]
    path = write(tmp_path, 'local-data: "a.test A 192.0.2.1"\n')
    h = HostEntries(path, clock=lambda: clock[0])
    assert [e["value"] for e in h.entries()] == ["192.0.2.1"]
    assert not h.refresh()
    with open(path, "w") as fh:
        fh.write('local-data: "a.test A 192.0.2.2"\nlocal-data: "b.test A 192.0.2.3"\n')
    os.utime(path, (clock[0] + 10, clock[0] + 10))
    assert not h.refresh()                                                  # höchstens alle 5 s
    clock[0] += 6
    assert h.refresh()
    assert sorted(e["value"] for e in h.entries()) == ["192.0.2.2", "192.0.2.3"]


def test_fehlende_datei_stoert_nicht(tmp_path):
    async def t():
        async with lab():
            cfg = lab_config(unbound_host_entries=str(tmp_path / "gibtsnicht.conf"))
            srv = DnsServer(Resolver(cfg), cfg)
            r = await ask(srv, "www.example.de.")
            assert rdatas(r, T.A) == ["192.0.2.80"]
    go(t())


def test_neuaufbau_im_hintergrund(tmp_path, monkeypatch):
    """Änderung an host_entries.conf: die Anfrage bekommt sofort den alten Stand,
    der neue gilt, sobald er im Hintergrund fertig ist."""
    import rhiza.unbound
    monkeypatch.setattr(rhiza.unbound, "RECHECK", 0)

    async def t():
        async with lab():
            path = write(tmp_path, 'local-data: "nas.test A 192.168.5.143"\n')
            cfg = lab_config(unbound_host_entries=path)
            srv = DnsServer(Resolver(cfg), cfg)
            assert rdatas(await ask(srv, "nas.test."), T.A) == ["192.168.5.143"]
            with open(path, "w") as fh:
                fh.write('local-data: "nas.test A 192.168.5.215"\n')
            os.utime(path, (1, 1))                                       # sicher andere Signatur
            r = await ask(srv, "nas.test.")                              # stößt Neuaufbau an
            assert rdatas(r, T.A) in (["192.168.5.143"], ["192.168.5.215"])
            srv._records_thread.join(5)
            assert rdatas(await ask(srv, "nas.test."), T.A) == ["192.168.5.215"]
    go(t())


CONFIG_XML = """<?xml version="1.0"?>
<opnsense>
  <system><hostname>OPNsense</hostname><domain>localdomain</domain></system>
  <filter><rule><descr>{rule}</descr></rule></filter>
  <OPNsense>
    <unboundplus version="1.0.12"><general><enabled>0</enabled></general>
      <hosts>{hosts}</hosts>
    </unboundplus>
  </OPNsense>
</opnsense>
"""


def host_xml(name, ip):
    return f"<host><enabled>1</enabled><hostname></hostname><domain>{name}</domain><rr>A</rr><server>{ip}</server></host>"


def test_overrides_aus_der_config_xml(tmp_path, monkeypatch):
    """Unbound aus (25.11.2026): OPNsense schreibt host_entries.conf nicht mehr – Rhiza lässt sie bei Änderung
    des Unbound-Teils der config.xml neu schreiben (hier statt OPNsenses PHP ein Nachbau); Rest der config.xml egal."""
    import rhiza.unbound
    from rhiza.unbound import OpnsenseHostSync, unbound_key
    monkeypatch.setattr(rhiza.unbound, "RECHECK", 0)
    xml, out = tmp_path / "config.xml", tmp_path / "host_entries.conf"

    def gen():                                          # wie unbound_add_host_entries(): aus <hosts> -> local-data
        import re
        t = xml.read_text()
        out.write_text("".join(f'local-data: "{d} 3600 IN A {ip}"\n' for d, ip in
                               re.findall(r"<domain>([^<]+)</domain><rr>A</rr><server>([^<]+)</server>", t)))
        os.utime(out, (os.stat(out).st_mtime + 1,) * 2)

    def put(hosts, rule="r1"):
        xml.write_text(CONFIG_XML.format(hosts="".join(host_xml(*h) for h in hosts), rule=rule))
        st = os.stat(xml)
        os.utime(xml, ns=(st.st_mtime_ns + 10**9, st.st_mtime_ns + 10**9))   # sicher andere Signatur

    put([("pihole.test", "192.168.29.237"), ("nas.test", "192.168.5.143")])
    out.write_text('local-data: "pihole.test A 192.168.29.237"\nlocal-data: "nas.test A 192.168.5.143"\n')
    calls = []
    sync = OpnsenseHostSync(str(xml), generator="-", run=lambda: (calls.append(1), gen()))
    assert sync.check() and len(calls) == 1                         # Start: einmal auf Stand bringen
    assert not sync.check()                                          # nichts geändert
    put([("pihole.test", "192.168.29.237"), ("nas.test", "192.168.5.143")], rule="r2")
    assert not sync.check() and len(calls) == 1                      # nur Firewall-Regel geändert -> kein Lauf

    async def t():
        async with lab():
            cfg = lab_config(unbound_host_entries=str(out))
            srv = DnsServer(Resolver(cfg), cfg)
            assert rdatas(await ask(srv, "pihole.test."), T.A) == ["192.168.29.237"]
            put([("nas.test", "192.168.5.215")])                      # in der OPNsense: pihole gelöscht, nas geändert
            assert sync.check() and len(calls) == 2
            await ask(srv, "nas.test.")                              # stößt Neuaufbau an
            srv._records_thread.join(5)
            assert rdatas(await ask(srv, "nas.test."), T.A) == ["192.168.5.215"]
            assert rdatas(await ask(srv, "pihole.test."), T.A) == []   # nicht mehr lokal (Lab kennt .test nicht)
    go(t())

    # Generator scheitert -> Warnung, nächster Durchlauf versucht es wieder
    bad = OpnsenseHostSync(str(xml), generator="-", run=lambda: (_ for _ in ()).throw(RuntimeError("kaputt")))
    assert not bad.check() and bad._sig is None and bad.runs == 0
    assert unbound_key(b"<opnsense/>") is None
    assert not OpnsenseHostSync.usable(str(xml), generator=str(tmp_path / "fehlt.php"))
    assert OpnsenseHostSync.usable(str(xml), generator=str(xml))
