"""DHCP-Namen aus Kea (OPNsense): Reservierungen + aktive Leases als A und PTR.

Testdaten nach dem echten Format auf der OPNsense (Kea 3.0.3, memfile):
  kea-leases4.csv(.2): address,hwaddr,client_id,valid_lifetime,expire,subnet_id,
                       fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
  Sonderzeichen maskiert Kea als &#xHH ("h&t" -> "h&#x26t").
"""

import asyncio
import json
import os
import time

import dns.name
import dns.rcode
import dns.rdatatype as T

from rhiza.kea import KeaHosts, clean_hostname
from rhiza.resolver import Resolver
from tests.lab import PORT, lab, lab_config

N = dns.name.from_text
NOERROR, NXDOMAIN = dns.rcode.NOERROR, dns.rcode.NXDOMAIN
HEAD = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id"


def go(coro):
    return asyncio.run(coro)


def addrs(ans, t=T.A):
    return sorted(rd.to_text() for rr in ans.answer if rr.rdtype == t for rd in rr)


def lease(ip, host, expire, subnet=15, state=0):
    return f"{ip},aa:bb:cc:dd:ee:ff,,4000,{int(expire)},{subnet},0,0,{host},{state},,0"


def write_kea(tmp_path, old_rows, rows, reservations=None, domain="localdomain"):
    leases = tmp_path / "kea-leases4.csv"
    (tmp_path / "kea-leases4.csv.2").write_text("\n".join([HEAD, *old_rows]) + "\n")
    leases.write_text("\n".join([HEAD, *rows]) + "\n")
    conf = tmp_path / "kea-dhcp4.conf"
    conf.write_text(json.dumps({"Dhcp4": {"subnet4": [
        {"id": 15, "subnet": "192.168.5.0/24",
         "option-data": [{"name": "domain-name", "data": domain}],
         "reservations": reservations or []},
        {"id": 1, "subnet": "192.168.9.0/24",
         "option-data": [{"name": "domain-name", "data": domain}], "reservations": []},
    ]}}))
    return str(leases), str(conf)


def test_hostnamen_werden_dns_tauglich():
    assert clean_hostname("alexa_büro") == "alexa_buero"
    assert clean_hostname("homepd_mini_küche_wlan") == "homepd_mini_kueche_wlan"
    assert clean_hostname("shellymotion2-Küche") == "shellymotion2-kueche"
    assert clean_hostname("shelly_buero_h&#x26t") == "shelly_buero_h-t"      # Kea-CSV-Maskierung
    assert clean_hostname("shelly_buero_h&t") == "shelly_buero_h-t"          # wie in der Reservierung
    assert clean_hostname("sat_resiver_wohnzimmer_vu+zero") == "sat_resiver_wohnzimmer_vu-zero"
    assert clean_hostname("fritz.box") == "fritz"
    assert clean_hostname("Tasmota-D78510-1296") == "tasmota-d78510-1296"
    assert clean_hostname("") is None and clean_hostname("+++") is None


def test_leases_und_reservierungen(tmp_path):
    now = time.time()
    res = [{"ip-address": "192.168.5.143", "hw-address": "x", "hostname": "MacPro_Buero_LAN"},
           {"ip-address": "192.168.5.215", "hw-address": "y", "hostname": "AppleTV"},
           {"ip-address": "192.168.5.108", "hw-address": "z", "hostname": "appletv"},  # gleicher Name
           {"ip-address": "192.168.5.87", "hw-address": "w"}]                       # ohne Name
    old = [lease("192.168.9.133", "tablet", now + 3000, subnet=1),
           lease("192.168.9.65", "weg", now + 3000, subnet=1)]
    new = [lease("192.168.9.65", "weg", now - 10, subnet=1, state=2),             # später freigegeben
           lease("192.168.9.81", "abgelaufen", now - 5, subnet=1),
           lease("192.168.5.143", "macpro-vom-client", now + 3000),                  # reserviert -> Reserv.-Name
           lease("192.168.9.248", "shelly_buero_h&#x26t", now + 3000, subnet=1)]
    k = KeaHosts(*write_kea(tmp_path, old, new, res))
    a = k.answer(N("tablet.localdomain."), T.A)
    assert addrs(a) == ["192.168.9.133"] and a.answer[0].ttl == 60
    assert addrs(k.answer(N("MACPRO_buero_lan.localdomain."), T.A)) == ["192.168.5.143"]
    assert addrs(k.answer(N("appletv.localdomain."), T.A)) == ["192.168.5.108", "192.168.5.215"]
    assert addrs(k.answer(N("shelly_buero_h-t.localdomain."), T.A)) == ["192.168.9.248"]
    assert k.answer(N("weg.localdomain."), T.A) is None
    assert k.answer(N("abgelaufen.localdomain."), T.A) is None
    assert k.answer(N("macpro-vom-client.localdomain."), T.A) is None
    nd = k.answer(N("tablet.localdomain."), T.AAAA)                                  # Name da, Typ nicht
    assert nd.rcode == NOERROR and not nd.answer and nd.authority[0].rdtype == T.SOA
    ptr = k.answer(N("143.5.168.192.in-addr.arpa."), T.PTR)
    assert addrs(ptr, T.PTR) == ["macpro_buero_lan.localdomain."]
    assert addrs(k.answer(N("133.9.168.192.in-addr.arpa."), T.PTR), T.PTR) == ["tablet.localdomain."]
    assert k.answer(N("81.9.168.192.in-addr.arpa."), T.PTR) is None
    assert k.zones() == [N("localdomain.")]


def test_lease_laeuft_waehrend_des_betriebs_ab(tmp_path):
    clock = [time.time()]
    k = KeaHosts(*write_kea(tmp_path, [], [lease("192.168.5.109", "kurz", clock[0] + 30)]),
                 clock=lambda: clock[0])
    assert addrs(k.answer(N("kurz.localdomain."), T.A)) == ["192.168.5.109"]
    clock[0] += 31
    assert k.answer(N("kurz.localdomain."), T.A) is None


def test_dateien_werden_neu_gelesen(tmp_path):
    clock = [time.time()]
    leases, conf = write_kea(tmp_path, [], [lease("192.168.5.149", "erst", clock[0] + 3000)])
    k = KeaHosts(leases, conf, clock=lambda: clock[0], background=False)
    assert k.answer(N("erst.localdomain."), T.A) is not None
    with open(leases, "a") as fh:                     # Kea hängt neue Leases an
        fh.write(lease("192.168.5.59", "neu", clock[0] + 3000) + "\n")
    os.utime(leases, (clock[0] + 10, clock[0] + 10))
    assert k.answer(N("neu.localdomain."), T.A) is None     # höchstens alle 5 s nachsehen
    clock[0] += 6
    assert addrs(k.answer(N("neu.localdomain."), T.A)) == ["192.168.5.59"]


def test_fehlende_oder_kaputte_dateien_stoeren_nicht(tmp_path):
    k = KeaHosts(str(tmp_path / "gibtsnicht.csv"), str(tmp_path / "gibtsnicht.conf"))
    assert k.answer(N("x.localdomain."), T.A) is None and k.zones() == [N("localdomain.")]
    p = tmp_path / "kaputt.csv"
    p.write_text(HEAD + "\nmüll\n192.168.5.11,aa,,4000,99999999999,15,0,0,heil,0,,0\n")
    k = KeaHosts(str(p), "")
    assert addrs(k.answer(N("heil.localdomain."), T.A)) == ["192.168.5.11"]


def test_im_resolver_ohne_internet_und_ohne_rebind_sperre(tmp_path):
    async def t():
        now = time.time()
        leases, conf = write_kea(tmp_path, [], [lease("192.168.5.133", "tablet", now + 3000)])
        async with lab() as s:
            r = Resolver(lab_config(kea_leases=leases, kea_config=conf))
            a = await r.resolve(N("tablet.localdomain."), T.A)
            assert addrs(a) == ["192.168.5.133"] and not a.ede          # kein Rebind-Schutz
            p = await r.resolve(N("133.5.168.192.in-addr.arpa."), T.PTR)
            assert addrs(p, T.PTR) == ["tablet.localdomain."]
            u = await r.resolve(N("unbekannt.localdomain."), T.A)
            assert u.rcode == NXDOMAIN and u.authority[0].rdtype == T.SOA
            assert (await r.resolve(N("localdomain."), T.SOA)).rcode == NOERROR
            assert [n for srv in s.values() for n in srv.names_received()] == []   # nichts nach draußen
            assert r.stats["rebind"] == 0
    go(t())


def test_forward_zone_hat_vorrang(tmp_path):
    async def t():
        leases, conf = write_kea(tmp_path, [], [lease("192.168.5.34", "tablet", time.time() + 3000)])
        async with lab():
            fwd = {"localdomain.": [f"127.0.0.70:{PORT}"]}
            r = Resolver(lab_config(kea_leases=leases, kea_config=conf, forward_zones=fwd))
            a = await r.resolve(N("tablet.localdomain."), T.A)
            assert addrs(a) == ["192.168.5.133"]                         # Antwort vom "dnsmasq"
    go(t())


def test_ohne_kea_bleibt_alles_wie_bisher():
    async def t():
        async with lab() as s:
            r = Resolver(lab_config())
            assert r.local.kea is None
            await r.resolve(N("tablet.localdomain."), T.A)
            assert [n for srv in s.values() for n in srv.names_received()]   # ging zur Root
    go(t())


def test_verlaengerung_meldet_nichts_neue_namen_schon(tmp_path, caplog):
    """Kea schreibt bei jeder Verlängerung – das darf das Log nicht fluten."""
    import logging
    caplog.set_level(logging.INFO, logger="rhiza.kea")
    clock = [time.time()]
    leases, conf = write_kea(tmp_path, [], [lease("192.168.5.149", "eins", clock[0] + 3000)])
    k = KeaHosts(leases, conf, clock=lambda: clock[0], background=False)
    caplog.clear()
    with open(leases, "a") as fh:                         # Verlängerung: gleicher Name, neue Ablaufzeit
        fh.write(lease("192.168.5.149", "eins", clock[0] + 4000) + "\n")
    os.utime(leases, (clock[0] + 10, clock[0] + 10))
    clock[0] += 6
    k.answer(N("eins.localdomain."), T.A)
    assert not [r for r in caplog.records if r.levelno >= logging.INFO]
    with open(leases, "a") as fh:                         # neues Gerät -> Meldung
        fh.write(lease("192.168.5.59", "zwei", clock[0] + 4000) + "\n")
    os.utime(leases, (clock[0] + 20, clock[0] + 20))
    clock[0] += 6
    k.answer(N("zwei.localdomain."), T.A)
    assert any("Kea: 2 Namen" in r.getMessage() for r in caplog.records)


def test_neueinlesen_haelt_keine_anfrage_auf(tmp_path, monkeypatch):
    """Gemessen auf der OPNsense: ein Cache-Treffer brauchte 13,8 statt 1–2 ms, weil Kea 2 s vorher
    geschrieben hatte. Jetzt antwortet answer() sofort mit dem alten Stand, der neue kommt danach."""
    import threading

    clock = [time.time()]
    leases, conf = write_kea(tmp_path, [], [lease("192.168.5.149", "erst", clock[0] + 3000)])
    k = KeaHosts(leases, conf, clock=lambda: clock[0])
    gate = threading.Event()
    build = k._build

    def slow_build():
        gate.wait(5)                                   # Neueinlesen "dauert"
        build()
    monkeypatch.setattr(k, "_build", slow_build)
    with open(leases, "a") as fh:
        fh.write(lease("192.168.5.59", "neu", clock[0] + 3000) + "\n")
    os.utime(leases, (clock[0] + 10, clock[0] + 10))
    clock[0] += 6
    t0 = time.perf_counter()
    assert addrs(k.answer(N("erst.localdomain."), T.A)) == ["192.168.5.149"]   # alter Stand, sofort
    assert k.answer(N("neu.localdomain."), T.A) is None
    assert time.perf_counter() - t0 < 0.5
    gate.set()
    k._thread.join(5)
    assert addrs(k.answer(N("neu.localdomain."), T.A)) == ["192.168.5.59"]    # neuer Stand
