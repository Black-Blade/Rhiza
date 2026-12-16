"""Gesperrte Dienste (AdGuard HostlistsRegistry services.json) und Zeitpläne.

Die echte services.json (GPL-3) kommt nicht ins Repo – hier ein kleiner Auszug im
selben Format: {"blocked_services": [{id, name, group, icon_svg, rules}], "groups": [{id}]}.
"""

import asyncio
import datetime as dt
import http.server
import json
import threading

import dns.edns
import dns.message
import dns.rcode
import dns.rdatatype as T
import pytest

from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from rhiza.services import ServiceBlocker, parse_pause
from tests.lab import lab, lab_config

NXDOMAIN = dns.rcode.NXDOMAIN
SERVICES = {
    "blocked_services": [
        {"id": "youtube", "name": "YouTube", "group": "streaming", "icon_svg": "<svg/>",
         "rules": ["||youtube.com^", "||googlevideo.com^", "||youtu.be^"]},
        {"id": "tiktok", "name": "TikTok", "group": "social_network", "icon_svg": "<svg/>",
         "rules": ["||tiktok.com^", "||tiktokcdn.com^"]},
        {"id": "steam", "name": "Steam", "group": "gaming", "icon_svg": "<svg/>",
         "rules": ["||steampowered.com^", "||steamcontent.com^"]},
        {"id": "anbieter", "name": "Anbieter", "group": "cdn", "icon_svg": "<svg/>",
         "rules": ["||provider.com^"]},
        {"id": "private_relay", "name": "iCloud Private Relay", "group": "privacy", "icon_svg": "<svg/>",
         "rules": ["||mask-canary.icloud.com^$dnsrewrite=NXDOMAIN;;"]},
    ],
    "groups": [{"id": "streaming"}, {"id": "social_network"}, {"id": "gaming"}, {"id": "cdn"},
               {"id": "privacy"}],
}
KIND = "192.168.27.9"
ERW = "192.168.5.161"
MONTAG = dt.datetime(2026, 11, 2)          # ein Montag


def go(coro):
    return asyncio.run(coro)


def write(tmp_path, data=SERVICES):
    p = tmp_path / "services.json"
    p.write_text(json.dumps(data))
    return str(p)


def at(day: dt.datetime, hh: int, mm: int = 0):
    return lambda: day.replace(hour=hh, minute=mm)


def blocker(tmp_path, groups, now=None):
    return ServiceBlocker(groups, services_file=write(tmp_path), services_url="",
                          now=now or at(MONTAG, 12))


def act(b, host, client=KIND, qtype=T.A):
    m = b.check(host, qtype, client)
    return m.action if m else None


# ------------------------------------------------------------------ Zeitplan
def test_pause_zeiten_lesen():
    p = parse_pause({"mon": "15:00-19:00", "sat": ["10:00-12:00", "15:00-20:00"], "sun": "20:00-24:00"})
    assert p[0] == [(900, 1140)] and p[5] == [(600, 720), (900, 1200)] and p[6] == [(1200, 1440)]
    p = parse_pause({"all": "22:00-06:00"})                       # über Mitternacht
    assert p[1] == [(0, 360), (1320, 1440)]                        # Di: Rest von Mo + eigener Abend
    for bad in [{"mon": "15-19"}, {"xyz": "10:00-11:00"}, {"mon": "19:00-25:00"}]:
        with pytest.raises(ValueError):
            parse_pause(bad)


def test_zeitplan_pausiert_die_sperre(tmp_path):
    g = [{"services": ["youtube"], "clients": ["192.168.27.0/24"],
          "pause": {"mon": "15:00-19:00", "all": "22:00-06:00"}}]
    for when, expect in [(at(MONTAG, 14, 59), "block"), (at(MONTAG, 15), None), (at(MONTAG, 18, 59), None),
                         (at(MONTAG, 19), "block"), (at(MONTAG, 23), None),
                         (at(MONTAG + dt.timedelta(days=1), 5, 59), None),     # Di früh: Mo-Abend läuft weiter
                         (at(MONTAG + dt.timedelta(days=1), 6), "block"),
                         (at(MONTAG + dt.timedelta(days=6), 16), "block")]:    # So 16 Uhr: keine Pause
        assert act(blocker(tmp_path, g, when), "www.youtube.com") == expect, when()


# ------------------------------------------------------------------ Auswahl
def test_dienste_clients_gruppen(tmp_path):
    b = blocker(tmp_path, [{"services": ["youtube", "group:social_network"], "clients": ["192.168.27.0/24"]},
                           {"services": ["steam"]}])
    assert act(b, "www.youtube.com") == "block" and act(b, "rr1.googlevideo.com") == "block"
    assert act(b, "www.tiktok.com") == "block"                     # über die Gruppe
    assert act(b, "www.youtube.com", client=ERW) is None           # anderes Netz
    assert act(b, "store.steampowered.com", client=ERW) == "block" # ohne clients = alle
    m = b.check("www.youtube.com", T.A, KIND)
    assert m.label == "Dienst YouTube" and m.text == "||youtube.com^"


def test_unbekannter_dienst_warnt(tmp_path, caplog):
    b = blocker(tmp_path, [{"services": ["youtube", "gibtsnicht"]}])
    assert act(b, "youtube.com") == "block"
    assert "gibtsnicht" in caplog.text


def test_eigene_regeln_in_der_sperre(tmp_path):
    b = blocker(tmp_path, [{"services": [], "rules": ["||roblox.com^"], "clients": ["192.168.27.0/24"]}])
    assert act(b, "www.roblox.com") == "block" and act(b, "www.roblox.com", client=ERW) is None


# ------------------------------------------------------------------ Laden
class _Handler(http.server.BaseHTTPRequestHandler):
    body = b""
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *a):
        pass


def test_herunterladen_zwischenspeichern_und_ausfall(tmp_path):
    _Handler.body = json.dumps(SERVICES).encode()
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cache = str(tmp_path / "cache" / "services.json")
        url = f"http://127.0.0.1:{srv.server_port}/services.json"
        b = ServiceBlocker([{"services": ["youtube"]}], services_file=cache, services_url=url)
        assert act(b, "youtube.com") == "block" and _Handler.hits == 1
        assert json.load(open(cache))["blocked_services"][0]["id"] == "youtube"
        # Download kaputt -> Kopie aus dem Zwischenspeicher
        b2 = ServiceBlocker([{"services": ["youtube"]}], services_file=cache,
                            services_url="http://127.0.0.1:9/gibtsnicht.json")
        assert act(b2, "youtube.com") == "block"
    finally:
        srv.shutdown()


# ------------------------------------------------------------------ Listener
async def ask(srv, name, rdtype="A", client=KIND):
    q = dns.message.make_query(name, rdtype, use_edns=0)
    return dns.message.from_wire(await srv.handle(q.to_wire(), client, udp=True))


def rd(r, t=T.A):
    return sorted(x.to_text() for rr in r.answer if rr.rdtype == t for x in rr)


def ede(r):
    return [o.text for o in r.options if isinstance(o, dns.edns.EDEOption)]


def test_listener_mit_vorrang_und_cname(tmp_path):
    async def t():
        async with lab():
            cfg = lab_config(services_file=write(tmp_path), services_url="",
                             blocked_services=[{"services": ["youtube", "anbieter", "private_relay"],
                                                "clients": ["192.168.27.0/24"]}],
                             filter_rules=["@@||music.youtube.com^"],
                             local=[{"name": "lancache.steamcontent.com", "type": "A", "value": "192.168.13.78"}])
            srv = DnsServer(Resolver(cfg), cfg)
            r = await ask(srv, "www.youtube.com.")
            assert rd(r) == ["0.0.0.0"] and "Dienst YouTube" in ede(r)[0]
            assert rd(await ask(srv, "music.youtube.com.")) != ["0.0.0.0"]     # @@ schlägt Dienst
            r = await ask(srv, "extern.example.de.")                           # CNAME -> cdn.provider.com
            assert rd(r) == ["0.0.0.0"] and "Dienst Anbieter" in ede(r)[0]
            assert rd(await ask(srv, "extern.example.de.", client=ERW)) == ["192.0.2.50"]
            assert (await ask(srv, "mask-canary.icloud.com.")).rcode() == NXDOMAIN
            assert srv.stats["rewritten"] == 1                                 # vom Dienst, nicht vom Lab
            assert rd(await ask(srv, "lancache.steamcontent.com.")) == ["192.168.13.78"]
            assert srv.stats["blocked"] >= 2
    go(t())
