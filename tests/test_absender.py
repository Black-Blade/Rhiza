"""Echter Absender hinter einer Weiterleitung: Annahme in Rhiza (absender.py) und der Dienst für den Server (contrib/vps)."""

import asyncio
import importlib.util
import os
import socket
import struct

import dns.asyncquery
import dns.message
import pytest

from rhiza.absender import parse, split
from rhiza.querylog import QueryLog
from tests.test_api import PW_HASH, api_setup, go

_spec = importlib.util.spec_from_file_location("rhiza_absender", os.path.join(
    os.path.dirname(__file__), "..", "contrib", "vps", "rhiza_absender.py"))
vps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vps)

NAT, REAL = "10.9.0.1", "203.0.113.7"


def _attr(typ, data, nested=False):
    size = 4 + len(data)
    return struct.pack("=HH", size, typ | (0x8000 if nested else 0)) + data + b"\0" * (-size % 4)


def _side(n, proto, src, sport, dst, dport):
    ip = _attr(1, socket.inet_aton(src)) + _attr(2, socket.inet_aton(dst))
    pr = _attr(1, bytes([proto])) + _attr(2, struct.pack("!H", sport)) + _attr(3, struct.pack("!H", dport))
    return _attr(n, _attr(1, ip, True) + _attr(2, pr, True), True)


def _msg(*sides, typ=0x100):
    body = struct.pack("=BBH", socket.AF_INET, 0, 0) + b"".join(sides)
    return struct.pack("=IHHII", 16 + len(body), typ, 0, 0, 0) + body


def test_verbindungsliste_des_kerns_lesen():
    phone = _msg(_side(1, 6, REAL, 4711, "198.51.100.9", 853), _side(2, 6, "192.0.2.1", 853, NAT, 57550))
    vpn = _msg(_side(1, 17, "10.8.0.3", 5000, "192.0.2.1", 53), _side(2, 17, "192.0.2.1", 53, NAT, 41022))
    other = _msg(_side(1, 6, REAL, 4712, "198.51.100.9", 443), _side(2, 6, "192.0.2.1", 443, NAT, 57551))
    icmp = _msg(_side(1, 1, REAL, 1, "192.0.2.1", 853), _side(2, 1, "192.0.2.1", 853, NAT, 1))
    data = phone + vpn + other + icmp
    got = [vps.connection(b, "192.0.2.1", {53, 853}) for _, b in vps.messages(data)]
    assert got == [("tcp", NAT, 57550, REAL, 4711, 853), ("udp", NAT, 41022, "10.8.0.3", 5000, 53), None, None]
    for n in range(len(data)):                              # abgeschnittene Pakete werfen nichts
        for _, b in vps.messages(data[:n]):
            vps.connection(b, "192.0.2.1", {53, 853})
        vps.connection(phone[16:n], "192.0.2.1", {853})


def test_einstellungen_des_dienstes():
    c = vps.settings("# x\nrhiza = http://192.0.2.1:8053\nschluessel = a=b\n")
    assert c == {"host": "192.0.2.1", "port": 8053, "key": "a=b", "ports": {53, 853, 8443}}
    for bad in ("", "rhiza = https://192.0.2.1", "rhiza = http://dns.example.de:8053", "kaputt",
                "rhiza = http://192.0.2.1\nports = dns"):
        with pytest.raises(ValueError):
            vps.settings(bad)


def test_dienst_hebt_auf_wenn_rhiza_weg_ist():
    now, sent, answer = [1000.0], [], [OSError("weg")]

    def send(conf, rows, reset):
        if isinstance(answer[0], OSError):
            raise answer[0]
        sent.append((rows, reset))
        return answer[0]

    r = vps.Reporter({}, send, lambda: now[0])
    r.add(("tcp", NAT, 57550, REAL, 4711, 853))
    assert not r.flush() and r.next == 1005
    now[0], answer[0] = 1007.0, (200, "")
    assert r.flush() and sent == [([["tcp", NAT, 57550, REAL, 4711, 7.0]], True)]
    assert r.flush() and sent[-1] == ([], False)             # nichts los: nur „ich bin da“
    answer[0] = (403, "Schlüssel falsch")
    r.add(("tcp", NAT, 57551, REAL, 4712, 853))
    assert not r.flush() and r.next == 1037 and len(r.wait) == 1
    for p in range(vps.MAX + 10):
        r.add(("udp", NAT, p, REAL, 1, 53))
    assert len(r.wait) == vps.MAX


def test_parse_und_split():
    assert parse({"verbindungen": [["tcp", NAT, 5, REAL, 7, 2.5]]}, 100.0) == [("tcp", NAT, 5, f"{REAL}:7", 97.5)]
    for bad in ({"verbindungen": {}}, {"verbindungen": [["tcp", NAT, 5, REAL, 7]]}, {"verbindungen": [["icmp", NAT, 5, REAL, 7, 0]]},
                {"verbindungen": [["tcp", NAT, 0, REAL, 7, 0]]}, {"verbindungen": [["tcp", NAT, 5, "<b>", 7, 0]]},
                {"verbindungen": [["tcp", NAT, 5, "fe80::1%" + "x" * 1000, 7, 0]]}, {"verbindungen": [["tcp", "fe80::1%<b>", 5, REAL, 7, 0]]},
                {"verbindungen": [["tcp", NAT, 5, 5, 7, 0]]}, {"verbindungen": [["tcp", NAT, 5, REAL, "7", 0]]},
                {"verbindungen": [["tcp", NAT, 5.5, REAL, 7, 0]]}, {"verbindungen": [["tcp", NAT, True, REAL, 7, 0]]},
                {"verbindungen": [["tcp", NAT, 5, REAL, 7, -1]]}, {"verbindungen": [["tcp", NAT, 5, REAL, 7, float("nan")]]}):
        with pytest.raises(ValueError):
            parse(bad, 100.0)
    assert parse({"verbindungen": [["udp", NAT, 5, "2001:DB8::1", 7, 0]]}, 100.0) == [("udp", NAT, 5, "[2001:db8::1]:7", 100.0)]
    assert split(f"{REAL}:7") == (REAL, 7) and split("203.0.113.0") == ("203.0.113.0", None)
    assert split("[2001:db8::1]:7") == ("2001:db8::1", 7)


def _log():
    now = [1000.0]
    q = QueryLog(":memory:", 30, clock=lambda: now[0])
    q.origin_on = True

    def ask(name, port, proto="tcp", ip=NAT):
        q.add(ip, dns.name.from_text(name), 1, "cache", 0, [], 1.0, via=(proto, ip, port))

    def rows():
        q.write(q.take(everything=True))
        return {r["name"]: r["origin"] for r in q.search()[0]}
    return q, now, ask, rows


def test_zuordnung_nur_wenn_sicher():
    q, now, ask, rows = _log()
    ask("vorher.example.de", 5)
    now[0] = 1010.0
    q.set_origins(NAT, [("tcp", 5, f"{REAL}:7", 1010.0), ("udp", 6, "10.8.0.3:9", 1010.0)])
    ask("passt.example.de", 5)
    ask("anderer-port.example.de", 4)
    ask("anderes-protokoll.example.de", 5, "udp")
    ask("andere-ip.example.de", 5, ip="10.9.0.2")
    ask("udp.example.de", 6, "udp")
    got = rows()
    assert got == {"vorher.example.de": None, "passt.example.de": f"{REAL}:7", "anderer-port.example.de": None,
                   "anderes-protokoll.example.de": None, "andere-ip.example.de": None, "udp.example.de": "10.8.0.3:9"}
    assert [r["name"] for r in q.search(text="203.0.113")[0]] == ["passt.example.de"]
    # bestätigt, während Zeilen warten: gilt weiter; Port neu vergeben: ab da der neue, davor nichts
    now[0] = 1030.0
    ask("wartet.example.de", 5)
    now[0] = 1036.0
    q.set_origins(NAT, [("tcp", 5, f"{REAL}:7", 1036.0)])
    assert rows()["wartet.example.de"] == f"{REAL}:7"
    ask("alt.example.de", 5)
    now[0] = 1050.0
    q.set_origins(NAT, [("tcp", 5, "198.51.100.4:8", 1050.0)])
    ask("neu.example.de", 5)
    got = rows()
    assert got["alt.example.de"] is None and got["neu.example.de"] == "198.51.100.4:8"
    # Dienst still: nichts mehr zuordnen; meldet er sich mit „neu“, ist Altes vergessen
    now[0] = 1100.0
    ask("still.example.de", 5)
    assert rows()["still.example.de"] is None
    q.set_origins(NAT, [], reset=True)
    ask("vergessen.example.de", 5)
    assert rows()["vergessen.example.de"] is None
    q.close()


def test_anonymisiert_und_aus():
    q, now, ask, rows = _log()
    q.anon = True
    q.set_origins(NAT, [("tcp", 5, f"{REAL}:7", 1000.0)])
    ask("a.example.de", 5)
    assert rows()["a.example.de"] == "203.0.113.0"
    q.origin_on = False
    ask("b.example.de", 5)
    assert rows()["b.example.de"] is None
    q.close()


def test_frische_zeilen_warten_kurz():
    q, now, ask, _ = _log()
    q.set_origins(NAT, [])
    ask("a.example.de", 5)
    assert q.take() == []                                    # die Meldung kann noch unterwegs sein
    q.set_origins(NAT, [("tcp", 5, f"{REAL}:7", 1000.0)])
    now[0] = 1002.0
    q.write(q.take())
    assert q.search()[0][0]["origin"] == f"{REAL}:7"
    ask("andere.example.de", 5, ip="10.9.0.2")               # von dort meldet niemand -> nicht warten
    assert len(q.take()) == 1
    q.close()


def test_alte_datei_bekommt_die_spalte(tmp_path):
    p = str(tmp_path / "q.db")
    q = QueryLog(p, 30)
    q.add(NAT, dns.name.from_text("alt.example.de"), 1, "cache", 0, [], 1.0)
    q.close()
    import sqlite3
    c = sqlite3.connect(p)
    c.executescript("ALTER TABLE queries DROP COLUMN origin; DROP TABLE origin; PRAGMA user_version = 3;")
    c.close()
    q = QueryLog(p, 30)
    r = q.search()[0]
    assert r[0]["name"] == "alt.example.de" and r[0]["origin"] is None
    assert q.db.execute("PRAGMA user_version").fetchone()[0] == 4
    q.close()


def test_ueber_die_api(tmp_path):
    """Schlüssel erzeugen -> Dienst meldet -> echte DNS-Anfrage über TCP -> Query-Log zeigt den Absender."""
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db"), api_password_hash=PW_HASH) as (srv, c):
            conf = {"host": "127.0.0.1", "port": c.port, "key": "falsch"}
            post = lambda *a: asyncio.to_thread(vps.post, conf, *a)      # noqa: E731
            off = await c("POST", "/api/rhiza/gibtsnicht", {})
            on = await c("POST", "/api/rhiza/absender", {})
            assert off[0] == on[0] == 404 and (await post([], True))[0] == 404    # ausgeschaltet: wie jede unbekannte Adresse
            assert on[1]["error"] == {**off[1]["error"], "hint": "/api/rhiza/absender"}
            assert (await c("GET", "/api/rhiza/absender"))[0] == 401
            assert (await c("PUT", "/api/rhiza/absender", {"enabled": False}))[0] == 401
            _, body, _ = await c("POST", "/api/auth", {"password": "geheim-123"})
            c.sid = body["session"]["sid"]
            st, body, _ = await c("PUT", "/api/rhiza/absender", {"enabled": True, "new_key": True})
            assert st == 200 and body["enabled"] and len(body["key"]) >= 40
            key = body["key"]
            assert key not in str(srv.settings.absender())                # gespeichert ist nur der Hash
            st, text = await post([], True)
            assert st == 403 and text == "Schlüssel falsch"
            st, body, _ = await c("GET", "/api/rhiza/absender")
            assert "key" not in body and body["denied"]["ip"] == "127.0.0.1" and body["senders"] == []
            conf["key"] = key
            # der Schlüssel öffnet sonst nichts
            c.sid, sid = None, c.sid
            for m, p in (("GET", "/api/rhiza/absender"), ("GET", "/api/queries"), ("PUT", "/api/rhiza/absender")):
                assert (await c(m, p, None, {"X-Rhiza-Absender": key}))[0] == 401
            c.sid = sid

            server = await asyncio.start_server(srv._tcp_client, "127.0.0.1", 0)
            r, w = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
            port = w.get_extra_info("sockname")[1]
            st, text = await post([["tcp", "127.0.0.1", port, REAL, 4711, 0.1], ["tcp", NAT, port, REAL, 1, 0.1]], True)
            assert st == 200 and '"angenommen": 1' in text and '"fremd": 1' in text     # nur für die eigene Adresse
            wire = dns.message.make_query("blocked.test", "A").to_wire()
            w.write(struct.pack("!H", len(wire)) + wire)
            await r.readexactly(struct.unpack("!H", await r.readexactly(2))[0])
            w.close()
            server.close()
            await asyncio.sleep(1.7)
            st, body, _ = await c("GET", "/api/queries")
            o = body["queries"][0]["rhiza"]["origin"]
            assert o == {"ip": REAL, "port": 4711, "cc": None, "country": None, "city": None}
            st, body, _ = await c("GET", "/api/rhiza/absender")
            assert body["senders"][0]["ok"] and body["senders"][0]["n"] == 1 and body["senders"][0]["foreign"] == 1
            assert body["denied"] is None
            st, text = await post([["tcp", "x", 1, REAL, 1, 0]])
            assert st == 400
            # neuer Schlüssel: der alte gilt nicht mehr
            await c("PUT", "/api/rhiza/absender", {"new_key": True})
            assert (await post([]))[0] == 403
            # aus: sofort weg, auch mit richtigem Schlüssel; wieder an: derselbe Schlüssel gilt weiter
            _, body, _ = await c("PUT", "/api/rhiza/absender", {"new_key": True})
            conf["key"] = body["key"]
            assert (await post([]))[0] == 200
            await c("PUT", "/api/rhiza/absender", {"enabled": False})
            assert (await post([]))[0] == 404
            await c("PUT", "/api/rhiza/absender", {"enabled": True})
            assert (await post([]))[0] == 200
    go(t())
