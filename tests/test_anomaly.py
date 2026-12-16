"""„Auffällig“: stündliche Durchsicht des Abfrageprotokolls – Dauerfeuer, SERVFAIL-Häufung, neues Gerät, neues Land;
erster Lauf merkt nur, gleicher Fund nicht zweimal, ausblenden, Zustand in eigener Datei (0600), Gotify-Regel."""

import logging
import os
import stat

from rhiza.anomaly import Watch
from rhiza.geoip import GeoIP
from rhiza.notify import RULES
from rhiza.querylog import QueryLog, _CODE
from rhiza.settings import Settings
from tests.mmdbwriter import place, write

T0 = 1_800_000_000.0


def add(ql, ts, client, name, status="upstream", rcode=0, answer=None):
    ql.db.execute("INSERT INTO queries (ts, client, name, type, status, rcode, answer, ms, reason) VALUES (?,?,?,?,?,?,?,?,?)",
                  (ts, client, name, 1, _CODE[status], rcode, answer, 1.0, None))
    ql.db.execute("INSERT OR REPLACE INTO clients VALUES (?, ?)", (client, ts))


def test_auffaellig(tmp_path, caplog):
    geo = str(tmp_path / "geo.mmdb")
    write(geo, [("192.0.2.0/24", place("RU", "Russland", "Moscow", 55.75, 37.62, False)),
                ("198.51.100.0/24", place("DE", "Deutschland", "Frankfurt", 50.11, 8.68, True))])
    ql = QueryLog(str(tmp_path / "q.db"))
    st = Settings(str(tmp_path / "s.db"))
    w = Watch(ql, str(tmp_path / "anomaly.json"), GeoIP(geo, url=""), st, clock=lambda: T0)
    w.namer = {"192.168.5.20": "server1"}.get
    # Vortag: bekannte Geräte, Antworten nur in DE
    for i in range(5):
        add(ql, T0 - 20000 + i, "192.168.5.20", "a.example", answer="A 198.51.100.1")
        add(ql, T0 - 20000 + i, "192.168.5.161", "b.example", answer="A 198.51.100.2")
    # letzte Stunde: server1 alle 3,4 s, Monitor alle 12 s gesperrt, 25 SERVFAIL
    for i in range(1000):
        add(ql, T0 - 3500 + i * 3.4, "192.168.5.20", "eu-api-alexa.amazon.de", answer="A 198.51.100.3")
    for i in range(290):
        add(ql, T0 - 3500 + i * 12, "192.168.24.237", "time.samsungcloudsolution.com", status="blocked", answer="A 0.0.0.0")
    for i in range(25):
        add(ql, T0 - 1000 + i, "192.168.5.161", "kaputt.example", status="servfail", rcode=2)
    ql.db.commit()

    with caplog.at_level(logging.WARNING, logger="rhiza.anomaly"):
        new = w.run()
    kinds = {f["key"]: f for f in new}
    assert set(kinds) == {"fire|192.168.5.20|eu-api-alexa.amazon.de", "servfail|kaputt.example"}, kinds  # 290 < 300
    assert kinds["fire|192.168.5.20|eu-api-alexa.amazon.de"]["text"] == \
        "server1 (192.168.5.20) fragt eu-api-alexa.amazon.de alle 3,4 s (1000× in 1 h)"
    assert "25× SERVFAIL in 1 h (1 Gerät)" in kinds["servfail|kaputt.example"]["text"]
    assert any(r.getMessage().startswith("Auffällig: server1") for r in caplog.records)
    assert set(w.state["known_clients"]) == {"192.168.5.20", "192.168.5.161", "192.168.24.237"}   # erster Lauf: nur merken
    assert w.state["known_countries"] == ["DE"]
    assert stat.S_IMODE(os.stat(tmp_path / "anomaly.json").st_mode) == 0o600

    # nächste Stunde: dasselbe nochmal (nicht neu gemeldet), neues Gerät, Antwort in RU, Monitor jetzt öfter
    T1 = T0 + 3600
    w.clock = lambda: T1
    for i in range(1000):
        add(ql, T1 - 3500 + i * 3.4, "192.168.5.20", "eu-api-alexa.amazon.de", answer="A 198.51.100.3")
    for i in range(320):
        add(ql, T1 - 3500 + i * 10, "192.168.24.237", "time.samsungcloudsolution.com", status="blocked", answer="A 0.0.0.0")
    add(ql, T1 - 100, "192.168.21.128", "dns.google", answer="A 198.51.100.8")
    add(ql, T1 - 50, "192.168.5.161", "yandex.ru", answer="A 192.0.2.7")
    add(ql, T1 - 40, "192.168.5.161", "blocked.ru", status="geo", answer="A 192.0.2.9")      # gesperrt zählt nicht
    ql.db.commit()
    new = {f["key"]: f for f in Watch(ql, str(tmp_path / "anomaly.json"), w.geoip, st, clock=lambda: T1).run()}
    assert set(new) == {"fire|192.168.24.237|time.samsungcloudsolution.com", "device|192.168.21.128", "country|RU"}, new
    assert new["fire|192.168.24.237|time.samsungcloudsolution.com"]["text"].endswith("(320× in 1 h, gesperrt)")
    assert new["device|192.168.21.128"]["text"] == "Neues Gerät: 192.168.21.128 – erste Frage dns.google"
    assert new["country|RU"]["text"] == "Neues Land: Russland (RU) – yandex.ru für 192.168.5.161"

    # ausblenden + aus
    w2 = Watch(ql, str(tmp_path / "anomaly.json"), w.geoip, st, clock=lambda: T1)
    assert len(w2.events()) == 5
    st.set_anomaly(ignore=["country|RU"])
    assert "country|RU" not in {e["key"] for e in w2.events()}
    st.set_anomaly(enabled=False)
    assert w2.run() == [] and Settings(str(tmp_path / "s.db")).anomaly() == {"enabled": False, "ignore": ["country|RU"]}


def test_gotify_regel():
    assert any(ev == "anomaly" and pat.search("Auffällig: x") for ev, _, _, pat in RULES)


def test_auffaellig_api(tmp_path):
    import asyncio
    from tests.test_api import api_setup

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            assert srv.anomaly is not None and srv.anomaly.path == str(tmp_path / "anomaly.json")
            st, d, _ = await c("GET", "/api/rhiza/anomalies")
            assert st == 200 and d["enabled"] is True and d["events"] == [] and d["checked_at"] is None
            now = srv.anomaly.clock()
            for i in range(400):
                add(srv.querylog, now - 3000 + i * 5, "192.0.2.50", "laut.example")
            srv.querylog.db.commit()
            st, d, _ = await c("POST", "/api/rhiza/anomalies/check", {})
            assert st == 200 and [e["key"] for e in d["new"]] == ["fire|192.0.2.50|laut.example"] and d["checked_at"]
            assert (await c("POST", "/api/rhiza/anomalies/ignore", {}))[0] == 400
            st, d, _ = await c("POST", "/api/rhiza/anomalies/ignore", {"key": "fire|192.0.2.50|laut.example"})
            assert st == 200 and d["events"] == [] and d["ignored"] == ["fire|192.0.2.50|laut.example"]
            st, d, _ = await c("PUT", "/api/rhiza/anomalies", {"ignore": []})
            assert len(d["events"]) == 1
            assert (await c("PUT", "/api/rhiza/anomalies", {"enabled": "nein"}))[0] == 400
            st, d, _ = await c("PUT", "/api/rhiza/anomalies", {"enabled": False})
            assert d["enabled"] is False
    asyncio.run(t())


HEAD = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n"


def lease(ip, mac, host, sid=4, expire=T0 + 4000):
    return f"{ip},{mac},01:{mac},4000,{int(expire)},{sid},0,0,{host},0,,0\n"


def test_neues_geraet_per_dhcp(tmp_path, caplog):
    """Kea: neue MAC sofort melden (30.11.2026) – erster Lauf merkt nur,
    Reservierungen gelten als bekannt, zufällige MAC wird genannt, keine Doppelmeldung durch die Stunden-Prüfung."""
    import json
    conf, leases = tmp_path / "kea-dhcp4.conf", tmp_path / "kea-leases4.csv"
    conf.write_text(json.dumps({"Dhcp4": {"subnet4": [
        {"id": 4, "subnet": "192.168.25.0/24", "user-context": {"description": "VLAN_GAESTE"}},
        {"id": 1, "subnet": "192.168.5.0/24", "reservations": [{"ip-address": "192.168.5.9", "hw-address": "00:11:22:33:44:55"}]}]}}))
    (tmp_path / "kea-leases4.csv.2").write_text(HEAD + lease("192.168.25.143", "00:aa:bb:cc:dd:01", "alt"))
    leases.write_text(HEAD + lease("192.168.25.215", "00:aa:bb:cc:dd:02", "bekannt"))
    ql = QueryLog(str(tmp_path / "q.db"))
    st = Settings(str(tmp_path / "s.db"))
    w = Watch(ql, str(tmp_path / "anomaly.json"), None, st, clock=lambda: T0,
              kea_leases=str(leases), kea_config=str(conf))
    assert w.dhcp() == []                                             # erster Lauf: nur merken
    assert {"00:aa:bb:cc:dd:01", "00:aa:bb:cc:dd:02", "00:11:22:33:44:55"} <= set(w.state["known_macs"])
    assert w.dhcp() == []                                             # nichts geändert
    w.state["known_clients"] = ["192.168.25.215"]

    with leases.open("a") as fh:                                       # fremdes Handy, Reservierung, Verlängerung
        fh.write(lease("192.168.25.220", "A6:11:22:33:44:84", "galaxy-a41"))
        fh.write(lease("192.168.25.220", "a6:11:22:33:44:84", ""))          # Kea: spätere Zeile ohne Hostnamen
        fh.write(lease("192.168.5.9", "00:11:22:33:44:55", "reserviert", sid=1))
        fh.write(lease("192.168.25.215", "00:aa:bb:cc:dd:02", "bekannt", expire=T0 + 8000))
    with caplog.at_level(logging.WARNING, logger="rhiza.anomaly"):
        new = w.dhcp()
    assert [f["key"] for f in new] == ["dhcp|a6:11:22:33:44:84"], new
    assert new[0]["text"] == ("Neues Gerät per DHCP: galaxy-a41 – 192.168.25.220 in VLAN_GAESTE (192.168.25.0/24), "
                              "MAC a6:11:22:33:44:84 (zufällig)")
    assert new[0]["client"] == "192.168.25.220"
    assert any(r.getMessage().startswith("Auffällig: Neues Gerät per DHCP") for r in caplog.records)
    assert "192.168.25.220" in w.state["known_clients"]                # stündlich nicht noch einmal „Neues Gerät“

    # neu geladen: Gerät bleibt bekannt; nur Verlängerung -> nichts, Datei nicht neu geschrieben
    w2 = Watch(ql, str(tmp_path / "anomaly.json"), None, st, clock=lambda: T0 + 60,
               kea_leases=str(leases), kea_config=str(conf))
    assert [e["key"] for e in w2.events()] == ["dhcp|a6:11:22:33:44:84"]
    with leases.open("a") as fh:
        fh.write(lease("192.168.25.220", "a6:11:22:33:44:84", "galaxy-a41", expire=T0 + 9000))
    m = os.stat(tmp_path / "anomaly.json").st_mtime_ns
    assert w2.dhcp() == [] and os.stat(tmp_path / "anomaly.json").st_mtime_ns == m

    # aus: lernt still weiter, meldet nichts – auch nicht nach dem Einschalten
    st.set_anomaly(enabled=False)
    with leases.open("a") as fh:
        fh.write(lease("192.168.25.91", "00:aa:bb:cc:dd:03", ""))
    assert w2.dhcp() == [] and "00:aa:bb:cc:dd:03" in w2.state["known_macs"]
    st.set_anomaly(enabled=True)
    with leases.open("a") as fh:
        fh.write(lease("192.168.25.94", "00:aa:bb:cc:dd:04", ""))
    assert [f["text"] for f in w2.dhcp()] == [
        "Neues Gerät per DHCP: ohne Namen – 192.168.25.94 in VLAN_GAESTE (192.168.25.0/24), MAC 00:aa:bb:cc:dd:04"]


def test_netzwechsel_per_dhcp(tmp_path):
    """Bekannte MAC bekommt eine Lease in einem anderen Kea-Netz (30.11.2026: Drucker LAN -> VLAN 2, keine
    Meldung). Erster Blick merkt nur das Netz; neueste Lease nach Beginn (expire − valid_lifetime), nicht nach Zeile."""
    import json
    conf, leases = tmp_path / "kea-dhcp4.conf", tmp_path / "kea-leases4.csv"
    conf.write_text(json.dumps({"Dhcp4": {"subnet4": [
        {"id": 15, "subnet": "192.168.5.0/24", "user-context": {"description": "LAN"}},
        {"id": 17, "subnet": "192.168.26.0/24", "user-context": {"description": "VLAN_DRUCKER"}}]}}))
    mac = "f8:e4:3b:00:00:01"
    leases.write_text(HEAD + lease("192.168.5.38", mac, "drucker", sid=15))
    st = Settings(str(tmp_path / "s.db"))
    w = Watch(QueryLog(str(tmp_path / "q.db")), str(tmp_path / "anomaly.json"), None, st, clock=lambda: T0,
              kea_leases=str(leases), kea_config=str(conf))
    w.state["known_clients"] = []
    assert w.dhcp() == [] and w.state["mac_nets"][mac] == ["15", "192.168.5.38"]
    # altes Netz mit längerer Laufzeit steht nach dem Aufräumen weiter unten -> trotzdem das neue nehmen
    (tmp_path / "kea-leases4.csv.2").write_text(HEAD + lease("192.168.26.220", mac, "drucker", sid=17, expire=T0 + 4100))
    leases.write_text(HEAD + f"192.168.5.38,{mac},01:{mac},86400,{T0 + 86000},15,0,0,drucker,0,,0\n")
    new = w.dhcp()
    assert [f["key"] for f in new] == [f"vlan|{mac}|17"], new
    assert new[0]["text"] == (f"Gerät wechselt das Netz: drucker (MAC {mac}) – jetzt 192.168.26.220 in "
                              "VLAN_DRUCKER (192.168.26.0/24), vorher 192.168.5.38 in LAN (192.168.5.0/24)")
    assert "192.168.26.220" in w.state["known_clients"]
    assert w.dhcp() == []                                             # unverändert
    # zurück ins LAN -> neue Meldung (anderer Schlüssel); aus -> lernt still
    leases.write_text(HEAD + lease("192.168.5.38", mac, "drucker", sid=15, expire=T0 + 5000))
    assert [f["key"] for f in w.dhcp()] == [f"vlan|{mac}|15"]
    st.set_anomaly(checks={"vlan": False})
    leases.write_text(HEAD + lease("192.168.26.91", mac, "drucker", sid=17, expire=T0 + 6000))
    assert w.dhcp() == [] and w.state["mac_nets"][mac] == ["17", "192.168.26.91"]


def test_einstellungen_und_vergessen(tmp_path):
    """Seite „Auffällig“: Arten einzeln aus (lernt weiter), Schwellen, Gerät vergessen = sofort wieder gemeldet."""
    import json
    import pytest
    from rhiza.anomaly import check_options
    conf, leases = tmp_path / "kea-dhcp4.conf", tmp_path / "kea-leases4.csv"
    conf.write_text(json.dumps({"Dhcp4": {"subnet4": [{"id": 4, "subnet": "192.168.25.0/24"}]}}))
    leases.write_text(HEAD + lease("192.168.25.215", "00:aa:bb:cc:dd:02", "bekannt"))
    ql = QueryLog(str(tmp_path / "q.db"))
    st = Settings(str(tmp_path / "s.db"))
    w = Watch(ql, str(tmp_path / "anomaly.json"), None, st, clock=lambda: T0, kea_leases=str(leases), kea_config=str(conf))
    o = w.options()
    assert o["checks"] == dict.fromkeys(("dhcp", "vlan", "back", "gone", "device", "country", "fire", "servfail"), True)
    assert (o["every"], o["dhcp_every"], o["fire_min"], o["servfail_min"], o["repeat_days"]) == (60, 30, 300, 20, 7)
    with pytest.raises(ValueError):
        check_options({"dhcp_every": 5})
    with pytest.raises(ValueError):
        check_options({"checks": {"quatsch": True}})
    with pytest.raises(ValueError):
        check_options({"fire_min": True})

    w.dhcp()                                                          # erster Lauf: merkt
    st.set_anomaly(**check_options({"checks": {"dhcp": False}, "fire_min": 50}))
    with leases.open("a") as fh:
        fh.write(lease("192.168.25.161", "00:aa:bb:cc:dd:30", "still"))
    assert w.dhcp() == [] and "00:aa:bb:cc:dd:30" in w.state["known_macs"]     # aus: gelernt, nicht gemeldet
    for i in range(60):                                               # 60 > fire_min 50
        add(ql, T0 - 3000 + i * 30, "192.168.5.161", "oft.example")
    ql.db.commit()
    assert [f["key"] for f in w.run()] == ["fire|192.168.5.161|oft.example"]

    st.set_anomaly(checks={"dhcp": True})
    assert w.forget(mac="00:AA:BB:CC:DD:30") is True                 # vergessen -> nächste Prüfung meldet es
    assert [f["key"] for f in w.dhcp()] == ["dhcp|00:aa:bb:cc:dd:30"]
    assert w.forget(mac="00:aa:bb:cc:dd:99") is False
    k = w.known()
    assert {m["mac"]: m["name"] for m in k["macs"]} == {"00:aa:bb:cc:dd:02": "bekannt", "00:aa:bb:cc:dd:30": "still"}
    assert w.forget(client="192.168.5.161") is True and "192.168.5.161" not in w.known()["clients"]


def test_auffaellig_seite_api(tmp_path):
    import asyncio
    from tests.test_api import api_setup

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            st, d, _ = await c("GET", "/api/rhiza/anomalies")
            assert d["checks"]["dhcp"] is True and d["every"] == 60 and d["limits"]["dhcp_every"]["min"] == 10
            st, d, _ = await c("PUT", "/api/rhiza/anomalies", {"checks": {"country": False}, "every": 15, "repeat_days": 3})
            assert st == 200 and d["checks"]["country"] is False and d["checks"]["dhcp"] is True and d["every"] == 15
            assert (await c("PUT", "/api/rhiza/anomalies", {"every": 1}))[0] == 400
            assert (await c("PUT", "/api/rhiza/anomalies", {"checks": {"x": True}}))[0] == 400
            st, d, _ = await c("GET", "/api/rhiza/anomalies/known")
            assert st == 200 and d["macs"] == [] and d["clients"] == []
            assert (await c("POST", "/api/rhiza/anomalies/forget", {}))[0] == 400
            assert (await c("POST", "/api/rhiza/anomalies/forget", {"mac": "kaputt"}))[0] == 400
            st, d, _ = await c("POST", "/api/rhiza/anomalies/forget", {"mac": "00:11:22:33:44:55"})
            assert st == 200 and d["forgotten"] is False
    asyncio.run(t())


def test_ueberwachte_netze(tmp_path, caplog):
    """Überwachte Netze (06.12.2026): gegangen mit Bilanz, wieder da nach Pause, strengere Schwellen,
    Gotify-Priorität; nebenbei kein „Neues Gerät“ mehr, wenn nur eine bekannte MAC eine neue IP hat."""
    import json
    import pytest
    from rhiza.anomaly import _at, check_options
    conf, leases = tmp_path / "kea-dhcp4.conf", tmp_path / "kea-leases4.csv"
    conf.write_text(json.dumps({"Dhcp4": {"subnet4": [
        {"id": 4, "subnet": "192.168.25.0/24", "user-context": {"description": "VLAN_GAESTE"}},
        {"id": 1, "subnet": "192.168.5.0/24", "user-context": {"description": "LAN"}}]}}))
    gast, mac_pc = "a6:11:22:33:44:84", "00:aa:bb:cc:dd:01"
    leases.write_text(HEAD + lease("192.168.25.220", gast, "galaxy", expire=T0 + 4000)
                      + lease("192.168.5.161", mac_pc, "pc", sid=1, expire=T0 + 4000))
    ql = QueryLog(str(tmp_path / "q.db"))
    st = Settings(str(tmp_path / "s.db"))
    assert check_options({"watch_nets": ["192.168.25.58/24", "192.168.25.0/24"]})["watch_nets"] == ["192.168.25.0/24"]
    with pytest.raises(ValueError):
        check_options({"watch_nets": ["kein netz"]})
    st.set_anomaly(**check_options({"watch_nets": ["192.168.25.0/24"]}))
    now = [T0]
    w = Watch(ql, str(tmp_path / "anomaly.json"), None, st, clock=lambda: now[0], kea_leases=str(leases), kea_config=str(conf))
    assert w.subnets() == [{"net": "192.168.5.0/24", "name": "LAN"}, {"net": "192.168.25.0/24", "name": "VLAN_GAESTE"}]
    assert w.dhcp() == [] and set(w.state["visits"]) == {gast}       # erster Lauf: merkt, nur das Gäste-Netz
    w.state["known_clients"] = ["192.168.25.220", "192.168.5.161"]

    # Besuch: DNS-Anfragen, dann läuft die Lease ab -> „Gegangen“ mit Bilanz (Kea-Datei unverändert)
    for i in range(10):
        add(ql, T0 + 100 + i, "192.168.25.220", "a.example")
    for i in range(3):
        add(ql, T0 + 2000 + i, "192.168.25.220", "ads.example", status="blocked")
    ql.db.commit()
    now[0] = T0 + 3000
    assert w.dhcp() == []
    now[0] = T0 + 4001
    with caplog.at_level(logging.WARNING, logger="rhiza.anomaly"):
        new = w.dhcp()
    assert [f["key"] for f in new] == [f"gone|{gast}|{int(T0)}"], new
    assert new[0]["text"] == (f"Gegangen: galaxy – 192.168.25.220 in VLAN_GAESTE (192.168.25.0/24), MAC {gast} · da "
                              f"{_at(T0)} – {_at(T0 + 2002)} (33 min) · 13 DNS-Anfragen, 3 gesperrt · meist: a.example 10, "
                              "ads.example 3")
    rec = [r for r in caplog.records if r.getMessage().startswith("Auffällig: Gegangen")]
    assert rec and rec[0].gotify_priority == 8 and rec[0].gotify_title == "Auffällig – überwachtes Netz"
    assert w.state["visits"] == {} and w.state["last_seen"][gast][0] == T0 + 2002
    assert w.dhcp() == []

    # kurz weg (30 min) -> kein „wieder da“; nach 3 Tagen -> „wieder da“
    t1 = T0 + 2002 + 1800
    now[0] = t1
    with leases.open("a") as fh:
        fh.write(lease("192.168.25.220", gast, "galaxy", expire=t1 + 4000))
    assert w.dhcp() == [] and gast in w.state["visits"]
    now[0] = t1 + 4001
    assert [f["kind"] for f in w.dhcp()] == ["gone"]                 # 0 DNS-Anfragen
    assert w.state["events"][-1]["text"].endswith("· keine DNS-Anfrage")
    t2 = t1 + 3 * 86400
    now[0] = t2
    with leases.open("a") as fh:
        fh.write(lease("192.168.25.91", gast, "galaxy", expire=t2 + 4000))
    new = w.dhcp()
    assert [f["key"] for f in new] == [f"back|{gast}|{int(t2)}"], new
    assert new[0]["text"] == (f"Wieder da nach 3 Tagen: galaxy – 192.168.25.91 in VLAN_GAESTE (192.168.25.0/24), MAC {gast} "
                              f"(zufällig) · zuletzt da {_at(t1)}")

    # strengere Schwellen: 70× im Gäste-Netz (≥ 60) ja, 70× im LAN (< 300) nein; SERVFAIL 6× (≥ 5) im Gäste-Netz
    for i in range(70):
        add(ql, t2 - 3000 + i, "192.168.25.91", "oft.example")
        add(ql, t2 - 3000 + i, "192.168.5.161", "oft.example")
    for i in range(6):
        add(ql, t2 - 1000 + i, "192.168.25.91", "kaputt.example", status="servfail", rcode=2)
    add(ql, t2 - 500, "192.168.5.47", "neu.example")                # neue IP einer bekannten MAC (Kea) -> kein „Neues Gerät“
    ql.db.commit()
    with leases.open("a") as fh:
        fh.write(lease("192.168.5.47", mac_pc, "pc", sid=1, expire=t2 + 4000))
    w.dhcp()
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="rhiza.anomaly"):
        new = {f["key"]: f for f in w.run()}
    assert set(new) == {"fire|192.168.25.91|oft.example", "servfail|kaputt.example"}, new
    assert all(f["watch"] for f in new.values())
    assert all(getattr(r, "gotify_priority", None) == 8 for r in caplog.records)


def test_gotify_prioritaet(tmp_path):
    from rhiza.notify import Notifier
    st = Settings(str(tmp_path / "s.db"))
    st.set_gotify({"enabled": True, "url": "http://127.0.0.1:9", "token": "AbCdEfGh123"})
    n = Notifier(st)
    import queue
    n._q = queue.Queue()
    lg = logging.getLogger("rhiza.anomaly")
    n.emit(lg.makeRecord("rhiza.anomaly", logging.WARNING, "", 0, "Auffällig: a", None, None))
    n.emit(lg.makeRecord("rhiza.anomaly", logging.WARNING, "", 0, "Auffällig: b", None, None,
                         extra={"gotify_priority": 9, "gotify_title": "Auffällig – überwachtes Netz"}))
    got = [n._q.get_nowait() for _ in range(2)]
    assert [(t, p) for _, t, _, p in got] == [("Auffällig", 4), ("Auffällig – überwachtes Netz", 9)]
