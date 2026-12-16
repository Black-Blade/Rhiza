"""Domain bei netcup steuern (netcup.py) – gegen eine Mini-netcup-API."""

import asyncio

import pytest

from rhiza import netcup
from tests.fakenetcup import FakeNetcup
from tests.test_api import api_setup


def test_eintraege_pruefen():
    ok = netcup.check_record({"hostname": "www", "type": "a", "destination": "192.0.2.1"})
    assert ok == {"hostname": "www", "type": "A", "priority": "", "destination": "192.0.2.1", "deleterecord": False}
    assert netcup.check_record({"hostname": "@", "type": "MX", "priority": 10, "destination": "mail.x.de"})["priority"] == "10"
    assert netcup.check_record({"hostname": "_dmarc", "type": "TXT", "destination": "v=DMARC1; p=none"})["type"] == "TXT"
    assert netcup.check_record({"hostname": "*", "type": "CNAME", "destination": "x.de."})["hostname"] == "*"
    assert netcup.check_record({"id": "7", "hostname": "a", "type": "A", "destination": "192.0.2.1", "delete": True})["deleterecord"]
    for bad, msg in [({"hostname": "www", "type": "A", "destination": "::1"}, "IPv4"),
                     ({"hostname": "www", "type": "AAAA", "destination": "1.2.3.4"}, "IPv6"),
                     ({"hostname": "@", "type": "CNAME", "destination": "x.de"}, "CNAME geht nicht"),
                     ({"hostname": "@", "type": "MX", "destination": "mail.x.de"}, "Priorität"),
                     ({"hostname": "a b", "type": "A", "destination": "192.0.2.1"}, "Host"),
                     ({"hostname": "a", "type": "SPF", "destination": "x"}, "gibt es bei netcup nicht"),
                     ({"hostname": "a", "type": "TXT", "destination": "a\nb"}, "Steuerzeichen"),
                     ({"hostname": "a", "type": "A", "destination": "192.0.2.1", "delete": True}, "nur für vorhandene")]:
        with pytest.raises(ValueError, match=msg):
            netcup.check_record(bad)
    with pytest.raises(ValueError, match="Kundennummer"):
        netcup.check_access({"customer": "12a"}, netcup_defaults())
    a = netcup.check_access({"customer": "1", "apikey": "k", "domains": "B.de, b.de x.org"}, netcup_defaults())
    assert a["domains"] == ["b.de", "x.org"] and a["apikey"] == "k" and a["apipassword"] == ""


def netcup_defaults():
    from rhiza.settings import Settings
    return dict(Settings.NETCUP_DEFAULTS)


def test_dnssec_bewertung():
    k = {"flags": 257, "algorithm": "ECDSAP256SHA256", "key_tag": 4711, "ksk": True}
    signed = {"name": "ns1", "ip": "192.0.2.53", "dnskey": [k], "rrsig": True}
    unsigned = {"name": "ns2", "ip": "192.0.2.54", "dnskey": [], "rrsig": False}
    assert netcup.dnssec_state([unsigned], [])[0] == "aus"
    assert netcup.dnssec_state([signed, unsigned], [])[0] == "halb"            # netcup verteilt noch
    assert netcup.dnssec_state([signed], [])[0] == "halb"                      # DS fehlt
    assert netcup.dnssec_state([signed], [{"key_tag": 4711}])[0] == "aktiv"
    assert netcup.dnssec_state([signed], [{"key_tag": 1}])[0] == "fehler"
    assert netcup.dnssec_state([unsigned], [{"key_tag": 4711}])[0] == "fehler"


def test_domain_ueber_die_api(tmp_path, monkeypatch):
    fake = FakeNetcup()
    monkeypatch.setattr(netcup, "ENDPOINT", fake.url)

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            # Zugang: falsches Passwort -> nicht gespeichert
            st, d, _ = await cl("PUT", "/api/rhiza/netcup", {"customer": "12345", "apikey": "KEY", "apipassword": "falsch",
                                                            "domains": "beispiel.de"})
            assert st == 400 and "Anmeldung bei netcup" in d["error"]["hint"]
            st, d, _ = await cl("PUT", "/api/rhiza/netcup", {"customer": "12345", "apikey": "KEY", "apipassword": "PW",
                                                            "domains": "beispiel.de"})
            assert st == 200 and d["ready"] and d["apikey_set"] and "PW" not in str(d) and "KEY" not in str(d)
            st, d, _ = await cl("GET", "/api/rhiza/netcup")
            assert d["domains"] == ["beispiel.de"] and "KEY" not in str(d)
            # nicht eingetragene Domain
            assert (await cl("GET", "/api/rhiza/netcup/zone?domain=fremd.de"))[0] == 400
            # Zone + Einträge lesen
            st, d, _ = await cl("GET", "/api/rhiza/netcup/zone?domain=beispiel.de")
            assert st == 200 and d["zone"]["dnssecstatus"] is False and d["zone"]["ttl"] == 86400
            assert [(r["hostname"], r["type"]) for r in d["records"]] == [("@", "A"), ("@", "MX"), ("www", "CNAME")]
            # DNSSEC einschalten: Rest der Zone bleibt
            st, d, _ = await cl("PUT", "/api/rhiza/netcup/zone", {"domain": "beispiel.de", "dnssecstatus": True})
            assert st == 200 and d["zone"]["dnssecstatus"] is True and d["zone"]["ttl"] == 86400
            assert fake.zones["beispiel.de"]["dnssecstatus"] is True
            assert (await cl("PUT", "/api/rhiza/netcup/zone", {"domain": "beispiel.de", "ttl": 5}))[0] == 400
            # Einträge: anlegen, ändern, löschen – vorher gesichert
            st, d, _ = await cl("POST", "/api/rhiza/netcup/records", {"domain": "beispiel.de", "records": [
                {"hostname": "neu", "type": "A", "destination": "192.0.2.20"},
                {"id": "1", "hostname": "@", "type": "A", "destination": "192.0.2.11"},
                {"id": "2", "hostname": "www", "type": "CNAME", "destination": "beispiel.de.", "delete": True}]})
            assert st == 200, d
            got = {(r["hostname"], r["type"], r["destination"]) for r in d["records"]}
            assert got == {("@", "A", "192.0.2.11"), ("@", "MX", "mail.beispiel.de"), ("neu", "A", "192.0.2.20")}
            st, d, _ = await cl("GET", "/api/rhiza/netcup/backups?domain=beispiel.de")
            assert [b["count"] for b in d["backups"]] == [3]
            # ungültig -> nichts geschrieben
            calls = len(fake.calls)
            assert (await cl("POST", "/api/rhiza/netcup/records", {"domain": "beispiel.de", "records": [
                {"hostname": "x", "type": "A", "destination": "kein.ip"}]}))[0] == 400
            assert len(fake.calls) == calls
            # veraltete ID -> Fehler, keine Änderung
            st, d, _ = await cl("POST", "/api/rhiza/netcup/records", {"domain": "beispiel.de", "records": [
                {"id": "2", "hostname": "www", "type": "CNAME", "destination": "x.de.", "delete": True}]})
            assert st == 400 and "neu laden" in d["error"]["hint"]
            # Sicherung zurückholen -> alter Stand (www wieder da, neu weg, @ wieder .10)
            st, d, _ = await cl("POST", "/api/rhiza/netcup/restore", {"domain": "beispiel.de", "index": 0})
            assert st == 200, d
            got = {(r["hostname"], r["type"], r["destination"]) for r in fake.records["beispiel.de"]}
            assert got == {("@", "A", "192.0.2.10"), ("@", "MX", "mail.beispiel.de"), ("www", "CNAME", "beispiel.de.")}
            # jede Sitzung wieder abgemeldet
            assert not fake.sessions
    try:
        asyncio.run(t())
    finally:
        fake.close()
