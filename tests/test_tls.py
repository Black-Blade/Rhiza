"""Schritt 1 „Empfang“: Zertifikat/Schlüssel prüfen und über die Oberfläche einstellen."""

import asyncio
import time
import os
import shutil
import stat
import subprocess

import pytest

from rhiza import tls
from tests.test_api import api_setup

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl fehlt")


def make_cert(d, name="dns.test", cn="dns.test", days=30, tag=""):
    k, c = os.path.join(d, f"key{tag}.pem"), os.path.join(d, f"cert{tag}.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", k, "-out", c, "-days", str(days), "-subj", f"/CN={cn}",
                    "-addext", f"subjectAltName=DNS:{name},DNS:*.{name}"], check=True, capture_output=True)
    return c, k


def test_zertifikat_pruefen(tmp_path):
    c, k = make_cert(str(tmp_path))
    c2, k2 = make_cert(str(tmp_path), tag="2")
    st = tls.inspect(open(c, "rb").read(), open(k, "rb").read(), "dns.test")
    assert st["ok"] and st["key"]["matches"] is True
    assert st["cert"]["hostnames"] == ["dns.test", "*.dns.test"] and 29 < st["cert"]["days_left"] <= 30
    assert any("selbst signiert" in w for w in st["warnings"])
    bad = tls.inspect(open(c, "rb").read(), open(k2, "rb").read(), "dns.test")
    assert not bad["ok"] and "Schlüssel passt nicht zum Zertifikat" in bad["errors"]
    other = tls.inspect(open(c, "rb").read(), open(k, "rb").read(), "anders.test")
    assert any("steht nicht im Zertifikat" in e for e in other["errors"])
    assert not tls.inspect(b"Unsinn", b"auch Unsinn")["ok"]
    with pytest.raises(ValueError, match="nicht erlaubt"):
        tls.read_allowed("/etc/passwd", str(tmp_path))
    with pytest.raises(ValueError, match="nicht erlaubt"):
        tls.read_allowed(str(tmp_path / ".." / "x.pem"), str(tmp_path))
    assert tls.read_allowed(c, str(tmp_path)).startswith(b"-----BEGIN CERTIFICATE")


def test_empfang_api(tmp_path):
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            c, k = make_cert(str(tmp_path))
            st, d, _ = await cl("GET", "/api/rhiza/tls")
            assert d["plain_dns"] is True and not (d["doh"] or d["dot"] or d["doq"]) and d["doh_port"] == 8443 and not d["server_ready"]
            st, d, _ = await cl("POST", "/api/rhiza/tls/check", {"server_name": "dns.test", "cert_path": c, "key_path": k})
            assert d["ok"] and d["cert"]["subject"] == "dns.test"
            st, d, _ = await cl("POST", "/api/rhiza/tls/check", {"cert_path": "/etc/passwd", "key_path": k})
            assert any("nicht erlaubt" in e for e in d["errors"])
            # Verschlüsselung an mit passendem Paar -> gespeichert
            ok = {"doh": True, "dot": True, "doq": False, "server_name": "dns.test", "cert_path": c, "key_path": k}
            st, d, _ = await cl("PUT", "/api/rhiza/tls", ok)
            assert st == 200 and srv.settings.tls()["cert_path"] == c
            # falscher Schlüssel -> abgelehnt, nichts geändert
            c2, k2 = make_cert(str(tmp_path), tag="2")
            st, d, _ = await cl("PUT", "/api/rhiza/tls", dict(ok, key_path=k2))
            assert st == 400 and srv.settings.tls()["key_path"] == k
            # eingefügt -> im Datenordner abgelegt, nur root lesbar
            st, d, _ = await cl("PUT", "/api/rhiza/tls", dict(ok, cert_mode="text", cert_text=open(c2).read(),
                                                              key_mode="text", key_text=open(k2).read()))
            assert st == 200 and d["key_path"].endswith("tls/privkey.pem")
            assert stat.S_IMODE(os.stat(d["key_path"]).st_mode) == 0o600
            st, g, _ = await cl("GET", "/api/rhiza/tls")
            assert g["status"]["ok"] and "PRIVATE KEY" not in str(g)                   # Schlüssel nie zurück
            assert (await cl("PUT", "/api/rhiza/tls", {"doh": False, "dot": False, "doq": False, "plain_dns": False}))[0] == 400
            assert (await cl("PUT", "/api/rhiza/tls", {"doh": True, "dot": False, "doq": True, "plain_dns": False}))[0] == 400   # bleibt an, bis DoT/DoH/DoQ laufen
            assert (await cl("PUT", "/api/rhiza/tls", {"doh": True, "dot": False, "doq": True}))[0] == 200
            assert srv.settings.tls()["doq"] is True and srv.settings.tls()["dot"] is False   # einzeln schaltbar
            assert (await cl("PUT", "/api/rhiza/tls", {"dot": True, "doh_port": 853}))[0] == 400   # DoH = DoT-Port
    asyncio.run(t())


def test_client_ids_einstellen(tmp_path):
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            st, g, _ = await cl("POST", "/api/rhiza/groups", {"name": "Kinder", "members": ["192.168.27.0/24"]})
            ids = [{"id": "handy-dfsf", "group": None, "entry": "after"}, {"id": "Laptop", "group": g["id"], "entry": "before"}]
            st, d, _ = await cl("PUT", "/api/rhiza/tls", {"client_ids": ids, "only_known_ids": True, "external_entry": "before"})
            assert st == 200
            t = srv.settings.tls()
            assert [x["id"] for x in t["client_ids"]] == ["handy-dfsf", "laptop"] and t["client_ids"][1]["group"] == g["id"]
            assert t["only_known_ids"] is True and t["external_entry"] == "before"
            for bad in [[{"id": "a b"}], [{"id": "x"}, {"id": "X"}], [{"id": "x", "group": 999}], [{"id": "x", "entry": "mitte"}]]:
                assert (await cl("PUT", "/api/rhiza/tls", {"client_ids": bad}))[0] == 400, bad
            for bad in [[{"id": "x", "entry": "home"}], [{"id": "x", "entry": "home", "home": ["kein-netz"]}]]:
                assert (await cl("PUT", "/api/rhiza/tls", {"client_ids": bad}))[0] == 400, bad
            st, d, _ = await cl("PUT", "/api/rhiza/tls", {"client_ids": ids + [{"id": "iphone", "entry": "home", "home": "192.168/16"}]})
            assert st == 200 and srv.settings.tls()["client_ids"][2]["home"] == ["192.168.0.0/16"]
            assert "home" not in srv.settings.tls()["client_ids"][0]
            st, d, _ = await cl("GET", "/api/rhiza/tls")
            assert d["groups"] == [{"id": g["id"], "name": "Kinder"}] and len(d["client_ids"]) == 3
            # Kopieren: neue ID bekommt die Apple-Profil-Einstellungen der Vorlage, eigene bleiben unberührt (11.12.2026)
            opts = {"proto": "tls", "addresses": ["198.51.100.7"], "home_lan_dns": ["192.0.2.1"]}
            srv.settings.set_apple_profile("handy-dfsf", opts)
            srv.settings.set_apple_profile("laptop", {"proto": "https"})
            ids3 = ids + [{"id": "tablet-x1", "copy_of": "handy-dfsf"}, {"id": "laptop2", "copy_of": "fehlt"}]
            ids3[1] = {**ids3[1], "copy_of": "handy-dfsf"}
            st, d, _ = await cl("PUT", "/api/rhiza/tls", {"client_ids": ids3})
            ap = srv.settings.apple_profiles()
            assert st == 200 and ap["tablet-x1"] == opts and ap["laptop"] == {"proto": "https"} and "laptop2" not in ap
            assert all("copy_of" not in x for x in srv.settings.tls()["client_ids"])
    asyncio.run(t())


def test_apple_profil(tmp_path):
    """Apple-Konfigurationsprofil je Client-ID (DoT/DoH), Regeln, selbst signiertes Zertifikat mitgeliefert."""
    import plistlib

    def unsign(raw):
        (tmp_path / "u.der").write_bytes(raw)
        return subprocess.run(["openssl", "smime", "-verify", "-noverify", "-inform", "der", "-in", str(tmp_path / "u.der")],
                              capture_output=True, check=True).stdout

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            c, k = make_cert(str(tmp_path))
            # ohne Zertifikat/Schlüssel kein Profil (wird immer signiert)
            st, d, _ = await cl("PUT", "/api/rhiza/tls", {"server_name": "dns.test", "client_ids": [{"id": "handy"}]})
            assert st == 200, d
            st, d, _ = await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls"})
            assert st == 400                                  # DoT ohne Zertifikat gar nicht an
            await cl("PUT", "/api/rhiza/tls", {"dot": True, "doh": False, "server_name": "dns.test", "cert_path": c,
                                              "key_path": k, "client_ids": [{"id": "handy", "entry": "after"}]})
            st, raw, h = await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls",
                                                                   "exclude_ssids": "Heim, Arbeit", "cellular": True,
                                                                   "ethernet": False, "addresses": "203.0.113.5",
                                                                   "home_lan_dns": "192.0.2.1", "home_lan_domains": "Home.Arpa."})
            assert st == 200 and h["content-type"] == "application/x-apple-aspen-config"
            assert 'filename="rhiza-handy-dot.mobileconfig"' in h["content-disposition"]
            # signiert (CMS, DER): Inhalt mit openssl prüfen und auspacken
            assert raw[:1] == b"\x30"
            (tmp_path / "s.der").write_bytes(raw)
            r = subprocess.run(["openssl", "smime", "-verify", "-noverify", "-inform", "der", "-in", str(tmp_path / "s.der")],
                               capture_output=True)
            assert r.returncode == 0, r.stderr
            p = plistlib.loads(r.stdout)
            dns, root = p["PayloadContent"][0], p["PayloadContent"][1]
            assert "Verbindungshilfe" in p["PayloadDescription"]           # Merker auf dem Gerät (25.11.2026)
            assert "PayloadScope" not in p           # iPhone/iPad (Standard): ohne – nur Mac braucht „System“
            assert dns["PayloadType"] == "com.apple.dnsSettings.managed"
            assert dns["DNSSettings"] == {"DNSProtocol": "TLS", "ServerName": "handy.dns.test", "ServerAddresses": ["203.0.113.5"]}
            assert {"Action": "Disconnect", "SSIDMatch": ["Heim", "Arbeit"]} in dns["OnDemandRules"]
            assert {"Action": "Disconnect", "InterfaceTypeMatch": "Ethernet"} in dns["OnDemandRules"]
            # Heimnetz erkennen (11.12.2026): DNS-Server UND Suchdomain in einer Regel, WLAN und Kabel
            assert {"Action": "Disconnect", "DNSServerAddressMatch": ["192.0.2.1"],
                    "DNSDomainMatch": ["home.arpa"]} in dns["OnDemandRules"]
            assert dns["OnDemandRules"][-1] == {"Action": "Connect"}
            assert dns["PayloadOrganization"] == p["PayloadOrganization"] == "Rhiza"   # sonst „Unbekannt“ auf dem iPhone
            # Angaben gemerkt -> Dialog füllt beim nächsten Mal vor
            st, g, _ = await cl("GET", "/api/rhiza/tls")
            m = g["apple_profiles"]["handy"]
            assert m["exclude_ssids"] == ["Heim", "Arbeit"] and m["addresses"] == ["203.0.113.5"] and m["proto"] == "tls"
            assert m["home_lan_dns"] == ["192.0.2.1"] and m["home_lan_domains"] == ["home.arpa"]
            assert m["ethernet"] is False and m["cellular"] is True and m["wifi"] is True and m["doh_url_port"] == 443
            assert root["PayloadType"] == "com.apple.security.root" and root["PayloadContent"][:1] == b"\x30"   # DER
            # DoH aus -> abgelehnt; unbekannte Client-ID -> abgelehnt; IP falsch -> abgelehnt
            assert (await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "https"}))[0] == 200   # DoH aus: geht trotzdem
            # Servername/Client-ID aus dem Formular, auch ungespeichert ; nur die Form wird geprüft
            st, raw, _ = await cl("POST", "/api/rhiza/tls/apple", {"client_id": "fremd", "proto": "tls", "server_name": "1234.dns.test"})
            assert st == 200 and plistlib.loads(unsign(raw))["PayloadContent"][0]["DNSSettings"]["ServerName"] == "fremd.1234.dns.test"
            # Mac: PayloadScope System (sonst lehnt macOS ab), gemerkt als device (11.12.2026)
            st, raw, _ = await cl("POST", "/api/rhiza/tls/apple", {"client_id": "fremd", "proto": "tls", "server_name": "1234.dns.test", "device": "mac"})
            mp = plistlib.loads(unsign(raw))
            assert st == 200 and mp["PayloadScope"] == "System" and "NUR MAC" in mp["PayloadDisplayName"]
            assert mp["PayloadDescription"].startswith("NUR FÜR MAC") and "NUR MAC" in mp["PayloadContent"][0]["PayloadDisplayName"]
            assert srv.settings.apple_profiles()["fremd"]["device"] == "mac"
            assert "NUR" not in plistlib.loads(unsign((await cl("POST", "/api/rhiza/tls/apple", {"client_id": "fremd", "proto": "tls", "server_name": "1234.dns.test"}))[1]))["PayloadDisplayName"]
            assert (await cl("POST", "/api/rhiza/tls/apple", {"client_id": "fremd", "proto": "tls", "device": "android"}))[0] == 400
            assert (await cl("POST", "/api/rhiza/tls/apple", {"client_id": "a b", "proto": "tls"}))[0] == 400
            assert (await cl("POST", "/api/rhiza/tls/apple", {"client_id": "x", "proto": "tls", "server_name": "kein name"}))[0] == 400
            assert (await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls", "addresses": "x"}))[0] == 400
            assert (await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls", "home_lan_dns": "x"}))[0] == 400
            assert (await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls", "home_lan_domains": "a b"}))[0] == 400
            # nur Suchdomain: Regel ohne DNS-Server; ohne Angaben keine Kabel-Regel
            st, raw, _ = await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls", "home_lan_domains": "home.arpa"})
            rules = plistlib.loads(unsign(raw))["PayloadContent"][0]["OnDemandRules"]
            assert {"Action": "Disconnect", "DNSDomainMatch": ["home.arpa"]} in rules
            st, raw, _ = await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls"})
            assert "OnDemandRules" not in plistlib.loads(unsign(raw))["PayloadContent"][0]
            await cl("PUT", "/api/rhiza/tls", {"doh": True})
            st, raw, _ = await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "https"})
            assert plistlib.loads(unsign(raw))["PayloadContent"][0]["DNSSettings"]["ServerURL"] == "https://dns.test/dns-query/handy"
    asyncio.run(t())


def test_einfaches_dns_port_udp_tcp(tmp_path):
    """DNS (einfach): Port, UDP und TCP aus der Oberfläche – sofort neu gebunden, ohne Neustart."""
    import socket as so
    import dns.message
    import dns.query
    from tests.test_processes import free_port

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            p1, p2 = free_port(), free_port()
            srv.cfg.listen = [f"127.0.0.1:{p1}"]
            await srv.start()
            try:
                st, d, _ = await cl("GET", "/api/rhiza/tls")
                assert d["config_port"] == p1 and d["listening"] == [f"127.0.0.1:{p1} UDP+TCP"]
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_port": p2, "plain_tcp": False})
                assert st == 200 and d["listening"] == [f"127.0.0.1:{p2} UDP"], d
                q = dns.message.make_query("localhost.", "A")
                r = await asyncio.to_thread(dns.query.udp, q, "127.0.0.1", timeout=2, port=p2)
                assert r.answer
                with pytest.raises(OSError):                      # TCP aus
                    so.create_connection(("127.0.0.1", p2), timeout=1).close()
                with pytest.raises(Exception):                    # alter Port zu
                    await asyncio.to_thread(dns.query.udp, q, "127.0.0.1", timeout=0.5, port=p1)
                # beide aus -> abgelehnt; belegter Port -> abgelehnt, alles bleibt
                assert (await cl("PUT", "/api/rhiza/tls", {"plain_udp": False, "plain_tcp": False}))[0] == 400
                busy = so.socket(so.AF_INET, so.SOCK_DGRAM); busy.bind(("127.0.0.1", 0)); bp = busy.getsockname()[1]
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_port": bp, "plain_tcp": True})
                busy.close()
                assert st == 400 and "belegt" in str(d) and srv.settings.tls()["plain_udp_port"] == p2
                # getrennte Ports: UDP p2, TCP p3
                p3 = free_port()
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_udp_port": p2, "plain_tcp_port": p3, "plain_tcp": True})
                assert st == 200 and d["listening"] == [f"127.0.0.1:{p2} UDP", f"127.0.0.1:{p3} TCP"], d
                r = await asyncio.to_thread(dns.query.tcp, q, "127.0.0.1", timeout=2, port=p3)
                assert r.answer
                with pytest.raises(OSError):                      # TCP nicht auf dem UDP-Port
                    so.create_connection(("127.0.0.1", p2), timeout=1).close()
                # leer = wieder wie TOML, UDP+TCP
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_udp_port": None, "plain_tcp_port": None})
                assert d["listening"] == [f"127.0.0.1:{p1} UDP+TCP"], d
                r = await asyncio.to_thread(dns.query.tcp, q, "127.0.0.1", timeout=2, port=p1)
                assert r.answer
            finally:
                await srv.stop()
    asyncio.run(t())


def test_adressen_netze(monkeypatch):
    """Netz in den Adressen (24.11.2026): alle eigenen Adressen darin, /32 = eine Adresse, ohne Treffer -> 400."""
    import rhiza.server as server
    from rhiza.api import Api
    monkeypatch.setattr(server, "_LOCAL", (time.monotonic(), ["127.0.0.1", "::1", "192.0.2.9", "192.0.2.5", "198.51.100.1"]))
    assert server.expand_hosts(["192.0.2.0/24", "127.0.0.1"]) == ["192.0.2.5", "192.0.2.9", "127.0.0.1"]
    assert server.plain_hosts(["192.0.2.0/24"]) == ["127.0.0.1", "192.0.2.5", "192.0.2.9"]
    assert server.expand_hosts(["203.0.113.0/24"]) == []
    assert Api._host_list("192.0.2.77/24, 10.0.0.1/32 ::1/128", "x") == ["192.0.2.0/24", "10.0.0.1", "::1"]
    assert Api._host_list(["192.0/16", "192.0.2/24"], "x") == ["192.0.0.0/16", "192.0.2.0/24"]   # Kurzform
    with pytest.raises(ValueError, match="keine Adresse"):
        Api._host_list(["203.0.113.0/24"], "DoT")
    with pytest.raises(ValueError, match="kein Netz"):
        Api._host_list(["192.0.2.0/33"], "DoT")


def test_einfaches_dns_adressen(tmp_path):
    """DNS (einfach): Adressen aus der Oberfläche (24.11.2026) – 127.0.0.1 immer dabei, ungültige/nicht
    vorhandene abgelehnt, alles bleibt; leer = wieder wie in der TOML."""
    import dns.message
    import dns.query
    from rhiza.server import effective_listen, listen_hosts
    from tests.test_processes import free_port

    class S:
        def __init__(self, t):
            self.t = t

        def tls(self):
            return {"plain_udp": True, "plain_tcp": True, "plain_hosts": [], **self.t}

    class C:
        listen = ["192.0.2.1:5300", "127.0.0.1:5300"]
    assert listen_hosts(C, S({})) == ["192.0.2.1", "127.0.0.1"]
    assert effective_listen(C, S({"plain_hosts": ["192.0.2.7"]})) == [("127.0.0.1", 5300, True, True), ("192.0.2.7", 5300, True, True)]
    assert effective_listen(C, S({"plain_hosts": ["192.0.2.7", "127.0.0.1", "192.0.2.7"], "plain_udp_port": 53, "plain_tcp_port": 53})) \
        == [("192.0.2.7", 53, True, True), ("127.0.0.1", 53, True, True)]
    assert listen_hosts(C, S({"plain_hosts": ["0.0.0.0"]})) == ["0.0.0.0"]          # alle Adressen: kein 127.0.0.1 extra

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            p1, p2 = free_port(), free_port()
            srv.cfg.listen = [f"127.0.0.1:{p1}"]
            await srv.start()
            try:
                st, d, _ = await cl("GET", "/api/rhiza/tls")
                assert d["plain_hosts"] == [] and d["config_hosts"] == ["127.0.0.1"]
                assert (await cl("PUT", "/api/rhiza/tls", {"plain_hosts": ["kein.name"]}))[0] == 400
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_hosts": "192.0.2.123"})   # gibt es hier nicht
                assert st == 400 and "192.0.2.123" in str(d) and srv.settings.tls()["plain_hosts"] == [], d
                assert d and srv.listening == [("127.0.0.1", p1, True, True)]
                # Netz: alle eigenen Adressen darin (hier 127.0.0.1)
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_hosts": ["127.0.0.0/8"]})
                assert st == 200 and d["plain_hosts"] == ["127.0.0.0/8"] and d["listening"] == [f"127.0.0.1:{p1} UDP+TCP"], d
                assert "127.0.0.1" in d["local_addrs"]
                # gleicher Port, von 127.0.0.1 auf alle Adressen und zurück – Rhizas eigene Sockets zählen nicht als
                # „belegt“ (OPNsense 24.11.2026: „0.0.0.0:53 (UDP) ist belegt“, obwohl nur Rhiza auf 53 lauschte)
                q = dns.message.make_query("localhost.", "A")
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_hosts": ["0.0.0.0"]})
                assert st == 200 and d["listening"] == [f"0.0.0.0:{p1} UDP+TCP"], d
                assert (await asyncio.to_thread(dns.query.tcp, q, "127.0.0.1", timeout=2, port=p1)).answer
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_hosts": ["127.0.0.1"]})
                assert st == 200 and d["listening"] == [f"127.0.0.1:{p1} UDP+TCP"], d
                # fremder Lauscher auf genau der Adresse fällt weiter auf
                import socket as so
                busy = so.socket(so.AF_INET, so.SOCK_DGRAM); busy.bind(("0.0.0.0", p2))
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_hosts": ["0.0.0.0"], "plain_udp_port": p2, "plain_tcp_port": p2})
                busy.close()
                assert st == 400 and "belegt" in str(d) and srv.settings.tls()["plain_hosts"] == ["127.0.0.1"], d
                # alle Adressen, eigener Port -> 127.0.0.1 antwortet darüber
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_hosts": "0.0.0.0", "plain_udp_port": p2, "plain_tcp_port": p2})
                assert st == 200 and d["plain_hosts"] == ["0.0.0.0"] and d["listening"] == [f"0.0.0.0:{p2} UDP+TCP"], d
                assert (await asyncio.to_thread(dns.query.udp, q, "127.0.0.1", timeout=2, port=p2)).answer
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"plain_hosts": [], "plain_udp_port": None, "plain_tcp_port": None})
                assert st == 200 and d["listening"] == [f"127.0.0.1:{p1} UDP+TCP"], d
            finally:
                await srv.stop()
    asyncio.run(t())


def test_dot_client_id_zuordnung():
    """SNI -> Client-ID; bekannt = Gruppe + Einstieg; ohne/unbekannt: Heimnetz wie Port 53, von außen je nach Einstellung."""
    from rhiza.dot import client_id, who_for
    assert client_id("handy.dns.x.de", "dns.x.de") == "handy" and client_id("dns.x.de", "dns.x.de") is None
    assert client_id("a.b.dns.x.de", "dns.x.de") is None and client_id(None, "dns.x.de") is None
    t = {"server_name": "dns.x.de", "client_ids": [{"id": "handy", "group": 7, "entry": "after"},
                                                   {"id": "laptop", "group": None, "entry": "before"}],
         "only_known_ids": False, "external_entry": "before"}
    groups = {7: {"id": 7, "name": "Kinder"}}
    w = who_for("handy.dns.x.de", t, groups, inside=False)
    assert w.cid == "handy" and w.group["name"] == "Kinder" and w.has_group and w.public and not w.refuse
    w = who_for("laptop.dns.x.de", t, groups, inside=True)
    assert w.group is None and w.has_group and not w.public            # bekannte ID gilt auch zu Hause
    assert who_for("dns.x.de", t, groups, inside=True) is None           # Heimnetz ohne ID: wie Port 53
    w = who_for("fremd.dns.x.de", t, groups, inside=False)
    assert w.has_group and w.group is None and not w.public and not w.refuse   # von außen: Einstieg „vor 2“
    w = who_for(None, dict(t, only_known_ids=True), groups, inside=False)
    assert w.refuse and "fehlt" in w.refuse
    assert "unbekannt" in who_for("fremd.dns.x.de", dict(t, only_known_ids=True), groups, inside=False).refuse
    # „zu Hause wie Port 53, sonst nach 2“ (25.11.2026): Handy-Profil immer an, zu Hause mit Overrides
    t2 = dict(t, client_ids=[{"id": "handy", "group": 7, "entry": "home", "home": ["192.168.0.0/16"]}])
    assert who_for("handy.dns.x.de", t2, groups, inside=True, peer="192.168.5.133") is None
    assert who_for("handy.dns.x.de", t2, groups, inside=True, peer="::ffff:192.168.5.133") is None
    w = who_for("handy.dns.x.de", t2, groups, inside=True, peer="10.9.0.1")         # über den Tunnel = unterwegs
    assert w.cid == "handy" and w.public and w.group["name"] == "Kinder"
    assert who_for("handy.dns.x.de", t2, groups, inside=False, peer="203.0.113.9").public


def test_dot_server(tmp_path):
    """Echtes DNS-over-TLS: an über die Oberfläche, SNI = Client-ID (im Protokoll), Einstieg vor/nach 2, aus = zu."""
    import sqlite3
    import ssl
    import dns.message
    import dns.query
    from tests.test_processes import free_port

    def ask(port, sni, name="161.5.168.192.in-addr.arpa.", rdtype="PTR"):
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        q = dns.message.make_query(name, rdtype)
        return dns.query.tls(q, "127.0.0.1", port=port, timeout=3, ssl_context=ctx, server_hostname=sni)

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            c, k = make_cert(str(tmp_path))
            p1, pd = free_port(), free_port()
            srv.cfg.listen = [f"127.0.0.1:{p1}"]
            await srv.start()
            try:
                ids = [{"id": "aussen", "entry": "after"}, {"id": "heim", "entry": "before"}]
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"dot": True, "dot_port": pd, "server_name": "dns.test",
                                                              "cert_path": c, "key_path": k, "client_ids": ids})
                assert st == 200 and d["dot_status"]["running"] and d["dot_status"]["listening"] == [f"127.0.0.1:{pd}"], d
                # „vor 2“: eigener Eintrag (PTR tablet.localdomain) gilt
                r = await asyncio.to_thread(ask, pd, "heim.dns.test")
                assert [rd.to_text() for rr in r.answer for rd in rr] == ["tablet.localdomain."]
                # „nach 2“: ohne eigene Einträge -> nicht tablet.localdomain
                r = await asyncio.to_thread(ask, pd, "aussen.dns.test")
                assert "tablet.localdomain." not in [rd.to_text() for rr in r.answer for rd in rr]
                # Umschreibung aus der Oberfläche (Schritt 2) für alle: „vor 2“ bekommt sie, „nach 2“ nicht
                st, _, _ = await cl("POST", "/api/rhiza/rewrites", {"name": "www.example.com", "targets": ["all"],
                                                                     "answer": {"type": "ip", "values": ["192.0.2.77"]}})
                assert st == 201
                heim = await asyncio.to_thread(ask, pd, "heim.dns.test", "www.example.com", "A")
                aussen = await asyncio.to_thread(ask, pd, "aussen.dns.test", "www.example.com", "A")
                assert [rd.to_text() for rr in heim.answer for rd in rr] == ["192.0.2.77"]
                assert "192.0.2.77" not in [rd.to_text() for rr in aussen.answer for rd in rr]
                srv.querylog.flush()
                rows = sqlite3.connect(srv.cfg.query_log).execute("SELECT client FROM queries ORDER BY id").fetchall()
                assert [x[0] for x in rows[-4:]] == ["heim", "aussen", "heim", "aussen"]
                st, g, _ = await cl("GET", "/api/rhiza/tls")
                assert g["server_ready"] is True
                # eigene Adressen nur für DoT (24.11.2026): leer = wie DNS (einfach); fremde Adresse -> 400, bleibt
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"dot_hosts": ["192.0.2.123"]})
                assert st == 400 and "192.0.2.123" in str(d) and srv.settings.tls()["dot_hosts"] == [], d
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"dot_hosts": "0.0.0.0"})
                assert st == 200 and d["dot_hosts"] == ["0.0.0.0"] and d["dot_status"]["listening"] == [f"0.0.0.0:{pd}"], d
                assert d["listening"] == [f"127.0.0.1:{p1} UDP+TCP"]          # DNS (einfach) bleibt
                assert (await asyncio.to_thread(ask, pd, "heim.dns.test")).answer
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"dot_hosts": []})
                assert st == 200 and d["dot_status"]["listening"] == [f"127.0.0.1:{pd}"], d
                # Absender-Filter „Zugriff von“ (24.11.2026): nur Tunnel -> 127.0.0.1 abgewiesen,
                # noch vor TLS; Kurzform 10.9.0/24
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"dot_from": ["10.9.0/24"]})
                assert st == 200 and d["dot_from"] == ["10.9.0.0/24"], d
                with pytest.raises(Exception):
                    await asyncio.to_thread(ask, pd, "heim.dns.test")
                assert srv.dot.refused >= 1
                assert (await cl("PUT", "/api/rhiza/tls", {"dot_from": ["kein netz"]}))[0] == 400
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"dot_from": ["127.0.0.1"]})
                assert st == 200 and d["dot_from"] == ["127.0.0.1"]
                assert (await asyncio.to_thread(ask, pd, "heim.dns.test")).answer
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"dot_from": []})
                # aus -> Port zu
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"dot": False})
                assert st == 200 and not d["dot_status"]["running"]
                with pytest.raises(Exception):
                    await asyncio.to_thread(ask, pd, "heim.dns.test")
            finally:
                await srv.stop()
    asyncio.run(t())


@pytest.mark.parametrize("http2", [False, True])
def test_doh_server(tmp_path, http2):
    """Echtes DNS-over-HTTPS (RFC 8484): GET/POST, HTTP/1.1 und HTTP/2, Client-ID im Pfad oder im SNI."""
    import base64
    import sqlite3
    import dns.message
    import httpx
    from tests.test_processes import free_port

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            c, k = make_cert(str(tmp_path))
            p1, ph = free_port(), free_port()
            srv.cfg.listen = [f"127.0.0.1:{p1}"]
            await srv.start()
            try:
                ids = [{"id": "aussen", "entry": "after"}, {"id": "heim", "entry": "before"}]
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"doh": True, "doh_port": ph, "server_name": "dns.test",
                                                              "cert_path": c, "key_path": k, "client_ids": ids})
                assert st == 200 and d["doh_status"]["running"], d
                q = dns.message.make_query("161.5.168.192.in-addr.arpa.", "PTR")
                q.id = 0
                wire = q.to_wire()
                async with httpx.AsyncClient(http1=not http2, http2=http2, verify=False) as h:
                    base = f"https://127.0.0.1:{ph}"
                    ext = {"sni_hostname": "dns.test"}
                    # POST, Client-ID im Pfad, „vor 2“ -> eigener Eintrag
                    r = await h.post(base + "/dns-query/heim", content=wire, extensions=ext,
                                     headers={"content-type": "application/dns-message"})
                    assert r.status_code == 200 and r.headers["content-type"] == "application/dns-message"
                    assert r.http_version == ("HTTP/2" if http2 else "HTTP/1.1")
                    a = dns.message.from_wire(r.content)
                    assert [rd.to_text() for rr in a.answer for rd in rr] == ["tablet.localdomain."]
                    # GET, Client-ID im SNI, „nach 2“ -> ohne eigene Einträge
                    b64 = base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
                    async with httpx.AsyncClient(http1=not http2, http2=http2, verify=False) as h2c:   # neue Verbindung = neuer SNI
                        r = await h2c.get(base + "/dns-query", params={"dns": b64}, extensions={"sni_hostname": "aussen.dns.test"})
                    a = dns.message.from_wire(r.content)
                    assert r.status_code == 200 and "tablet.localdomain." not in [rd.to_text() for rr in a.answer for rd in rr]
                    assert "max-age=" in r.headers["cache-control"]
                    # Fehler
                    assert (await h.get(base + "/anders", extensions=ext)).status_code == 404
                    assert (await h.post(base + "/dns-query", content=wire, extensions=ext,
                                         headers={"content-type": "text/plain"})).status_code == 415
                    assert (await h.get(base + "/dns-query", params={"dns": "!!"}, extensions=ext)).status_code == 400
                srv.querylog.flush()
                rows = sqlite3.connect(srv.cfg.query_log).execute("SELECT client FROM queries ORDER BY id").fetchall()
                assert [x[0] for x in rows[-2:]] == ["heim", "aussen"]
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"doh": False})
                assert not d["doh_status"]["running"]
            finally:
                await srv.stop()
    asyncio.run(t())


def test_doq_server(tmp_path):
    """Echtes DNS-over-QUIC (RFC 9250): an über die Oberfläche, SNI = Client-ID, Einstieg vor/nach 2, aus = zu."""
    import sqlite3
    import dns.message
    import dns.query
    pytest.importorskip("aioquic")
    from tests.test_processes import free_port

    def ask(port, sni):
        q = dns.message.make_query("161.5.168.192.in-addr.arpa.", "PTR")
        return dns.query.quic(q, "127.0.0.1", port=port, timeout=3, verify=False, server_hostname=sni)

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            c, k = make_cert(str(tmp_path))
            p1 = free_port()
            pq = free_port()
            srv.cfg.listen = [f"127.0.0.1:{p1}"]
            await srv.start()
            try:
                ids = [{"id": "aussen", "entry": "after"}, {"id": "heim", "entry": "before"}]
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"doq": True, "doq_port": pq, "server_name": "dns.test",
                                                              "cert_path": c, "key_path": k, "client_ids": ids})
                assert st == 200 and d["doq_status"]["running"], d
                r = await asyncio.to_thread(ask, pq, "heim.dns.test")
                assert [rd.to_text() for rr in r.answer for rd in rr] == ["tablet.localdomain."]
                r = await asyncio.to_thread(ask, pq, "aussen.dns.test")
                assert "tablet.localdomain." not in [rd.to_text() for rr in r.answer for rd in rr]
                srv.querylog.flush()
                rows = sqlite3.connect(srv.cfg.query_log).execute("SELECT client FROM queries ORDER BY id").fetchall()
                assert [x[0] for x in rows[-2:]] == ["heim", "aussen"]
                # neues Zertifikat (z. B. von der SMB-Freigabe): QUIC-Port zu und gleich wieder auf – ohne „belegt“
                # (OPNsense 17.11.2026: aioquic gab den UDP-Socket erst im nächsten Loop-Durchlauf frei)
                c2, k2 = make_cert(str(tmp_path), tag="2")
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"cert_path": c2, "key_path": k2})
                assert st == 200 and d["doq_status"]["running"] and not d["doq_status"].get("error"), d
                r = await asyncio.to_thread(ask, pq, "heim.dns.test")
                assert [rd.to_text() for rr in r.answer for rd in rr] == ["tablet.localdomain."]
                st, d, _ = await cl("PUT", "/api/rhiza/tls", {"doq": False})
                assert not d["doq_status"]["running"]
                with pytest.raises(Exception):
                    await asyncio.to_thread(ask, pq, "heim.dns.test")
            finally:
                await srv.stop()
    asyncio.run(t())


def test_apple_profil_zum_abholen(tmp_path):
    """Oberfläche (18.11.2026): Profil wird bereitgelegt und über eine echte Adresse geladen (Safari/OPNsense-iframe
    verwerfen den Blob-Download). Die Adresse braucht keine Sitzung – die zufällige Kennung ist die Berechtigung."""
    from tests.test_api import PW, PW_HASH, Client

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db"), api_password_hash=PW_HASH) as (srv, cl):
            st, body, _ = await cl("POST", "/api/auth", {"password": PW})
            cl.sid = body["session"]["sid"]
            c, k = make_cert(str(tmp_path))
            await cl("PUT", "/api/rhiza/tls", {"dot": True, "server_name": "dns.test", "cert_path": c, "key_path": k,
                                              "client_ids": [{"id": "handy"}]})
            st, d, _ = await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls", "link": True})
            assert st == 200 and d["name"] == "rhiza-handy-dot.mobileconfig" and d["url"].startswith("/api/rhiza/tls/apple/file?t=")
            st, d2, _ = await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls", "link": True, "device": "mac"})
            assert st == 200 and d2["name"] == "rhiza-handy-dot-NUR-MAC.mobileconfig"
            await cl("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls", "device": "ios"})   # gemerkte Wahl zurück
            other = Client(cl.port)                                    # ohne Sitzung, wie ein Link im Browser
            try:
                st, raw, h = await other("GET", d["url"])
                assert st == 200 and raw[:1] == b"\x30" and len(raw) == d["size"]
                assert h["content-disposition"] == 'attachment; filename="rhiza-handy-dot.mobileconfig"'
                assert (await other("GET", d["url"]))[0] == 200         # zweiter Klick geht auch
                assert (await other("GET", "/api/rhiza/tls/apple/file?t=falsch"))[0] == 404
                assert (await other("GET", "/api/rhiza/tls/apple/file"))[0] == 404
                assert (await other("POST", "/api/rhiza/tls/apple", {"client_id": "handy", "proto": "tls", "link": True}))[0] == 401
            finally:
                other.close()
    asyncio.run(t())


def test_ports_fuer_plugin(tmp_path):
    """OPNsense: Rhiza legt die Ports von einfachem DNS für das Plugin ab (rhiza_dns_ports -> resolv.conf); anders als
    vorher bzw. als die TOML -> configctl dns reload; gleich -> nichts; ohne OPNsense gar nichts."""
    from types import SimpleNamespace
    from rhiza.server import DnsServer
    core, path = tmp_path / "core", tmp_path / "ports"
    reload = ["/bin/sh", "-c", f"echo x >> {tmp_path / 'calls'}"]
    fake = SimpleNamespace(cfg=SimpleNamespace(listen=["127.0.0.1:53"]), listening=[("127.0.0.1", 53, True, False)])
    pub = lambda: DnsServer.publish_ports(fake, str(path), str(core), reload)     # noqa: E731
    assert pub() is False and not path.exists()                     # keine OPNsense
    core.write_text("")
    assert pub() is True and path.read_text() == "53\n"             # wie TOML: Datei, aber kein reload
    assert not (tmp_path / "calls").exists()
    assert pub() is False                                           # unverändert
    fake.listening = [("127.0.0.1", 5300, True, True), ("192.0.2.1", 5300, True, False)]
    assert pub() is True and path.read_text() == "5300\n"
    assert (tmp_path / "calls").read_text() == "x\n"                # Port geändert -> resolv.conf neu
    fake.listening = [("127.0.0.1", 53, True, True)]
    assert pub() is True and (tmp_path / "calls").read_text() == "x\nx\n"
