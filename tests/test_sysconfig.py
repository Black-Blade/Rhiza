"""Einstellungen aus der Oberfläche statt TOML (sysconfig): prüfen, speichern, sofort wirksam, beim Start geladen."""

import asyncio

import dns.rcode
import pytest

from rhiza import sysconfig
from rhiza.config import Config
from tests.test_api import api_setup, dns_ask


def test_pruefen():
    assert sysconfig.check("allow", "192.168.0.0/16, 10.1.2.3") == ["192.168.0.0/16", "10.1.2.3/32"]
    assert sysconfig.check("timeout", 1) == 1.0 and sysconfig.check("private_domains", "Fritz.Box.") == ["fritz.box"]
    for k, v in [("allow", "x"), ("allow", ""), ("timeout", 99), ("retries", 1.5), ("blocking_mode", "egal"),
                 ("blocking_ipv4", "::1"), ("prefetch", "ja"), ("api_password_hash", "x"), ("listen", ["0.0.0.0:53"])]:
        with pytest.raises(ValueError):
            sysconfig.check(k, v)


def test_beim_start_geladen(tmp_path):
    from rhiza.settings import Settings
    db = str(tmp_path / "s.db")
    Settings(db).set_config_overrides({"query_log_days": 7, "timeout": "kaputt", "blocking_mode": "nxdomain"})
    cfg = Config(settings_db=db)
    sysconfig.load(cfg)
    assert cfg.query_log_days == 7 and cfg.blocking_mode == "nxdomain" and cfg.timeout == 2.0   # Ungültiges übersprungen


def test_api_sofort_wirksam(tmp_path):
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            st, d, _ = await cl("GET", "/api/rhiza/config")
            assert st == 200 and d["values"]["blocking_mode"] == "default" and d["from_ui"] == []
            r = await dns_ask(srv, "blocked.test")
            assert r.answer[0][0].to_text() == "0.0.0.0"
            st, d, _ = await cl("PUT", "/api/rhiza/config", {"blocking_mode": "nxdomain", "query_log_days": 3})
            assert st == 200 and set(d["changed"]) == {"blocking_mode", "query_log_days"}
            assert (await dns_ask(srv, "blocked.test")).rcode() == dns.rcode.NXDOMAIN and srv.querylog.days == 3
            st, d, _ = await cl("PUT", "/api/rhiza/config", {"blocking_mode": "custom_ip", "blocking_ipv4": "192.168.5.14"})
            assert (await dns_ask(srv, "blocked.test")).answer[0][0].to_text() == "192.168.5.14"
            # Fehler -> nichts gespeichert
            assert (await cl("PUT", "/api/rhiza/config", {"query_log_days": 5, "timeout": 99}))[0] == 400
            assert srv.cfg.query_log_days == 3
            # nicht selbst aussperren
            st, d, _ = await cl("PUT", "/api/rhiza/config", {"allow": ["10.0.0.0/8"]})
            assert st == 400 and "ausgesperrt" in str(d)
            st, d, _ = await cl("GET", "/api/rhiza/config")
            assert set(d["from_ui"]) == {"blocking_mode", "blocking_ipv4", "query_log_days"}
            # Passwort setzen -> ab jetzt Anmeldung nötig
            assert (await cl("POST", "/api/rhiza/password", {"new": "kurz"}))[0] == 400
            assert (await cl("POST", "/api/rhiza/password", {"new": "geheim123"}))[0] == 200
            assert srv.cfg.api_password_hash.startswith("pbkdf2_sha256$")
            assert (await cl("GET", "/api/rhiza/config"))[0] == 401
            st, d, _ = await cl("POST", "/api/auth", {"password": "geheim123"})
            assert st == 200 and d["session"]["valid"]
    asyncio.run(t())


def test_oberflaeche_adressen_pruefen():
    assert sysconfig.check("api_listen", "192.0.2.1:8053, [::1]:8053 192.0.2.1:8053") == ["192.0.2.1:8053", "[::1]:8053"]
    assert sysconfig.check("api_listen", []) == []
    for v in ["x:8053", "192.0.2.1", "192.0.2.1:0", "192.0.2.1:70000", "192.0.2.0/24:8053"]:
        with pytest.raises(ValueError):
            sysconfig.check("api_listen", v)


def test_oberflaeche_adressen_ohne_neustart(tmp_path):
    """Einstellungen → Zugriff → „Oberfläche lauscht auf“: sofort binden, eigene Verbindung bleibt, Fehler = nichts ändert sich."""
    import socket
    from rhiza.api import Api, allowed_checker
    from rhiza.resolver import Resolver
    from rhiza.server import DnsServer
    from rhiza.web import HttpServer
    from tests.lab import lab, lab_config
    from tests.test_api import PW, PW_HASH, Client

    def free():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    async def reachable(port):
        try:
            _, w = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            return False
        w.close()
        return True

    async def t():
        async with lab():
            cfg = lab_config(settings_db=str(tmp_path / "s.db"))
            srv = DnsServer(Resolver(cfg), cfg)
            srv.http = http = HttpServer(Api(srv, cfg).handle, allowed_checker(cfg.allow))
            p1, p2 = free(), free()
            await http.start([f"127.0.0.1:{p1}", "192.0.2.77:8053"])      # Adresse gibt es nicht: Start läuft weiter
            assert http.ports == [p1]
            cl = Client(p1)
            try:
                a, b = f"127.0.0.1:{p1}", f"127.0.0.1:{p2}"
                st, d, _ = await cl("PUT", "/api/rhiza/config", {"api_listen": [a, b]})
                assert st == 400 and "Passwort" in str(d)                    # ohne Passwort nicht ins Netz
                cfg.api_password_hash = PW_HASH
                st, d, _ = await cl("POST", "/api/auth", {"password": PW})
                cl.sid = d["session"]["sid"]
                st, d, _ = await cl("GET", "/api/rhiza/config")
                assert d["via"] == a
                st, d, _ = await cl("PUT", "/api/rhiza/config", {"api_listen": [b]})
                assert st == 400 and "dabei bleiben" in str(d)               # nicht selbst aussperren
                st, d, _ = await cl("PUT", "/api/rhiza/config", {"api_listen": [a, "192.0.2.77:8053"]})
                assert st == 400 and "nicht nutzbar" in str(d) and http.ports == [p1]
                st, d, _ = await cl("PUT", "/api/rhiza/config", {"api_listen": [a, b]})
                assert st == 200 and d["values"]["api_listen"] == [a, b] and await reachable(p2)
                assert srv.settings.config_overrides()["api_listen"] == [a, b]
                st, d, _ = await cl("PUT", "/api/rhiza/config", {"api_listen": [a]})
                assert st == 200
                await asyncio.sleep(1.3)
                assert not await reachable(p2) and await reachable(p1)
                assert (await cl("GET", "/api/rhiza/config"))[0] == 200     # eigene Verbindung lief weiter
            finally:
                cl.close()
                await http.stop()
    asyncio.run(t())
