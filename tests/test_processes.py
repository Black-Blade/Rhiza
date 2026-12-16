"""Mehrere DNS-Prozesse: geteilter Port, Filter-Zustand für Helfer, Einstellungen über Prozessgrenzen."""

import asyncio
import os
import signal
import socket
import subprocess
import sys
import time

import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype as T

from rhiza.filter import FilterFollower, FilterSet
from rhiza.resolver import Resolver
from rhiza.server import DnsServer, shared_socket
from rhiza.settings import Settings
from tests.lab import lab_config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_port_teilen():
    p = free_port()
    a = shared_socket("127.0.0.1", p, socket.SOCK_DGRAM)
    b = shared_socket("127.0.0.1", p, socket.SOCK_DGRAM)          # zweiter Prozess bindet denselben Port
    t1 = shared_socket("127.0.0.1", p, socket.SOCK_STREAM)
    t2 = shared_socket("127.0.0.1", p, socket.SOCK_STREAM)
    for s in (a, b, t1, t2):
        s.close()


def test_filter_zustand_fuer_helfer(tmp_path):
    db = str(tmp_path / "f.db")
    liste = tmp_path / "l.txt"
    liste.write_text("||a.example^\n/^track[0-9]+\\./\n@@||ok.a.example^\n")
    fs = FilterSet(["||konfig.example^"], [str(liste)], db, share_state=True)
    assert os.path.exists(db + ".state")
    fol = FilterFollower(db, wait=1)
    n = lambda s: dns.name.from_text(s)
    assert fol.engine().check(n("x.a.example."), T.A, None).action == "block"
    assert fol.engine().check(n("ok.a.example."), T.A, None).action == "allow"
    assert fol.engine().check(n("track9.x."), T.A, None).action == "block"
    assert fol.engine().rule_count == fs.engine().rule_count
    # Hauptprozess baut neu -> Helfer folgt (im Hintergrund)
    fs.update(["||neu.example^"], [str(liste)])
    fs.thread.join(30)
    fol._checked = 0
    fol.engine()
    if fol.thread is not None:
        fol.thread.join(10)
    assert fol.engine().check(n("neu.example."), T.A, None).action == "block"
    assert fol.engine().check(n("konfig.example."), T.A, None) is None
    assert FilterFollower(str(tmp_path / "gibtsnicht.db"), wait=0).engine().rule_count == 0   # ohne Zustand: leer


def test_einstellungen_und_schalter_ueber_prozesse(tmp_path):
    """Zwei Server teilen settings_db – der Helfer übernimmt Änderungen des anderen nach dem Takt."""
    async def t():
        kw = dict(settings_db=str(tmp_path / "s.db"), filter_db=str(tmp_path / "f.db"), dns_processes=2,
                  filter_rules=["||blocked.test^"])
        cfg = lab_config(**kw)
        leader = DnsServer(Resolver(cfg), cfg)
        follower = DnsServer(Resolver(cfg), cfg, follower=True)
        assert follower.filters.engine().check(dns.name.from_text("blocked.test."), T.A, None) is not None
        leader.set_blocking(False, 60)
        st = Settings(str(tmp_path / "s.db"))                      # dritte Verbindung = „Oberfläche“
        st.set_geo(blocked={"RU": {"since": 1}})
        st.add_group("Kinder", ["192.168.27.0/24"])
        task = asyncio.get_running_loop().create_task(follower._follow_settings(every=0.05))
        await asyncio.sleep(0.3)
        task.cancel()
        on, left = follower.blocking()
        assert on is False and 50 < left <= 60
        assert follower.geo_blocked == {"RU"}
        assert follower.groups.lookup("192.168.27.14")[0]["name"] == "Kinder"
    asyncio.run(t())


def test_echter_start_mit_zwei_prozessen(tmp_path):
    """serve mit dns_processes = 2: Hauptprozess + Helfer antworten auf demselben Port, Helfer endet mit."""
    port = free_port()
    cfg = tmp_path / "r.toml"
    cfg.write_text(f"""
listen = ["127.0.0.1:{port}"]
allow = ["127.0.0.0/8"]
dns_processes = 2
filter_rules = ["||gesperrt.example^"]
filter_db = "{tmp_path}/f.db"
settings_db = "{tmp_path}/s.db"
query_log = "{tmp_path}/q.db"
catalog_url = ""
services_url = ""
selftest_on_start = false
selftest_interval = 0
timeout = 0.3
[[local]]
name = "nas.lab.test"
type = "A"
value = "192.168.5.9"
""")
    log = open(tmp_path / "log.txt", "w")
    env = dict(os.environ, PYTHONPATH=ROOT)
    p = subprocess.Popen([sys.executable, "-m", "rhiza", "-c", str(cfg), "serve"], cwd=ROOT, env=env,
                         stdout=log, stderr=subprocess.STDOUT)
    try:
        t_end = time.time() + 30
        while time.time() < t_end and "Filter vom Hauptprozess übernommen" not in (tmp_path / "log.txt").read_text():
            time.sleep(0.2)
        text = (tmp_path / "log.txt").read_text()
        assert "DNS-Helfer 1 gestartet" in text and "[w1]" in text, text[-2000:]
        time.sleep(0.5)
        for _ in range(60):
            r = dns.query.udp(dns.message.make_query("nas.lab.test", "A"), "127.0.0.1", port=port, timeout=3)
            assert [x.to_text() for rr in r.answer for x in rr] == ["192.168.5.9"]
            r = dns.query.udp(dns.message.make_query("x.gesperrt.example", "A"), "127.0.0.1", port=port, timeout=3)
            assert [x.to_text() for rr in r.answer for x in rr] == ["0.0.0.0"]
        r = dns.query.tcp(dns.message.make_query("nas.lab.test", "A"), "127.0.0.1", port=port, timeout=3)
        assert r.answer
        for _ in range(30):                          # lokale Zone .invalid läuft über den Resolver -> beim Hauptprozess
            r = dns.query.udp(dns.message.make_query("x.invalid", "A"), "127.0.0.1", port=port, timeout=3)
            assert r.rcode() == dns.rcode.NXDOMAIN
        assert "Gemeinsamer Cache: verbunden" in (tmp_path / "log.txt").read_text()
    finally:
        p.send_signal(signal.SIGTERM)
        p.wait(20)
        log.close()
    out = subprocess.run(["pgrep", "-f", f"{cfg} dns-worker"], capture_output=True, text=True).stdout.strip()
    assert out == "", "Helfer läuft nach dem Beenden noch"


class _FakeProc:
    def __init__(self, pid):
        self.pid, self.alive = pid, True

    def poll(self):
        return None if self.alive else 0

    def terminate(self):
        self.alive = False

    def wait(self, t=None):
        return 0

    def kill(self):
        self.alive = False


def test_helfer_hoch_und_runter():
    from rhiza.__main__ import Helpers
    h = Helpers(lab_config(), None)
    started = []

    def spawn(i):
        started.append(i)
        h.procs[i] = _FakeProc(1000 + i)
    h._spawn = spawn
    h.start(3)
    assert h.total == 3 and started == [1, 2]
    h.resize(4)
    assert h.total == 4 and started == [1, 2, 3]
    gone = h.procs[3]
    h.resize(2)
    assert h.total == 2 and not gone.alive and sorted(h.procs) == [1]
    h.resize(1)
    assert h.total == 1 and h.status() == []


def test_einstellungen_system_api(tmp_path):
    from rhiza.__main__ import Helpers
    from tests.test_api import api_setup

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            h = Helpers(srv.cfg, None)
            h._spawn = lambda i: h.procs.__setitem__(i, _FakeProc(2000 + i))
            srv.helpers = h
            st, d, _ = await c("GET", "/api/rhiza/system")
            assert st == 200 and d["cpus"] == os.cpu_count() and d["dns_processes"] == 1 and d["chosen"] is None
            assert d["recommended"] == max(1, os.cpu_count() - 1) and d["processes"][0]["role"] == "Hauptprozess"
            for bad in [0, os.cpu_count() + 1, "3", True]:
                assert (await c("PUT", "/api/rhiza/system", {"dns_processes": bad}))[0] == 400, bad
            n = min(2, os.cpu_count())
            st, d, _ = await c("PUT", "/api/rhiza/system", {"dns_processes": n})
            assert st == 200 and d["applied"] is True and h.total == n
            st, d, _ = await c("GET", "/api/rhiza/system")
            assert d["dns_processes"] == n and d["chosen"] == n and len(d["processes"]) == n
    asyncio.run(t())


def test_gemeinsamer_cache_fuer_alle_prozesse():
    """05.11.2026: ein Cache für alle DNS-Prozesse – Helfer holen die Antwort beim Hauptprozess,
    filtern aber selbst. Ist der Hauptprozess weg, lösen sie selbst auf."""
    import tempfile
    from rhiza.shared import RemoteResolver, ResolveService
    from tests.lab import lab

    def ips(r):
        return sorted(x.to_text() for rr in r.answer for x in rr if rr.rdtype == T.A)

    async def ask(srv, name):
        q = dns.message.make_query(name, "A")
        return dns.message.from_wire(await srv.handle(q.to_wire(), "192.168.5.161", udp=True))

    async def t():
        async with lab():
            d = tempfile.mkdtemp(dir="/tmp")
            cfg = lab_config(filter_rules=["||gesperrt.example^"])
            main_res = Resolver(cfg)
            main = DnsServer(main_res, cfg)
            svc = ResolveService(main_res, os.path.join(d, "r.sock"))
            await svc.start()
            inner = Resolver(cfg)
            helper = DnsServer(RemoteResolver(inner, svc.path, 5), cfg, follower=True)
            r = await ask(helper, "www.example.de.")
            assert ips(r) == ["192.0.2.80"]
            assert len(main_res.cache) > 0 and len(inner.cache) == 0                 # nur ein Cache: der des Hauptprozesses
            assert ips(await ask(helper, "x.gesperrt.example.")) == ["0.0.0.0"]       # Filter im Helfer
            assert svc.served == 1                                                     # gesperrt: Hauptprozess nie gefragt
            n = main_res.stats["upstream"]
            assert ips(await ask(main, "www.example.de.")) == ["192.0.2.80"]           # Hauptprozess: aus demselben Cache
            assert main_res.stats["upstream"] == n
            await svc.stop()
            helper.resolver._w.close()
            await asyncio.sleep(0.05)
            assert ips(await ask(helper, "www.example.de.")) == ["192.0.2.80"]        # Rückfall: selbst auflösen
            assert helper.resolver.fallback >= 1
            os.rmdir(d)
    asyncio.run(t())


def test_cache_art_umschaltbar(tmp_path, monkeypatch):
    """Einstellungen: gemeinsamer Cache (Standard) oder je Prozess – Helfer bekommen den Socket nur bei „gemeinsam“."""
    import asyncio as aio
    from rhiza.__main__ import Helpers
    from rhiza.shared import ENV
    from tests.test_api import api_setup
    envs = []

    class P:
        def __init__(self, cmd, cwd, env):
            envs.append(env)
            self.pid = 4242

        def poll(self):
            return None

        def terminate(self):
            pass

        def wait(self, t=None):
            return 0
    monkeypatch.setattr("rhiza.__main__.subprocess.Popen", P)
    h = Helpers(lab_config(), None)
    h.resolve_sock = "/tmp/x.sock"
    h.start(2)
    assert envs[-1].get(ENV) == "/tmp/x.sock"
    h.shared = False
    h.restart_all()
    assert ENV not in envs[-1] and h.total == 2
    monkeypatch.undo()                                   # API-Teil braucht das echte subprocess (ps für Speicher)

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, c):
            st, d, _ = await c("GET", "/api/rhiza/system")
            assert d["shared_cache"] is True and set(d["measured"]) == {"shared", "separate"}
            st, d, _ = await c("PUT", "/api/rhiza/system", {"shared_cache": False})
            assert st == 200 and srv.settings.shared_cache() is False
            assert (await c("PUT", "/api/rhiza/system", {"shared_cache": "ja"}))[0] == 400
    aio.run(t())


def test_gemeinsamer_cache_langsame_anfrage_trennt_nicht():
    """OPNsense 18.11.2026: EINE Auflösung länger als das Zeitlimit ließ den Helfer die Verbindung trennen – alle
    anderen offenen Fragen fielen mit, 5 s ohne gemeinsamen Cache. Jetzt: nur diese eine löst selbst auf."""
    import tempfile
    from rhiza.resolver import Answer
    from rhiza.shared import RemoteResolver, ResolveService

    class Main:                                         # Hauptprozess: "langsam." hängt, Rest sofort
        async def resolve(self, qname, rdtype, trace=None):
            if qname.to_text() == "langsam.":
                await asyncio.sleep(1.0)
            return Answer(0, origin="cache")

    class Inner:                                        # eigener Resolver des Helfers (Rückfall)
        def __init__(self):
            self.asked = []

        async def resolve(self, qname, rdtype, trace=None):
            self.asked.append(qname.to_text())
            return Answer(0, origin="upstream")

    async def t():
        d = tempfile.mkdtemp(dir="/tmp")
        svc = ResolveService(Main(), os.path.join(d, "r.sock"))
        await svc.start()
        inner = Inner()
        rr = RemoteResolver(inner, svc.path, 0.2)
        name = dns.name.from_text
        slow = asyncio.ensure_future(rr.resolve(name("langsam."), T.A))
        await asyncio.sleep(0.05)
        fast = await asyncio.gather(*(rr.resolve(name(f"n{i}.example."), T.A) for i in range(5)))
        assert [a.origin for a in fast] == ["cache"] * 5, inner.asked   # kamen vom Hauptprozess
        assert (await slow).origin == "upstream"                   # nur die langsame selbst aufgelöst
        assert inner.asked == ["langsam."]
        assert rr._w is not None and time.monotonic() >= rr._down_until   # Verbindung steht, nicht „weg“
        assert (await rr.resolve(name("danach.example."), T.A)).origin == "cache"
        # drei in Folge -> doch „weg“ (Hauptprozess hängt wirklich)
        for _ in range(3):
            await rr.resolve(name("langsam."), T.A)
        assert rr._down_until > time.monotonic()
        await svc.stop()
        os.rmdir(d)
    asyncio.run(t())


def test_port_frei_trotz_alter_verbindungen():
    """Neustart: Verbindungen des alten Prozesses (TIME_WAIT/FIN_WAIT, z. B. DoT vom Handy) blockieren den Port nicht –
    vorher kam DoT erst 1–2 min nach dem Neustart wieder. Ein anderer Lauscher fällt weiter auf."""
    import socket
    from rhiza.server import port_free, shared_socket
    p = free_port()
    lst = shared_socket("127.0.0.1", p, socket.SOCK_STREAM)
    lst.setblocking(True)
    cli = socket.create_connection(("127.0.0.1", p))
    conn, _ = lst.accept()
    lst.close()                                    # alter Lauscher weg, Verbindung lebt noch
    try:
        conn.close()                               # aktiv geschlossen -> Abbau läuft
        assert port_free("127.0.0.1", p, False, True) is None
        other = socket.socket()                    # fremder Dienst (eigener Lauscher, ohne Teilen)
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind(("127.0.0.1", p))
        other.listen(1)
        try:
            assert "belegt" in port_free("127.0.0.1", p, False, True)
        finally:
            other.close()
    finally:
        cli.close()
