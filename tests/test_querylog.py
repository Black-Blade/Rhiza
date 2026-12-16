"""Abfrageprotokoll (SQLite) und Herkunft jeder Antwort."""

import asyncio

import dns.message
import dns.name
import dns.rcode
import dns.rdatatype as T
import dns.rrset

from rhiza.querylog import QueryLog, format_rows
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from tests.lab import lab, lab_config

N = dns.name.from_text
C = "192.168.5.161"


def go(coro):
    return asyncio.run(coro)


def test_herkunft_jeder_antwort():
    async def t():
        async with lab():
            cfg = lab_config(filter_rules=["||blocked.test^", "||kurz.test^$dnsrewrite=1.2.3.4"],
                             local=[{"name": "nas.test", "type": "A", "value": "192.168.5.143"}])
            srv = DnsServer(Resolver(cfg), cfg)
            o = {}
            for name in ["www.example.de.", "www.example.de.", "localhost.", "use-application-dns.net.",
                         "blocked.test.", "kurz.test.", "nas.test.", "www.broken.de."]:
                o.setdefault(name, []).append((await srv.answer_for(N(name), T.A, C)).origin)
            assert o["www.example.de."] == ["upstream", "cache"]
            assert o["localhost."] == ["local"] and o["use-application-dns.net."] == ["special"]
            assert o["blocked.test."] == ["blocked"] and o["kurz.test."] == ["rewritten"]
            assert o["nas.test."] == ["local"] and o["www.broken.de."] == ["servfail"]
    go(t())


def rr(text):
    name, typ, val = text.split()
    return dns.rrset.from_text(name, 60, "IN", typ, val)


def test_protokoll_speichern_suchen_auswerten(tmp_path):
    clock = [1_000_000.0]
    q = QueryLog(str(tmp_path / "q.db"), days=30, clock=lambda: clock[0])
    q.add(C, N("www.Example.de."), T.A, "upstream", 0, [rr("www.example.de. A 192.0.2.80")], 41.5, "")
    clock[0] += 1
    q.add(C, N("www.example.de."), T.A, "cache", 0, [rr("www.example.de. A 192.0.2.80")], 0.2, "")
    q.add("192.168.27.9", N("ads.test."), T.A, "blocked", 0, [rr("ads.test. A 0.0.0.0")], 0.1,
          "Filter: ||ads.test^")
    q.add("192.168.27.9", N("www.youtube.com."), T.AAAA, "service", 0, [], 0.1, "Dienst YouTube: ||youtube.com^")
    assert q.flush() == 4 and q.flush() == 0
    rows = q.query(limit=10)
    assert [r["name"] for r in rows] == ["www.youtube.com", "ads.test", "www.example.de", "www.example.de"]
    assert rows[0]["type"] == "AAAA" and rows[0]["status"] == "service" and rows[0]["rcode"] == "NOERROR"
    assert rows[3]["answer"] == "A 192.0.2.80" and rows[3]["ms"] == 41.5
    assert [r["name"] for r in q.query(client="192.168.27.9")] == ["www.youtube.com", "ads.test"]
    assert [r["name"] for r in q.query(name="youtube")] == ["www.youtube.com"]
    assert [r["name"] for r in q.query(status=["blocked", "service"])] == ["www.youtube.com", "ads.test"]
    assert len(q.query(limit=2)) == 2 and q.query(before_id=rows[1]["id"])[0]["id"] < rows[1]["id"]
    s = q.summary()
    assert s["total"] == 4 and s["blocked"] == 2 and s["by_status"]["cache"] == 1
    assert s["top_domains"][0] == ("www.example.de", 2)
    assert ("ads.test", 1) in s["top_blocked"] and s["top_clients"][0] in ((C, 2), ("192.168.27.9", 2))
    assert s["cache_ratio"] == 0.5                                     # 1 Cache von 2 aufgelösten
    clock[0] += 31 * 86400
    assert q.prune() == 4 and q.query() == []
    out = format_rows(rows)
    assert "www.youtube.com" in out and "Dienst YouTube" in out


def test_listener_protokolliert(tmp_path):
    async def t():
        async with lab():
            cfg = lab_config(query_log=str(tmp_path / "q.db"), filter_rules=["||blocked.test^"])
            srv = DnsServer(Resolver(cfg), cfg)
            for name, client in [("WWW.Example.DE.", C), ("blocked.test.", "192.168.27.9")]:
                q = dns.message.make_query(name, "A", use_edns=0)
                await srv.handle(q.to_wire(), client, udp=True)
            srv.querylog.flush()
            rows = srv.querylog.query()
            assert [(r["name"], r["client"], r["status"]) for r in rows] == [
                ("blocked.test", "192.168.27.9", "blocked"), ("www.example.de", C, "upstream")]
            assert rows[0]["reason"] == "Filter (Konfiguration): ||blocked.test^" and rows[1]["ms"] > 0
    go(t())


def test_protokoll_aus_ist_aus():
    async def t():
        async with lab():
            cfg = lab_config()
            assert DnsServer(Resolver(cfg), cfg).querylog is None
    go(t())


def test_schreiben_im_hintergrund_thread_lesen_parallel(tmp_path):
    """Der Dienst schreibt über eine eigene Verbindung in einem Arbeits-Thread (WAL)."""
    import threading
    from rhiza.querylog import QueryLog
    ql = QueryLog(str(tmp_path / "q.db"))
    assert ql.wdb is not ql.db
    for i in range(500):
        ql.add("192.168.5.9", f"n{i}.example.", 1, "upstream", 0, [], 1.0)
    buf = ql.take()
    assert ql.take() == []
    t = threading.Thread(target=ql.write, args=(buf,))
    t.start()
    while t.is_alive():
        ql.search(limit=5)                                  # Lesen stört das Schreiben nicht
    t.join()
    assert ql.search(limit=1)[2] == 500
    ql.close()


def test_waechter_meldet_haengende_loop(caplog):
    import asyncio
    import time
    from rhiza.server import DnsServer

    async def t():
        task = asyncio.get_running_loop().create_task(DnsServer._lag_watch(None, every=0.01, limit=0.05))
        await asyncio.sleep(0.03)
        time.sleep(0.15)                                    # DNS-Thread blockiert
        await asyncio.sleep(0.05)
        task.cancel()
    asyncio.run(t())
    assert "DNS-Thread hing" in caplog.text


def test_clients_gesamt_ohne_durchlauf(tmp_path):
    """„Clients gesamt“ kommt aus der mitgepflegten Tabelle – immer gleich count(DISTINCT client)."""
    import sqlite3
    from rhiza.querylog import QueryLog
    now = [1_800_000_000.0]
    path = str(tmp_path / "q.db")
    ql = QueryLog(path, days=30, clock=lambda: now[0])
    distinct = lambda: ql.db.execute("SELECT count(DISTINCT client) FROM queries").fetchone()[0]
    for day, client in [(40, "10.0.0.1"), (35, "10.0.0.2"), (35, "10.0.0.1"), (5, "10.0.0.1"), (1, "10.0.0.3")]:
        now[0] = 1_800_000_000.0 - day * 86400
        ql.add(client, "a.example.", 1, "upstream", 0, [], 1.0)
        ql.flush()
    now[0] = 1_800_000_000.0
    assert ql.clients_total() == distinct() == 3
    ql.prune()                                              # 10.0.0.2 nur vor 35 Tagen -> weg
    assert ql.clients_total() == distinct() == 2
    ql.close()
    db = sqlite3.connect(path)                              # alte Datei ohne Tabelle nachstellen
    db.executescript("DELETE FROM clients; PRAGMA user_version = 0;")
    db.close()
    ql = QueryLog(path, clock=lambda: now[0])
    assert ql.clients_total() == 2 and dict(ql.db.execute("SELECT * FROM clients")) == {
        "10.0.0.1": 1_800_000_000.0 - 5 * 86400, "10.0.0.3": 1_800_000_000.0 - 86400}
    ql.close()


def test_rein_raus_je_domain(tmp_path):
    """stat_name.out: wie oft eine Domain ins Internet musste (Übersicht „rein : raus“) – neu und nachgetragen."""
    import sqlite3
    db = str(tmp_path / "q.db")
    q = QueryLog(db)
    for st in ("upstream", "cache", "cache", "forward", "local"):
        q.add("192.168.5.9", "a.example", 1, st, 0, [], 1.0)
    q.add("192.168.5.9", "ads.example", 1, "blocked", 0, [], 1.0)
    q.write(q.take())
    assert q.top("name", None, 5, False, True) == [("a.example", 5, 2)]
    assert q.top("name", None, 5, True, True) == [("ads.example", 1, 0)]
    assert q.top("name", None, 5, False) == [("a.example", 5)]
    q.add("192.168.5.9", "b.example", 1, "upstream", 0, [], 1.0)
    q.add("192.168.5.9", "b.example", 1, "upstream", 0, [], 1.0)
    q.add("192.168.5.9", "b.example", 1, "upstream", 0, [], 1.0)
    q.write(q.take())
    assert [r[0] for r in q.top("name", None, 5, False, True)] == ["a.example", "b.example"]
    assert q.top("name", None, 5, False, True, True) == [("b.example", 3, 3), ("a.example", 5, 2)]
    # alte Datei (user_version 2, stat_name ohne out) -> Spalte kommt dazu, aus dem Protokoll gefüllt
    c = sqlite3.connect(db)
    c.executescript("DROP TABLE stat_name; CREATE TABLE stat_name (hour INTEGER NOT NULL, name TEXT NOT NULL, "
                    "blocked INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (hour, name, blocked)) WITHOUT ROWID;")
    c.execute("INSERT INTO stat_name SELECT CAST(ts / 3600 AS INTEGER), name, status = 6, count(*) FROM queries "
              "GROUP BY 1, 2, 3")
    c.execute("PRAGMA user_version = 2")
    c.commit()
    c.close()
    q2 = QueryLog(db)
    assert q2.top("name", None, 5, False, True) == [("a.example", 5, 2), ("b.example", 3, 3)]
    assert q2.db.execute("PRAGMA user_version").fetchone()[0] == 4


def test_sperrgrund_nennt_liste():
    """Query-Log: welche Filterliste gesperrt hat – mit dem Namen aus der Oberfläche statt der Adresse."""
    import types
    from rhiza.filter import Match, Rule
    fake = types.SimpleNamespace(_list_names={"https://example.org/l.txt": "Meine Liste"})
    fake.list_name = lambda s: DnsServer.list_name(fake, s)
    who = lambda m, *a: DnsServer._who(fake, m, *a)
    assert who(Match("block", Rule("||a.test^", "https://example.org/l.txt"))) == "Filter (Meine Liste)"
    assert who(Match("block", Rule("||a.test^", "https://example.org/x.txt"))) == "Filter (https://example.org/x.txt)"
    assert who(Match("rewrite", Rule("||a.test^", "Konfiguration")), "Umschreibung") == "Umschreibung (Konfiguration)"
    assert who(Match("block", Rule("||a.test^", "Dienst YouTube"), label="Dienst YouTube")) == "Dienst YouTube"


def test_dateien_nur_fuer_eigentuemer(tmp_path):
    """Protokoll (+ -wal/-shm), Cache-Sicherung: 0600 – auch eine vorhandene Datei mit 0644 wird angepasst."""
    import os
    import stat
    from rhiza.cache import Cache
    p = tmp_path / "q.db"
    p.write_bytes(b"")
    os.chmod(p, 0o644)
    ql = QueryLog(str(p))
    ql.db.execute("SELECT 1").fetchall()
    for f in tmp_path.glob("q.db*"):
        assert stat.S_IMODE(f.stat().st_mode) == 0o600, f
    c = Cache()
    c.save(str(tmp_path / "cache.json.gz"))
    assert stat.S_IMODE((tmp_path / "cache.json.gz").stat().st_mode) == 0o600


def test_trefferzahlen_gemerkt_und_trotzdem_richtig(tmp_path):
    """Query-Log zählt nur neue Zeilen nach – das Ergebnis muss immer gleich einer vollen Zählung sein."""
    import random
    import sqlite3
    now = [1_000_000.0]
    q = QueryLog(str(tmp_path / "q.db"), days=1, clock=lambda: now[0])
    other = QueryLog(str(tmp_path / "q.db"), days=1, clock=lambda: now[0])        # wie ein zweiter DNS-Prozess
    raw = sqlite3.connect(str(tmp_path / "q.db"))
    rnd = random.Random(1)

    def full(w="1", *a):
        return raw.execute(f"SELECT count(*) FROM queries WHERE {w}", a).fetchone()[0]

    def check():
        _, f, t = q.search(limit=5)
        assert f == t == full()
        assert q.search(limit=5, statuses=["blocked"])[1:] == (full("reason = 'x'"), full())
        assert q.search(limit=5, client=C, domain="*b*")[1] == full("client = ? AND name LIKE '%b%'", C)
        cur = raw.execute("SELECT max(id) - 7 FROM queries").fetchone()[0]
        if cur:
            assert q.search(limit=5, cursor=cur)[1] == full("id <= ?", cur)
            assert q.search(limit=5, statuses=["blocked"], cursor=cur)[1] == full("id <= ? AND reason = 'x'", cur)

    check()                                                                        # leeres Protokoll
    gone = 0
    for step in range(40):
        for _ in range(rnd.randrange(0, 30)):
            st = rnd.choice(["blocked", "cache", "upstream"])
            rnd.choice([q, other]).add(rnd.choice([C, "192.0.2.9"]), rnd.choice("abc") + ".example", 1, st, 0, "", 1.0,
                                       "x" if st == "blocked" else "")
        q.flush()
        other.flush()
        now[0] += 3600 * rnd.random() * 8
        if step % 9 == 8:
            gone += q.prune()
            q.warm()
        if step == 25:
            q.clear("log")
        check()
    assert gone > 0 and len(q._counts) <= 32
    for i in range(50):
        q.search(limit=1, domain=f"n{i}.example")
    assert len(q._counts) == 32
    q.close()
    other.close()


def test_trefferzahl_liest_nur_neue_zeilen(tmp_path):
    q = QueryLog(str(tmp_path / "q.db"))
    for i in range(20):
        q.add(C, f"h{i}.example", 1, "cache", 0, "", 1.0)
    q.flush()
    q.search(limit=1, statuses=["cache"])
    seen = []
    q._r().set_trace_callback(seen.append)
    q.add(C, "neu.example", 1, "cache", 0, "", 1.0)
    q.flush()
    assert q.search(limit=1, statuses=["cache"])[1:] == (21, 21)
    counts = [s for s in seen if "count(*)" in s]
    assert len(counts) == 2 and all("id > 20" in s for s in counts), counts
    q.close()
