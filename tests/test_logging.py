"""Protokoll und Statistik getrennt (wie AdGuard): an/aus, Aufbewahrung, ignorierte Domains, anonymisieren, leeren."""

import asyncio
import time

import dns.rrset
import pytest

from rhiza.querylog import IgnoreList, QueryLog, anonymize, check_ignore, step_edges
from tests.test_api import api_setup


def A(ip):
    return [dns.rrset.from_text("x.", 60, "IN", "A", ip)]


def test_hilfen():
    assert anonymize("192.168.5.161") == "192.168.5.0" and anonymize("2001:db8:1:2:3:4:5:6") == "2001:db8:1::"
    assert anonymize("handy") == "handy"
    ig = IgnoreList(["x.de", "*.y.de", "||z.de^", "# Kommentar", ""])
    assert ig.match("x.de") and not ig.match("a.x.de")
    assert ig.match("a.y.de") and not ig.match("y.de")
    assert ig.match("z.de") and ig.match("a.b.z.de") and not ig.match("az.de")
    assert check_ignore("x.de\n*.y.de\n||z.de^\n# k") == ["x.de", "*.y.de", "||z.de^"]
    with pytest.raises(ValueError, match="Zeile 2"):
        check_ignore("x.de\nkein name!")


def test_getrennt(tmp_path):
    now = [1_800_000_000.0]
    q = QueryLog(str(tmp_path / "q.db"), clock=lambda: now[0])
    q.configure({"log_enabled": True, "stats_enabled": True, "anonymize": True, "log_hours": 6, "stats_hours": 48,
                 "log_ignore": ["||tracker.x^"], "stats_ignore": ["heise.de"]})
    q.add("192.168.5.161", "heise.de", 1, "upstream", 0, A("193.99.144.85"), 30.0)
    q.add("192.168.5.161", "a.tracker.x", 1, "blocked", 0, A("0.0.0.0"), 1.0, "Filter: ||tracker.x^")
    q.add("192.168.5.23", "spiegel.de", 1, "cache", 0, A("128.65.210.8"), 1.0)
    q.flush()
    rows = q.query(limit=10)
    assert sorted(r["name"] for r in rows) == ["heise.de", "spiegel.de"]                 # tracker nicht im Protokoll
    assert {r["client"] for r in rows} == {"192.168.5.0"}                                # anonym
    s = q.summary()
    assert s["total"] == 2 and s["blocked"] == 1                                         # heise nicht in der Statistik
    assert s["top_blocked"] == [("a.tracker.x", 1)] and s["clients"] == 1
    # Aufbewahrung: nach 7 h Protokoll weg, Statistik noch da; nach 49 h beides weg
    now[0] += 7 * 3600
    q.prune()
    assert q.query(limit=10) == [] and q.summary()["total"] == 2
    now[0] += 42 * 3600
    q.prune()
    assert q.summary()["total"] == 0
    # Protokoll aus, Statistik an -> Übersicht zählt weiter
    q.configure({"log_enabled": False, "stats_enabled": True})
    q.add("192.168.5.161", "x.de", 1, "cache", 0, A("1.2.3.4"), 1.0)
    q.flush()
    assert q.query(limit=10) == [] and q.summary()["total"] == 1 and q.history(now[0] - 600, now[0])[-1]["total"] == 1
    q.clear("stats")
    assert q.summary()["total"] == 0


def test_verlauf(tmp_path):
    """Liniendiagramm der Übersicht: Aufteilung je Reihe, kein Wert vor dem ersten Eintrag, Zeiträume je Aufbewahrung."""
    now = [1_800_000_000.0]
    q = QueryLog(str(tmp_path / "q.db"), days=30, clock=lambda: now[0])
    for status, rcode in (("cache", 0), ("stale", 0), ("upstream", 0), ("upstream", 3), ("forward", 0), ("servfail", 2),
                          ("local", 0), ("special", 3), ("blocked", 3), ("service", 0), ("geo", 0), ("curfew", 0)):
        q.add("192.168.5.161", "x.de", 1, status, rcode, [] if rcode else A("1.2.3.4"), 1.0)
    q.flush()
    sums = lambda d, lo: {k: sum(p[k] for p in d["points"] if p["ts"] >= lo and p["total"] is not None)
                          for k in ("total", "cache", "out", "local", "blocked", "nx", "fail")}
    all12 = {"total": 12, "cache": 2, "out": 4, "local": 2, "blocked": 4, "nx": 2, "fail": 1}
    d = q.timeline()                                                   # ohne Angaben: letzte 24 h je Stunde, davor eine Breite Vorrat
    assert d["step"] == 3600 and d["to"] == now[0] and d["from"] == now[0] - 86400 and d["clients"] == 1
    assert 48 <= len(d["points"]) <= 50 and d["points"][0]["total"] is None and d["points"][-1]["total"] == 12
    assert sums(d, 0) == all12
    for step, width in ((5, 300), (10, 600), (60, 3600)):              # aus dem Protokoll
        h = q.timeline(now[0] - width, now[0], step)
        assert h["step"] == step and sums(h, 0) == all12 and h["clients"] == 1
        assert {p["end"] - p["ts"] for p in h["points"]} == {step}
    assert q.timeline(now[0] - 86400, now[0] - 7200, 60 * 60)["clients"] == 0               # Geräte nur im Fenster
    now[0] += 3 * 86400
    m = q.timeline(now[0] - 29 * 86400, now[0], 86400)                 # vor dem ersten Eintrag keine Daten, danach 0
    assert [p["total"] for p in m["points"][-4:]] == [12, 0, 0, 0] and m["points"][-5]["total"] is None
    q.db.execute("DELETE FROM queries"); q.db.commit()
    q.add("192.168.5.161", "x.de", 1, "cache", 0, A("1.2.3.4"), 1.0); q.flush()
    assert q.timeline(now[0] - 60, now[0], 5)["step"] == 5             # Protokoll reicht nur bis heute …
    assert q.timeline(now[0] - 5 * 3600, now[0] - 4 * 3600, 60)["step"] == 600              # … davor 10-Minuten-Summen
    q.configure({"log_enabled": False, "stats_hours": 24})             # ohne Protokoll: 10-Minuten-Summen
    h = q.timeline(now[0] - 3600, now[0], 60)
    assert h["step"] == 600 and h["log_from"] is None and h["keep_hours"] == 24
    for bad in ((5, 4, 60), (now[0] - 60, now[0], 7), (-5, 60, 60), (float("nan"), now[0], 60), (now[0] - 400 * 86400, now[0], 600)):
        with pytest.raises(ValueError, match="Zeit"):
            q.timeline(*bad)


def test_verlauf_grenzen(monkeypatch):
    """Schritte decken das Fenster ganz ab; Tage gehen von Mitternacht bis Mitternacht Ortszeit, auch bei der Zeitumstellung
    (25 bzw. 23 Stunden) und ohne 1-Stunden-Rest, der wie ein Einbruch auf 0 aussähe."""
    monkeypatch.setenv("TZ", "Europe/Berlin")
    time.tzset()
    at = lambda *x: time.mktime((*x, 0, 0, 0, -1))
    try:
        for lo, hi, long in ((at(2026, 10, 20, 7, 2), at(2026, 11, 5, 15, 30), 90000), (at(2026, 3, 25, 7, 2), at(2026, 4, 5, 15, 30), 82800)):
            e = step_edges(lo, hi, 86400)
            assert all(time.localtime(x)[3:5] == (0, 0) for x in e) and {b - a for a, b in zip(e, e[1:])} == {86400, long}
            for step in (3600, 10800, 21600, 86400):
                e = step_edges(lo, hi, step)
                assert e[0] <= lo < e[1] and e[-2] < hi <= e[-1] and min(b - a for a, b in zip(e, e[1:])) >= max(3600, step - 3600)
                assert all(time.localtime(x)[3] % (step // 3600) == 0 for x in e)
        e = step_edges(1003, 1997, 10)
        assert e[0] == 1000 and e[-1] == 2000 and len(e) == 101
    finally:
        monkeypatch.undo()
        time.tzset()


def test_alte_datei_bekommt_statistik(tmp_path):
    p = str(tmp_path / "q.db")
    q = QueryLog(p)
    q.add("192.168.5.161", "x.de", 1, "cache", 0, A("1.2.3.4"), 1.0)
    q.flush()
    q.db.execute("DELETE FROM stat_slot")
    q.db.execute("DELETE FROM stat_name")
    q.db.execute("DELETE FROM stat_client")
    q.db.execute("PRAGMA user_version = 1")
    q.db.commit()
    q.close()
    assert QueryLog(p).summary()["total"] == 1                                           # aus dem Protokoll nachgetragen


def test_api(tmp_path):
    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db")) as (srv, cl):
            st, d, _ = await cl("GET", "/api/rhiza/logging")
            assert st == 200 and d["log_enabled"] and d["log_hours"] == srv.cfg.query_log_days * 24
            assert (await cl("PUT", "/api/rhiza/logging", {"log_hours": 0}))[0] == 400
            assert (await cl("PUT", "/api/rhiza/logging", {"log_ignore": "kaputt name"}))[0] == 400
            st, d, _ = await cl("PUT", "/api/rhiza/logging", {"log_hours": 6, "stats_hours": 24 * 90, "anonymize": True,
                                                              "stats_ignore": "*.local"})
            assert st == 200 and d["log_hours"] == 6 and d["stats_ignore"] == ["*.local"]
            assert srv.querylog.log_hours == 6 and srv.querylog.anon and srv.querylog.stats_ignore.match("pc.local")
            st, d, _ = await cl("POST", "/api/rhiza/logging/clear", {"what": "log"})
            assert st == 200 and d["sizes"]["log_rows"] == 0
            assert (await cl("POST", "/api/rhiza/logging/clear", {"what": "alles"}))[0] == 400
    asyncio.run(t())
