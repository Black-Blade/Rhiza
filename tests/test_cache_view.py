"""Cache-Ansicht wie Technitium: Ebenen ab Root, Glue, SRTT, Herkunft, Zweig löschen."""

import asyncio

import dns.name
import dns.rdatatype

from rhiza.cache import Cache
from rhiza.cacheview import duration
from tests.test_api import api_setup, dns_ask


def go(coro):
    return asyncio.run(coro)


def test_duration():
    assert duration(514195) == "5d22h49m55s" and duration(0) == "0s" and duration(60) == "1m0s"


def test_cache_durchsuchen_und_loeschen(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            assert (await dns_ask(srv, "www.example.de.")).answer
            await dns_ask(srv, "www.example.de.")                      # zweites Mal aus dem Cache
            st, d, _ = await c("GET", "/api/rhiza/cache")
            assert st == 200 and d["name"] == "." and d["root"] and d["parent"] is None
            assert "de" in [z["label"] for z in d["zones"]]
            st, d, _ = await c("GET", "/api/rhiza/cache?name=de")
            ns = next(r for r in d["records"] if r["type"] == "NS")
            assert ns["rank"] == "Referral" and ns["glueRecords"] and d["parent"] == "."
            ips = [ip for v in ns["glueRecords"].values() for ip in v]
            assert ips and any(m and m["samples"] >= 1 for m in ns["nameServerMetadata"].values())
            assert ns["responseMetadata"]["zone"] == "." and ns["responseMetadata"]["protocol"] == "UDP"
            assert "example" in [z["label"] for z in d["zones"]]
            st, d, _ = await c("GET", "/api/rhiza/cache?name=WWW.Example.DE.")   # Schreibweise egal
            a = next(r for r in d["records"] if r["type"] == "A")
            assert a["rData"] == ["192.0.2.80"] and a["rank"] == "Antwort"
            assert a["responseMetadata"]["zone"] == "example.de." and a["responseMetadata"]["datagramSize"].endswith("bytes")
            assert not a["lastUsedOn"].startswith("noch nie") and "(" in a["ttl"]
            st, d, _ = await c("DELETE", "/api/rhiza/cache?name=example.de")
            assert st == 200 and d["deleted"] >= 1
            st, d, _ = await c("GET", "/api/rhiza/cache?name=www.example.de")
            assert d["records"] == []
            st, d, _ = await c("GET", "/api/rhiza/cache?name=de")
            assert any(r["type"] == "NS" for r in d["records"])                # Elternzone bleibt
            assert (await c("GET", "/api/rhiza/cache?name=a%20b"))[0] == 400
            st, d, _ = await c("DELETE", "/api/rhiza/cache")                  # Root = alles
            assert d["deleted"] >= 1 and len(srv.resolver.cache) == 0
    go(t())


def test_herkunft_ueberlebt_neustart(tmp_path):
    import dns.rrset
    now = [1000.0]
    c = Cache(clock=lambda: now[0])
    rr = dns.rrset.from_text("a.example.", 300, "IN", "A", "192.0.2.1")
    c.put_rrset(rr, 3, {"server": "192.0.2.53", "zone": "example.", "proto": "UDP", "size": 60, "rtt_ms": 12.5, "at": 1000.0})
    now[0] = 1010.0
    c.get_rrset(dns.name.from_text("a.example."), dns.rdatatype.A)
    c.save(str(tmp_path / "c.json.gz"))
    c2 = Cache(clock=lambda: now[0])
    c2.load(str(tmp_path / "c.json.gz"))
    (_, e), = c2.entries()
    assert e.src["server"] == "192.0.2.53" and e.used == 1010.0


def test_sichern_im_arbeits_thread(tmp_path):
    """Schnappschuss im DNS-Thread, Schreiben im Arbeits-Thread: spätere Änderungen landen nicht in der Datei,
    und der Cache darf sich während des Schreibens ändern (kein „dictionary changed size during iteration“)."""
    import threading

    import dns.rrset
    c = Cache(clock=lambda: 1000.0)
    for i in range(2000):
        c.put_rrset(dns.rrset.from_text(f"n{i}.example.", 300, "IN", "A", "192.0.2.1"), 3)
    snap = c.snapshot()
    done = threading.Event()
    n = []
    th = threading.Thread(target=lambda: (n.append(c.write(str(tmp_path / "c.json.gz"), snap)), done.set()))
    th.start()
    for i in range(2000, 3000):                                            # DNS-Thread arbeitet weiter
        c.put_rrset(dns.rrset.from_text(f"n{i}.example.", 300, "IN", "A", "192.0.2.2"), 3)
    th.join(10)
    assert done.is_set() and n == [2000]
    c2 = Cache(clock=lambda: 1000.0)
    assert c2.load(str(tmp_path / "c.json.gz")) == 2000
    assert c.save(str(tmp_path / "c.json.gz")) >= 2999                    # save() = snapshot + write wie vorher
