"""Listener, Selbsttest und Schattenvergleich."""

import asyncio

import dns.asyncquery
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype as T

from tests.lab import PORT, lab, lab_config
from rhiza import selftest
from rhiza.resolver import Answer, Resolver
from rhiza.server import DnsServer
from rhiza.shadow import compare


def go(coro):
    return asyncio.run(coro)


async def ask(qname, rdtype, port, tcp=False, edns=True, ip="127.0.0.2"):
    q = dns.message.make_query(qname, rdtype, use_edns=0 if edns else False)
    if tcp:
        return await dns.asyncquery.tcp(q, ip, port=port, timeout=5)
    return await dns.asyncquery.udp(q, ip, port=port, timeout=5)


def test_listener_udp_tcp_tc_acl():
    async def t():
        async with lab():
            cfg = lab_config()
            srv = DnsServer(Resolver(cfg), cfg)
            await srv.start(["127.0.0.2:15354"])
            try:
                r = await ask("WWW.Example.DE.", T.A, 15354)
                assert r.flags & dns.flags.RA and r.rcode() == dns.rcode.NOERROR
                assert r.question[0].name.to_text() == "WWW.Example.DE."   # Client-Schreibweise bleibt
                assert [rd.address for rd in r.answer[0]] == ["192.0.2.80"]

                r = await ask("www.example.de.", T.A, 15354, tcp=True)
                assert [rd.address for rd in r.answer[0]] == ["192.0.2.80"]

                r = await ask("nope.example.de.", T.A, 15354)
                assert r.rcode() == dns.rcode.NXDOMAIN and r.authority[0].rdtype == T.SOA

                r = await ask("big.example.de.", T.TXT, 15354, edns=False)     # 512 Byte UDP
                assert r.flags & dns.flags.TC and not r.answer
                r = await ask("big.example.de.", T.TXT, 15354, tcp=True)
                assert len(r.answer[0][0].strings) == 10
            finally:
                await srv.stop()

            cfg2 = lab_config(allow=["10.0.0.0/8"])          # 127.0.0.1 nicht erlaubt
            srv2 = DnsServer(Resolver(cfg2), cfg2)
            await srv2.start(["127.0.0.2:15355"])
            try:
                r = await ask("www.example.de.", T.A, 15355)
                assert r.rcode() == dns.rcode.REFUSED and not r.answer
            finally:
                await srv2.stop()
    go(t())


def test_selbsttest_echt():
    async def t():
        async with lab():
            res = await selftest.run(lab_config())
            assert res.status == selftest.OK, str(res)
    go(t())


def test_selbsttest_erkennt_abfangen():
    async def t():
        async with lab():
            cfg = lab_config(root_hints=["x.=127.0.0.60"])     # alles landet bei der Abfang-Box
            res = await selftest.run(cfg)
            assert res.status == selftest.MANIPULIERT, str(res)
            assert any("RA gesetzt" in d for d in res.details)
    go(t())


def test_selbsttest_kanarienvogel():
    async def t():
        async with lab():
            cfg = lab_config(selftest_canary="127.0.0.60")      # "nicht existierende" Adresse antwortet
            res = await selftest.run(cfg)
            assert res.status == selftest.MANIPULIERT
            assert any("abgefangen" in d for d in res.details)
    go(t())


def test_schattenvergleich():
    import dns.rrset
    ours = Answer(dns.rcode.NOERROR, [dns.rrset.from_text("x.de.", 60, "IN", "A", "1.2.3.4")])
    q = dns.message.make_query("x.de.", "A")
    blocked = dns.message.make_response(q)
    blocked.set_rcode(dns.rcode.NXDOMAIN)                       # z. B. CUII-Sperre beim Provider
    assert compare(ours, blocked, T.A) == "rcode"
    same = dns.message.make_response(q)
    same.answer.append(dns.rrset.from_text("x.de.", 60, "IN", "A", "1.2.3.4", "5.6.7.8"))
    assert compare(ours, same, T.A) == "gleich"                 # Überlappung genügt (CDN)
    other = dns.message.make_response(q)
    other.answer.append(dns.rrset.from_text("x.de.", 60, "IN", "A", "9.9.9.9"))
    assert compare(ours, other, T.A) == "ips_disjunkt"


def test_schatten_merkt_herkunft_und_bericht_erklaert(tmp_path):
    """Lokal beantwortete Namen (Kea, Overrides) und AdGuard-Sperren sind erklärt; der Rest offen."""
    import json

    import dns.name
    import dns.rrset

    from rhiza.shadow import Shadow, report
    log = tmp_path / "shadow.jsonl"

    async def t():
        async with lab():
            sh = Shadow(f"127.0.0.40:{PORT}", str(log))                    # "alter Weg" = example.de-Server
            local = Answer(dns.rcode.NOERROR, [dns.rrset.from_text("nas.example.de.", 60, "IN", "A",
                                                                   "192.168.5.143")], origin="local")
            await sh.check(dns.name.from_text("nas.example.de."), T.A, local)      # alt: NXDOMAIN
            up = Answer(dns.rcode.NOERROR, [dns.rrset.from_text("www.example.de.", 60, "IN", "A",
                                                                "198.51.100.1")], origin="upstream")
            await sh.check(dns.name.from_text("www.example.de."), T.A, up)         # alt: 192.0.2.80
    go(t())
    recs = [json.loads(x) for x in log.read_text().splitlines()]
    assert [r["herkunft"] for r in recs] == ["local", "upstream"]
    with log.open("a") as fh:                                                     # AdGuard sperrt
        fh.write(json.dumps({"ts": "x", "name": "ads.test.", "typ": "A", "art": "ips_disjunkt",
                             "herkunft": "upstream", "wir": ["NOERROR", ["1.2.3.4"]],
                             "schatten": ["NOERROR", ["0.0.0.0"]]}) + "\n")
    out = report(str(log))
    assert "gesamt: 3 – davon erklärt 2, offen 1" in out
    assert "nur Rhiza kennt den Namen" in out and "AdGuard" in out
    assert "Offen – ips_disjunkt: 1" in out and "www.example.de. A" in out and "192.0.2.80" in out


def test_schatten_bericht_erklaert_geo_cdn_nxname(tmp_path):
    """05.11.2026: offene Abweichungen im Testbetrieb waren Länder-Sperre, CDN-Adressen und Cloudflares Compact Denial."""
    import json
    from rhiza.shadow import report
    log = tmp_path / "s.jsonl"
    recs = [
        {"name": "yandex.ru.", "typ": "A", "art": "ips_disjunkt", "herkunft": "geo", "wir": ["NOERROR", ["0.0.0.0"]], "schatten": ["NOERROR", ["77.88.44.55"]]},
        {"name": "www.kernel.org.", "typ": "A", "art": "ips_disjunkt", "herkunft": "upstream", "wir": ["NOERROR", ["199.232.189.55"]], "schatten": ["NOERROR", ["146.75.117.55"]]},
        {"name": "t1.example.com.", "typ": "A", "art": "rcode", "herkunft": "forward", "wir": ["NOERROR", []], "schatten": ["NXDOMAIN", []]},
        {"name": "x.example.", "typ": "A", "art": "rcode", "herkunft": "upstream", "wir": ["NXDOMAIN", []], "schatten": ["NOERROR", []]},
    ]
    log.write_text("".join(json.dumps(r) + "\n" for r in recs))
    out = report(str(log))
    assert "gesamt: 4 – davon erklärt 3, offen 1" in out
    assert "Länder-Sperre" in out and "CDN/GeoDNS" in out and "Compact Denial" in out
    assert "Offen – rcode: 1" in out and "x.example." in out                 # umgekehrt (wir NXDOMAIN) bleibt offen
