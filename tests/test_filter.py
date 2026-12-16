"""Filter nach AdGuard-DNS-Regelsyntax – Fälle aus der Spezifikation
(adguard-dns.io/kb/general/dns-filtering-syntax), nicht aus dem AdGuard-Code."""

import asyncio
import os

import dns.edns
import dns.name
import dns.message
import dns.rcode
import dns.rrset
import dns.rdatatype as T

from rhiza.filter import FilterEngine, FilterSet
from rhiza.resolver import Resolver
from rhiza.server import DnsServer
from tests.lab import lab, lab_config

NOERROR, NXDOMAIN, REFUSED = dns.rcode.NOERROR, dns.rcode.NXDOMAIN, dns.rcode.REFUSED
C = "192.168.5.161"


def go(coro):
    return asyncio.run(coro)


def eng(*lines):
    return FilterEngine.from_lines(lines, "test")


def action(e, host, qtype=T.A, client=C):
    m = e.check(host, qtype, client)
    return m.action if m else None


# ------------------------------------------------------------------ Grundsyntax
def test_doppelstrich_sperrt_domain_und_subdomains():
    e = eng("||example.org^")
    assert action(e, "example.org") == "block"
    assert action(e, "www.example.org") == "block"
    assert action(e, "WWW.Example.ORG.") == "block"          # Schreibweise, Punkt am Ende
    assert action(e, "example.org.uk") is None
    assert action(e, "notexample.org") is None


def test_reine_domain_nur_exakt():
    e = eng("example.org")
    assert action(e, "example.org") == "block"
    assert action(e, "www.example.org") is None


def test_hosts_syntax():
    e = eng("0.0.0.0 ads.test tracker.test  # Kommentar", "127.0.0.1 localhost", "::1 ip6-localhost",
            "1.2.3.4 umleitung.test")
    assert action(e, "ads.test") == "block" and action(e, "tracker.test") == "block"
    assert action(e, "sub.ads.test") is None                  # hosts: keine Subdomains
    assert action(e, "localhost") is None                     # Standard-Hostseinträge ignorieren
    m = e.check("umleitung.test", T.A, C)
    assert m.action == "rewrite" and m.rewrites == [(NOERROR, T.A, "1.2.3.4")]


def test_kommentare_und_kopfzeilen():
    e = eng("! Titel", "# Kommentar", "[Adblock Plus 2.0]", "", "   ", "||real.test^")
    assert e.rule_count == 1


def test_platzhalter_anker_regex():
    e = eng("ads*.example.net", "|start.test^", "ende.test|", "/^track[0-9]+\\./")
    assert action(e, "ads1.example.net") == "block"
    assert action(e, "my-ads-x.example.net") == "block"       # ohne Anker: Teilstring
    assert action(e, "start.test") == "block" and action(e, "x.start.test") is None
    assert action(e, "vorende.test") == "block"               # Ende verankert, Anfang frei
    assert action(e, "ende.test.de") is None
    assert action(e, "track12.example.com") == "block" and action(e, "tracker.example.com") is None


def test_unbekannter_modifikator_ignoriert_ganze_regel():
    e = eng("||ads.test^$third-party", "||ok.test^$important")
    assert action(e, "ads.test") is None and action(e, "ok.test") == "block"
    assert e.skipped >= 1


# ------------------------------------------------------------------ Vorrang
def test_ausnahme_schlaegt_sperre():
    e = eng("||example.org^", "@@||good.example.org^")
    assert action(e, "good.example.org") == "allow"
    assert action(e, "x.good.example.org") == "allow"
    assert action(e, "bad.example.org") == "block"


def test_important():
    e = eng("||imp.test^$important", "@@||imp.test^")
    assert action(e, "imp.test") == "block"
    e = eng("||imp.test^$important", "@@||imp.test^", "@@||imp.test^$important")
    assert action(e, "imp.test") == "allow"


def test_badfilter():
    e = eng("||bad.test^", "||bad.test^$badfilter", "||other.test^$client=192.168.5.0/24",
            "||other.test^$client=192.168.5.0/24,badfilter")
    assert action(e, "bad.test") is None and action(e, "other.test") is None


# ------------------------------------------------------------------ Modifikatoren
def test_client():
    e = eng("||netz.test^$client=192.168.5.0/24", "||nicht.test^$client=~192.168.5.161",
            "||zwei.test^$client=10.0.0.1|192.168.5.161", "||name.test^$client='Kinder Tablet'")
    assert action(e, "netz.test") == "block" and action(e, "netz.test", client="192.168.26.9") is None
    assert action(e, "nicht.test") is None and action(e, "nicht.test", client="192.168.5.23") == "block"
    assert action(e, "zwei.test") == "block" and action(e, "zwei.test", client="10.0.0.2") is None
    assert action(e, "name.test") is None                     # Client-Namen: erst mit Gruppen (1.4)
    assert any("Client-Name" in w for w in e.warnings)


def test_dnstype():
    e = eng("||nur6.test^$dnstype=AAAA", "||ohne-a.test^$dnstype=~A", "||zwei.test^$dnstype=A|MX")
    assert action(e, "nur6.test", T.AAAA) == "block" and action(e, "nur6.test", T.A) is None
    assert action(e, "ohne-a.test", T.A) is None and action(e, "ohne-a.test", T.HTTPS) == "block"
    assert action(e, "zwei.test", T.MX) == "block" and action(e, "zwei.test", T.TXT) is None


def test_denyallow():
    e = eng("||example.org^$denyallow=sub.example.org")
    assert action(e, "example.org") == "block" and action(e, "x.sub.example.org") is None
    e = eng("*$denyallow=com|net")
    assert action(e, "irgendwas.de") == "block"
    assert action(e, "a.com") is None and action(e, "b.net") is None


def test_dnsrewrite():
    e = eng("||ip.test^$dnsrewrite=1.2.3.4", "||ip.test^$dnsrewrite=NOERROR;A;1.2.3.5",
            "||v6.test^$dnsrewrite=abcd::1234", "||weg.test^$dnsrewrite=REFUSED",
            "||cname.test^$dnsrewrite=ziel.example.de", "||mx.test^$dnsrewrite=NOERROR;MX;10 mail.test",
            "||frei.test^$dnsrewrite=1.1.1.1", "@@||frei.test^$dnsrewrite",
            "||rw.test^", "||rw.test^$dnsrewrite=9.9.9.9")
    m = e.check("ip.test", T.A, C)
    assert m.action == "rewrite" and sorted(v for _, _, v in m.rewrites) == ["1.2.3.4", "1.2.3.5"]
    assert e.check("v6.test", T.AAAA, C).rewrites == [(NOERROR, T.AAAA, "abcd::1234")]
    assert e.check("weg.test", T.A, C).rewrites == [(REFUSED, None, None)]
    assert e.check("cname.test", T.A, C).rewrites == [(NOERROR, T.CNAME, "ziel.example.de")]
    assert e.check("mx.test", T.MX, C).rewrites == [(NOERROR, T.MX, "10 mail.test")]
    assert action(e, "frei.test") is None                     # Ausnahme hebt Umschreibung auf
    assert action(e, "rw.test") == "rewrite"                  # $dnsrewrite vor normaler Sperre


# ------------------------------------------------------------------ Listener
async def ask(srv, name, rdtype="A", client=C):
    q = dns.message.make_query(name, rdtype, use_edns=0)
    return dns.message.from_wire(await srv.handle(q.to_wire(), client, udp=True))


def rd(r, t):
    return sorted(x.to_text() for rr in r.answer if rr.rdtype == t for x in rr)


def ede(r):
    return [(o.code, o.text) for o in r.options if isinstance(o, dns.edns.EDEOption)]


def test_listener_sperrt_ohne_upstream_mit_ede():
    async def t():
        async with lab() as s:
            cfg = lab_config(filter_rules=["||example.de^"])
            srv = DnsServer(Resolver(cfg), cfg)
            r = await ask(srv, "www.example.de.")
            assert rd(r, T.A) == ["0.0.0.0"] and r.answer[0].ttl == 10
            assert ede(r)[0][0] == dns.edns.EDECode.BLOCKED and "||example.de^" in ede(r)[0][1]
            r = await ask(srv, "www.example.de.", "AAAA")
            assert rd(r, T.AAAA) == ["::"]
            r = await ask(srv, "www.example.de.", "MX")
            assert r.rcode() == NOERROR and not r.answer and r.authority[0].rdtype == T.SOA
            assert not s["example"].log                       # nie gefragt
            assert srv.stats["blocked"] == 3
            cfg.blocked_ede = False                            # Schalter (25.11.2026): Sperre ohne EDE
            r = await ask(srv, "www.example.de.")
            assert rd(r, T.A) == ["0.0.0.0"] and not ede(r)
    go(t())


def test_blockiermodi():
    async def t():
        async with lab():
            for mode, check in [
                ("nxdomain", lambda r: r.rcode() == NXDOMAIN),
                ("refused", lambda r: r.rcode() == REFUSED),
                ("null_ip", lambda r: rd(r, T.A) == ["0.0.0.0"]),
                ("custom_ip", lambda r: rd(r, T.A) == ["192.168.5.1"]),
            ]:
                cfg = lab_config(filter_rules=["||example.de^"], blocking_mode=mode,
                                 blocking_ipv4="192.168.5.1")
                srv = DnsServer(Resolver(cfg), cfg)
                assert check(await ask(srv, "www.example.de.")), mode
    go(t())


def test_cname_tarnung_wird_erkannt():
    """extern.example.de ist ein CNAME auf cdn.provider.com – gesperrt ist nur das Ziel."""
    async def t():
        async with lab():
            cfg = lab_config(filter_rules=["||cdn.provider.com^"])
            srv = DnsServer(Resolver(cfg), cfg)
            r = await ask(srv, "extern.example.de.")
            assert rd(r, T.A) == ["0.0.0.0"]
            assert "cdn.provider.com" in ede(r)[0][1]
            cfg2 = lab_config(filter_rules=["||cdn.provider.com^", "@@||extern.example.de^"])
            srv2 = DnsServer(Resolver(cfg2), cfg2)
            assert rd(await ask(srv2, "extern.example.de."), T.A) == ["192.0.2.50"]
    go(t())


def test_clientabhaengig_und_cache_bleibt_neutral():
    async def t():
        async with lab():
            cfg = lab_config(filter_rules=["||www.example.de^$client=192.168.5.161"])
            srv = DnsServer(Resolver(cfg), cfg)
            assert rd(await ask(srv, "www.example.de.", client="192.168.5.23"), T.A) == ["192.0.2.80"]
            assert rd(await ask(srv, "www.example.de.", client="192.168.5.161"), T.A) == ["0.0.0.0"]
            assert rd(await ask(srv, "www.example.de.", client="192.168.5.23"), T.A) == ["192.0.2.80"]
    go(t())


def test_eigene_eintraege_werden_nicht_gefiltert():
    async def t():
        async with lab():
            local = [{"name": "lancache.steamcontent.com", "type": "A", "value": "192.168.13.78"}]
            cfg = lab_config(filter_rules=["||steamcontent.com^"], local=local)
            srv = DnsServer(Resolver(cfg), cfg)
            assert rd(await ask(srv, "lancache.steamcontent.com."), T.A) == ["192.168.13.78"]
    go(t())


def test_umschreibung_mit_cname_wird_aufgeloest():
    async def t():
        async with lab():
            cfg = lab_config(filter_rules=["||kurz.test^$dnsrewrite=www.example.de",
                                           "||sperr.test^$dnsrewrite=NXDOMAIN"])
            srv = DnsServer(Resolver(cfg), cfg)
            r = await ask(srv, "kurz.test.")
            assert [rr.rdtype for rr in r.answer] == [T.CNAME, T.A] and rd(r, T.A) == ["192.0.2.80"]
            assert (await ask(srv, "sperr.test.")).rcode() == NXDOMAIN
            assert srv.stats["rewritten"] == 2
    go(t())


def test_ede_nie_an_gueltiger_antwort():
    """iOS wertet EDE aus (Blocky #1273: „blocked by (null)“ bei EDE an echter Antwort) – EDE nur bei Sperren/ohne Adresse."""
    from rhiza.resolver import Answer
    async def t():
        async with lab():
            cfg = lab_config(filter_rules=["||ip.test^$dnsrewrite=192.0.2.9", "||kurz.test^$dnsrewrite=www.example.de",
                                           "||sperr.test^$dnsrewrite=NXDOMAIN", "||weg.example.de^"])
            srv = DnsServer(Resolver(cfg), cfg)
            r = await ask(srv, "ip.test.")
            assert rd(r, T.A) == ["192.0.2.9"] and not ede(r)                       # Umschreibung mit Adresse: ohne
            r = await ask(srv, "kurz.test.")
            assert rd(r, T.A) == ["192.0.2.80"] and not ede(r)
            r = await ask(srv, "sperr.test.")
            assert r.rcode() == NXDOMAIN and ede(r)[0][0] == dns.edns.EDECode.FILTERED    # ohne Adresse: mit
            r = await ask(srv, "weg.example.de.")
            assert rd(r, T.A) == ["0.0.0.0"] and ede(r)[0][0] == dns.edns.EDECode.BLOCKED  # Sperre: mit Grund
            # Serve-Stale / teilweise Länder-Sperre: echte Adresse + EDE 3/17 -> nicht senden; Rebind leer -> senden
            a = dns.rrset.from_text("x.test.", 60, "IN", "A", "192.0.2.1")
            stale = Answer(dns.rcode.NOERROR, [a], ede=[(dns.edns.EDECode.STALE_ANSWER, "")], origin="stale")
            geo = Answer(dns.rcode.NOERROR, [a], ede=[(dns.edns.EDECode.FILTERED, "Adressen entfernt")], origin="upstream")
            rebind = Answer(dns.rcode.NOERROR, [], ede=[(dns.edns.EDECode.BLOCKED, "Rebind-Schutz")], origin="upstream")
            assert not srv._send_ede(stale, T.A) and not srv._send_ede(geo, T.A) and srv._send_ede(rebind, T.A)
    go(t())


def test_listen_aus_dateien_und_neu_laden(tmp_path):
    clock = [1000.0]
    p = tmp_path / "liste.txt"
    p.write_text("||eins.test^\n0.0.0.0 zwei.test\nreine-domain.test\n")
    fs = FilterSet([], [str(p)], clock=lambda: clock[0], background=False)
    e = fs.engine()
    assert action(e, "x.eins.test") == "block" and action(e, "zwei.test") == "block"
    assert action(e, "reine-domain.test") == "block"
    p.write_text("||drei.test^\n")
    import os
    os.utime(p, (clock[0] + 10, clock[0] + 10))
    clock[0] += 6
    e = fs.engine()
    assert action(e, "eins.test") is None and action(e, "drei.test") == "block"
    fs2 = FilterSet([], [str(tmp_path / "fehlt.txt")])                 # fehlende Liste stört nicht
    assert fs2.engine().rule_count == 0


def test_festes_stueck_von_mustern_verschluckt_keine_treffer():
    """Der Dreiergruppen-Index prüft nur Muster, deren festes Stück im Namen steckt.
    Für jeden Treffer eines Musters muss das Stück also wirklich im Namen stehen."""
    import re

    from rhiza.filter import _literal_abp, _literal_regex
    pats = [r"^track[0-9]+\.", r"^ads?\.example\.com$", r"^[a-z]+\.doubleclick\.net$", r"metrics\d+-12\.",
            r"a{2,3}bcd", r"^track[0-9]{2,4}\.de$", r"^(www\.)?pixel-[a-f0-9]+\.", r"^ad[sx]?[0-9]*\.cdn\.",
            r"\.tk$", r"(foo|bar)\.de"]
    names = ["track12.de", "aabcd.x", "aaabcd", "ad.example.com", "ads.example.com", "x.doubleclick.net",
             "metrics77-12.foo", "track123.de", "pixel-ab12.foo", "www.pixel-ff.bar", "ad.cdn.x",
             "ads9.cdn.y", "evil.tk", "foo.de", "bar.de"]
    for p in pats:
        for n in names:
            if re.search(p, n):
                assert _literal_regex(p) in n, (p, n)
    assert _literal_abp("ads*.example.net") == ".example.net" and _literal_abp("*") == ""
    e = eng(*[f"/{p}/" for p in pats], "ads*.example.net")
    for n in names + ["ads7.example.net"]:
        expect = any(re.search(p, n) for p in pats) or bool(re.search(r"ads.*\.example\.net", n))
        assert (action(e, n) == "block") == expect, n


def test_cname_ziele_gelten_als_cname_fuer_dnstype():
    """AdGuards Dienst „amazon“: ||amazonaws.com^$dnstype=~CNAME – direkte Anfragen sperren,
    Seiten, die per CNAME bei AWS liegen, nicht. CNAME-Ziele werden als CNAME geprüft."""
    async def t():
        async with lab():
            cfg = lab_config(filter_rules=["||provider.com^$dnstype=~CNAME"])
            srv = DnsServer(Resolver(cfg), cfg)
            assert rd(await ask(srv, "cdn.provider.com."), T.A) == ["0.0.0.0"]     # direkt: gesperrt
            assert rd(await ask(srv, "extern.example.de."), T.A) == ["192.0.2.50"]  # per CNAME: frei
    go(t())


def test_regeln_je_liste_wie_adguard_gezaehlt():
    """Überlappende Listen: „Regeln total“ je Liste zählt alle Regeln der Liste (wie AdGuard),
    source_counts zählt nur, was die Liste neu beiträgt."""
    e = FilterEngine()
    e.add_lines(["||a.test^", "||b.test^"], "liste1")
    e.add_lines(["||b.test^", "||c.test^", "0.0.0.0 d.test", "/^x[0-9]+\\./"], "liste2")
    e.finish()
    assert e.parsed == {"liste1": 2, "liste2": 4}
    assert e.source_counts() == {"liste1": 2, "liste2": 3}
    assert e.rule_count == 5


def test_building_gilt_bis_der_letzte_neuaufbau_fertig_ist():
    """Zwei Änderungen kurz nacheinander: der erste fertige Aufbau darf „building“ nicht abschalten,
    solange der zweite noch wartet – sonst hört die Oberfläche zu früh auf nachzuladen."""
    import threading
    fs = FilterSet(["||a.example^"], [])
    gate = threading.Event()
    orig = fs._rebuild

    def slow(sig):
        gate.wait(5)
        orig(sig)
    fs._rebuild = slow
    fs.update(["||b.example^"], [])
    first = fs.thread
    fs.update(["||c.example^"], [])                     # wartet auf die Sperre des ersten
    second = fs.thread
    assert fs.building
    gate.set()
    first.join(5)
    assert fs.building or not second.is_alive()        # zweiter noch dran -> building bleibt an
    second.join(5)
    assert not fs.building
    assert fs.engine().check(dns.name.from_text("c.example."), T.A, None) is not None


LISTE = """! Testliste
||werbung.example^
nur-exakt.example
0.0.0.0 hosts-sperre.example
192.0.2.7 umgeschrieben.example
@@||gut.werbung.example^
||wichtig.example^$important
@@||wichtig.example^
/^track[0-9]+\\./
||ads*.muster.example^
||kind.example^$client=192.168.27.0/24
||nur-aaaa.example^$dnstype=AAAA
||kaputt.example^$third-party
||weg.example^
||weg.example^$badfilter
"""
FRAGEN = ["werbung.example", "x.werbung.example", "gut.werbung.example", "nur-exakt.example",
          "sub.nur-exakt.example", "hosts-sperre.example", "umgeschrieben.example", "wichtig.example",
          "track12.example.org", "ads1.muster.example", "kind.example", "nur-aaaa.example", "weg.example",
          "harmlos.example"]


def _antworten(fs):
    out = []
    for q in FRAGEN:
        for t, c in ((T.A, "192.168.27.9"), (T.AAAA, "192.168.5.9")):
            m = fs.engine().check(dns.name.from_text(q + "."), t, c)
            out.append((q, t, c, None if m is None else (m.action, m.rule.text, m.rule.source, m.rewrites)))
    return out


def test_neuaufbau_im_eigenen_prozess_wie_im_dienst(tmp_path, caplog):
    import logging
    liste = tmp_path / "liste.txt"
    liste.write_text(LISTE)
    caplog.set_level(logging.INFO, "rhiza.filter")
    fs = FilterSet(["||konfig.example^"], [], str(tmp_path / "f.db"))
    fs.update(["||konfig.example^"], [str(liste)], ui_rules=["||eigen.example^", "@@||harmlos.example^"])
    fs.thread.join(30)
    assert "(eigener Prozess)" in caplog.text and not fs.building
    ref = FilterSet(["||konfig.example^"], [str(liste)], str(tmp_path / "ref.db"), background=False,
                    ui_rules=["||eigen.example^", "@@||harmlos.example^"])
    assert _antworten(fs) == _antworten(ref)
    a, b = fs.engine(), ref.engine()
    assert a.source_counts() == b.source_counts() and a.parsed == b.parsed
    assert (a.rule_count, a.skipped) == (b.rule_count, b.skipped) == (b.rule_count, 1)
    assert a.check(dns.name.from_text("track7.x."), T.A, None).action == "block"   # Muster-Index kam mit
    assert sorted(os.listdir(tmp_path)) == ["f.db", "liste.txt", "ref.db"]          # keine Reste


def test_neuaufbau_faellt_auf_den_dienst_zurueck(tmp_path, caplog, monkeypatch):
    import rhiza.filter as F
    fs = FilterSet(["||a.example^"], [], str(tmp_path / "f.db"))

    def kaputt(*a, **k):
        raise OSError("kein exec")
    monkeypatch.setattr(F.subprocess, "run", kaputt)
    fs.update(["||b.example^"], [])
    fs.thread.join(30)
    assert "fehlgeschlagen (kein exec)" in caplog.text
    assert fs.engine().check(dns.name.from_text("b.example."), T.A, None).action == "block"
    assert sorted(os.listdir(tmp_path)) == ["f.db"]


def test_start_uebernimmt_fertigen_stand(tmp_path, caplog):
    """Neustart (18.11.2026): gleiche Regeln + Listendateien -> filter.db + Zustand übernehmen statt ~15 s neu bauen
    (Port 53 ist so nach ~3 s statt ~21 s wieder da). Alles andere -> neu bauen."""
    import logging
    import os
    p = tmp_path / "liste.txt"
    p.write_text("||eins.test^\n/werb[0-9]+\\./\n")
    db = str(tmp_path / "filter.db")

    def start(rules):
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="rhiza.filter"):
            fs = FilterSet(rules, [str(p)], db, background=False, share_state=True)
        return fs, "fertigen Stand übernommen" in caplog.text

    fs, reused = start(["||eigen.test^"])
    assert not reused                                           # erster Start: bauen
    fs, reused = start(["||eigen.test^"])
    assert reused
    e = fs.engine()
    assert action(e, "x.eins.test") == "block" and action(e, "eigen.test") == "block"
    assert action(e, "werb7.example") == "block" and action(e, "frei.test") is None   # Muster aus dem Zustand
    assert not start(["||anders.test^"])[1]                     # Regeln geändert
    assert start(["||anders.test^"])[1]
    p.write_text("||zwei.test^\n")
    os.utime(p, (2_000_000_000, 2_000_000_000))
    fs, reused = start(["||anders.test^"])                      # Liste geändert
    assert not reused and action(fs.engine(), "zwei.test") == "block" and action(fs.engine(), "eins.test") is None
    with open(db + ".state", "wb") as fh:
        fh.write(b"kaputt")
    fs, reused = start(["||anders.test^"])                      # Zustand kaputt -> neu bauen, nicht abstürzen
    assert not reused and action(fs.engine(), "zwei.test") == "block"
