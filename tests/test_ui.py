"""Oberfläche: Auslieferung, Sicherheitsköpfe, /api/rhiza/status, Rhiza-Statusfilter."""

import asyncio
import pathlib
import re
import time

from rhiza import selftest
from tests.test_api import _traffic, api_setup

UI = pathlib.Path(__file__).resolve().parent.parent / "rhiza" / "ui"


def go(coro):
    return asyncio.run(coro)


def test_dateien_und_sicherheitskoepfe(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            st, body, h = await c("GET", "/")
            assert st == 200 and h["content-type"].startswith("text/html") and b'src="/app.js"' in body
            csp = h["content-security-policy"]
            assert "default-src 'self'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
            assert h["x-content-type-options"] == "nosniff" and h["referrer-policy"] == "no-referrer"
            for path, ctype in [("/app.js", "text/javascript"), ("/app.css", "text/css"),
                                ("/i18n.js", "text/javascript"), ("/en.js", "text/javascript"),
                                ("/favicon.svg", "image/svg+xml")]:
                st, body, h = await c("GET", path)
                assert st == 200 and h["content-type"].startswith(ctype) and len(body) > 100, path
            for bad in ["/../rhiza/api.py", "/ui/app.js", "/index.html", "/%2e%2e/config.py", "/app.js/../api.py"]:
                assert (await c("GET", bad))[0] == 404, bad
            assert (await c("POST", "/"))[0] == 404
    go(t())


def test_oberflaeche_nutzt_nur_textcontent():
    """DNS-Namen kommen von außen – sie dürfen nie als HTML in die Seite. innerHTML nur
    im svg()-Helfer mit festen Zeichenketten; keine Inline-Skripte/-Styles im HTML (CSP)."""
    js = (UI / "app.js").read_text(encoding="utf-8")
    assert js.count("innerHTML") == 1 and "t.innerHTML = html" in js
    for call in re.findall(r"svg\((.*?)\)", js):
        assert call.startswith("'<svg"), call
    assert "eval(" not in js and "new Function" not in js and "document.write" not in js
    html = (UI / "index.html").read_text(encoding="utf-8")
    assert "<script>" not in html and "style=" not in html and "onclick" not in html
    # nichts von fremden Servern – einzige Ausnahme: der Pflicht-Link der GeoIP-Quelle (CC BY 4.0),
    # ein normaler Link, der nichts nachlädt
    assert js.count('href: "https://db-ip.com"') == 1
    doh = 'const DOH_EXAMPLE = "https://dns.quad9.net/dns-query";'    # Beispieltext fürs Upstream-Feld
    assert js.count(doh) == 1 and not any(f"{a}: DOH_EXAMPLE" in js for a in ("href", "src", "action"))
    rest = (html + js).replace('href: "https://db-ip.com"', "").replace(doh, "")
    assert "http://" not in rest and "https://" not in rest


def test_async_funktionen_werden_aufgerufen():
    """„await karte“ statt „await karte()“ schreibt den Quelltext der Funktion in die Seite (Cache-Seite, 0.1.349–0.1.358)."""
    js = (UI / "app.js").read_text(encoding="utf-8")
    names = set(re.findall(r"async function (\w+)", js))
    assert "cacheSettingsCard" in names
    assert not [n for n in re.findall(r"\bawait (\w+)\s*[,;)\]]", js) if n in names]


def test_ui_englisch():
    """Jeder deutsche Text der Oberfläche (app.js, HTML, Meldungen aus den Modulen) hat einen Eintrag in en.js,
    Platzhalter {} bleiben gleich viele; Übersetzer schreibt nur Text (kein innerHTML), lädt nichts von außen."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("i18n_keys", UI.parent.parent / "contrib" / "tools" / "i18n_keys.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    en = mod.load_en()
    miss = mod.missing()
    assert not miss, f"{len(miss)} Texte ohne Übersetzung (python3 contrib/tools/i18n_keys.py): {miss[:10]}"
    bad = [k for k, v in en.items() if not isinstance(v, str) or not v.strip() or k.count("{}") != v.count("{}")]
    assert not bad, bad[:10]
    for f in ("i18n.js", "en.js"):
        t = (UI / f).read_text(encoding="utf-8")
        assert "innerHTML" not in t and "eval(" not in t and "new Function" not in t, f
    for f in ("index.html", "embed.html", "view.html"):
        h = (UI / f).read_text(encoding="utf-8")
        assert h.index("en.js") < h.index("i18n.js") < h.index("app.js"), f


def test_rhiza_status(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            srv.selftest = (selftest.SelftestResult(selftest.OK, ["a: echt (16 ms)"]), time.time())
            await _traffic(srv)
            st, d, _ = await c("GET", "/api/rhiza/status")
            assert st == 200 and d["selftest"]["status"] == "OK" and d["blocking"]["enabled"] is True
            assert d["cache"]["entries"] > 0 and d["features"]["qname_minimization"] is True
            assert d["filter"]["rules"] == 2 and d["server"]["blocked"] == 2 and d["resolver"]["client"] > 0
            assert d["features"]["query_log"] is True and d["now"] >= d["started"]
    go(t())


def test_queries_nach_rhiza_status(tmp_path):
    async def t():
        async with api_setup(tmp_path) as (srv, c):
            await _traffic(srv)
            st, d, _ = await c("GET", "/api/queries?rhiza_status=blocked,service")
            assert st == 200 and {q["rhiza"]["status"] for q in d["queries"]} == {"blocked"}
            st, d, _ = await c("GET", "/api/queries?rhiza_status=upstream,cache")
            assert {q["rhiza"]["status"] for q in d["queries"]} <= {"upstream", "cache"} and d["queries"]
            assert (await c("GET", "/api/queries?rhiza_status=quatsch"))[0] == 400
    go(t())


def test_uebersicht_rein_raus():
    """„Meist aufgerufen“ zeigt rein : raus (rhiza_out) – der Aufruf muss den Schalter wirklich setzen."""
    js = (UI / "app.js").read_text(encoding="utf-8")
    assert 'topDomainsCard("Meist aufgerufen", topA.domains, null, "fill-ok", true)' in js
    assert "x.rhiza_out" in js and '"&sort=out"' in js and 'sortBtn("out"' in js


def test_weltkarte_einbetten(tmp_path):
    """Einstellungen → Einbetten: view.html mit Lese-Schlüssel – nur Weltkarte/Erdkugel lesen, sonst nichts."""
    from tests.test_api import PW, PW_HASH

    async def t():
        async with api_setup(tmp_path, settings_db=str(tmp_path / "s.db"), api_password_hash=PW_HASH) as (srv, c):
            st, body, h = await c("GET", "/view.html")
            assert st == 200 and b'data-embed="view"' in body
            assert "frame-ancestors *" in h["content-security-policy"] and "x-frame-options" not in h
            st, body, h = await c("GET", "/")
            assert "frame-ancestors 'none'" in h["content-security-policy"] and h["x-frame-options"] == "DENY"
            assert (await c("GET", "/api/rhiza/geo?mode=dns", headers={"X-Rhiza-View": "x"}))[0] == 401
            st, d, _ = await c("POST", "/api/auth", {"password": PW})
            c.sid = d["session"]["sid"]
            st, e, _ = await c("GET", "/api/rhiza/embed")
            assert st == 200 and e["enabled"] is False and e["key"] == ""
            st, e, _ = await c("PUT", "/api/rhiza/embed", {"enabled": True})
            key = e["key"]
            assert st == 200 and e["enabled"] and len(key) >= 30 and e["path"] == "/view.html"
            c.sid = None
            v = {"X-Rhiza-View": key}
            st, d, _ = await c("GET", "/api/rhiza/geo?mode=dns", headers=v)
            assert st == 200 and d["editable"] is False and all("except" not in x for x in d["countries"])
            assert (await c("GET", "/api/rhiza/globe", headers=v))[0] == 200
            for m, path in [("PUT", "/api/rhiza/geo"), ("GET", "/api/rhiza/status"), ("GET", "/api/rhiza/embed"),
                            ("GET", "/api/queries"), ("PUT", "/api/rhiza/embed")]:
                assert (await c(m, path, {"blocked": ["RU"]} if m == "PUT" else None, headers=v))[0] == 401, path
            assert srv.geo_blocked == set()
            st, d, _ = await c("POST", "/api/auth", {"password": PW})
            c.sid = d["session"]["sid"]
            st, e, _ = await c("PUT", "/api/rhiza/embed", {"new_key": True})
            assert e["key"] != key
            await c("PUT", "/api/rhiza/embed", {"enabled": False})
            c.sid = None
            assert (await c("GET", "/api/rhiza/geo?mode=dns", headers={"X-Rhiza-View": e["key"]}))[0] == 401
    go(t())


def test_hilfe_springt_in_die_anleitung(tmp_path):
    """„? Hilfe“ öffnet anleitung.pdf#<Sprungmarke>: jede Marke aus HELP muss als {#id} in der Anleitung stehen,
    jede Seite des Menüs eine Marke haben, und das PDF wird ausgeliefert (ohne CSP – sonst geht der Betrachter nicht)."""
    js = (UI / "app.js").read_text(encoding="utf-8")
    block = js[js.index("const HELP = {"):js.index("};", js.index("const HELP = {"))]
    help_ = dict(re.findall(r'(\w+): "([a-z0-9-]+)"', block))
    md = (UI.parent.parent / "docs" / "anleitung.md").read_text(encoding="utf-8")
    ids = set(re.findall(r"^#+ .*\{#([a-z0-9-]+)\}\s*$", md, re.M))
    assert set(help_.values()) <= ids, set(help_.values()) - ids
    html = (UI / "index.html").read_text(encoding="utf-8")
    assert set(re.findall(r'data-page="(\w+)"', html)) <= set(help_), "Menüpunkt ohne Hilfe-Sprungmarke"
    assert (UI / "anleitung.pdf").read_bytes()[:5] == b"%PDF-"
    # Rechtsklick „Hilfe zu …“: hilfe.json passt zu den Seiten und zu Teil 7 (sonst PDF neu bauen)
    import json
    hilfe = json.loads((UI / "hilfe.json").read_text(encoding="utf-8"))
    assert set(hilfe["pages"]) <= set(help_) and len(hilfe["pages"]) >= 13
    teil7 = (UI.parent.parent / "docs" / "einstellungen.md").read_text(encoding="utf-8")
    first = {re.sub(r"[`*\\]", "", r.split("|")[1]).strip() for r in teil7.splitlines() if r.startswith("| ")}
    for pg in hilfe["pages"].values():
        assert pg["fields"] and all(f[0] in first for f in pg["fields"]), pg["sec"]

    async def t():
        async with api_setup(tmp_path) as (srv, c):
            st, body, h = await c("GET", "/anleitung.pdf")
            assert st == 200 and h["content-type"] == "application/pdf" and body[:5] == b"%PDF-"
            assert "content-security-policy" not in h and h["x-content-type-options"] == "nosniff"
            st, body, h = await c("GET", "/hilfe.json")
            assert st == 200 and h["content-type"] == "application/json" and "pages" in body
    go(t())
