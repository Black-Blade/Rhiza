"""Rhizas Zertifikat für die OPNsense-Oberfläche (webguicert.py, webgui_cert.php): umstellen, erneuern, zurück bei Fehler."""
import asyncio
import base64
import fcntl
import json
import os
import shutil
import ssl
import subprocess
import sys
import time
import types
import xml.etree.ElementTree as ET

import pytest

from rhiza import webguicert as wg
from rhiza.settings import Settings
from rhiza.xmlstore import run_writer

PHP = os.path.join(os.path.dirname(__file__), "..", "contrib/os-rhiza/src/opnsense/scripts/OPNsense/Rhiza/webgui_cert.php")


def make_cert(d, name, *hosts, days=90):
    c, k = os.path.join(d, name + ".crt"), os.path.join(d, name + ".key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days), "-keyout", k, "-out", c, "-subj", f"/CN={hosts[0]}",
                    "-addext", "subjectAltName=" + ",".join("DNS:" + h for h in hosts)], check=True, capture_output=True)
    return open(c, "rb").read(), open(k, "rb").read()


class Firewall:
    """OPNsense im Kleinen: config.xml + Weboberfläche, die ihr Zertifikat nur beim Neustart liest."""

    def __init__(self, tmp, cert):
        self.xml, self.tmp, self.srv, self.port = os.path.join(tmp, "config.xml"), str(tmp), None, 0
        self.restarts, self.writes, self.broken = 0, [], set()      # broken: damit antwortet die Oberfläche nicht
        self.cert0, self.faults, self.dead, self.lock = cert, [], False, None

    async def start(self):
        await self.serve(*self.cert0)
        b = lambda x: base64.b64encode(x).decode()                  # noqa: E731
        with open(self.xml, "w") as fh:
            fh.write(f"""<?xml version="1.0"?>
<opnsense><system><hostname>fw</hostname><domain>localdomain</domain><webgui><protocol>https</protocol><port>{self.port}</port>
<ssl-certref>66aa</ssl-certref><althostnames>fw.example.de</althostnames></webgui></system>
<cert uuid="u1"><refid>66aa</refid><descr>Web GUI TLS certificate</descr><caref/><crt>{b(self.cert0[0])}</crt><prv>{b(self.cert0[1])}</prv></cert></opnsense>""")

    async def serve(self, crt, key):
        c, k = os.path.join(self.tmp, "gui.crt"), os.path.join(self.tmp, "gui.key")
        open(c, "wb").write(crt)
        open(k, "wb").write(key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(c, k)

        async def page(r, w):
            try:
                await r.readline()
                w.write(b"HTTP/1.1 500 x\r\n\r\n" if wg.leaf_digest(crt) in self.broken else b"HTTP/1.1 200 OK\r\n\r\n")
                await w.drain()
            except OSError:
                pass
            w.close()
        self.srv = await asyncio.start_server(page, "127.0.0.1", self.port, ssl=ctx)
        self.port = self.srv.sockets[0].getsockname()[1]

    def state(self):
        r = ET.parse(self.xml).getroot()
        return r.findtext("system/webgui/ssl-certref"), {c.findtext("refid"): (base64.b64decode(c.findtext("crt")), base64.b64decode(c.findtext("prv")))
                                                         for c in r.findall("cert")}

    async def exec(self, args, data=b"", until=False):
        if args[0] == wg.CONFIGCTL:
            assert args[1:] == ["webgui", "restart"]
            self.restarts += 1
            self.srv.close()
            ref, certs = self.state()
            if not self.dead:
                await self.serve(*certs[ref])
            return b""
        assert until                                               # jedes Speichern mit Frist
        fault = self.faults.pop(0) if self.faults else ""
        if fault == "nichts":                                      # Fehler, nichts gespeichert
            raise wg.Problem("OPNsense: Exit 3")
        d = json.loads(data)
        self.writes.append(d)
        t = ET.parse(self.xml)
        r = t.getroot()
        cert = next((c for c in r.findall("cert") if c.findtext("refid") == d["ref"]), None)
        if d["entry"]:
            if cert is None:
                cert = ET.SubElement(r, "cert")
                for k in ("refid", "crt", "prv"):
                    ET.SubElement(cert, k)
                cert.find("refid").text = d["ref"]
            for k in ("crt", "prv"):
                cert.find(k).text = base64.b64encode(d["entry"][k].encode("latin-1")).decode()
        if d["use"] is not None:
            assert d["use"] in self.state()[1] or d["use"] == d["ref"]
            r.find("system/webgui/ssl-certref").text = d["use"]
        if d["remove"] and cert is not None and r.findtext("system/webgui/ssl-certref") != d["ref"]:
            r.remove(cert)
        t.write(self.xml)
        if fault == "doch":                                        # zu langsam: Rhiza gibt auf, gespeichert ist es trotzdem
            raise wg.Problem("OPNsense: keine Antwort nach 60 s")
        if fault == "gesperrt":                                    # … und die config.xml ist auch danach noch gesperrt
            self.lock = open(self.xml, "rb")
            fcntl.flock(self.lock, fcntl.LOCK_EX)
            raise wg.Problem("OPNsense: keine Antwort nach 60 s")
        return b"{}"


def rig(tmp_path, old):
    data = tmp_path / "data"
    (data / "tls").mkdir(parents=True)
    st = Settings(str(data / "settings.db"))
    st.set_tls(dict(st.tls(), cert_path=str(data / "tls/fullchain.pem"), key_path=str(data / "tls/privkey.pem")))
    fw = Firewall(str(tmp_path), old)
    srv = types.SimpleNamespace(settings=st, cfg=types.SimpleNamespace(settings_db=str(data / "settings.db"), unbound_config_xml=fw.xml))

    def new():
        w = wg.WebguiCert(srv, script=PHP)
        w._exec, w.wait, w.pause = fw.exec, 0.3, 0.02
        return w

    def put(pair):
        (data / "tls/fullchain.pem").write_bytes(pair[0])
        (data / "tls/privkey.pem").write_bytes(pair[1])
    return fw, st, new, put


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = str(tmp_path_factory.mktemp("certs"))
    return {"old": make_cert(d, "old", "fw.localdomain"), "a": make_cert(d, "a", "example.de", "*.example.de"),
            "b": make_cert(d, "b", "example.de", "*.example.de"), "fremd": make_cert(d, "fremd", "example.org")}


def test_umstellen_erneuern_ausschalten(tmp_path, certs):
    async def main():
        fw, st, new, put = rig(tmp_path, certs["old"])
        await fw.start()
        put(certs["a"])
        w = new()
        assert (await w.run())["ok"] is None and fw.writes == []                        # Vorgabe aus: nichts passiert
        v = await w.view()
        assert v["available"] and not v["enabled"] and v["urls"] == [f"https://fw.example.de:{fw.port}"]
        w.enable(True)
        s = await w.run()
        assert s["ok"] and fw.restarts == 1 and not os.path.exists(w.undo_file)
        ref, entries = fw.state()
        assert ref == wg.REF and entries[wg.REF] == certs["a"] and entries["66aa"] == certs["old"]
        assert await w._served(fw.port) == wg.leaf_digest(certs["a"][0])
        assert st.webgui_cert() == {"enabled": True, "applied": True, "previous": "66aa", "failed": None}
        await w.run()
        await new().run()                                                               # auch nach einem Neustart von Rhiza: nichts zu tun
        assert fw.restarts == 1
        put(certs["b"])                                                                 # Erneuerung: derselbe Eintrag
        assert (await w.run())["ok"] and fw.restarts == 2
        assert fw.state()[1] == {"66aa": certs["old"], wg.REF: certs["b"]} and st.webgui_cert()["previous"] == "66aa"
        w.enable(False)
        assert (await w.run())["ok"] is None and fw.restarts == 3
        assert fw.state() == ("66aa", {"66aa": certs["old"]}) and await w._served(fw.port) == wg.leaf_digest(certs["old"][0])
        assert st.webgui_cert() == {"enabled": False, "applied": False, "previous": "", "failed": None}
    asyncio.run(main())


def test_antwortet_nicht_dann_zurueck(tmp_path, certs, caplog):
    async def main():
        fw, st, new, put = rig(tmp_path, certs["old"])
        await fw.start()
        put(certs["a"])
        fw.broken = {wg.leaf_digest(certs["a"][0])}
        w = new()
        w.enable(True)
        s = await w.run()
        assert s["ok"] is False and "das alte ist wieder eingestellt" in s["error"] and fw.restarts == 2
        assert fw.state() == ("66aa", {"66aa": certs["old"]}) and await w._served(fw.port, page=True) == wg.leaf_digest(certs["old"][0])
        await w.run()
        assert fw.restarts == 2                                                         # nicht jede Minute neu versuchen
        put(certs["b"])                                                                 # nächstes Zertifikat: neuer Versuch
        assert (await w.run())["ok"] and fw.state()[0] == wg.REF
        fw.broken = {wg.leaf_digest(certs["a"][0])}                                     # Erneuerung geht schief -> Inhalt von vorher
        put(certs["a"])
        assert (await w.run())["ok"] is False
        assert fw.state()[1][wg.REF] == certs["b"] and await w._served(fw.port, page=True) == wg.leaf_digest(certs["b"][0])
        fw.broken = set()
        w.enable(False)                                                                 # aus + ein = neuer Versuch, Weg zurück bleibt
        w.enable(True)
        assert (await w.run())["ok"] and fw.state()[1][wg.REF] == certs["a"] and st.webgui_cert()["previous"] == "66aa"
        w.enable(False)
        await w.run()
        assert fw.state() == ("66aa", {"66aa": certs["old"]})
    asyncio.run(main())
    assert "stelle das alte wieder ein" in caplog.text and "PRIVATE" not in caplog.text


def test_rhiza_endet_mittendrin(tmp_path, certs):
    async def main():
        for broken in (False, True):
            t = tmp_path / str(broken)
            t.mkdir()
            fw, st, new, put = rig(t, certs["old"])
            await fw.start()
            put(certs["a"])
            w = new()
            w.enable(True)

            async def stop(*a):
                raise asyncio.CancelledError
            w._comes_up = stop                                                          # eingetragen und neu gestartet, dann Schluss
            with pytest.raises(asyncio.CancelledError):
                await w.run()
            assert fw.state()[0] == wg.REF and oct(os.stat(w.undo_file).st_mode & 0o777) == "0o600"
            fw.broken = {wg.leaf_digest(certs["a"][0])} if broken else set()
            w = new()
            s = await w.run()
            assert not os.path.exists(w.undo_file) and s["ok"] is (not broken)
            assert fw.state()[0] == ("66aa" if broken else wg.REF)
            if not broken:
                assert st.webgui_cert()["previous"] == "66aa" and fw.restarts == 1
    asyncio.run(main())


def test_notizzettel_der_ersten_fassung(tmp_path, certs):
    """Aktualisiert mitten in einer Umstellung von 0.1.417–0.1.426: deren Notizzettel hat weder „until“ noch „now“."""
    async def main():
        fw, st, new, put = rig(tmp_path, certs["old"])
        await fw.start()
        put(certs["a"])

        async def stop(*a):
            raise asyncio.CancelledError
        for on in (True, False):                                                        # beim Einschalten und beim Ausschalten
            w = new()
            w.enable(on)
            w._comes_up = stop
            with pytest.raises(asyncio.CancelledError):
                await w.run()
            d = json.load(open(w.undo_file))
            del d["until"], d["now"]
            json.dump(d, open(w.undo_file, "w"))
            w = new()
            s = await w.run()
            assert s["error"] is None and not os.path.exists(w.undo_file)
            assert fw.state()[0] == (wg.REF if on else "66aa") and st.webgui_cert()["applied"] is on
        assert list(fw.state()[1]) == ["66aa"]
        open(w.undo_file, "w").write("[]")                                              # Unsinn: weg damit
        assert (await new().run())["error"] is None and not os.path.exists(w.undo_file)
    asyncio.run(main())


def test_speichern_meldet_fehler_ist_aber_gespeichert(tmp_path, certs):
    """Die OPNsense braucht zu lange: Rhiza liest nach, was wirklich gespeichert ist, und kennt den Weg zurück weiter."""
    async def main():
        for broken in (False, True):
            t = tmp_path / str(broken)
            t.mkdir()
            fw, st, new, put = rig(t, certs["old"])
            await fw.start()
            put(certs["a"])
            fw.broken = {wg.leaf_digest(certs["a"][0])} if broken else set()
            w = new()
            w.enable(True)
            fw.faults = ["doch", "doch"] if broken else ["doch"]                        # auch das Zurückstellen meldet einen Fehler
            s = await w.run()
            assert s["ok"] is (not broken) and not os.path.exists(w.undo_file)
            if broken:
                assert "das alte ist wieder eingestellt" in s["error"] and fw.state() == ("66aa", {"66aa": certs["old"]})
            else:
                assert fw.state()[0] == wg.REF and st.webgui_cert()["previous"] == "66aa"
                w.enable(False)
                await w.run()
                assert fw.state() == ("66aa", {"66aa": certs["old"]})
            assert await w._served(fw.port, page=True) == wg.leaf_digest(certs["old"][0])
    asyncio.run(main())


def test_speichern_unklar_notizzettel_bleibt(tmp_path, certs, monkeypatch):
    async def main():
        monkeypatch.setattr(wg.time, "sleep", lambda s: None)
        for broken in (False, True):
            t = tmp_path / str(broken)
            t.mkdir()
            fw, st, new, put = rig(t, certs["old"])
            await fw.start()
            put(certs["a"])
            fw.broken = {wg.leaf_digest(certs["a"][0])} if broken else set()
            now = [1000.0]
            w = new()
            w.clock = lambda: now[0]
            w.enable(True)
            fw.faults = ["gesperrt"]
            assert "gesperrt" in (await w.run())["error"] and os.path.exists(w.undo_file) and fw.restarts == 0
            fw.lock.close()
            now[0] += 100
            s = await w.run()                                                           # nächster Durchgang bringt es zu Ende
            assert s["ok"] is (not broken) and not os.path.exists(w.undo_file)
            assert fw.state()[0] == ("66aa" if broken else wg.REF) and (broken or st.webgui_cert()["previous"] == "66aa")
            want = certs["old"] if broken else certs["a"]
            assert await w._served(fw.port, page=True) == wg.leaf_digest(want[0])
        # wirklich nichts gespeichert: nichts neu gestartet, kein Notizzettel
        t = tmp_path / "nichts"
        t.mkdir()
        fw, st, new, put = rig(t, certs["old"])
        await fw.start()
        put(certs["a"])
        w = new()
        w.enable(True)
        fw.faults = ["nichts"]
        assert "Exit 3" in (await w.run())["error"] and not os.path.exists(w.undo_file) and fw.restarts == 0
        assert (await w.run())["ok"]
    asyncio.run(main())


def test_zurueckstellen_klappt_erst_spaeter(tmp_path, certs):
    async def main():
        fw, st, new, put = rig(tmp_path, certs["old"])
        await fw.start()
        put(certs["a"])
        fw.broken = {wg.leaf_digest(certs["a"][0])}
        w = new()
        w.enable(True)
        fw.faults = ["", "nichts"]
        s = await w.run()
        assert "noch nicht wieder einstellen" in s["error"] and os.path.exists(w.undo_file) and fw.state()[0] == wg.REF
        s = await w.run()
        assert "das alte ist wieder eingestellt" in s["error"] and not os.path.exists(w.undo_file) and fw.state()[0] == "66aa"
        assert await w._served(fw.port, page=True) == wg.leaf_digest(certs["old"][0])
        w.enable(False)                                                                 # Oberfläche kommt gar nicht mehr hoch: ehrlich sagen
        w.enable(True)
        ex = fw.exec

        async def dying(args, data=b"", until=False):
            fw.dead = fw.dead or args[0] == wg.CONFIGCTL
            return await ex(args, data, until)
        w._exec = dying
        s = await w.run()
        assert "auch mit dem alten Zertifikat nicht" in s["error"] and os.path.exists(w.undo_file) and fw.state()[0] == "66aa"
        w._exec, fw.dead = ex, False
        s = await w.run()                                                               # wieder da: aufgeräumt, nicht gleich neu versucht
        assert not os.path.exists(w.undo_file) and fw.state()[0] == "66aa" and "lief mit diesem Zertifikat nicht" in s["error"]
        assert await w._served(fw.port, page=True) == wg.leaf_digest(certs["old"][0])
    asyncio.run(main())


def test_schreibskript_wird_nie_abgebrochen(tmp_path):
    """Mitten im Schreiben beendet bliebe eine halbe config.xml zurück – also weiterlaufen lassen, aber mit Frist."""
    out = tmp_path / "fertig"
    code = "import sys,time; sys.stdin.read(); print(sys.argv[2]); time.sleep(1.2); open(sys.argv[1],'w').write('ganz')"
    with pytest.raises(OSError, match="keine Antwort nach 0 s"):
        run_writer([sys.executable, "-c", code, str(out), "x"], b"y", wait=0.3)
    assert not out.exists()
    time.sleep(2)
    assert out.read_text() == "ganz"
    r = run_writer([sys.executable, "-c", "import sys; print(sys.argv[-1]); sys.exit(0)"], wait=20, until=True).decode()
    assert r.startswith("--until=") and 15 < int(r[8:]) - time.time() < 25
    with pytest.raises(OSError, match="Exit 3: kaputt"):
        run_writer([sys.executable, "-c", "import sys; sys.stderr.write('kaputt'); sys.exit(3)"], b"x" * 300_000)


def test_gruende_nichts_zu_tun(tmp_path, certs):
    async def main():
        fw, st, new, put = rig(tmp_path, certs["old"])
        await fw.start()
        w = new()
        w.enable(True)
        assert "gibt es nicht" in (await w.run())["error"]                              # Datei fehlt
        put((certs["a"][0], certs["b"][1]))
        assert "Schlüssel passt nicht" in (await w.run())["error"]
        put(certs["fremd"])
        assert "kein Name dieser OPNsense (fw.localdomain, fw.example.de)" in (await w.run())["error"] and (await w.view())["urls"] == []
        put(certs["a"])
        text = open(fw.xml).read()
        open(fw.xml, "w").write(text.replace("<protocol>https", "<protocol>http"))
        assert "ohne HTTPS" in (await w.run())["error"]
        open(fw.xml, "w").write(text.replace("<ssl-certref>66aa", "<ssl-certref>weg"))
        assert "kein gültiges Zertifikat ausgewählt" in (await w.run())["error"]
        open(fw.xml, "w").write(text)
        fw.srv.close()
        assert "antwortet gerade nicht" in (await w.run())["error"]
        assert fw.writes == [] and fw.restarts == 0
        await fw.serve(*certs["old"])
        assert (await w.run())["ok"]
        t = open(fw.xml).read()                                                         # von Hand ein anderes gewählt: so lassen
        open(fw.xml, "w").write(t.replace(f"<ssl-certref>{wg.REF}", "<ssl-certref>66aa"))
        n = len(fw.writes)
        assert "anderes Zertifikat ausgewählt" in (await w.run())["error"] and len(fw.writes) == n
        w.enable(False)
        await w.run()
        assert fw.state() == ("66aa", {"66aa": certs["old"]}) and fw.restarts == 1
        w.script = "/gibt/es/nicht"
        assert await w.view() == {"available": False}
    asyncio.run(main())


@pytest.mark.skipif(shutil.which("php") is None, reason="kein PHP")
def test_php_skript(tmp_path, certs):
    """Das echte Skript mit nachgebauter Config-Klasse: nur Rhizas Eintrag und die Auswahl ändern sich."""
    (tmp_path / "script").mkdir()
    xml, log = tmp_path / "config.xml", tmp_path / "log"
    (tmp_path / "script/load_phalcon.php").write_text("""<?php
namespace OPNsense\\Core;
class Config { static $i; public $x;
  static function getInstance() { return self::$i ?? self::$i = new Config(); }
  function lock() { $this->x = simplexml_load_file('%s'); } function unlock() {}
  function object() { return $this->x; }
  function save($r) { $this->x->asXML('%s'); file_put_contents('%s', $r['description'] . "\\n", FILE_APPEND); } }
""" % (xml, xml, log))
    xml.write_text("""<?xml version="1.0"?>
<opnsense><system><webgui><ssl-certref>66aa</ssl-certref></webgui></system><cert uuid="u1"><refid>66aa</refid><descr>alt &amp; gut</descr><crt>eA==</crt><prv>eA==</prv></cert>
<OPNsense><X><certs>66aa,77bb</certs></X></OPNsense></opnsense>""")

    def run(**d):
        p = subprocess.run(["php", "-d", f"include_path={tmp_path}", PHP, f"--until={time.time() + 60:.0f}"], input=json.dumps({"ref": wg.REF, "entry": None, "use": None, "remove": False, **d}).encode(),
                           capture_output=True)
        return p.returncode, (json.loads(p.stdout) if p.returncode == 0 else p.stderr.decode())
    ent = lambda n: {"crt": certs[n][0].decode(), "prv": certs[n][1].decode()}          # noqa: E731
    before = xml.read_text()
    for script, data in ((PHP, json.dumps({"ref": wg.REF, "entry": None, "use": "66aa", "remove": False})),
                         (PHP.replace("webgui_cert", "settings_write"), "<settings><rev>1</rev></settings>")):
        p = subprocess.run(["php", "-d", f"include_path={tmp_path}", script, f"--until={time.time() - 5:.0f}"], input=data.encode(), capture_output=True)
        assert p.returncode == 5 and xml.read_text() == before                          # Frist vorbei: nichts Altes mehr speichern
    assert run(entry={"crt": ent("a")["crt"], "prv": ent("b")["prv"]}, use=wg.REF)[0] == 2
    assert run(use="gibtsnicht1")[0] == 4 and run(ref="")[0] == 2 and xml.read_text() == before
    assert run(entry=ent("a"), use=wg.REF) == (0, {"changed": True, "removed": False})
    c = wg.read_config(str(xml))
    assert c["ref"] == wg.REF and c["certs"][wg.REF] == {"crt": certs["a"][0], "prv": certs["a"][1]} and c["certs"]["66aa"]["crt"] == b"x"
    uid = ET.parse(xml).getroot().findall("cert")[1].get("uuid")
    assert len(uid) == 36 and uid[14] == "4"
    assert run(entry=ent("a"), use=wg.REF) == (0, {"changed": False, "removed": False}) and log.read_text().count("\n") == 1
    assert run(entry=ent("b"), use=wg.REF)[1]["changed"] and ET.parse(xml).getroot().findall("cert")[1].get("uuid") == uid
    assert run(remove=True)[1]["removed"] is False                                      # noch ausgewählt -> bleibt
    xml.write_text(xml.read_text().replace("66aa,77bb", f"66aa,{wg.REF}"))
    assert run(use="66aa", remove=True)[1] == {"changed": True, "removed": False}       # jemand anderes benutzt ihn -> bleibt
    xml.write_text(xml.read_text().replace(f"66aa,{wg.REF}", "66aa"))
    assert run(remove=True)[1]["removed"] is True and list(wg.read_config(str(xml))["certs"]) == ["66aa"]
    assert "alt &amp; gut" in xml.read_text()
