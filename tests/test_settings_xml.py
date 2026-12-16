"""Einstellungen als XML (18.11.2026): Umwandlung, Übernahme der alten settings.db, OPNsense-config.xml mit Schreib-Skript."""

import json
import os
import sqlite3
import stat
import sys
import textwrap
import time
import xml.etree.ElementTree as ET

import pytest

from rhiza.settings import Settings, SettingsError
from rhiza.xmlstore import _LISTTAGS, dump, parse

TRICKY = {
    "text": "||a.example^\n@@||b.example^\n  eingerückt  \n",
    "leer": "", "nichts": None, "ja": True, "nein": False, "zahl": 42, "neg": -3, "komma": 0.1, "gross": 1.7e9,
    "cr": "a\r\nb", "steuer": "x\x01y", "umlaut": "Größe – „Zitat“ <&>",
    "ips": {"192.168.5.161": {"lists_except": ["https://x.example/a?b=1&c=2"]}, "client:10.0.0.1": "x", "xml": 1, "e": 2, "i": 3},
    "liste": [1, "2", None, [], {}, [[]]], "leer_d": {}, "leer_l": [],
}


def test_xml_hin_und_zurueck():
    raw = dump({"kv": TRICKY}, "r1")
    doc, rev = parse(ET.fromstring(raw))
    assert rev == "r1" and doc == {"kv": TRICKY}
    assert b" t=" not in raw and b" k=" not in raw                                  # keine Attribute
    assert b"<k>192.168.5.161</k>" in raw and b"<text>||a.example^" in raw and b"<zahl.i>42</zahl.i>" in raw


# --- OPNsense-Altseiten: write_config() speichert die GANZE config.xml über Config::toArray(listtags()) und
# fromArray(). Nachbau von OPNsense 26.1 (mvc/app/library/OPNsense/Core/Config.php), gegen echtes PHP geprüft.

def _append(d, v):
    d[max([k for k in d if isinstance(k, int)], default=-1) + 1] = v


def php_to_array(node, force=_LISTTAGS):
    r = {}
    if node.attrib:
        r["@attributes"] = dict(node.attrib)
    for c in node:
        n = c.tag
        if len(c):
            tmp = php_to_array(c, force)
            if n in r:
                old = r[n]
                if not isinstance(old, dict) or not old or not isinstance(next(iter(old)), int):
                    r[n] = {0: old}
                _append(r[n], tmp)
            elif n in force:
                r[n] = {0: tmp}
            else:
                r[n] = tmp
        else:
            text = c.text or ""
            if n in r:
                if not isinstance(r[n], dict):
                    r[n] = {0: r[n]}
                _append(r[n], text)
            else:
                if n in force:
                    r[n] = {0: text} if text.strip() else {}
                else:
                    r[n] = text
                if c.attrib:
                    r[n + "@attributes"] = dict(c.attrib)
    return r


def php_from_array(src, node, parent=None):
    for k, v in src.items():
        if k == "@attributes":
            node.attrib.update(v)
            continue
        if isinstance(k, str) and "@attributes" in k:
            first = node.find(k.replace("@attributes", ""))
            if first is not None:
                first.attrib.update(v)
            continue
        if isinstance(k, int):
            child = ET.SubElement(node, parent)
        elif isinstance(v, dict) and v and isinstance(next(iter(v)), int):
            child = node
        else:
            child = ET.SubElement(node, k)
        if isinstance(v, dict):
            php_from_array(v, child, k)
        else:
            child.text = v


def legacy_save(el):
    out = ET.Element("r")
    php_from_array(php_to_array(ET.fromstring(b"<r>" + ET.tostring(el) + b"</r>")), out)
    return out[0]


REAL = {
    "kv": {"rules": "", "target_rules": {"standard": "||a.example^", "group:3": "", "client:192.168.5.161": "@@||b^"},
           "config": {"allow": ["192.168.0.0/16"], "rule": "x", "item": ""}, "item": "", "group": [], "key": "",
           "services": {"blocked": ["youtube"], "known": None, "auto": {}},
           "service_times": {"youtube": [{"target": "all", "pause": {"mon": ["08:00-12:00"]}}]},
           "geo": {"blocked": {"RU": {"since": 1.5}}, "home": None}},
    "lists": [{"id": 1, "address": "https://l.example/a.txt", "enabled": True, "comment": "", "added": 1.5, "name": ""}],
    "groups": [{"id": 7, "name": "Kinder", "members": ["192.168.27.0/24"], "data": {}, "added": 2.5}],
    "rewrites": [],
}


@pytest.mark.parametrize("doc", [{"kv": TRICKY}, REAL], ids=["knifflig", "echt"])
def test_xml_uebersteht_opnsense_altseiten(doc):
    root = ET.fromstring(dump(doc, "r9"))
    for _ in range(2):
        root = legacy_save(root)
    assert parse(root) == (doc, "r9")


def test_nachbau_zeigt_attribut_verlust():
    """Gegenprobe: mit Attributen an wiederholten Elementen (erste Fassung) ginge der Typ verloren."""
    el = ET.fromstring('<l><i t="int">1</i><i t="int">2</i></l>')
    assert [i.get("t") for i in legacy_save(el)] == ["int", None]


def make_old_db(path):
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE lists (id INTEGER PRIMARY KEY, address TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1,
                            comment TEXT NOT NULL DEFAULT '', added REAL NOT NULL);
        CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, members TEXT NOT NULL DEFAULT '[]',
                             data TEXT NOT NULL DEFAULT '{}', added REAL NOT NULL);
        CREATE TABLE rewrites (id INTEGER PRIMARY KEY, name TEXT NOT NULL, answer TEXT NOT NULL, targets TEXT NOT NULL,
                               enabled INTEGER NOT NULL DEFAULT 1, comment TEXT NOT NULL DEFAULT '', added REAL NOT NULL);
    """)
    db.execute("INSERT INTO lists VALUES (3, 'https://l.example/a.txt', 0, 'c', 1.5)")
    db.execute("INSERT INTO groups VALUES (7, 'Kinder', '[\"192.168.27.0/24\"]', '{\"services_except\": [\"youtube\"]}', 2.5)")
    db.execute("INSERT INTO rewrites VALUES (2, 'nas.test', '{\"type\": \"ip\", \"values\": [\"192.0.2.7\"]}', '[\"all\"]', 1, '', 3.5)")
    for k, v in (("rules", "123"), ("geo", json.dumps({"blocked": {"RU": {"since": 1.0}}, "home": None})),
                 ("netcup_backup", json.dumps({"x.de": [{"records": []}]})), ("shared_cache", "false")):
        db.execute("INSERT INTO kv VALUES (?, ?)", (k, v))
    db.commit()
    db.close()


def test_alte_settings_db_wird_uebernommen(tmp_path):
    p = str(tmp_path / "settings.db")
    make_old_db(p)
    st = Settings(p)
    assert os.path.exists(tmp_path / "settings.xml") and stat.S_IMODE(os.stat(tmp_path / "settings.xml").st_mode) == 0o600
    assert st.lists() == [{"id": 3, "address": "https://l.example/a.txt", "enabled": False, "comment": "c", "added": 1.5, "name": ""}]
    assert st.group(7)["services_except"] == ["youtube"] and st.group(7)["members"] == ["192.168.27.0/24"]
    assert st.rewrite(2)["answer"]["values"] == ["192.0.2.7"]
    assert st.rules_text() == "123" and st.shared_cache() is False and "RU" in st.geo()["blocked"]
    assert st.netcup_backups("x.de") == [{"records": []}]                  # seit 06.12.2026 im XML
    assert b"netcup_backup" in (tmp_path / "settings.xml").read_bytes()
    # neue IDs zählen hinter den alten weiter
    assert st.add_group("Gäste", [])["id"] == 8 and st.add_list("https://m.example/b.txt")["id"] == 4
    # zweiter Start: liest das XML, die alte Datei bleibt liegen
    st2 = Settings(p)
    assert [g["name"] for g in st2.groups()] == ["Kinder", "Gäste"] and os.path.exists(p)
    with pytest.raises(SettingsError):
        st2.add_group("Kinder", [])
    with pytest.raises(SettingsError):
        st2.add_lists([{"address": "https://n.example/x"}, {"address": "https://n.example/x"}])


def test_andere_prozesse_folgen_der_datei(tmp_path):
    p = str(tmp_path / "s.db")
    a, b = Settings(p), Settings(p)
    v = b.data_version()
    a.set_blocking(False, None)
    assert a.data_version() == 0                       # eigene Änderung zählt nicht
    assert b.data_version() == v + 1 and b.blocking() == {"on": False, "until": None}
    assert b.data_version() == v + 1                   # nur einmal


WRITER = textwrap.dedent('''\
    import sys, os, xml.etree.ElementTree as ET
    cfg = sys.argv[1]
    frag = ET.fromstring(sys.stdin.buffer.read())
    if frag.tag != "settings":
        sys.exit("kein <settings>")
    tree = ET.parse(cfg); root = tree.getroot()
    node = root.find("OPNsense") or ET.SubElement(root, "OPNsense")
    rh = node.find("rhiza")
    if rh is None:
        rh = ET.SubElement(node, "rhiza")
    old = rh.find("settings")
    if old is not None:
        rh.remove(old)
    rh.append(frag)
    tree.write(cfg + ".neu", encoding="utf-8", xml_declaration=True); os.replace(cfg + ".neu", cfg)
''')


def fake_opnsense(tmp_path):
    cfg = tmp_path / "config.xml"
    cfg.write_text('<?xml version="1.0"?>\n<opnsense><system><hostname>fw</hostname></system>'
                   '<OPNsense><rhiza><general><enabled>1</enabled></general></rhiza></OPNsense></opnsense>\n')
    py = tmp_path / "writer.py"
    py.write_text(WRITER)
    sh = tmp_path / "writer.sh"
    sh.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py}" "{cfg}"\n')
    sh.chmod(0o755)
    return str(cfg), str(sh)


def test_opnsense_config_xml(tmp_path):
    cfg, writer = fake_opnsense(tmp_path)
    old = str(tmp_path / "settings.db")
    make_old_db(old)
    main = Settings(old, config_xml=cfg, writer=writer)              # übernimmt die alte settings.db -> config.xml
    assert main.flush(10)
    root = ET.parse(cfg).getroot()
    assert root.find("system/hostname").text == "fw" and root.find("OPNsense/rhiza/general/enabled").text == "1"
    node = root.find("OPNsense/rhiza/settings")
    assert node is not None and node.find("groups.l/i/name").text == "Kinder"
    assert not os.path.exists(tmp_path / "settings.xml")            # keine eigene Datei im OPNsense-Modus

    helper = Settings(old, config_xml=cfg, writer=writer)           # liest die config.xml, übernimmt nichts doppelt
    assert [g["name"] for g in helper.groups()] == ["Kinder"]
    v = helper.data_version()
    main.add_group("Gäste", ["192.168.24.0/24"])
    assert [g["name"] for g in main.groups()] == ["Kinder", "Gäste"]   # sofort im Speicher
    assert main.flush(10)
    assert helper.data_version() == v + 1 and [g["name"] for g in helper.groups()] == ["Kinder", "Gäste"]
    assert main.data_version() == 0                                 # eigener Stand lädt nicht neu

    # andere OPNsense-Änderung (Firewall): Datei neu, unser Knoten gleich -> nichts übernommen
    t = ET.parse(cfg); t.getroot().find("system/hostname").text = "fw2"; t.write(cfg)
    os.utime(cfg, ns=(time.time_ns() + 10**9,) * 2)
    assert main.data_version() == 0 and helper.data_version() == v + 1

    # Sicherung wiederhergestellt (alter Stand von außen) -> alle übernehmen
    t = ET.parse(cfg)
    rh = t.getroot().find("OPNsense/rhiza")
    rh.remove(rh.find("settings"))
    doc_old, _ = parse(node)
    rh.append(ET.fromstring(ET.tostring(node)))       # Sicherung = früherer eigener Stand (rev, den main selbst schrieb)
    t.write(cfg)
    os.utime(cfg, ns=(time.time_ns() + 2 * 10**9,) * 2)
    assert main.data_version() == 1 and [g["name"] for g in main.groups()] == ["Kinder"]
    assert helper.data_version() == v + 2 and [g["name"] for g in helper.groups()] == ["Kinder"]


def test_opnsense_schreiben_schlaegt_fehl(tmp_path, caplog):
    cfg, _ = fake_opnsense(tmp_path)
    bad = tmp_path / "bad.sh"
    bad.write_text("#!/bin/sh\necho gesperrt >&2\nexit 3\n")
    bad.chmod(0o755)
    st = Settings(str(tmp_path / "s.db"), config_xml=cfg, writer=str(bad))
    st.set_rules_text("||x.example^")
    assert st.rules_text() == "||x.example^"                         # im Speicher gilt es
    time.sleep(0.8)
    assert not st.flush(0.1) and "Exit 3" in st.status()["error"] and "gesperrt" in st.status()["error"]
    assert ET.parse(cfg).getroot().find("OPNsense/rhiza/settings") is None


# ---------------------------------------------------------------- alles in die config.xml (06.12.2026)
class Recorder:
    """Ersatz für OpnsenseStore: merkt sich jeden Schreibvorgang und ob er leise war."""
    sync = False

    def __init__(self):
        self.saves = []

    def save(self, data, quiet=False):
        self.saves.append(quiet)

    def version(self):
        return None

    def load(self):
        return None


def test_leise_nur_fuer_laufzeit_stand(tmp_path):
    st = Settings(str(tmp_path / "s.db"))
    st.store = rec = Recorder()
    st.set_anomaly_state({"known_macs": ["aa:bb:cc:dd:ee:ff"], "saved_at": 1.0})
    assert st.flush(5) and rec.saves == [True]                                    # Zustand: ohne Verlaufseintrag
    st.set_netcup({"customer": "1"})
    assert st.flush(5) and rec.saves[-1] is False                                 # Einstellung: normal
    st.set_anomaly_state({"saved_at": 2.0})
    st.set_netcup({"customer": "2"})                                             # beides vor dem Schreiben -> normal
    assert st.flush(5) and rec.saves[-1] is False


def test_toml_wandert_in_die_config_xml(tmp_path):
    from rhiza import sysconfig
    from rhiza.config import Config
    toml = tmp_path / "rhiza.toml"
    db = tmp_path / "settings.db"
    toml.write_text(textwrap.dedent(f"""\
        listen = ["127.0.0.1:5300"]
        dns_processes = 2
        settings_db = "{db}"
        [api]
        api_listen = ["127.0.0.1:8053"]
        api_password_hash = "pbkdf2_sha256$1000$abc$def"
        [forward_zones]
        "fritz.box" = ["192.0.2.1"]
        """))
    cfg = Config.load(str(toml))
    st = Settings(str(db))
    assert sysconfig.take_over_toml(cfg, st, str(toml)) == 5
    vals = st.toml_values()
    assert vals["listen"] == ["127.0.0.1:5300"] and vals["forward_zones"] == {"fritz.box": ["192.0.2.1"]}
    assert "settings_db" not in vals
    text = toml.read_text()
    assert "listen" not in text and "password" not in text and f'settings_db = "{db}"' in text
    assert stat.S_IMODE(os.stat(toml).st_mode) == 0o600
    bak = [p for p in os.listdir(tmp_path) if p.startswith("rhiza.toml.bak-")]
    assert len(bak) == 1 and stat.S_IMODE(os.stat(tmp_path / bak[0]).st_mode) == 0o600
    # neuer Start: TOML nur Startpfade + Werte aus dem XML = alles wie vorher
    cfg2 = Config.load(str(toml))
    sysconfig.apply_toml(cfg2, Settings(str(db)).toml_values())
    assert (cfg2.listen, cfg2.dns_processes, cfg2.api_listen, cfg2.api_password_hash, cfg2.forward_zones) == \
        (cfg.listen, cfg.dns_processes, cfg.api_listen, cfg.api_password_hash, cfg.forward_zones)
    # später wieder etwas in die TOML (install.sh, von Hand) -> beim nächsten Start dazu
    with open(toml, "a") as fh:
        fh.write('dns_processes = 3\n')
    assert sysconfig.take_over_toml(Config.load(str(toml)), st, str(toml)) == 1
    assert st.toml_values()["dns_processes"] == 3 and st.toml_values()["listen"] == ["127.0.0.1:5300"]
    assert sysconfig.take_over_toml(Config.load(str(toml)), st, str(toml)) == 0      # nichts mehr drin


def test_zertifikat_in_der_config_xml(tmp_path):
    from rhiza import sysconfig
    from rhiza.config import Config
    db = tmp_path / "settings.db"
    cfg = Config(settings_db=str(db))
    st = Settings(str(db))
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls" / "fullchain.pem").write_bytes(b"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n")
    sysconfig.sync_tls_files(cfg, st)                                             # vorher nur auf der Platte
    assert "AAA" in st.tls_files()["fullchain.pem"]
    st.set_tls_file("privkey.pem", b"-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----\n")
    os.unlink(tmp_path / "tls" / "fullchain.pem")                                 # z. B. neue Hardware
    sysconfig.sync_tls_files(cfg, Settings(str(db)))
    for n, want in (("fullchain.pem", b"AAA"), ("privkey.pem", b"BBB")):
        p = tmp_path / "tls" / n
        assert want in p.read_bytes() and stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_auffaellig_stand_in_der_config_xml(tmp_path):
    from rhiza.anomaly import Watch
    st = Settings(str(tmp_path / "s.db"))
    now = [1000.0]
    path = str(tmp_path / "anomaly.json")
    w = Watch(None, path, settings=st, clock=lambda: now[0])
    w.state["known_macs"] = ["aa:bb:cc:dd:ee:01"]
    w._save()                                                                     # erste Kopie sofort
    assert st.anomaly_state()["known_macs"] == ["aa:bb:cc:dd:ee:01"]
    w.state["known_macs"].append("aa:bb:cc:dd:ee:02")
    now[0] += 60
    w._save()                                                                     # < 10 min: nur die Datei
    assert len(st.anomaly_state()["known_macs"]) == 1 and w._dirty_settings
    now[0] += 600
    w._save()
    assert len(st.anomaly_state()["known_macs"]) == 2
    os.unlink(path)                                                               # Datei weg (neue Hardware)
    w2 = Watch(None, path, settings=Settings(str(tmp_path / "s.db")), clock=lambda: now[0])
    assert w2.state["known_macs"] == ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]
