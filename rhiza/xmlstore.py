"""Einstellungen als XML (18.11.2026).

Ein Dokument (dict/list/str/int/float/bool/None) <-> lesbares XML, **ohne Attribute**:

    <settings>
      <rev>…</rev><format>1</format>
      <kv>
        <rules>||werbung.example^</rules>
        <geo><blocked><RU><since.f>1762300000.0</since.f></RU></blocked><home.n/></geo>
        <client_extras><e><k>192.168.5.161</k><v><lists_except.l/></v></e></client_extras>
      </kv>
      <groups.l><i><id.i>1</id.i><name>Kinder</name>…</i></groups.l>
    </settings>

Zeichenkette ohne Endung, sonst .i .f .b .n .l .d (leeres dict) .x (base64: Steuerzeichen, \r). Schlüssel, die kein
XML-Name sind (IPs, „client:…“, Namen aus OPNsenses listtags()), stehen als <e><k>…</k><v…>…</v…></e>.
Warum keine Attribute: OPNsenses Altseiten (write_config) speichern die ganze config.xml über toArray/fromArray –
dabei gehen Attribute wiederholter Elemente verloren und gemischte Geschwister ändern die Reihenfolge
(tests/test_settings_xml.py bildet das nach).

Speicherorte:
  FileStore      eigene Datei (Datenordner, Tests, ohne OPNsense) – Schreiben atomar (tmp + rename), 0600.
  OpnsenseStore  Knoten OPNsense/rhiza/settings in /conf/config.xml. Lesen direkt (root darf), Schreiben nur über
                 OPNsense selbst (PHP-Skript mit Config-Sperre, Verlauf/Sicherung wie jede OPNsense-Änderung).
"""

from __future__ import annotations

import base64
import fcntl
import os
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

FORMAT = "1"
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\Z")
_BAD = re.compile("[\x00-\x08\x0b\x0c\x0d\x0e-\x1f￾￿]")
# Tags, die OPNsenses Altseiten (config.inc listtags()) immer als Liste lesen – leer wären sie dort weg
_LISTTAGS = frozenset("""acls alias aliasurl allowedip allowedhostname authserver bridged build_port_path ca cacert cert
    crl clone config container columnitem dhcp_ranges disk dnsserver dnsupdate domainoverrides element
    encryption-algorithm-option field fieldname gateway_item gateway_group gif gre group hash-algorithm-option hosts
    ifgroupentry igmpentry interface_array item key lagg lbpool member menu mobilekey monitor_type mount npt ntpserver
    onetoone openvpn-server openvpn-client openvpn-csc option package passthrumac phase1 phase2 ppp pppoe priv
    proxyarpnet pool pages pipe radnsserver roll route row rrddatafile rule schedule service servernat servers
    serversdisabled staticmap subqueue tab timerange tunnel user vip virtual_server vlan winsserver wolentry
    widget""".split())


def _tag_ok(key: str) -> bool:
    return (bool(_NAME.match(key)) and not key.lower().startswith("xml") and key not in ("e", "i", "w", "k")
            and key not in _LISTTAGS)


def _suffix(value) -> str:
    if value is None:
        return ".n"
    if isinstance(value, bool):
        return ".b"
    if isinstance(value, int):
        return ".i"
    if isinstance(value, float):
        return ".f"
    if isinstance(value, str):
        return ".x" if _BAD.search(value) else ""
    if isinstance(value, dict):
        return "" if value else ".d"
    if isinstance(value, (list, tuple)):
        return ".l"
    raise TypeError(f"nicht speicherbar: {type(value).__name__}")


def to_element(value, name: str) -> ET.Element:
    """Wert -> <name[.typ]>. Ohne Attribute (OPNsense-Altseiten speichern über toArray/fromArray, das Attribute an
    wiederholten Elementen verliert): Zeichenkette = <name>text</name>, Typ sonst als Endung .i .f .b .n .x(b64) .l .d."""
    el = ET.Element(name + _suffix(value))
    if value is None:
        pass
    elif isinstance(value, bool):
        el.text = "1" if value else "0"
    elif isinstance(value, (int, float)):
        el.text = repr(value)
    elif isinstance(value, str):
        el.text = base64.b64encode(value.encode("utf-8")).decode("ascii") if _BAD.search(value) else value
    elif isinstance(value, dict):
        for k, v in value.items():
            k = str(k)
            if _tag_ok(k):
                el.append(to_element(v, k))
            else:                                    # IPs, „client:…“ usw.: <e><k>…</k><v…>…</v…></e>
                e = ET.SubElement(el, "e")
                e.append(to_element(k, "k"))
                e.append(to_element(v, "v"))
    else:
        items = [to_element(v, "i") for v in value]
        # gleich benannte Elemente müssen alle Blätter oder alle verschachtelt sein, sonst bringt toArray die
        # Reihenfolge durcheinander -> gemischte Listen jedes Element in <w> einpacken
        if len({(i.tag, len(i) > 0) for i in items}) > 1:
            for i in items:
                ET.SubElement(el, "w").append(i)
        else:
            el.extend(items)
    return el


def from_element(el: ET.Element):
    """<name[.typ]> -> Wert (Name kommt vom Aufrufer)."""
    _, _, t = el.tag.partition(".")
    text = el.text or ""
    if t == "":
        if len(el):
            return _dict(el)
        return text
    if t == "n":
        return None
    if t == "b":
        return text.strip() in ("1", "true")
    if t == "i":
        return int(text.strip() or "0")
    if t == "f":
        return float(text.strip() or "0")
    if t == "x":
        return base64.b64decode(text.strip()).decode("utf-8")
    if t == "d":
        return _dict(el)
    if t == "l":
        return [from_element(c[0] if c.tag == "w" else c) for c in el]
    raise ValueError(f"unbekannter Typ bei <{el.tag}>")


def _dict(el: ET.Element) -> dict:
    out = {}
    for c in el:
        if c.tag == "e":
            k, v = c.find("k"), None
            if k is None:
                k = c.find("k.x")
            for x in c:
                if x.tag.partition(".")[0] == "v":
                    v = x
            if k is None or v is None:
                raise ValueError("<e> ohne <k>/<v>")
            out[from_element(k)] = from_element(v)
        else:
            out[c.tag.partition(".")[0]] = from_element(c)
    return out


def dump(doc: dict, rev: str) -> bytes:
    """Dokument -> <settings><rev>…</rev><format>1</format>…</settings> (eingerückt, UTF-8)."""
    root = ET.Element("settings")
    ET.SubElement(root, "rev").text = rev
    ET.SubElement(root, "format").text = FORMAT
    for k, v in doc.items():
        if not _tag_ok(k) or k in ("rev", "format"):
            raise ValueError(f"Abschnitt {k!r} geht nicht als XML-Name")
        root.append(to_element(v, k))
    ET.indent(root, "  ")
    return ET.tostring(root, encoding="utf-8")


def parse(root: ET.Element) -> tuple[dict, str | None]:
    if root.tag != "settings":
        raise ValueError(f"<settings> erwartet, nicht <{root.tag}>")
    fmt = root.findtext("format")
    if fmt != FORMAT:
        raise ValueError(f"<settings> Format {fmt!r} unbekannt (erwartet {FORMAT})")
    doc = _dict(root)
    rev = doc.pop("rev", None)
    doc.pop("format", None)
    return doc, rev


class FileStore:
    """Eigene XML-Datei. sync: Schreiben sofort (schnell, Tests sehen den Stand gleich)."""
    sync = True

    def __init__(self, path: str):
        self.path = path

    def __str__(self) -> str:
        return self.path

    def version(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return None
        return st.st_mtime_ns, st.st_size, st.st_ino

    def load(self) -> ET.Element | None:
        try:
            return ET.parse(self.path).getroot()
        except FileNotFoundError:
            return None

    def save(self, data: bytes, quiet: bool = False) -> None:
        d = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(prefix=".settings-", dir=d)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(b'<?xml version="1.0" encoding="UTF-8"?>\n' + data + b"\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise


def run_writer(cmd: list[str], data: bytes = b"", wait: float = 60.0, until: bool = False) -> bytes:
    """Skript ausführen, das die config.xml schreibt -> stdout; OSError mit Grund. Wird **nie** abgebrochen: OPNsense leert die
    Datei und schreibt sie dann neu – mitten darin beendet bliebe eine halbe config.xml zurück. Damit ein Nachzügler später
    nichts Altes mehr speichert, bekommt das Skript mit, bis wann es anfangen darf (--until, geprüft unter der Sperre)."""
    cmd = cmd + [f"--until={time.time() + wait:.0f}"] if until else cmd
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=out, stderr=err, start_new_session=True)
        try:
            p.stdin.write(data)
            p.stdin.close()
        except BrokenPipeError:                              # Skript schon zu Ende: Grund steht in stderr
            pass
        try:
            p.wait(wait + (15 if until else 0))              # wer kurz vor Schluss anfängt, darf noch fertig speichern
        except subprocess.TimeoutExpired:
            raise OSError(f"keine Antwort nach {wait:.0f} s") from None
        out.seek(0)
        err.seek(0)
        text = out.read()
        if p.returncode != 0:
            raise OSError(f"Exit {p.returncode}: " + (err.read() or text).decode("utf-8", "replace").strip()[-300:])
        return text


class OpnsenseStore:
    """Knoten OPNsense/rhiza/settings der OPNsense-Konfiguration. Schreiben dauert (PHP, Sperre, Sicherung) –
    darum im Hintergrund (sync = False); gelesen wird immer aus dem Speicher von Settings."""
    sync = False
    PATH = "OPNsense/rhiza/settings"

    def __init__(self, config_xml: str, writer: str):
        self.config_xml, self.writer = config_xml, writer

    def __str__(self) -> str:
        return f"{self.config_xml} ({self.PATH})"

    def version(self):
        try:
            st = os.stat(self.config_xml)
        except FileNotFoundError:
            return None
        return st.st_mtime_ns, st.st_size, st.st_ino

    def load(self) -> ET.Element | None:
        """OPNsense schreibt an Ort und Stelle unter flock(LOCK_EX) -> lesen mit LOCK_SH; ist sie gerade gesperrt
        (BlockingIOError) oder halb (ParseError), versucht es der Aufrufer später wieder."""
        with open(self.config_xml, "rb") as fh:
            fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)
            try:
                root = ET.parse(fh).getroot()
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)
        return root.find(self.PATH)

    def save(self, data: bytes, quiet: bool = False) -> None:
        """quiet: nur Laufzeit-Stand geändert (Auffällig) – ohne Eintrag im Verlauf/ohne Sicherung in /conf/backup."""
        cmd = ["/usr/local/bin/php", self.writer] if self.writer.endswith(".php") else [self.writer]
        if quiet:
            cmd.append("--quiet")
        try:
            run_writer(cmd, data, wait=120, until=True)
        except OSError as e:
            raise OSError(f"config.xml nicht geschrieben ({self.writer}, {e})") from None
