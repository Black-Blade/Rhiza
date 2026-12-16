#!/usr/bin/env python3
"""rhiza-absender – meldet Rhiza, wer wirklich hinter der Tunnel-Adresse dieses Servers steckt (nur Standardbibliothek).

Der Server leitet DNS durch einen Tunnel an Rhiza weiter und tauscht dabei den Absender (DNAT + MASQUERADE). Der
Linux-Kern führt darüber Buch (conntrack). Dieses Programm liest dort nur mit – es sitzt nicht in der Leitung und ändert
keine Regel: fällt es aus, läuft DNS normal weiter, Rhiza kennt nur die echte Adresse nicht mehr.

  rhiza_absender.py            Dienst (Einstellungen: /etc/absender.conf)
  rhiza_absender.py --probe    Probelauf: zeigt, was er melden würde, sendet nichts

Braucht Linux, das Netz des Servers selbst (Docker: network_mode host) und CAP_NET_ADMIN.
"""

import errno
import http.client
import ipaddress
import json
import os
import select
import signal
import socket
import struct
import sys
import time
import urllib.parse

CONF = os.environ.get("ABSENDER_CONF", "/etc/absender.conf")
BEAT = 15.0                      # so oft melden, auch wenn nichts los ist (Rhiza: still ab 45 s)
FULL = 300.0                     # so oft die ganze Liste bestätigen
GATHER = 0.1                     # neue Verbindungen kurz sammeln, dann eine Meldung
MAX = 5000                       # Verbindungen je Meldung
TIMEOUT = 3.0

# linux/netlink.h, linux/netfilter/nfnetlink.h, nfnetlink_conntrack.h
AF_NETLINK, NETLINK_NETFILTER = 16, 12
GROUP_NEW = 1                    # NFNLGRP_CONNTRACK_NEW = Gruppe 1 -> Bit 0
CT_NEW, CT_GET = 0x100, 0x101    # NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_NEW / _GET
NLMSG_ERROR, NLMSG_DONE = 2, 3
REQUEST_DUMP = 0x1 | 0x300
PROTO = {6: "tcp", 17: "udp"}


def say(text):
    print(text, flush=True)


# ---------------------------------------------------------------- Verbindungsliste des Kerns
def attrs(data):
    """Netlink-Attribute -> {Typ: Inhalt}."""
    out, i = {}, 0
    while i + 4 <= len(data):
        size, typ = struct.unpack_from("=HH", data, i)
        if size < 4 or i + size > len(data):
            break
        out[typ & 0x3FFF] = data[i + 4:i + size]
        i += (size + 3) & ~3
    return out


def side(data):
    """Eine Richtung einer Verbindung -> (Protokoll, von IP, von Port, an IP, an Port) oder None."""
    a = attrs(data)
    ip, pr = attrs(a.get(1, b"")), attrs(a.get(2, b""))
    src, dst = ip.get(1) or ip.get(3), ip.get(2) or ip.get(4)
    proto = PROTO.get(pr[1][0]) if pr.get(1) else None
    if not (src and dst and proto and 2 in pr and 3 in pr):
        return None
    return (proto, str(ipaddress.ip_address(src)), struct.unpack("!H", pr[2])[0],
            str(ipaddress.ip_address(dst)), struct.unpack("!H", pr[3])[0])


def messages(data):
    """Ein Paket vom Kern -> (Typ, Inhalt) je Nachricht."""
    i = 0
    while i + 16 <= len(data):
        size, typ = struct.unpack_from("=IH", data, i)
        if size < 16 or i + size > len(data):
            break
        yield typ, data[i + 16:i + size]
        i += (size + 3) & ~3


def connection(body, target, ports):
    """Verbindung zu Rhiza -> (Protokoll, IP im Tunnel, Port dort, echte IP, echter Port, Dienst-Port), sonst None."""
    a = attrs(body[4:])                                     # davor: struct nfgenmsg
    orig, reply = side(a.get(1, b"")), side(a.get(2, b""))
    if orig is None or reply is None or reply[1] != target or reply[2] not in ports:
        return None
    # Antworten gehen von Rhiza (reply: von) an die Tunnel-Adresse (reply: an) – die Frage kam von orig: von
    return (reply[0], reply[3], reply[4], orig[1], orig[2], reply[2])


def listen():
    s = socket.socket(AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    s.bind((0, GROUP_NEW))
    s.setblocking(False)
    return s


def dump(target, ports):
    """Alle Verbindungen, die es gerade gibt."""
    out = []
    with socket.socket(AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as s:
        s.settimeout(5)
        s.bind((0, 0))
        for family in (socket.AF_INET, socket.AF_INET6):
            s.send(struct.pack("=IHHII", 20, CT_GET, REQUEST_DUMP, family, 0) + struct.pack("=BBH", family, 0, 0))
            done = False
            while not done:
                for typ, body in messages(s.recv(1 << 18)):
                    if typ == NLMSG_DONE:
                        done = True
                    elif typ == NLMSG_ERROR:
                        code = -struct.unpack_from("=i", body)[0]
                        raise OSError(code, os.strerror(code))
                    elif typ == CT_NEW:
                        c = connection(body, target, ports)
                        if c:
                            out.append(c)
    return out


# ---------------------------------------------------------------- Einstellungen, Meldung an Rhiza
def settings(text):
    """Zeilen „name = wert“ -> {url, host, port, key, ports}; ValueError mit verständlichem Text."""
    v = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            name, eq, value = line.partition("=")
            if not eq:
                raise ValueError(f"Zeile nicht verstanden: {name.strip()[:20]}")
            v[name.strip().lower()] = value.strip()
    url = urllib.parse.urlsplit(v.get("rhiza", ""))
    try:
        host = str(ipaddress.ip_address(url.hostname or ""))
        port = url.port or 80
    except ValueError:
        raise ValueError("rhiza = http://IP:Port fehlt oder ist keine IP-Adresse") from None
    if url.scheme != "http":
        raise ValueError("rhiza: Adresse mit http:// erwartet (der Tunnel verschlüsselt)")
    try:
        ports = {int(p) for p in v.get("ports", "53, 853, 8443").replace(",", " ").split()}
    except ValueError:
        raise ValueError("ports: Zahlen erwartet, z. B. 53, 853, 8443") from None
    return {"host": host, "port": port, "key": v.get("schluessel", ""), "ports": ports}


def post(conf, rows, reset=False):
    """Eine Meldung -> (HTTP-Status, Text). OSError, wenn Rhiza nicht erreichbar ist."""
    c = http.client.HTTPConnection(conf["host"], conf["port"], timeout=TIMEOUT)
    try:
        body = json.dumps({"verbindungen": rows, "neu": reset}).encode()
        c.request("POST", "/api/rhiza/absender", body, {"Content-Type": "application/json", "X-Rhiza-Absender": conf["key"]})
        r = c.getresponse()
        text = r.read(4096).decode("utf-8", "replace")
    except http.client.HTTPException as e:
        raise OSError(f"keine gültige Antwort ({type(e).__name__})") from None
    finally:
        c.close()
    try:
        d = json.loads(text)
        text = (d.get("error") or {}).get("hint") or text
    except (ValueError, AttributeError):
        pass
    return r.status, text.strip()[:200]


class Reporter:
    """Sammelt Verbindungen und meldet sie; ist Rhiza weg, bleiben die neuesten liegen und gehen später raus."""

    def __init__(self, conf, send=post, clock=time.time):
        self.conf, self.send, self.clock = conf, send, clock
        self.wait = {}                                      # (Protokoll, IP, Port im Tunnel) -> (echte IP, Port, seit)
        self.reset = True                                   # nach dem Start: Rhiza soll alles Alte vergessen
        self.next = 0.0
        self.state = None

    def add(self, c, since=None):
        key = c[:3]
        self.wait.pop(key, None)
        self.wait[key] = (c[3], c[4], self.clock() if since is None else since)
        if len(self.wait) > MAX:
            self.wait.pop(next(iter(self.wait)))

    def _state(self, text):
        if text != self.state:
            self.state = text
            say(text)

    def flush(self):
        """-> True, wenn Rhiza die Meldung angenommen hat."""
        now = self.clock()
        rows = [[*k, ip, port, round(min(86400.0, max(0.0, now - since)), 2)] for k, (ip, port, since) in self.wait.items()]
        try:
            status, text = self.send(self.conf, rows, self.reset)
        except OSError as e:
            self._state(f"Rhiza nicht erreichbar: {e} – versuche es weiter")
            self.next = now + 5
            return False
        if status != 200:
            self._state("In Rhiza ausgeschaltet (Empfang → Echter Absender) – versuche es weiter" if status == 404
                        else f"Rhiza lehnt ab ({status}): {text}")
            self.next = now + 30
            return False
        self._state("Verbunden – Rhiza nimmt die Meldungen an")
        self.wait, self.reset, self.next = {}, False, now + BEAT
        return True


def run(conf):
    rep, ears = Reporter(conf), listen()
    full = 0.0
    while True:
        if rep.clock() >= full:
            for c in dump(conf["host"], conf["ports"]):
                if c[:3] not in rep.wait:
                    rep.add(c)
            full = rep.clock() + FULL
            rep.next = min(rep.next, rep.clock()) if rep.state is None or rep.state.startswith("Verbunden") else rep.next
        ready = select.select([ears], [], [], max(0.0, min(rep.next, full) - rep.clock()))[0]
        if ready:
            until = time.monotonic() + GATHER
            while True:
                try:
                    data = ears.recv(1 << 18)
                except BlockingIOError:
                    left = until - time.monotonic()
                    if left <= 0 or not select.select([ears], [], [], left)[0]:
                        break
                    continue
                except OSError as e:
                    if e.errno != errno.ENOBUFS:
                        raise
                    say("Meldungen des Kerns verpasst (zu viele auf einmal) – lese die ganze Liste neu")
                    rep.wait, rep.reset, full = {}, True, 0.0
                    break
                for typ, body in messages(data):
                    c = connection(body, conf["host"], conf["ports"]) if typ == CT_NEW else None
                    if c:
                        rep.add(c)
                if time.monotonic() >= until:
                    break
            # Rhiza gerade weg: nicht bei jeder neuen Verbindung neu versuchen, sondern erst zur nächsten Zeit
            if rep.wait and rep.state is not None and rep.state.startswith("Verbunden"):
                rep.next = rep.clock()
        if rep.clock() >= rep.next and full:
            rep.flush()


def probe(conf):
    ears = listen()
    line = lambda c: f"{c[0]}  {c[1]}:{c[2]}  ist in Wirklichkeit  {c[3]}:{c[4]}  (Port {c[5]})"    # noqa: E731
    now = dump(conf["host"], conf["ports"])
    say(f"Probelauf – es wird nichts gesendet. Verbindungen zu {conf['host']}, Ports {sorted(conf['ports'])}: {len(now)} gerade offen")
    for c in now:
        say(line(c))
    say("Warte auf neue Verbindungen … (Ende mit Strg+C)")
    while True:
        select.select([ears], [], [])
        try:
            data = ears.recv(1 << 18)
        except OSError:
            continue
        for typ, body in messages(data):
            c = connection(body, conf["host"], conf["ports"]) if typ == CT_NEW else None
            if c:
                say(time.strftime("%H:%M:%S  ") + line(c))


def main(argv):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))   # als erster Prozess im Container sonst ohne Wirkung
    probing = "--probe" in argv
    try:
        with open(CONF, encoding="utf-8") as fh:
            conf = settings(fh.read())
        if not probing and not conf["key"]:
            raise ValueError("schluessel fehlt (Rhiza → Empfang → Echter Absender → Schlüssel erzeugen)")
    except (OSError, ValueError) as e:
        say(f"{CONF}: {e}")
        return 2
    try:
        with open("/proc/sys/net/netfilter/nf_conntrack_events", encoding="ascii") as fh:
            if fh.read().strip() == "0":
                say("Achtung: net.netfilter.nf_conntrack_events = 0 – der Kern meldet keine neuen Verbindungen")
    except OSError:
        pass
    try:
        probe(conf) if probing else run(conf)
    except KeyboardInterrupt:
        return 0
    except PermissionError:
        say("Keine Rechte: braucht CAP_NET_ADMIN (compose.yaml: cap_add) und root im Container")
        return 1
    except OSError as e:
        say(f"Verbindungsliste des Kerns nicht lesbar: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
