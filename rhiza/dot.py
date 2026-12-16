"""DNS-over-TLS (RFC 7858) – Schritt 1 „Empfang“, Teil 1.5.

TLS über TCP (Standard 853), Nachrichten wie bei DNS über TCP (2 Byte Länge). Wer fragt, steht im Servernamen
(SNI): `handy.dns.example.de` = Client-ID „handy“ unter dem Servernamen `dns.example.de` (wie AdGuard).

Client-ID bekannt   → ihre Gruppe (leer = Standard), Einstieg „vor 2“ (wie zu Hause) oder „nach 2“ (ohne
                      Umschreibungen und eigene Einträge → öffentliche Adressen, z. B. die eigene Domain unterwegs).
ohne/unbekannte ID  → aus dem Heimnetz (IP in `allow`): wie einfaches DNS. Von außen: abgelehnt, wenn „nur diese
                      Client-IDs“ an ist, sonst Standard mit dem Einstieg „ohne Client-ID von außen“.

Läuft nur im Hauptprozess (dort sind Oberfläche, Cache und Einstellungen). Zertifikat und Schlüssel werden jede
Minute auf Änderungen geprüft (ACME erneuert) und ohne Neustart getauscht: neue Verbindungen bekommen im
SNI-Rückruf den neuen Kontext.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
import ssl
import struct
import time
from dataclasses import dataclass

log = logging.getLogger("rhiza.dot")

HANDSHAKE_TIMEOUT = 10.0
IDLE = 30.0                       # RFC 7858: Verbindung offen halten, Geräte schicken mehrere Anfragen


@dataclass
class Who:
    """Wer über eine verschlüsselte Verbindung fragt (statt nur der IP)."""
    cid: str | None = None            # Client-ID (oder None)
    group: dict | None = None         # Gruppe – gilt statt der IP-Zuordnung, wenn has_group
    has_group: bool = False
    public: bool = False              # Einstieg nach 2: ohne Umschreibungen und eigene Einträge
    refuse: str | None = None         # Grund, wenn abgelehnt (Client-ID fehlt/unbekannt)
    proto: str = "DoT"


def client_id(sni: str | None, server_name: str) -> str | None:
    """`handy.dns.example.de` unter `dns.example.de` -> „handy“; sonst None (auch bei mehreren Ebenen)."""
    if not sni or not server_name:
        return None
    sni, server_name = sni.lower().rstrip("."), server_name.lower().rstrip(".")
    if not sni.endswith("." + server_name):
        return None
    label = sni[: -len(server_name) - 1]
    return label if label and "." not in label else None


def who_for(sni: str | None, t: dict, groups: dict, inside: bool, cid: str | None = None, proto: str = "DoT",
            peer: str | None = None) -> Who | None:
    """Einstellungen (kv tls) + SNI (oder Client-ID aus dem DoH-Pfad) + „aus dem Heimnetz?“ -> Who;
    None = wie einfaches DNS (nach IP)."""
    cid = cid or client_id(sni, t.get("server_name", ""))
    w = _who(cid, t, groups, inside, peer)
    if w is not None:
        w.proto = proto
    return w


def in_nets(peer: str | None, nets) -> bool:
    """IP in einem der Netze (Text, z. B. „192.168.0.0/16“)? Kaputte Einträge zählen nicht."""
    try:
        ip = ipaddress.ip_address(peer or "")
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return any(ip in n for n in parse_from(nets or []))


def _who(cid, t, groups, inside, peer=None):
    known = {x["id"]: x for x in t.get("client_ids", [])}
    if cid in known:
        x = known[cid]
        entry = x.get("entry", "after")
        if entry == "home" and in_nets(peer, x.get("home")):
            return None                         # zu Hause (25.11.2026): wie Port 53 – Overrides, Umschreibungen, Gruppe nach IP
        return Who(cid=cid, group=groups.get(x.get("group")) if x.get("group") is not None else None,
                   has_group=True, public=entry != "before")
    if inside:                                    # Heimnetz ohne (bekannte) ID: wie Port 53
        return None
    if t.get("only_known_ids"):
        return Who(cid=cid, refuse=f"Client-ID {'„' + cid + '“ unbekannt' if cid else 'fehlt'} – nur erlaubte Client-IDs")
    return Who(cid=cid, has_group=True, public=t.get("external_entry", "after") == "after")


def parse_from(entries) -> list:
    """Einträge für „Zugriff von“ -> Netze (IP = /32 bzw. /128); kaputte Einträge fallen weg (API prüft vorher)."""
    out = []
    for e in entries:
        try:
            out.append(ipaddress.ip_network(str(e), strict=False))
        except ValueError:
            pass
    return out


class DotServer:
    """Die DoT-Listener eines DnsServer: an/aus, Port, Zertifikat – alles aus den Einstellungen, ohne Neustart.
    DoH (rhiza/doh.py) erbt davon und tauscht nur Schalter, Port, ALPN und die Verbindung."""

    NAME, FLAG, PORT_KEY, PORT_DEFAULT, ALPN = "DoT", "dot", "dot_port", 853, ("dot",)
    HOSTS_KEY = "dot_hosts"        # eigene Adressen (24.11.2026), leer = wie DNS (einfach)
    FROM_KEY = "dot_from"          # Zugriff nur von diesen Netzen (24.11.2026), leer = alle
    UDP = False                    # DoQ: UDP-Port, beim neuen Zertifikat neu starten (QUIC hat keinen SNI-Tausch)

    def __init__(self, dns_server):
        self.srv = dns_server
        self.log = logging.getLogger(f"rhiza.{self.NAME.lower()}")
        self.servers: list = []
        self.listening: list[tuple[str, int]] = []
        self.ctx: ssl.SSLContext | None = None
        self._cert_key = None
        self._sni: dict[int, str | None] = {}
        self.error: str | None = None
        self.conns: set = set()
        self.served = 0
        self.refused = 0                           # vom Absender-Filter abgewiesen (vor TLS)
        self._from: list = []                      # erlaubte Absender-Netze, [] = alle
        self.busy = False                          # Port belegt beim letzten apply()

    # ------------------------------------------------------------------ Zertifikat
    def _context(self, cert: str, key: str) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        if self.ALPN:
            ctx.set_alpn_protocols(list(self.ALPN))
        ctx.sni_callback = self._on_sni
        return ctx

    def _on_sni(self, sslobj, name, _ctx):
        """Servername merken (Client-ID) und den aktuellen Kontext setzen (Zertifikat erneuert)."""
        self._sni[id(sslobj)] = name
        if self.ctx is not None and sslobj.context is not self.ctx:
            sslobj.context = self.ctx
        return None

    # ------------------------------------------------------------------ an/aus/umbinden
    def status(self) -> dict:
        return {"running": bool(self.servers), "listening": [f"{h}:{p}" for h, p in self.listening], "refused": self.refused,
                "error": self.error, "served": self.served}

    async def apply(self) -> dict:
        """Stand der Einstellungen herstellen. Fehler (Zertifikat, Port belegt) -> status()["error"], kein Abbruch."""
        from .server import expand_hosts, listen_hosts, port_free
        self.busy = False                              # Port belegt -> watch() prüft alle 2 s statt jede Minute
        st = self.srv.settings
        t = st.tls() if st is not None else {}
        self._from = parse_from(t.get(self.FROM_KEY) or [])
        if not t.get(self.FLAG):
            if self.servers:
                self.log.info("%s aus", self.NAME)
            await self.close()
            self.error = None
            return self.status()
        cert, key = t.get("cert_path") or "", t.get("key_path") or ""
        try:
            stamp = (cert, key, os.path.getmtime(cert), os.path.getmtime(key))
        except OSError as e:
            await self.close()
            self.error = f"Zertifikat/Schlüssel nicht lesbar: {e.strerror or e}"
            self.log.error("%s: %s", self.NAME, self.error)
            return self.status()
        cert_changed = stamp != self._cert_key
        if cert_changed:
            try:
                ctx = self._context(cert, key)
            except (ssl.SSLError, OSError, ValueError) as e:
                await self.close()
                self.error = f"Zertifikat/Schlüssel passen nicht: {e}"
                self.log.error("%s: %s", self.NAME, self.error)
                return self.status()
            if self.ctx is not None:
                self.log.info("%s: Zertifikat neu geladen", self.NAME)
            self.ctx, self._cert_key, self._cert_files = ctx, stamp, (cert, key)
        port = int(t.get(self.PORT_KEY, self.PORT_DEFAULT))
        entries = t.get(self.HOSTS_KEY) or []
        if entries:                                    # eigene Liste; Netze = alle eigenen Adressen darin (jede Minute neu)
            own = expand_hosts(entries)
            if not own:
                await self.close()
                self.error = f"{self.NAME}: keine eigene Adresse in {', '.join(entries)}"
                return self.status()
            want = [(h, port) for h in own]
        else:
            want = [(h, port) for h in listen_hosts(self.srv.cfg, self.srv.settings)]
        if want == self.listening and self.servers and not (cert_changed and self.UDP):
            self.error = None
            return self.status()
        if self.UDP and self.servers:                  # QUIC-Port lässt sich nicht teilen: erst zu, dann neu
            await self.close()
        for h, p in want:
            if (h, p) not in self.listening:
                ours = any(pp == p for _, pp in self.listening)          # z. B. 192.168.x.1:853 -> 0.0.0.0:853
                err = port_free(h, p, self.UDP, not self.UDP, own=("UDP" if self.UDP else "TCP",) if ours else ())
                if err:
                    if self.error != f"{self.NAME}: {err}":     # bei schneller Wiederholung nur einmal melden
                        self.log.error("%s: %s", self.NAME, err)
                    self.error = f"{self.NAME}: {err}"
                    self.busy = True
                    return self.status()
        new = []
        try:
            for h, p in want:
                new.append(await self._serve(h, p))
        except OSError as e:
            for s in new:
                s.close()
            self.error = f"{self.NAME}: lauschen geht nicht – {e.strerror or e}"
            self.log.error("%s", self.error)
            return self.status()
        old = self.servers
        self.servers, self.listening, self.error = new, want, None
        for s in old:
            s.close()
        self.log.info("%s lauscht auf %s (Servername %s, %d Client-IDs)", self.NAME, ", ".join(f"{h}:{p}" for h, p in want),
                 t.get("server_name") or "–", len(t.get("client_ids", [])))
        return self.status()

    def permitted(self, peer: str) -> bool:
        """Absender-Filter „Zugriff von“: leer = alle; sonst nur aus diesen Netzen (IPv4-mapped zählt als IPv4)."""
        if not self._from:
            return True
        try:
            a = ipaddress.ip_address(peer.split("%")[0])
        except ValueError:
            return False
        if a.version == 6 and a.ipv4_mapped is not None:
            a = a.ipv4_mapped
        return any(a in n for n in self._from)

    async def _serve(self, h: str, p: int):
        from .server import shared_socket
        # ohne ssl annehmen, erst den Absender prüfen, dann TLS (start_tls) – Abgewiesene sehen nicht einmal das Zertifikat
        return await asyncio.start_server(self._accept, sock=shared_socket(h, p, socket.SOCK_STREAM))

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("",))[0]
        if not self.permitted(peer):
            self.refused += 1
            writer.transport.abort()
            return
        try:
            await writer.start_tls(self.ctx, ssl_handshake_timeout=HANDSHAKE_TIMEOUT)
        except (OSError, ssl.SSLError, ConnectionError, asyncio.TimeoutError, TimeoutError):
            writer.transport.abort()
            return
        await self._client(reader, writer)

    async def close(self) -> None:
        from .web import close_servers
        servers, self.servers, self.listening = self.servers, [], []
        if servers:
            await close_servers(servers, self.conns)

    async def watch(self, every: float = 60.0) -> None:
        """Jede Minute: Zertifikat erneuert? Einstellungen geändert (anderer Prozess)?"""
        last_check, fast = 0.0, 0
        while True:
            # Port belegt (z. B. kurz nach einem Neustart): alle 2 s neu, höchstens 3 min lang – sonst jede Minute
            fast = fast + 1 if self.busy else 0
            await asyncio.sleep(2.0 if self.busy and fast <= 90 else every)
            try:
                from .server import local_addrs
                await asyncio.to_thread(local_addrs)   # Netze in den Adressen: neue Schnittstelle? (ifconfig nicht im DNS-Thread)
                await self.apply()
                if self.servers and time.time() - last_check > 86400:   # einmal am Tag: läuft das Zertifikat bald ab?
                    last_check = time.time()
                    self._check_expiry()
            except Exception:                                   # noqa: BLE001
                self.log.exception("%s: Prüfung fehlgeschlagen", self.NAME)

    def _check_expiry(self, warn_days: float = 14) -> None:
        from . import tls
        cert = getattr(self, "_cert_files", ("", ""))[0]
        with open(cert, "rb") as fh:
            info = tls.inspect(fh.read(), None)
        c = info.get("cert")
        if c and c["days_left"] < warn_days:      # gleicher Text für DoT/DoH/DoQ -> Gotify meldet einmal
            self.log.warning("Zertifikat %s läuft in %d Tagen ab (%s) – ACME-Erneuerung prüfen",
                             c["subject"], int(c["days_left"]), c["not_after"][:10])

    # ------------------------------------------------------------------ Verbindungen
    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer, port = writer.get_extra_info("peername")[:2]
        sslobj = writer.get_extra_info("ssl_object")
        sni = self._sni.pop(id(sslobj), None) if sslobj is not None else None
        srv = self.srv
        t = srv.settings.tls() if srv.settings is not None else {}
        who = who_for(sni, t, srv.groups.groups, srv.allowed(peer), peer=peer)
        if who is None:
            who = Who(proto="DoT")                              # Heimnetz: nach IP, wie Port 53
        self.conns.add(writer)
        lock = asyncio.Lock()

        async def answer(data):
            resp = await srv.handle(data, peer, udp=False, who=who, via=("tcp", peer, port))
            if resp is not None and not writer.is_closing():
                async with lock:
                    try:
                        writer.write(struct.pack("!H", len(resp)) + resp)
                        await writer.drain()
                    except (ConnectionError, OSError, AttributeError):   # Verbindung inzwischen zu (TLS-Objekt schon weg)
                        pass
        try:
            while True:
                hdr = await asyncio.wait_for(reader.readexactly(2), IDLE)
                data = await asyncio.wait_for(reader.readexactly(struct.unpack("!H", hdr)[0]), IDLE)
                self.served += 1
                srv._spawn(answer(data))
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ssl.SSLError, OSError):
            pass
        finally:
            self.conns.discard(writer)
            writer.close()
