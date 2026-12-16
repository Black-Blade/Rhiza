"""DNS-over-QUIC (RFC 9250) – Schritt 1 „Empfang“, Teil 1.5.

QUIC über UDP (Standard 853, ALPN „doq“) per aioquic (auf der OPNsense 1.3.0). Je Anfrage ein eigener
bidirektionaler Strom: 2 Byte Länge + DNS-Nachricht, Antwort genauso, dann Strom zu. Client-ID im Servernamen (SNI)
wie bei DoT; Gruppe, Einstieg vor/nach 2, „nur erlaubte Client-IDs“ ebenso (`dot.who_for`).

aioquic merkt sich den Servernamen des Clients auf Serverseite nicht. Darum ein kleiner Haken um
`tls.Context._server_handle_hello`: ClientHello einmal mitlesen, Namen am Kontext ablegen (`rhiza_sni`).
Neues Zertifikat (ACME): QUIC-Listener zu und neu auf (laufende Verbindungen bauen sich neu auf).
"""

from __future__ import annotations

import asyncio
import logging
import struct

from .dot import DotServer, Who, who_for

log = logging.getLogger("rhiza.doq")

try:
    from aioquic import tls as _tls
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, StreamDataReceived
    HAVE_QUIC = True
except ImportError:                                         # pragma: no cover
    HAVE_QUIC = False
    QuicConnectionProtocol = object

MAX_MSG = 65535


def _hook_sni() -> None:
    """Servernamen des Clients am TLS-Kontext merken (aioquic hat dafür kein Feld) – einmal je Prozess."""
    orig = _tls.Context._server_handle_hello
    if getattr(orig, "_rhiza", False):
        return

    def handle_hello(self, input_buf, *args, **kwargs):
        pos = input_buf.tell()
        try:
            self.rhiza_sni = _tls.pull_client_hello(input_buf).server_name
        except Exception:                                   # noqa: BLE001 – kaputtes Hello: aioquic meldet es selbst
            self.rhiza_sni = None
        finally:
            input_buf.seek(pos)
        return orig(self, input_buf, *args, **kwargs)
    handle_hello._rhiza = True
    _tls.Context._server_handle_hello = handle_hello


class _DoqProtocol(QuicConnectionProtocol):
    def __init__(self, *args, owner=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.owner = owner
        self.buf: dict[int, bytearray] = {}
        self.who: Who | None = None

    def _port(self) -> int:
        try:
            return self._quic._network_paths[0].addr[1]
        except (AttributeError, IndexError):
            return 0

    def _peer(self) -> str:
        try:
            return self._quic._network_paths[0].addr[0]
        except (AttributeError, IndexError):
            return ""

    def quic_event_received(self, event) -> None:
        if isinstance(event, HandshakeCompleted) and not self.owner.permitted(self._peer()):
            self.owner.refused += 1                              # Absender-Filter: QUIC hat den Handshake schon hinter sich
            self._quic.close(error_code=0x2, reason_phrase="not allowed")
            self.transmit()
            return
        if isinstance(event, StreamDataReceived):
            b = self.buf.setdefault(event.stream_id, bytearray())
            b += event.data
            if len(b) > MAX_MSG + 2:
                self.buf.pop(event.stream_id, None)
                self._quic.reset_stream(event.stream_id, 0x2)        # DOQ_PROTOCOL_ERROR
                return
            if event.end_stream:
                data = bytes(self.buf.pop(event.stream_id))
                self.owner.srv._spawn(self._answer(event.stream_id, data))
        elif isinstance(event, ConnectionTerminated):
            self.buf.clear()

    async def _answer(self, sid: int, data: bytes) -> None:
        if len(data) < 2 or struct.unpack("!H", data[:2])[0] != len(data) - 2:
            self._quic.reset_stream(sid, 0x2)
            self.transmit()
            return
        srv, peer = self.owner.srv, self._peer()
        if self.who is None:
            t = srv.settings.tls() if srv.settings is not None else {}
            sni = getattr(self._quic.tls, "rhiza_sni", None)
            self.who = who_for(sni, t, srv.groups.groups, srv.allowed(peer), proto="DoQ", peer=peer) or Who(proto="DoQ")
        self.owner.served += 1
        resp = await srv.handle(data[2:], peer, udp=False, who=self.who, via=("udp", peer, self._port()))
        if resp is None:
            self._quic.reset_stream(sid, 0x2)
        else:
            self._quic.send_stream_data(sid, struct.pack("!H", len(resp)) + resp, end_stream=True)
        self.transmit()


class DoqServer(DotServer):
    NAME, FLAG, PORT_KEY, PORT_DEFAULT, ALPN = "DoQ", "doq", "doq_port", 853, None
    HOSTS_KEY = "doq_hosts"
    FROM_KEY = "doq_from"
    UDP = True

    async def apply(self) -> dict:
        if not HAVE_QUIC:
            self.error = "DoQ geht nicht: aioquic fehlt" if (self.srv.settings and self.srv.settings.tls().get("doq")) else None
            return self.status()
        return await super().apply()

    async def _serve(self, h: str, p: int):
        _hook_sni()
        cert, key = self._cert_files
        conf = QuicConfiguration(is_client=False, alpn_protocols=["doq"], idle_timeout=30.0)
        conf.load_cert_chain(cert, key)
        return await serve(h, p, configuration=conf,
                           create_protocol=lambda *a, **k: _DoqProtocol(*a, owner=self, **k))

    async def close(self) -> None:
        servers, self.servers, self.listening = self.servers, [], []
        for s in servers:
            s.close()
        if servers:                    # asyncio gibt den UDP-Socket erst im nächsten Loop-Durchlauf frei – sonst beim
            await asyncio.sleep(0)     # Zertifikatswechsel „Port belegt“ (OPNsense 17.11.2026, 14 s ohne DoQ)
