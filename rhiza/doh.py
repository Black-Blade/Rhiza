"""DNS-over-HTTPS (RFC 8484) – Schritt 1 „Empfang“, Teil 1.5.

HTTPS auf `doh_port` (Standard 8443 – 443 hat die OPNsense-Oberfläche; von außen 443 → 8443), Pfad `/dns-query`,
Client-ID im Pfad `/dns-query/handy` (wie AdGuard) oder – falls dort keine steht – im Servernamen (SNI) wie bei DoT.
GET `?dns=<base64url>` und POST `application/dns-message`. HTTP/2 über h2 (auf der OPNsense 4.1.0), sonst HTTP/1.1 –
die Wahl trifft TLS (ALPN). Gruppe, Einstieg vor/nach 2, „nur erlaubte Client-IDs“: genau wie DoT (`dot.who_for`).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import re
import ssl
import urllib.parse

import dns.message

from .dot import IDLE, DotServer, Who, who_for
from .web import Response, read_request, write_response

log = logging.getLogger("rhiza.doh")

try:                                        # HTTP/2 – optional (fehlt h2, geht DoH nur mit HTTP/1.1)
    import h2.config
    import h2.connection
    import h2.events
    HAVE_H2 = True
except ImportError:                         # pragma: no cover
    HAVE_H2 = False

MAX_MSG = 65535
CTYPE = "application/dns-message"
_PATH = re.compile(r"/dns-query(?:/([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))?/?")


class DohServer(DotServer):
    NAME, FLAG, PORT_KEY, PORT_DEFAULT = "DoH", "doh", "doh_port", 8443
    HOSTS_KEY = "doh_hosts"
    FROM_KEY = "doh_from"
    ALPN = ("h2", "http/1.1") if HAVE_H2 else ("http/1.1",)

    # ------------------------------------------------------------------ eine DoH-Anfrage
    async def request(self, method: str, path: str, query: dict, headers: dict, body: bytes, peer: str,
                      sni: str | None, port: int = 0) -> tuple[int, bytes, str, list]:
        """-> (HTTP-Status, Rumpf, Content-Type, weitere Kopfzeilen)."""
        m = _PATH.fullmatch(path.lower())
        if m is None:
            return 404, b"Not found - DoH: /dns-query\n", "text/plain", []
        if method == "GET":
            raw = query.get("dns")
            if not raw:
                return 400, b"dns= fehlt\n", "text/plain", []
            try:
                wire = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            except (binascii.Error, ValueError):
                return 400, b"dns= ist kein base64url\n", "text/plain", []
        elif method == "POST":
            if headers.get("content-type", "").split(";")[0].strip().lower() != CTYPE:
                return 415, b"Content-Type: application/dns-message\n", "text/plain", []
            wire = body
        else:
            return 405, b"GET oder POST\n", "text/plain", [("Allow", "GET, POST")]
        if not 12 <= len(wire) <= MAX_MSG:
            return 400, b"DNS-Nachricht zu kurz/lang\n", "text/plain", []
        srv = self.srv
        t = srv.settings.tls() if srv.settings is not None else {}
        who = who_for(sni, t, srv.groups.groups, srv.allowed(peer), cid=m.group(1), proto="DoH", peer=peer) or Who(proto="DoH")
        self.served += 1
        resp = await srv.handle(wire, peer, udp=False, who=who, via=("tcp", peer, port))
        if resp is None:
            return 400, b"keine DNS-Anfrage\n", "text/plain", []
        return 200, resp, CTYPE, [("Cache-Control", f"max-age={_min_ttl(resp)}")]

    # ------------------------------------------------------------------ Verbindung
    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer, port = writer.get_extra_info("peername")[:2]
        sslobj = writer.get_extra_info("ssl_object")
        sni = self._sni.pop(id(sslobj), None) if sslobj is not None else None
        alpn = sslobj.selected_alpn_protocol() if sslobj is not None else None
        self.conns.add(writer)
        try:
            if alpn == "h2" and HAVE_H2:
                await self._h2(reader, writer, peer, sni, port)
            else:
                await self._h1(reader, writer, peer, sni, port)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ssl.SSLError, OSError):
            pass
        finally:
            self.conns.discard(writer)
            writer.close()

    async def _h1(self, reader, writer, peer, sni, port) -> None:
        while True:
            req, keep = await read_request(reader, peer, max_body=MAX_MSG)
            if req is None:
                return
            if isinstance(req, Response):
                await write_response(writer, req, False)
                return
            status, body, ctype, extra = await self.request(req.method, req.path, req.query, req.headers, req.body,
                                                            peer, sni, port)
            await write_response(writer, Response(status, body, ctype, extra), keep)
            if not keep:
                return

    async def _h2(self, reader, writer, peer, sni, port) -> None:
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        streams: dict[int, dict] = {}
        lock = asyncio.Lock()

        async def answer(sid, st):
            path, _, qs = st["headers"].get(":path", "").partition("?")
            query = {k: v[-1] for k, v in urllib.parse.parse_qs(qs, keep_blank_values=True).items()}
            try:
                status, body, ctype, extra = await self.request(st["headers"].get(":method", ""), urllib.parse.unquote(path),
                                                                query, st["headers"], bytes(st["body"]), peer, sni, port)
            except Exception:                               # noqa: BLE001
                log.exception("DoH")
                status, body, ctype, extra = 500, b"", "text/plain", []
            async with lock:
                try:
                    conn.send_headers(sid, [(":status", str(status)), ("content-type", ctype),
                                            ("content-length", str(len(body)))] + [(k.lower(), v) for k, v in extra])
                    step = conn.max_outbound_frame_size
                    for i in range(0, len(body), step) or [0]:
                        conn.send_data(sid, body[i:i + step], end_stream=i + step >= len(body))
                    writer.write(conn.data_to_send())
                    await writer.drain()
                except Exception:                           # noqa: BLE001 – Strom inzwischen zu
                    pass

        while True:
            data = await asyncio.wait_for(reader.read(65536), IDLE)
            if not data:
                return
            for ev in conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    streams[ev.stream_id] = {"headers": dict(ev.headers), "body": bytearray()}
                elif isinstance(ev, h2.events.DataReceived):
                    st = streams.get(ev.stream_id)
                    conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    if st is not None:
                        st["body"] += ev.data
                        if len(st["body"]) > MAX_MSG:
                            streams.pop(ev.stream_id, None)
                            conn.reset_stream(ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    st = streams.pop(ev.stream_id, None)
                    if st is not None:
                        self.srv._spawn(answer(ev.stream_id, st))
                elif isinstance(ev, h2.events.StreamReset):
                    streams.pop(ev.stream_id, None)
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    writer.write(conn.data_to_send())
                    return
            async with lock:
                writer.write(conn.data_to_send())
                await writer.drain()


def _min_ttl(wire: bytes) -> int:
    """Cache-Control: kleinste TTL der Antwort (RFC 8484 Abschnitt 5.1), 0 bei Fehlern."""
    try:
        m = dns.message.from_wire(wire)
        ttls = [rr.ttl for sec in (m.answer, m.authority) for rr in sec]
        return min(ttls) if ttls else 0
    except Exception:                                       # noqa: BLE001
        return 0

