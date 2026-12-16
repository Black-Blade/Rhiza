"""Kleiner HTTP/1.1-Server auf asyncio – ohne Framework (fastapi/uvicorn gibt es auf der
OPNsense nicht). Für API und Oberfläche; DoH (rhiza/doh.py) nutzt read_request/write_response und h2 für HTTP/2.

Bewusst knapp: Keep-Alive, Content-Length (kein chunked Upload), Grenzen für Kopf (16 KB)
und Rumpf (4 MB, Archiv hochladen mehr), Leerlauf-Timeout. Der Handler bekommt ein Request und liefert ein Response.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from http import HTTPStatus

log = logging.getLogger("rhiza.http")

MAX_HEAD = 16 * 1024
MAX_BODY = 4 * 1024 * 1024
MAX_UPLOAD = 6 * 1024 * 1024                # Update: Archiv hochladen, Größe der Datei
BIG = {"/api/rhiza/update/upload": MAX_UPLOAD * 4 // 3 + 64 * 1024}     # base64 macht ein Drittel mehr daraus; nur dieser Weg darf das
IDLE = 15.0
LOCAL = "@local"                            # Request.client bei Verbindungen über den Unix-Socket (nie eine IP)


@dataclass
class Request:
    method: str
    path: str
    query: dict[str, str]
    headers: dict[str, str]                 # Namen klein
    body: bytes
    client: str
    local: tuple | None = None              # (IP, Port), über die der Browser verbunden ist – None beim Unix-Socket

    @property
    def cookies(self) -> dict[str, str]:
        out = {}
        for part in self.headers.get("cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k:
                out[k] = v
        return out

    def json(self):
        return json.loads(self.body.decode("utf-8")) if self.body else None


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    content_type: str = "application/json; charset=utf-8"
    headers: list[tuple[str, str]] = field(default_factory=list)

    @classmethod
    def json(cls, data, status: int = 200, headers=None) -> "Response":
        return cls(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), headers=headers or [])


class HttpServer:
    def __init__(self, handler, allowed=None):
        self.handler = handler              # async (Request) -> Response
        self.allowed = allowed              # (ip) -> bool, sonst 403
        self._servers = []
        self._tcp: dict[str, asyncio.Server] = {}       # „IP:Port“ -> Server (änderbar über die Oberfläche)
        self._conns: set = set()

    async def _bind(self, spec: str) -> asyncio.Server:
        host, _, port = spec.rpartition(":")
        return await asyncio.start_server(self._client, host.strip("[]"), int(port))

    async def start(self, listen: list[str]) -> None:
        """Beim Start: eine Adresse, die es nicht (mehr) gibt, legt nicht den ganzen Dienst lahm."""
        for spec in listen:
            try:
                srv = await self._bind(spec)
            except OSError as e:
                log.error("HTTP/API auf %s nicht möglich: %s", spec, e.strerror or e)
                continue
            self._servers.append(srv)
            self._tcp[spec] = srv
            log.info("HTTP/API auf %s", spec)

    async def rebind(self, listen: list[str]) -> list[str]:
        """Im laufenden Betrieb (Einstellungen → Zugriff): erst alle neuen Adressen binden – klappt eine nicht,
        bleibt alles wie es war (ValueError). Weggefallene nehmen nach 1 s nichts Neues mehr an (die Antwort
        auf das Speichern geht noch raus); offene Verbindungen laufen aus. -> neu gebundene Adressen."""
        new: dict[str, asyncio.Server] = {}
        for spec in listen:
            if spec in self._tcp:
                continue
            try:
                new[spec] = await self._bind(spec)
            except OSError as e:
                for s in new.values():
                    s.close()
                raise ValueError(f"Oberfläche lauscht auf: {spec} nicht nutzbar ({e.strerror or e})") from None
        for spec, srv in new.items():
            self._servers.append(srv)
            self._tcp[spec] = srv
            log.info("HTTP/API auf %s", spec)
        for spec in [x for x in self._tcp if x not in listen]:
            srv = self._tcp.pop(spec)
            self._servers.remove(srv)
            asyncio.get_running_loop().call_later(1.0, srv.close)
            log.info("HTTP/API nicht mehr auf %s", spec)
        return list(new)

    async def start_unix(self, path: str) -> None:
        """Unix-Socket (0600): wer ihn öffnen kann, ist root – Anfragen kommen mit client = LOCAL."""
        if os.path.exists(path):
            os.unlink(path)                 # Rest vom letzten Lauf
        old = os.umask(0o177)
        try:
            srv = await asyncio.start_unix_server(lambda r, w: self._client(r, w, local=True), path)
        finally:
            os.umask(old)
        os.chmod(path, 0o600)
        self._servers.append(srv)
        log.info("HTTP/API auf %s", path)

    async def stop(self) -> None:
        await close_servers(self._servers, self._conns)
        self._servers = []
        self._tcp = {}

    @property
    def ports(self) -> list[int]:
        return [sock.getsockname()[1] for s in self._servers for sock in s.sockets
                if isinstance(sock.getsockname(), tuple)]

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, local: bool = False) -> None:
        peer = LOCAL if local else writer.get_extra_info("peername")[0]
        self._conns.add(writer)
        try:
            while True:
                req, keep = await self._read(reader, peer)
                if req is None:
                    break
                if isinstance(req, Response):           # Fehler beim Lesen
                    await self._write(writer, req, False)
                    break
                if not local:
                    req.local = writer.get_extra_info("sockname")[:2]
                if not local and self.allowed is not None and not self.allowed(peer):
                    resp = Response.json({"error": {"key": "forbidden", "message": "Forbidden",
                                                    "hint": None}}, 403)
                else:
                    try:
                        resp = await self.handler(req)
                    except Exception:
                        log.exception("HTTP %s %s", req.method, req.path)
                        resp = Response.json({"error": {"key": "internal_error", "message":
                                                        "Internal server error", "hint": None}}, 500)
                await self._write(writer, resp, keep)
                if not keep:
                    break
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            self._conns.discard(writer)
            writer.close()

    async def _read(self, reader, peer):
        return await read_request(reader, peer, big=BIG)

    async def _write(self, writer, resp: Response, keep: bool) -> None:
        await write_response(writer, resp, keep)


async def _line(reader) -> bytes | None:
    """Eine Zeile – None, wenn sie länger ist als der Lesepuffer (readline wirft dann ValueError)."""
    try:
        return await asyncio.wait_for(reader.readline(), IDLE)
    except ValueError:
        return None


async def read_request(reader, peer, max_body: int = MAX_BODY, big: dict | None = None):
    """Eine HTTP/1.1-Anfrage lesen -> (Request | Response bei Fehler | None am Ende, keep-alive)."""
    line = await _line(reader)
    if line is None:
        return _err(431, "bad_request", "Request line too large"), False
    if not line:
        return None, False
    try:
        method, target, version = line.decode("latin-1").strip().split(" ", 2)
        parts = urllib.parse.urlsplit(target)
    except ValueError:
        return _err(400, "bad_request", "Malformed request line"), False
    headers, size = {}, len(line)
    while True:
        h = await _line(reader)
        size += len(h or b"")
        if h is None or size > MAX_HEAD:
            return _err(431, "bad_request", "Header too large"), False
        if h in (b"\r\n", b"\n", b""):
            break
        k, _, v = h.decode("latin-1").partition(":")
        headers[k.strip().lower()] = v.strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        return _err(501, "not_implemented", "Chunked upload not supported"), False
    raw = headers.get("content-length") or "0"
    if not re.fullmatch(r"[0-9]+", raw):                # int() nähme auch „-5“, „+5“ und „1_0“
        return _err(400, "bad_request", "Invalid Content-Length"), False
    max_body = (big or {}).get(parts.path, max_body) if method.upper() == "POST" else max_body
    length = int(raw) if len(raw) < 16 else max_body + 1
    if length > max_body:
        return _err(413, "bad_request", "Body too large"), False
    body = await asyncio.wait_for(reader.readexactly(length), IDLE if length <= MAX_BODY else 4 * IDLE) if length else b""
    query = {k: v[-1] for k, v in urllib.parse.parse_qs(parts.query, keep_blank_values=True).items()}
    conn = headers.get("connection", "").lower()
    keep = (conn != "close") if version == "HTTP/1.1" else (conn == "keep-alive")
    return Request(method.upper(), urllib.parse.unquote(parts.path), query, headers, body, peer), keep


async def write_response(writer, resp: Response, keep: bool) -> None:
    reason = HTTPStatus(resp.status).phrase if resp.status in HTTPStatus._value2member_map_ else ""
    head = [f"HTTP/1.1 {resp.status} {reason}", f"Content-Length: {len(resp.body)}",
            f"Connection: {'keep-alive' if keep else 'close'}"]
    if not any(k.lower() == "cache-control" for k, _ in resp.headers):
        head.append("Cache-Control: no-store")
    if resp.body or resp.status != 204:
        head.append(f"Content-Type: {resp.content_type}")
    head += [f"{k}: {v}" for k, v in resp.headers]
    writer.write(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + resp.body)
    await writer.drain()


async def close_servers(servers, conns, timeout: float = 2.0) -> None:
    """Server zu, offene Verbindungen selbst schließen, höchstens `timeout` warten.
    Seit Python 3.12 wartet wait_closed() auf ALLE Verbindungen – eine offene Keep-Alive-
    Verbindung (Oberfläche im Browser) hielt sonst das Beenden fest (gemessen auf der OPNsense)."""
    for s in servers:
        s.close()
    for w in list(conns):
        w.close()
    for s in servers:
        try:
            await asyncio.wait_for(s.wait_closed(), timeout)
        except asyncio.TimeoutError:
            pass


def _err(status: int, key: str, message: str) -> Response:
    return Response.json({"error": {"key": key, "message": message, "hint": None}}, status)
