"""Ein gemeinsamer Cache für alle DNS-Prozesse (05.11.2026).

Bei dns_processes > 1 hatte jeder Prozess seinen eigenen Cache: dreimal so viele Anfragen nach draußen, die
Cache-Ansicht zeigte nur den Hauptprozess. Jetzt hält der Hauptprozess den einen Resolver (Cache, Rekursion
bzw. Weiterleitung, Rebind-Schutz, Serve-Stale, Prefetch, gleiche Anfragen zusammenlegen). Die Helfer machen
alles Geräteabhängige selbst (Umschreibungen, Zeitfilter, Filter, Dienste, Länder) und holen nur die Antwort
(Schritt 6) über einen Unix-Socket beim Hauptprozess.

Rahmen je Nachricht: 4 Byte Länge, 2 Byte Kopf-Länge, Kopf (JSON), Rest = DNS-Drahtformat (nur Antwort).
Frage:   {"id", "q": Name, "t": Typ}
Antwort: {"id", "rcode", "cached", "stale", "origin", "ede": [[Code, Text]]} + Nachricht mit answer/authority

Ist der Hauptprozess nicht erreichbar, löst der Helfer selbst auf (eigener Resolver) – DNS läuft weiter.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import struct
import time

import dns.message
import dns.name

from .resolver import Answer

log = logging.getLogger("rhiza.shared")
ENV = "RHIZA_RESOLVE_SOCK"


def _frame(head: dict, wire: bytes = b"") -> bytes:
    h = json.dumps(head, separators=(",", ":")).encode()
    return struct.pack("!IH", 2 + len(h) + len(wire), len(h)) + h + wire


async def _read(reader: asyncio.StreamReader) -> tuple[dict, bytes]:
    n, hl = struct.unpack("!IH", await reader.readexactly(6))
    data = await reader.readexactly(n - 2)
    return json.loads(data[:hl]), data[hl:]


def encode_answer(rid: int, a: Answer) -> bytes:
    m = dns.message.Message()
    m.answer, m.authority = list(a.answer), list(a.authority)
    return _frame({"id": rid, "rcode": a.rcode, "cached": a.cached, "stale": a.stale, "origin": a.origin,
                   "ede": [[int(c), t] for c, t in a.ede]}, m.to_wire() if (a.answer or a.authority) else b"")


def decode_answer(head: dict, wire: bytes) -> Answer:
    m = dns.message.from_wire(wire) if wire else None
    return Answer(head["rcode"], list(m.answer) if m else [], list(m.authority) if m else [],
                  stale=head.get("stale", False), cached=head.get("cached", False),
                  ede=[(c, t) for c, t in head.get("ede", [])], origin=head.get("origin", ""))


class ResolveService:
    """Im Hauptprozess: beantwortet Auflöse-Fragen der Helfer mit dem einen Resolver/Cache."""

    def __init__(self, resolver, path: str):
        self.resolver, self.path = resolver, path
        self.server: asyncio.base_events.Server | None = None
        self.served = 0

    async def start(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.path)
        self.server = await asyncio.start_unix_server(self._client, path=self.path)
        os.chmod(self.path, 0o600)                       # nur root (Rhiza läuft als root)
        log.info("Gemeinsamer Cache: Helfer fragen über %s", self.path)

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.path)

    async def _client(self, reader, writer) -> None:
        lock = asyncio.Lock()

        async def answer(head):
            try:
                a = await self.resolver.resolve(dns.name.from_text(head["q"]), int(head["t"]))
            except Exception as e:                       # noqa: BLE001 – Helfer bekommt SERVFAIL statt Hänger
                log.warning("Gemeinsamer Cache: %s %s – %s", head.get("q"), head.get("t"), e)
                a = Answer(2, origin="error")
            self.served += 1
            out = encode_answer(head["id"], a)
            try:
                async with lock:
                    writer.write(out)
                    await writer.drain()
            except (ConnectionError, OSError):           # Helfer weg (Neustart) – er fragt neu oder löst selbst auf
                pass
        tasks = set()
        try:
            while True:
                head, _ = await _read(reader)
                t = asyncio.ensure_future(answer(head))
                tasks.add(t)
                t.add_done_callback(tasks.discard)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


class RemoteResolver:
    """Im Helfer: sieht aus wie ein Resolver – resolve() fragt den Hauptprozess. Alles andere (lokale Zonen,
    Kea, Upstream-Einstellung für den Rückfall …) liefert der eigene Resolver darunter."""

    def __init__(self, inner, path: str, timeout: float):
        object.__setattr__(self, "inner", inner)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "timeout", timeout)
        object.__setattr__(self, "_w", None)
        object.__setattr__(self, "_pending", {})
        object.__setattr__(self, "_next", 0)
        object.__setattr__(self, "_down_until", 0.0)
        object.__setattr__(self, "_connecting", None)
        object.__setattr__(self, "_timeouts", 0)         # Zeitüberschreitungen in Folge
        object.__setattr__(self, "remote", 0)
        object.__setattr__(self, "fallback", 0)

    def __getattr__(self, name):                         # local, forward, cache, stats, upstream_spec …
        return getattr(self.inner, name)

    def __setattr__(self, name, value):                  # z. B. on_upstream -> eigener Resolver (Rückfall)
        setattr(self.inner, name, value)

    async def _connect(self):
        reader, writer = await asyncio.open_unix_connection(self.path)
        object.__setattr__(self, "_w", writer)
        asyncio.ensure_future(self._reader(reader, writer))
        log.info("Gemeinsamer Cache: verbunden mit dem Hauptprozess")

    async def _reader(self, reader, writer) -> None:
        try:
            while True:
                head, wire = await _read(reader)
                fut = self._pending.pop(head["id"], None)
                if fut is not None and not fut.done():
                    fut.set_result(decode_answer(head, wire))
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            if self._w is writer:
                object.__setattr__(self, "_w", None)
            for fut in list(self._pending.values()):
                if not fut.done():
                    fut.set_exception(ConnectionError("Hauptprozess getrennt"))
            self._pending.clear()

    async def resolve(self, qname, rdtype: int, trace=None) -> Answer:
        if trace is not None or time.monotonic() < self._down_until:
            return await self._local(qname, rdtype, trace)
        rid = None
        try:
            if self._w is None:
                if self._connecting is None:
                    object.__setattr__(self, "_connecting", asyncio.ensure_future(self._connect()))
                try:
                    await self._connecting
                finally:
                    object.__setattr__(self, "_connecting", None)
            rid = (self._next + 1) & 0x7FFFFFFF
            # object.__setattr__: „self._next = …“ ginge über __setattr__ an den inneren Resolver – dann bekäme JEDE
            # Frage die Kennung 1 und gleichzeitige Fragen überschrieben sich (gefunden 18.11.2026)
            object.__setattr__(self, "_next", rid)
            fut = asyncio.get_running_loop().create_future()
            self._pending[rid] = fut
            self._w.write(_frame({"id": rid, "q": qname.to_text(), "t": int(rdtype)}))
            a = await asyncio.wait_for(fut, self.timeout)
            object.__setattr__(self, "remote", self.remote + 1)
            object.__setattr__(self, "_timeouts", 0)
            return a
        except asyncio.TimeoutError:
            # EINE langsame Auflösung (Nameserver antworten nicht) heißt nicht, dass der Hauptprozess weg ist –
            # früher: Verbindung zu, alle offenen Fragen verloren, 5 s ohne gemeinsamen Cache (OPNsense 18.11.2026,
            # alle ~20 s unter echter Last). Erst 3 in Folge gelten als „weg“.
            self._pending.pop(rid, None)
            object.__setattr__(self, "_timeouts", self._timeouts + 1)
            if self._timeouts < 3:
                return await self._local(qname, rdtype, trace)
            return await self._down(f"{self._timeouts} Zeitüberschreitungen in Folge", qname, rdtype, trace)
        except (OSError, ConnectionError, AttributeError) as e:
            if rid is not None:
                self._pending.pop(rid, None)
            return await self._down(str(e) or type(e).__name__, qname, rdtype, trace)

    async def _down(self, why, qname, rdtype, trace):
        if time.monotonic() >= self._down_until:
            log.warning("Gemeinsamer Cache nicht erreichbar (%s) – löse 5 s lang selbst auf", why)
        object.__setattr__(self, "_down_until", time.monotonic() + 5)
        object.__setattr__(self, "_timeouts", 0)
        w = self._w
        object.__setattr__(self, "_w", None)
        if w is not None:
            w.close()
        return await self._local(qname, rdtype, trace)

    async def _local(self, qname, rdtype, trace):
        object.__setattr__(self, "fallback", self.fallback + 1)
        return await self.inner.resolve(qname, rdtype, trace=trace)

