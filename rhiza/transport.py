"""Einzelne iterative Anfrage an einen autoritativen Server.

- zufällige Query-ID und zufälliger Quellport (OS, Port 0)
- 0x20: zufällige Groß-/Kleinschreibung des Namens, Antwort muss sie spiegeln
- EDNS(0) mit 1232 Byte Puffer
- TC-Bit -> automatisch per TCP wiederholen
- FORMERR/NOTIMP mit EDNS -> einmal ohne EDNS wiederholen (alte Server)
"""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode


class TransportError(Exception):
    pass


class QueryTimeout(TransportError):
    pass


class CaseMismatch(TransportError):
    """Server spiegelt die 0x20-Schreibweise nicht – per TCP wiederholen."""


@dataclass
class Reply:
    msg: dns.message.Message
    rtt: float
    tcp: bool
    shared: bool = False      # Antwort einer gleichen, parallel laufenden Anfrage übernommen


def randomize_case(name: dns.name.Name) -> dns.name.Name:
    labels = []
    for label in name.labels:
        b = bytearray(label)
        bits = secrets.randbits(max(1, len(b)))
        for i, c in enumerate(b):
            if 0x61 <= c <= 0x7A or 0x41 <= c <= 0x5A:
                b[i] = (c | 0x20) if (bits >> i) & 1 else (c & ~0x20)
        labels.append(bytes(b))
    return dns.name.Name(labels)


def _make_query(qname, rdtype, edns_payload: int | None, rd: bool = False) -> dns.message.Message:
    flags = dns.flags.RD if rd else 0      # iterativ ohne RD; an Forwarder mit RD
    if edns_payload:
        return dns.message.make_query(qname, rdtype, use_edns=0, payload=edns_payload, flags=flags)
    return dns.message.make_query(qname, rdtype, use_edns=False, flags=flags)


async def query(ip: str, qname: dns.name.Name, rdtype: int, *, port: int = 53,
                timeout: float = 2.0, use_0x20: bool = True,
                edns_payload: int = 1232, force_tcp: bool = False, rd: bool = False) -> Reply:
    loop = asyncio.get_running_loop()
    sent_name = randomize_case(qname) if (use_0x20 and not force_tcp) else qname
    edns = edns_payload
    for attempt in range(2):
        q = _make_query(sent_name, rdtype, edns, rd)
        start = loop.time()
        tcp = force_tcp
        try:
            if not tcp:
                try:
                    r = await dns.asyncquery.udp(q, ip, timeout=timeout, port=port,
                                                 ignore_unexpected=True,
                                                 raise_on_truncation=True)
                except dns.message.Truncated:
                    tcp = True
            if tcp:
                q = _make_query(qname, rdtype, edns, rd)
                remaining = max(0.2, timeout - (loop.time() - start))
                r = await dns.asyncquery.tcp(q, ip, timeout=remaining, port=port)
        except dns.exception.Timeout as e:
            raise QueryTimeout(f"{ip}: Timeout") from e
        except (OSError, EOFError, dns.exception.DNSException, ValueError) as e:
            raise TransportError(f"{ip}: {type(e).__name__}: {e}") from e

        rtt = loop.time() - start
        if not r.question:
            raise TransportError(f"{ip}: Antwort ohne Question-Sektion")
        if not tcp and use_0x20 and r.question[0].name.labels != q.question[0].name.labels:
            raise CaseMismatch(f"{ip}: 0x20-Schreibweise nicht gespiegelt")
        if edns and attempt == 0 and r.rcode() in (dns.rcode.FORMERR, dns.rcode.NOTIMP):
            edns = None      # ohne EDNS nochmal
            continue
        return Reply(r, rtt, tcp)
    return Reply(r, rtt, tcp)
