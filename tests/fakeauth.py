"""Mini-Autoritative für Tests: echte DNS-Pakete über UDP/TCP auf 127.0.0.x.

Jeder Server bedient eine oder mehrere Zonen und kann gezielt kaputt sein:
  drop      – antwortet nie (toter Server)
  delay     – antwortet verzögert (Sekunden)
  tc        – setzt über UDP immer das TC-Bit (erzwingt TCP)
  nocase    – spiegelt die 0x20-Schreibweise nicht
  poison    – hängt fremde Daten an (Cache-Poisoning-Versuch)
  servfail  – antwortet immer SERVFAIL
  refused   – antwortet immer REFUSED (lame)
  ent_nx    – antwortet NXDOMAIN für leere Zwischenknoten (kaputt, kommt vor)
  intercept – verhält sich wie eine Abfang-Box: RA gesetzt, NXDOMAIN für alles
"""

from __future__ import annotations

import asyncio
import struct

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.zone

from . import netmap

IN = dns.rdataclass.IN


class FakeAuth:
    def __init__(self, ip: str, port: int, zones: list[str] = (), **modes):
        self.ip, self.port = ip, port
        self.zones = [dns.zone.from_text(z, origin=None, relativize=False) for z in zones]
        self.modes = dict(modes)
        self.log: list[tuple[str, str, str]] = []      # (qname wie empfangen, typ, proto)
        self._udp = None
        self._tcp = None

    # ---------------------------------------------------------------- Server
    async def start(self):
        loop = asyncio.get_running_loop()
        bind = netmap.addr(self.ip, self.port)      # ohne Loopback-Aliase: 127.0.0.1 + eigener Port
        self._udp, _ = await loop.create_datagram_endpoint(
            lambda: _Udp(self), local_addr=bind)
        self._tcp = await asyncio.start_server(self._handle_tcp, *bind)
        return self

    async def stop(self):
        if self._udp:
            self._udp.close()
        if self._tcp:
            self._tcp.close()
            await self._tcp.wait_closed()

    async def _handle_tcp(self, reader, writer):
        try:
            while True:
                hdr = await reader.readexactly(2)
                data = await reader.readexactly(struct.unpack("!H", hdr)[0])
                resp = await self.handle(data, "tcp")
                if resp is not None:
                    writer.write(struct.pack("!H", len(resp)) + resp)
                    await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    # ---------------------------------------------------------------- Logik
    def names_received(self) -> list[str]:
        return [n for n, _, _ in self.log]

    async def handle(self, wire: bytes, proto: str) -> bytes | None:
        q = dns.message.from_wire(wire)
        qn = q.question[0]
        self.log.append((qn.name.to_text(), dns.rdatatype.to_text(qn.rdtype), proto))
        m = self.modes
        if m.get("drop"):
            return None
        if m.get("delay"):
            await asyncio.sleep(m["delay"])
        r = dns.message.make_response(q)
        if m.get("intercept"):
            r.flags |= dns.flags.RA
            r.set_rcode(dns.rcode.NXDOMAIN)
            return r.to_wire()
        if m.get("servfail"):
            r.set_rcode(dns.rcode.SERVFAIL)
            return r.to_wire()
        if m.get("refused"):
            r.set_rcode(dns.rcode.REFUSED)
            return r.to_wire()
        if m.get("tc") and proto == "udp":
            r.flags |= dns.flags.TC
            return r.to_wire()
        self._answer(r, qn.name, qn.rdtype)
        if m.get("nocase"):
            r.question[0].name = qn.name.canonicalize()
        if m.get("poison"):
            r.answer.append(dns.rrset.from_text("www.example.de.", 86400, "IN", "A", "6.6.6.6"))
            r.additional.append(dns.rrset.from_text("ns1.example.de.", 86400, "IN", "A", "6.6.6.6"))
        limit = 65535
        if proto == "udp":
            limit = q.payload if q.edns >= 0 else 512
        try:
            return r.to_wire(max_size=limit)
        except dns.exception.TooBig:           # wie echte Server: TC setzen
            r.answer.clear(), r.authority.clear(), r.additional.clear()
            r.flags |= dns.flags.TC
            return r.to_wire()

    def _zone_for(self, qname):
        best = None
        for z in self.zones:
            if qname.is_subdomain(z.origin) and (best is None or len(z.origin) > len(best.origin)):
                best = z
        return best

    def _answer(self, r, qname, qtype):
        z = self._zone_for(qname)
        if z is None:
            r.set_rcode(dns.rcode.REFUSED)
            return
        # Delegation zwischen Apex (exkl.) und qname (inkl.)?
        for n_labels in range(len(z.origin.labels) + 1, len(qname.labels) + 1):
            cut = dns.name.Name(qname.labels[-n_labels:])
            node = z.get_node(cut)
            if node is not None:
                ns = node.get_rdataset(IN, dns.rdatatype.NS)
                if ns is not None:
                    r.authority.append(dns.rrset.from_rdata_list(cut, ns.ttl, list(ns)))
                    for rd in ns:
                        for t in (dns.rdatatype.A, dns.rdatatype.AAAA):
                            g = z.get_rdataset(rd.target, t)
                            if g is not None:
                                r.additional.append(dns.rrset.from_rdata_list(rd.target, g.ttl, list(g)))
                    return
        r.flags |= dns.flags.AA
        soa = z.get_rdataset(z.origin, dns.rdatatype.SOA)
        soa_rr = dns.rrset.from_rdata_list(z.origin, soa.ttl, list(soa))
        name, chased = qname, 0
        while True:
            node = z.get_node(name)
            if node is None:
                ent = any(n != name and n.is_subdomain(name) for n in z.nodes)
                if ent and self.modes.get("ent_nx"):
                    ent = False
                if not ent and name == qname:
                    r.set_rcode(dns.rcode.NXDOMAIN)
                if not r.answer:
                    r.authority.append(soa_rr)
                return
            rds = node.get_rdataset(IN, qtype)
            if rds is not None:
                r.answer.append(dns.rrset.from_rdata_list(name, rds.ttl, list(rds)))
                if qtype == dns.rdatatype.NS:      # wie echte Server: Adressen mitliefern
                    for rd in rds:
                        g = z.get_rdataset(rd.target, dns.rdatatype.A)
                        if g is not None:
                            r.additional.append(dns.rrset.from_rdata_list(rd.target, g.ttl, list(g)))
                return
            cn = node.get_rdataset(IN, dns.rdatatype.CNAME)
            if cn is not None and qtype != dns.rdatatype.CNAME:
                r.answer.append(dns.rrset.from_rdata_list(name, cn.ttl, list(cn)))
                target = cn[0].target
                chased += 1
                if chased > 8 or not target.is_subdomain(z.origin):
                    return
                name = target
                continue
            if not r.answer:
                r.authority.append(soa_rr)
            return


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, srv: FakeAuth):
        self.srv = srv

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        async def run():
            resp = await self.srv.handle(data, "udp")
            if resp is not None:
                self.transport.sendto(resp, addr)
        asyncio.get_running_loop().create_task(run())
