"""Was Unbound auf OPNsense nebenbei erledigt – und Rhiza deshalb auch können muss.

1. Lokal bediente Zonen (RFC 6303, 6761, 6762, 7686, 8375):
   Reverse-Zonen privater Netze, home.arpa, local., onion., invalid.
   werden selbst mit NXDOMAIN beantwortet und nie ins Internet geschickt.
   localhost. liefert 127.0.0.1 / ::1.
2. Forward-Zonen: z. B. localdomain. und 168.192.in-addr.arpa. an dnsmasq,
   das die DHCP-Namen kennt. Eine Forward-Zone hat Vorrang vor (1).
3. Lokale Einträge (Overrides/Rewrites), optional nur für bestimmte Clients
   oder mit Ausnahmen – z. B. LANCache, aber nicht für den Cache selbst.
4. Umgehungsschutz-Sonderdomains (wie Pi-hole): Firefox-Kanarienvogel,
   iCloud Private Relay, Discovery of Designated Resolvers (RFC 9462).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

N = dns.name.from_text
LOCAL_SOA_TTL = 3600

# --- 1. Lokal bediente Zonen ------------------------------------------------
_RFC6303_V4 = (
    ["0.in-addr.arpa.", "10.in-addr.arpa.", "127.in-addr.arpa.", "254.169.in-addr.arpa.",
     "168.192.in-addr.arpa.", "2.0.192.in-addr.arpa.", "100.51.198.in-addr.arpa.",
     "113.0.203.in-addr.arpa.", "255.255.255.255.in-addr.arpa."]
    + [f"{i}.172.in-addr.arpa." for i in range(16, 32)]           # 172.16.0.0/12
    + [f"{i}.100.in-addr.arpa." for i in range(64, 128)]          # 100.64.0.0/10 (CGNAT)
)
_RFC6303_V6 = [
    "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",   # ::
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",   # ::1
    "c.f.ip6.arpa.", "d.f.ip6.arpa.",                                               # fc00::/7
    "8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.", "a.e.f.ip6.arpa.", "b.e.f.ip6.arpa.",   # fe80::/10
    "8.b.d.0.1.0.0.2.ip6.arpa.",                                                    # 2001:db8::/32
]
_SPECIAL_USE = ["home.arpa.", "local.", "onion.", "invalid.", "localhost."]
LOCALLY_SERVED = [N(z) for z in _RFC6303_V4 + _RFC6303_V6 + _SPECIAL_USE]

# --- 4. Umgehungsschutz ------------------------------------------------------
SPECIAL_NXDOMAIN = [N("use-application-dns.net."),                 # Firefox: kein eigenes DoH
                    N("mask.icloud.com."), N("mask-h2.icloud.com.")]  # iCloud Private Relay aus
SPECIAL_NODATA = [N("resolver.arpa.")]                              # RFC 9462 (DDR) abschalten


@dataclass
class LocalAnswer:
    rcode: int
    answer: list = field(default_factory=list)
    authority: list = field(default_factory=list)
    reason: str = ""


def _soa(zone: dns.name.Name) -> dns.rrset.RRset:
    return dns.rrset.from_text(zone, LOCAL_SOA_TTL, "IN", "SOA",
                               f"localhost. nobody.invalid. 1 3600 1200 604800 {LOCAL_SOA_TTL}")


def _key(labels) -> tuple:
    return tuple(l.lower() for l in labels)


class ZoneIndex:
    """Zonen nach ihren (kleingeschriebenen) Labels – die längste passende Zone eines Namens in
    höchstens so vielen Wörterbuch-Zugriffen, wie der Name Labels hat. Gemessen (OPNsense, Lasttest):
    vorher bei jeder Anfrage ~100 Vergleiche mit dnspythons is_subdomain – der größte Einzelposten."""

    def __init__(self, zones):
        self.zones = {_key(z.labels): z for z in zones}

    def longest(self, name: dns.name.Name, labels: tuple | None = None) -> dns.name.Name | None:
        if not self.zones:
            return None
        labels = labels if labels is not None else _key(name.labels)
        d = self.zones
        for i in range(len(labels)):
            z = d.get(labels[i:])
            if z is not None:
                return z
        return None


def _longest(name: dns.name.Name, zones) -> dns.name.Name | None:
    return ZoneIndex(zones).longest(name)


_SPECIAL_NX_IDX = ZoneIndex(SPECIAL_NXDOMAIN)
_SPECIAL_NODATA_IDX = ZoneIndex(SPECIAL_NODATA)
_LOCALHOST = N("localhost.")


def _nets(items) -> list:
    return [ipaddress.ip_network(x, strict=False) for x in (items or [])]


def _in(ip: str | None, nets) -> bool:
    if ip is None:
        return False
    addr = ipaddress.ip_address(ip.split("%")[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in n for n in nets)


# --- 2. Forward-Zonen ----------------------------------------------------------
class ForwardZones:
    def __init__(self, spec: dict[str, list[str] | str] | None):
        self.zones: dict[dns.name.Name, list[tuple[str, int]]] = {}
        for zone, servers in (spec or {}).items():
            if isinstance(servers, str):
                servers = [servers]
            parsed = []
            for s in servers:
                host, _, port = s.rpartition(":") if s.count(":") == 1 or s.startswith("[") else (s, "", "")
                parsed.append(((host or s).strip("[]"), int(port or 53)))
            self.zones[N(zone if zone.endswith(".") else zone + ".")] = parsed
        self._idx = ZoneIndex(self.zones)

    def match(self, name: dns.name.Name, labels: tuple | None = None):
        z = self._idx.longest(name, labels)
        return (z, self.zones[z]) if z is not None else None


# --- 1. + 4. clientunabhängig ------------------------------------------------
class LocalZones:
    def __init__(self, forward: ForwardZones, locally_served: bool = True, special_domains: bool = True,
                 kea=None):
        self.forward = forward
        self.locally_served = LOCALLY_SERVED if locally_served else []
        self._served_idx = ZoneIndex(self.locally_served)
        self.special = special_domains
        self.kea = kea                                         # rhiza.kea.KeaHosts oder None
        self._kea_zones, self._kea_idx = None, ZoneIndex([])

    def answer(self, qname: dns.name.Name, rdtype: int) -> LocalAnswer | None:
        """Antwort ohne Upstream – oder None, wenn normal aufgelöst werden soll."""
        labels = _key(qname.labels)
        if self.special:
            if _SPECIAL_NX_IDX.longest(qname, labels) is not None:
                return LocalAnswer(dns.rcode.NXDOMAIN, reason="Umgehungsschutz")
            z = _SPECIAL_NODATA_IDX.longest(qname, labels)
            if z is not None:
                return LocalAnswer(dns.rcode.NOERROR, [], [_soa(z)], reason="Umgehungsschutz (DDR)")
        if self.forward.match(qname, labels) is not None:
            return None                                        # Forward-Zone hat Vorrang
        z = self._served_idx.longest(qname, labels)
        if self.kea is not None:
            ka = self.kea.answer(qname, rdtype)
            if ka is not None:
                return ka
            kz = self.kea.zones()                              # unbekannte DHCP-Namen: NXDOMAIN
            if kz is not self._kea_zones:                      # neu eingelesen -> Index neu
                self._kea_zones, self._kea_idx = kz, ZoneIndex(kz)
            z2 = self._kea_idx.longest(qname, labels)
            if z2 is not None and (z is None or len(z2) > len(z)):
                z = z2
        if z is None:
            return None
        if z == _LOCALHOST:
            if qname == z and rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                addr = "127.0.0.1" if rdtype == dns.rdatatype.A else "::1"
                return LocalAnswer(dns.rcode.NOERROR,
                                   [dns.rrset.from_text(qname, 3600, "IN", rdtype, addr)], reason="localhost")
            if qname == z:
                return LocalAnswer(dns.rcode.NOERROR, [], [_soa(z)], reason="localhost")
        if qname == z and rdtype in (dns.rdatatype.SOA, dns.rdatatype.NS):
            if rdtype == dns.rdatatype.SOA:
                return LocalAnswer(dns.rcode.NOERROR, [_soa(z)], reason="lokale Zone")
            return LocalAnswer(dns.rcode.NOERROR, [], [_soa(z)], reason="lokale Zone")
        if qname == z:
            return LocalAnswer(dns.rcode.NOERROR, [], [_soa(z)], reason="lokale Zone")
        return LocalAnswer(dns.rcode.NXDOMAIN, [], [_soa(z)], reason="lokale Zone")


# --- 3. Lokale Einträge, clientabhängig ---------------------------------------
@dataclass
class _Record:
    name: dns.name.Name
    wildcard: bool
    rdtype: int
    rdatas: list
    ttl: int
    only: list
    exclude: list


class LocalRecords:
    """Einträge aus der Konfiguration:

        [[local]]
        name   = "lancache.steamcontent.com"
        type   = "A"
        value  = "192.168.13.78"          # oder Liste
        except = ["192.168.13.78/32"]     # diese Clients lösen normal auf
        # only = ["192.168.5.0/24"]      # gilt nur für diese Clients

    Ein Name mit führendem "*." gilt für alle Subdomains (nicht für den Namen selbst).
    Hat ein Name Einträge, aber nicht vom gefragten Typ, gibt es NODATA –
    wie Unbound bei local-data ("transparent").
    """

    def __init__(self, entries: list[dict] | None):
        self.records: list[_Record] = []
        self._exact: dict[tuple, list] = {}                    # Name -> [(Reihenfolge, Eintrag)]
        self._wild: dict[tuple, list] = {}                     # Basis von *.x -> [(Reihenfolge, Eintrag)]
        for e in entries or []:
            raw = e["name"].strip()
            wildcard = raw.startswith("*.")
            name = N(raw[2:] if wildcard else raw)
            rdtype = dns.rdatatype.from_text(e.get("type", "A").upper())
            values = e["value"] if isinstance(e["value"], list) else [e["value"]]
            rdatas = [dns.rdata.from_text(dns.rdataclass.IN, rdtype, v, origin=dns.name.root, relativize=False)
                      for v in values]
            rec = _Record(name, wildcard, rdtype, rdatas, int(e.get("ttl", 300)),
                          _nets(e.get("only")), _nets(e.get("except")))
            (self._wild if wildcard else self._exact).setdefault(_key(name.labels), []).append((len(self.records), rec))
            self.records.append(rec)

    def _applies(self, r: _Record, qname: dns.name.Name, client: str | None) -> bool:
        if r.wildcard:
            if not (qname.is_subdomain(r.name) and qname != r.name):
                return False
        elif qname != r.name:
            return False
        if r.only and not _in(client, r.only):
            return False
        if r.exclude and _in(client, r.exclude):
            return False
        return True

    def answer(self, qname: dns.name.Name, rdtype: int, client: str | None) -> LocalAnswer | None:
        # Index statt Durchlauf über alle Einträge (158 Unbound-Overrides: war ~1,4 ms je Anfrage)
        labels = _key(qname.labels)
        cands = list(self._exact.get(labels, ()))
        if self._wild:
            for i in range(1, len(labels)):
                cands += self._wild.get(labels[i:], ())
        if not cands:
            return None
        cands.sort(key=lambda x: x[0])                         # Reihenfolge der Konfiguration
        hits = [r for _, r in cands if self._applies(r, qname, client)]
        if not hits:
            return None
        match = [r for r in hits if r.rdtype == rdtype or rdtype == dns.rdatatype.ANY]
        if not match:
            cn = [r for r in hits if r.rdtype == dns.rdatatype.CNAME]
            if cn:
                match = cn
        if not match:
            return LocalAnswer(dns.rcode.NOERROR, [], [], reason="lokaler Eintrag (NODATA)")
        # gleicher Typ aus mehreren Einträgen -> ein RRset (doppelte RDATA fallen weg)
        by_type: dict[int, tuple[int, list]] = {}
        for r in match:
            ttl, rds = by_type.get(r.rdtype, (r.ttl, []))
            by_type[r.rdtype] = (min(ttl, r.ttl), rds + r.rdatas)
        out = [dns.rrset.from_rdata_list(qname, ttl, rds) for ttl, rds in by_type.values()]
        return LocalAnswer(dns.rcode.NOERROR, out, reason="lokaler Eintrag")
