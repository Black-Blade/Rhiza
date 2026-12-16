"""Client-Gruppen: welche Gruppe gilt für eine Client-IP?

Mitglieder sind IPs oder Netze (CIDR). Das genaueste Netz gewinnt (eine einzelne IP schlägt das
VLAN), bei Gleichstand die ältere Gruppe. Wer nirgends passt, ist „Standard“ (None) – dort gelten
die bisherigen, globalen Einstellungen. Gruppen weichen nur ab, wo sie es ausdrücklich sagen
(wie AdGuards „globale Einstellungen verwenden“): Listen-Auswahl, Filter aus, eigene Dienste,
eigene Länder. Später kommen DoT-/DoH-Kennungen als Mitglieder dazu (Teil 1.5).
"""

from __future__ import annotations

import ipaddress


def parse_member(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    t = str(text).strip()
    try:
        return ipaddress.ip_network(t, strict=False)
    except ValueError:
        raise ValueError(f"„{t}“ ist keine IP-Adresse und kein Netz (z. B. 192.168.5.161 oder 192.168.27.0/24)") from None


def normalize_members(items) -> list[str]:
    if not isinstance(items, list):
        raise ValueError("members muss eine Liste sein")
    out = []
    for x in items:
        if str(x).strip():
            n = parse_member(x)
            s = str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)
            if s not in out:
                out.append(s)
    return out


class ClientGroups:
    def __init__(self, groups: list[dict]):
        self.groups = {g["id"]: g for g in groups}
        self._nets = []                                   # (Präfixlänge, Gruppen-ID, Netz)
        for g in groups:
            for m in g.get("members", []):
                n = parse_member(m)
                self._nets.append((n.prefixlen + (0 if n.version == 6 else 96), g["id"], n))
        self._nets.sort(key=lambda x: (-x[0], x[1]))      # genauestes zuerst, dann ältere Gruppe
        self._cache: dict[str, tuple] = {}

    def lookup(self, client_ip: str | None):
        """-> (Gruppe | None, wie erkannt: "IP" | "Subnetz" | None)."""
        if not client_ip:
            return None, None
        hit = self._cache.get(client_ip)
        if hit is not None:
            return hit
        try:
            addr = ipaddress.ip_address(client_ip.split("%")[0])
        except ValueError:
            return None, None
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        res = (None, None)
        for _, gid, net in self._nets:
            if addr.version == net.version and addr in net:
                res = (self.groups[gid], "IP" if net.prefixlen == net.max_prefixlen else "Subnetz")
                break
        if len(self._cache) > 10_000:
            self._cache.clear()
        self._cache[client_ip] = res
        return res
