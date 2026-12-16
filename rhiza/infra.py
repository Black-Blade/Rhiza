"""Infrastruktur-Cache: gemessene Antwortzeiten (SRTT) und Eigenheiten je
Server-IP. Grundlage für die latenzbasierte Serverauswahl.

Einträge verfallen nach 15 Minuten (wie Unbound infra-host-ttl), damit ein
einmal langsamer oder ausgefallener Server wieder eine Chance bekommt.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

UNKNOWN_RTT = 0.200      # Annahme für noch nie gemessene Server
MAX_RTT = 10.0
ENTRY_TTL = 900.0


@dataclass
class ServerInfo:
    srtt: float = UNKNOWN_RTT
    samples: int = 0
    timeouts: int = 0            # aufeinanderfolgende
    no_case: bool = False        # spiegelt 0x20-Schreibweise nicht
    updated: float = field(default_factory=time.monotonic)


class Infra:
    def __init__(self):
        self._d: dict[str, ServerInfo] = {}

    def get(self, ip: str) -> ServerInfo:
        info = self._d.get(ip)
        if info is None or time.monotonic() - info.updated > ENTRY_TTL:
            info = ServerInfo()
            self._d[ip] = info
        return info

    def ordered(self, ips: list[str]) -> list[str]:
        seen, uniq = set(), []
        for ip in ips:
            if ip not in seen:
                seen.add(ip)
                uniq.append(ip)
        return sorted(uniq, key=lambda ip: self.get(ip).srtt)

    def success(self, ip: str, rtt: float) -> None:
        info = self.get(ip)
        info.srtt = rtt if info.samples == 0 else 0.7 * info.srtt + 0.3 * rtt
        info.samples += 1
        info.timeouts = 0
        info.updated = time.monotonic()

    def timeout(self, ip: str, timeout: float) -> None:
        info = self.get(ip)
        info.srtt = min(MAX_RTT, max(info.srtt * 2, timeout))
        info.timeouts += 1
        info.updated = time.monotonic()

    def failure(self, ip: str) -> None:
        """Server hat geantwortet, aber unbrauchbar (SERVFAIL, REFUSED, lame)."""
        info = self.get(ip)
        info.srtt = min(MAX_RTT, info.srtt + 1.0)
        info.updated = time.monotonic()

    def snapshot(self) -> dict[str, ServerInfo]:
        return dict(self._d)
