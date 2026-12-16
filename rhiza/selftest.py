"""Leitungs-Selbsttest: Kommen Antworten wirklich von den Root-Servern?

Ein echter Root-Server
  - antwortet auf ". NS" autoritativ (AA gesetzt),
  - bietet keine Rekursion an (RA nicht gesetzt),
  - liefert die Root-Server-Namen (*.root-servers.net),
  - spiegelt die 0x20-Schreibweise.
Zusätzlich wird eine Adresse gefragt, die es nicht gibt (TEST-NET-1):
kommt von dort eine Antwort, fängt jemand Port 53 ab.
"""

from __future__ import annotations

import asyncio
import os
import random
import subprocess
from dataclasses import dataclass, field

import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype

from . import transport
from .config import Config
from .roothints import parse_hints

OK, MANIPULIERT, UNERREICHBAR = "OK", "MANIPULIERT", "UNERREICHBAR"


@dataclass
class SelftestResult:
    status: str
    details: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        return f"Leitungs-Selbsttest: {self.status}\n" + "\n".join(f"  - {d}" for d in self.details)


def _check(reply: transport.Reply, ip: str, suffix: str) -> list[str]:
    m, problems = reply.msg, []
    if m.rcode() != dns.rcode.NOERROR:
        problems.append(f"{ip}: rcode {dns.rcode.to_text(m.rcode())} statt NOERROR")
    if not m.flags & dns.flags.AA:
        problems.append(f"{ip}: AA fehlt – Antwort nicht autoritativ")
    if m.flags & dns.flags.RA:
        problems.append(f"{ip}: RA gesetzt – Root-Server bieten keine Rekursion an")
    ns = [rr for rr in m.answer if rr.rdtype == dns.rdatatype.NS and rr.name == dns.name.root]
    names = [rd.target.to_text().lower() for rr in ns for rd in rr]
    if not names:
        problems.append(f"{ip}: keine Root-NS-Liste in der Antwort")
    elif not all(n.endswith(suffix.lower()) for n in names):
        problems.append(f"{ip}: unerwartete Root-Namen {names[:3]}")
    return problems


async def run(cfg: Config, samples: int = 3) -> SelftestResult:
    hints = [ip for _, ip in parse_hints(cfg.root_hints, cfg.ipv6)]
    picks = random.sample(hints, min(samples, len(hints)))
    details, problems, answered = [], [], 0

    async def ask(ip, tcp=False):
        return await transport.query(ip, dns.name.root, dns.rdatatype.NS, port=cfg.upstream_port,
                                     timeout=cfg.timeout, use_0x20=True, force_tcp=tcp,
                                     edns_payload=cfg.edns_payload)

    for ip in picks:
        try:
            reply = await ask(ip)
            answered += 1
            p = _check(reply, ip, cfg.selftest_expect_suffix)
            problems += p
            if not p:
                details.append(f"{ip}: echt ({reply.rtt * 1000:.0f} ms{', TCP' if reply.tcp else ''})")
        except transport.CaseMismatch:
            answered += 1
            problems.append(f"{ip}: 0x20-Schreibweise verändert – Antwort kommt nicht vom Root-Server")
        except transport.TransportError as e:
            details.append(f"{ip}: keine Antwort per UDP ({e})")

    # TCP-Gegenprobe an einem Root-Server
    try:
        reply = await ask(picks[0], tcp=True)
        answered += 1
        p = _check(reply, picks[0] + " (TCP)", cfg.selftest_expect_suffix)
        problems += p
        if not p:
            details.append(f"{picks[0]} (TCP): echt ({reply.rtt * 1000:.0f} ms)")
    except transport.TransportError as e:
        details.append(f"{picks[0]} (TCP): keine Antwort ({e})")

    # Kanarienvogel: diese Adresse existiert nicht – jede Antwort ist gefälscht
    if cfg.selftest_canary:
        try:
            await transport.query(cfg.selftest_canary, dns.name.root, dns.rdatatype.NS,
                                  port=cfg.upstream_port, timeout=1.5, use_0x20=False)
            problems.append(f"{cfg.selftest_canary}: Antwort von nicht existierender Adresse "
                            f"– Port 53 wird abgefangen")
        except transport.TransportError:
            details.append(f"{cfg.selftest_canary} (gibt es nicht): schweigt – gut")

    if problems:
        return SelftestResult(MANIPULIERT, problems + details)
    if answered == 0:
        return SelftestResult(UNERREICHBAR, details + ["Port 53 ins Internet gesperrt?"])
    return SelftestResult(OK, details)


def run_hook(cfg: Config, result: SelftestResult) -> None:
    if not cfg.selftest_hook or result.status == OK:
        return
    env = dict(os.environ, RHIZA_STATUS=result.status,
               RHIZA_DETAILS="\n".join(result.details))
    subprocess.Popen(cfg.selftest_hook, shell=True, env=env)


async def periodic(cfg: Config, log, on_result=None, skip=None) -> None:
    """skip(): True = diesmal nicht prüfen (z. B. beim Weiterleiten – die Root-Leitung wird dann nicht genutzt)."""
    while cfg.selftest_interval > 0:
        await asyncio.sleep(cfg.selftest_interval)
        if skip is not None and skip():
            continue
        res = await run(cfg)
        (log.info if res.status == OK else log.error)(str(res))
        run_hook(cfg, res)
        if on_result is not None:
            on_result(res)
