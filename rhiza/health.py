"""Gesundheitsprüfung für Monit, Docker oder systemd: fragt den laufenden
Listener nach "localhost." – das beantwortet Rhiza immer selbst, ohne Upstream.
Damit prüft der Test genau den Dienst und nicht die Internetleitung."""

from __future__ import annotations

import time

import dns.asyncquery
import dns.message
import dns.rcode
import dns.rdatatype


async def check(host: str, port: int, timeout: float = 2.0) -> tuple[bool, str]:
    if host in ("", "0.0.0.0"):
        host = "127.0.0.1"
    elif host == "::":
        host = "::1"
    q = dns.message.make_query("localhost.", "A")
    t0 = time.perf_counter()
    try:
        r = await dns.asyncquery.udp(q, host, port=port, timeout=timeout)
    except Exception as e:
        return False, f"keine Antwort von {host}:{port} ({type(e).__name__})"
    ms = (time.perf_counter() - t0) * 1000
    addrs = [rd.address for rr in r.answer if rr.rdtype == dns.rdatatype.A for rd in rr]
    if r.rcode() == dns.rcode.NOERROR and "127.0.0.1" in addrs:
        return True, f"ok – {host}:{port} antwortet in {ms:.1f} ms"
    return False, f"falsche Antwort von {host}:{port}: {dns.rcode.to_text(r.rcode())} {addrs}"
