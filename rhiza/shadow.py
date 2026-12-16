"""Schattenbetrieb: jede (oder jede n-te) Anfrage zusätzlich an einen
Vergleichs-Resolver (z. B. Technitium) stellen und Abweichungen protokollieren.

Kategorien:
  gleich         – gleiche Antwort
  rcode          – z. B. wir NOERROR, die anderen NXDOMAIN (wichtigster Fall!)
  leer           – einer hat Daten, der andere nicht
  ips_disjunkt   – beide haben Adressen, aber keine gemeinsame (oft CDN-Rotation)
  fehler_schatten – Vergleichs-Resolver hat nicht geantwortet

Jeder Eintrag merkt sich Rhizas Herkunft (Answer.origin). Der Bericht trennt damit, was sich
von selbst erklärt, von dem, was angesehen werden muss:
  lokal     – nur Rhiza kennt den Namen (Kea, Unbound-Overrides, lokale Zone, Umgehungsschutz)
  filter    – Rhiza filtert (Filterregel, gesperrter Dienst, Umschreibung)
  adguard   – der alte Weg filtert (Antwort nur 0.0.0.0/:: oder Sperr-NXDOMAIN von AdGuard)
  geo       – Rhizas Länder-Sperre (Weltkarte)
  cdn       – beide liefern öffentliche Adressen, nur andere (CDN/GeoDNS: anderer Resolver, andere Antwort)
  nxname    – Rhiza NOERROR leer, alt NXDOMAIN: Compact Denial (RFC 9824, z. B. Cloudflare) – der Server sagt NOERROR
              + NSEC-Typ NXNAME, Unbound prüft DNSSEC und macht NXDOMAIN daraus. Vermutung – Stichprobe prüfen.
Alles andere ist „offen“ und gehört erklärt, bevor umgeschaltet wird.
"""

from __future__ import annotations

import collections
import ipaddress
import json
import os
import random
import time

import dns.asyncquery
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

from .resolver import Answer

ADDR = (dns.rdatatype.A, dns.rdatatype.AAAA)


def _data(rrsets, qtype) -> set[str]:
    return {rd.to_text().lower() for rr in rrsets if rr.rdtype == qtype for rd in rr}


def compare(ours: Answer, theirs: dns.message.Message, qtype: int) -> str:
    if ours.rcode != theirs.rcode():
        return "rcode"
    a, b = _data(ours.answer, qtype), _data(theirs.answer, qtype)
    if a == b:
        return "gleich"
    if not a or not b:
        return "leer"
    if qtype in ADDR and not (a & b):
        return "ips_disjunkt"
    return "abweichend" if qtype not in ADDR else "gleich"   # Überlappung bei IPs = ok


class Shadow:
    def __init__(self, upstream: str, logfile: str, sample: float = 1.0):
        host, _, port = upstream.rpartition(":")
        self.host, self.port = (host or upstream).strip("[]"), int(port or 53)
        self.logfile, self.sample = logfile, sample
        self.counts: collections.Counter = collections.Counter()
        self._private = False

    async def check(self, qname: dns.name.Name, qtype: int, ours: Answer) -> None:
        if random.random() > self.sample:
            return
        q = dns.message.make_query(qname, qtype)
        try:
            theirs = await dns.asyncquery.udp(q, self.host, port=self.port, timeout=3.0)
            kind = compare(ours, theirs, qtype)
            t_rcode, t_data = dns.rcode.to_text(theirs.rcode()), sorted(_data(theirs.answer, qtype))
        except Exception as e:
            kind, t_rcode, t_data = "fehler_schatten", type(e).__name__, []
        self.counts[kind] += 1
        if kind != "gleich":
            rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "name": qname.to_text().lower(),
                   "typ": dns.rdatatype.to_text(qtype), "art": kind, "herkunft": ours.origin,
                   "wir": [dns.rcode.to_text(ours.rcode), sorted(_data(ours.answer, qtype))],
                   "schatten": [t_rcode, t_data]}
            fd = os.open(self.logfile, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)   # Namen: nur für den Eigentümer
            if not self._private:
                os.fchmod(fd, 0o600)
                self._private = True
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


EXPLAIN = {
    "lokal": "nur Rhiza kennt den Namen (Kea, Overrides, lokale Zone, Umgehungsschutz)",
    "filter": "Rhiza filtert (Regel, Dienst, Umschreibung)",
    "adguard": "der alte Weg filtert (AdGuard: 0.0.0.0/:: bzw. Sperre)",
    "geo": "Rhizas Länder-Sperre (Weltkarte)",
    "cdn": "andere öffentliche Adressen (CDN/GeoDNS – anderer Resolver, andere Antwort)",
    "nxname": "NOERROR statt NXDOMAIN – vermutlich Compact Denial (RFC 9824, z. B. Cloudflare); Stichprobe prüfen",
}
_NULL = {"0.0.0.0", "::"}


def explain(rec: dict) -> str | None:
    """Warum weicht dieser Eintrag ab – oder None, wenn er angesehen werden muss."""
    origin = rec.get("herkunft", "")
    if origin in ("local", "special"):
        return "lokal"
    if origin in ("blocked", "service", "rewritten", "curfew"):
        return "filter"
    if origin == "geo":
        return "geo"
    t_rcode, t_data = rec["schatten"]
    if t_data and set(t_data) <= _NULL:
        return "adguard"
    w_rcode, w_data = rec["wir"]
    resolved = origin in ("upstream", "forward", "cache", "stale")
    if resolved and rec.get("art") == "rcode" and w_rcode == "NOERROR" and not w_data and t_rcode == "NXDOMAIN":
        return "nxname"
    if resolved and rec.get("art") == "ips_disjunkt" and w_data and t_data and not (set(w_data) | set(t_data)) & _NULL \
            and not any(_private(x) for x in set(w_data) | set(t_data)):
        return "cdn"
    return None


def _private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def report(path: str, top: int = 15) -> str:
    total = 0
    explained = collections.Counter()
    open_kinds, names = collections.Counter(), collections.defaultdict(collections.Counter)
    examples: dict[str, str] = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            total += 1
            why = explain(rec)
            if why:
                explained[why] += 1
                continue
            key = f'{rec["name"]} {rec["typ"]}'
            open_kinds[rec["art"]] += 1
            names[rec["art"]][key] += 1
            examples.setdefault(key, f'Rhiza {rec["wir"][0]} {rec["wir"][1][:2]} | alt {rec["schatten"][0]} '
                                     f'{rec["schatten"][1][:2]}')
    n_open = sum(open_kinds.values())
    out = [f"Abweichungen gesamt: {total} – davon erklärt {total - n_open}, offen {n_open}"]
    if explained:
        out.append("\nErklärt:")
        for why, n in explained.most_common():
            out.append(f"  {n:5d}  {EXPLAIN[why]}")
    for kind, n in open_kinds.most_common():
        out.append(f"\nOffen – {kind}: {n}")
        for name, c in names[kind].most_common(top):
            out.append(f"  {c:5d}  {name}   ({examples[name]})")
    return "\n".join(out)
