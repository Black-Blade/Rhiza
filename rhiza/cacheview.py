"""Cache-Ansicht für die Oberfläche – nach dem Vorbild von Technitiums „Cache“-Reiter.

Ebene für Ebene ab Root: links die Labels darunter, rechts die Einträge genau dieses Namens
mit TTL, Daten, Glue, Messwerten der Nameserver (SRTT aus infra) und Herkunft der Antwort.
Feldnamen wie bei Technitium (rData, glueRecords, nameServerMetadata, responseMetadata,
lastUsedOn), damit beides nebeneinander vergleichbar ist. Kein DNSSEC-Status – Rhiza
validiert (noch) nicht.

Läuft in einem Arbeits-Thread auf einer Kopie der Einträge (Cache.entries()).
"""

from __future__ import annotations

import datetime as dt

import dns.name
import dns.rdatatype

from .cache import NX, RANK_ADDITIONAL, RANK_ANSWER, RANK_AUTHORITY, Cache

RANKS = {RANK_ANSWER: "Antwort", RANK_AUTHORITY: "Referral", RANK_ADDITIONAL: "Glue"}
_ORDER = {t: i for i, t in enumerate(["SOA", "NS", "DS", "A", "AAAA", "CNAME", "DNAME", "MX", "TXT"])}


def duration(sec: float) -> str:
    """514195 -> '5d22h49m55s' (wie Technitium)."""
    sec = int(max(0, sec))
    d, rest = divmod(sec, 86400)
    h, rest = divmod(rest, 3600)
    m, s = divmod(rest, 60)
    out = "".join(f"{v}{u}" for v, u in ((d, "d"), (h, "h"), (m, "m")) if v)
    return out + f"{s}s" if out or s else "0s"


def when(ts: float | None) -> str | None:
    if not ts:
        return None
    return dt.datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def parse_node(text: str) -> dns.name.Name:
    text = (text or "").strip().lower().rstrip(".")
    if not text:
        return dns.name.root
    if len(text) > 253 or any(ch.isspace() for ch in text):
        raise ValueError("Name ungültig")
    return dns.name.from_text(text + ".")


def view(items, node: dns.name.Name, infra: dict, now: float, stale_max_age: float) -> dict:
    here, below = Cache.browse(items, node)
    # IP -> Nameserver-Namen aus dem Cache (für „d.root-servers.net (199.7.91.13)“)
    names: dict[str, list[str]] = {}
    addrs: dict[dns.name.Name, list[str]] = {}
    for (name, rdtype), e in items:
        if rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA) and e.rrset is not None:
            for rd in e.rrset:
                names.setdefault(rd.address, []).append(name.to_text(omit_final_dot=True))
                addrs.setdefault(name, []).append(rd.address)

    def server_text(server: str) -> str:
        ip = server.rsplit(":", 1)[0] if server.count(":") == 1 else server
        known = names.get(ip)
        return f"{known[0]} ({server})" if known else server

    records = []
    for name, rdtype, e in here:
        left = e.expires - now
        rec: dict = {"name": name.to_text(omit_final_dot=True) or ".",
                     "type": "ANY (NXDOMAIN)" if rdtype == NX else dns.rdatatype.to_text(rdtype),
                     "ttl": f"{int(max(0, left))} ({duration(left)})" if left > 0
                     else f"abgelaufen seit {duration(-left)}" + (" – noch als „stale“ nutzbar"
                                                                    if -left <= stale_max_age else ""),
                     "originalTtl": e.orig_ttl, "rank": RANKS.get(e.rank, str(e.rank))}
        if e.rrset is not None:
            rec["rData"] = [rd.to_text() for rd in e.rrset]
        else:
            rec["negative"] = "NXDOMAIN" if e.nxdomain else "NODATA"
            if e.soa is not None:
                rec["soa"] = [f"{e.soa.name.to_text()} {rd.to_text()}" for rd in e.soa]
        if rdtype == dns.rdatatype.NS and e.rrset is not None:
            glue, meta = {}, {}
            for rd in e.rrset:
                ips = addrs.get(rd.target.canonicalize(), [])
                glue[rd.target.to_text(omit_final_dot=True)] = ips
                for ip in ips:
                    info = infra.get(ip)
                    meta[f"{rd.target.to_text(omit_final_dot=True)} ({ip})"] = None if info is None else {
                        "smoothedRoundTripTime": f"{info.srtt * 1000:.2f} ms" if info.samples else "noch nicht gemessen",
                        "samples": info.samples, "timeoutsInRow": info.timeouts,
                        "case0x20": "nein – fragt per TCP" if info.no_case else "ja"}
            rec["glueRecords"] = glue
            rec["nameServerMetadata"] = meta
        if e.src:
            s = e.src
            rec["responseMetadata"] = {
                "nameServer": server_text(s.get("server", "")), "zone": s.get("zone"),
                "protocol": s.get("proto"), "datagramSize": f"{s['size']} bytes" if s.get("size") else None,
                "roundTripTime": f"{s.get('rtt_ms', 0):.2f} ms" + (" (Antwort einer gleichen Anfrage übernommen)"
                                                                 if s.get("shared") else ""),
                "forwarder": bool(s.get("forward")), "receivedOn": when(s.get("at"))}
        rec["lastUsedOn"] = when(e.used) or "noch nie aus dem Cache beantwortet"
        records.append(rec)
    records.sort(key=lambda r: (_ORDER.get(r["type"], 50), r["type"]))
    zones = [{"label": k, "entries": v} for k, v in sorted(below.items())]
    return {"name": node.to_text(omit_final_dot=True) or ".", "root": node == dns.name.root,
            "parent": None if node == dns.name.root else (node.parent().to_text(omit_final_dot=True) or "."),
            "zones": zones, "records": records, "total": len(items)}
