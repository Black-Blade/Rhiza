"""Auswertung für die Weltkarte: wohin Rhiza fragt (DNS-Server) und wohin Geräte sich verbinden
(Antwort-Ziele) – je Land und Ort, letzte 24 h. Läuft in einem Arbeits-Thread.

Anycast: Root- und große Nameserver stehen unter derselben Adresse an vielen Orten; die
Datenbank kennt nur die Registrierung (a.root: „USA“). Für DNS-Server hat Rhiza die gemessene
Laufzeit – Licht schafft in Glasfaser rund 200 km/ms, hin und zurück also ~100 km je ms RTT.
Ist der Ort laut Datenbank weiter weg als physikalisch möglich, zählt der Server als
„Anycast in der Nähe“ statt als Land. Für Antwort-Ziele gibt es keine Messung: dort gilt die
Datenbank (Google & Co. stehen dann z. B. in Mountain View, auch wenn Frankfurt antwortet).
"""

from __future__ import annotations

import math
import re
from collections import Counter

import dns.rdatatype

from .querylog import _CODE, QueryLog

KM_PER_MS_RTT = 100.0           # 200 km/ms in Glasfaser, halbe Laufzeit
SLACK_KM = 300.0                # Ungenauigkeit von Datenbank-Ort und Messung
_FIRST_IP = re.compile(r"(?:^|, )(?:A|AAAA) ([0-9A-Fa-f.:]+)")


def distance_km(lat1, lon1, lat2, lon2) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 6371.0 * 2 * math.asin(min(1.0, math.sqrt(a)))


def _city(name: str | None) -> str:
    return re.sub(r"\s*\(.*\)$", "", name or "").strip()


class _Places:
    def __init__(self):
        self.p: dict[tuple, dict] = {}

    def add(self, key, n: int, base: dict, detail: str | None) -> None:
        e = self.p.get(key)
        if e is None:
            e = self.p[key] = dict(base, n=0, detail=Counter())
        e["n"] += n
        if detail:
            e["detail"][detail] += n


def _finish(places: _Places, total: int, home: dict | None, blocked: set, tries: dict) -> dict:
    out, countries = [], {}
    for e in places.p.values():
        e = dict(e)
        e["share"] = round(e["n"] / total * 100, 2) if total else 0.0
        e["detail"] = [k for k, _ in e["detail"].most_common(4)]
        out.append(e)
        if e["cc"]:
            c = countries.setdefault(e["cc"], {"cc": e["cc"], "name": e["country"], "n": 0, "eu": e["eu"]})
            c["n"] += e["n"]
    out.sort(key=lambda e: -e["n"])
    for c in countries.values():
        c["share"] = round(c["n"] / total * 100, 2) if total else 0.0
        c["blocked"] = c["cc"] in blocked
    for cc in blocked:
        countries.setdefault(cc, {"cc": cc, "name": cc, "n": 0, "eu": None, "share": 0.0, "blocked": True})
    for cc, n in tries.items():
        if cc in countries:
            countries[cc]["tries"] = n

    def share(pred) -> float:
        return round(sum(e["n"] for e in out if pred(e)) / total * 100, 2) if total else 0.0
    kpi = {"de": share(lambda e: e["cc"] == "DE"), "eu": share(lambda e: e["eu"] is True),
           "non_eu": share(lambda e: e["eu"] is False), "us": share(lambda e: e["cc"] == "US"),
           "anycast": share(lambda e: e["kind"] == "anycast"), "unknown": share(lambda e: e["kind"] == "unknown"),
           "blocked_countries": len(blocked), "tries": sum(tries.values())}
    return {"total": total, "places": out[:200], "countries": sorted(countries.values(), key=lambda c: -c["n"]),
            "kpi": kpi}


def blocked_tries(ql: QueryLog, since: float) -> dict[str, int]:
    """Abgefangene Versuche je gesperrtem Land (Status geo, Grund „Land gesperrt: RU, CN“)."""
    tries: Counter = Counter()
    for reason, n in ql._r().execute("SELECT reason, count(*) FROM queries WHERE ts >= ? AND status = ? "
                                     "GROUP BY reason", (since, _CODE["geo"])):
        for cc in (reason or "").split(":", 1)[-1].split(","):
            if cc.strip():
                tries[cc.strip()] += n
    return dict(tries)


def dns_servers(ql: QueryLog, geoip, home: dict | None, since: float, ns_names: dict[str, list[str]],
                blocked: set) -> dict:
    places, total = _Places(), 0
    servers = []
    for ip, n, fails, ms_sum, ms_min in ql._r().execute(
            "SELECT ip, sum(n), sum(fails), sum(ms_sum), min(ms_min) FROM upstream WHERE hour >= ? GROUP BY ip",
            (int(since // 3600),)):
        total += n
        loc = geoip.locate(ip) if geoip is not None else None
        name = (ns_names.get(ip) or [ip])[0]
        label = f"{name} ({ip})" if name != ip else ip
        srv = {"ip": ip, "name": name, "n": n, "fails": fails, "ms_min": round(ms_min, 1) if ms_min else None,
               "ms_avg": round(ms_sum / (n - fails), 1) if n > fails else None}
        if loc is None:
            srv.update(kind="unknown")
            places.add(("?",), n, {"kind": "unknown", "cc": None, "country": "unbekannt", "city": "",
                                   "lat": None, "lon": None, "eu": None}, label)
            servers.append(srv)
            continue
        cc, country, city, lat, lon, eu = loc
        srv.update(cc=cc, country=country, city=_city(city), db_lat=lat, db_lon=lon)
        if home and ms_min and lat is not None:
            dist = distance_km(home["lat"], home["lon"], lat, lon)
            reach = ms_min * KM_PER_MS_RTT
            srv.update(km=round(dist), reach_km=round(reach))
            if dist > reach + SLACK_KM:
                srv["kind"] = "anycast"
                places.add(("anycast",), n, {"kind": "anycast", "cc": None, "country": "Anycast in der Nähe",
                                              "city": "", "lat": home["lat"], "lon": home["lon"], "eu": None,
                                              "reach_km": round(reach)}, f"{label} – laut Datenbank {country}")
                servers.append(srv)
                continue
        srv["kind"] = "place"
        places.add((cc, _city(city), round(lat or 0, 1), round(lon or 0, 1)), n,
                   {"kind": "place", "cc": cc, "country": country, "city": _city(city), "lat": lat, "lon": lon,
                    "eu": eu}, label)
        servers.append(srv)
    out = _finish(places, total, home, blocked, blocked_tries(ql, since))
    servers.sort(key=lambda s: -s["n"])
    out["servers"] = servers[:300]
    return out


def targets(ql: QueryLog, geoip, home: dict | None, since: float, blocked: set) -> dict:
    places, total = _Places(), 0
    ok = ",".join(str(_CODE[s]) for s in ("upstream", "forward", "cache", "stale"))
    for name, answer in ql._r().execute(
            f"SELECT name, answer FROM queries WHERE ts >= ? AND status IN ({ok}) AND answer LIKE '%A %'",
            (since,)):
        m = _FIRST_IP.search(answer or "")
        if not m:
            continue
        loc = geoip.locate(m.group(1)) if geoip is not None else None
        total += 1
        if loc is None:
            places.add(("?",), 1, {"kind": "unknown", "cc": None, "country": "privat/unbekannt", "city": "",
                                   "lat": None, "lon": None, "eu": None}, name)
            continue
        cc, country, city, lat, lon, eu = loc
        places.add((cc, _city(city), round(lat or 0, 1), round(lon or 0, 1)), 1,
                   {"kind": "place", "cc": cc, "country": country, "city": _city(city), "lat": lat, "lon": lon,
                    "eu": eu}, name)
    return _finish(places, total, home, blocked, blocked_tries(ql, since))


def ns_names_from_cache(items) -> dict[str, list[str]]:
    """IP -> Namen aus A/AAAA-Einträgen im Cache (für „a.root-servers.net (198.41.0.4)“)."""
    out: dict[str, list[str]] = {}
    for (name, rdtype), e in items:
        if rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA) and e.rrset is not None:
            for rd in e.rrset:
                out.setdefault(rd.address, []).append(name.to_text(omit_final_dot=True))
    return out


_GEO_CC = re.compile(r"Land gesperrt: ([A-Z]{2}(?:, [A-Z]{2})*)")


def live(ql: QueryLog | None, geoip, home: dict | None, after_id: int | None, ns: list, now: float,
         window: float = 30.0, limit: int = 300) -> dict:
    """Erdkugel live: neue Antworten (aus dem Protokoll – alle DNS-Prozesse) und neue Fragen nach draußen (Ring des
    Hauptprozesses). Erster Abruf (after_id None): die letzten `window` Sekunden. -> {answers, ns, last_id}."""
    ok = {_CODE[s]: s for s in ("upstream", "forward", "cache", "stale", "geo")}
    answers, last_id = [], after_id or 0
    if ql is not None:
        if after_id is None:
            rows = ql._r().execute("SELECT id, ts, client, name, status, answer, reason FROM queries WHERE ts >= ? "
                                   "ORDER BY id DESC LIMIT ?", (now - window, limit)).fetchall()[::-1]
            row = ql._r().execute("SELECT MAX(id) FROM queries").fetchone()
            last_id = max([r[0] for r in rows] + [row[0] or 0])
        else:
            rows = ql._r().execute("SELECT id, ts, client, name, status, answer, reason FROM queries WHERE id > ? "
                                   "ORDER BY id LIMIT ?", (after_id, limit)).fetchall()
        for qid, ts, client, name, st, answer, reason in rows:
            last_id = max(last_id, qid)
            if st not in ok:
                continue
            ev = {"id": qid, "t": ts, "client": client, "name": name, "status": ok[st]}
            if ok[st] == "geo":
                m = _GEO_CC.search(reason or "")
                if not m:
                    continue
                ev.update(cc=m.group(1).split(", ")[0])          # Mitte des Landes zeichnet die Oberfläche
                answers.append(ev)
                continue
            m = _FIRST_IP.search(answer or "")
            loc = geoip.locate(m.group(1)) if (m and geoip is not None) else None
            if loc is None or loc[3] is None:
                continue
            ev.update(ip=m.group(1), cc=loc[0], country=loc[1], city=_city(loc[2]), lat=loc[3], lon=loc[4])
            answers.append(ev)
    out_ns = []
    for seq, ts, ip, rtt in ns:
        loc = geoip.locate(ip) if geoip is not None else None
        ev = {"seq": seq, "t": ts, "ip": ip, "ms": round(rtt * 1000, 1) if rtt is not None else None}
        if loc is None or loc[3] is None:
            continue
        ev.update(cc=loc[0], country=loc[1], city=_city(loc[2]), lat=loc[3], lon=loc[4], anycast=False)
        if home and rtt is not None:
            ev["anycast"] = distance_km(home["lat"], home["lon"], loc[3], loc[4]) > rtt * 1000 * KM_PER_MS_RTT + SLACK_KM
        out_ns.append(ev)
    return {"answers": answers, "ns": out_ns, "last_id": last_id}
