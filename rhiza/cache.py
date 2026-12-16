"""RRset-Cache mit Negativ-Caching (RFC 2308), Serve-Stale (RFC 8767),
Prefetch-Markierung und Persistenz über Neustarts.

Schlüssel sind kanonische (kleingeschriebene) Namen. Jeder Eintrag hat einen
Rang, damit z. B. Glue aus einem Referral nie eine autoritative Antwort
überschreibt.
"""

from __future__ import annotations

import gzip
import json
import os
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

import dns.name
import dns.rdata
import dns.rdatatype
import dns.rrset

RANK_ADDITIONAL = 1   # Glue
RANK_AUTHORITY = 2    # NS aus Referral
RANK_ANSWER = 3       # Antwortsektion (autoritativ)

NX = -1               # Pseudo-Typ: NXDOMAIN gilt für alle Typen eines Namens


def canonical_rrset(rr: dns.rrset.RRset, ttl: int | None = None) -> dns.rrset.RRset:
    """Owner-Name und eingebettete Namen (CNAME-Ziel, NS, MX, SOA ...)
    kleinschreiben. Nötig, weil Server bei 0x20 per Namenskompression unsere
    zufällige Schreibweise auch in die Rdata zurückspiegeln. TXT & Co. bleiben
    unverändert (Kanonisierung nach RFC 4034 §6.2 betrifft nur Namen)."""
    rdatas = []
    for rd in rr:
        w = rd.to_wire(canonicalize=True)
        rdatas.append(dns.rdata.from_wire(rd.rdclass, rd.rdtype, w, 0, len(w)))
    return dns.rrset.from_rdata_list(rr.name.canonicalize(),
                                     rr.ttl if ttl is None else ttl, rdatas)


@dataclass
class Entry:
    rrset: dns.rrset.RRset | None      # None bei Negativ-Einträgen
    orig_ttl: int
    expires: float
    rank: int
    nxdomain: bool = False
    soa: dns.rrset.RRset | None = None  # für Negativ-Antworten (Authority)
    src: dict | None = None             # woher: {"server", "zone", "proto", "size", "rtt_ms", "at"}
    used: float = 0.0                   # zuletzt aus dem Cache beantwortet (0 = noch nie)


@dataclass
class Hit:
    rrset: dns.rrset.RRset | None
    stale: bool
    prefetch: bool
    nxdomain: bool = False
    soa: dns.rrset.RRset | None = None

    @property
    def negative(self) -> bool:
        return self.rrset is None


class Cache:
    def __init__(self, max_entries: int = 200_000, *, min_ttl: int = 0,
                 max_ttl: int = 86_400, negative_max_ttl: int = 3_600,
                 stale_max_age: int = 3 * 86_400, stale_answer_ttl: int = 30,
                 clock: Callable[[], float] = time.time):
        self.max_entries = max_entries
        self.min_ttl, self.max_ttl = min_ttl, max_ttl
        self.negative_max_ttl = negative_max_ttl
        self.stale_max_age = stale_max_age
        self.stale_answer_ttl = stale_answer_ttl
        self.clock = clock
        self.min_ttl_except = None   # Namen ohne Mindest-TTL (Objekt mit .match(name) – querylog.IgnoreList)
        self._d: OrderedDict[tuple[dns.name.Name, int], Entry] = OrderedDict()

    # ------------------------------------------------------------------ intern
    def __len__(self) -> int:
        return len(self._d)

    @staticmethod
    def _key(name: dns.name.Name, rdtype: int) -> tuple[dns.name.Name, int]:
        return (name.canonicalize(), int(rdtype))

    def _store(self, key, entry: Entry) -> None:
        old = self._d.get(key)
        now = self.clock()
        if old is not None and old.expires > now and old.rank > entry.rank:
            return  # höherwertige, gültige Daten nicht überschreiben
        self._d[key] = entry
        self._d.move_to_end(key)
        while len(self._d) > self.max_entries:
            self._d.popitem(last=False)

    def _clamp(self, ttl: int, name: dns.name.Name | None = None) -> int:
        lo = self.min_ttl
        if lo and name is not None and self.min_ttl_except and self.min_ttl_except.match(self.text(name)):
            lo = 0                                   # Ausnahme: TTL des Nameservers, nur die Höchst-TTL gilt
        return max(lo, min(int(ttl), self.max_ttl))

    @staticmethod
    def text(name: dns.name.Name) -> str:
        """Name wie in den Ausnahme-Listen: klein, ohne Punkt am Ende."""
        return name.to_text(omit_final_dot=True).lower()

    def keys_matching(self, match) -> list:
        """Schlüssel aller Einträge, deren Name match(text) erfüllt (Ausnahmen sofort wirksam machen)."""
        return [key for key, _ in self.entries() if match(self.text(key[0]))]

    def _hit(self, e: Entry, allow_stale: bool) -> Hit | None:
        now = self.clock()
        remaining = e.expires - now
        if remaining <= 0:
            if not allow_stale or -remaining > self.stale_max_age:
                return None
            ttl, stale = self.stale_answer_ttl, True
        else:
            ttl, stale = int(remaining) if remaining >= 1 else 1, False
        prefetch = (not stale and e.orig_ttl >= 10 and remaining < 0.1 * e.orig_ttl)
        rr = None
        if e.rrset is not None:
            rr = e.rrset.copy()
            rr.ttl = ttl
        soa = None
        if e.soa is not None:
            soa = e.soa.copy()
            soa.ttl = ttl
        return Hit(rr, stale, prefetch, e.nxdomain, soa)

    # -------------------------------------------------------------- positive
    def put_rrset(self, rrset: dns.rrset.RRset, rank: int, src: dict | None = None) -> None:
        ttl = self._clamp(rrset.ttl, rrset.name)
        rr = canonical_rrset(rrset, ttl)
        self._store(self._key(rr.name, rrset.rdtype),
                    Entry(rr, ttl, self.clock() + ttl, rank, src=src))

    def get_rrset(self, name: dns.name.Name, rdtype: int, *,
                  allow_stale: bool = False, min_rank: int = 0) -> Hit | None:
        e = self._d.get(self._key(name, rdtype))
        if e is None or e.rrset is None or e.rank < min_rank:
            return None
        hit = self._hit(e, allow_stale)
        if hit is not None:
            self._d.move_to_end(self._key(name, rdtype))
            e.used = self.clock()
        return hit

    # -------------------------------------------------------------- negativ
    def put_negative(self, name: dns.name.Name, rdtype: int, *, nxdomain: bool,
                     soa: dns.rrset.RRset | None, src: dict | None = None) -> None:
        if soa is not None and len(soa):
            ttl = min(soa.ttl, soa[0].minimum)
        else:
            ttl = 5  # ohne SOA nur sehr kurz (RFC 2308 §5)
        ttl = max(0, min(ttl, self.negative_max_ttl))
        if ttl == 0:
            return
        soa_c = canonical_rrset(soa, ttl) if soa is not None else None
        key = self._key(name, NX if nxdomain else rdtype)
        self._store(key, Entry(None, ttl, self.clock() + ttl, RANK_ANSWER,
                               nxdomain=nxdomain, soa=soa_c, src=src))

    def get_negative(self, name: dns.name.Name, rdtype: int, *,
                     allow_stale: bool = False) -> Hit | None:
        for key in (self._key(name, NX), self._key(name, rdtype)):
            e = self._d.get(key)
            if e is not None and e.rrset is None:
                hit = self._hit(e, allow_stale)
                if hit is not None:
                    e.used = self.clock()
                    return hit
        return None

    def nxdomain_cut(self, name: dns.name.Name) -> Hit | None:
        """RFC 8020: existiert ein Vorfahr nicht, existiert der Name auch nicht."""
        n = name
        while len(n.labels) > 1:
            n = n.parent()
            e = self._d.get(self._key(n, NX))
            if e is not None:
                hit = self._hit(e, False)
                if hit is not None:
                    return hit
        return None

    # -------------------------------------------------------- Hilfsabfragen
    def addresses(self, name: dns.name.Name, ipv6: bool) -> list[str]:
        out: list[str] = []
        types = [dns.rdatatype.A] + ([dns.rdatatype.AAAA] if ipv6 else [])
        for t in types:
            hit = self.get_rrset(name, t)
            if hit:
                out += [rd.address for rd in hit.rrset]
        return out

    def lifetime(self, name: dns.name.Name, rdtype: int) -> tuple[float, int] | None:
        """(Restzeit, TTL beim Eintragen) in s: so lange käme diese Antwort noch aus dem Cache – bei CNAME-Ketten zählt
        das Glied, das zuerst abläuft. None = nicht (mehr) ganz im Cache. Nur Ansehen: ändert weder Reihenfolge noch „used“."""
        now, best = self.clock(), None
        for _ in range(12):
            hit = next((e for e in (self._d.get(self._key(name, t)) for t in (NX, rdtype, dns.rdatatype.CNAME))
                        if e is not None and e.expires > now), None)
            n = name
            while hit is None and len(n.labels) > 1:          # RFC 8020: Vorfahr gibt es nicht
                n = n.parent()
                e = self._d.get(self._key(n, NX))
                hit = e if e is not None and e.expires > now else None
            if hit is None:
                return None
            if best is None or hit.expires - now < best[0]:
                best = (hit.expires - now, hit.orig_ttl)
            if hit.rrset is None or hit.rrset.rdtype == rdtype:
                return best
            name = hit.rrset[0].target                        # CNAME: weiter beim Ziel
        return None

    def flush(self) -> None:
        self._d.clear()

    def entries(self):
        """Kopie aller Einträge (Reihenfolge = Einfügen, nicht LRU). dict.items statt OrderedDict.items: der Iterator des
        OrderedDict sucht jeden Schlüssel neu und ruft dabei den Python-Hash von dns.name.Name – OPNsense, 20.000 Einträge:
        140 ms im DNS-Thread statt 6,7 ms (Mac 9,4 statt 0,9 ms)."""
        return list(dict.items(self._d))

    # -------------------------------------------------- Durchsuchen (Oberfläche)
    # Wie Technitiums Cache-Ansicht: Ebene für Ebene ab Root. Gerechnet wird auf einer Kopie
    # der Einträge (entries(), im DNS-Thread ~17 ms bei 50.000 auf der OPNsense), damit die Suche selbst in
    # einem Arbeits-Thread laufen kann, ohne dass sich das Dict unter ihr ändert.
    @staticmethod
    def browse(items, node: dns.name.Name) -> tuple[list[tuple], dict[str, int]]:
        """-> (Einträge genau dieses Namens, {nächstes Label darunter: Zahl der Einträge})."""
        node = node.canonicalize()
        k = len(node.labels)
        here, below = [], {}
        for (name, rdtype), e in items:
            labels = name.labels
            if len(labels) < k or labels[len(labels) - k:] != node.labels:
                continue
            if len(labels) == k:
                here.append((name, rdtype, e))
            else:
                lab = labels[len(labels) - k - 1].decode("ascii", "replace")
                below[lab] = below.get(lab, 0) + 1
        return here, below

    @staticmethod
    def under(items, node: dns.name.Name) -> list[tuple]:
        """Schlüssel aller Einträge auf und unter node (zum Löschen eines Zweigs)."""
        node = node.canonicalize()
        k = len(node.labels)
        return [key for key, _ in items if key[0].labels[len(key[0].labels) - k:] == node.labels
                and len(key[0].labels) >= k]

    def delete(self, keys) -> int:
        n = 0
        for key in keys:
            if self._d.pop(key, None) is not None:
                n += 1
        return n

    # ------------------------------------------------------------ Persistenz
    def save(self, path: str) -> int:
        return self.write(path, self.snapshot())

    def snapshot(self) -> tuple[float, list]:
        """Stand für write() – im DNS-Thread, kostet nur eine Liste (Schreiben dann im Arbeits-Thread).
        Gemessen OPNsense 06.–12.11.2026: save() im DNS-Thread hielt ihn alle 10 min 50–852 ms an."""
        return self.clock(), self.entries()

    def write(self, path: str, snap: tuple[float, list]) -> int:
        """Schnappschuss als gzip-JSON schreiben; darf in einem anderen Thread laufen (liest nur den Schnappschuss).
        OPNsense, 20.000 Einträge: DNS-Thread vorher 469 ms angehalten, jetzt 6,5 ms (Schnappschuss; GIL-Pausen brachten nichts)."""
        now, items = snap
        tmp = path + ".tmp"
        n = 0
        os.close(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600))   # Namen: nur für den Eigentümer
        os.chmod(tmp, 0o600)
        with gzip.open(tmp, "wt", encoding="utf-8") as fh:
            for (name, rdtype), e in items:
                if now - e.expires > self.stale_max_age:
                    continue
                rec = {"n": name.to_text(), "y": rdtype, "t": e.orig_ttl,
                       "e": e.expires, "r": e.rank}
                if e.src:
                    rec["s"] = e.src
                if e.used:
                    rec["u"] = e.used
                if e.rrset is not None:
                    rec["d"] = [rd.to_text() for rd in e.rrset]
                else:
                    rec["nx"] = e.nxdomain
                    if e.soa is not None:
                        rec["soa"] = [e.soa.name.to_text(), [rd.to_text() for rd in e.soa]]
                fh.write(json.dumps(rec) + "\n")
                n += 1
        os.replace(tmp, path)
        return n

    def load(self, path: str) -> int:
        if not os.path.exists(path):
            return 0
        now = self.clock()
        n = 0
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                    if now - rec["e"] > self.stale_max_age:
                        continue
                    name = dns.name.from_text(rec["n"])
                    rdtype = int(rec["y"])
                    if "d" in rec:
                        rr = dns.rrset.from_text_list(name, rec["t"], "IN", rdtype, rec["d"])
                        entry = Entry(rr, rec["t"], rec["e"], rec["r"], src=rec.get("s"), used=rec.get("u", 0.0))
                    else:
                        soa = None
                        if "soa" in rec:
                            soa = dns.rrset.from_text_list(dns.name.from_text(rec["soa"][0]),
                                                           rec["t"], "IN", "SOA", rec["soa"][1])
                        entry = Entry(None, rec["t"], rec["e"], rec["r"],
                                      nxdomain=rec.get("nx", False), soa=soa, src=rec.get("s"),
                                      used=rec.get("u", 0.0))
                    self._d[(name, rdtype)] = entry
                    n += 1
                except Exception:   # defekte Zeile überspringen, Rest laden
                    continue
        return n
