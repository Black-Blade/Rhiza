"""GeoIP: eigener kleiner Leser für MaxMind-DB-Dateien (.mmdb) – maxminddb fehlt auf der OPNsense.

Nachgebaut nach der offenen Formatbeschreibung (maxmind.github.io/MaxMind-DB): binärer Suchbaum
(Einträge zu 24/28/32 Bit), danach 16 Null-Bytes, dann der Datenbereich; Metadaten am Ende hinter
b"\\xab\\xcd\\xefMaxMind.com". Datei per mmap, nicht eingelesen (DB-IP City Lite: 127 MB).

Daten: DB-IP „IP to City Lite“ (CC BY 4.0 – Hinweis „IP Geolocation by DB-IP“ mit Link ist Pflicht).
Monatlich neu unter download.db-ip.com/free/dbip-city-lite-JJJJ-MM.mmdb.gz, zur Laufzeit geladen,
nie im Repo.
"""

from __future__ import annotations

import datetime as dt
import gzip
import ipaddress
import logging
import mmap
import os
import shutil
import struct
import threading
import time
import urllib.request

log = logging.getLogger("rhiza.geoip")

DEFAULT_URL = "https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz"
_META = b"\xab\xcd\xefMaxMind.com"


class MMDBError(ValueError):
    pass


class MMDB:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as fh:
            self._mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        buf = self._mm
        at = buf.rfind(_META, max(0, len(buf) - 128 * 1024))
        if at < 0:
            raise MMDBError(f"{path}: keine MaxMind-DB (Metadaten fehlen)")
        meta_start = at + len(_META)
        self.meta, _ = self._decode(meta_start, meta_start)
        self.node_count = int(self.meta["node_count"])
        self.record_size = int(self.meta["record_size"])
        if self.record_size not in (24, 28, 32):
            raise MMDBError(f"record_size {self.record_size} nicht unterstützt")
        self.ip_version = int(self.meta.get("ip_version", 6))
        self._node_bytes = self.record_size * 2 // 8
        self._tree_size = self._node_bytes * self.node_count
        self._data = self._tree_size + 16
        self._v4_start = 0
        if self.ip_version == 6:                     # IPv4 liegt unter ::/96
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._record(node, 0)
            self._v4_start = node
        self._cache: dict[int, object] = {}

    @property
    def build_time(self) -> float:
        return float(self.meta.get("build_epoch", 0))

    @property
    def description(self) -> str:
        d = self.meta.get("description") or {}
        return d.get("en", "") if isinstance(d, dict) else str(d)

    def close(self) -> None:
        try:
            self._mm.close()
        except (BufferError, ValueError):
            pass

    # ------------------------------------------------------------- Suchbaum
    def _record(self, node: int, bit: int) -> int:
        b = self._mm
        off = node * self._node_bytes
        rs = self.record_size
        if rs == 24:
            o = off + bit * 3
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if rs == 28:
            if bit == 0:
                return ((b[off + 3] & 0xF0) << 20) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]
            return ((b[off + 3] & 0x0F) << 24) | (b[off + 4] << 16) | (b[off + 5] << 8) | b[off + 6]
        o = off + bit * 4
        return struct.unpack_from(">I", b, o)[0]

    def lookup(self, ip: str):
        """Datensatz zur Adresse oder None. Gleiche Datensätze werden nur einmal dekodiert."""
        addr = ipaddress.ip_address(ip)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        packed = addr.packed
        if addr.version == 6 and self.ip_version == 4:
            return None
        node = self._v4_start if (addr.version == 4 and self.ip_version == 6) else 0
        bits = len(packed) * 8
        i = 0
        while i < bits and node < self.node_count:
            bit = (packed[i >> 3] >> (7 - (i & 7))) & 1
            node = self._record(node, bit)
            i += 1
        if node == self.node_count:
            return None
        if node < self.node_count:
            raise MMDBError("Suchbaum endet nicht")
        off = self._data + (node - self.node_count - 16)
        hit = self._cache.get(off)
        if hit is None:
            hit, _ = self._decode(off, self._data)
            if len(self._cache) < 200_000:
                self._cache[off] = hit
        return hit

    # ------------------------------------------------------------- Datenbereich
    def _decode(self, pos: int, base: int):
        b = self._mm
        ctrl = b[pos]
        pos += 1
        typ = ctrl >> 5
        if typ == 1:                                  # Zeiger
            ss, vvv = (ctrl >> 3) & 3, ctrl & 7
            if ss == 0:
                ptr = (vvv << 8) | b[pos]
                pos += 1
            elif ss == 1:
                ptr = ((vvv << 16) | (b[pos] << 8) | b[pos + 1]) + 2048
                pos += 2
            elif ss == 2:
                ptr = ((vvv << 24) | (b[pos] << 16) | (b[pos + 1] << 8) | b[pos + 2]) + 526336
                pos += 3
            else:
                ptr = struct.unpack_from(">I", b, pos)[0]
                pos += 4
            val, _ = self._decode(base + ptr, base)
            return val, pos
        if typ == 0:                                  # erweiterter Typ
            typ = 7 + b[pos]
            pos += 1
        size = ctrl & 0x1F
        if size >= 29:
            n = size - 28
            extra = int.from_bytes(b[pos:pos + n], "big")
            pos += n
            size = (29, 285, 65821)[n - 1] + extra
        if typ == 2:
            return b[pos:pos + size].decode("utf-8"), pos + size
        if typ == 3:
            return struct.unpack_from(">d", b, pos)[0], pos + 8
        if typ == 4:
            return bytes(b[pos:pos + size]), pos + size
        if typ in (5, 6, 9, 10):
            return int.from_bytes(b[pos:pos + size], "big"), pos + size
        if typ == 7:
            out = {}
            for _ in range(size):
                k, pos = self._decode(pos, base)
                out[k], pos = self._decode(pos, base)
            return out, pos
        if typ == 8:
            return int.from_bytes(b[pos:pos + size], "big", signed=size == 4), pos + size
        if typ == 11:
            out = []
            for _ in range(size):
                v, pos = self._decode(pos, base)
                out.append(v)
            return out, pos
        if typ == 14:
            return bool(size), pos
        if typ == 15:
            return struct.unpack_from(">f", b, pos)[0], pos + 4
        raise MMDBError(f"Datentyp {typ} unbekannt (Position {pos})")


def _name(names, lang: str = "de") -> str | None:
    if not isinstance(names, dict):
        return None
    return names.get(lang) or names.get("en")


class GeoIP:
    """Ort zu einer IP: (Land ISO, Landname, Stadt, Breite, Länge, EU?) – lädt die Datei monatlich neu."""

    def __init__(self, file: str, url: str = DEFAULT_URL, refresh: int = 7 * 86400,
                 background: bool = True, clock=time.time):
        self.file, self.url, self.refresh, self.clock = file, url, refresh, clock
        self.background = background
        self.db: MMDB | None = None
        self._lock = threading.Lock()
        self._fetching = False
        self._checked = 0.0
        self.error: str | None = None
        self._open()
        if self.url and (self.db is None or self._stale()):
            self._start_fetch()

    def _open(self) -> None:
        if self.file and os.path.exists(self.file):
            try:
                new = MMDB(self.file)
                self.db, self._cache = new, {}
                log.info("GeoIP: %s (%s)", self.file, dt.date.fromtimestamp(new.build_time).isoformat())
            except (OSError, MMDBError) as e:
                self.error = str(e)
                log.warning("GeoIP-Datei %s unlesbar: %s", self.file, e)

    def _stale(self) -> bool:
        return self.db is None or self.clock() - self.db.build_time > 35 * 86400

    def _start_fetch(self) -> None:
        if self._fetching or not self.file:
            return
        self._fetching = True
        if self.background:
            threading.Thread(target=self._fetch, daemon=True, name="rhiza-geoip").start()
        else:
            self._fetch()

    def _fetch(self) -> None:
        try:
            today = dt.date.fromtimestamp(self.clock())
            months = [today.strftime("%Y-%m"), (today.replace(day=1) - dt.timedelta(days=1)).strftime("%Y-%m")]
            last = None
            for m in months:                          # am Monatsanfang gibt es die neue Datei evtl. noch nicht
                url = self.url.format(month=m)
                try:
                    tmp = self.file + ".tmp"
                    os.makedirs(os.path.dirname(self.file) or ".", exist_ok=True)
                    req = urllib.request.Request(url, headers={"User-Agent": "rhiza-dns"})
                    with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as out:
                        src = gzip.GzipFile(fileobj=resp) if url.endswith(".gz") else resp
                        shutil.copyfileobj(src, out, 1 << 20)
                    MMDB(tmp).close()                     # erst prüfen, dann tauschen
                    os.replace(tmp, self.file)
                    self.error = None
                    log.info("GeoIP geladen: %s", url)
                    with self._lock:
                        self._open()
                    return
                except Exception as e:                    # noqa: BLE001 – nächster Monat / alte Datei
                    last = f"{url}: {e}"
                    try:
                        os.unlink(self.file + ".tmp")
                    except OSError:
                        pass
            self.error = last
            log.warning("GeoIP nicht geladen (%s) – %s", last, "alte Datei bleibt" if self.db else "ohne GeoIP")
        finally:
            self._fetching = False

    _cache: dict = {}

    def locate(self, ip: str) -> tuple | None:
        """-> (cc, Land, Stadt, lat, lon, eu) oder None. Klein gehalten und zwischengespeichert."""
        now = self.clock()
        if self.url and now - self._checked > 3600:
            self._checked = now
            if self._stale():
                self._start_fetch()
        db = self.db
        if db is None:
            return None
        hit = self._cache.get(ip)
        if hit is not None or ip in self._cache:
            return hit
        try:
            rec = db.lookup(ip)
        except (ValueError, MMDBError):
            rec = None
        out = None
        if isinstance(rec, dict):
            c = rec.get("country") or {}
            loc = rec.get("location") or {}
            cc = c.get("iso_code")
            if cc:
                out = (cc, _name(c.get("names")) or cc, _name((rec.get("city") or {}).get("names")),
                       loc.get("latitude"), loc.get("longitude"), bool(c.get("is_in_european_union")))
        if len(self._cache) > 50_000:
            self._cache.clear()
        self._cache[ip] = out
        return out
