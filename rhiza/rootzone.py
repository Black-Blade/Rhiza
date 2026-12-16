"""Root-Liste lokal halten (RFC 8806, 16.12.2026): die Root-Zone als geprüfte Kopie.

Rhiza holt die ganze Root-Zone (2,2 MB, ~1.440 Endungen), prüft sie und beantwortet damit „wer ist für .de zuständig?“
selbst – Root wird im Alltag nicht mehr gefragt, und Tippfehler (gibt es nicht als Endung) verlassen das Haus nicht.

  Quelle   Zonentransfer (AXFR) von zwei Root-Servern, die ihn erlauben (gemessen 16.12.2026: c, d, f, h, k), dann
           https://www.internic.net/domain/root.zone, dann weitere. Egal woher: es zählt nur die Prüfung.
  Prüfung  DNSKEY gegen die fest eingetragenen Vertrauensanker (IANA), damit SOA und ZONEMD (RFC 8976), damit die
           Prüfsumme über die ganze Zone. Ein falsches Byte, und die alte Kopie bleibt.
  Verfall  höchstens so lange, wie es der SOA-Eintrag erlaubt (7 Tage ab dem Holen) und die Signaturen gelten – danach
           fragt Rhiza wieder die Root-Server.

Holen und Prüfen (~6 s Rechenzeit auf einem sparsamen 4-Kern-Mini-PC) laufen in einem eigenen Prozess, sonst hinge DNS:
    python -m rhiza.rootzone ZIELDATEI   < Auftrag (JSON)   > Ergebnis (JSON)
"""

from __future__ import annotations

import asyncio
import gzip
import json
import logging
import os
import random
import socket
import sys
import time

import dns.flags
import dns.name
import dns.rdatatype
import dns.rrset

from . import transport

log = logging.getLogger("rhiza.rootzone")

ROOT = dns.name.root
# IANA root-anchors.xml: KSK-2017 und KSK-2024 (Key-Tag, SHA-256 des DNSKEY)
ANCHORS = [(20326, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
           (38696, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16")]
AXFR_SERVERS = ["192.33.4.12", "199.7.91.13", "192.5.5.241", "198.97.190.53", "193.0.14.129"]     # c d f h k
AXFR_ICANN = ["192.0.32.132", "192.0.47.132"]                                                     # xfr.lax/iad.dns.icann.org
URL = "https://www.internic.net/domain/root.zone"
MAX_BYTES = 20 * 1024 * 1024
HOURS = (6, 144)                                           # neu holen alle … Stunden (die Kopie verfällt nach 7 Tagen)
RETRY = 1800                                               # nach einem Fehler


class RootZoneError(Exception):
    pass


# ---------------------------------------------------------------------- Holen und Prüfen (eigener Prozess)
def verify(zone, anchors=None, now: float | None = None) -> tuple[int, float, float]:
    """Prüft eine Zone (relativize=False). -> (Serial, SOA-Verfall in s, Ablauf der Signaturen). Sonst RootZoneError."""
    import dns.dnssec
    now = time.time() if now is None else now
    get = lambda t, c=0: zone.get_rdataset(ROOT, t, c)     # noqa: E731
    T = dns.rdatatype
    soa, keys, digest = get(T.SOA), get(T.DNSKEY), get(T.ZONEMD)
    if not (soa and keys and digest):
        raise RootZoneError("SOA, DNSKEY oder ZONEMD fehlt")
    want = {(tag, d.lower()) for tag, d in (anchors or ANCHORS)}
    trusted = dns.rdataset.Rdataset(keys.rdclass, keys.rdtype)
    trusted.update_ttl(keys.ttl)
    for k in keys:
        if (dns.dnssec.key_id(k), dns.dnssec.make_ds(ROOT, k, "SHA256").digest.hex()) in want:
            trusted.add(k)
    if not trusted:
        raise RootZoneError("kein Schlüssel passt zu den Vertrauensankern der IANA")
    until = []
    for rds, by in ((keys, trusted), (soa, keys), (digest, keys)):
        sigs = get(T.RRSIG, rds.rdtype)
        name = T.to_text(rds.rdtype)
        if not sigs:
            raise RootZoneError(f"keine Signatur für {name}")
        try:
            dns.dnssec.validate((ROOT, rds), (ROOT, sigs), {ROOT: by}, None, now)
        except dns.exception.DNSException as e:
            raise RootZoneError(f"Signatur von {name} ungültig: {e}") from e
        until.append(max(s.expiration for s in sigs))
    serial = soa[0].serial
    if not any(d.serial == serial for d in digest):
        raise RootZoneError("ZONEMD gehört zu einem anderen Stand")
    try:
        zone.verify_digest()
    except Exception as e:                                 # noqa: BLE001 – dnspython: NoDigest, DigestVerificationFailure …
        raise RootZoneError(f"Prüfsumme der Zone stimmt nicht ({type(e).__name__})") from e
    return serial, soa[0].expire, float(min(until))


def compact(zone) -> dict:
    """Nur was die Auflösung braucht: je Endung NS + DS, dazu die Adressen der Nameserver."""
    T = dns.rdatatype
    tlds, addr = {}, {}
    for name, node in zone.nodes.items():
        ns = node.get_rdataset(1, T.NS)
        if ns is not None and len(name.labels) == 2:
            ds = node.get_rdataset(1, T.DS)
            tlds[name.canonicalize().to_text(omit_final_dot=True)] = [ns.ttl, sorted(r.target.canonicalize().to_text() for r in ns),
                                                                      [ds.ttl, [r.to_text() for r in ds]] if ds else None]
        for t in (T.A, T.AAAA):
            a = node.get_rdataset(1, t)
            if a is not None:
                addr.setdefault(name.canonicalize().to_text(), {})[T.to_text(t)] = [a.ttl, [r.address for r in a]]
    soa = zone.get_rdataset(ROOT, T.SOA)
    return {"v": 1, "soa": [soa.ttl, soa[0].to_text()], "tlds": tlds, "addr": addr}


def _axfr(ip: str, port: int):
    import dns.query
    import dns.zone
    # erst selbst verbinden: inbound_xfr beachtet timeout beim Verbindungsaufbau nicht (Port gesperrt: 75 s je Server)
    socket.create_connection((ip, port), timeout=5).close()
    z = dns.zone.Zone(ROOT, relativize=False)
    dns.query.inbound_xfr(ip, z, port=port, timeout=5, lifetime=90)
    return z


def _https(url: str):
    import urllib.request

    import dns.zone
    with urllib.request.urlopen(url, timeout=30) as r:
        raw = r.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise RootZoneError("Datei zu groß")
    return dns.zone.from_text(raw.decode("ascii"), origin=ROOT, relativize=False)


def newer(a: int, b: int) -> bool:
    """Serial a ist gleich oder neuer als b (RFC 1982)."""
    return ((a - b) & 0xFFFFFFFF) < 0x80000000


def build(spec: dict, path: str) -> dict:
    """Auftrag ausführen: Quellen der Reihe nach, bis eine Kopie die Prüfung besteht."""
    errors = []
    jobs = [(ip, lambda ip=ip: _axfr(ip, spec.get("port", 53))) for ip in spec.get("servers", [])]
    if spec.get("url"):                                    # nach zwei Servern: Port 53 (TCP) ist dann wohl gesperrt
        jobs.insert(2, (spec["url"].split("/")[2], lambda: _https(spec["url"])))
    for source, get in jobs:
        t0 = time.time()
        try:
            zone = get()
            serial, expire, sig = verify(zone, [tuple(a) for a in spec["anchors"]] if spec.get("anchors") else None)
            if spec.get("serial") is not None and not newer(serial, spec["serial"]):
                raise RootZoneError(f"älter als die vorhandene Kopie ({serial} < {spec['serial']})")
        except ImportError as e:                           # ohne „cryptography“ keine Prüfung -> keine Kopie
            return {"ok": False, "error": f"Prüfen nicht möglich: {e}"}
        except Exception as e:                             # noqa: BLE001 – nächste Quelle
            errors.append(f"{source}: {str(e) or type(e).__name__}"[:160])
            continue
        data = dict(compact(zone), serial=serial, source=source, fetched=time.time(), expire=expire, sig_until=sig)
        raw = gzip.compress(json.dumps(data, separators=(",", ":")).encode())
        tmp = f"{path}.{os.getpid()}"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
            fh.write(raw)
        os.replace(tmp, path)
        return {"ok": True, "serial": serial, "source": source, "seconds": round(time.time() - t0, 1), "errors": errors}
    return {"ok": False, "error": " · ".join(errors) or "keine Quelle"}


def main() -> int:
    spec = json.load(sys.stdin)
    try:
        os.nice(10)                                        # DNS hat Vorrang
    except OSError:
        pass
    json.dump(build(spec, sys.argv[1]), sys.stdout)
    return 0


# ---------------------------------------------------------------------- Kopie im Dienst
class RootZone:
    """Geladene Kopie. Umgeschaltet wird als Ganzes (self.data) – der DNS-Thread sieht nie einen halben Stand."""

    def __init__(self, data: dict):
        self.data = data
        self.serial, self.source, self.fetched = data["serial"], data["source"], data["fetched"]
        self.until = min(data["fetched"] + data["expire"], data["sig_until"])
        ttl, text = data["soa"]
        self.soa = dns.rrset.from_text(ROOT, ttl, "IN", "SOA", text)

    @classmethod
    def load(cls, path: str) -> "RootZone":
        with gzip.open(path, "rb") as fh:
            d = json.loads(fh.read())
        if d.get("v") != 1:
            raise ValueError("unbekanntes Format")
        return cls(d)

    def valid(self, now: float) -> bool:
        return self.fetched - 86400 < now < self.until     # Uhr weit zurückgestellt -> nicht verwenden

    def lookup(self, tld: dns.name.Name):
        """Endung -> (NS-RRset, [Adressen], DS-RRset | None) oder None = gibt es nicht."""
        hit = self.data["tlds"].get(tld.canonicalize().to_text(omit_final_dot=True))
        if hit is None:
            return None
        ttl, names, ds = hit
        glue = [dns.rrset.from_text_list(n, t, "IN", rt, ips) for n in names
                for rt, (t, ips) in self.data["addr"].get(n, {}).items()]
        return (dns.rrset.from_text_list(tld, ttl, "IN", "NS", names), glue,
                dns.rrset.from_text_list(tld, ds[0], "IN", "DS", ds[1]) if ds else None)


class Keeper:
    """Hält die Kopie aktuell (Hauptprozess) bzw. folgt der Datei (Helfer). Aus = resolver.rootzone ist None."""

    def __init__(self, path: str | None, resolver, cfg, settings=None, follower: bool = False, clock=time.time):
        self.path, self.resolver, self.cfg, self.settings = path, resolver, cfg, settings
        self.follower, self.clock = follower, clock
        self.anchors = None                                # nur für Tests: andere Vertrauensanker
        self.url = "" if cfg.root_hints else URL
        self.zone: RootZone | None = None
        self.busy = False
        self.error: str | None = None
        self.next_try = 0.0
        self._mtime = None
        self._was = False

    def options(self) -> dict:
        d = self.settings.rootzone() if self.settings is not None else {}
        return {"enabled": bool(d.get("enabled")) and self.path is not None, "hours": int(d.get("hours", 24))}

    def _servers(self) -> list[str]:
        if self.cfg.root_hints:                            # eigene Root-Server (Test): nur diese
            return [ip for _, ip in self.resolver.hints]
        return random.sample(AXFR_SERVERS, 3) + random.sample(AXFR_ICANN, 1)

    def _reload(self) -> None:
        """Datei neu -> laden (Arbeits-Thread)."""
        try:
            m = os.stat(self.path).st_mtime_ns
        except OSError:
            return
        if m == self._mtime:
            return
        self._mtime = m
        try:
            self.zone = RootZone.load(self.path)
        except (OSError, EOFError, ValueError, KeyError, dns.exception.DNSException) as e:
            log.warning("Root-Liste: Kopie nicht lesbar (%s) – wird neu geholt", e)
            self.zone = None

    def apply(self) -> None:
        """Dem Resolver geben oder wegnehmen – und es einmal sagen."""
        on = self.options()["enabled"] and self.zone is not None and self.zone.valid(self.clock())
        self.resolver.rootzone = self.zone if on else None
        if on != self._was and not self.follower:
            if on:
                log.info("Root-Liste: lokale Kopie aktiv (Stand %d, %d Endungen, gültig bis %s)", self.zone.serial,
                         len(self.zone.data["tlds"]), time.strftime("%d.%m.%Y %H:%M", time.localtime(self.zone.until)))
            elif self.options()["enabled"]:
                log.warning("Root-Liste: Kopie abgelaufen – Rhiza fragt wieder die Root-Server")
            else:
                log.info("Root-Liste: aus – Rhiza fragt die Root-Server")
        self._was = on

    def due(self) -> bool:
        o, now = self.options(), self.clock()
        if self.follower or not o["enabled"] or self.busy or self.resolver.forwarding or now < self.next_try:
            return False                                   # beim Weiterleiten ruht alles, was Root angeht
        return self.zone is None or not self.zone.valid(now) or now >= self.zone.fetched + o["hours"] * 3600

    async def step(self) -> None:
        if self.path is None:
            return
        if self.options()["enabled"]:
            await asyncio.to_thread(self._reload)
        self.apply()
        if self.due():
            await self.fetch()

    async def watch(self, every: float = 15.0) -> None:
        while True:
            try:
                await self.step()
            except Exception:                              # noqa: BLE001 – Auflösung läuft auch ohne Kopie
                log.exception("Root-Liste: Prüfung fehlgeschlagen")
            await asyncio.sleep(every)

    async def fetch(self) -> bool:
        if self.busy or self.path is None:
            return False
        self.busy = True
        try:
            cur = self.zone if self.zone is not None and self.zone.valid(self.clock()) else None
            spec = {"servers": self._servers(), "port": self.cfg.upstream_port, "url": self.url, "anchors": self.anchors,
                    "serial": cur.serial if cur else None}
            r = await self._run(spec)
            if not r["ok"]:
                self.error = r["error"]
                self.next_try = self.clock() + RETRY
                log.warning("Root-Liste: nicht geholt – %s%s", r["error"], " (vorhandene Kopie gilt weiter)" if cur else "")
                return False
            self.error, self.next_try = None, 0.0
            await asyncio.to_thread(self._reload)
            log.info("Root-Liste: Stand %d von %s geholt und geprüft (%.1f s)", r["serial"], r["source"], r["seconds"])
            return True
        finally:
            self.busy = False
            self.apply()

    async def _run(self, spec: dict) -> dict:
        """Eigener Prozess; wird der Dienst beendet, gleich mit (ein Thread würde das Beenden aufhalten – DNS wäre so lange weg)."""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ)
        env["PYTHONPATH"] = root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        pipe, p = asyncio.subprocess.PIPE, None
        try:
            p = await asyncio.create_subprocess_exec(sys.executable, "-m", "rhiza.rootzone", self.path, cwd=root, env=env,
                                                     stdin=pipe, stdout=pipe, stderr=pipe)
            out, err = await asyncio.wait_for(p.communicate(json.dumps(spec).encode()), 600)
            if p.returncode != 0:
                return {"ok": False, "error": f"Exit {p.returncode}: {err.decode(errors='replace').strip()[-200:]}"}
            return json.loads(out)
        except (OSError, ValueError, asyncio.TimeoutError) as e:
            return {"ok": False, "error": str(e)[:200] or "Zeitüberschreitung"}
        finally:
            if p is not None and p.returncode is None:
                p.kill()

    def status(self) -> dict:
        z = self.zone
        return {**self.options(), "available": self.path is not None, "active": self.resolver.rootzone is not None,
                "busy": self.busy, "error": self.error, "hours_min": HOURS[0], "hours_max": HOURS[1],
                "saved": self.resolver.stats.get("rootzone", 0),
                "copy": None if z is None else {"serial": z.serial, "source": z.source, "fetched": z.fetched, "until": z.until,
                                                "tlds": len(z.data["tlds"])}}


def check_options(body: dict, cur: dict) -> dict:
    hours = body.get("hours", cur["hours"])
    if isinstance(hours, bool) or not isinstance(hours, int) or not HOURS[0] <= hours <= HOURS[1]:
        raise ValueError(f"Neu holen: {HOURS[0]} bis {HOURS[1]} Stunden")
    on = body.get("enabled", cur["enabled"])
    if not isinstance(on, bool):
        raise ValueError("enabled: true oder false")
    return {"enabled": on, "hours": hours}


async def measure(cfg, hints: list[tuple[str, str]]) -> list[dict]:
    """Jeden Root-Server einmal fragen (. SOA): Antwortzeit, Stand, echt? – ohne Einfluss auf die Server-Auswahl."""
    async def one(i, name, ip):
        await asyncio.sleep(i * 0.02)                      # alle 13 auf einmal bremsen sich selbst aus: gemessen doppelte Zeiten
        row = {"name": name.rstrip("."), "ip": ip, "ms": None, "serial": None, "error": None}
        try:
            r = await transport.query(ip, ROOT, dns.rdatatype.SOA, port=cfg.upstream_port, timeout=min(cfg.timeout, 2.0),
                                      use_0x20=False, edns_payload=cfg.edns_payload)
        except transport.TransportError:
            return dict(row, error="keine Antwort")
        soa = next((rr[0] for rr in r.msg.answer if rr.rdtype == dns.rdatatype.SOA), None)
        row["ms"] = round(r.rtt * 1000, 1)
        if soa is None or r.msg.flags & dns.flags.RA or not r.msg.flags & dns.flags.AA:
            return dict(row, error="Antwort nicht echt – Port 53 wird abgefangen?")
        return dict(row, serial=soa.serial)
    return list(await asyncio.gather(*(one(i, n, ip) for i, (n, ip) in enumerate(hints))))


if __name__ == "__main__":
    sys.exit(main())
