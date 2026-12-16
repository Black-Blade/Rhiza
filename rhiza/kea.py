"""DHCP-Namen aus Kea (OPNsense) – Reservierungen und aktive Leases als A + PTR.

Kea hat keinen DNS-Server, und Unbound auf der OPNsense trägt Kea-Leases nicht ein
(dhcpleases.conf bleibt leer). Rhiza liest deshalb direkt:

  kea-dhcp4.conf        Domain je Subnetz (Option domain-name) und Reservierungen
                        (hostname + ip-address) – gelten immer
  kea-leases4.csv(.2)   Lease-Protokoll (memfile): Kea hängt jede Änderung an, die
                        letzte Zeile je Adresse gilt. .2 ist der Stand vor dem letzten
                        Aufräumen (LFC) und wird zuerst gelesen. Aktiv: state 0 und
                        expire in der Zukunft – geprüft bei jeder Antwort.

Hat eine IP eine Reservierung mit Namen, gilt dieser Name (vom Admin vergeben), nicht
der, den das Gerät per DHCP meldet. Hostnamen werden DNS-tauglich gemacht (siehe
clean_hostname). Die Dateien werden neu gelesen, wenn sie sich ändern (höchstens alle
RECHECK Sekunden nachgesehen) – im Hintergrund: Kea schreibt bei jeder Lease-Verlängerung, das
Neueinlesen kostet auf der OPNsense ~13 ms und darf keine Anfrage aufhalten (gemessen: ein
Cache-Treffer brauchte sonst 13,8 statt 1–2 ms). Bis der neue Stand fertig ist, gilt der alte.
"""

from __future__ import annotations

import csv
import json
import logging
import os
import re
import threading
import time

import dns.exception
import dns.name
import dns.rcode
import dns.rdatatype
import dns.reversename
import dns.rrset

from .local import LocalAnswer, _soa

log = logging.getLogger("rhiza.kea")

RECHECK = 5.0
_UMLAUTE = (("ä", "ae"), ("ö", "oe"), ("ü", "ue"), ("ß", "ss"))


def clean_hostname(raw: str | None) -> str | None:
    """Kea-/OPNsense-Hostname -> DNS-Label.
    "alexa_büro" -> "alexa_buero", "h&#x26t" (Kea-CSV) -> "h-t", "vu+zero" -> "vu-zero",
    "fritz.box" -> "fritz". Unterstriche bleiben (DNS erlaubt sie, die Namen sind so vergeben)."""
    if not raw:
        return None
    h = re.sub(r"&#x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), raw)
    h = h.split(".")[0].lower()
    for a, b in _UMLAUTE:
        h = h.replace(a, b)
    h = re.sub(r"[^a-z0-9_-]+", "-", h)
    h = re.sub(r"-{2,}", "-", h).strip("-")[:63]
    return h or None


class KeaHosts:
    def __init__(self, leases_path: str, config_path: str, default_domain: str = "localdomain",
                 ttl: int = 60, clock=time.time, background: bool = True):
        self.leases_path, self.config_path = leases_path, config_path
        self.default_domain = dns.name.from_text(default_domain.rstrip(".") + ".")
        self.ttl, self.clock, self.background = ttl, clock, background
        # (Namen, PTR, Zonen) – wird als Ganzes ausgetauscht, nie halb fertig gelesen
        self._data: tuple[dict, dict, list] = ({}, {}, [self.default_domain])
        self._checked = 0.0
        self._building = False
        self._thread: threading.Thread | None = None
        self._sig = self._signature()
        self._build()                                   # erster Stand: sofort

    # ----------------------------------------------------------------- Abfrage
    def zones(self) -> list[dns.name.Name]:
        return list(self._data[2])

    def answer(self, qname: dns.name.Name, rdtype: int) -> LocalAnswer | None:
        """Antwort für bekannte DHCP-Namen – None heißt: nicht von uns."""
        self._poll()
        names, ptrs, zones = self._data
        now = self.clock()
        key = qname.canonicalize()

        hit = ptrs.get(key)
        if hit is not None and (hit[1] is None or hit[1] > now):
            if rdtype in (dns.rdatatype.PTR, dns.rdatatype.ANY):
                rr = dns.rrset.from_text(qname, self.ttl, "IN", "PTR", hit[0].to_text())
                return LocalAnswer(dns.rcode.NOERROR, [rr], reason="DHCP (Kea)")
            return LocalAnswer(dns.rcode.NOERROR, [], reason="DHCP (Kea)")

        ips = sorted(ip for ip, exp in names.get(key, {}).items() if exp is None or exp > now)
        if not ips:
            return None
        if rdtype in (dns.rdatatype.A, dns.rdatatype.ANY):
            rr = dns.rrset.from_text_list(qname, self.ttl, "IN", "A", ips)
            return LocalAnswer(dns.rcode.NOERROR, [rr], reason="DHCP (Kea)")
        zone = next((z for z in zones if key.is_subdomain(z)), self.default_domain)
        return LocalAnswer(dns.rcode.NOERROR, [], [_soa(zone)], reason="DHCP (Kea)")

    # ----------------------------------------------------------------- Laden
    def _files(self) -> list[str]:
        out = [self.config_path] if self.config_path else []
        if self.leases_path:
            out += [self.leases_path + ".2", self.leases_path]
        return out

    def _signature(self):
        sig = []
        for f in self._files():
            try:
                st = os.stat(f)
                sig.append((f, st.st_mtime_ns, st.st_size))
            except OSError:
                sig.append((f, None, None))
        return tuple(sig)

    def _poll(self) -> None:
        """Höchstens alle RECHECK s: Dateien geändert? Dann neu einlesen – im Hintergrund."""
        now = self.clock()
        if self._building or now - self._checked < RECHECK:
            return
        self._checked = now
        sig = self._signature()
        if sig == self._sig:
            return
        self._sig = sig
        if not self.background:
            self._build()
            return
        self._building = True
        self._thread = threading.Thread(target=self._build_bg, daemon=True, name="rhiza-kea")
        self._thread.start()

    def _build_bg(self) -> None:
        try:
            self._build()
        except Exception:
            log.exception("Kea: Neueinlesen fehlgeschlagen – alter Stand bleibt")
        finally:
            self._building = False

    def _build(self) -> None:
        domains, reservations = self._read_config()
        names: dict[dns.name.Name, dict[str, float | None]] = {}
        ptr: dict[dns.name.Name, tuple[dns.name.Name, float | None]] = {}

        def add(host, ip, subnet_id, expire):
            label = clean_hostname(host)
            if label is None:
                return
            fqdn = dns.name.Name((label.encode(),) + domains.get(subnet_id, self.default_domain).labels)
            names.setdefault(fqdn, {})[ip] = expire
            ptr[dns.reversename.from_address(ip).canonicalize()] = (fqdn, expire)

        reserved = set()
        for subnet_id, host, ip in reservations:
            if clean_hostname(host) is not None:
                add(host, ip, subnet_id, None)
                reserved.add(ip)
        n_leases = 0
        for row in self._read_leases().values():
            try:
                ip, expire = row["address"], float(row["expire"])
                if row["state"] != "0" or int(row["valid_lifetime"]) <= 0 or ip in reserved:
                    continue
                add(row["hostname"], ip, row["subnet_id"], expire)
                n_leases += 1
            except (KeyError, TypeError, ValueError):
                continue
        # Kea schreibt bei jeder Lease-Verlängerung (74 Geräte: ~alle 27 s) – melden nur, wenn
        # sich Namen oder Adressen wirklich ändern; neue Ablaufzeiten allein sind kein Ereignis.
        shape = {n: frozenset(ips) for n, ips in names.items()}
        changed = shape != getattr(self, "_shape", None)
        self._shape = shape
        zones = sorted(set(domains.values()) | {self.default_domain}, key=lambda z: -len(z))
        self._data = (names, ptr, zones)
        (log.info if changed else log.debug)(
            "Kea: %d Namen (%d Reservierungen, %d Leases), Domains %s", len(names),
            len(reserved), n_leases, ", ".join(map(str, zones)))

    def _read_config(self):
        domains: dict[str, dns.name.Name] = {}
        reservations: list[tuple[str, str, str]] = []
        if not self.config_path:
            return domains, reservations
        try:
            with open(self.config_path, encoding="utf-8") as fh:
                conf = json.load(fh)
            for s in conf["Dhcp4"].get("subnet4", []):
                sid = str(s.get("id"))
                for o in s.get("option-data", []):
                    if o.get("name") == "domain-name" and o.get("data"):
                        domains[sid] = dns.name.from_text(o["data"].rstrip(".") + ".")
                for r in s.get("reservations", []):
                    if r.get("ip-address"):
                        reservations.append((sid, r.get("hostname", ""), r["ip-address"]))
        except FileNotFoundError:
            log.warning("Kea-Konfiguration %s fehlt", self.config_path)
        except (OSError, ValueError, KeyError, TypeError, dns.exception.DNSException) as e:
            log.warning("Kea-Konfiguration %s nicht lesbar: %s", self.config_path, e)
        return domains, reservations

    def _read_leases(self) -> dict[str, dict]:
        last: dict[str, dict] = {}
        for path in ([self.leases_path + ".2", self.leases_path] if self.leases_path else []):
            try:
                with open(path, newline="", encoding="utf-8", errors="replace") as fh:
                    for row in csv.DictReader(fh):
                        if row.get("address"):
                            last[row["address"]] = row
            except FileNotFoundError:
                continue
            except OSError as e:
                log.warning("Kea-Leases %s nicht lesbar: %s", path, e)
        return last
