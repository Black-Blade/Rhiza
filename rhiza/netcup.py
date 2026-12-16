"""Domain bei netcup steuern (17.11.2026).

netcup-CCP-DNS-API (JSON): https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON, POST {"action", "param"}.
Funktionen laut netcup-Beschreibung: login(customernumber, apikey, apipassword) -> apisessionid · infoDnsZone ·
infoDnsRecords · updateDnsZone(dnszone) · updateDnsRecords(dnsrecordset{dnsrecords}) · logout. Je Vorgang eine eigene
Sitzung (login … logout). Antwort: status "success" | "error" | "warning" | "pending" | "started", shortmessage,
longmessage, responsedata. Zone: name, ttl, serial (nur lesen), refresh, retry, expire, dnssecstatus. Eintrag: id (leer =
neu), hostname ("@" = Domain), type, priority (MX/SRV), destination, deleterecord, state (nur lesen).

Nur stdlib (urllib, Zertifikat geprüft). Zugangsdaten stehen in settings_db (kv `netcup`), die API gibt sie nie zurück.
Vor jeder Änderung an den Einträgen sichert Rhiza den bisherigen Stand (kv `netcup_backup`, je Domain die letzten 10).
DNSSEC wird zusätzlich live geprüft: DNSKEY/RRSIG direkt bei den Nameservern der Domain, DS bei der Elternzone (.de).
"""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.request

ENDPOINT = "https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON"
TIMEOUT = 20
# Typen, die das netcup-CCP anbietet
TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS", "TLSA", "SSHFP", "DS", "OPENPGPKEY", "SMIMEA")
_DOMAIN = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")
_HOST = re.compile(r"@|\*|(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*")
_NAME = re.compile(r"([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?")


class NetcupError(Exception):
    pass


# ---------------------------------------------------------------------------- Eingaben prüfen
def check_domain(d) -> str:
    d = str(d or "").strip().lower().rstrip(".")
    if not _DOMAIN.fullmatch(d):
        raise ValueError(f"Domain „{d}“ ist kein gültiger Name (z. B. beispiel.de)")
    return d


def check_access(d: dict, cur: dict) -> dict:
    """Zugang: Kundennummer, API-Key, API-Passwort (leer = bleibt), Domains."""
    out = dict(cur)
    if "customer" in d:
        c = str(d["customer"] or "").strip()
        if c and not re.fullmatch(r"\d{1,12}", c):
            raise ValueError("Kundennummer: nur Ziffern")
        out["customer"] = c
    for k, label in (("apikey", "API-Key"), ("apipassword", "API-Passwort")):
        v = d.get(k)
        if isinstance(v, str) and v.strip():
            v = v.strip()
            if len(v) > 256 or not re.fullmatch(r"[\x21-\x7e]+", v):
                raise ValueError(f"{label}: sichtbare Zeichen ohne Leerzeichen, höchstens 256")
            out[k] = v
    if "domains" in d:
        raw = d["domains"]
        items = raw if isinstance(raw, list) else re.split(r"[\s,;]+", str(raw or ""))
        doms = []
        for x in items:
            if str(x).strip():
                x = check_domain(x)
                if x not in doms:
                    doms.append(x)
        out["domains"] = doms
    return out


def check_record(r: dict) -> dict:
    """Ein Eintrag aus der Oberfläche -> netcup-Form; ValueError mit deutschem Text."""
    if not isinstance(r, dict):
        raise ValueError("Eintrag: Objekt erwartet")
    host = str(r.get("hostname") or "").strip()
    typ = str(r.get("type") or "").strip().upper()
    dest = str(r.get("destination") or "").strip()
    prio = str(r.get("priority") if r.get("priority") is not None else "").strip()
    rid = str(r.get("id") or "").strip()
    where = f"{host or '?'} {typ or '?'}"
    if rid and not rid.isdigit():
        raise ValueError(f"{where}: ungültige ID")
    if not _HOST.fullmatch(host) or len(host) > 253:
        raise ValueError(f"{where}: Host – @ für die Domain selbst, sonst Name ohne Domain (z. B. www, *, _dmarc)")
    if typ not in TYPES:
        raise ValueError(f"{where}: Typ {typ or '?'} gibt es bei netcup nicht")
    if not dest or len(dest) > 4096 or re.search(r"[\x00-\x1f\x7f]", dest):
        raise ValueError(f"{where}: Ziel fehlt oder enthält Steuerzeichen")
    if typ == "A":
        try:
            ipaddress.IPv4Address(dest)
        except ValueError:
            raise ValueError(f"{where}: Ziel muss eine IPv4-Adresse sein") from None
    elif typ == "AAAA":
        try:
            ipaddress.IPv6Address(dest)
        except ValueError:
            raise ValueError(f"{where}: Ziel muss eine IPv6-Adresse sein") from None
    elif typ in ("CNAME", "NS", "MX") and not (dest == "@" or _NAME.fullmatch(dest)):
        raise ValueError(f"{where}: Ziel muss ein Name sein (z. B. mail.beispiel.de)")
    if typ == "CNAME" and host == "@":
        raise ValueError(f"{where}: CNAME geht nicht auf der Domain selbst (@)")
    if typ in ("MX", "SRV"):
        if not prio.isdigit() or int(prio) > 65535:
            raise ValueError(f"{where}: Priorität 0 bis 65535 nötig")
    else:
        prio = ""
    out = {"hostname": host, "type": typ, "priority": prio, "destination": dest,
           "deleterecord": bool(r.get("delete") or r.get("deleterecord"))}
    if rid:
        out["id"] = rid
    elif out["deleterecord"]:
        raise ValueError(f"{where}: Löschen geht nur für vorhandene Einträge")
    return out


def check_zone(z: dict, cur: dict) -> dict:
    """Zonen-Werte ändern: TTL, Refresh, Retry, Expire, DNSSEC. Serial setzt netcup selbst."""
    out = {k: cur[k] for k in ("name", "ttl", "refresh", "retry", "expire", "dnssecstatus") if k in cur}
    for k, lo, hi, label in (("ttl", 60, 2592000, "TTL"), ("refresh", 60, 2592000, "Refresh"),
                             ("retry", 60, 2592000, "Retry"), ("expire", 3600, 31536000, "Expire")):
        if k in z:
            v = z[k]
            if isinstance(v, str) and v.strip().isdigit():
                v = int(v)
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ValueError(f"{label}: {lo} bis {hi} Sekunden")
            out[k] = str(v)
    if "dnssecstatus" in z:
        if not isinstance(z["dnssecstatus"], bool):
            raise ValueError('"dnssecstatus" muss true oder false sein')
        out["dnssecstatus"] = z["dnssecstatus"]
    return out


def zone_view(z: dict) -> dict:
    def num(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return v
    return {"name": z.get("name"), "ttl": num(z.get("ttl")), "serial": z.get("serial"), "refresh": num(z.get("refresh")),
            "retry": num(z.get("retry")), "expire": num(z.get("expire")), "dnssecstatus": _truthy(z.get("dnssecstatus"))}


def _truthy(v) -> bool:
    return v is True or str(v).strip().lower() in ("true", "1", "yes")


def records_view(recs: list) -> list:
    """netcup-Einträge sortiert wie im CCP (Host, Typ), nur die Felder, die die Oberfläche braucht."""
    out = [{"id": str(r.get("id") or ""), "hostname": r.get("hostname", ""), "type": r.get("type", ""),
            "priority": str(r.get("priority") or ""), "destination": r.get("destination", ""), "state": r.get("state", "")}
           for r in recs or []]
    order = {"@": "0", "*": "1"}
    out.sort(key=lambda r: (order.get(r["hostname"], "2" + r["hostname"].lower()), r["type"], r["priority"].zfill(5), r["destination"]))
    return out


# ---------------------------------------------------------------------------- Client
class Client:
    """Eine Sitzung je Vorgang: with Client(...) as c: c.zone("x.de")."""

    def __init__(self, customer: str, apikey: str, apipassword: str, endpoint: str | None = None, timeout: float = TIMEOUT):
        if not (customer and apikey and apipassword):
            raise NetcupError("Zugang unvollständig: Kundennummer, API-Key und API-Passwort eintragen")
        self.customer, self.apikey, self.apipassword = customer, apikey, apipassword
        self.endpoint, self.timeout = endpoint or ENDPOINT, timeout
        self.sid: str | None = None

    def _call(self, action: str, param: dict):
        body = json.dumps({"action": action, "param": param}).encode()
        req = urllib.request.Request(self.endpoint, data=body, method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "Rhiza"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read(5_000_000)
        except urllib.error.HTTPError as e:
            raise NetcupError(f"netcup: HTTP {e.code}") from None
        except (urllib.error.URLError, OSError) as e:
            raise NetcupError(f"netcup nicht erreichbar: {getattr(e, 'reason', e)}") from None
        try:
            d = json.loads(raw)
        except ValueError:
            raise NetcupError("netcup: Antwort ist kein JSON") from None
        if not isinstance(d, dict):
            raise NetcupError("netcup: unerwartete Antwort")
        if d.get("status") != "success":
            msg = d.get("longmessage") or d.get("shortmessage") or d.get("status") or "unbekannter Fehler"
            raise NetcupError(f"netcup ({action}): {msg} [{d.get('statuscode', '?')}]")
        return d.get("responsedata")

    def _p(self, **kw) -> dict:
        return {"customernumber": self.customer, "apikey": self.apikey, "apisessionid": self.sid, **kw}

    def __enter__(self):
        rd = self._call("login", {"customernumber": self.customer, "apikey": self.apikey, "apipassword": self.apipassword})
        self.sid = (rd or {}).get("apisessionid") if isinstance(rd, dict) else None
        if not self.sid:
            raise NetcupError("netcup: Anmeldung ohne Sitzung")
        return self

    def __exit__(self, *exc):
        if self.sid:
            try:
                self._call("logout", {"customernumber": self.customer, "apikey": self.apikey, "apisessionid": self.sid})
            except NetcupError:
                pass
            self.sid = None

    def zone(self, domain: str) -> dict:
        rd = self._call("infoDnsZone", self._p(domainname=domain))
        if not isinstance(rd, dict):
            raise NetcupError("netcup: Zone ohne Daten")
        return rd

    def records(self, domain: str) -> list:
        rd = self._call("infoDnsRecords", self._p(domainname=domain))
        recs = (rd or {}).get("dnsrecords") if isinstance(rd, dict) else rd
        return list(recs or [])

    def update_zone(self, domain: str, zone: dict) -> dict:
        rd = self._call("updateDnsZone", self._p(domainname=domain, dnszone=zone))
        return rd if isinstance(rd, dict) else {}

    def update_records(self, domain: str, records: list) -> list:
        rd = self._call("updateDnsRecords", self._p(domainname=domain, dnsrecordset={"dnsrecords": records}))
        recs = (rd or {}).get("dnsrecords") if isinstance(rd, dict) else rd
        return list(recs or [])


# ---------------------------------------------------------------------------- DNSSEC live prüfen
def probe_dnssec(domain: str, ns: list[tuple[str, str]], parent_ns: list[tuple[str, str]], timeout: float = 4.0) -> dict:
    """Direkt fragen (kein Cache): je Nameserver der Domain Serial, DNSKEY, RRSIG; bei der Elternzone DS.
    ns/parent_ns: [(Name, IPv4)]. Läuft im Arbeits-Thread (blockierende Abfragen)."""
    import dns.dnssec
    import dns.flags
    import dns.message
    import dns.query
    import dns.rdatatype

    def ask(ip, name, rdtype):
        q = dns.message.make_query(name, rdtype, want_dnssec=True)
        q.flags &= ~dns.flags.RD
        r = dns.query.udp(q, ip, timeout=timeout)
        if r.flags & dns.flags.TC:
            r = dns.query.tcp(q, ip, timeout=timeout)
        return r

    out_ns = []
    for name, ip in ns:
        e = {"name": name, "ip": ip}
        try:
            soa = ask(ip, domain, "SOA")
            e["serial"] = next((rd.serial for rr in soa.answer if rr.rdtype == dns.rdatatype.SOA for rd in rr), None)
            r = ask(ip, domain, "DNSKEY")
            keys = [rd for rr in r.answer if rr.rdtype == dns.rdatatype.DNSKEY for rd in rr]
            e["dnskey"] = [{"flags": k.flags, "algorithm": dns.dnssec.algorithm_to_text(k.algorithm),
                            "key_tag": dns.dnssec.key_id(k), "ksk": bool(k.flags & 1)} for k in keys]
            e["rrsig"] = any(rr.rdtype == dns.rdatatype.RRSIG for rr in r.answer)
        except Exception as ex:                                      # noqa: BLE001 – Zeitüberschreitung, Netz
            e["error"] = f"{type(ex).__name__}: {ex}"[:160]
        out_ns.append(e)
    ds, ds_err, ds_from = [], None, None
    for name, ip in parent_ns:
        try:
            r = ask(ip, domain, "DS")
            ds = [{"key_tag": rd.key_tag, "algorithm": dns.dnssec.algorithm_to_text(rd.algorithm), "digest_type": rd.digest_type}
                  for rr in r.answer if rr.rdtype == dns.rdatatype.DS for rd in rr]
            ds_from, ds_err = name, None
            break
        except Exception as ex:                                      # noqa: BLE001
            ds_err = f"{name}: {type(ex).__name__}"
    state, text = dnssec_state(out_ns, ds)
    return {"state": state, "text": text, "ns": out_ns, "ds": ds, "ds_from": ds_from, "ds_error": ds_err}


def dnssec_state(ns: list[dict], ds: list[dict]) -> tuple[str, str]:
    """Bewertung aus den Antworten: aus | halb (signiert, DS fehlt) | aktiv | fehler (DS ohne passenden Schlüssel)."""
    good = [e for e in ns if "error" not in e]
    signed = bool(good) and all(e["dnskey"] and e["rrsig"] for e in good)
    ksk_tags = {k["key_tag"] for e in good for k in e["dnskey"] if k["ksk"]}
    if signed and ds and any(d["key_tag"] in ksk_tags for d in ds):
        return "aktiv", "aktiv – Zone signiert, DS bei der Elternzone passt zum Schlüssel"
    if signed and ds:
        return "fehler", "DS bei der Elternzone passt zu keinem Schlüssel der Zone – Antworten können scheitern!"
    if signed:
        return "halb", "Zone signiert, DS bei der Elternzone fehlt noch (netcup trägt ihn ein, kann Stunden dauern)"
    if ds:
        return "fehler", "DS bei der Elternzone, aber Zone nicht signiert – validierende Resolver liefern SERVFAIL!"
    if any(e["dnskey"] for e in good):
        return "halb", "Nicht alle Nameserver liefern schon DNSKEY/RRSIG – netcup verteilt noch"
    return "aus", "aus – kein DNSKEY bei den Nameservern, kein DS bei der Elternzone"
