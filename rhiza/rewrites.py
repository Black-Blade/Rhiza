"""Lokale Umschreibungen aus der Oberfläche – wie AdGuards „DNS-Umschreibungen“ bzw. Pi-holes „Local DNS“,
zusätzlich je Gruppe oder Gerät.

Ein Eintrag:
    name    "nas.lan" (genau dieser Name) oder "*.lan" (alle Namen darunter, nicht "lan" selbst)
    answer  {"type": "ip", "values": ["192.168.5.9", …]}  – A/AAAA je nach Adresse
            {"type": "cname", "value": "ziel.example"}    – anderer Name, Ziel wird normal aufgelöst
            {"type": "pass"}                               – normal auflösen (Ausnahme, z. B. LANCache selbst),
                                                             auch an Unbound-Overrides/[[local]] vorbei
    targets ["all"] oder Liste aus "standard", "group:<id>", "client:<IP>"

Vorrang – genauestes gewinnt: genauer Name vor Platzhalter (längster Platzhalter zuerst), je Name
Gerät vor Gruppe (bzw. Standard) vor „alle Geräte“. Je Name und Ziel gibt es höchstens einen Eintrag
(prüft check_conflicts), dadurch passt auf ein Gerät je Stufe genau einer.

Läuft im Listener vor allem anderen (vor Filter und Cache) – clientabhängig, der Cache bleibt neutral.
"""

from __future__ import annotations

import ipaddress
import re

import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from .local import LocalAnswer, _key

TTL = 60                       # kurz: Gruppen/Geräte können wechseln
PASS = object()                # „normal auflösen“
_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")


def check_name(raw, wildcard_ok: bool = True) -> str:
    name = str(raw or "").strip().lower().rstrip(".")
    wild = name.startswith("*.")
    base = name[2:] if wild else name
    if wild and not wildcard_ok:
        raise ValueError(f"„{raw}“: hier kein Platzhalter erlaubt")
    if not base or len(base) > 253:
        raise ValueError("Name fehlt oder ist zu lang")
    for label in base.split("."):
        if not _LABEL.fullmatch(label):
            raise ValueError(f"„{raw}“ ist kein gültiger Name (Teil „{label}“)")
    return ("*." if wild else "") + base


def check_target(t) -> str:
    t = str(t or "").strip()
    if t in ("all", "standard"):
        return t
    if t.startswith("group:") and t[6:].isdigit():
        return f"group:{int(t[6:])}"
    if t.startswith("client:"):
        try:
            return "client:" + str(ipaddress.ip_address(t[7:].strip()))
        except ValueError:
            raise ValueError(f"Gerät „{t[7:]}“: keine IP-Adresse") from None
    raise ValueError(f'Für wen: "all", "standard", "group:<id>" oder "client:<IP>" – nicht „{t}“')


def normalize(e: dict) -> dict:
    """Eingabe aus der API prüfen und vereinheitlichen – wirft ValueError mit deutscher Meldung."""
    if not isinstance(e, dict):
        raise ValueError("Eintrag muss ein Objekt sein")
    name = check_name(e.get("name"))
    a = e.get("answer") or {}
    kind = a.get("type") if isinstance(a, dict) else None
    if kind == "ip":
        vals = a.get("values")
        vals = [vals] if isinstance(vals, str) else list(vals or [])
        ips = []
        for v in vals:
            for part in str(v).replace(",", " ").split():
                try:
                    ips.append(str(ipaddress.ip_address(part)))
                except ValueError:
                    raise ValueError(f"„{part}“ ist keine IP-Adresse") from None
        ips = list(dict.fromkeys(ips))
        if not ips:
            raise ValueError("Mindestens eine IP-Adresse angeben")
        if len(ips) > 20:
            raise ValueError("Höchstens 20 Adressen je Eintrag")
        answer = {"type": "ip", "values": ips}
    elif kind == "cname":
        target = check_name(a.get("value"), wildcard_ok=False)
        if target == name.removeprefix("*."):
            raise ValueError("Ein Name kann nicht auf sich selbst zeigen")
        answer = {"type": "cname", "value": target}
    elif kind == "pass":
        answer = {"type": "pass"}
    else:
        raise ValueError('Antwort: "ip", "cname" oder "pass" (normal auflösen)')
    raw_t = e.get("targets") or ["all"]
    if not isinstance(raw_t, list):
        raise ValueError('"targets" muss eine Liste sein')
    targets = list(dict.fromkeys(check_target(t) for t in raw_t))
    if "all" in targets:
        targets = ["all"]
    comment = str(e.get("comment") or "").strip()
    if len(comment) > 200:
        raise ValueError("Bemerkung höchstens 200 Zeichen")
    return {"name": name, "answer": answer, "targets": targets, "enabled": bool(e.get("enabled", True)),
            "comment": comment}


def check_conflicts(new: dict, others: list[dict]) -> None:
    """Je Name und Ziel nur ein Eintrag – sonst wäre unklar, welche Antwort ein Gerät bekommt."""
    if not new.get("enabled", True):
        return
    for o in others:
        if o.get("enabled", True) and o["name"] == new["name"]:
            same = set(o["targets"]) & set(new["targets"])
            if same:
                t = sorted(same)[0]
                raise ValueError(f"Für {target_text(t)} gibt es schon eine Umschreibung von {new['name']} – "
                                 "dort ändern oder ein anderes Ziel wählen")


def target_text(t: str) -> str:
    return {"all": "alle Geräte", "standard": "Standard"}.get(t, t.replace("group:", "Gruppe ").replace("client:", "Gerät "))


def answer_text(a: dict) -> str:
    if a["type"] == "ip":
        return ", ".join(a["values"])
    if a["type"] == "cname":
        return "→ " + a["value"]
    return "normal auflösen"


class Rewrites:
    def __init__(self, entries: list[dict] | None):
        self.entries = [e for e in (entries or []) if e.get("enabled", True)]
        self._exact: dict[tuple, list] = {}
        self._wild: dict[tuple, list] = {}
        for e in self.entries:
            raw = e["name"]
            wild = raw.startswith("*.")
            base = dns.name.from_text(raw[2:] if wild else raw)
            (self._wild if wild else self._exact).setdefault(_key(base.labels), []).append(e)

    def __len__(self) -> int:
        return len(self.entries)

    def pick(self, qname: dns.name.Name, client_ip: str | None, grp: dict | None) -> dict | None:
        """Der Eintrag, der für diesen Client gilt (oder None)."""
        if not self.entries:
            return None
        level = {"all": 1, "standard" if grp is None else f"group:{grp['id']}": 2}
        if client_ip:
            level[f"client:{client_ip}"] = 3

        def best(cands):
            top, hit = 0, None
            for e in cands:
                lv = max((level.get(t, 0) for t in e["targets"]), default=0)
                if lv > top:
                    top, hit = lv, e
            return hit

        labels = _key(qname.labels)
        hit = best(self._exact.get(labels, ()))
        if hit is not None:
            return hit
        if self._wild:
            for i in range(1, len(labels)):            # längster Platzhalter zuerst
                hit = best(self._wild.get(labels[i:], ()))
                if hit is not None:
                    return hit
        return None

    def answer(self, qname: dns.name.Name, rdtype: int, client_ip: str | None, grp: dict | None):
        """-> LocalAnswer, PASS (normal auflösen) oder None (keine Umschreibung)."""
        e = self.pick(qname, client_ip, grp)
        if e is None:
            return None
        a = e["answer"]
        why = f"Umschreibung {e['name']}"
        if a["type"] == "pass":
            return PASS
        if a["type"] == "cname":
            rr = dns.rrset.from_text(qname, TTL, "IN", "CNAME", a["value"] + ".")
            return LocalAnswer(dns.rcode.NOERROR, [rr], reason=why)
        v4 = [ip for ip in a["values"] if ":" not in ip]
        v6 = [ip for ip in a["values"] if ":" in ip]
        out = []
        if v4 and rdtype in (dns.rdatatype.A, dns.rdatatype.ANY):
            out.append(dns.rrset.from_text_list(qname, TTL, "IN", "A", v4))
        if v6 and rdtype in (dns.rdatatype.AAAA, dns.rdatatype.ANY):
            out.append(dns.rrset.from_text_list(qname, TTL, "IN", "AAAA", v6))
        return LocalAnswer(dns.rcode.NOERROR, out, reason=why)   # leer = NODATA (andere Art)
