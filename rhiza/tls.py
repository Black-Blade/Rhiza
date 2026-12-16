"""Verschlüsselung (Schritt 1 „Empfang“): Zertifikat und Schlüssel prüfen – wie AdGuards „Verschlüsselungseinstellungen“.

Nur Standardbibliothek (ssl): Zertifikate lesen (Aussteller, gültig bis, Hostnamen), Kette prüfen (jeweils Aussteller =
nächstes Zertifikat), Schlüssel gegen das Zertifikat prüfen. Pfade aus der Oberfläche nur aus festen Ordnern – Rhiza läuft
als root und soll keine beliebigen Dateien lesen.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import ssl
import tempfile

ALLOWED_DIRS = ("/var/etc/acme-client/", "/usr/local/etc/")     # ACME-Plugin der OPNsense, eigene Ablage
MAX_PEM = 1_000_000
_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
_KEY = re.compile(rb"-----BEGIN ([A-Z ]*)PRIVATE KEY-----.+?-----END \1PRIVATE KEY-----", re.S)


def allowed_dirs(data_dir: str | None) -> tuple[str, ...]:
    extra = (os.path.join(os.path.realpath(data_dir), ""),) if data_dir else ()
    return ALLOWED_DIRS + extra


def read_allowed(path: str, data_dir: str | None) -> bytes:
    """Datei nur lesen, wenn sie (aufgelöst) in einem erlaubten Ordner liegt."""
    path = (path or "").strip()
    if not path:
        raise ValueError("Pfad fehlt")
    real = os.path.realpath(path)
    dirs = allowed_dirs(data_dir)
    if not any(real.startswith(d) for d in dirs):
        raise ValueError(f"Pfad nicht erlaubt – nur unter {', '.join(dirs)}")
    try:
        if os.path.getsize(real) > MAX_PEM:
            raise ValueError("Datei zu groß")
        with open(real, "rb") as fh:
            return fh.read()
    except FileNotFoundError:
        raise ValueError(f"Datei {path} gibt es nicht") from None
    except PermissionError:
        raise ValueError(f"Datei {path} nicht lesbar") from None


def _name(rdns) -> dict:
    return {k: v for rdn in rdns or () for k, v in rdn}


def _decode(block: bytes) -> dict:
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as tmp:
        tmp.write(block)
    try:
        return ssl._ssl._test_decode_cert(tmp.name)            # stdlib; nur zum Lesen, kein Vertrauen
    finally:
        os.unlink(tmp.name)


def _matches(name: str, pattern: str) -> bool:
    name, pattern = name.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        return name.count(".") == pattern.count(".") and name.endswith(pattern[1:])
    return name == pattern


def inspect(cert_pem: bytes | None, key_pem: bytes | None, server_name: str = "", now: float | None = None) -> dict:
    """-> {"cert": {...}, "key": {...}, "errors": [...], "warnings": [...], "ok": bool} – nie Schlüsselinhalt."""
    errors, warnings = [], []
    out: dict = {"cert": None, "key": None}
    blocks = _CERT.findall(cert_pem or b"")
    if cert_pem is not None and not blocks:
        errors.append("Zertifikat: keine PEM-Zertifikate gefunden")
    if blocks:
        certs = []
        for b in blocks:
            try:
                certs.append(_decode(b))
            except (ssl.SSLError, ValueError, OSError) as e:
                errors.append(f"Zertifikat nicht lesbar: {e}")
                break
        if certs:
            leaf = certs[0]
            subj, iss = _name(leaf.get("subject")), _name(leaf.get("issuer"))
            not_after = dt.datetime.strptime(leaf["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
            days = (not_after.timestamp() - (now if now is not None else dt.datetime.now(dt.timezone.utc).timestamp())) / 86400
            hosts = [v for k, v in leaf.get("subjectAltName", ()) if k == "DNS"]
            chain_ok = all(_name(certs[i].get("issuer")) == _name(certs[i + 1].get("subject")) for i in range(len(certs) - 1))
            self_signed = subj == iss
            out["cert"] = {"subject": subj.get("commonName", ""), "issuer": ", ".join(f"{k[0].upper() if k != 'commonName' else 'CN'}={v}"
                           for k, v in iss.items() if k in ("commonName", "organizationName", "countryName")),
                           "not_after": not_after.isoformat(), "days_left": round(days, 1), "hostnames": hosts,
                           "chain": len(certs), "chain_ok": chain_ok, "self_signed": self_signed}
            if days < 0:
                errors.append("Zertifikat ist abgelaufen")
            elif days < 14:
                warnings.append(f"Zertifikat läuft in {days:.0f} Tagen ab")
            if not chain_ok:
                errors.append("Zertifikatskette passt nicht zusammen (Reihenfolge: eigenes Zertifikat zuerst)")
            if len(certs) == 1 and not self_signed:
                warnings.append("nur ein Zertifikat – Zwischenzertifikat fehlt (fullchain.pem verwenden)")
            if self_signed:
                warnings.append("selbst signiert – Geräte vertrauen ihm nicht (nur zum Testen)")
            if server_name:
                if not any(_matches(server_name, h) for h in hosts):
                    errors.append(f"Servername {server_name} steht nicht im Zertifikat")
                if not any(h.lower() == f"*.{server_name.lower()}" for h in hosts):
                    warnings.append(f"*.{server_name} fehlt im Zertifikat – Client-IDs per DoT/DoQ gehen dann nicht")
    if key_pem is not None:
        m = _KEY.search(key_pem)
        if not m:
            errors.append("Schlüssel: kein PEM-Schlüssel gefunden")
        else:
            kind = {b"EC ": "ECDSA", b"RSA ": "RSA"}.get(m.group(1), "")
            out["key"] = {"type": kind, "matches": None}
            if blocks:
                d = tempfile.mkdtemp()
                try:
                    c, k = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
                    with open(c, "wb") as fh:
                        fh.write(b"\n".join(blocks) + b"\n")
                    with os.fdopen(os.open(k, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as fh:
                        fh.write(m.group(0) + b"\n")
                    try:
                        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(c, k)
                        out["key"]["matches"] = True
                    except ssl.SSLError:
                        out["key"]["matches"] = False
                        errors.append("Schlüssel passt nicht zum Zertifikat")
                finally:
                    for f in os.listdir(d):
                        os.unlink(os.path.join(d, f))
                    os.rmdir(d)
    out.update(errors=errors, warnings=warnings, ok=not errors and out["cert"] is not None and bool(out["key"]))
    return out


def store_pem(data_dir: str, name: str, pem: bytes) -> str:
    """Eingefügtes Zertifikat/Schlüssel im Datenordner ablegen (0600) -> Pfad."""
    d = os.path.join(data_dir, "tls")
    os.makedirs(d, mode=0o700, exist_ok=True)
    path = os.path.join(d, name)
    tmp = path + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
        fh.write(pem)
    os.replace(tmp, path)
    return path


# ---------------------------------------------------------------------------- Apple-Profil (.mobileconfig)
def apple_profile(server_name: str, proto: str, client_id: str = "", doh_url_port: int = 443, addresses=(),
                  exclude_ssids=(), exclude_domains=(), wifi: bool = True, cellular: bool = True, ethernet: bool = True,
                  prohibit: bool = False, root_der: bytes | None = None, label: str = "Rhiza",
                  home_lan_dns=(), home_lan_domains=(), mac: bool = False) -> bytes:
    """Konfigurationsprofil für iPhone/iPad/Mac (iOS 14+, macOS 11+): DNS-Einstellungen per DoT oder DoH
    (Apple „com.apple.dnsSettings.managed“), optional Regeln (WLANs/Domains/Schnittstellen ausnehmen) und – nur bei
    selbst signiertem Zertifikat – das Zertifikat als vertrauenswürdige Wurzel."""
    import plistlib
    import uuid
    host = f"{client_id}.{server_name}" if client_id else server_name
    dns: dict = {"DNSProtocol": "TLS" if proto == "tls" else "HTTPS"}
    if proto == "tls":
        dns["ServerName"] = host
    else:
        port = "" if doh_url_port == 443 else f":{doh_url_port}"
        dns["ServerURL"] = f"https://{server_name}{port}/dns-query" + (f"/{client_id}" if client_id else "")
    if addresses:
        dns["ServerAddresses"] = list(addresses)
    rules = []
    if exclude_ssids:
        rules.append({"Action": "Disconnect", "SSIDMatch": list(exclude_ssids)})
    if home_lan_dns or home_lan_domains:
        # Heimnetz erkennen (11.12.2026): am DNS-Server UND der Suchdomain, die DHCP zu Hause verteilt (eigene, z. B.
        # x.home.arpa – „localdomain“ haben viele) – gilt für WLAN und Kabel. Sicherer als der WLAN-Name (den kann jeder nachmachen);
        # fremdes Kabel/WLAN bleibt verschlüsselt (anders als „Ethernet“ ganz aus).
        lan = {"Action": "Disconnect"}
        if home_lan_dns:
            lan["DNSServerAddressMatch"] = list(home_lan_dns)
        if home_lan_domains:
            lan["DNSDomainMatch"] = list(home_lan_domains)
        rules.append(lan)
    if exclude_domains:
        rules.append({"Action": "EvaluateConnection",
                      "ActionParameters": [{"DomainAction": "NeverConnect", "Domains": list(exclude_domains)}]})
    for kind, on in (("WiFi", wifi), ("Cellular", cellular), ("Ethernet", ethernet)):
        if not on:
            rules.append({"Action": "Disconnect", "InterfaceTypeMatch": kind})
    ident = "rhiza." + (client_id or "standard") + "." + proto
    payload = {"DNSSettings": dns, "PayloadDisplayName": f"{label} ({'DoT' if proto == 'tls' else 'DoH'})",
               "PayloadIdentifier": f"com.apple.dnsSettings.managed.{ident}", "PayloadType": "com.apple.dnsSettings.managed",
               "PayloadUUID": str(uuid.uuid4()).upper(), "PayloadVersion": 1, "ProhibitDisablement": bool(prohibit),
               "PayloadOrganization": label,              # iOS zeigt sonst unter VPN & Netzwerk → DNS „Unbekannt“
               "PayloadDescription": f"DNS über {host}"}
    if rules:
        payload["OnDemandRules"] = rules + [{"Action": "Connect"}]
    content = [payload]
    if root_der:
        content.append({"PayloadCertificateFileName": f"{server_name}.cer", "PayloadContent": root_der,
                        "PayloadDisplayName": f"{label} – Zertifikat (selbst signiert)",
                        "PayloadIdentifier": f"com.apple.security.root.{ident}", "PayloadType": "com.apple.security.root",
                        "PayloadUUID": str(uuid.uuid4()).upper(), "PayloadVersion": 1})
    profile = {"PayloadContent": content, "PayloadDisplayName": f"{label} – {host}",
               # iOS zeigt das beim Installieren und unter „VPN & Geräteverwaltung“ – Merker für die Verbindungshilfe (25.11.2026)
               "PayloadDescription": f"Verschlüsseltes DNS über {host} ({'DNS-over-TLS' if proto == 'tls' else 'DNS-over-HTTPS'}).\n\n"
                                     + VERBINDUNGSHILFE,
               "PayloadIdentifier": ident, "PayloadOrganization": label, "PayloadRemovalDisallowed": False,
               "PayloadType": "Configuration",
               "PayloadUUID": str(uuid.uuid4()).upper(), "PayloadVersion": 1}
    if mac:
        # macOS: DNS-Einstellungen nur fürs ganze Gerät – ohne „System“ landet das Profil beim Benutzer und scheitert
        # („profile must be scoped to system“, Fehler -319 „VPN-Dienst“-Payload, ein Mac 11.12.2026). Nur für Mac –
        # iPhone/iPad bekommen den Schlüssel nicht .
        # NIE für iPhone/iPad setzen (zerschießt iPadOS, s. docs/apple-profil.md „Finger weg“) – test_tls prüft das.
        profile["PayloadScope"] = "System"
        # Mac-Profil auf iPad installiert (m2pro, 11.12.2026): iPadOS hing beim Entfernen, Netz kaputt, Wiederherstellung per Finder
        # nötig → überall sichtbar „NUR MAC“ (Name, Beschreibung, Dateiname in api.py), damit es nie wieder aufs iPhone/iPad geht
        profile["PayloadDisplayName"] = f"{label} – {host} (NUR MAC)"
        profile["PayloadDescription"] = NUR_MAC + "\n\n" + profile["PayloadDescription"]
        payload["PayloadDisplayName"] += " – NUR MAC"
    return plistlib.dumps(profile)


NUR_MAC = ("NUR FÜR MAC – NICHT auf iPhone oder iPad installieren! Dort zerschießt es das System: kein Netz mehr, das "
           "Profil lässt sich nicht mehr entfernen, nur eine Wiederherstellung per Mac/Finder hilft. Für iPhone/iPad in Rhiza ein "
           "eigenes Profil mit „Gerät: iPhone / iPad“ erstellen.")


VERBINDUNGSHILFE = ("Wichtig: „Verbindungshilfe verwenden“ ausschalten – je WLAN einzeln (Einstellungen → WLAN → ⓘ beim WLAN; "
                    "bei älterem iOS „WLAN-Assist“ unter Mobilfunk). Sonst fragt iOS gesperrte Namen über Mobilfunk noch einmal – "
                    "ist das Profil im WLAN ausgenommen, beim DNS des Providers (die Werbung kommt durch).")


def sign_profile(data: bytes, cert_pem: bytes, key_pem: bytes) -> bytes:
    """Profil signieren (CMS/PKCS#7, DER, Inhalt eingebettet) mit dem Server-Zertifikat – iPhone/Mac zeigen dann
    „Überprüft“ statt „Nicht überprüft“ (bei selbst signiertem Zertifikat erst nach dem Vertrauen). Nur openssl-
    Kommandozeile (FreeBSD-Basis, macOS, Linux) – Python hat kein CMS."""
    import shutil
    import subprocess
    exe = shutil.which("openssl")
    if not exe:
        raise ValueError("Signieren geht nicht: openssl fehlt")
    certs = _CERT.findall(cert_pem or b"")
    key = _KEY.search(key_pem or b"")
    if not certs or not key:
        raise ValueError("Signieren: Zertifikat oder Schlüssel fehlt")
    d = tempfile.mkdtemp()                                      # 0700
    try:
        p = lambda n: os.path.join(d, n)
        files = {"in.plist": data, "leaf.pem": certs[0] + b"\n", "chain.pem": b"\n".join(certs[1:]) + b"\n",
                 "key.pem": key.group(0) + b"\n"}
        for n, b in files.items():
            with os.fdopen(os.open(p(n), os.O_WRONLY | os.O_CREAT, 0o600), "wb") as fh:
                fh.write(b)
        cmd = [exe, "smime", "-sign", "-binary", "-nodetach", "-outform", "der", "-in", p("in.plist"),
               "-signer", p("leaf.pem"), "-inkey", p("key.pem"), "-out", p("out.der")]
        if len(certs) > 1:
            cmd += ["-certfile", p("chain.pem")]
        r = subprocess.run(cmd, capture_output=True, timeout=20)
        if r.returncode != 0:
            err = r.stderr.decode(errors="replace").strip().splitlines()
            raise ValueError("Signieren fehlgeschlagen" + (f": {err[-1]}" if err else ""))
        with open(p("out.der"), "rb") as fh:
            return fh.read()
    finally:
        for n in os.listdir(d):
            os.unlink(os.path.join(d, n))
        os.rmdir(d)
