"""Einstellungen aus der Oberfläche, die sonst nur in der TOML stehen (05.11.2026: „alles, was wir brauchen,
auch in die GUI“). Gespeichert in settings_db (kv `config`), gilt vor der TOML – beim Start (alle Prozesse, auch
`rhiza queries`/`health`) und sofort im laufenden Betrieb (`refresh`, Helfer per data_version).

Nur Felder aus FIELDS, jedes mit Art und Grenzen – kein beliebiges Setzen von Config-Attributen.
"""

from __future__ import annotations

import ipaddress
import logging
import re

log = logging.getLogger("rhiza.config")

_DOMAIN = re.compile(r"(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")

# Feld -> (Art, Grenzen/Werte, Bezeichnung für Fehler)
FIELDS: dict[str, tuple] = {
    "allow": ("nets", None, "Erlaubte Netze"),
    "api_listen": ("listen", None, "Oberfläche lauscht auf"),
    "web_ui": ("bool", None, "Oberfläche im Browser"),
    "api_session_timeout": ("int", (300, 7 * 86400), "Anmeldung gilt"),
    "blocking_mode": ("enum", ("default", "null_ip", "nxdomain", "refused", "custom_ip"), "Antwort bei Sperre"),
    "blocking_ipv4": ("ipv4", None, "Eigene IPv4"),
    "blocking_ipv6": ("ipv6", None, "Eigene IPv6"),
    "blocked_response_ttl": ("int", (0, 86400), "TTL der Sperr-Antwort"),
    "blocked_ede": ("bool", None, "Sperrgrund mitschicken (EDE)"),
    "rebind_protection": ("bool", None, "Rebind-Schutz"),
    "private_domains": ("domains", None, "Ausnahmen vom Rebind-Schutz"),
    "special_domains": ("bool", None, "Umgehungsschutz"),
    "locally_served_zones": ("bool", None, "Lokale Zonen"),
    "qname_minimization": ("bool", None, "QNAME-Minimierung"),
    "case_randomization": ("bool", None, "0x20"),
    "prefetch": ("bool", None, "Prefetch"),
    "edns_payload": ("int", (512, 4096), "EDNS-Puffergröße"),
    "timeout": ("float", (0.3, 10.0), "Timeout je Nameserver"),
    "retries": ("int", (1, 5), "Versuche je Zone"),
    "query_log_days": ("int", (1, 365), "Query-Log aufbewahren"),
    "filter_refresh": ("int", (3600, 7 * 86400), "Filterlisten erneuern"),
    "services_refresh": ("int", (3600, 7 * 86400), "Dienste-Liste erneuern"),
    "selftest_interval": ("int", (0, 7 * 86400), "Selbsttest"),
}


def check(name: str, value):
    """Wert prüfen und in die richtige Art bringen. -> Wert; ValueError mit deutschem Text."""
    if name not in FIELDS:
        raise ValueError(f"Einstellung {name!r} gibt es nicht")
    kind, lim, label = FIELDS[name]
    if kind == "bool":
        if not isinstance(value, bool):
            raise ValueError(f"{label}: an oder aus")
        return value
    if kind in ("int", "float"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{label}: Zahl erwartet")
        v = int(value) if kind == "int" else float(value)
        if kind == "int" and v != value:
            raise ValueError(f"{label}: ganze Zahl erwartet")
        if not lim[0] <= v <= lim[1]:
            raise ValueError(f"{label}: {lim[0]} bis {lim[1]}")
        return v
    if kind == "enum":
        if value not in lim:
            raise ValueError(f"{label}: {', '.join(lim)}")
        return value
    if kind in ("ipv4", "ipv6"):
        try:
            a = ipaddress.ip_address(str(value).strip())
        except ValueError:
            raise ValueError(f"{label}: keine IP-Adresse") from None
        if a.version != (4 if kind == "ipv4" else 6):
            raise ValueError(f"{label}: IPv{4 if kind == 'ipv4' else 6} erwartet")
        return str(a)
    items = value if isinstance(value, list) else [x for x in re.split(r"[\s,]+", str(value or "")) if x]
    if kind == "nets":
        out = []
        for x in items:
            try:
                out.append(str(ipaddress.ip_network(str(x).strip(), strict=False)))
            except ValueError:
                raise ValueError(f"{label}: „{x}“ ist kein Netz (z. B. 192.168.0.0/16)") from None
        if not out:
            raise ValueError(f"{label}: mindestens ein Netz")
        return out
    if kind == "listen":                                 # IP:Port bzw. [IPv6]:Port, leer = nur Unix-Socket
        out = []
        for x in items:
            host, _, port = str(x).strip().rpartition(":")
            try:
                a = ipaddress.ip_address(host.strip("[]"))
                if not (port.isdigit() and 1 <= int(port) <= 65535):
                    raise ValueError
            except ValueError:
                raise ValueError(f"{label}: „{x}“ ist nicht Adresse:Port (z. B. 192.0.2.1:8053)") from None
            v = f"[{a}]:{int(port)}" if a.version == 6 else f"{a}:{int(port)}"
            if v not in out:
                out.append(v)
        return out
    if kind == "domains":
        out = []
        for x in items:
            d = str(x).strip().lower().rstrip(".")
            if not _DOMAIN.fullmatch(d):
                raise ValueError(f"{label}: „{x}“ ist keine Domain")
            out.append(d)
        return out
    raise ValueError(f"{label}: unbekannte Art")


def apply(cfg, overrides: dict | None) -> list[str]:
    """Gespeicherte Werte auf die Config legen (ungültige werden übersprungen und gemeldet). -> geänderte Felder."""
    changed = []
    for k, v in (overrides or {}).items():
        if k == "api_password_hash":                       # nur über „Passwort ändern“ gesetzt
            if isinstance(v, str) and v.startswith("pbkdf2_sha256$") and v != cfg.api_password_hash:
                cfg.api_password_hash = v
                changed.append(k)
            continue
        try:
            val = check(k, v)
        except ValueError as e:
            log.warning("Einstellung aus der Oberfläche übersprungen: %s", e)
            continue
        if getattr(cfg, k) != val:
            setattr(cfg, k, val)
            changed.append(k)
    return changed


# Startpfade: bleiben in der rhiza.toml – ohne sie fände Rhiza die config.xml nicht
BOOT_KEYS = ("settings_db", "settings_xml", "settings_xml_writer")


def toml_file_values(path: str) -> dict:
    """Werte aus der TOML-Datei (Abschnitte nur Gliederung) ohne die Startpfade. Unbekannte Schlüssel fallen weg
    (Config.load hat sie vorher schon abgelehnt)."""
    import tomllib
    from dataclasses import fields

    from .config import Config
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    known = {f.name for f in fields(Config)}
    out: dict = {}
    for k, v in data.items():
        if k in known:
            out[k] = v
        elif isinstance(v, dict):
            out.update({kk: vv for kk, vv in v.items() if kk in known})
    return {k: v for k, v in out.items() if k not in BOOT_KEYS}


def apply_toml(cfg, values: dict) -> None:
    for k, v in (values or {}).items():
        if k not in BOOT_KEYS and hasattr(cfg, k):
            setattr(cfg, k, v)


def _toml_str(v) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def take_over_toml(cfg, st, path: str, clock=None) -> int:
    """OPNsense, Hauptprozess beim Start (06.12.2026): was in der rhiza.toml über die
    Startpfade hinaus steht, wandert in die config.xml (kv `toml`), die Datei behält nur die Startpfade. Wer später
    wieder etwas in die TOML schreibt (install.sh, von Hand), dessen Wert wird beim nächsten Start ebenso übernommen.
    -> Zahl der übernommenen Werte."""
    import os
    import shutil
    import time
    vals = toml_file_values(path)
    if not vals:
        return 0
    cur = dict(st.toml_values() or {})
    cur.update(vals)
    st.set_toml_values(cur)
    if not st.flush(60):                                    # erst sicher in der config.xml, dann die Datei kürzen
        log.error("rhiza.toml: Werte nicht in die config.xml geschrieben (%s) – Datei bleibt, nächster Start "
                  "versucht es wieder", st.status().get("error"))
        return 0
    stamp = time.strftime("%Y-%m-%d-%H%M%S", time.localtime(clock() if clock else None))
    backup = f"{path}.bak-{stamp}"
    shutil.copy2(path, backup)
    os.chmod(backup, 0o600)
    lines = ["# Rhiza – nur noch der Startpunkt. Alle übrigen Einstellungen stehen in der OPNsense-config.xml",
             "# (OPNsense/rhiza/settings) und gehen mit jeder OPNsense-Sicherung mit. Ändern über die Oberfläche.",
             "# Ein Wert, der hier wieder eingetragen wird, wandert beim nächsten Start ebenfalls in die config.xml.",
             f"# Frühere Datei: {os.path.basename(backup)}", ""]
    for k in BOOT_KEYS:
        v = getattr(cfg, k, None)
        if v:
            lines.append(f"{k} = {_toml_str(v)}")
    tmp = path + ".neu"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(tmp, path)
    log.info("rhiza.toml: %d Werte in die config.xml übernommen (%s), Datei enthält nur noch die Startpfade – "
             "vorher: %s", len(vals), ", ".join(sorted(vals))[:300], backup)
    return len(vals)


def sync_tls_files(cfg, st) -> None:
    """Zertifikat/Schlüssel im Datenordner tls/ <-> config.xml (kv tls_files): fehlt die Datei oder weicht sie ab
    (z. B. nach dem Zurückspielen einer Sicherung auf neue Hardware), schreibt Rhiza sie aus der config.xml;
    steht sie nur auf der Platte (vor dem Umbau), kommt sie in die config.xml."""
    import os
    if not cfg.settings_db:
        return
    d = os.path.join(os.path.dirname(os.path.abspath(cfg.settings_db)), "tls")
    have = st.tls_files()
    names = set(have) | ({n for n in os.listdir(d) if n.endswith(".pem")} if os.path.isdir(d) else set())
    for name in sorted(names):
        if "/" in name or name.startswith("."):
            continue
        p = os.path.join(d, name)
        try:
            with open(p, "rb") as fh:
                disk = fh.read()
        except FileNotFoundError:
            disk = None
        if name in have:
            want = have[name].encode("ascii", "replace")
            if disk != want:
                from .tls import store_pem
                store_pem(os.path.dirname(d), name, want)
                log.info("Zertifikat/Schlüssel %s aus der config.xml wiederhergestellt", name)
        elif disk is not None:
            st.set_tls_file(name, disk)


def load(cfg) -> None:
    """Beim Start (jeder Prozess): Werte aus der config.xml vor der TOML – erst die übernommenen TOML-Werte (kv
    `toml`), dann die Oberfläche (kv `config`)."""
    if not cfg.settings_db and not getattr(cfg, "settings_xml", ""):
        return
    from .settings import open_settings
    try:
        st = open_settings(cfg)
        if st is None:
            return
        apply_toml(cfg, st.toml_values() or {})
        apply(cfg, st.config_overrides())
    except Exception as e:                                  # noqa: BLE001 – Start nie an der Oberfläche scheitern lassen
        log.warning("Einstellungen aus der Oberfläche nicht geladen: %s", e)


def take_over(cfg, toml_path: str | None) -> None:
    """Nur `serve` (Hauptprozess), nur OPNsense: TOML-Werte und Zertifikate in die config.xml, danach neu laden."""
    if not cfg.settings_db and not getattr(cfg, "settings_xml", ""):
        return
    from .settings import open_settings
    from .xmlstore import OpnsenseStore
    try:
        st = open_settings(cfg)
        if st is None or not isinstance(st.store, OpnsenseStore):
            return
        if toml_path and take_over_toml(cfg, st, toml_path):
            load(cfg)
        sync_tls_files(cfg, st)
        st.netcup_backups("")                               # alte netcup-backup.json gleich übernehmen
    except Exception:                                       # noqa: BLE001 – Start nie daran scheitern lassen
        log.exception("Übernahme in die config.xml fehlgeschlagen – Rhiza läuft mit der rhiza.toml weiter")


def refresh(server, changed: list[str]) -> None:
    """Geänderte Felder im laufenden Dienst wirksam machen (alles, was beim Start einmal ausgerechnet wurde)."""
    cfg, r = server.cfg, server.resolver
    if "allow" in changed:
        server.allow = [ipaddress.ip_network(n, strict=False) for n in cfg.allow]
    if {"blocking_mode", "blocking_ipv4", "blocking_ipv6", "blocked_response_ttl"} & set(changed):
        server.__dict__.pop("_block_rd", None)              # vorgefertigte Sperr-Antwort neu
    if "private_domains" in changed:
        r.reload_private()
    if {"special_domains", "locally_served_zones"} & set(changed):
        r.reload_local_zones()
    if "query_log_days" in changed and server.querylog is not None:
        server.querylog.days = cfg.query_log_days
        server.apply_logging()
    if "filter_refresh" in changed and server.filters is not None and hasattr(server.filters, "refresh"):
        server.filters.refresh = cfg.filter_refresh
        if getattr(server.filters, "fetcher", None) is not None:
            server.filters.fetcher.refresh = cfg.filter_refresh
    if "services_refresh" in changed and server.services is not None:
        server.services.refresh = cfg.services_refresh
    if changed:
        log.info("Einstellungen geändert: %s", ", ".join(changed))
