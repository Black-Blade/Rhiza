"""Konfiguration (TOML). Alle Werte haben sinnvolle Vorgaben."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields


@dataclass
class Config:
    # --- Listener ---------------------------------------------------------
    listen: list[str] = field(default_factory=lambda: ["0.0.0.0:53"])
    # Nur diese Netze dürfen fragen (sonst REFUSED) – kein offener Resolver!
    allow: list[str] = field(default_factory=lambda: [
        "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "::1/128", "fc00::/7", "fe80::/10",
    ])

    # --- Rekursion ----------------------------------------------------------
    ipv6: bool = False                 # Upstream-Server auch per IPv6 ansprechen
    root_hints: list[str] = field(default_factory=list)  # "name=ip", leer = eingebaut
    upstream_port: int = 53            # nur für Tests ≠ 53
    qname_minimization: bool = True    # RFC 9156
    case_randomization: bool = True    # 0x20 (UDP)
    edns_payload: int = 1232           # passt in MTU 1280 (wg0)
    timeout: float = 2.0               # pro Server-Versuch
    retries: int = 2                   # Runden über alle Server einer Zone
    concurrency: int = 2               # gestaffelt parallele Anfragen
    max_depth: int = 16                # Verschachtelung (NS-Namen auflösen)
    max_cname: int = 12
    max_queries: int = 100             # Arbeitslimit je Auflösung (Schutz gg. Amplification)
    resolve_timeout: float = 8.0       # Gesamtzeit je Client-Anfrage

    # --- Cache ----------------------------------------------------------------
    cache_max_entries: int = 200_000
    min_ttl: int = 0
    max_ttl: int = 86_400
    negative_max_ttl: int = 3_600
    serve_stale: bool = True           # RFC 8767
    stale_max_age: int = 3 * 86_400    # so lange nach Ablauf noch als Notnagel nutzbar
    stale_answer_ttl: int = 30
    prefetch: bool = True              # bei <10 % Rest-TTL im Hintergrund erneuern
    cache_file: str = "cache.json.gz"  # leer = keine Persistenz
    cache_save_interval: int = 600     # zusätzlich periodisch sichern (s)

    # --- Leitungs-Selbsttest -------------------------------------------------
    selftest_on_start: bool = True
    selftest_interval: int = 6 * 3600  # 0 = nur beim Start
    selftest_hook: str = ""            # Shell-Befehl bei Befund (z. B. Gotify-curl)
    selftest_expect_suffix: str = "root-servers.net."
    selftest_canary: str = "192.0.2.1" # TEST-NET-1: darf NIE antworten

    # --- Unbound-Ersatz -------------------------------------------------------
    locally_served_zones: bool = True  # private Reverse-Zonen, home.arpa, local., onion. … lokal
    special_domains: bool = True       # Firefox-Kanarienvogel, Private Relay, DDR abschalten
    # Zone -> Server, z. B. {"localdomain." = ["127.0.0.1:53053"]} (dnsmasq mit DHCP-Namen)
    forward_zones: dict = field(default_factory=dict)
    # Upstream-DNS-Server (wie AdGuard): "recursive" = selbst ab Root, "forward" = an upstream_dns weiterleiten.
    # Zeilen wie bei AdGuard: "9.9.9.9", "tls://dns.quad9.net", "https://dns.quad9.net/dns-query",
    # "quic://…", "[/fritz.box/]192.168.178.1" (je Domain, gilt auch bei Rekursion), "[/x.de/]#".
    # Die Oberfläche (settings_db) hat Vorrang.
    upstream_mode: str = "recursive"
    upstream_dns: list = field(default_factory=list)
    upstream_strategy: str = "load_balance"    # oder "parallel"
    fallback_dns: list = field(default_factory=list)
    bootstrap_dns: list = field(default_factory=list)   # leer = Server-Namen selbst ab Root auflösen
    upstream_timeout: float = 3.0
    # Lokale Einträge: [{name, type, value, except?, only?, ttl?}]
    local: list = field(default_factory=list)
    # Unbound-Overrides der OPNsense übernehmen (für den Umstieg), z. B.
    # "/var/unbound/host_entries.conf". [[local]] hat Vorrang bei gleichem Namen.
    unbound_host_entries: str = ""
    # Unbound aus: Rhiza lässt die Datei bei Änderung der Overrides in der config.xml selbst neu schreiben (Plugin-Skript);
    # leer = nicht. Läuft nur, wenn config.xml und unbound_hosts.php da sind (also auf der OPNsense mit Plugin).
    unbound_config_xml: str = "/conf/config.xml"
    # DHCP-Namen aus Kea (OPNsense): Reservierungen + aktive Leases als A/PTR.
    # Leer = aus. Die Kea-Domains (domain-name je Subnetz) werden lokal bedient.
    kea_leases: str = ""               # z. B. "/var/db/kea/kea-leases4.csv" (liest auch .2)
    kea_config: str = ""               # z. B. "/usr/local/etc/kea/kea-dhcp4.conf"
    dhcp_domain: str = "localdomain"   # falls ein Subnetz keine domain-name hat
    dhcp_ttl: int = 60
    # Rebind-Schutz (wie Unbound private-address): A/AAAA aus dem Internet, die in diese
    # Netze zeigen, werden aus der Antwort entfernt. Liste = Unbound-Vorgabe der OPNsense.
    # 127.0.0.0/8 fehlt absichtlich: DNSBLs (z. B. Spamhaus) antworten mit 127.0.0.x.
    rebind_protection: bool = True
    private_addresses: list[str] = field(default_factory=lambda: [
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "233.252.0.0/24",
        "::1/128", "2001:db8::/32", "fc00::/8", "fd00::/8", "fe80::/10",
    ])
    # Diese Domains dürfen private Adressen liefern (wie Unbound private-domain).
    # Forward-Zonen, lokal bediente Zonen und lokale Einträge sind ohnehin ausgenommen.
    private_domains: list[str] = field(default_factory=list)

    # --- Filter (AdGuard-Regelsyntax, siehe rhiza/filter.py) ----------------
    filter_enabled: bool = True
    filter_rules: list = field(default_factory=list)   # eigene Regeln, z. B. ["||ads.example^"]
    filter_lists: list = field(default_factory=list)   # Dateien: AdGuard-, hosts- oder Domain-Listen
    blocking_mode: str = "default"     # default | null_ip | nxdomain | refused | custom_ip
    blocking_ipv4: str = "0.0.0.0"     # nur für custom_ip
    blocking_ipv6: str = "::"
    blocked_response_ttl: int = 10
    blocked_ede: bool = True           # Sperrgrund als EDE 15 mitschicken (nur Sperren; gültige Antworten nie mit EDE)
    filter_db: str = ""                # SQLite-Index der einfachen Regeln; leer = im RAM
    filter_list_dir: str = "lists"     # hier landen per URL geladene Listen (+ .json mit Stand)
    filter_refresh: int = 86_400       # so oft werden URL-Listen erneuert (Sekunden)
    # Einstellungen aus der Oberfläche (Filterlisten, eigene Regeln) – leer = Oberfläche nur lesend
    settings_db: str = ""              # z. B. "/var/db/rhiza/settings.db" (Daten daneben: <name>.xml, alte SQLite wird übernommen)
    # OPNsense: Einstellungen in der config.xml (Knoten OPNsense/rhiza/settings) statt in <settings_db>.xml – geschrieben
    # nur über OPNsense selbst (PHP-Skript mit Config-Sperre, Verlauf/Sicherung). Leer = eigene Datei.
    settings_xml: str = ""             # z. B. "/conf/config.xml"
    settings_xml_writer: str = "/usr/local/opnsense/scripts/OPNsense/Rhiza/settings_write.php"
    # Listen-Katalog für „Blocklisten auswählen“ (AdGuard HostlistsRegistry, zur Laufzeit geladen)
    catalog_url: str = "https://adguardteam.github.io/HostlistsRegistry/assets/filters.json"
    catalog_file: str = ""             # Zwischenspeicher, z. B. "/var/db/rhiza/filters.json"
    # Gesperrte Dienste (siehe rhiza/services.py): [{services, clients?, rules?, pause?}]
    blocked_services: list = field(default_factory=list)
    services_url: str = "https://adguardteam.github.io/HostlistsRegistry/assets/services.json"
    services_file: str = ""            # Zwischenspeicher, z. B. "/var/db/rhiza/services.json"
    services_refresh: int = 86_400
    timezone: str = ""                 # für Zeitpläne, z. B. "Europe/Berlin"; leer = Systemzeit

    # --- Weltkarte / GeoIP (DB-IP City Lite, CC BY 4.0, zur Laufzeit geladen) -------------
    geoip_file: str = ""               # z. B. "/var/db/rhiza/dbip-city-lite.mmdb"; leer = aus
    geoip_url: str = "https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz"
    # Standort für Karte und Laufzeit-Prüfung (Anycast). Vorrang: Oberfläche (manuell oder „automatisch“)
    # > diese Werte. Ohne Standort keine Bögen/Anycast-Prüfung. „Automatisch“ = eigene WAN-Adresse per
    # DNS-Frage an home_detect_name + GeoIP – meist der Provider-Standort, daher nur auf ausdrücklichen Wunsch.
    home_name: str = ""
    home_lat: float = 0.0
    home_lon: float = 0.0
    home_detect_name: str = "whoami.akamai.net"   # antwortet mit der Adresse des fragenden Resolvers; leer = aus

    # --- Abfrageprotokoll ----------------------------------------------------
    query_log: str = ""                # SQLite-Datei, z. B. "/var/db/rhiza/queries.db"; leer = aus
    query_log_days: int = 30           # ältere Einträge werden gelöscht

    # --- API/Oberfläche (Pi-hole-API v6 kompatibel) ---------------------------
    api_listen: list = field(default_factory=list)   # z. B. ["0.0.0.0:8053"]; leer = aus
    api_password_hash: str = ""        # von `rhiza passwd`; leer = ohne Anmeldung (nur im eigenen Netz!)
    api_session_timeout: int = 1800    # Sekunden, wie Pi-hole
    # Unix-Socket für die OPNsense-Oberfläche (Plugin os-rhiza): nur root kommt dran, gilt als angemeldet.
    # "auto" = <Datenordner von settings_db>/api.sock, "" = aus
    web_ui: bool = True                # Oberfläche im Browser über api_listen; aus = nur über OPNsense, API bleibt
    api_socket: str = "auto"

    # --- Schattenbetrieb ------------------------------------------------------
    shadow_upstream: str = ""          # z. B. "192.168.29.32:53" (Technitium)
    shadow_log: str = "shadow.jsonl"
    shadow_sample: float = 1.0         # Anteil der Anfragen, die verglichen werden

    # Mehrere DNS-Prozesse auf demselben Port (FreeBSD SO_REUSEPORT_LB / Linux SO_REUSEPORT), je einer pro
    # Kern. 1 = wie bisher. Der Hauptprozess macht zusätzlich API, Selbsttest, Schatten und den Filter-Aufbau;
    # Helfer laden den fertigen Filter und folgen den Einstellungen (settings_db) nach ~2 s.
    dns_processes: int = 1

    log_level: str = "INFO"

    @classmethod
    def load(cls, path: str | None) -> "Config":
        cfg = cls()
        if not path:
            return cfg
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        known = {f.name for f in fields(cls)}
        for key, value in data.items():
            if key in known:                       # auch Tabellen wie [forward_zones]
                setattr(cfg, key, value)
            elif isinstance(value, dict):          # Abschnitt wie [cache], nur zur Gliederung
                for k, v in value.items():
                    if k not in known:
                        raise ValueError(f"Unbekannte Option in {path}: [{key}] {k}")
                    setattr(cfg, k, v)
            else:
                raise ValueError(f"Unbekannte Option in {path}: {key}")
        return cfg
