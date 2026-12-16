<p align="center">
  <img src="docs/logo/rhiza-logo-banner.svg" alt="Rhiza – DNS ab Root" width="420">
</p>

# Rhiza

**Rhiza** (ῥίζα, griechisch „Wurzel“) ist ein eigener DNS-Server in Python. Er löst jede Anfrage selbst ab den Root-Servern auf, ohne Provider-Resolver dazwischen. Damit greifen auch keine „kastrierten“ Resolver wie bei den CUII-Sperren.

Das Ziel: **Unbound auf der OPNsense ersetzen** und dabei AdGuard Home, Pi-hole und Technitium in einem Dienst zusammenführen.

> **English:** Rhiza is a self-hosted recursive DNS server in Python (resolves from the root servers, no upstream
> resolver needed) with filtering in AdGuard syntax, blocked services, time rules, groups, query log, DoT/DoH/DoQ,
> world map and a web UI (German and English). Runs on OPNsense (plugin `os-rhiza`), Debian/Ubuntu and Docker.
> Only dependency for the core: dnspython. Docs are in German.

## Bitte zuerst lesen

- **Rhiza ist ein privates Projekt**, entwickelt in der Freizeit. Dahinter steht keine Firma, und es gibt keinen Support-Vertrag.
- **Nutzung auf eigene Gefahr.** Für Schäden, Ausfälle oder verlorene Daten übernehme ich keine Haftung, soweit das Gesetz es
  zulässt. Es gibt keine Gewährleistung (siehe [LICENSE](LICENSE), Abschnitte 15 bis 17).
- **Bei einem Fehler kann im ganzen Haus das Internet ausfallen.** Alle Geräte fragen Rhiza nach Adressen. Antwortet es nicht,
  öffnet sich keine Seite und kaum eine App, auch wenn die Leitung in Ordnung ist.
- **Fehler behebe ich, wenn ich Zeit habe.** Das kann dauern, und versprechen kann ich es nicht.

Darum vor dem Umstellen den Weg zurück zum alten DNS-Server kennen und einmal ausprobieren. Wo ein Ausfall Schaden anrichtet
(Firma, Praxis, Hausnotruf), gehört Rhiza nicht hin.

> **English – please read first:** Rhiza is a private spare-time project. Use it at your own risk: no warranty, and no
> liability for damage, outages or lost data to the extent permitted by law (see [LICENSE](LICENSE), sections 15 to 17). If it
> fails, your whole network may lose internet access, because every device asks it for addresses. Bugs get fixed when I have
> time, without any promise. Know your way back to your previous DNS server before you switch.

<p align="center"><img src="docs/bilder/uebersicht.jpg" alt="Rhiza – Übersicht" width="760"></p>

## Holen

```sh
git clone https://github.com/Black-Blade/Rhiza.git
cd Rhiza
```

Oder auf GitHub „Code → Download ZIP“ und entpacken.

## Installation – überall gleich

Ein Skript für alle Ziele. Es erkennt selbst, wo es läuft. Ein zweiter Lauf ist ein Update: Code und Pakete
werden erneuert, Konfiguration und Daten bleiben.

```sh
sh rollout.sh root@host              # vom eigenen Rechner aus über SSH (schickt den eingecheckten Stand)
sh install.sh                        # oder direkt auf dem Zielrechner, im entpackten Rhiza-Ordner (als root)
```

| Ziel | was install.sh macht | Oberfläche |
|---|---|---|
| **OPNsense** | Pakete aus dem OPNsense-Repo (`py313-dnspython`, `-h2`, `-aioquic`, `-httpx`), Plugin `os-rhiza` bauen und installieren, Dienst aktivieren. Neu: Port **5300** neben Unbound | Dienste → Rhiza DNS |
| **Debian / Ubuntu** (ab Debian 12 / Ubuntu 24.04) | `python3-venv`, Pakete in `/opt/rhiza/venv` (gleiche Versionen wie auf der OPNsense), Code in `/opt/rhiza/app`, systemd-Dienst `rhiza` als eigener Benutzer ohne root, Konfiguration `/etc/rhiza/rhiza.toml`, Daten `/var/lib/rhiza`. Belegt systemd-resolved Port 53, wird sein Stub abgeschaltet; belegt ein anderer DNS-Dienst Port 53, lauscht Rhiza auf 5300 | `http://host:8053/` |
| **Docker** (jeder Linux-Rechner mit Docker, z. B. Unraid) | Bild bauen, Container `rhiza` im Host-Netz (echte Client-Adressen), Daten und Konfiguration im Volume `rhiza-data` | `http://host:8053/` |

**Ausführliche Anleitung** (Installation OPNsense/Debian/Ubuntu/Docker, jeder Menüpunkt, Kommandozeile, Hilfe, Neuerungen):
[docs/anleitung.md](docs/anleitung.md) · als PDF zum Weitergeben: [rhiza/ui/anleitung.pdf](rhiza/ui/anleitung.pdf) (auch in der Oberfläche: „? Hilfe“) ·
Neuerungen je Version: [docs/neuerungen.md](docs/neuerungen.md). Schritt für Schritt nur für die OPNsense:
[docs/installation-opnsense.md](docs/installation-opnsense.md).
Erweiterung für einen Server im Internet, damit das Query-Log die echte Adresse von Geräten unterwegs zeigt:
[docs/echter-absender.md](docs/echter-absender.md).

Art und Optionen erzwingen: `sh install.sh docker --port 5300` · `sh rollout.sh root@host debian --no-start` ·
eigener SSH-Aufruf: `SSH="ssh -p 2222" sh rollout.sh root@host`. Mit Compose statt Skript: `docker compose up -d --build`.

Beim ersten Start legt `rhiza init` die Konfiguration an und setzt ein **zufälliges Start-Passwort**. Das Skript gibt es
einmal aus; es steht auch in `/etc/rhiza/initial-password` bzw. `/data/initial-password` (Docker). In der Oberfläche
unter Einstellungen → Passwort ändern ersetzen. Befehle danach: `rhiza query heise.de`, `rhiza selftest`,
`rhiza queries --summary` (Debian/Ubuntu); `journalctl -u rhiza -f` bzw. `docker logs -f rhiza`.

Auf der OPNsense stehen die Einstellungen der Oberfläche in der config.xml (`OPNsense/rhiza/settings`), sonst in
`settings.xml` im Datenordner.

## Fahrplan

| Teil | Inhalt | Stand |
|---|---|---|
| 1.1 | Rekursionskern ab Root | ✅ |
| 1.2 | Unbound-Ersatzteile: lokale Zonen, Forward-Zonen, lokale Einträge, Umgehungsschutz, `health`, Rebind-Schutz, Kea-DHCP-Namen, Unbound-Overrides | ✅ |
| 1.3 | Filter: AdGuard-Syntax ✅ · Listen per URL ✅ · gesperrte Dienste mit Ausnahmen und Zeiten ✅ | ✅ |
| 1.4 | Query-Log ✅ · Pi-hole-API Stufe 1 ✅ · Clients & Gruppen ✅ (Gruppen, Clients, Listen, Regeln in der eigenen Oberfläche) | ✅ |
| 1.5 | Empfang: DNS (Port, UDP/TCP getrennt) ✅ · DoT ✅ · DoH (HTTP/2) ✅ · DoQ ✅ · Client-IDs ✅ · Apple-Profil (signiert) ✅ | ✅ – von außen über einen eigenen Tunnel noch nicht umgestellt |
| 1.6 | Oberfläche: Übersicht, Query-Log, Umschreibungen, Zeitfilter, Filter, Gesperrte Dienste, Auflösung, Cache, Weltkarte, Clients & Gruppen, Einstellungen ✅ · Weltkarte Stufe 2 | in Arbeit |
| 2 | Testbetrieb auf der OPNsense mit Schattenbetrieb (siehe unten) | ✅ 04.–18.11.2026 |
| 3 | OPNsense-Plugin `os-rhiza` ✅ · Einstellungen in der config.xml ✅ · Umstieg von Unbound | live auf Port 53 seit 18.11.2026 |
| – | Installation überall: `install.sh` / `rollout.sh` (OPNsense, Debian/Ubuntu, Docker) | ✅ |
| – | DNSSEC-Validierung (KSK-2024) | nach Teil 3 |

## Was drin ist

| Funktion | Details |
|---|---|
| Rekursion ab Root | Root-Hints (IANA), Priming beim Start (RFC 8109) |
| **Verschlüsseltes DNS** (Schritt 1 „Empfang“) | DNS-over-TLS (853), DNS-over-HTTPS (8443, HTTP/2 und HTTP/1.1, GET/POST, RFC 8484), DNS-over-QUIC (853/UDP, RFC 9250) – je an/aus mit Port, ohne Neustart; Zertifikat als Pfad (z. B. ACME), eingefügt oder **von einer SMB-Freigabe geholt** (NAS/Unraid, SMB 3.1.1, immer verschlüsselt, bei Änderung automatisch übernommen), jede Minute auf Erneuerung geprüft. **Client-IDs** wie AdGuard: `handy.dns.example.de` (DoT/DoQ) bzw. `/dns-query/handy` (DoH) → Gruppe und Einstieg vor Schritt 2 (wie zu Hause) oder danach (öffentliche Adressen); „nur diese Client-IDs“ lehnt Fremde ab (Heimnetz geht immer). **Apple-Profil** (.mobileconfig) je Client-ID, signiert mit dem Server-Zertifikat, Anleitung für drei Wege (feste Adresse, DynDNS, nur Heimnetz) – siehe [docs/apple-profil.md](docs/apple-profil.md). **Mac-Profile (`PayloadScope` System) nie auf iPhone/iPad – zerschießt iPadOS**, siehe dort „Finger weg“. Gemessen auf der OPNsense (LAN, echte Zertifikatsprüfung): DoT/DoH 2–7 ms je Anfrage, DoQ 118–166 ms inkl. Verbindungsaufbau. Einfaches DNS: Port je UDP und TCP einstellbar |
| **Upstream-DNS-Server** (umschaltbar) | statt Rekursion an Upstreams weiterleiten – Schreibweise wie AdGuard: UDP/TCP (53), DoT `tls://` (853), DoH `https://` (443, HTTP/2, Verbindung bleibt offen), DoH3 `h3://`, DoQ `quic://`, je Domain `[/fritz.box/]192.168.178.1` (auch bei Rekursion), `[/x/]#`. Lastverteilung (gewichtet nach Laufzeit/Fehlern) oder parallel, Fallback-Server, Timeout. Server-Namen löst Rhiza selbst ab Root auf (Bootstrap optional). „Upstreams testen“ in der Oberfläche. Beim Umschalten wird der Cache geleert. Filter & Co. gelten in beiden Fällen; Rebind-Schutz auch für Antworten der Standard-Upstreams. Nicht: `sdns://` (DNSCrypt), „schnellste IP“. Gemessen (Mac → Quad9): DoH 1. Anfrage 59 ms, danach 17–18 ms |
| QNAME-Minimierung | RFC 9156: Root sieht nur `de.`. Bei kaputten Servern Rückfall auf den vollen Namen |
| 0x20 | zufällige Groß-/Kleinschreibung gegen Cache-Poisoning. Server ohne Unterstützung werden erkannt und per TCP gefragt |
| Bailiwick-Prüfung | übernommen wird nur, was die gefragte Zone verantworten darf |
| Serverauswahl | gemessene Antwortzeit, gestaffelt max. 2 Server parallel |
| Transport | zufällige ID und zufälliger Quellport, EDNS 1232, TC → TCP |
| Cache | Rang-System, Negativ-Cache, NXDOMAIN-Schnitt (RFC 8020), Serve-Stale (RFC 8767), Prefetch, **überlebt Neustarts** |
| Schutz | Arbeits-, Tiefen- und CNAME-Limits, Gesamt-Timeout, gleiche Anfragen werden zusammengelegt |
| **Lokale Zonen** | PTR privater Netze (RFC 6303), `home.arpa`, `local.`, `onion.`, `invalid.` bleiben im Haus. `localhost` → 127.0.0.1 / ::1 |
| **DHCP-Namen (Kea)** | liest `kea-dhcp4.conf` (Domain je Subnetz, Reservierungen) und `kea-leases4.csv` (aktive Leases) – A und PTR, neu eingelesen bei Änderung. Hostnamen werden DNS-tauglich: `alexa_büro` → `alexa_buero`, `vu+zero` → `vu-zero`. Unbekannte Namen der Domain: NXDOMAIN ohne Internet |
| **Forward-Zonen** | eine Zone an einen anderen DNS-Server, z. B. `localdomain.` an einen dnsmasq mit DHCP-Namen. Hat Vorrang vor den lokalen Zonen |
| **Unbound-Overrides** | liest `/var/unbound/host_entries.conf` der OPNsense (`local-data`, `local-data-ptr`) und lädt bei Änderung neu. So bleiben die Overrides während des Umstiegs in der OPNsense-Oberfläche. Eigene `[[local]]`-Einträge haben Vorrang bei gleichem Namen |
| **Lokale Einträge** | A/AAAA/CNAME/TXT…, Wildcards `*.name`, `only`/`except` pro Client. CNAME-Ziele werden weiter aufgelöst |
| **Rebind-Schutz** | wie Unbounds `private-address`: A/AAAA aus dem Internet, die auf eigene Netze zeigen (RFC 1918, CGNAT, fc00::/7 …), werden entfernt. EDE 15 „Rebind-Schutz“. Ausgenommen: eigene Einträge, Forward- und lokale Zonen, `private_domains`, 127.0.0.0/8 (DNSBLs) |
| **Umgehungsschutz** | Firefox-Kanarienvogel, iCloud Private Relay, `resolver.arpa` (RFC 9462). EDE 15 „Blocked“ |
| **Filter** | AdGuard-Regelsyntax: `\|\|x^`, reine Domains, hosts-Zeilen, `/regex/`, `@@`, `$important`, `$client`, `$dnstype`, `$dnsrewrite`, `$denyallow`, `$badfilter`. Listen als Datei oder **per URL** (täglich im Hintergrund erneuert, ETag/304, Ausfall → gespeicherte Kopie, HTML-Fehlerseiten werden verworfen). Prüft auch CNAME-Ziele (Tarnung per CNAME). Antwort 0.0.0.0/:: + EDE 15 mit der Regel. Eigene Einträge werden nie gefiltert. Einfache Sperren liegen in SQLite, Muster im Speicher; neu gebaut wird in einem eigenen Prozess, DNS läuft weiter. Gemessen auf der OPNsense mit 25 Listen: 2,33 Mio. Regeln, Aufbau ~17 s, Rhiza 78–83 MB RSS, 0,04–0,12 ms je Prüfung |
| **Gesperrte Dienste** | YouTube, TikTok, Steam … (AdGuards Dienste-Liste, 142 Dienste, zur Laufzeit geladen). Gilt für alle Geräte; **neue Dienste in der Liste sind sofort gesperrt** (Markierung „neu“). Je Dienst **Ausnahmen** (Gruppen, Geräte) und **Zeiten** (wer ist wann frei). Reihenfolge: frei → Ausnahme → Zeit → gesperrt. `@@`-Ausnahmen in den Filterregeln schlagen die Sperre. In der TOML zusätzlich `[[blocked_services]]` je Client-Netz mit `pause` |
| **Abfrageprotokoll** | jede Anfrage in SQLite mit Herkunft (ab Root, Cache, lokal, gesperrt, Dienst, umgeschrieben …), Antwort, Dauer und Grund; Auswertung (Top-Domains, Top-Gesperrt, Clients, Cache-Anteil). `rhiza queries` zum Ansehen. 30 Tage ≈ 135 MB |
| **API (Pi-hole v6)** | eigener HTTP/1.1-Server ohne Framework. Stufe 1: `auth` (Sitzung, CSRF bei Cookie, 5 Fehlversuche/min), `dns/blocking` (mit Timer), `stats/*`, `history`, `history/clients`, `queries` (Filter, Platzhalter, Blättern), `info/version`. Rhiza-Angaben zusätzlich unter `rhiza`. Passwort nur als PBKDF2-Hash (`rhiza passwd`) |
| **Oberfläche: Gesperrte Dienste** | 142 Dienste in 12 Kategorien mit Icons, Schalter je Dienst, „alle sperren/entsperren“ je Kategorie und gesamt. Gesperrte Dienste haben „Ausnahmen“ (Dialog: Gruppen/Geräte) und ein aufklappbares Untermenü „Zeiten“: Zeilen aus Für wen · Tage (einzeln anklickbar) · Uhrzeit (4 Auswahllisten), beliebig viele, mit Gültigkeitsprüfung beim Einstellen (bis nach von, keine Überschneidung je Ziel). Sperren aus der Konfiguration laufen daneben weiter |
| **Oberfläche: Filter** | DNS-Blocklisten wie bei AdGuard: Tabelle (aktiviert, Name, Adresse, Regeln total, letztes Update, Bearbeiten, Löschen), Dialog „Blocklisten auswählen“ mit AdGuards Katalog (Allgemein, Weitere, Regional, Sicherheit), eigene Liste per URL, „Nach Updates suchen“; deaktivierte Listen werden nicht geladen; eigene Regeln als Textfeld in AdGuard-Syntax mit Prüfung beim Speichern; „Domain prüfen“ zeigt für Domain + Client, welche Umschreibung, Regel oder welcher Dienst greift. Je Liste „Ausnahmen“ für Gruppen und Geräte. Gespeichert in `settings_db`, die TOML-Datei bleibt Grundlage (nur lesbar angezeigt) |
| **Lokale Umschreibungen** | eigene Antworten je Name – IP-Adressen, anderer Name (CNAME) oder „normal auflösen“ – für alle Geräte oder nur für Gruppen/Geräte. Vorrang Gerät → Gruppe → alle, genauer Name vor `*.platzhalter`. Gilt vor Filtern und Unbound-Overrides. „Testen“ zeigt, was ein Gerät für einen Namen bekäme. Unbound-Overrides und `[[local]]` stehen daneben (nur lesen) |
| **Zeitfilter** | Sperrzeiten für Gruppen und Geräte (z. B. Kinder nachts): in der Zeit ist das Internet gesperrt, Status „Sperrzeit“ im Protokoll. Heimnetz wahlweise weiter erreichbar. Zeiteingabe wie bei den Diensten (Tage einzeln, Uhrzeit per Auswahllisten, Gültigkeitsprüfung); die Seite zeigt, wer gerade gesperrt ist |
| **Clients & Gruppen** | Gruppen aus IPs und Netzen (genauestes gewinnt, eine feste IP schlägt das VLAN), sonst „Standard“. **Negative Logik:** alles Gesperrte gilt für alle; ausgenommen wird bewusst – je Filterliste, Dienst und Land, für Standard, Gruppen oder einzelne Geräte (Geräte erben die Ausnahme ihrer Gruppe). Gerätenamen aus Kea und PTR |
| **Weltkarte** | wohin Rhiza fragt (DNS-Server, mit gemessener Laufzeit) und wohin Geräte sich verbinden (Antwort-Ziele), je Land und Ort, 24 h. **Anycast-Prüfung:** liegt ein Server laut Datenbank weiter weg, als das Licht in der gemessenen Zeit kommt, zählt er als „Anycast in der Nähe“. **Länder-Sperre** (z. B. RU, CN): Adressen in gesperrten Ländern werden aus Antworten genommen, mit Ausnahmen je Gruppe/Gerät. Standort manuell oder automatisch (nie still). GeoIP: DB-IP City Lite, eigener MMDB-Leser, monatlich geladen |
| **Cache-Ansicht** | wie Technitium: Ebene für Ebene ab Root, Einträge mit TTL, Glue, Messwerten der Nameserver (SRTT, 0x20) und Herkunft der Antwort; Zweig löschen |
| **Mehrere DNS-Prozesse** | `dns_processes` bzw. Menüpunkt „Einstellungen“: Hauptprozess + Helfer auf demselben Port (`SO_REUSEPORT_LB`), umstellbar ohne Neustart. **Ein gemeinsamer Cache** im Hauptprozess: Helfer filtern selbst und holen nur die Antwort über einen Unix-Socket (fällt der Hauptprozess aus, lösen sie selbst auf). Umschaltbar unter „Einstellungen“: gemeinsamer Cache oder einer je Prozess. Gemessen auf der OPNsense (Mini-PC, 4 Kerne, 3 Prozesse): neuer Name 1× statt 3× nach draußen; Cache-Treffer Median 3,2 statt 2,2 ms, p90 4,0 statt 36,8 ms; Durchsatz (nur Cache-Treffer, 50 parallel) 952–1.755/s statt 2.247–2.282/s; Speicher gleich (161 MB). „Über Rhiza abfragen“ (Menü Auflösung) schickt einen Namen durch alle Schritte und zeigt, welcher geantwortet hat |
| **Oberfläche** | Übersicht (Kennzahlen, Verlauf als Linien von Minuten bis Jahr, verschieben und zoomen, Meist gefiltert, Aktivste Clients, Gründe, Filter für 5 min/1 h aus) und Query-Log (live, Suche, Status-Filter, Details mit „Warum?“) nach den Entwürfen. Hauptmenü in der Reihenfolge, in der eine Anfrage durchläuft (siehe unten). Ohne Framework, ohne CDN; strenge Content-Security-Policy, DNS-Namen nur als Text |
| Leitungs-Selbsttest | Prüft, ob Antworten wirklich von den Root-Servern kommen. Eine Abfang-Box liefert SERVFAIL statt Fälschung |
| Schattenbetrieb | Vergleich mit dem bisherigen Weg, Abweichungen in `shadow.jsonl` |
| `health` | fragt den laufenden Dienst nach `localhost.`. Exit 0/1 für Monit, Docker, systemd |

## Ablauf einer Anfrage

Grundsatz: **erst nach dem Namen prüfen, dann die Antwort holen, dann nach der IP prüfen.** Das Hauptmenü der
Oberfläche steht in genau dieser Reihenfolge (Schritte 1–7).

```
Anfrage kommt rein: „www.x.de?“
 │
 ├─ Empfang        1 Empfang              einfaches DNS (Port, UDP/TCP) oder verschlüsselt (DoT/DoH/DoQ); Client-ID = wer fragt
 │
 ├─ nach NAME      2 Umschreibungen       eigene Antwort für alle, eine Gruppe oder ein Gerät
 │                 3 Zeitfilter           Sperrzeit der Gruppe/des Geräts? → Internet gesperrt (Heimnetz wahlweise frei)
 │                    eigene Einträge     [[local]] aus der Konfiguration, Unbound-Overrides der OPNsense
 │                 4 Filter               Filterlisten und eigene Regeln
 │                 5 Gesperrte Dienste    YouTube, TikTok … (mit Ausnahmen und Zeiten)
 │                                        → gesperrt? sofort 0.0.0.0, es geht nichts raus
 │
 ├─ Antwort holen  6 Cache, sonst ab Root oder vom Upstream-DNS-Server   → „www.x.de = 1.2.3.4“
 │
 └─ nach IP        7 Weltkarte            liegt 1.2.3.4 in einem gesperrten Land?
                      Rebind-Schutz       private IP für einen fremden Namen → verworfen
                      CNAME-Ziele         zeigt die Antwort auf einen anderen Namen, wird der noch einmal gefiltert
```

Was jeder Schritt zum Prüfen braucht:

| Schritt | prüft | braucht dafür |
|---|---|---|
| 1 Empfang | **wie** und **wer** fragt | Protokoll, Client-ID |
| 2 Umschreibungen | den gefragten **Namen** | nur die Anfrage |
| 3 Zeitfilter | **wer** fragt und **wann** | Gerät, Gruppe, Uhrzeit |
| 4 Filter | den gefragten **Namen** | nur die Anfrage |
| 5 Gesperrte Dienste | den gefragten **Namen** | nur die Anfrage |
| 6 Auflösung (Cache, ab Root oder Upstream) | – | holt die **Antwort** (IP-Adressen) |
| 7 Weltkarte | die **IP** der Antwort | die Antwort aus Schritt 6 |

Warum der Filter **vor** dem Cache steht: Für 2–5 steht alles schon in der Anfrage. Ein gesperrter Name (z. B. ein
Tracker) wird gar nicht erst aufgelöst – seine Nameserver sehen Rhizas Anfrage nie. Der Cache ist neutral (für alle
Geräte gleich); alles Geräteabhängige – Gruppen, Ausnahmen, Zeiten – wird außerhalb des Caches angewendet.

**Vorrang innerhalb der Schritte:**

- *Umschreibungen:* Gerät vor Gruppe vor „alle Geräte“; ein genauer Name vor `*.platzhalter`. „Normal auflösen“
  hebt Umschreibungen und eigene Einträge auf, nicht die Filterregeln.
- *Zeitfilter:* Sperrzeiten für Standard, Gruppen oder einzelne Geräte; alle passenden zählen (Gerät und seine
  Gruppe). „Heimnetz bleibt erreichbar“ (Standard: an): eigene Einträge, Kea-Namen und lokale Zonen gehen weiter.
- *Filterregeln:* Es gewinnt die stärkere Regelart, egal aus welcher Liste und an welcher Stelle:

  | Rang | Regelart | Beispiel | Ergebnis |
  |---|---|---|---|
  | 1 | `$dnsrewrite` | `\|\|x.de^$dnsrewrite=10.0.0.9` | umgeschrieben |
  | 2 | `@@…$important` | `@@\|\|x.de^$important` | erlaubt |
  | 3 | `$important` | `\|\|x.de^$important` | gesperrt |
  | 4 | `@@` | `@@\|\|x.de^` | erlaubt |
  | 5 | normale Sperre | `\|\|x.de^`, `x.de`, `0.0.0.0 x.de` | gesperrt |
  | 6 | hosts mit echter IP | `192.168.5.9 x.de` | umgeschrieben |

  `x.de` trifft nur genau diesen Namen, `||x.de^` auch alle Subdomains. Ausgenommene Listen (je Gruppe/Gerät) fallen
  vorher ganz weg; eigene Regeln gelten immer.
- *Gesperrte Dienste:* `@@` aus den Filterregeln geht vor. Sonst: **frei → Ausnahme (Gerät, Gruppe) → Zeit (Gerät,
  Gruppe) → gesperrt** – eine Ausnahme macht immer frei, Zeiten machen zusätzlich frei.
- *Länder:* gesperrt für alle; ausgenommene Gruppen/Geräte bekommen die Adressen trotzdem. Private Adressen haben
  kein Land.

„Sperre aus“ (Übersicht) schaltet die Schritte 3, 4, 5 und 7 ab; Umschreibungen und eigene Einträge gelten weiter.

Beispiel `www.spiegel.de`, gemessen auf der OPNsense: Schritte 2–5 ohne Treffer → Schritt 6 löst ab Root auf
(`.` → `de.` → Spiegels Nameserver, deren Adresse unterwegs über `.net` geholt wird; 7 Anfragen, 368 ms) →
`CNAME spiegel.de`, `A 128.65.223.150` → Schritt 7: Deutschland, nicht gesperrt; CNAME-Ziel `spiegel.de` nicht
gefiltert → Antwort ans Gerät. Danach aus dem Cache: 1,9–2,6 ms (TTL 900 s). Mit mehreren DNS-Prozessen teilen sich
alle einen Cache – nur die erste Anfrage löst echt auf.

## Parallelbetrieb neben Unbound

Zum Ausprobieren läuft Rhiza neben dem bisherigen DNS auf **Port 5300** (nicht 5353, das ist mDNS). Mit
`shadow_upstream = "127.0.0.1:53"` geht jede Anfrage zusätzlich an den bisherigen Weg; Abweichungen landen in
`shadow.jsonl` im Datenordner, Auswertung mit `rhiza shadow-report`. Prüfen vom eigenen Rechner
(`192.0.2.1` = Adresse der Firewall):

```sh
dig @192.0.2.1 -p 5300 example.com                    # Rekursion ab Root
dig @192.0.2.1 -p 5300 drucker.localdomain            # DHCP-Name aus Kea
dig @192.0.2.1 -p 5300 -x 192.0.2.40                  # PTR aus Kea
dig @192.0.2.1 -p 5300 use-application-dns.net        # → NXDOMAIN (Umgehungsschutz)
dig @192.0.2.1 -p 5300 192.168.0.1.nip.io             # → leer + EDE (Rebind-Schutz)
```

### Kriterien für Teil 2 (bevor umgeschaltet wird)

- `selftest` meldet `OK` auf der eigenen Leitung
- CUII-Gegenprobe: Telekom-Resolver leer, Rhiza liefert die echte Adresse
- Schattenbetrieb ≥ 7 Tage, jede `rcode`-Abweichung erklärt
- Cache-Treffer < 1 ms, Erstauflösung p95 < 150 ms
- Speicher stabil < 150 MB bei 50.000 Cache-Einträgen (gemessen: ~1,3 KB pro Eintrag)
- keine Abstürze, `health` durchgehend 0
- ein LANCache (falls vorhanden) antwortet weiter: Heartbeat `204` mit `X-LanCache-Processed-By`

## Befehle

```
python -m rhiza [-c config.toml] serve           Dienst starten
python -m rhiza [-c …] query NAME [TYP]          eine Auflösung mit Ablaufprotokoll (wie dig +trace)
python -m rhiza [-c …] selftest                  Leitungs-Selbsttest gegen die Root-Server
python -m rhiza [-c …] health [-s HOST:PORT]     läuft der Dienst? (Exit 0/1)
python -m rhiza [-c …] queries [--blocked] [--summary]   Abfrageprotokoll ansehen
python -m rhiza shadow-report [DATEI]            Auswertung des Schattenbetriebs
python -m rhiza passwd [--write config.toml]     Passwort-Hash für die Oberfläche/API
```

## Lokale Einträge

```toml
[[local]]
name   = "lancache.steamcontent.com"
type   = "A"
value  = "192.168.13.78"            # oder Liste
except = ["192.168.13.78/32"]       # diese Clients lösen normal auf
# only = ["192.168.5.0/24"]        # gilt nur für diese Clients
# ttl  = 300
```

- `*.name` gilt für alle Subdomains, nicht für `name` selbst.
- Hat ein Name lokale Einträge, aber nicht vom gefragten Typ, gibt es NODATA (wie Unbound).
- Lokale Einträge werden nicht gecacht, deshalb können Clients unterschiedliche Antworten bekommen.
- In der Oberfläche geht das bequemer unter **Umschreibungen** – dort auch je Gruppe und Gerät. Diese gehen vor `[[local]]`.

## Tests

```sh
pip install pytest "dnspython==2.8.0"   # Version der OPNsense
python -m pytest -q        # 170 Tests
```

Unter macOS und FreeBSD gibt es auf lo0 nur 127.0.0.1. Dann bildet `tests/netmap.py` die Lab-Adressen automatisch auf 127.0.0.1 mit eigenem Port ab, sudo-Aliase sind nicht nötig.

Die Tests bauen auf `127.0.0.10–70` eine komplette Hierarchie auf: Root → `de.`/`com.` → zuständige Server, dazu ein „dnsmasq“ mit `localdomain.` und Reverse-Zone. Es laufen echte DNS-Pakete über UDP und TCP, und einige Server sind absichtlich kaputt:
- toter oder langsamer Server
- TC-Bit, kein 0x20, Cache-Poisoning
- REFUSED, SERVFAIL, NXDOMAIN für Zwischenknoten
- NS ohne Glue (auch zweistufig wie bei netcup), CNAME-Schleife
- eine Abfang-Box

## Aufbau

```
rhiza/
  roothints.py   Root-Server-Adressen
  config.py      TOML-Konfiguration
  cache.py       Cache inkl. Negativ, Stale, Prefetch, Persistenz
  infra.py       Antwortzeiten je Server
  transport.py   einzelne Anfrage (UDP/TCP, 0x20, EDNS, RD für Forwarder)
  resolver.py    Rekursion, Minimierung, Bailiwick, CNAME, Forward-Zonen, Rebind-Schutz
  local.py       lokale Zonen, Forward-Zonen, lokale Einträge, Umgehungsschutz
  kea.py         DHCP-Namen aus Kea
  unbound.py     Unbound-Overrides der OPNsense lesen
  rewrites.py    lokale Umschreibungen aus der Oberfläche (je Gerät/Gruppe)
  upstreams.py   Upstream-DNS-Server: Schreibweise wie AdGuard, UDP/TCP/DoT/DoH/DoQ, Strategien
  dot.py         DNS-over-TLS-Server, Client-ID aus dem SNI (Grundlage für DoH/DoQ)
  doh.py         DNS-over-HTTPS-Server (HTTP/2 per h2, HTTP/1.1)
  doq.py         DNS-over-QUIC-Server (aioquic)
  tls.py         Zertifikat prüfen, Apple-Profil bauen und signieren
  webguicert.py  dasselbe Zertifikat für die Weboberfläche der OPNsense, mit Rückweg
  smb.py         eigener SMB-3.1.1-Leser (NTLMv2, AES-GCM/CCM) – nur lesen
  certsync.py    Zertifikat von SMB-Freigabe holen, prüfen, übernehmen
  filter.py      Filter-Engine (AdGuard-Syntax), Index in SQLite
  filterproc.py  Filter-Neuaufbau im eigenen Prozess
  lists.py       Filterlisten per URL laden
  catalog.py     Listen-Katalog (AdGuard HostlistsRegistry)
  services.py    gesperrte Dienste, Zeiten
  groups.py      Client-Gruppen (IP/Netz → Gruppe)
  geoip.py       MMDB-Leser, DB-IP laden
  geoview.py     Auswertung für die Weltkarte, Anycast-Prüfung
  cacheview.py   Cache-Ansicht wie Technitium
  querylog.py    Abfrageprotokoll (SQLite)
  settings.py    Einstellungen aus der Oberfläche (SQLite)
  server.py      Listener für Clients (UDP/TCP, ACL, TC), Ablauf einer Anfrage, Helfer-Prozesse
  web.py         kleiner HTTP/1.1-Server
  api.py         Pi-hole-API v6 + Rhiza-API, liefert die Oberfläche aus
  ui/            Oberfläche (HTML, CSS, JS ohne Framework, Weltkarte)
  selftest.py    Leitungs-Selbsttest
  shadow.py      Schattenvergleich + Auswertung
  health.py      Gesundheitsprüfung
tests/           Mini-Autoritative mit Fehlermodi, Test-Hierarchie, Tests
contrib/vps/     rhiza-absender: meldet vom Server im Internet den echten Absender (Docker/Portainer)
docs/logo/       Logo (SVG): Bildmarke, App-Icon, Favicon, Schriftzug hell/dunkel
```

## Logo

Ein Punkt oben ist die DNS-Wurzel „.“, darunter wachsen Wurzeln wie die Delegationskette Root → TLD → Zone.

| Datei | Verwendung |
|---|---|
| `rhiza-logo-banner.svg` | README, Präsentationen (eigener dunkler Grund) |
| `rhiza-logo-dark-bg.svg` / `rhiza-logo-light-bg.svg` | Schriftzug für dunklen/hellen Grund |
| `rhiza-icon.svg` | App-Icon 512 px |
| `favicon.svg` | Browser-Tab |
| `rhiza-mark.svg`, `rhiza-mark-mono-dark.svg` | Bildmarke allein |

Schriftzug: IBM Plex Sans/Mono als Pfade (SIL Open Font License 1.1).

## Fragen und Fehler

Rhiza ist ein **Hobbyprojekt**, entwickelt in der Freizeit. Hilfe gibt es gern, aber nur, wenn gerade Zeit ist – ohne feste
Antwortzeiten. Fehler und Wünsche bitte unter [Issues](https://github.com/Black-Blade/Rhiza/issues), mit Version und
System (OPNsense, Debian/Ubuntu, Docker). Issues sind öffentlich: Gerätenamen, eigene Adressen und Domains vorher
unkenntlich machen, Passwörter und Token nie mitschicken.

## Lizenz

Copyright (C) 2026 Black-Blade (<https://github.com/Black-Blade/Rhiza>)

Rhiza ist freie Software unter der **GNU Affero General Public License v3.0 oder neuer** (AGPL-3.0-or-later),
siehe [LICENSE](LICENSE). Nutzen, ändern und weitergeben ist erlaubt. Wer Rhiza verändert und anderen – auch nur über
das Netz, z. B. als DNS-Dienst – zur Verfügung stellt, muss den geänderten Quelltext unter derselben Lizenz
offenlegen. Ohne jede Gewährleistung und ohne Haftung, siehe „Bitte zuerst lesen“ oben.

## Daten und Code Dritter

Nichts davon liegt im Repo – Rhiza lädt es zur Laufzeit:

- **Gesperrte Dienste und Listen-Katalog:** AdGuard HostlistsRegistry (`services.json`, `filters.json`, GPL-3.0).
  Die Filter-Syntax ist nach der öffentlichen Beschreibung (adguard-dns.io/kb) nachgebaut, kein AdGuard-Code.
- **GeoIP:** DB-IP IP to City Lite (CC BY 4.0, „IP Geolocation by DB-IP“), eigener kleiner MMDB-Leser.
- **Weltkarte:** Natural Earth 110m (gemeinfrei), `rhiza/ui/world.json`.
- **Python-Pakete:** dnspython (ISC), optional h2 (MIT), aioquic (BSD), httpx (BSD).
