# Rhiza – Anleitung

**Rhiza** (ῥίζα, griechisch „Wurzel“) ist ein DNS-Server für das eigene Netz. Er löst jede Anfrage selbst ab den
Root-Servern auf – ohne den DNS des Providers. Dazu filtert er Werbung und Tracker wie AdGuard Home oder Pi-hole,
sperrt Dienste (YouTube, TikTok …) zu bestimmten Zeiten, kennt Gruppen und Geräte, nimmt verschlüsselte Anfragen an
(DoT, DoH, DoQ) und zeigt auf einer Weltkarte, wohin das Netz spricht.

Diese Anleitung beschreibt Installation, Einrichtung und jeden Menüpunkt. Was sich von Version zu Version geändert
hat, steht im Teil **Neuerungen** am Ende.

Quelltext: <https://github.com/Black-Blade/Rhiza> · Copyright (C) 2026 Black-Blade · Lizenz **AGPL-3.0-or-later**
(freie Software: nutzen, ändern, weitergeben erlaubt; wer eine veränderte Fassung anderen – auch nur über das Netz –
anbietet, muss deren Quelltext offenlegen; ohne Gewährleistung).

# Bitte zuerst lesen {#hinweise}

**Rhiza ist ein privates Projekt.** Ich entwickle es in meiner Freizeit. Dahinter steht keine Firma, und es gibt keinen
Support-Vertrag.

**Nutzung auf eigene Gefahr.** Für Schäden, Ausfälle oder verlorene Daten übernehme ich keine Haftung, soweit das Gesetz es
zulässt. Es gibt keine Gewährleistung. Das steht auch so in der Lizenz (Datei LICENSE, Abschnitte 15 bis 17).

**Bei einem Fehler kann im ganzen Haus das Internet ausfallen.** Alle Geräte fragen Rhiza nach Adressen. Antwortet es nicht,
öffnet sich keine Seite und kaum eine App, auch wenn die Leitung in Ordnung ist.

**Fehler behebe ich, wenn ich Zeit habe.** Das kann dauern, und versprechen kann ich es nicht. Du musst dir also selbst
helfen können, bis ein Fehler behoben ist.

Darum, **bevor** du dein Netz umstellst:

- **Den Weg zurück einmal ausprobieren:** alten DNS-Server wieder eintragen bzw. Unbound wieder aktivieren (1.4 und 1.6).
- **Diese Anleitung als PDF speichern.** Ohne DNS ist sie im Internet nicht erreichbar.
- **Die IP-Adresse der Firewall oder des Routers aufschreiben.** Über den Namen kommst du ohne DNS nicht hin.
- **Den anderen im Haus Bescheid geben**, was sie tun können, wenn du nicht da bist.
- **Nicht dort einsetzen, wo ein Ausfall Schaden anrichtet:** Firma, Praxis, Hausnotruf, Alarmanlage.

# Für Einsteiger – Rhiza in 10 Minuten {#einsteiger}

Dieser Teil ist für alle, die mit DNS, Firewalls und Kommandozeilen nichts am Hut haben. Er erklärt nur das
Nötigste. Alles Weitere steht in den Teilen danach – nachschlagen, wenn man es braucht.

## Was macht Rhiza überhaupt?

Jedes Gerät im Haus – Handy, Fernseher, Laptop, Spielkonsole – fragt ständig nach Adressen: „Wo finde ich
`www.example.de`?“ Diese Frage heißt **DNS-Anfrage**. Normalerweise beantwortet sie der Internet-Anbieter.

Rhiza beantwortet diese Fragen selbst. Weil jede Frage durch Rhiza läuft, kann Rhiza:

- **Werbung und Spionage-Adressen sperren** – die Seite lädt, die Werbung nicht.
- **Ganze Dienste sperren** – z. B. TikTok, Roblox oder Instagram für alle Geräte oder nur für die Kinder.
- **Zeiten festlegen** – z. B. „Kinder-Tablet ab 21 Uhr kein Internet“.
- **zeigen, wer was macht** – jedes Gerät, jede Adresse, gesperrt oder nicht.

Rhiza sieht nur, **welche Adresse** gefragt wurde – nicht, was auf der Seite gelesen oder geschrieben wird.

## Was brauche ich?

| Sie haben … | dann … |
|---|---|
| eine **OPNsense**-Firewall | wird Rhiza dort als Erweiterung (Plugin) installiert – der übliche Weg |
| einen **Linux-Rechner**, der immer läuft (Debian, Ubuntu, Raspberry Pi OS) | läuft Rhiza dort als Dienst |
| einen Rechner mit **Docker** (z. B. Unraid, Synology) | läuft Rhiza dort als Container |
| nur eine Fritzbox oder einen Router vom Anbieter | braucht es zusätzlich einen der Rechner oben – Rhiza läuft nicht auf der Fritzbox |

Dazu: einen zweiten Rechner (Laptop) mit Browser – darüber wird Rhiza bedient.

## Schritt 1: Installieren

Die Installation ist **ein Befehl**. Man tippt ihn in ein Fenster, in dem man Befehle eingibt (am Mac: Programm
„Terminal“, unter Windows: „Eingabeaufforderung“ oder „PowerShell“).

1. Rhiza auf den Laptop holen: `git clone https://github.com/Black-Blade/Rhiza.git` – oder auf GitHub „Code → Download ZIP“ und entpacken.
2. Im Terminal in den Ordner mit dem Archiv wechseln und den Befehl für das eigene System eintippen – er steht in
   **Teil 1** (OPNsense: Weg b, Debian/Ubuntu: 1.2, Docker: 1.3). Das Passwort der Firewall bzw. des Rechners wird
   abgefragt.
3. Am Ende zeigt die Installation ein **Start-Passwort** für die Oberfläche an. Aufschreiben.

Auf der OPNsense steht Rhiza danach im Menü unter **Dienste → Rhiza DNS**. Sonst öffnet man im Browser
`http://<Adresse des Rechners>:8053/` und meldet sich mit dem Start-Passwort an.

Bis hierhin ändert sich im Netz **nichts** – Rhiza läuft nur nebenher. Erst Schritt 4 schaltet um.

## Schritt 2: Die Übersicht verstehen

![Übersicht: Anfragen, Gefiltert, Cache, Verlauf als Linien](bilder/uebersicht.jpg)

- **Links das Menü.** Die nummerierten Punkte 1–7 sind die Stationen, die jede Anfrage durchläuft.
- **Anfragen** – wie viele Fragen gekommen sind. **Gefiltert** – wie viele davon gesperrt wurden.
- **Filter an · 5 min aus · 1 h aus** oben rechts – der Notschalter: Wenn etwas nicht geht, „5 min aus“ drücken
  und prüfen, ob es dann geht. Danach schaltet sich der Filter von selbst wieder ein.
- **? Hilfe** unten rechts öffnet diese Anleitung genau an der Stelle, die zur gerade offenen Seite gehört.
  **Rechtsklick** auf ein Feld, eine Zahl oder einen Menüpunkt springt direkt zur Erklärung genau dazu.

## Schritt 3: Die 5 wichtigsten Handgriffe

### Werbung sperren – Filterliste einschalten

![Filter: Domain prüfen, eigene Regeln, Blocklisten](bilder/filter.jpg)

Menü **4 Filter** → unten „Blocklisten auswählen“ → **AdGuard DNS filter** anhaken → „Anwenden“. Nach wenigen
Sekunden steht oben „… Regeln aktiv“. Mehr Listen = mehr gesperrt, aber auch mehr Fehlsperren. Für den Anfang
reicht eine.

**Ausprobieren:** oben bei „Domain prüfen“ eine Adresse eintippen (z. B. `doubleclick.net`) → „Prüfen“. Rhiza sagt,
ob sie gesperrt wäre und durch welche Liste.

### Einen Dienst sperren (TikTok, Roblox …)

![Gesperrte Dienste: Kacheln mit Schalter je Dienst](bilder/dienste.jpg)

Menü **5 Gesperrte Dienste** → beim Dienst den Schalter umlegen. Er gilt sofort für **alle** Geräte. Wer ausgenommen
sein soll, bekommt das in der Kachel unter „Ausnahmen“ (z. B. die Gruppe „Eltern“).

### Geräte zu einer Gruppe zusammenfassen

![Clients & Gruppen: Gruppe Kinder mit zwei Geräten](bilder/clients.jpg)

Menü **Clients & Gruppen** → „Gruppe anlegen“ → Name (z. B. „Kinder“) → bei „Mitglieder“ je Zeile die IP-Adresse
eines Geräts (oder ein ganzes Netz) eintragen. Einfacher: in der Liste „Clients“ darunter bei jedem Gerät die Gruppe
auswählen. Gruppen braucht man für Zeiten und Ausnahmen.

**Wichtig:** In Rhiza ist **alles Gesperrte für alle gesperrt**. Gruppen dienen dazu, einzelne bewusst
**auszunehmen** – nicht dazu, etwas zusätzlich zu sperren.

### Nachsehen, was gesperrt wurde – Query-Log

![Query-Log: jede Anfrage mit Gerät, Adresse und Status](bilder/abfragen.jpg)

Menü **Query-Log** zeigt jede Anfrage: Zeit, Gerät, Adresse, **Status** (orange = gesperrt, mit Grund darunter).
Ein Klick auf eine Zeile zeigt rechts die Einzelheiten – dort kann man die Adresse mit **Sperren** oder
**Freigeben** gleich für dieses Gerät, seine Gruppe oder alle regeln.

### Etwas geht nicht mehr – freigeben

1. Query-Log öffnen, oben ins Suchfeld den Namen des Geräts oder der Seite tippen.
2. Orange Zeilen ansehen, die zur Zeit des Problems passen.
3. Zeile anklicken → „Freigeben“ → für wen (nur dieses Gerät / Gruppe / alle).
4. Am Gerät die Seite neu laden. Geräte merken sich Antworten eine Weile – notfalls WLAN kurz aus und wieder an.

## Schritt 4: Das Netz auf Rhiza umstellen

Damit die Geräte wirklich Rhiza fragen, muss man ihnen Rhiza als DNS-Server geben. Zwei Wege:

- **OPNsense:** Rhiza übernimmt den Platz des bisherigen DNS (Unbound). Das beschreibt **1.4 Umstieg**. Die
  Geräte merken davon nichts, es muss an ihnen nichts eingestellt werden.
- **Anderer Router:** In den Einstellungen des Routers (Bereich DHCP oder „Heimnetz → Netzwerk“) als **DNS-Server**
  die Adresse des Rechners mit Rhiza eintragen. Danach die Geräte einmal neu verbinden.

**Zurück geht immer:** den alten DNS-Server wieder eintragen bzw. Unbound wieder aktivieren (1.6).

## Wenn gar nichts mehr geht

1. **Notschalter:** Übersicht → „5 min aus“. Geht es dann? → Es war ein Filter. Im Query-Log suchen und freigeben.
2. **Geht es immer noch nicht?** Rhiza läuft vielleicht nicht. OPNsense: Dienste → Rhiza DNS → „Dienst &
   Sicherung“ → Status. Sonst Teil 5 (Hilfe bei Problemen).
3. **Schnell zurück:** alten DNS-Server wieder eintragen (siehe Schritt 4). Das Internet geht sofort wieder.

---

# Überblick {#ueberblick}

## Auf einen Blick

| | |
|---|---|
| Läuft auf | **OPNsense** (als Plugin os-rhiza), **Debian/Ubuntu** (systemd) oder **Docker** (jeder Linux-Rechner, z. B. Unraid) |
| Braucht | Python ab 3.11 (OPNsense: 3.13), Pakete `dnspython`, `h2`, `aioquic`, `httpx` – nichts anderes |
| Speicher | ca. 80 MB je DNS-Prozess mit 2,3 Mio. Filterregeln (gemessen auf einer OPNsense mit 4-Kern-Mini-PC) |
| Oberfläche | OPNsense: **Dienste → Rhiza DNS** · sonst `http://<Rechner>:8053/` |
| Sprache | Deutsch oder Englisch (umschaltbar) |
| Version | steht oben in der Übersicht und unter **Update**; auf der Kommandozeile `rhiza --version` |

**Versionsnummern:** `0.1.<Zahl>` – die Zahl wächst mit jedem Entwicklungsschritt. Es gibt zwei Kanäle: **beta**
(neuester Stand) und **stabil** (ein beta-Stand, der eine Weile ohne Probleme lief).

## Wie eine Anfrage durch Rhiza läuft

Das Hauptmenü steht in genau der Reihenfolge, in der eine Anfrage geprüft wird. Grundsatz: **erst nach dem Namen
prüfen, dann die Antwort holen, dann nach der IP prüfen.**

```
Anfrage kommt rein: „www.example.de?“
 │
 ├─ Empfang       1 Empfang            DNS, DoT, DoH, DoQ; Client-ID = wer fragt
 │
 ├─ nach NAME     2 Umschreibungen     eigene Antwort für alle, Gruppe, Gerät
 │                3 Zeitfilter         Sperrzeit für Gruppe / Gerät?
 │                  eigene Einträge    Overrides, [[local]], DHCP-Namen
 │                4 Filter             Filterlisten und eigene Regeln
 │                5 Gesperrte Dienste  YouTube, TikTok … mit Ausnahmen, Zeiten
 │                                     → gesperrt? sofort 0.0.0.0
 │
 ├─ Antwort holen 6 Auflösung          Cache, sonst ab Root oder Upstream
 │
 └─ nach IP       7 Weltkarte          Adresse in gesperrtem Land?
                    Rebind-Schutz      private Adresse für fremden Namen → weg
                    CNAME-Ziele        Ziel-Name wird noch einmal gefiltert
```

Ein gesperrter Name wird gar nicht erst aufgelöst – die Nameserver eines Trackers sehen nie eine Anfrage. Der Cache
ist für alle Geräte gleich; alles, was vom Gerät abhängt (Gruppen, Ausnahmen, Zeiten), wird außerhalb des Caches
angewendet.

---

# Teil 1 – Installation

Den Code gibt es auf GitHub: <https://github.com/Black-Blade/Rhiza> – `git clone https://github.com/Black-Blade/Rhiza.git` oder „Code → Download ZIP“.

Für alle drei Wege gibt es **ein** Skript, `install.sh`. Es erkennt selbst, wo es läuft. Ein zweiter Lauf ist ein
**Update**: Code und Pakete werden erneuert, Konfiguration und Daten bleiben.

```sh
sh install.sh             # auf dem Zielrechner, im entpackten Ordner, als root
sh rollout.sh root@host   # oder vom eigenen Rechner aus per SSH
```

| Option | Wirkung |
|---|---|
| `opnsense` · `debian` · `docker` | Art erzwingen statt erkennen (`ubuntu` = `debian`) |
| `--port N` | DNS-Port für eine **neue** Konfiguration (Vorgabe 53; OPNsense 5300) |
| `--no-start` | nur installieren, nicht starten |
| `--listen-lan` | nur OPNsense: Empfangsadressen neu ermitteln (alle internen Schnittstellen, nie WAN) |

Beispiele: `sh install.sh docker --port 5300` · `SSH="ssh -p 2222" sh rollout.sh root@192.0.2.1`

In allen Beispielen steht `192.0.2.1` für die Adresse deines Rechners bzw. deiner OPNsense – durch deine ersetzen.

## 1.1 OPNsense (Plugin os-rhiza)

Rhiza wird ein Plugin mit eigenem Menü (**Dienste → Rhiza DNS**), die Anmeldung ist die der OPNsense. Die
Installation ändert an deinem bisherigen DNS nichts: Rhiza startet auf **Port 5300 neben Unbound**. Umgestellt wird
erst, wenn du es willst (Abschnitt 1.4).

**Voraussetzungen**

- OPNsense **26.x** (Python 3.13), Zugang als `root` per SSH oder Konsole
- die OPNsense kommt ins Internet (Pakete aus dem OPNsense-Repo, Bauwerkzeug von GitHub)
- 100–200 MB RAM frei (mit großen Filterlisten)

Installiert wird nur aus dem OPNsense-Repo (`py313-dnspython`, `py313-h2`, `py313-aioquic`, `py313-httpx`, `git`),
nichts per `pip`.

**SSH einschalten** (falls noch aus): System → Einstellungen → Verwaltung → Secure Shell: „Secure Shell Server
aktivieren“ und „Root-Anmeldung erlauben“, dazu „Passwort-Anmeldung erlauben“ oder einen SSH-Schlüssel bei root
hinterlegen (System → Zugang → Benutzer → root → „Autorisierte Schlüssel“). Speichern. Der Port steht dort
(Standard 22).

### Weg a: per SSH ausrollen (vom Rechner mit dem Code)

```sh
sh rollout.sh root@192.0.2.1
SSH="ssh -p 2222" sh rollout.sh root@192.0.2.1      # SSH auf einem anderen Port
```

### Weg b: mit dem Archiv rhiza.tar.gz

1. **Kopieren** – am eigenen Rechner (macOS/Linux: Terminal, Windows 10/11: PowerShell), im Ordner mit dem Archiv:

   ```sh
   scp rhiza.tar.gz root@192.0.2.1:/tmp/
   ```

   Anderer SSH-Port: `scp -P 2222 …` (großes **P**). Beim ersten Mal den Schlüssel der OPNsense mit `yes`
   bestätigen. Ohne Kommandozeile geht es mit WinSCP (Protokoll SCP, Benutzer root, Datei nach `/tmp/`).

2. **Anmelden:** `ssh root@192.0.2.1` (anderer Port: `ssh -p 2222 …`). Im OPNsense-Menü **8** („Shell“) wählen.

3. **Entpacken und installieren** – auf der OPNsense:

   ```sh
   mkdir -p /tmp/rhiza
   tar -xzf /tmp/rhiza.tar.gz -C /tmp/rhiza
   sh /tmp/rhiza/install.sh
   ```

   Alles in einem Zug vom eigenen Rechner aus:

   ```sh
   scp rhiza.tar.gz root@192.0.2.1:/tmp/ && ssh root@192.0.2.1 'sh -c "mkdir -p /tmp/rhiza && tar -xzf /tmp/rhiza.tar.gz -C /tmp/rhiza && sh /tmp/rhiza/install.sh"'
   ```

### Was install.sh auf der OPNsense macht

1. installiert die Pakete per `pkg`,
2. holt das OPNsense-Bauwerkzeug nach `/usr/plugins` (nur die nötigen Ordner),
3. baut das Plugin `os-rhiza` und installiert es,
4. trägt als Empfangsadressen `127.0.0.1` und alle internen Adressen ein (nie WAN), Port 5300,
5. schaltet den Dienst ein und wartet, bis Rhiza antwortet,
6. richtet unter **Dienste → Monit** eine Prüfung ein (bei Hängern Neustart).

Dauer 1–3 Minuten, am Ende steht `Fertig.`. Bei einem Fehler zeigt es die letzten Log-Zeilen
(`/tmp/rhiza-build.log` bzw. `/var/log/rhiza.log`). Danach darf das Archiv weg:
`rm -rf /tmp/rhiza /tmp/rhiza.tar.gz`.

### Prüfen

OPNsense-Oberfläche neu laden → **Dienste → Rhiza DNS**. Auf der Shell:

```sh
drill -p 5300 heise.de @127.0.0.1           # Antwort mit A-Eintrag = Rhiza löst auf
drill -p 5300 doubleclick.net @127.0.0.1    # mit Filterliste: 0.0.0.0
env PYTHONPATH=/usr/local/rhiza python3 -m rhiza -c /usr/local/etc/rhiza.toml selftest
```

Bei `drill` die Optionen **vor** den Namen schreiben – `drill heise.de @127.0.0.1 -p 5300` fragt still Port 53.

| Was | Wo |
|---|---|
| Code | `/usr/local/rhiza` |
| Konfiguration | `/usr/local/etc/rhiza.toml` (beim ersten Start übernimmt Rhiza die Werte in die config.xml) |
| Einstellungen der Oberfläche | config.xml, Knoten `OPNsense/rhiza/settings` – also in der normalen OPNsense-Sicherung |
| Daten (Cache, Protokoll, Listen) | `/var/db/rhiza` |
| Log | `/var/log/rhiza.log`, Updates: `/var/log/rhiza-update.log` |
| Dienst | `configctl rhiza start · stop · restart` bzw. Dienste → Rhiza DNS → Dienst & Sicherung |

### Wer Rhiza in der OPNsense bedienen darf {#rechte}

Neben `root` und Administratoren dürfen das Benutzer mit dem Recht **„Services: Rhiza DNS“** (System → Zugang → Benutzer bzw. Gruppen).

**Dieses Recht ist so viel wert wie root.** Wer es hat, kann unter „Update“ ein eigenes Archiv hochladen, und dessen Programm läuft
dann als root auf der Firewall. Gib es also nur Leuten, denen du die ganze Firewall anvertraust. Es gibt kein kleineres Recht, mit dem
man nur zusehen oder nur Filter ändern darf.

### Eigene Oberfläche auf Port 8053 (optional)

Für Handy/Tablet ohne OPNsense-Anmeldung oder für Hausautomation:

1. Passwort setzen: `env PYTHONPATH=/usr/local/rhiza python3 -m rhiza passwd --write /usr/local/etc/rhiza.toml`
2. Dienste → Rhiza DNS → **Einstellungen → Zugriff → „Oberfläche lauscht auf“**: z. B. `192.0.2.1:8053` – gilt sofort.
3. Im Browser `http://192.0.2.1:8053/` öffnen und anmelden.

Ohne Passwort wäre die Oberfläche für jeden aus den erlaubten Netzen offen – darum immer zuerst Schritt 1.
Ohne Passwort antwortet sie außerdem nur über die IP-Adresse oder einen Namen aus dem Heimnetz, und Updates lassen sich nicht hochladen.

## 1.2 Debian / Ubuntu (nativ, systemd)

Ab Debian 12 bzw. Ubuntu 24.04 (Python ab 3.11). Code entpacken und als root:

```sh
sudo sh install.sh
```

Das Skript

1. installiert `python3`, `python3-venv` per apt,
2. legt den Benutzer `rhiza` an (der Dienst läuft **nicht** als root),
3. baut eine Python-Umgebung `/opt/rhiza/venv` mit denselben Paketversionen wie auf der OPNsense,
4. kopiert den Code nach `/opt/rhiza/app`,
5. legt die Konfiguration `/etc/rhiza/rhiza.toml` an (nur wenn es keine gibt) und ein **zufälliges Start-Passwort**,
6. richtet den systemd-Dienst `rhiza` ein (Port 53 ohne root über `CAP_NET_BIND_SERVICE`, abgeschottet mit
   `ProtectSystem=strict`) und startet ihn.

**Port 53:** Belegt ihn der DNS-Stub von systemd-resolved, schaltet das Skript den Stub ab (die Maschine selbst fragt
weiter wie bisher) und zeigt, wie man das rückgängig macht. Belegt ihn ein anderer DNS-Dienst, lauscht Rhiza auf
**5300** daneben.

**Start-Passwort:** steht am Ende der Ausgabe und in `/etc/rhiza/initial-password`. In der Oberfläche unter
**Einstellungen → Passwort der Oberfläche** ersetzen.

| Was | Wo |
|---|---|
| Oberfläche | `http://192.0.2.1:8053/` |
| Konfiguration | `/etc/rhiza/rhiza.toml` (root:rhiza, 640) |
| Einstellungen der Oberfläche, Daten | `/var/lib/rhiza` (`settings.xml`, Cache, Protokoll, Listen) |
| Log | `journalctl -u rhiza -f` |
| Dienst | `systemctl start · stop · restart · status rhiza` |
| Befehle | `rhiza query heise.de`, `rhiza selftest`, `rhiza queries --summary`, `rhiza --help` |

## 1.3 Docker

Auf jedem Linux-Rechner mit Docker (z. B. Unraid). Im entpackten Rhiza-Ordner:

```sh
sh install.sh docker
```

oder mit Compose:

```sh
docker compose up -d --build
```

- Der Container läuft im **Host-Netz** – nur so sieht Rhiza die echten Adressen der Geräte (Gruppen, Query-Log) und
  lauscht direkt auf Port 53. Ohne Host-Netz in `compose.yaml` stattdessen die Ports 53/udp, 53/tcp und 8053/tcp
  freigeben (dann sehen alle Anfragen aus, als kämen sie von Docker).
- Daten und Konfiguration liegen im Volume **`rhiza-data`** (`/data` im Container).
- Anderer DNS-Port beim allerersten Start: `RHIZA_DNS_PORT=5300` (Umgebungsvariable) bzw. `--port 5300`.
- Im Container läuft Rhiza als eigener Benutzer (UID 10053), nicht als root.

**Start-Passwort:** `docker logs rhiza | grep Start-Passwort` (steht auch in `/data/initial-password`).

| Was | Befehl |
|---|---|
| Log | `docker logs -f rhiza` |
| Befehle | `docker exec rhiza python -m rhiza -c /data/rhiza.toml query heise.de` |
| Update | neuen Code entpacken, `sh install.sh docker` (Volume bleibt) |
| Zustand | `docker ps` zeigt „healthy“ (Prüfung alle 30 s) |

Ports im Container: 53 (DNS), 8053 (Oberfläche), 853/tcp (DoT), 853/udp (DoQ), 8443 (DoH).

## 1.4 Umstieg: Rhiza übernimmt Port 53

Erst, wenn alles passt. Vorher von einem PC aus testen: `dig -p 5300 heise.de @192.0.2.1`.

**OPNsense**

1. Dienste → Unbound DNS → Allgemein: „Aktivieren“ aus, Anwenden.
2. Port umstellen – in der Oberfläche **Empfang → DNS (einfach)** UDP/TCP auf 53, „Konfiguration speichern“ (gilt
   sofort), oder auf der Shell:

   ```sh
   sed -i '' '/^listen = /s/:5300"/:53"/g' /usr/local/etc/rhiza.toml
   configctl rhiza restart
   ```

3. Aus jedem Netz prüfen: `drill heise.de @192.0.2.1`, ein gesperrter Name, lokale Namen.

Ein Neustart dauert etwa 3 Sekunden (Filter werden übernommen, nicht neu gebaut). Nach einem Neustart der Firewall
übernimmt Rhiza Port 53, solange Unbound aus ist.

**Zurück:** Port wieder auf 5300 (Oberfläche oder `sed … s/:53"/:5300"/g` + Neustart), dann Unbound aktivieren.

**Alle Geräte erwischen:** Geräte mit fest eingetragenem DNS (z. B. 8.8.8.8) umgehen Rhiza. Abhilfe in der OPNsense:
eine NAT-Portweiterleitung auf den internen Schnittstellen „Ziel **nicht** diese Firewall, Port 53 → 127.0.0.1:53“.
Bei der Regel aufpassen, dass „Umkehren“ beim Ziel gesetzt bleibt – sonst wird niemand umgeleitet.

## 1.5 Updates

**In der Oberfläche:** Menüpunkt **Update**. Repo-Adresse (GitLab, https), Branch und einen Token nur zum Lesen
(`read_repository`, Rolle Reporter) eintragen, Kanal wählen (stabil oder beta). Rhiza prüft beim Start und täglich,
ob es einen neueren Stand gibt – dann erscheint ein Punkt am Menü „Update“, ein Hinweis in der Übersicht und (wenn
eingerichtet) eine Gotify-Meldung. „Einspielen“ lädt das Archiv, prüft die Prüfsumme und startet `install.sh` als
eigenen Prozess; danach meldet Rhiza „Update eingespielt“. Die letzten 3 Archive bleiben liegen und lassen sich
wieder einspielen (zurück auf eine ältere Version). Ohne Repo-Zugang: **„Archiv hochladen“** (bis 6 MB).

**Update von GitHub** (OPNsense, ab 0.1.443):

1. <https://github.com/Black-Blade/Rhiza/releases> öffnen, bei der neuesten Version unter „Assets“ auf **Source code (zip)** klicken.
   Nicht auspacken. Hat Safari das schon getan: den Ordner mit Rechtsklick → „komprimieren“ wieder zu einem ZIP machen, das geht auch.
2. In Rhiza **Update** → „Archiv hochladen“ → Datei wählen → **Hochladen und einspielen**.
3. Rhiza startet neu, DNS ist dabei ein paar Sekunden weg. Danach steht oben auf der Seite die neue Version.

Ältere Versionen nehmen die Downloads von GitHub noch nicht an. Dort einmal wie bei der Installation vorgehen (1.1), danach klappt es
in der Oberfläche. Neue Versionen von GitHub meldet Rhiza nicht von selbst, „Jetzt prüfen“ kennt nur eine eingetragene GitLab-Quelle.

Quelle ändern und Hochladen verlangen das Passwort der Oberfläche. In der OPNsense genügt deren Anmeldung mit dem Recht
„Services: Rhiza DNS“, das damit so viel wert ist wie root (siehe 1.1, „Wer Rhiza in der OPNsense bedienen darf“).
Einspielen per Knopf geht nur auf der OPNsense; Debian/Ubuntu und Docker zeigen nur an, dass es etwas Neues gibt –
dort wie bei der Installation `sh install.sh` bzw. `sh rollout.sh root@host` erneut ausführen.

## 1.6 Abschalten und Entfernen

- **OPNsense:** Dienste → Rhiza DNS → Dienst & Sicherung: „Aktiviert“ aus, Speichern. Vorher Unbound wieder auf
  Port 53 bringen, falls Rhiza ihn übernommen hat. Ganz entfernen: System → Firmware → Plugins → os-rhiza löschen.
- **Debian/Ubuntu:** `systemctl disable --now rhiza`, dann `/opt/rhiza`, `/etc/rhiza`, `/var/lib/rhiza`,
  `/etc/systemd/system/rhiza.service` und `/usr/local/bin/rhiza` löschen. Den Stub von systemd-resolved wieder an:
  `rm /etc/systemd/resolved.conf.d/rhiza.conf && systemctl restart systemd-resolved`.
- **Docker:** `docker rm -f rhiza`, Daten löschen mit `docker volume rm rhiza-data`.

---

# Teil 2 – Erste Schritte

1. **Anmelden.** OPNsense: Dienste → Rhiza DNS. Sonst `http://<Rechner>:8053/` mit dem Start-Passwort, danach
   **Einstellungen → Passwort der Oberfläche** ändern.
2. **Sprache:** Einstellungen → „Sprache · Language“ oder der Knopf im Menü.
3. **Erlaubte Netze prüfen:** Einstellungen → Zugriff → „Erlaubte Netze“. Nur Geräte aus diesen Netzen bekommen
   Antworten (Vorgabe: alle privaten Netze).
4. **Filterlisten:** Filter → „Blocklisten auswählen“ → z. B. „AdGuard DNS filter“ anhaken → Anwenden. Der Aufbau
   läuft im Hintergrund, DNS antwortet weiter.
5. **Dienste:** Gesperrte Dienste → gewünschte Dienste sperren.
6. **Gruppen:** Clients & Gruppen → Gruppe anlegen (z. B. „Kinder“) mit Geräten oder Netzen.
7. **Testen:** Filter → „Domain prüfen“ oder Auflösung → „Über Rhiza abfragen“. Im **Query-Log** sieht man jede
   Anfrage mit Grund.
8. **Geräte umstellen:** Den Geräten Rhiza als DNS-Server geben (per DHCP) – oder Port 53 übernehmen (1.4).

---

# Teil 3 – Die Oberfläche

Auf jeder Seite unten rechts: **? Hilfe** – öffnet diese Anleitung als PDF beim Abschnitt der offenen Seite. Jedes
Feld mit Vorgabe und Wertebereich steht in **Teil 7 – Alle Einstellungen im Detail**.

**Rechtsklick überall** – auf Felder, Knöpfe, Schalter, Texte, Zahlen, Tabellen, Links, Dialoge und das Menü links –
zeigt „? Hilfe zu „…““ und öffnet die Anleitung genau bei diesem Element in Teil 7 (sonst bei seiner Karte oder der
Seite). Umschalt + Rechtsklick und Rechtsklick auf markierten Text geben das normale Menü des Browsers (Kopieren,
Einfügen, Link in neuem Tab).

## Übersicht {#seite-uebersicht}

Kennzahlen der letzten 24 Stunden: Anfragen, gefiltert, Cache-Anteil, Clients, „Wirklich nach draußen“ (Fragen an
Nameserver und Upstreams). Dazu der **Verlauf als Liniendiagramm** (Minuten bis Jahr oder ein eigener
Zeitraum; ziehen verschiebt, das Mausrad zoomt, ein Klick auf eine Kachel blendet ihre Linie ein oder aus), **Meist gefiltert**, **Meist aufgerufen** (mit „rein : raus“ –
wie oft gefragt und wie oft wirklich nach draußen, sortierbar), **Aktivste Clients**, Gründe der Sperren und die Karte
**„Auffällig · 7 Tage“**. Ein Klick auf eine Domain oder ein Gerät öffnet das Query-Log genau dafür.

**Sperre aus:** Filter, Dienste, Zeitfilter und Länder-Sperre für 5 Minuten, 1 Stunde oder bis auf Weiteres aus –
Umschreibungen und eigene Einträge gelten weiter. Der Schalter überlebt Neustarts und kippt nach Ablauf zurück.

Oben steht die **Version**; ein Klick führt zu „Update“.

## Query-Log {#seite-query-log}

Jede Anfrage live (alle 5 Sekunden): Zeit, Gerät, Name, Typ, **Status**, Cache-Restzeit, Dauer. Suche nach Domain,
IP, Gerätename oder Client-ID; Filter nach Status (gefiltert, Cache, ab Root, weitergeleitet …).

- Unter einer Sperre steht, **wer** gesperrt hat: Filterliste mit Namen, Dienst, eigene Regel, Land oder Zeitfilter.
- **aus 203.0.113.7** unter dem Client ist der echte Absender hinter einem Server, der DNS weiterleitet (Empfang → „Echter
  Absender“). Der Ort kommt aus der GeoIP-Datei, im Mobilfunk ist das meist nur der Standort des Anbieters. Port und
  Uhrzeit stehen in den Details.
- **Cache noch** zeigt, wie lange die Antwort jetzt noch aus dem Cache kommt, darunter die volle Haltezeit (TTL).
- **Details** zeigen Regel, Antwort und die Knöpfe **Sperren / Freigeben** für diese Domain – für das Gerät, seine
  Gruppe oder alle.
- Der **Status ist anklickbar** und führt in den zuständigen Menüpunkt (Gefiltert → Filter mit „Domain prüfen“,
  Dienst → Gesperrte Dienste, Sperrzeit → Zeitfilter, Land → Weltkarte, Lokal → Umschreibungen, Cache → Cache,
  ab Root → Auflösung).

| Status | Bedeutung |
|---|---|
| Ab Root | selbst aufgelöst, ab den Root-Servern |
| Weitergeleitet | von einem Upstream-Server, einer Domain-Regel oder Forward-Zone |
| Cache | aus dem Zwischenspeicher |
| Lokal | eigene Einträge, Overrides, DHCP-Namen, lokale Zonen |
| Umgeschrieben | Umschreibung aus Schritt 2 oder `$dnsrewrite` |
| Gefiltert | Filterliste oder eigene Regel |
| Dienst | gesperrter Dienst |
| Sperrzeit | Zeitfilter |
| Land | Länder-Sperre |
| Veraltet | Serve-Stale: Server nicht erreichbar, letzte bekannte Antwort |
| SERVFAIL | Auflösung gescheitert |

## Auffällig {#seite-auffaellig}

Rhiza meldet von selbst, was ungewöhnlich ist (in der Übersicht, im Log und über Gotify):

| Art | Wann |
|---|---|
| Neues Gerät per DHCP | eine unbekannte MAC holt sich eine Adresse (Kea, alle 30 s geprüft – auch Geräte ohne DNS) |
| Netzwechsel | ein bekanntes Gerät taucht in einem anderen Netz auf |
| Neues Gerät (DNS) | eine unbekannte Adresse fragt |
| Dauerfeuer | ein Gerät fragt denselben Namen sehr oft (Vorgabe ≥ 300×/h, „fragt x alle 12 s“) |
| SERVFAIL | ein Name scheitert oft |
| Neues Land | Antworten zeigen in ein Land, das vorher nie vorkam |
| Überwachte Netze | „Wieder da“ und „Gegangen“ (mit Dauer und Anfragen) für Netze wie das Gäste-WLAN |

Einstellbar: je Art an/aus, Takt, Schwellen, Wiederholung frühestens nach n Tagen, überwachte Netze mit eigenen
Schwellen und Gotify-Priorität. Einzelne Funde lassen sich ausblenden, bekannte Geräte „vergessen“.

## 1 Empfang {#seite-empfang}

Wie Anfragen ankommen.

- **DNS (einfach):** Port getrennt für UDP und TCP, Adressen, auf denen Rhiza lauscht (auch Netze wie
  `192.168.0.0/16` = alle eigenen Adressen darin). Gilt sofort ohne Neustart; ein belegter Port wird abgelehnt.
- **Antworten mit Adressen:** IPv4 (A) und IPv6 (AAAA) einzeln an/aus. Aus = leere Antwort (wie „IPv6 abschalten“
  bei AdGuard), diese Anfragen werden nicht protokolliert.
- **DoT** (853/TCP), **DoH** (8443, HTTP/2 und HTTP/1.1) und **DoQ** (853/UDP): je an/aus, Port, Adressen und
  „Zugriff von“ (nur diese Absender).
- **Zertifikat:** Servername, Zertifikat und Schlüssel als Pfad (z. B. vom ACME-Plugin) oder eingefügt; Rhiza zeigt
  Kette, Gültigkeit, Namen und ob der Schlüssel passt, und prüft jede Minute auf Erneuerung.
- **Zertifikat von einer Freigabe holen (SMB):** z. B. von einem NAS oder Server, auf dem das Zertifikat entsteht.
  Rhiza spricht nur SMB 3.1.1 und immer verschlüsselt, holt in einem einstellbaren Takt und übernimmt Änderungen
  ohne Neustart.
- **OPNsense-Oberfläche** (nur mit dem Plugin, Vorgabe aus): Rhiza stellt dasselbe Zertifikat auch für die Weboberfläche der
  OPNsense ein und hält es bei jeder Erneuerung aktuell. Über den angezeigten Namen warnt der Browser dann nicht mehr. Antwortet
  die Oberfläche nach der Umstellung nicht, kommt das alte Zertifikat von selbst zurück.
- **Client-IDs** (wie AdGuard): `handy.dns.example.de` (DoT/DoQ) bzw. `https://dns.example.de/dns-query/handy`
  (DoH). Je ID: Gruppe und **Einstieg** – „nach 2“ (öffentliche Antworten, ohne Umschreibungen und Overrides),
  „vor 2“ (wie zu Hause) oder „zu Hause wie Port 53, sonst nach 2“. Knöpfe „Zufall“ (Name + 16 Zeichen, schwer zu
  erraten) und „Kopieren“. „Nur diese Client-IDs zulassen“ lehnt Fremde von außen ab.
- **Geräte im Heimnetz ohne Schritt 2:** IPs, die keine Umschreibungen und Overrides bekommen (z. B. ein LANCache, der
  die echten Adressen braucht).
- **Echter Absender:** Leitet ein Server mit fester Adresse DNS von unterwegs durch einen Tunnel an Rhiza weiter, sieht Rhiza
  nur die Adresse dieses Servers. Ein kleiner Docker-Dienst auf dem Server meldet die echte Adresse mit Port, sie steht
  dann im Query-Log. Warum man das braucht und wie man den Dienst installiert, steht im Anhang „Echter Absender“
  (`docs/echter-absender.md`). Ist der Schalter aus, gibt es die Adresse für Meldungen nicht. Der Dienst sitzt nicht in der Leitung und ändert keine Firewall-Regel. Gruppen, Sperren und
  erlaubte Netze richten sich weiter nach der Adresse, die Rhiza selbst sieht.
- **Apple-Profil** je Client-ID: siehe Anhang.

## 2 Umschreibungen {#seite-umschreibungen}

Eigene Antworten je Name, vor allen Filtern:

- **Name:** genau (`nas.example.de`) oder Platzhalter (`*.example.de` – nicht für `example.de` selbst).
- **Antwort:** IP-Adressen, ein anderer Name (CNAME) oder **„normal auflösen“** (echte Antwort, auch an Overrides
  vorbei).
- **Für wen:** alle Geräte oder Standard/Gruppen/einzelne Geräte.
- **Vorrang:** genauer Name vor Platzhalter; je Name Gerät vor Gruppe vor „alle“.
- **Testen:** zeigt, was ein bestimmtes Gerät für einen Namen bekäme.

Darunter (nur lesend): Overrides der OPNsense und Einträge aus der Konfiguration.

## 3 Zeitfilter {#seite-zeitfilter}

Sperrzeiten für Standard, Gruppen oder Geräte, z. B. „Kinder Mo–Fr 21:00–06:00“. In der Zeit bekommt das Gerät
für alles 0.0.0.0. **„Heimnetz bleibt erreichbar“** (Vorgabe an): eigene Einträge, DHCP-Namen und lokale Zonen gehen
weiter (Drucker, NAS). Die Seite zeigt, wer gerade gesperrt ist.

Zeiten werden mit Auswahllisten eingestellt; „bis“ muss nach „von“ liegen, über Mitternacht = zwei Zeilen,
„23:59“ = Tagesende. Überschneidungen werden beim Einstellen rot markiert.

## 4 Filter {#seite-filter}

- **Blocklisten:** Tabelle mit Name, Adresse, Regeln, letztes Update. „Blocklisten auswählen“ öffnet AdGuards Katalog
  (Allgemein, Weitere, Regional, Sicherheit), eigene Listen per URL (nur http/https). Rhiza lädt täglich nach (nur bei
  Änderung), hält bei Ausfall die letzte Kopie und verwirft Fehlerseiten.
- **Ausnahmen je Liste:** Gruppen oder Geräte, für die eine Liste nicht gilt.
- **Eigene Regeln:** Textfeld in AdGuard-Schreibweise, beim Speichern geprüft.
- **Eigene Regeln je Gruppe und Gerät:** gehen den Listen vor; `@@` dort gibt auch Dienste und Länder frei.
- **Domain prüfen:** zeigt für Domain + Gerät, welche Umschreibung, Regel oder welcher Dienst greift.

**Schreibweise der Regeln (Auszug):**

| Regel | Wirkung |
|---|---|
| `example.com` | sperrt genau diesen Namen |
| `\|\|example.com^` | sperrt den Namen und alle darunter |
| `@@\|\|example.com^` | gibt frei |
| `\|\|example.com^$important` | sperrt, auch gegen `@@` |
| `0.0.0.0 example.com` | hosts-Zeile: sperrt |
| `192.0.2.5 nas.example` | hosts-Zeile mit echter IP: schreibt um |
| `\|\|example.com^$dnsrewrite=192.0.2.9` | antwortet mit dieser Adresse |
| `\|\|example.com^$client=192.0.2.0/24` | gilt nur für diese Geräte |
| `\|\|example.com^$dnstype=AAAA` | gilt nur für diesen Anfragetyp |
| `/^ads[0-9]+\./` | regulärer Ausdruck |
| `! Kommentar` oder `# Kommentar` | wird übersprungen |

Vorrang: `$dnsrewrite` > `@@…$important` > `$important` > `@@` > Sperre > hosts-Umschreibung. Ein unbekannter
Zusatz macht die ganze Regel ungültig (sie wird übersprungen, nicht halb angewendet). Auch CNAME-Ziele werden
geprüft – Tracker, die sich hinter einem eigenen Namen tarnen, fallen trotzdem auf.

**Antwort bei Sperre** (Einstellungen, Vorgabe): 0.0.0.0 bzw. `::`, TTL 10 s, auf Wunsch mit Sperrgrund (EDE) – den
Sperrgrund bekommen nur gesperrte Antworten, nie gültige.

## 5 Gesperrte Dienste {#seite-dienste}

Rund 140 Dienste in 12 Kategorien (YouTube, TikTok, Steam, WhatsApp …) aus AdGuards Dienste-Liste, die täglich
aktualisiert wird. **Neue Dienste in der Liste sind sofort gesperrt** (Markierung „neu“ für 30 Tage) – freigeben ist
eine bewusste Entscheidung.

- Schalter je Dienst, „alle sperren/entsperren“ je Kategorie.
- **Ausnahmen:** Gruppen oder Geräte, für die ein gesperrter Dienst frei ist.
- **Zeiten** (aufklappbar in der Kachel): wer wann frei ist, z. B. „Kinder täglich 16:00–18:00“.
- Reihenfolge: **frei → Ausnahme → Zeit → gesperrt** – eine Ausnahme macht immer frei, Zeiten machen zusätzlich frei.
- **Eigene Dienste** (Kategorie „Hersteller“): Name + Domains, z. B. Telemetrie eines Fernsehers. Neu angelegte
  eigene Dienste sind frei, bis man sie sperrt.

## 6 Auflösung {#seite-aufloesung}

**Art der Auflösung:**

- **Ab Root** (Vorgabe): Rhiza fragt selbst – Root-Server, dann die Server der Endung (`de.`), dann die der Domain.
  Kein Provider sieht die Anfragen gesammelt, keine Provider-Sperren (CUII).
- **Weiterleiten** an Upstream-Server, Schreibweise wie AdGuard:

| Schreibweise | Protokoll |
|---|---|
| `9.9.9.9` oder `9.9.9.9:53` | UDP |
| `tcp://9.9.9.9` | TCP |
| `tls://dns.quad9.net` | DNS-over-TLS (853) |
| `https://dns.quad9.net/dns-query` | DNS-over-HTTPS (Verbindung bleibt offen) |
| `h3://dns.google/dns-query` | DNS-over-HTTPS/3 |
| `quic://dns.adguard-dns.com` | DNS-over-QUIC |
| `[/fritz.box/]192.168.178.1` | nur für diese Domain (gilt auch bei „ab Root“) |
| `[/example.de/]#` | diese Domain über den Standard-Weg |

Dazu: Verteilung (Lastverteilung nach Laufzeit oder parallel), Fallback-Server, Timeout, Bootstrap-Server (sonst
löst Rhiza die Servernamen selbst ab Root auf). **„Upstreams testen“** misst jeden Server. Beim Umschalten wird der
Cache geleert, soweit sich der Weg geändert hat.

**Über Rhiza abfragen:** schickt einen Namen durch alle Schritte wie ein Gerät und zeigt, welcher Schritt geantwortet
hat. **Leitung:** Ergebnis des Selbsttests (kommen die Antworten wirklich von den Root-Servern?).

**Root-Server** (nur bei „Ab Root“): darunter steht, wie schnell die 13 Root-Server gerade antworten. Ganz oben der
Schalter **„Root-Liste lokal halten“** (Vorgabe aus): Rhiza holt die Liste aller Endungen, etwa einmal am Tag, und schlägt selbst
nach, welcher Server für `.de` oder `.com` zuständig ist.

- Läuft weiter, auch wenn kein Root-Server erreichbar ist – bis zu 7 Tage mit der letzten Kopie.
- Tippfehler wie `drucker.fritzbox` verlassen das Haus nicht, die Antwort „gibt es nicht“ kommt sofort.
- Jede Kopie wird geprüft: Signatur gegen die Schlüssel der IANA, dazu die Prüfsumme über die ganze Liste. Stimmt ein
  Zeichen nicht, wird sie verworfen und die alte gilt weiter.

## 7 Weltkarte {#seite-weltkarte}

- **DNS-Server:** wohin Rhiza fragt, mit gemessener Laufzeit. **Anycast-Prüfung:** liegt ein Server laut Datenbank
  weiter weg, als das Licht in der gemessenen Zeit käme, zählt er als „Anycast in der Nähe“.
- **Antwort-Ziele:** wohin sich die Geräte verbinden (Ort laut Datenbank).
- **Erdkugel live:** drehbar, Bögen zu Zielen und Nameservern in Echtzeit.
- **Länder-Sperre:** Adressen in gesperrten Ländern werden aus Antworten genommen (bleibt nichts → 0.0.0.0).
  Ausnahmen je Gruppe/Gerät. Deutschland ist nicht sperrbar, private Adressen haben kein Land.
- **„Nameserver in gesperrten Ländern nicht fragen“:** Rhiza fragt dort gar nicht erst nach (außer die Laufzeit
  beweist einen Server in der Nähe).
- **Standort:** manuell (Name, Koordinaten, Klick auf die Karte) oder automatisch – dann mit Rückfrage, weil die
  Datenbank oft den Ort des Providers zeigt.

Ortsdaten: „IP Geolocation by DB-IP“ (DB-IP Lite, CC BY 4.0), monatlich geladen.

## Clients & Gruppen {#seite-clients}

Gruppen aus IP-Adressen und Netzen. Es gewinnt das genaueste Netz (eine feste IP schlägt das VLAN); Geräte ohne Gruppe
gehören zu **Standard**. Gerätenamen kommen aus DHCP (Kea) und Rückwärtsauflösung.

**Grundsatz (negative Logik):** Alles Gesperrte – Filterlisten, Dienste, Länder – gilt für **alle**. Ausgenommen wird
bewusst, in den jeweiligen Menüpunkten (Filter, Dienste, Weltkarte). Geräte erben die Ausnahmen ihrer Gruppe. Der
Gruppen-Dialog enthält deshalb nur Name und Mitglieder.

Ein Klick auf ein Gerät oder seine Anzahl öffnet das Query-Log für dieses Gerät.

## Cache {#seite-cache}

**Wie lange Einträge halten:**

| Feld | Bedeutung |
|---|---|
| mindestens | kürzeste Haltezeit; längere Zeiten = weniger Fragen nach draußen, Änderungen kommen später an |
| Ausnahmen von „mindestens“ | Namen, die die Zeit des Servers behalten (`x.de` genau, `*.x.de` darunter, `\|\|x.de^` beides) – z. B. die eigene Domain oder DynDNS. Beim Speichern werden diese Einträge frisch geholt |
| höchstens | längste Haltezeit |
| „gibt es nicht“ höchstens | Haltezeit für negative Antworten |
| Serve-Stale | wie lange eine abgelaufene Antwort noch ausgeliefert wird, wenn der Server nicht antwortet |
| Einträge höchstens | Größe des Caches |

Änderungen gelten sofort für neue Einträge. Darunter die **Cache-Ansicht** wie bei Technitium: Ebene für Ebene ab
Root, Einträge mit TTL, Glue, Messwerte der Nameserver und Herkunft der Antwort; „Zweig löschen“. Der Cache überlebt
Neustarts.

## Domain (netcup) {#seite-domain}

Für Domains bei netcup: Zone und Einträge aus Rhiza bearbeiten (mit Prüfung und Rückfrage), DNSSEC-Stand live prüfen,
vor jeder Änderung eine Sicherung, „Zurückholen“ zeigt die Unterschiede. Zugang über die netcup-DNS-API (Kundennummer,
API-Schlüssel, API-Passwort); die Zugangsdaten werden nie wieder angezeigt.

## Einstellungen {#seite-einstellungen}

| Bereich | Inhalt |
|---|---|
| System | CPU, Kerne, Last, **Zahl der DNS-Prozesse** (empfohlen: Kerne − 1, wirkt ohne Neustart), ein gemeinsamer Cache oder einer je Prozess |
| Zugriff | erlaubte Netze, Adressen der Oberfläche, Sitzungsdauer, **Oberfläche im Browser** an/aus (aus = nur noch über die OPNsense; API und eingebettete Weltkarte bleiben) |
| Passwort der Oberfläche | ändern |
| Antwort bei Sperre | Standard (0.0.0.0 bzw. `::`, sonst leer), 0.0.0.0, NXDOMAIN, REFUSED oder eigene Adressen; TTL; Sperrgrund (EDE) mitschicken |
| Schutz | Rebind-Schutz, private Domains, lokale Zonen, Umgehungsschutz (Firefox-DoH, iCloud Private Relay, DDR) |
| Auflösung ab Root | QNAME-Minimierung, 0x20, Prefetch, Timeouts, EDNS-Größe |
| Abfrageprotokoll / Statistik | je an/aus, Aufbewahrung, ignorierte Domains, leeren, Client-IP anonymisieren |
| Aktualisierung | Takt für Filterlisten und Dienste, Selbsttest |
| Meldungen (Gotify) | Adresse, Token, welche Ereignisse, „Test senden“ |
| Einbetten | Lese-Schlüssel für die Weltkarte (z. B. in einer Hausautomation) |
| Sprache · Language | Deutsch / Englisch |

**Gotify-Ereignisse:** Selbsttest gestört, Upstream ausgefallen, Absturz eines Helfers, DoT/DoH/DoQ-Fehler, Zertifikat
läuft ab, Filterliste nicht ladbar, Hänger, neue Dienste, Auffälliges, Passwort geändert/Anmeldung gesperrt, Start,
Update verfügbar. Gleiche Meldungen höchstens einmal pro Stunde.

## Update {#seite-update}

Siehe 1.5.

---

# Teil 4 – Kommandozeile

Auf der OPNsense: `env PYTHONPATH=/usr/local/rhiza python3 -m rhiza -c /usr/local/etc/rhiza.toml …`,
auf Debian/Ubuntu: `rhiza …`, in Docker: `docker exec rhiza python -m rhiza -c /data/rhiza.toml …`.

| Befehl | Zweck |
|---|---|
| `serve` | Dienst starten (macht der Startdienst) |
| `query NAME [TYP]` | eine Auflösung mit Ablaufprotokoll, wie `dig +trace` |
| `selftest` | prüft, ob Antworten wirklich von den Root-Servern kommen (Exit 0 = OK) |
| `health [-s HOST:PORT]` | läuft der Dienst? (Exit 0/1, für Monit/Docker/systemd) |
| `queries [--blocked] [--summary] [--client IP] [--name TEIL] [-n ZAHL]` | Abfrageprotokoll ansehen |
| `passwd [--write DATEI]` | Passwort-Hash für die Oberfläche erzeugen |
| `shadow-report [DATEI]` | Auswertung eines Vergleichs mit dem bisherigen Resolver |
| `--version` | Version, Commit, Datum |

---

# Teil 5 – Hilfe bei Problemen

| Problem | Ursache und Abhilfe |
|---|---|
| Vom PC Timeout, auf dem Rechner selbst geht es | Rhiza lauscht nicht auf dieser Adresse (Empfang → Adressen; OPNsense: `sh install.sh --listen-lan`) oder die Firewall lässt den Port nicht durch (OPNsense: Firewall → Protokolldateien → Live-Ansicht) |
| Keine Antwort, „REFUSED“ | Gerät nicht unter „Erlaubte Netze“ |
| Seite geht nicht, Name gesperrt | Query-Log → Status anklicken → Regel/Liste sehen; Freigeben in den Details, für Gerät, Gruppe oder alle |
| Werbung trotz Sperre auf dem iPhone | „Verbindungshilfe“ im WLAN ausschalten (siehe Anhang) – iOS fragt gesperrte Namen sonst über Mobilfunk nach |
| Port 53 belegt | anderer DNS-Dienst läuft (Unbound, systemd-resolved, dnsmasq); erst den abschalten oder Rhiza auf 5300 |
| Selbsttest „MANIPULIERT“ | jemand fängt Port 53 auf der Leitung ab; Rhiza antwortet dann SERVFAIL statt Fälschungen |
| Uhrzeiten (Zeitfilter) stimmen nicht | Systemzeit prüfen (NTP); Docker: Umgebungsvariable `TZ` |
| Oberfläche zeigt alte Version nach Update | Seite neu laden (Strg/Cmd + Umschalt + R) |
| `drill … -p 5300` fragt Port 53 | Optionen vor den Namen: `drill -p 5300 name @ip` |

**Logs:** OPNsense `/var/log/rhiza.log` · Debian/Ubuntu `journalctl -u rhiza` · Docker `docker logs rhiza`.

## Fragen, Fehler, Wünsche {#fragen}

Rhiza ist ein **privates Hobbyprojekt**. Hilfe gibt es gern, aber nur, wenn gerade Zeit ist, ohne feste Antwortzeiten, ohne
Gewährleistung und ohne Haftung. Was das für dein Netz heißt, steht ganz vorn unter „Bitte zuerst lesen“.

- **Erst hier nachsehen:** die Tabelle oben, dann das Query-Log und die Log-Datei. Das meiste klärt sich dort.
- **Fehler und Wünsche** bitte auf GitHub unter „Issues“ eintragen: <https://github.com/Black-Blade/Rhiza/issues>. So
  finden auch andere die Antwort.
- **Dazuschreiben:** Version (steht oben in der Übersicht), wo Rhiza läuft (OPNsense, Debian/Ubuntu, Docker), was du getan
  hast, was du erwartet hast und was passiert ist.
- **Vorher unkenntlich machen:** Issues kann jeder lesen. Log und Query-Log zeigen, welches Gerät welche Seiten aufruft –
  also Gerätenamen, eigene Adressen und Domains ersetzen. Passwörter und Token nie mitschicken.
- **Für den Notfall** den bisherigen DNS-Server griffbereit halten (Schritt 4, „Zurück geht immer“). Ohne DNS wirkt es, als
  wäre das ganze Internet weg.

---

# Teil 6 – Begriffe

| Begriff | Erklärung |
|---|---|
| Root-Server | die 13 obersten DNS-Server; wissen, wer für `.de`, `.com` … zuständig ist |
| Rekursion / ab Root | Rhiza fragt sich selbst von oben nach unten durch statt einen fremden Resolver |
| Upstream | fremder DNS-Server, an den weitergeleitet wird |
| TTL | wie lange eine Antwort gültig ist (Sekunden) |
| NXDOMAIN / NODATA | Name gibt es nicht / Name gibt es, aber nicht diesen Typ |
| DoT / DoH / DoQ | DNS verschlüsselt über TLS / HTTPS / QUIC |
| Client-ID | Kennung im verschlüsselten Zugang, an der Rhiza das Gerät erkennt, auch von unterwegs |
| EDE | „Extended DNS Error“ – Begründung in der Antwort, z. B. welche Regel gesperrt hat |
| Rebind-Schutz | verhindert, dass fremde Namen auf Adressen im eigenen Netz zeigen |
| Anycast | eine Adresse, viele Standorte – geantwortet wird vom nächsten |
| Serve-Stale | abgelaufene Antwort ausliefern, wenn der zuständige Server nicht antwortet |
| CUII | Sperren deutscher Provider in ihren DNS-Servern; ab Root greifen sie nicht |
