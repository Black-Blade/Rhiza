# Rhiza auf einer OPNsense installieren

> Die ausführliche Anleitung für alle Wege (OPNsense, Debian/Ubuntu, Docker) mit allen Menüpunkten steht in
> [anleitung.md](anleitung.md) bzw. als PDF in [anleitung.pdf](../rhiza/ui/anleitung.pdf).

Rhiza ist ein DNS-Server, der selbst ab den Root-Servern auflöst und filtert wie AdGuard/Pi-hole. Auf der OPNsense
läuft er als Plugin **os-rhiza** (Menü **Dienste → Rhiza DNS**). Die Installation ändert an deinem bisherigen DNS
nichts: Rhiza startet auf **Port 5300 neben Unbound**. Umgestellt wird erst, wenn du es willst (Schritt 5).

> **Privates Projekt, Nutzung auf eigene Gefahr.** Keine Gewährleistung und, soweit das Gesetz es zulässt, keine Haftung. Bei einem
> Fehler kann im ganzen Haus das Internet ausfallen, und Fehler werden nur behoben, wenn Zeit dafür ist. Vor dem Umstellen den
> Abschnitt „Bitte zuerst lesen“ in der [Anleitung](anleitung.md) lesen.

## Voraussetzungen

- OPNsense **26.x** (Python 3.13), Zugang als `root` per SSH oder Konsole
- die OPNsense kommt ins Internet (Pakete aus dem OPNsense-Repo, Bauwerkzeug von GitHub)
- ca. 100–200 MB RAM frei (mit großen Filterlisten)

Es wird nichts per `pip` installiert – nur Pakete aus dem OPNsense-Repo: `py313-dnspython`, `py313-h2`,
`py313-aioquic`, `py313-httpx` und `git`.

## 1. Code auf die OPNsense bringen

Den Code gibt es auf GitHub: <https://github.com/Black-Blade/Rhiza> (`git clone https://github.com/Black-Blade/Rhiza.git`). Zwei Wege:

**a) Per SSH vom eigenen Rechner (am einfachsten).** Auf der OPNsense SSH einschalten
(System → Einstellungen → Verwaltung → Secure Shell: „Secure Shell Server aktivieren“, „Root-Anmeldung erlauben“,
Anmeldung per Schlüssel) und den eigenen öffentlichen Schlüssel bei root hinterlegen
(System → Zugang → Benutzer → root → „Autorisierte Schlüssel“). Dann im Rhiza-Ordner auf dem eigenen Rechner:

```sh
sh rollout.sh root@192.0.2.1                    # 192.0.2.1 = Adresse deiner OPNsense
SSH="ssh -p 2222" sh rollout.sh root@192.0.2.1  # falls SSH auf einem anderen Port läuft
```

Weiter mit Schritt 3 – Schritt 2 erledigt das Skript.

**b) Als Archiv `rhiza.tar.gz`.** Im Rhiza-Ordner bauen mit
`git archive --format=tar.gz -o rhiza.tar.gz HEAD` (nur eingecheckte Dateien).
Wie sie auf die OPNsense kommt, steht in Schritt 2.

## 2. Installieren (nur Weg b)

**SSH an der OPNsense einschalten** (falls noch aus): System → Einstellungen → Verwaltung → Secure Shell:
„Secure Shell Server aktivieren“ und „Root-Anmeldung erlauben“ anhaken, „Passwort-Anmeldung erlauben“ anhaken
(oder einen SSH-Schlüssel bei root hinterlegen), Speichern. Der Port steht dort (Standard 22).

Im Folgenden ist `192.0.2.1` die LAN-Adresse deiner OPNsense – durch deine ersetzen.

**a) Datei kopieren** – am eigenen Rechner (macOS/Linux: Terminal; Windows 10/11: PowerShell, `scp` und `ssh`
sind dort eingebaut), im Ordner, in dem `rhiza.tar.gz` liegt:

```sh
scp rhiza.tar.gz root@192.0.2.1:/tmp/
```

Anderer SSH-Port: `scp -P 2222 rhiza.tar.gz root@192.0.2.1:/tmp/` (großes **P**). Beim ersten Mal fragt `scp`,
ob du dem Schlüssel der OPNsense vertraust → `yes`, dann das root-Passwort der OPNsense.
Ohne Kommandozeile geht es auch mit WinSCP (Protokoll SCP, Benutzer root, Datei nach `/tmp/` ziehen).

**b) Anmelden** – ebenfalls am eigenen Rechner:

```sh
ssh root@192.0.2.1
```

(anderer Port: `ssh -p 2222 root@192.0.2.1`). Es erscheint das OPNsense-Menü → **8** eingeben („Shell“).

**c) Entpacken und installieren** – jetzt auf der OPNsense:

```sh
mkdir -p /tmp/rhiza
tar -xzf /tmp/rhiza.tar.gz -C /tmp/rhiza
sh /tmp/rhiza/install.sh
```

`mkdir` legt einen leeren Ordner an, `tar` packt das Archiv dort aus, `sh … install.sh` startet die Installation.
Prüfen, ob das Auspacken geklappt hat: `ls /tmp/rhiza` zeigt `README.md contrib docs install.sh rhiza`.

Kopieren, Entpacken und Installieren gehen auch in einem Zug vom eigenen Rechner aus (ohne Menü):

```sh
scp rhiza.tar.gz root@192.0.2.1:/tmp/ && ssh root@192.0.2.1 'sh -c "mkdir -p /tmp/rhiza && tar -xzf /tmp/rhiza.tar.gz -C /tmp/rhiza && sh /tmp/rhiza/install.sh"'
```

Das Skript

1. installiert die Pakete per `pkg`,
2. holt das OPNsense-Bauwerkzeug nach `/usr/plugins` (nur die nötigen Ordner),
3. baut das Plugin `os-rhiza` und installiert es,
4. schaltet den Dienst ein und wartet, bis Rhiza antwortet,
5. richtet unter Dienste → Monit eine Prüfung ein (bei Hängern Neustart).

Dauer: 1–3 Minuten. Am Ende steht `Fertig.` Bei einem Fehler zeigt es die letzten Zeilen des Logs
(`/tmp/rhiza-build.log` bzw. `/var/log/rhiza.log`).

Danach darf `/tmp/rhiza` weg: `rm -rf /tmp/rhiza /tmp/rhiza.tar.gz` – und mit `exit` die SSH-Sitzung beenden.

## 3. Prüfen

OPNsense-Oberfläche neu laden → **Dienste → Rhiza DNS**. Die Anmeldung ist die der OPNsense, ein eigenes Passwort
gibt es dort nicht.

Auf der Shell:

```sh
drill -p 5300 heise.de @127.0.0.1           # Antwort mit A-Eintrag = Rhiza löst auf
drill -p 5300 doubleclick.net @127.0.0.1    # erst mit Filterliste: 0.0.0.0
env PYTHONPATH=/usr/local/rhiza python3 -m rhiza -c /usr/local/etc/rhiza.toml selftest
```

Bei `drill` die Optionen **vor** den Namen schreiben – `drill heise.de @127.0.0.1 -p 5300` fragt still Port 53.
Der Selbsttest prüft, ob die Antworten wirklich von den Root-Servern kommen (Exit 0 = OK).

Wichtige Orte: Konfiguration `/usr/local/etc/rhiza.toml`, Daten `/var/db/rhiza`, Log `/var/log/rhiza.log`.
Einstellungen aus der Oberfläche stehen in der config.xml (sind also in der normalen OPNsense-Sicherung).

### Ports nach der Installation

| Was | Port | erreichbar |
|---|---|---|
| DNS | **5300** (UDP + TCP) | `127.0.0.1` und alle internen Adressen der OPNsense (LAN, VLANs) – nie WAN |
| Oberfläche | keiner eigener | über die OPNsense: **Dienste → Rhiza DNS** (OPNsense-Anmeldung) |

**Adressen ohne Datei ändern:** Dienste → Rhiza DNS → **Empfang** → „DNS (einfach)“ → Feld **IP**: Adressen mit Komma
(z. B. `192.0.2.1, 192.0.2.65`), dann „Konfiguration speichern“ – gilt sofort, ohne Neustart, auch für DoH/DoT/DoQ.
`127.0.0.1` ist immer dabei. Leer = wie in `listen` der Datei. Eine Adresse, die die OPNsense nicht hat, wird abgelehnt.

**Datei bearbeiten:** auf der OPNsense gibt es kein `nano`, aber `ee` (einfach: Esc → „a) leave editor“ → „a) save
changes“) und `vi`:

```sh
ee /usr/local/etc/rhiza.toml
```

Oder ohne Editor per `sed` (ersetzt die ganze Zeile; `192.0.2.1` = LAN-Adresse der OPNsense):

```sh
sed -i '' 's|^listen = .*|listen = ["127.0.0.1:5300", "192.0.2.1:5300"]|' /usr/local/etc/rhiza.toml
sed -i '' 's|^api_listen = .*|api_listen = ["192.0.2.1:8053"]|' /usr/local/etc/rhiza.toml
grep -n 'listen' /usr/local/etc/rhiza.toml       # nachsehen
```

Nach **jeder** Änderung an `/usr/local/etc/rhiza.toml` Rhiza neu starten:

```sh
configctl rhiza restart
```

**Auf welchen Adressen?** `install.sh` trägt bei der Installation in `listen` alle privaten Adressen der internen
Schnittstellen ein (nicht WAN, auch nicht, wenn die WAN-Adresse privat ist; nicht Schnittstellen mit Gateway).
Nachsehen: `grep '^listen' /usr/local/etc/rhiza.toml` bzw. `sockstat -4l | grep 5300`.
Neu ermitteln (z. B. nach einem neuen VLAN oder bei einer älteren Installation, die nur auf `127.0.0.1` lauscht):

```sh
sh /tmp/rhiza/install.sh --listen-lan
```

Timeout vom PC, obwohl die Adresse in `listen` steht → die Firewall-Regel der Schnittstelle des PCs lässt Port 5300
zur Firewall nicht durch (Firewall → Protokolldateien → Live-Ansicht, nach 5300 filtern).

**Eigene Oberfläche auf Port 8053** (z. B. für Handy/Tablet ohne OPNsense-Anmeldung oder für IP-Symcon):

1. Passwort festlegen – fragt zweimal nach dem Passwort und gibt eine Zeile `api_password_hash = "pbkdf2_sha256$…"` aus:

   ```sh
   env PYTHONPATH=/usr/local/rhiza python3 -m rhiza passwd
   ```

   Diese Zeile in `/usr/local/etc/rhiza.toml` unter `[api]` einfügen. Oder gleich in die Datei schreiben lassen:
   `env PYTHONPATH=/usr/local/rhiza python3 -m rhiza passwd --write /usr/local/etc/rhiza.toml`
2. Unter `[api]` die Adresse eintragen: `api_listen = ["192.0.2.1:8053"]`
   – oder ohne Datei: Dienste → Rhiza DNS → Einstellungen → Zugriff → „Oberfläche lauscht auf“ (wirkt sofort, Schritt 3 entfällt)
3. Neu starten:

   ```sh
   configctl rhiza restart
   ```

4. Im Browser `http://192.0.2.1:8053/` öffnen und mit dem Passwort anmelden.

Ohne Passwort ist die Oberfläche für jeden aus den erlaubten Netzen (`allow`) offen – darum immer erst Schritt 1.
Später ändern: in der Oberfläche unter Einstellungen → „Passwort ändern“.

## 4. Einrichten (in der Oberfläche)

- **Filter:** Listen aus dem Katalog anhaken (z. B. „AdGuard DNS filter“), „Anwenden“.
- **Gesperrte Dienste:** Dienste auswählen (wie bei AdGuard Home).
- **Clients & Gruppen:** Gruppen anlegen, Ausnahmen je Gruppe/Gerät.
- **Auflösung:** Standard ist „ab Root“ (kein Provider-Resolver). Alternativ Weiterleiten an Quad9 & Co.

Rhiza liest selbst: Unbound-Overrides der OPNsense (`/var/unbound/host_entries.conf`) und DHCP-Namen aus **Kea**.
Läuft DHCP bei dir über **Dnsmasq**, die lokale Domain dorthin schicken: Auflösung → Domain-Regeln, z. B.
`[/lan/]127.0.0.1:53053` (Port so, wie Dnsmasq bei dir lauscht) – diese Variante ist noch nicht ausprobiert.

> **Rechte:** Wer in der OPNsense das Recht „Services: Rhiza DNS“ hat, kann über „Update → Archiv hochladen“ eigene Programme als root
> starten. Nur Leuten geben, denen du die ganze Firewall anvertraust.

## 5. Umstieg: Rhiza statt Unbound auf Port 53

Erst, wenn alles passt. Vorher vom PC aus testen: `dig -p 5300 heise.de @192.0.2.1` (192.0.2.1 = Adresse der
OPNsense in diesem Netz).

**Umschalten:**

1. Dienste → Unbound DNS → Allgemein: „Aktivieren“ aus, Anwenden.
2. Port in `listen` von 5300 auf 53 und neu starten – Ausfall ca. 3 s:

   ```sh
   sed -i '' '/^listen = /s/:5300"/:53"/g' /usr/local/etc/rhiza.toml
   configctl rhiza restart
   ```

3. Prüfen: `drill heise.de @192.0.2.1` aus jedem Netz, Filter, lokale Namen.

**Zurück:**

```sh
sed -i '' '/^listen = /s/:53"/:5300"/g' /usr/local/etc/rhiza.toml
configctl rhiza restart
```

dann Unbound wieder aktivieren.

## Update

**In der Oberfläche:** Menüpunkt „Update“. Dort Repo-Adresse (GitLab, https), Branch und einen Token nur zum Lesen
(`read_repository`, Rolle Reporter) eintragen und den Kanal wählen (stabil oder beta). Rhiza prüft beim Start und
täglich, ob es einen neueren Stand gibt (Punkt am Menü „Update“, Gotify-Ereignis „Update“), und spielt ihn auf
Knopfdruck ein: Archiv laden, sha256 prüfen, `install.sh` als eigenen Prozess starten (Log `/var/log/rhiza-update.log`).
Die letzten 3 Archive bleiben liegen und lassen sich wieder einspielen. Ohne Repo-Zugang: „Archiv hochladen“.

**Von GitHub:** „Source code (zip)“ der neuesten Version laden und unter „Archiv hochladen“ einspielen, ohne es auszupacken (ab 0.1.443;
von einer älteren Version aus einmal wie die Installation).

Von Hand geht es wie die Installation (`sh rollout.sh root@…`, oder neue `rhiza.tar.gz` + `install.sh`).
Konfiguration und Einstellungen bleiben, Rhiza wird neu gestartet.

## Abschalten

Dienste → Rhiza DNS → Dienst & Sicherung: „Aktiviert“ aus, Speichern. Vorher Unbound wieder auf Port 53 bringen,
falls Rhiza ihn übernommen hat.
