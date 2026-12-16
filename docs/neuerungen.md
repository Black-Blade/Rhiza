# Neuerungen

Neueste zuerst. Die Versionsnummer `0.1.<Zahl>` zählt jeden Entwicklungsschritt; angegeben ist der Bereich je Tag.
Die installierte Version steht oben in der Übersicht und unter **Update**.

## 16.12.2026 · Version 0.1.375–0.1.447

- **Behoben:** Nach einem Update über die Oberfläche konnte nur noch root die Plugin-Dateien lesen. Läuft die OPNsense-Oberfläche
  nicht als root, wären die Rhiza-Seiten danach nicht mehr erreichbar gewesen.
- **Behoben:** Wurde dieselbe Version noch einmal eingespielt, meldete Rhiza „Update eingespielt“, bevor es fertig war.
- **Update mit dem Download von GitHub:** „Archiv hochladen“ nimmt jetzt auch „Source code“ (zip oder tar.gz) von der Release-Seite.
  Bisher ging das nur mit selbst gebauten Archiven. Geprüft wird genauso streng.
- **Archiv hochladen** (Update) nimmt jetzt Dateien bis 6 MB an, vorher etwa 3 MB. Ist eine Datei zu groß, sagt die Seite das gleich.
- **Behoben:** Wurde Rhiza genau während einer Zertifikat-Umstellung von 0.1.417–0.1.426 aktualisiert, blieb die neue Version an der
  alten Notiz hängen („KeyError: 'until'“ unter Empfang). Jetzt versteht sie diese und bringt die Umstellung zu Ende.
- **Behoben: Zertifikat für die OPNsense-Oberfläche.** Brauchte die OPNsense zum Speichern länger als 60 Sekunden, vergaß Rhiza den
  Weg zurück zum alten Zertifikat. Jetzt liest Rhiza nach, was wirklich gespeichert ist, und behält den Rückweg, bis das klar ist.
  Betraf 0.1.417 bis 0.1.426.
- **Behoben:** Rhiza bricht das Speichern in der OPNsense nie mehr ab. Mitten im Schreiben hätte das die config.xml beschädigen können.
- **Echter Absender:** nimmt nur noch blanke IP-Adressen an, ohne angehängten Text.
- **Anleitung:** Das OPNsense-Recht „Services: Rhiza DNS“ ist so viel wert wie root, und beim „Echten Absender“ braucht Rhizas
  Oberfläche ein langes Passwort.
- **Bitte zuerst lesen:** README, Anleitung, Installation und die Seite „Update“ sagen jetzt klar: privates Projekt, Nutzung auf
  eigene Gefahr ohne Haftung, bei einem Fehler kann das Internet im Haus ausfallen, behoben wird er, wenn Zeit ist.
- **Zertifikat auch für die OPNsense-Oberfläche** (Empfang, Vorgabe aus): Rhiza trägt sein Zertifikat in die OPNsense ein und
  erneuert es dort von selbst. Keine Browser-Warnung mehr, wenn du sie über ihren Namen öffnest. Läuft die Oberfläche mit
  dem neuen Zertifikat nicht, kommt das alte von selbst zurück.
- **Echter Absender** (Empfang, Vorgabe aus): Geräte, die von unterwegs über einen Server mit fester Adresse kommen, stehen im
  Query-Log mit ihrer echten Adresse und Port statt nur mit der Adresse des Servers. Dafür läuft auf dem Server ein
  kleiner Docker-Dienst (`contrib/vps`), der nur mitliest und meldet. Fällt er aus, läuft DNS normal weiter. Warum man das
  braucht und wie man es installiert (auch mit Portainer): Anhang „Echter Absender“.
- **Root-Liste lokal halten** (Auflösung → „Root-Server“, Vorgabe aus): Rhiza holt die Liste aller Endungen, prüft Signatur
  und Prüfsumme und fragt Root dann nicht mehr. Läuft weiter, wenn Root nicht erreichbar ist; Tippfehler bei der Endung
  bleiben im Haus.
- **Root-Server:** Tabelle, wie schnell die 13 Root-Server gerade antworten.
- **Query-Log lädt schneller:** Die Trefferzahlen werden gemerkt, gezählt werden nur noch neue Anfragen. Mit 3,6 Millionen
  Einträgen vorher 25–250 ms je Abruf, jetzt unter 1 ms (gemessen auf einem Mac; nur der erste Abruf mit einem neuen Filter zählt noch alles).
- **Query-Log: neue Spalte „Cache noch“** zwischen Status und Dauer: so lange kommt die Antwort jetzt noch aus dem Cache,
  darunter die volle Haltezeit (TTL). Zählt im Browser weiter.
- **Sicherheit: Anmelde-Bremse gilt auch für gleichzeitige Versuche.** Bisher zählte ein Fehlversuch erst nach der Prüfung,
  viele Versuche auf einmal kamen deshalb alle durch. Jetzt sind es höchstens 5 je Minute und Absender, auch beim
  Ändern des Passworts und beim Bestätigen eines Updates.
- **Sicherheit: ohne Passwort keine Befehle von fremden Webseiten.** Wer Rhiza ohne Passwort betreibt, erreicht die
  Oberfläche nur noch über die IP-Adresse oder einen Namen aus dem Heimnetz (z. B. `rhiza`, `rhiza.home.arpa`).
  Archiv hochladen und Update-Quelle ändern verlangen immer ein Passwort (oder die Anmeldung der OPNsense).
  Die Vorlage für die Handinstallation öffnet die Oberfläche nicht mehr von selbst.
- **Sicherheit: Token bleiben auf ihrem Server.** Leitet der Update- oder Gotify-Server auf einen anderen Server um, geht
  der Token nicht mehr mit. Umleitungen von https auf http werden abgelehnt.
- **Behoben:** Kaputte Anfragen (falsche Längenangabe, überlange Zeilen) bekommen eine saubere Fehlermeldung.
- **Anleitung:** neuer Abschnitt „Fragen, Fehler, Wünsche“ in Teil 5 – wohin damit und was vorher unkenntlich zu machen ist.

## 15.12.2026 · Version 0.1.352–0.1.365

- **Übersicht: Diagramm verschieben und zoomen.** Ziehen oder die Leiste darunter verschiebt die Zeit, das Mausrad zoomt an der
  Stelle der Maus (am Handy zwei Finger). Neu sind „Minuten“ (letzte 10 Minuten, je 10 Sekunden) und „Eigener“ mit Von/Bis.
  Alles zeigt denselben Zeitraum, auch Kacheln und Tabelle. Beim Zoomen wird der Schritt feiner, bis 5 Sekunden.
- **Übersicht: Liniendiagramm statt Balken.** Zeitraum Stunde, Tag, Woche, Monat oder Jahr, dazu Kacheln mit Summe und
  Anteil: Anfragen, Cache, nach draußen, lokal, gefiltert, gibt es nicht, Fehler, Geräte. Ein Klick auf eine Kachel
  blendet ihre Linie ein oder aus. Zeitraum und Auswahl merkt sich der Browser.
- **Behoben: Cache-Seite zeigte Programmtext** statt der Karte „Wie lange Einträge halten“ (betraf 0.1.349 bis 0.1.358,
  in jedem Browser). Die Einstellungen selbst waren nicht betroffen.
- **Archive** (`rhiza.tar.gz`) enthalten jetzt auch die Lizenz.

## 14.12.2026 · Version 0.1.339–0.1.351

- **Cache: Ausnahmen von der Mindest-TTL.** Namen in dieser Liste behalten die Haltezeit ihres Nameservers, auch wenn
  „mindestens“ hoch steht (z. B. eigene Domain, DynDNS). Schreibweise `x.de`, `*.x.de`, `||x.de^`. Beim Speichern
  werden passende Einträge frisch geholt.
- **Anleitung** als Dokument und PDF (diese Datei), mit Installation für OPNsense, Debian/Ubuntu und Docker.
- **Anleitung für Einsteiger:** „Rhiza in 10 Minuten“ mit Bildern – was Rhiza tut, installieren, die 5 wichtigsten
  Handgriffe, Umstellen, „wenn gar nichts mehr geht“.
- **Alle Einstellungen im Detail:** jedes Feld der Oberfläche und jeder Schlüssel der `rhiza.toml` mit Zweck, Vorgabe
  und Wertebereich.
- **„? Hilfe“ in der Oberfläche** (unten rechts auf jeder Seite): öffnet die Anleitung als PDF genau beim Abschnitt
  der offenen Seite. Das PDF kommt mit jeder Installation mit (auch im OPNsense-Plugin).
- **Rechtsklick = Hilfe zu diesem Feld:** Rechtsklick auf ein Eingabefeld, einen Schalter oder Knopf öffnet ein kleines
  Menü „? Hilfe zu „…““ – die Anleitung springt zur Zeile dieses Feldes in Teil 7. Umschalt + Rechtsklick gibt das
  Menü des Browsers. Neu im PDF: Stichwortverzeichnis aller Einstellungen.
- **Öffentlich auf GitHub:** <https://github.com/Black-Blade/Rhiza>, Lizenz **AGPL-3.0-or-later** (Datei `LICENSE`). Installation holt den Code jetzt per
  `git clone` (Anleitung Teil 1, Einsteiger-Schritt 1, OPNsense-Weg b als `git archive`). Beispiele im Code, in den Tests
  und in der Doku ohne private Namen, Adressen, Ports und Gerätemodelle.
- **Rechtsklick-Hilfe überall:** auch Übersicht und Query-Log (Kennzahlen, Diagramme, Spalten, Status-Werte, Details),
  Dienst-Kacheln, Weltkarte, Umschreibungen, Cache-Ansicht, Menü links, Links und Dialoge. Teil 7 dafür um Übersicht,
  Query-Log und die fehlenden Karten ergänzt. Gemessen: 1.818 von 1.854 sichtbaren Elementen auf 15 Seiten führen zu
  ihrem Feld oder ihrer Karte, der Rest (Seitentitel) zur Seite.

## 11.–12.12.2026 · Version 0.1.320–0.1.336

- **Apple-Profil: Heimnetz erkennen** für WLAN und Kabel über DNS-Server und eigene Suchdomain – sicherer als der
  WLAN-Name, der sich nachmachen lässt. Ein fremdes Kabelnetz bleibt verschlüsselt.
- **Apple-Profil für Mac** (`PayloadScope` System, sonst lehnt macOS ab). Auswahl „iPhone/iPad“ oder „Mac“, Mac-Profile
  heißen `…-NUR-MAC`, rote Warnung und Rückfrage – ein Mac-Profil zerschießt iPhone/iPad. Warnung „Finger weg“ in der
  Profil-Anleitung.
- **Client-IDs:** Knopf „Zufall“ (Name + 16 Zeichen) und „Kopieren“ (neue Zeile mit gleichen Einstellungen samt
  Apple-Profil-Angaben).

## 06.–07.12.2026 · Version 0.1.310–0.1.319

- **Auffällig: überwachte Netze** – „Wieder da“ und „Gegangen“ mit Dauer und Anfragen, eigene Schwellen und
  Gotify-Priorität (z. B. Gäste-WLAN).
- **Empfang: IPv4/IPv6 einzeln an/aus** – aus = leere Antwort, wird nicht protokolliert.
- **Oberfläche im Browser abschaltbar** – dann nur noch über die OPNsense; API und eingebettete Weltkarte bleiben.
- **Alles in die config.xml** (OPNsense): Werte der rhiza.toml, Zertifikat und Schlüssel, Sicherungen, Zustand von
  „Auffällig“ – leise, ohne die OPNsense-Sicherungen zu fluten.

## 29.–30.11.2026 · Version 0.1.292–0.1.309

- **Neuer Menüpunkt „Auffällig“:** neues Gerät per DHCP (sofort, alle 30 s), Netzwechsel bekannter Geräte, neue
  Geräte, Dauerfeuer, viele Fehler, neues Land – mit Gotify-Meldung, je Art einstellbar, bekannte Geräte vergessen.
- **Weltkarte Stufe 2:** Nameserver in gesperrten Ländern nicht fragen (außer die Laufzeit beweist einen Server in
  der Nähe).
- Versionsnummer oben in der Übersicht. Dateien mit Daten nur noch für root lesbar.

## 25.–26.11.2026 · Version 0.1.223–0.1.284

- **Englisch:** ganze Oberfläche umschaltbar (Einstellungen oder Knopf im Menü).
- **Query-Log nennt, wer gesperrt hat** – Filterliste mit Namen, Dienst, eigene Regel, Land.
- **Client-ID-Einstieg „zu Hause wie Port 53, sonst nach 2“.**
- **Apple-Profil:** vorhandenes Profil laden, Warnung bei WLAN-Ausnahmen, Hinweis „Verbindungshilfe ausschalten“,
  Anleitung mit drei Wegen.
- **Sperrgrund (EDE) abschaltbar**; nie mehr an gültigen Antworten (iOS wertet ihn aus).
- **Overrides der OPNsense** werden bei Änderung neu geschrieben, auch wenn Unbound aus ist.
- **Adressen der Oberfläche** ohne Neustart einstellbar.
- **Weltkarte einbettbar** (eigene Ansicht mit Lese-Schlüssel, z. B. für Hausautomation).

## 23.–24.11.2026 · Version 0.1.197–0.1.222

- **Menüpunkt „Update“:** Kanäle stabil und beta, prüfen, einspielen, zurück, Archiv hochladen.
- **Empfang:** Adressen je Server (auch Netze), „Zugriff von“ für DoH/DoT/DoQ.
- **Installation auf fremden OPNsense-Firewalls:** Anleitung, fertiges Archiv, Empfang gleich auf allen internen
  Adressen (nie WAN).

## 19.–21.11.2026 · Version 0.1.172–0.1.194

- **Monit-Überwachung** (OPNsense): dreimal keine Antwort → Neustart, Takt einstellbar, Grund in der Start-Meldung.
- **Schutz gegen hängende OPNsense-Oberfläche** (verklemmte Modell-Sperren) und Vorwärmen nach der Installation.
- **Eigene Dienste** in der Kategorie „Hersteller“.
- Übersicht: **„Meist aufgerufen“** mit rein : raus, sortierbar.
- Empfang: **Geräte im Heimnetz ohne Schritt 2** (z. B. LANCache).

## 18.11.2026 · Version 0.1.135–0.1.171

- **Plugin os-rhiza:** Rhiza im OPNsense-Menü, Anmeldung der OPNsense, Einstellungen in der config.xml.
- **Installation überall:** `install.sh` erkennt OPNsense, Debian/Ubuntu und Docker; `rollout.sh` per SSH.
- **Eigene Regeln je Gruppe und Gerät**; im Query-Log Sperren/Freigeben direkt, Status führt ins zuständige Menü.
- Neustart in ~3 s statt ~21 s (Filter werden übernommen).
- Übersicht: „Wirklich nach draußen“; Klick auf Domain oder Gerät öffnet das Query-Log.

## 06.–17.11.2026 · Version 0.1.122–0.1.134

- **Zertifikat von einer SMB-Freigabe holen** (eigener SMB-3.1.1-Leser, immer verschlüsselt).
- **Domain bei netcup aus Rhiza steuern** (Zone, Einträge, DNSSEC-Prüfung, Sicherungen).
- Cache-Sicherung ohne Hänger.

## 05.11.2026 · Version 0.1.51–0.1.121

- **Verschlüsseltes DNS:** DoT, DoH (HTTP/2), DoQ mit Client-IDs, Apple-Profil (.mobileconfig, signiert).
- **Auflösung umschaltbar:** ab Root oder Upstream-Server wie AdGuard (UDP/TCP/DoT/DoH/DoH3/DoQ, je Domain).
- **Umschreibungen** je Gerät/Gruppe, **Zeitfilter**, Zeiten je Dienst, neue Dienste gleich gesperrt.
- **Mehrere DNS-Prozesse** mit gemeinsamem Cache, „Über Rhiza abfragen“, Cache-Haltedauer einstellbar.
- **Einstellungen in der Oberfläche**, **Gotify-Meldungen**, **Erdkugel live**, Protokoll und Statistik getrennt.
- Hauptmenü nach dem Ablauf einer Anfrage (Schritte 1–7).

## 04.11.2026 · Version 0.1.1–0.1.50

- Erste Version: **Rekursion ab Root**, Rebind-Schutz, DHCP-Namen aus Kea, Overrides der OPNsense.
- **Filter** in AdGuard-Schreibweise, Listen per URL mit AdGuards Katalog, **gesperrte Dienste**.
- **Abfrageprotokoll**, Pi-hole-API v6 (Stufe 1), **Oberfläche** mit Übersicht und Query-Log.
- **Cache-Ansicht** wie Technitium, **Weltkarte** mit Länder-Sperre, **Clients & Gruppen** (Ausnahmen statt Freigaben).
