# Alle Einstellungen im Detail

Dieser Teil führt jeden Wert auf, den Rhiza kennt: zuerst nach Menüpunkten der Oberfläche, dann alle Schlüssel der Datei `rhiza.toml`, zuletzt die Kommandozeile. Was in der Oberfläche gesetzt ist, gilt vor der Datei; ein Wert, den die Oberfläche nie gesetzt hat, kommt aus der Datei oder aus der eingebauten Vorgabe. Auf der OPNsense stehen alle Einstellungen in der `config.xml` (Knoten `OPNsense/rhiza/settings`), auf Debian/Ubuntu und Docker in einer XML-Datei im Datenordner.

Ohne `settings_db` in der Datei ist Bearbeiten in der Oberfläche aus; jede Seite zeigt dann nur. Fast alle Änderungen wirken sofort und ohne Neustart, auch in den Helfer-Prozessen (sie folgen nach etwa 2 Sekunden). Wo das nicht so ist, steht es dabei.

## Einstellungen: Übersicht

Startseite der Oberfläche: Zahlen der letzten 24 Stunden aus der Statistik (nicht aus dem Abfrageprotokoll). Die Seite lädt alle 15 Sekunden neu, aber nicht, solange die Maus im Diagramm steht oder eine Tabelle offen ist. Ein Klick auf eine Domain oder ein Gerät öffnet das Query-Log mit passender Suche.

### Kopf (Filter an, Version, Update)

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Filter an | Zeigt, ob Sperren gerade wirken. Bei „aus“ steht die Restzeit dabei („Filter aus · noch n min“). | – | Filter an, Filter aus |
| 5 min aus / 1 h aus | Schaltet die Sperren für diese Zeit ab: Filter, Dienste, Zeitfilter und Länder-Sperre. Danach schaltet Rhiza von selbst wieder ein. Der Zustand überlebt einen Neustart. | – | 5 min, 1 h |
| Wieder an | Schaltet die Sperren sofort wieder ein. Nur zu sehen, solange sie aus sind. | – | – |
| Version | Installierter Stand; ein Klick öffnet den Menüpunkt Update. | – | 0.1.n |
| Letzte 24 Stunden · Stand | Zeitraum der Zahlen und Uhrzeit des letzten Ladens. | – | Uhrzeit |

### Systemstatus

Die Chips unter dem Kopf.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Update verfügbar | Nur bei neuem Stand im gewählten Kanal; ein Klick öffnet den Menüpunkt Update. | – | „Update x verfügbar“ |
| Leitung OK · Selbsttest | Ergebnis und Uhrzeit des letzten Leitungs-Selbsttests: kommen die Antworten wirklich von den Root-Servern? Grün = OK, rot = gestört. Die Einzelheiten stehen im Hinweis beim Darüberfahren. „Leitungs-Selbsttest noch nicht gelaufen“ direkt nach dem Start oder beim Weiterleiten. | – | OK, gestört, noch nicht gelaufen |
| Rekursion ab Root · QNAME-Minimierung · 0x20 · Rebind-Schutz | Eingeschaltete Schutzfunktionen der Auflösung (Menüpunkt Einstellungen → „Auflösung ab Root“ und „Schutz“). | – | Text |
| Cache Einträge | Zahl der Einträge im Cache gerade jetzt. | – | Zahl |
| Regeln aktiv | Zahl der verschiedenen Regeln aller aktiven Filterlisten und eigenen Regeln. Fehlt, wenn kein Filter geladen ist. | – | Zahl |

### Kennzahlen

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Anfragen | Alle Anfragen der Geräte in 24 h. Darunter der Schnitt je Sekunde (bei wenig Verkehr je Stunde). | – | Zahl |
| Gefiltert | Gesperrte Anfragen: Filter, Dienste, Zeitfilter und Länder-Sperre. Darunter der Anteil an allen Anfragen. | – | Zahl, % |
| Aus dem Cache | Anteil der Antworten aus dem Cache an allen, die aufgelöst werden mussten (Cache + ab Root). Darunter: davon „stale“ (abgelaufene Einträge als Notnagel) und lokal beantwortete. | – | % |
| Ø Auflösung ab Root | Mittlere Zeit einer Auflösung ohne Cache-Treffer. Darunter die Zahl dieser Anfragen. | – | ms |
| Wirklich nach draußen | Fragen, die Rhiza selbst an Nameserver oder Upstreams geschickt hat. Darunter: an wie viele Server, wie viele Fragen je Anfrage ohne Cache-Treffer und wie viele ohne Antwort blieben. | – | Zahl |

### Anfragen pro Stunde

Liniendiagramm, das sich über die Zeit verschieben und zoomen lässt. Die Überschrift nennt Schritt und Zeitraum, zum Beispiel
„Anfragen pro Stunde · letzte 7 Tage“. Der Schritt passt sich beim Zoomen an, von 5 Sekunden bis 1 Tag. Ziehen, Leiste, Mausrad,
Knöpfe und die Felder Von/Bis ändern denselben Zeitraum; die Kacheln und die Tabelle rechnen immer genau dafür.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Minuten · Stunde · Tag · Woche · Monat · Jahr | Zeitraum, der jetzt endet und mitläuft, je Browser gemerkt. Die Kennzahlen darüber bleiben bei 24 Stunden. Längere Zeiträume erscheinen nur, wenn die Statistik so lange aufbewahrt wird (Einstellungen → Statistik). „Minuten“ braucht das Abfrageprotokoll; „Stunde“ ist damit minutengenau, sonst je 10 Minuten. | Tag | 10 min / 1 h / 24 h / 7 / 30 / 365 Tage |
| Eigener | Eigener Zeitraum. Wird von selbst gewählt, sobald du schiebst, zoomst oder Von/Bis änderst. Er bleibt stehen und läuft nicht mit. Ein Klick auf einen der anderen Knöpfe führt zurück zu „jetzt“. Nach dem Neuladen der Seite gilt wieder der letzte feste Zeitraum. | – | 2 Minuten bis alle Daten |
| Diagramm | Eine Linie je Art. Darüberfahren oder Antippen zeigt alle Werte zu diesem Zeitpunkt. Ziehen verschiebt die Zeit, das Mausrad zoomt an der Stelle der Maus, Umschalt + Mausrad verschiebt. Am Handy zoomen zwei Finger. Tastatur: Pfeile = Werte, Umschalt + Pfeile = verschieben, + und − = Zoom. Das letzte, gestrichelte Stück läuft noch, dort fehlt der Rest der Stunde oder des Tages. | – | Anzahl je Schritt |
| Leiste unter dem Diagramm | Steht für alle vorhandenen Daten, der helle Griff ist der sichtbare Ausschnitt. Griff ziehen = verschieben, an seinen Rändern ziehen = Zoom, Klick daneben = dorthin springen. | – | – |
| Von · Bis | Anfang und Ende des Zeitraums. Eintragen wählt „Eigener“; beim Schieben und Zoomen laufen die Felder mit. | – | Datum und Uhrzeit |
| ‹ · › · − · + | Um den halben Ausschnitt zurück oder vor, kleiner oder größer zoomen. | – | – |
| Anfragen | Kachel: alle Anfragen im Zeitraum. Ein Klick auf eine Kachel blendet ihre Linie ein oder aus (je Browser gemerkt, mindestens eine bleibt). | an | Zahl |
| Cache | Aus dem Cache beantwortet, auch „stale“. | an | Zahl, % |
| nach draußen | Ab Root aufgelöst oder an einen Upstream weitergeleitet, auch wenn kein Server geantwortet hat. | an | Zahl, % |
| lokal | Umschreibungen, eigene Einträge, DHCP-Namen und lokale Zonen. | an | Zahl, % |
| gefiltert | Gesperrt durch Filter, Dienste, Zeitfilter oder Länder-Sperre. Cache, nach draußen, lokal und gefiltert ergeben zusammen alle Anfragen. | an | Zahl, % |
| gibt es nicht | Antwort „Name existiert nicht“ (NXDOMAIN), ohne Gesperrtes. Zählt quer zu Cache, nach draußen und lokal, deshalb gestrichelt. | an | Zahl, % |
| Fehler | Antwort SERVFAIL: Die Auflösung ist gescheitert. Ebenfalls quer gezählt und gestrichelt. | an | Zahl, % |
| Geräte | Wie viele verschiedene Geräte im Zeitraum gefragt haben. Ohne Linie. | – | Zahl |
| Als Tabelle | Dieselben Werte als Tabelle, neueste oben. | zu | auf / zu |

### Meist aufgerufen

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Domain | Die 50 erlaubten Domains mit den meisten Anfragen; die Liste rollt in der Karte. Ein Klick öffnet das Query-Log mit allen Anfragen dieser Domain. | – | bis 50 |
| rein : raus | „rein“ = Anfragen der Geräte, „raus“ = davon ins Internet gefragt (ab Root oder weitergeleitet); der Rest kam aus Cache oder lokal. Ein Klick auf „rein“ oder „raus“ sortiert danach; die Wahl merkt sich der Browser. | rein | rein, raus |

### Meist gefiltert

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Gesperrte Domain | Die 50 am häufigsten gesperrten Domains mit Anzahl. Ein Klick öffnet das Query-Log mit dieser Domain und dem Filter „Gefiltert“ – dort steht je Zeile, welches Gerät fragt. | – | bis 50 |

### Aktivste Clients

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Gerät | Die 50 Geräte mit den meisten Anfragen; Name aus Kea oder eigenen Einträgen, darunter die IP oder Client-ID. Ein Klick zeigt im Query-Log nur dieses Gerät, live. | – | bis 50 |

### Gefiltert nach Grund

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Filterregeln und Listen | Sperren durch Filterlisten und eigene Regeln. | – | Zahl |
| Gesperrte Dienste | Sperren durch gesperrte Dienste. | – | Zahl |
| Umgehungsschutz | Anfragen nach Firefox-DoH, iCloud Private Relay und resolver.arpa, die Rhiza immer lokal beantwortet. | – | Zahl |

### Auffällig · 7 Tage

Erscheint, wenn „Auffällig“ eingerichtet ist (Menüpunkt Auffällig). Dieselbe Karte steht oben auf der Seite Auffällig.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Fund | Ein Fund der letzten 7 Tage mit Art und Zeit. Ein Klick öffnet das Query-Log mit dem Gerät bzw. dem Namen. | – | Text |
| ausblenden | Diesen Fund nie wieder melden. | – | – |
| jetzt prüfen | Startet die Durchsicht sofort, statt auf den nächsten Takt zu warten. | – | – |
| Einstellungen | Öffnet den Menüpunkt Auffällig. | – | – |
| ausgeblendete wieder zeigen | Hebt alle Ausblendungen auf. Nur zu sehen, wenn es ausgeblendete Funde gibt. | – | – |

## Einstellungen: Query-Log

Jede Anfrage mit Gerät, Grund und Weg, die neuesten oben, je 50 auf einmal. Braucht das Abfrageprotokoll (Menüpunkt Einstellungen → „Abfrageprotokoll“). Die Seite aktualisiert sich alle 5 Sekunden; Tippen, Auswahl und Scrollen bleiben dabei erhalten.

### Suche und Live

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Domain, Gerät, IP oder Client-ID suchen | Sucht ab dem Tippen (nach kurzer Pause). Eine IP-Adresse sucht genau dieses Gerät; endet sie mit einem Punkt (192.0.2.), alle Adressen darin. Sonst wird in Domain, Gerätename und Client-ID gesucht. | leer | Text |
| Live | Neue Anfragen erscheinen von selbst; daneben die aktuelle Rate (Anfragen je Sekunde oder Minute). Ein Klick hält an („Angehalten“) bzw. startet wieder. | an | Live, Angehalten |
| Ältere laden | Holt die nächsten 50 älteren Anfragen und hält dabei Live an. In Klammern, wie viele es noch gibt. | – | – |

### Filter (Status-Knöpfe)

Je Knopf steht die Anzahl der letzten 24 h dabei.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Alle | Alle Anfragen. | gewählt | – |
| Gefiltert | Gesperrt: Gefiltert, Dienst gesperrt, Land gesperrt, Sperrzeit. | – | – |
| Erlaubt | Aufgelöst: Ab Root, Weitergeleitet, Cache, Stale. | – | – |
| Lokal | Ohne Weg nach draußen: Lokal, Umgeschrieben, Umgehungsschutz. | – | – |
| Fehler | SERVFAIL und Fehler. | – | – |

### Anfragen (Tabelle)

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Zeit | Uhrzeit der Anfrage. | – | hh:mm:ss |
| Client | Gerätename und IP bzw. Client-ID. Ein Klick zeigt nur dieses Gerät. | – | Name, IP, Client-ID |
| Domain | Gefragter Name. Ein Klick zeigt die Anfrage rechts unter „Ausgewählte Anfrage“. | – | Domainname |
| Typ | Art der Anfrage. | – | A, AAAA, HTTPS, PTR … |
| Status | Was Rhiza gemacht hat (Werte unten). Bei Sperren steht darunter klein, wer gesperrt hat (Liste, Dienst, Gruppe, Land). | – | Status |
| Status anklicken | Öffnet den Menüpunkt, der entschieden hat: Gefiltert → Filter mit ausgefülltem „Domain prüfen“, Dienst gesperrt → Gesperrte Dienste, Sperrzeit → Zeitfilter, Land gesperrt → Weltkarte, Lokal → Umschreibungen, Cache und Stale → Cache bei diesem Namen, Ab Root, Weitergeleitet und SERVFAIL → Auflösung. | – | – |
| Echter Absender | Adresse und Port, mit denen ein Gerät wirklich im Netz ist, wenn ein Server dazwischen weiterleitet (Empfang → „Echter Absender“). „der Server selbst“ = die Anfrage kam von diesem Server. Suche nach der IP findet auch diese Adresse. Ort laut GeoIP, nie genau. | leer | IP:Port |
| Cache noch | So lange kommt die Antwort **jetzt** noch aus dem Cache, darunter die volle Haltezeit (TTL). Zählt weiter, auch bei „Angehalten“. „abgelaufen“ = nicht mehr im Cache, die nächste Anfrage holt sie neu. „–“ = kommt nicht aus dem Cache (gesperrt, eigener Eintrag, Fehler) oder jeder DNS-Prozess hat seinen eigenen Cache. | – | s, min, h, d |
| Dauer | Zeit bis zur Antwort. | – | ms |

### Status-Werte der Tabelle Anfragen

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Cache | Keine Regel greift, Antwort aus dem Cache. | – | – |
| Ab Root | Keine Regel greift, nicht im Cache: Rhiza hat selbst ab den Root-Servern aufgelöst. | – | – |
| Weitergeleitet | Keine Regel greift, nicht im Cache: an einen Upstream-DNS-Server weitergeleitet (Menüpunkt Auflösung, auch Domain-Regeln und Forward-Zonen). | – | – |
| Stale | Zuständige Server nicht erreichbar, abgelaufener Eintrag als Notnagel (RFC 8767). | – | – |
| Lokal | Eigener Eintrag, DHCP-Name (Kea), Umschreibung oder lokale Zone; kein Kontakt nach draußen. | – | – |
| Umgehungsschutz | Sonder-Domain (Firefox-DoH, iCloud Private Relay, resolver.arpa), immer lokal beantwortet. | – | – |
| Umgeschrieben | Umschreibung durch eine Filterregel (`$dnsrewrite` oder hosts-Eintrag mit eigener IP). | – | – |
| Gefiltert | Eine Filterregel sperrt, vor der Auflösung. | – | – |
| Dienst gesperrt | Ein gesperrter Dienst greift, vor der Auflösung. | – | – |
| Sperrzeit | Zeitfilter: Sperrzeit für diese Gruppe bzw. dieses Gerät. | – | – |
| Land gesperrt | Adresse der Antwort liegt in einem gesperrten Land (nach der Auflösung gefiltert), oder alle Nameserver stehen dort. | – | – |
| SERVFAIL | Auflösung fehlgeschlagen. | – | – |
| Fehler | Interner Fehler, siehe Log. | – | – |

### Ausgewählte Anfrage (Details zur Anfrage)

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Domain und Kennzeichen | Gewählter Name, darunter Status (anklickbar wie in der Tabelle), Anfragetyp, Antworttyp und Antwortcode. | erste Zeile | – |
| Gesperrt von | Wer gesperrt hat: Filterliste mit Namen, Dienst, Eigene Regel (Gruppe/Gerät), Land oder Zeitfilter. Ältere Einträge ohne Listenname zeigen nur „Filterregel“. | – | Text |
| Regel | Die Regel, die gegriffen hat. | – | AdGuard-Regel |
| Client | Gerätename und IP bzw. Client-ID. | – | – |
| Antwort | Was das Gerät bekommen hat; „(leer)“ = keine Daten. | – | Adressen, Name |
| Zeit | Datum, Uhrzeit und Dauer. | – | – |
| Warum? | Die Schritte, die zu diesem Status geführt haben, z. B. „Nicht im Cache → Rekursion ab den Root-Servern“ oder „Gesperrt über das CNAME-Ziel …“. | – | Liste |
| Regel für diese Domain | Sperrt oder gibt die Domain gezielt frei, ohne den Menüpunkt Filter zu öffnen: schreibt `\|\|domain^` bzw. `@@\|\|domain^` in die eigenen Regeln des gewählten Ziels; eine gegenteilige Zeile dort fällt weg. Gilt mit Subdomains und vor allen Listen und Diensten. Geräte fragen eine Weile noch aus ihrem eigenen Cache. „Regeln ansehen“ öffnet die Regeln im Menüpunkt Filter. | – | – |
| Domain (mit Subdomains) | Name für die Regel; vorbelegt mit der gewählten Anfrage, kürzbar auf die Hauptdomain. | gewählte Domain | Domainname |
| Für wen | Nur dieses Gerät, seine Gruppe bzw. Standard (Geräte ohne Gruppe) oder eine andere Gruppe. | nur dieses Gerät | Gerät, Gruppen, Standard |
| Sperren | Regel `\|\|domain^` für das gewählte Ziel. | – | – |
| Freigeben | Regel `@@\|\|domain^` für das gewählte Ziel; gibt dort auch Dienste und Länder frei. | – | – |

## Einstellungen: Empfang

Schritt 1: wie und auf welchen Adressen Rhiza Anfragen annimmt. Gespeichert wird alles mit „Konfiguration speichern“ unten auf der Seite; neue Adressen und Ports gelten sofort (Rhiza bindet neu). Ändert sich ein Port, starten die Helfer-Prozesse neu, der Hauptprozess läuft weiter.

### Server – DNS (einfach)

Einfaches DNS über UDP und TCP lässt sich nicht ganz abschalten.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| DNS (einfach) – Schalter | Einfaches DNS an/aus. Bleibt an, bis DoH, DoT oder DoQ laufen – sonst wäre Rhiza nicht mehr erreichbar. | an | an / aus |
| Protokoll UDP | Nimmt Anfragen über UDP an. Fast alle Geräte fragen über UDP. | an | an / aus; UDP oder TCP muss an bleiben |
| Protokoll TCP | Nimmt Anfragen über TCP an. Nötig für große Antworten (nach TC-Bit) und für manche Werkzeuge. Aus = Geräte bekommen gekürzte Antworten nicht über TCP nach. | an | an / aus |
| Port (UDP) | Port für UDP. Leer = Port aus `listen` der Datei. Auf einem Rechner mit einem anderen DNS-Dienst auf 53 zum Testen z. B. 5300. Darf bei eingeschaltetem DoQ nicht gleich dem DoQ-Port sein. | leer (= Datei) | 1–65535 |
| Port (TCP) | Port für TCP, getrennt von UDP einstellbar. Leer = Port aus der Datei. Darf bei eingeschaltetem DoT oder DoH nicht gleich deren Port sein. | leer (= Datei) | 1–65535 |
| Adressen | IP-Adressen oder Netze, auf denen Rhiza lauscht. Ein Netz (z. B. 192.0.2.0/24) steht für alle eigenen Adressen darin und muss mindestens eine davon enthalten. 127.0.0.1 kommt immer dazu, außer bei 0.0.0.0 bzw. ::. Eine Adresse, die es auf dem Rechner nicht gibt, wird mit „nicht nutzbar“ abgelehnt, dann bleibt alles wie vorher. Multicast-Adressen gehen nicht. Knopf „Wie in der Konfiguration“ = wieder `listen` aus der Datei. (`tls.plain_hosts`) | leer (= `listen` der Datei) | IPv4, IPv6, Netze; 0.0.0.0 / :: = alle |

### Server – DoH, DoT, DoQ

Die drei verschlüsselten Server haben dieselben Felder. Sie brauchen einen Servernamen und ein gültiges Zertifikat mit passendem Schlüssel; sonst lässt sich der Schalter nicht speichern.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| DNS-over-HTTPS (DoH) | DoH nach RFC 8484, Pfad `/dns-query`, Client-ID im Pfad `/dns-query/id` oder im Servernamen. HTTP/2 und HTTP/1.1. | aus | an / aus |
| DNS-over-TLS (DoT) | DoT über TCP. Für Android „Privates DNS“ und Apple-Profile (Apple nur Port 853). Client-ID als erstes Label im Servernamen. | aus | an / aus |
| DNS-over-QUIC (DoQ) | DoQ über UDP (RFC 9250). Nur, wenn das Paket aioquic da ist. | aus | an / aus |
| Port (DoH) | Port für DoH. Auf der OPNsense belegt die Oberfläche 443; deshalb von außen 443 auf diesen Port weiterleiten. Darf nicht gleich dem DoT-Port sein. | 8443 | 1–65535 |
| Port (DoT) | TCP-Port für DoT. | 853 | 1–65535 |
| Port (DoQ) | UDP-Port für DoQ. | 853 | 1–65535 |
| Adressen | Wie bei DNS (einfach). Leer = dieselben Adressen wie DNS (einfach). Beim Speichern prüft Rhiza, ob sich der Port dort binden lässt. Knopf „Wie DNS (einfach)“. | leer | IPs, Netze |
| Zugriff von | Nur diese Absender-Netze dürfen diesen Server nutzen, z. B. 198.51.100.0/24 für einen Tunnel. Leer = alle. Knopf „Alle zulassen“. | leer (= alle) | Netze, IPs |

### Antworten mit Adressen

Gilt für alle Geräte und alle Server und wirkt ganz vorn, noch vor den Umschreibungen. Die betroffenen Anfragen erscheinen nicht im Query-Log und nicht in der Statistik.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| IPv4 (A) | Aus = jede A-Anfrage bekommt eine leere Antwort (NOERROR ohne Adresse, mit SOA). Danach erreicht fast kein Gerät mehr etwas. | an | an / aus |
| IPv6 (AAAA) | Aus = leere Antwort auf AAAA. Für Netze ohne IPv6: Geräte nehmen sofort IPv4 und fragen nicht nach. | an | an / aus |

### Servername

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Servername | Name, unter dem DoT/DoH/DoQ erreichbar sind, z. B. dns.example.de. Muss im Zertifikat stehen. Client-IDs hängen davor: `handy.dns.example.de`. Für Client-IDs braucht das Zertifikat `*.dns.example.de`, sonst warnt die Seite. | leer | gültiger Domainname |

### Client-IDs

Eine Client-ID gibt einem Gerät unterwegs dieselbe Gruppe, dieselben Filter und Zeiten wie zu Hause. DoT/DoQ: `id.servername`, DoH: `/dns-query/id`. Im Query-Log steht dann die Client-ID statt der IP.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Client-ID | Kennung des Geräts. „Zufall“ hängt 16 zufällige Zeichen an den Namen (schwer zu erraten). „Kopieren“ legt darunter eine neue Zeile mit gleichen Einstellungen und neuer Zufalls-ID an. | – | a–z, 0–9, -; 1–63 Zeichen; keine doppelt |
| Gruppe | Gruppe, deren Ausnahmen, Zeiten und eigene Regeln für diese ID gelten – statt der Zuordnung nach IP. | – | vorhandene Gruppe |
| Einstieg | „nach 2 (öffentlich)“: ohne Umschreibungen und eigene Einträge, das Gerät bekommt öffentliche Adressen. „vor 2 (wie zu Hause)“: mit Umschreibungen und eigenen Einträgen. „zu Hause wie Port 53, sonst nach 2“: kommt die Anfrage aus einem der Heimnetze, gilt alles wie bei Port 53 (auch Gruppe nach IP), sonst „nach 2“. | nach 2 | drei Werte |
| Heimnetz | Nur beim Einstieg „zu Hause wie Port 53, sonst nach 2“: Netze, die als zu Hause gelten. Pflicht bei diesem Einstieg. | 192.168.0.0/16 | Netze |
| Bemerkung | Freitext für dich. | leer | bis 200 Zeichen |
| Apple-Profil | Öffnet den Dialog für ein .mobileconfig-Profil dieser ID (siehe unten). | – | – |
| Nur diese Client-IDs zulassen (andere werden abgelehnt) | Von außen gehen dann nur eingetragene IDs; ohne oder mit fremder ID antwortet Rhiza REFUSED mit EDE 18. Aus dem Heimnetz (Absender in „Erlaubte Netze“) gilt eine Anfrage ohne ID weiter wie Port 53. | aus | an / aus |
| Ohne Client-ID von außen: Einstieg | Wie eine Anfrage ohne ID von außen behandelt wird: Standard-Gruppe mit diesem Einstieg. Ausgeblendet, wenn nur bekannte IDs zugelassen sind. | nach 2 | nach 2 / vor 2 |

### Geräte im Heimnetz ohne Schritt 2

Für Geräte, die echte öffentliche Antworten brauchen, z. B. einen Cache-Proxy, auf den eine Umschreibung zeigt (sonst fragt er sich selbst). Filter, Dienste und Zeiten gelten weiter. Eine Client-ID mit eigener Zuordnung geht vor.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| IP | Gerät, das ohne Umschreibungen, eigene Einträge und Unbound-Overrides auflöst. Frei eintippbar, auch wenn das Gerät noch nie gefragt hat. | – | IPv4 / IPv6, keine doppelt |
| Bemerkung | Freitext. | leer | Text |

### Echter Absender

Für Geräte, die von unterwegs über einen Server mit fester Adresse kommen. Dort läuft ein kleiner Docker-Dienst (`contrib/vps`), der in der Verbindungsliste des Kerns mitliest und Rhiza meldet, wer hinter der Tunnel-Adresse steckt. Installation Schritt für Schritt: Anhang „Echter Absender“. Nur Anzeige: Gruppen, Sperren und erlaubte Netze ändern sich nicht.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Echten Absender annehmen | An: die Adresse `/api/rhiza/absender` nimmt Meldungen an. Aus: es gibt sie nicht (404), auch nicht mit richtigem Schlüssel. Rhiza ordnet die Meldungen zu und schreibt Adresse und Port ins Abfrageprotokoll. Ist „Client-IP anonymisieren“ an, wird auch diese Adresse gekürzt und der Port weggelassen. Meldet sich der Dienst 45 s nicht oder ist die Zuordnung unsicher, bleibt das Feld leer. | aus | an / aus |
| Schlüssel erzeugen | Schlüssel für den Dienst. Er wird nur einmal angezeigt, Rhiza speichert nur eine Prüfsumme. Er kann nur melden, und nur für die Adresse, von der die Meldung kommt. Ein neuer Schlüssel macht den alten ungültig. | – | – |

### Zertifikat und Privater Schlüssel

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Pfad zur Datei | Zertifikat (mit Kette) bzw. Schlüssel als Datei. Erlaubt nur unter `/var/etc/acme-client/`, `/usr/local/etc/` und dem Datenordner, weil Rhiza als root läuft. Rhiza prüft jede Minute, ob sich die Datei geändert hat, und übernimmt eine Erneuerung (z. B. vom ACME-Plugin) ohne Neustart. | leer | Pfad, Datei bis 1 MB |
| Inhalt einfügen | PEM-Text direkt einfügen. Rhiza legt ihn als `tls/fullchain.pem` bzw. `tls/privkey.pem` im Datenordner ab (0600); auf der OPNsense zusätzlich in der config.xml. | leer | PEM |

Die Seite zeigt danach Kette, Aussteller, gültig bis, Hostnamen und ob der Schlüssel passt.

### Zertifikat von einer Freigabe holen (SMB)

Holt Zertifikat und Schlüssel regelmäßig von einer Windows- oder Samba-Freigabe. Nur SMB 3.1.1 und immer verschlüsselt (AES); ohne Verschlüsselung oder bei Gast-Anmeldung bricht Rhiza ab. Übernommen wird nur, was die Prüfung besteht (Kette, Schlüssel passt, Servername); bei Fehlern bleibt das laufende Zertifikat. „Speichern“ holt bei eingeschaltetem Schalter sofort, „Jetzt holen“ ebenso.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Schalter | Holen an / aus. Zum Einschalten müssen Server, Freigabe, Benutzer und Passwort gesetzt sein. | aus | an / aus |
| Server | Name oder IP des Dateiservers, z. B. 192.0.2.20. | leer | Name / IP |
| Freigabe | Name der Freigabe, z. B. `letsencrypt`. | leer | Text |
| Zertifikat (Datei in der Freigabe) | Pfad des Zertifikats in der Freigabe. | fullchain.pem | Pfad |
| Schlüssel (Datei in der Freigabe) | Pfad des privaten Schlüssels in der Freigabe. | privkey.pem | Pfad |
| Benutzer | Benutzer mit Leserecht. | leer | Text |
| Passwort | Wird nie angezeigt. Leer lassen = altes behalten. | leer | bis 256 Zeichen |
| Domäne/Arbeitsgruppe (optional) | Nur wenn der Server sie verlangt. | leer | Text |
| Prüfen alle | Abstand zwischen zwei Abrufen. | 15 min | 5 / 15 / 30 / 60 min, 6 h, 24 h |

### OPNsense-Oberfläche

Nur auf der OPNsense mit dem Plugin. Das Zertifikat dieser Seite gilt dann auch für die Weboberfläche der OPNsense, und der Browser warnt nicht mehr. Die Karte nennt die Adressen, über die das klappt: Namen der OPNsense, die im Zertifikat stehen. Fehlt der Name, unter **System → Einstellungen → Verwaltung** bei „Alternative Hostnamen“ eintragen; im Heimnetz muss er auf die Firewall zeigen. Über die IP-Adresse warnt der Browser weiter.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Zertifikat auch für die OPNsense-Oberfläche | An: Rhiza trägt Zertifikat und Schlüssel in den Zertifikatsspeicher ein (Eintrag „Rhiza: Weboberfläche (automatisch)“), wählt ihn für die Weboberfläche aus und startet nur diese neu. DNS und Internet laufen weiter. Jede Erneuerung folgt binnen einer Minute im selben Eintrag. Vorher prüft Rhiza Kette, Schlüssel, Ablauf und Namen, nachher, ob die Oberfläche antwortet; sonst kommt das alte Zertifikat von selbst zurück. Wählst du in der OPNsense selbst ein anderes, lässt Rhiza es so. Aus: Das frühere Zertifikat wird wieder eingestellt und Rhizas Eintrag gelöscht, außer etwas anderes benutzt ihn. | aus | an / aus |

### Apple-Profil (Dialog)

Erzeugt eine .mobileconfig für iPhone, iPad oder Mac mit der Client-ID der Zeile. Das Profil ist signiert, wenn ein Zertifikat hinterlegt ist; der Download gilt 10 Minuten. Die Eingaben merkt sich Rhiza je Client-ID; „Vorhandenes Profil laden“ liest eine alte Datei wieder ein.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Gerät | iPhone / iPad oder Mac. Mac-Profile heißen `…-NUR-MAC.mobileconfig`; auf iPhone/iPad dürfen sie nicht installiert werden. | iPhone / iPad | iPhone / iPad, Mac |
| Art | DoT (Port 853) oder DoH. | – | DoT, DoH |
| Server-Adressen (optional) | Feste IP-Adressen des Servers, mit Komma. Leer = das Gerät löst den Servernamen selbst auf. | leer | IP-Adressen |
| DoH-Port von außen | Nur bei DoH: Port in der Adresse `https://servername:port/dns-query/id`. | 443 | 1–65535 |
| Ausgenommene WLANs | In diesen WLANs ist das Profil aus (dann Port 53). Nur mit ausgeschalteter iOS-Einstellung „Verbindungshilfe verwenden“ sinnvoll. | leer | SSIDs |
| Ausgenommene Domains | Diese Domains fragt das Gerät nicht verschlüsselt. | leer | Domains |
| Heimnetz erkennen: DNS-Server | Zusammen mit der Suchdomain: im Netz mit diesem DNS-Server ist das Profil aus (WLAN und Kabel). | leer | IP |
| Heimnetz erkennen: Suchdomain | Suchdomain, die der DHCP-Server zu Hause verteilt. | leer | Domain |
| Verschlüsselt über | Auf welchen Verbindungen das Profil gilt. | WLAN, Mobilfunk, Ethernet an | je an / aus |
| Nicht abschaltbar (nur betreute Geräte) | Nutzer kann das Profil nicht ausschalten. Wirkt nur auf betreuten Geräten. | aus | an / aus |

## Einstellungen: Umschreibungen

Schritt 2: eigene Antworten, vor Zeitfilter, Filtern und Cache. Eine Umschreibung antwortet mit TTL 60. Vorrang: genauer Name vor Platzhalter (längster zuerst), je Name Gerät vor Gruppe/Standard vor „Alle Geräte“. Je Name und Ziel gibt es nur einen Eintrag. Overrides der OPNsense und `[[local]]` aus der Datei erscheinen unter „Aus OPNsense und Konfiguration“ nur zum Lesen.

### Eigene Umschreibungen

Die Liste der Umschreibungen aus der Oberfläche (Seite „Lokale Umschreibungen“). Oben steht, wie viele aktiv sind.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Aktiv (Schalter) | Schaltet die Umschreibung sofort an oder aus, ohne den Dialog zu öffnen. Eine ausgeschaltete Zeile erscheint blass. | an | an / aus |
| Name | Name oder Platzhalter `*.example.de`. | – | – |
| Antwort | IP-Adressen, Ziel-Name (CNAME) oder „Normal auflösen“. | – | – |
| Für wen (Spalte) | Alle Geräte, Standard, Gruppen oder Geräte, für die die Zeile gilt. | – | – |
| Bemerkung (Spalte) | Freitext aus dem Dialog. | – | – |
| Bearbeiten | Öffnet den Dialog mit dieser Zeile. | – | – |
| Löschen | Löscht die Zeile nach Rückfrage. | – | – |
| Umschreibung hinzufügen | Öffnet den leeren Dialog. | – | – |

### Umschreibung (Dialog)

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Name | Genau dieser Name, oder `*.example.de` für alle Namen darunter (nicht für example.de selbst). | – | Domainname, optional `*.` |
| Antwort: IP-Adresse(n) | Antwortet mit diesen Adressen, A oder AAAA je nach Art. Fragt ein Gerät einen anderen Typ, gibt es eine leere Antwort. | – | 1–20 IPv4/IPv6 |
| Antwort: Anderer Name (CNAME) | Antwortet mit einem CNAME; das Ziel wird normal aufgelöst (mit Filtern). Darf nicht auf sich selbst zeigen. | – | Domainname |
| Antwort: Normal auflösen | Echte Antwort, auch an Overrides und `[[local]]` vorbei. Für einzelne Geräte, die eine allgemeine Umschreibung nicht bekommen sollen. Filterregeln gelten dann wieder. | – | – |
| Für wen | „Alle Geräte“ oder „Nur für bestimmte Gruppen oder Geräte“ (Standard, Gruppen, Geräte, auch eine frei eingetippte IP; mehrere möglich). | Alle Geräte | – |
| Bemerkung | Freitext. | leer | bis 200 Zeichen |
| Aktiv | Aus = Eintrag bleibt gespeichert, wirkt aber nicht. | an | an / aus |

### Testen

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Name | Name, der geprüft wird. Zeigt, welche Umschreibung greift, ohne aufzulösen. | – | Domainname |
| Gerät (IP) | Für welches Gerät geprüft wird (Gruppe und Vorrang werden mitgerechnet). | leer | IP |

### Aus OPNsense und Konfiguration

Aufklappbar, nur lesen: Host-Overrides der OPNsense (Unbound) und `[[local]]` aus der Datei. Daneben steht, wie viele DHCP-Namen aus Kea dazukommen. Eigene Umschreibungen gehen vor; mit „Normal auflösen“ lässt sich ein Eintrag für einzelne Geräte aufheben.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Übernommene Einträge durchsuchen | Filtert die Liste nach Name oder Wert. Erst ab mehr als 10 Einträgen zu sehen. | leer | Text |
| Name (Eintrag) | Name des Eintrags. | – | Domainname |
| Typ (Eintrag) | Art des Eintrags. | – | A, AAAA, CNAME, MX, TXT, PTR … |
| Wert | Antwort des Eintrags. | – | Adresse, Name, Text |
| Herkunft | Woher der Eintrag kommt (OPNsense-Override oder Konfiguration), dazu „außer …“ bzw. „nur …“ für Geräte, für die er nicht bzw. allein gilt. | – | Text |

## Einstellungen: Zeitfilter

Schritt 3: in diesen Zeiten ist das Internet für das Ziel gesperrt. Es gibt hier kein „Alle Geräte“. Passen mehrere Zeilen (Standard, Gruppe, Gerät), zählen alle. Die Uhrzeit kommt aus `timezone` der Datei, sonst aus der Systemzeit; die Seite zeigt, welche gilt. „Sperre aus“ schaltet auch den Zeitfilter ab. Status im Query-Log: „Sperrzeit“.

### Sperrzeiten

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Für wen | Standard (Geräte ohne Gruppe), eine Gruppe oder ein Gerät (IP). | – | Standard, Gruppe, Gerät |
| Tage | Einzeln anklickbar, „täglich“ = alle. Mindestens ein Tag. | – | Mo–So |
| von – bis | Vier Auswahllisten (Stunde : Minute – Stunde : Minute). „bis“ muss nach „von“ liegen; eine Zeile gilt innerhalb eines Tages, über Mitternacht = zwei Zeilen. 23:59 bedeutet Tagesende und wird als 24:00 gespeichert. Zeilen desselben Ziels dürfen sich am selben Tag nicht überschneiden. | – | 0:00–23:59 |
| + weitere Zeit | Neue Zeile; übernimmt das Ziel der letzten Zeile. | – | – |

### Während der Sperrzeit

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Heimnetz bleibt erreichbar | An = eigene Einträge, DHCP-Namen, lokale Zonen und Forward-Zonen gehen weiter, nur das Internet ist gesperrt. Aus = alles außer Umschreibungen bekommt 0.0.0.0. | an | an / aus |

## Einstellungen: Filter

Schritt 4: Filterlisten und eigene Regeln in AdGuard-Schreibweise. Alles Gesperrte gilt für alle; ausgenommen wird gezielt (Spalte „Ausnahmen“). Nach Änderungen an Listen baut Rhiza den Filter im Hintergrund neu; bis dahin gilt der alte.

### Domain prüfen

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Domain | Zeigt, ob und von welcher Regel und Liste der Name gesperrt würde. Eine Umschreibung erscheint als „… geht vor Filterregeln“. | – | Domainname |
| Client-IP | Prüft für ein bestimmtes Gerät (Gruppe, Ausnahmen, eigene Regeln je Gerät). | leer | IP |

### Eigene Regeln je Gruppe und Gerät

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Für | Standard, eine Gruppe oder ein Gerät. | Standard | – |
| Regeln | Regeln nur für dieses Ziel. Vorrang: Gerät vor Gruppe bzw. Standard vor Listen vor Diensten. `@@\|\|x.de^` hier gibt auch Dienste und Länder frei. Im Query-Log steht „Eigene Regel (Gruppe Kinder)“. | leer | AdGuard-Regeln, bis 256 KB |

### DNS-Blocklisten

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Aktiviert | Liste an / aus, ohne sie zu löschen. | an | an / aus |
| Name | Anzeigename; steht auch im Query-Log als Sperrgrund. | – | Text |
| Adresse | Adresse der Liste. Über die Oberfläche nur http/https (keine Dateipfade). Listen über 50 MB und HTML-Seiten verwirft Rhiza. | – | http(s)-URL |
| Ausnahmen | Gruppen und Geräte, für die diese Liste nicht gilt. | keine | – |
| Blocklisten auswählen | Katalog (Allgemein, Weitere, Regional, Sicherheit); mehrere auf einmal = ein Neuaufbau. | – | – |
| Eigene Liste hinzufügen | Name und Adresse einer Liste, die nicht im Katalog steht. | – | – |
| Nach Updates suchen | Lädt alle Listen sofort neu. Sonst nach „Filterlisten erneuern“ (Menüpunkt Einstellungen). | – | – |

Listen aus der Datei (`filter_lists`) erscheinen mit Quelle „Konfiguration“ und lassen sich hier nicht ändern.

### Eigene Regeln

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Eigene Regeln | Ein Textblock für alle Geräte. Beim Speichern geprüft, Warnungen kommen zurück. Beispiele: `\|\|example.com^` sperrt mit Unterdomains, `@@\|\|example.de^` gibt frei, `\|\|ads.example.com^$important` schlägt Freigaben aus Listen. Eine Regel mit unbekanntem Modifikator wird ganz ignoriert. | leer | AdGuard-Regeln, bis 2 MB |

## Einstellungen: Gesperrte Dienste

Schritt 5: ganze Dienste (z. B. YouTube, TikTok) über AdGuards Dienste-Liste. `@@` in den Filterregeln geht vor. Ein Dienst, der neu in AdGuards Liste kommt, ist sofort gesperrt (Markierung „neu“ 30 Tage); freigeben geht bewusst in der Oberfläche. Die Liste lädt Rhiza nach „Dienste-Liste erneuern“ (Menüpunkt Einstellungen).

### Kategorien (Hersteller, Künstliche Intelligenz, CDN, Dating, Glücksspiel und Wetten, Spiele, Webhosting, Messaging, Datenschutz-Tools, Einkaufen, Soziale Netzwerke, Softwareentwicklung, Streaming-Dienste)

Je Kategorie eine Karte mit einer Kachel je Dienst. In der Überschrift steht, wie viele Dienste der Kategorie gesperrt sind; oben auf der Seite die Summe. Jede Änderung speichert Rhiza nach einer halben Sekunde selbst („gespeichert · n gesperrt“). „Alle sperren“ und „Alle entsperren“ oben rechts gelten für alle Kategorien.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Schalter je Dienst | Dienst für alle Geräte sperren. | frei (neue Dienste: gesperrt) | an / aus |
| alle sperren / alle entsperren | Je Kategorie und für alle. | – | – |
| frei / gesperrt | Zustand des Dienstes unter seinem Namen. Beim Darüberfahren zeigt die Kachel, wie viele Regeln der Dienst hat. | – | frei, gesperrt |
| neu | Der Dienst ist seit höchstens 30 Tagen in AdGuards Liste und wurde dabei automatisch gesperrt. Der Hinweis nennt das Datum. | – | – |
| auch in Konfig | Der Dienst steht zusätzlich in `[[blocked_services]]` der Datei, einzeln oder über seine Kategorie (Karte „Aus der Konfiguration“). | – | – |
| Zeiten: n ▸ | Klappt in der Kachel die Zeiten auf, in denen der Dienst frei ist (siehe „Zeiten (je gesperrtem Dienst)“); „Zeiten: keine“, wenn es keine gibt. Nur bei gesperrten Diensten. | keine | – |
| Ausnahmen: … | Gruppen und Geräte, für die der Dienst frei ist. Nur bei gesperrten Diensten. | keine | – |
| + Eigener Dienst | Nur in der Kategorie „Hersteller“: legt einen eigenen Dienst an (siehe „Eigener Dienst“). | – | – |
| n Domains · bearbeiten | Nur bei eigenen Diensten: öffnet den Dialog mit Name und Domains. | – | – |

### Zeiten (je gesperrtem Dienst)

„Zeiten: n“ klappt in der Kachel auf. In diesen Zeiten ist der Dienst frei. Reihenfolge: frei, dann Ausnahme (Gerät, Gruppe), dann Zeit (Gerät, Gruppe), sonst gesperrt. Eine Ausnahme ist immer frei; Zeiten schränken sie nicht ein.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Für wen | Alle Geräte, Standard, Gruppe oder Gerät. | – | – |
| Tage | Wie beim Zeitfilter. | – | Mo–So, täglich |
| von – bis | Wie beim Zeitfilter (bis nach von, 23:59 = Tagesende, keine Überschneidung je Ziel und Tag). | – | 0:00–23:59 |

### Eigener Dienst

Für Hersteller-Namen, die in keiner Liste stehen. Ein neuer eigener Dienst ist erst einmal frei und wird nie automatisch gesperrt. Löschen nimmt Sperre und Zeiten mit.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Name | Anzeigename, muss eindeutig sein. | – | 1–60 Zeichen |
| Domains – eine je Zeile, gilt mit Unterdomains | `example.com` wird zu `\|\|example.com^`. AdGuard-Regeln gehen auch. Zeilen mit `#` oder `!` sind Kommentare. | – | 1–500 Einträge |

### Umgehungsschutz

Damit Sperren nicht über einen eigenen DNS-Weg des Geräts ausgehebelt werden. Die drei Punkte beantwortet Rhiza immer lokal; abschalten lässt sich das nur gemeinsam unter Menüpunkt Einstellungen → „Schutz“ → „Umgehungsschutz“. Im Query-Log steht dafür der Status „Umgehungsschutz“.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Firefox-DoH abschalten | Antwortet auf den Kanarienvogel `use-application-dns.net` so, dass Firefox sein eingebautes DoH nicht einschaltet. | an | – |
| iCloud Private Relay abschalten | Beantwortet `mask.icloud.com` und `mask-h2.icloud.com` mit „gibt es nicht“; Apple-Geräte nutzen Private Relay dann in diesem Netz nicht. | an | – |
| Designated Resolvers (RFC 9462) | `resolver.arpa` bekommt eine leere Antwort (NODATA); Geräte finden so keinen verschlüsselten Ersatz-Resolver (DDR). | an | – |

### Aus der Konfiguration

Nur zu sehen, wenn die Datei `[[blocked_services]]` enthält. Nur lesen; ändern geht in der Datei.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Gesperrte Dienste der Datei | Je Block die Dienste bzw. Kategorien (`group:x`), darunter „für alle“ oder die Geräte (`clients`) und „mit Zeitplan“, wenn `pause` gesetzt ist. | – | Text |

## Einstellungen: Auflösung

Schritt 6: woher die Antwort kommt. Ein Klick auf die Art schaltet sofort um; alles andere gilt erst mit „Anwenden“. Den Cache leert Rhiza nur, wenn sich der Weg ändert: Art oder Upstream-Server = ganzer Cache, eine Domain-Regel = nur dieser Zweig, Timeout/Verteilung/Fallback/Bootstrap = nichts. Die Seite zeigt nur die Felder, die die gewählte Art braucht.

### Art der Auflösung

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Ab Root (eigene Rekursion) | Rhiza fragt selbst ab den Root-Servern. Kein Provider-Resolver dazwischen. Beim Umschalten hierher: sofort Priming und Selbsttest. | gewählt | – |
| Weiterleiten an Upstream-DNS-Server | Rhiza fragt die eingetragenen Server. Kein Priming und kein Selbsttest. Der Rebind-Schutz gilt für die Standard-Upstreams. | – | – |

### Upstream-DNS-Server

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Upstream-DNS-Server | Ein Server je Zeile. Beim Weiterleiten mindestens einer. Schreibweise siehe unten. | leer | Server-Zeilen |
| Verteilung | „Lastverteilung“: zufällig, gewichtet nach gemessener Antwortzeit, Server mit Fehlern in Folge seltener. „Parallele Anfragen“: alle gleichzeitig, die schnellste Antwort gilt. | Lastverteilung | zwei Werte |
| Fallback-DNS-Server | Wird gefragt, wenn kein Upstream antwortet. | leer | Server-Zeilen |
| Bootstrap-DNS-Server | Löst die Namen der Upstream-Server auf (z. B. `dns.example.net` bei DoT). Leer = Rhiza löst sie selbst ab Root auf. | leer | nur IP-Adressen (UDP/TCP) |

Schreibweise je Zeile:

```
192.0.2.53              UDP, Port 53
192.0.2.53:5353         UDP, anderer Port
udp://192.0.2.53        UDP
tcp://192.0.2.53        TCP
tls://dns.example.net   DoT, Port 853
https://dns.example.net/dns-query   DoH, Port 443
h3://dns.example.net/dns-query      DoH über HTTP/3
quic://dns.example.net  DoQ, Port 853
# Kommentar
```

`sdns://` und `[//]` kennt Rhiza nicht.

### Domain-Regeln

Gelten in beiden Arten, auch bei „Ab Root“. Die genaueste Domain gewinnt.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Domain-Regeln | Eine Regel je Zeile, z. B. `[/example.lan/]192.0.2.1` (diese Domain an diesen Server), `[/*.example.lan/]192.0.2.1` (nur Unterdomains), `[/example.de/]#` (für diese Domain den Standard-Weg nehmen). Mehrere Domains: `[/a.lan/b.lan/]192.0.2.1`. | leer | Regel-Zeilen |

Fehler in Feldern, die bei der gewählten Art ruhen, verhindern das Speichern nicht.

### Prüfen und anwenden

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Timeout je Server (Sekunden) | So lange wartet Rhiza auf einen Upstream, dann der nächste bzw. Fallback. | 3 | 0,5–30 (Schritt 0,5) |
| Name zum Testen | Für „Server testen“ und „Über Rhiza abfragen“. | example.com | Domainname |
| Server testen | Fragt jeden Server direkt, zeigt Zeit und Antwort. Schreibt nicht in den Cache. | – | – |
| Über Rhiza abfragen | Fragt wie ein Gerät durch alle Schritte und nennt, welcher Schritt geantwortet hat. | – | – |
| Anwenden | Speichert die Felder. | – | – |

### Root-Server

Nur bei „Ab Root“. Oben der Schalter, ob Rhiza die Root-Liste als Kopie hält oder die Root-Server fragt. Die Tabelle darunter zeigt, wie schnell die 13 Root-Server gerade antworten – gemessen von dem Rechner, auf dem Rhiza läuft, je eine Frage. „Antwort nicht echt“ heißt: Es hat jemand anderes geantwortet, Port 53 wird wohl abgefangen.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Root-Liste lokal halten | Rhiza holt die Liste aller Endungen (.de, .com …), prüft Signatur und Prüfsumme und schlägt dann selbst nach, statt Root zu fragen. Läuft weiter, wenn Root nicht erreichbar ist; Tippfehler bei der Endung bleiben im Haus. Selbsttest und Start fragen Root weiterhin. | aus | an, aus |
| Neu holen | Wie oft die Liste neu geholt wird. Klappt es nicht, versucht Rhiza es alle 30 Minuten wieder; die alte Kopie gilt so lange weiter, höchstens 7 Tage ab dem Holen. Danach fragt Rhiza wieder Root. | jeden Tag | alle 6 Stunden – alle 6 Tage |
| Jetzt holen | Holt und prüft die Liste sofort (dauert einige Sekunden, DNS läuft weiter). | – | – |
| Neu messen | Fragt alle 13 Root-Server noch einmal. | – | – |

## Einstellungen: Weltkarte

Schritt 7: Länder-Sperre nach der Adresse der Antwort. Braucht `geoip_file` in der Datei (DB-IP City Lite, Rhiza lädt sie monatlich selbst). Private Adressen haben kein Land.

### Ansicht: Erdkugel live, DNS-Server, Antwort-Ziele

Die drei Knöpfe oben rechts. Die zuletzt gewählte Ansicht merkt sich der Browser.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Erdkugel live | Drehbare Erdkugel: wohin Anfragen gerade gehen. Beim Öffnen läuft die letzte Stunde als Rückblick ab, danach kommt alle 1,5 Sekunden Neues dazu. | gewählt | – |
| DNS-Server | Wen Rhiza in den letzten 24 h gefragt hat (Nameserver und Upstreams), mit Anycast-Prüfung über die gemessene Laufzeit. | – | – |
| Antwort-Ziele | Wohin sich die Geräte in den letzten 24 h verbinden: erste Adresse jeder beantworteten Anfrage. Ohne Laufzeitmessung, es gilt der Ort laut Datenbank. | – | – |

### Erdkugel live

Ziehen dreht die Kugel, das Mausrad zoomt, ein Doppelklick springt zum Standort. Ohne Standort gibt es keine Bögen.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Erdkugel | Bogen vom Standort zum Ziel, Einschlag am Ziel. Gesperrte Länder sind orange. | – | – |
| Antwort-Ziel | Bögen zu den Adressen der Antworten zeigen oder ausblenden. | an | an / aus |
| Nameserver (Anycast in der Nähe = Ring am Standort) | Bögen zu den gefragten Nameservern zeigen oder ausblenden. Ein Server, dessen Laufzeit den Datenbank-Ort widerlegt, erscheint als Ring am Standort. | an | an / aus |
| abgefangen – Land gesperrt | Orangener Einschlag in der Mitte des gesperrten Landes, wenn die Länder-Sperre eine Antwort abfängt. | an | an / aus |
| gesperrtes Land | Nur Legende: Farbe der gesperrten Länder. | – | – |
| dreht sich | Kugel dreht sich von selbst. Aus, wenn das System „Bewegung reduzieren“ meldet. | an | an / aus |
| Zähler unter der Erdkugel | Seit dem Öffnen: Antwort-Ziele, Fragen an Nameserver, abgefangen (Land gesperrt), davon Anycast in der Nähe. | – | Zahlen |

### Gerade eben

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Liste Gerade eben | Die letzten 40 Ereignisse, neueste oben. Antwort-Ziel: Name, Ort und Land, Adresse, Gerät, Uhrzeit. Nameserver: Adresse, Ort oder „Anycast in der Nähe“, Laufzeit oder „keine Antwort“. Abgefangen: Name, gesperrtes Land, Gerät. | – | bis 40 |

### Kennzahlen (DNS-Server, Antwort-Ziele)

Die Kacheln oben in den Ansichten DNS-Server und Antwort-Ziele, je Anteil der letzten 24 h.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| In Deutschland | Anteil der Anfragen nach draußen bzw. der Verbindungsziele in Deutschland. | – | % |
| In der EU | Anteil in der EU, Deutschland eingeschlossen. | – | % |
| Außerhalb der EU | Anteil außerhalb der EU, darunter der Anteil USA. | – | % |
| Anycast in der Nähe | Nur Ansicht DNS-Server: Anteil der Fragen an Server, deren Datenbank-Ort die gemessene Laufzeit widerlegt. | – | % |
| Gesperrte Länder | Zahl der gesperrten Länder, darunter die abgefangenen Versuche. | – | Zahl |
| Ohne Ort | Private oder unbekannte Adressen. Nur zu sehen, wenn es welche gibt. | – | % |

### Welt

Weltkarte mit Punkten je Ort (Größe nach Anteil) und, mit Standort, Bögen von dort. Ein Klick auf ein Land oder einen Punkt wählt das Land für die Karte rechts.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Punkt (Ort) | Ort mit Anteil und Anzahl; der Hinweis zeigt die Server bzw. häufigsten Namen. Ein „Anycast in der Nähe“-Punkt steht für Server, die näher sind als laut Datenbank. | – | – |
| Legende | Standort, Nameserver bzw. Ziel, Anycast nah (nur DNS-Server), gesperrtes Land. | – | – |

### Europa

Ausschnitt Europa der gleichen Daten, mit Ortsnamen ab 2 % Anteil.

### Als Tabelle (Orte)

Aufklappbar unter der Europakarte; dieselben Orte wie auf der Karte.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Ort | Stadt laut Datenbank oder „Anycast in der Nähe“. | – | – |
| Land | Land mit Ländercode. | – | – |
| Anteil | Anteil an allen Anfragen bzw. Antworten. | – | % |
| Anfragen / Antworten | Anzahl in 24 h (DNS-Server: Anfragen, Antwort-Ziele: Antworten). | – | Zahl |
| Server / häufigste Namen | DNS-Server: gefragte Server. Antwort-Ziele: häufigste Namen. | – | Text |

### Standort

Der Standort zeichnet die Bögen und prüft per Laufzeit, ob ein Server wirklich im Land laut Datenbank steht oder ein Anycast-Server in der Nähe ist. Vorrang: Oberfläche, dann `home_*` aus der Datei, sonst keiner.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Manuell: Name | Anzeigename. | Zuhause | bis 60 Zeichen |
| Manuell: Breite (Nord) | Breitengrad; auch per Klick auf die Karte (Europa / Welt). | – | −90 bis 90, nicht 0/0 |
| Manuell: Länge (Ost) | Längengrad. | – | −180 bis 180 |
| Automatisch | Fragt alle 6 h die eigene WAN-Adresse über `home_detect_name` ab und sucht sie in der GeoIP-Datenbank. Zeigt oft den Standort des Providers. | – | – |
| Aus der Oberfläche entfernen | Löscht den Standort; dann gilt die Datei. | – | – |
| ändern / festlegen | Knopf in der Zeile „Standort:“ unter der Überschrift; öffnet den Dialog Standort. Daneben steht, woher der Standort kommt (manuell, aus der Konfiguration, automatisch). | – | – |

### Länder

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Land sperren | Nach dem Cache fliegen Adressen aus diesem Land aus der Antwort. Bleibt keine übrig: 0.0.0.0, Status „Land“. Gilt für alle. Deutschland ist nicht sperrbar (Root- und .de-Server). | keine | ISO-Ländercodes |
| Sperre aufheben | Land wieder frei. | – | – |
| Ausnahmen festlegen | Gruppen und Geräte, für die das Land frei ist. | keine | – |
| Nameserver in gesperrten Ländern nicht fragen | Bei „Ab Root“: Nameserver in gesperrten Ländern werden übergangen, außer eine gemessene Laufzeit zeigt einen Server in der Nähe (braucht Standort). Bleibt keiner, wird der Name gesperrt („Nameserver von x nur in RU“). Gilt für alle, Ausnahmen je Gruppe greifen hier nicht; „Sperre aus“ schaltet es ab. | aus | an / aus |

### Ausgewähltes Land

Rechte Karte: das Land, das auf der Karte oder in der Liste gewählt ist, mit Anteil bzw. „gesperrt“.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Land wählen | Auswahlliste aller Länder; dasselbe wie ein Klick auf die Karte. | – | Länder |
| Kennzeichen | Ländercode, „EU“ bzw. „außerhalb der EU“, Zahl der Anfragen bzw. Antworten. | – | – |
| Orte im Land | Bis zu 6 Orte mit Anteil und Servern bzw. Namen. | – | – |
| Antworten mit Adressen in diesem Land herausfiltern | Zeigt, was „Land sperren“ bewirkt: bleibt keine Adresse übrig, gibt es 0.0.0.0. | – | – |
| Nameserver dort nicht mehr fragen | Zeigt den Stand des Schalters „Nameserver in gesperrten Ländern nicht fragen“; der gilt für alle gesperrten Länder. | – | an / aus |
| Auch in OPNsense sperren | Noch nicht gebaut (GeoIP-Alias der OPNsense); nicht wählbar. | – | – |
| Gesperrt · gilt für alle Geräte | Bei gesperrtem Land: Ausnahmen, Wirkung und abgefangene Versuche in 24 h. | – | – |

Für einige Länder (z. B. USA, Irland, Niederlande) steht vor dem Sperren eine Warnung: dort stehen große Cloud- und CDN-Knoten.

### Gesperrte Länder · gelten für alle

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Gesperrtes Land (Liste) | Alle gesperrten Länder; ein Klick wählt das Land für die Karte „Ausgewähltes Land“. Darunter „ausgenommen: …“, wenn es Ausnahmen gibt. | – | – |
| Versuche | Abgefangene Anfragen in 24 h je Land. | – | Zahl |
| Nameserver übergangen (24 h) | Nur bei eingeschaltetem „Nameserver in gesperrten Ländern nicht fragen“: aufklappbare Liste der übergangenen Server mit Land und Anzahl. | – | Liste |

### Warum Anycast-Server nicht „in den USA“ stehen / Wie genau ist der Ort?

Erklärung unter den Karten. DNS-Server: Rhiza vergleicht den Ort laut Datenbank mit der gemessenen Laufzeit (Glasfaser rund 200 km je Millisekunde); ist der Ort zu weit weg, zählt der Server als „Anycast in der Nähe“. Antwort-Ziele: keine Messung, es gilt der Ort laut Datenbank; große Anbieter stehen dort oft am Firmensitz, der Anteil „außerhalb der EU“ ist daher eher zu hoch. Darunter der Pflicht-Hinweis „IP Geolocation by DB-IP“ mit Stand der Datenbank.

## Einstellungen: Clients & Gruppen

Gesperrtes gilt für alle; Gruppen dienen dazu, gezielt auszunehmen (in Filter, Dienste, Weltkarte, Umschreibungen, Zeitfilter). Geräte ohne Gruppe gehören zu „Standard“.

### Gruppe anlegen

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Name | Name der Gruppe, z. B. „Kinder“. „Standard“ ist reserviert. | – | bis 60 Zeichen |
| Mitglieder – je Zeile eine IP oder ein Netz (genauestes gewinnt) | Wer zur Gruppe gehört. Liegt ein Gerät in mehreren Netzen, gewinnt das genaueste (eine IP schlägt ein VLAN-Netz). | leer | IP, Netz |

### Standard (Gruppenkarte)

Erste Karte oben: alle Geräte ohne eigene Gruppe („alle übrigen“).

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Geräte (Standard) | Zahl der Geräte, die gerade zu Standard gehören. | – | Zahl |
| Gesperrt für alle | Wie viele Listen, Dienste und welche Länder gesperrt sind; Links zu Filter, Dienste und Weltkarte, wo sie eingestellt werden. | – | Text |

### Gruppenkarten (Gruppe bearbeiten)

Je Gruppe eine Karte mit Name, Zahl der Geräte und Mitgliedern. Ein Klick auf die Karte öffnet den Dialog der Gruppe (Name, Mitglieder, „Gruppe löschen“). Ausnahmen und Zeiten werden nicht hier eingestellt, sondern in Filter, Gesperrte Dienste, Weltkarte, Umschreibungen und Zeitfilter.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Mitglieder (Karte) | IPs und Netze der Gruppe, sonst „noch keine Mitglieder“. | – | – |
| Kennzeichen der Gruppe | Was für die Gruppe anders ist: „n Listen ausgenommen“, „n Dienste ausgenommen“, „Länder frei: …“, „eigener Zeitplan“, „Filter aus“; sonst „alles gesperrt wie überall“. Gilt genauso auf der Karte Standard. | – | – |
| Gruppe löschen | Im Dialog: löscht die Gruppe nach Rückfrage. Ihre Geräte gehören danach zu Standard oder einer anderen passenden Gruppe. | – | – |

### Clients

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Gerät oder IP suchen | Filtert die Tabelle nach Name oder IP. | leer | Text |
| Gerät | Gerätename (aus Kea, PTR oder eigenen Einträgen), sonst die IP. Ein Klick zeigt im Query-Log nur dieses Gerät. | – | – |
| Erkannt an | Wie das Gerät seiner Gruppe zugeordnet ist: IP (feste Zuordnung), Subnetz (Mitglied über ein Netz) oder Standard; daneben die IP. | – | IP, Subnetz, Standard |
| Gruppe | Feste Zuordnung dieser IP zu einer Gruppe. „Standard“ entfernt sie. | nach Netz | Gruppen, Standard |
| Zuletzt | Letzte Anfrage des Geräts. | – | gerade eben, vor n min / h / Tagen |
| 24 h | Anfragen der letzten 24 h; ein Klick öffnet das Query-Log für dieses Gerät. | – | Zahl |

### Gerät verbinden

Hinweise, wie Geräte zu Clients werden. Im Heimnetz ist nichts einzustellen: Anfragen kommen mit ihrer echten Quell-IP an.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Feste IP oder DHCP-Reservierung | Das Gerät ist ein eigener Client; die Gruppe wählst du in der Tabelle Clients. | – | – |
| Gruppe des Netzes | Sonst gilt die Gruppe, deren Netz das Gerät enthält (z. B. 192.0.2.0/24 für ein Kinder-VLAN). | – | – |
| Namen automatisch | Gerätenamen kommen aus Kea und den eigenen Einträgen. | – | – |

### Ausnahmen (Dialog)

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Gruppen ausnehmen | Angehakt = für diese Gruppe (oder Standard) gilt die Sperre nicht. Geräte erben die Ausnahme ihrer Gruppe. | keine | Standard, Gruppen |
| Einzelne Geräte ausnehmen | Ausnahme nur für dieses Gerät. | keine | Geräte |

## Einstellungen: Cache

Der Cache ist für alle gleich; alles Gerätebezogene gilt erst danach.

### Wie lange Einträge halten

Neue Werte gelten sofort für neue Einträge; vorhandene behalten ihre Restzeit. Nur neue Ausnahmen von „mindestens“ löschen die passenden Einträge, damit gleich die TTL des Servers gilt.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Normale Antworten: mindestens behalten | Kürzere TTLs der Nameserver werden auf diesen Wert angehoben. Weniger Anfragen nach draußen, dafür geänderte Adressen bis zu dieser Zeit alt. | 0 s | 0 s – 1 Tag |
| Normale Antworten: höchstens behalten | Längere TTLs werden gekürzt. Muss mindestens so groß sein wie „mindestens“. | 1 Tag | 60 s – 7 Tage |
| Ausnahmen von „mindestens“ | Diese Namen behalten die TTL des Servers (auch „gibt es nicht“), z. B. eigene Domain oder DynDNS-Namen. Je Zeile `example.de` (genau), `*.example.de` (darunter), `\|\|example.de^` (beides). Höchst-TTL und Serve-Stale gelten weiter. | leer | Domain-Zeilen |
| „Gibt es nicht“: höchstens behalten | Wie lange NXDOMAIN und leere Antworten gelten. | 1 h | 0 s – 1 Tag |
| Wenn kein Server antwortet: abgelaufene Einträge noch nutzen | Serve-Stale: abgelaufene Einträge bis zu diesem Alter ausliefern, wenn keine frische Antwort kommt (Antwort-TTL dann 30 s). 0 = aus. | 3 Tage | 0 s – 30 Tage |
| Größe: höchstens | Höchstzahl der Einträge. Darüber fliegen die am längsten nicht genutzten. | 200.000 | 1.000 – 2.000.000 |

Zeitfelder haben eine Einheit zur Wahl (Tage, Stunden, Minuten, Sekunden).

### Ebenen

Linke Karte der Cache-Ansicht, Ebene für Ebene ab Root wie bei Technitium. Die gewählte Ebene steht in der Adresse, „Zurück“ im Browser geht.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Name im Cache | Name, zu dem die Ansicht springt, z. B. example.com. Leer = Root. | leer | Domainname |
| Anzeigen | Springt zum eingegebenen Namen. | – | – |
| [neu laden] | Lädt die aktuelle Ebene neu. | – | – |
| .. | Eine Ebene höher. | – | – |
| Labels der nächsten Ebene | Namen direkt unter der aktuellen Ebene mit der Zahl der Einträge darunter; ein Klick geht eine Ebene tiefer. „Keine Einträge darunter.“, wenn es keine gibt. | – | Liste |

### Einträge (`<ROOT>` bzw. gewählter Name)

Rechte Karte: die Einträge genau des gewählten Namens. Die Überschrift zeigt den Namen, ganz oben `<ROOT>`.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Einträge als JSON | Je Eintrag Name, Typ, TTL (Restzeit) und Daten mit Technitiums Feldnamen: rData, glueRecords, nameServerMetadata (SRTT, Proben, Timeouts, 0x20), responseMetadata (antwortender Server, Zone, UDP/TCP, Größe, Laufzeit, lastUsedOn). Ohne DNSSEC-Status. | – | JSON |
| Für genau diesen Namen liegt nichts im Cache | Der Name selbst hat keinen Eintrag; Unterzonen stehen links. | – | – |

### Cache leeren

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Cache leeren | Löscht alles. | – | – |
| Zweig löschen | Löscht den gewählten Namen und alles darunter; auf Root = ganzer Cache. | – | – |

## Einstellungen: Auffällig

Durchsucht das Abfrageprotokoll und die DHCP-Leases nach Ungewöhnlichem und meldet es (Gotify-Ereignis „Auffällig“). Braucht `query_log`. Die erste Durchsicht läuft 5 Minuten nach dem Start und merkt sich nur den Stand. Alle Werte gelten ohne Neustart; „Vorgaben“ setzt sie zurück.

### Auffällig · 7 Tage (Funde)

Die Fundliste oben auf der Seite, neueste zuerst. Gleiche Karte wie in der Übersicht, hier ohne Knopf „Einstellungen“.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Fund (Klick = Query-Log) | Meldungstext, darunter Art, Wochentag und Uhrzeit, bei überwachten Netzen „überwachtes Netz“. Ein Klick öffnet das Query-Log: bei Geräte-Funden mit dem Gerät, sonst mit dem Namen. | – | Text |
| Art des Fundes | fragt oft, scheitert, neues Gerät, neues Gerät (DHCP), Netzwechsel, neues Land, wieder da, gegangen. | – | – |
| ausblenden | Diesen Fund nie wieder melden; er kommt in die Liste „Ausgeblendet“. | – | – |
| jetzt prüfen | Startet die Durchsicht sofort. | – | – |
| Zuletzt geprüft | Uhrzeit der letzten Durchsicht; vorher „Erste Durchsicht 5 min nach dem Start.“ Mit DHCP-Prüfung zusätzlich der Hinweis, dass neue Geräte per DHCP sofort gemeldet werden. | – | Uhrzeit |

### Einstellungen

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Auffällig prüfen | Alles an / aus. | an | an / aus |
| Neues Gerät per DHCP | Neue MAC in den Kea-Leases, sofort gemeldet. Reservierungen gelten als bekannt. Findet auch Geräte, die nie DNS fragen. | an | an / aus |
| Kea prüfen alle | Abstand der DHCP-Prüfung. | 30 s | 10 / 15 / 20 / 30 / 45 / 60 s |
| Gerät wechselt das Netz | Bekannte MAC bekommt eine Adresse in einem anderen Netz. | an | an / aus |
| Wieder da | Gerät in einem überwachten Netz kommt nach einer Pause zurück. | an | an / aus |
| Gegangen + Bilanz | Lease in einem überwachten Netz abgelaufen; mit Dauer, Zahl der Anfragen, gesperrten und häufigsten Namen. | an | an / aus |
| Neues Gerät (DNS) | Neue Client-IP oder Client-ID im Protokoll. | an | an / aus |
| Neues Land | Antwort-Adresse in einem Land, das bisher nicht vorkam. | an | an / aus |
| Fragt sehr oft | Ein Gerät fragt denselben Namen mindestens so oft je Stunde. | 300 | 20 – 100.000 |
| Scheitert oft | Ein Name endet mindestens so oft je Stunde mit SERVFAIL. | 20 | 1 – 100.000 |

Eine ausgeschaltete Art lernt weiter, meldet aber nicht.

### Überwachte Netze

Für Netze, die genauer beobachtet werden sollen, z. B. ein Gäste-WLAN.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Diese Netze genauer ansehen | Netze aus Kea anhaken; „weitere Netze“ für andere. | keine | bis 64 Netze |
| „Wieder da“ nach einer Pause von | Erst nach so vielen Stunden ohne Lease gilt ein Gerät als wieder da. | 2 h | 1 – 168 h |
| Fragt sehr oft | Eigene Schwelle je Stunde für diese Netze. | 60 | 5 – 100.000 |
| Scheitert oft | Eigene SERVFAIL-Schwelle je Stunde für diese Netze. | 5 | 1 – 100.000 |
| Gotify-Priorität | Priorität aller Meldungen aus diesen Netzen (sonst 4). | 8 | 1 – 10 |

### Takt

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Durchsicht alle | Abstand der Durchsicht. Sie sieht immer die letzte Stunde an. | 60 min | 5 / 10 / 15 / 30 min, 1 / 2 / 6 / 24 h |
| Gleichen Fund wieder melden nach | Derselbe Fund kommt frühestens nach so vielen Tagen wieder. | 7 Tage | 1 – 90 Tage |

### Ausgeblendet und Bekannte Geräte

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| ausblenden / wieder zeigen | Einen Fund nicht mehr melden bzw. wieder melden. | – | – |
| vergessen | Gerät aus den bekannten nehmen. Eine vergessene MAC mit Lease wird gleich wieder gemeldet. | – | – |

## Einstellungen: Domain (netcup)

Pflegt die DNS-Einträge einer Domain bei netcup über deren DNS-API. Vor jeder Änderung legt Rhiza eine Sicherung an.

### Zugang (netcup-DNS-API)

Beim Speichern meldet sich Rhiza einmal an; klappt das nicht, wird nichts gespeichert. Schlüssel und Passwort werden nie angezeigt.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Kundennummer | netcup-Kundennummer. | leer | Ziffern, bis 12 |
| API-Key | Aus dem netcup-CCP. | leer | Text |
| API-Passwort | Aus dem netcup-CCP. Leer = altes behalten. | leer | druckbare Zeichen, bis 256 |
| Domains (mehrere mit Komma) | Welche Domains die Seite zeigt. | leer | Domainnamen |

### Zone

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| TTL | Standard-TTL der Zone in Sekunden. | von netcup | 60 – 2.592.000 |
| Refresh | SOA-Refresh in Sekunden. | von netcup | 60 – 2.592.000 |
| Retry | SOA-Retry in Sekunden. | von netcup | 60 – 2.592.000 |
| Expire | SOA-Expire in Sekunden. | von netcup | 3.600 – 31.536.000 |
| DNSSEC | DNSSEC bei netcup an / aus. „DNSSEC neu prüfen“ fragt direkt bei den Nameservern und der Elternzone: aus, halb, aktiv oder Fehler. | von netcup | an / aus |

### Einträge

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Host | `@` = Domain selbst, `*` = alle, sonst Name. | – | Name |
| Typ | Art des Eintrags. | – | A, AAAA, CNAME, MX, TXT, SRV, CAA, NS, TLSA, SSHFP, DS, OPENPGPKEY, SMIMEA |
| Prio | Nur bei MX und SRV. | – | 0 – 65.535 |
| Ziel | Adresse, Name oder Text je nach Typ (geprüft: IPv4/IPv6, Name). | – | – |
| löschen | Markiert den Eintrag; „Änderungen speichern“ fragt mit Liste nach. | – | – |

### Sicherungen

Je Domain die letzten 10 Stände. „Zurückholen“ rechnet die Unterschiede aus und spielt sie zurück.

## Einstellungen: Menüpunkt Einstellungen

### Sprache · Language

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Sprache · Language | Sprache der Oberfläche, nur für diesen Browser gespeichert. Logs, Meldungen und Kommandozeile bleiben deutsch. | Sprache der OPNsense bzw. des Browsers | Deutsch, English |

### DNS-Prozesse

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| DNS-Prozesse | Mehrere Prozesse auf demselben Port nutzen mehrere Kerne. Empfohlen: Kerne − 1. Wirkt sofort ohne Neustart. Jeder Prozess braucht eigenen Speicher (mit großen Filterlisten etwa 80 MB). Geht vor `dns_processes` der Datei. | 1 (bzw. Datei) | 1 bis Zahl der Kerne |
| Cache bei mehreren Prozessen | „Ein gemeinsamer Cache“: alle Prozesse fragen den Hauptprozess, jeder neue Name geht nur einmal nach draußen. „Ein Cache je Prozess“: schneller bei hoher Last, aber jeder Prozess fragt selbst. Wechsel startet nur die Helfer neu. | Ein gemeinsamer Cache | zwei Werte |
| Prozess | Tabelle der laufenden Prozesse: Hauptprozess und Helfer. | – | – |
| PID | Prozessnummer. | – | Zahl |
| Status | „läuft“ oder „beendet“. | – | läuft, beendet |
| Speicher | Belegter Arbeitsspeicher (RSS) je Prozess; darunter „Zusammen“ für alle. | – | MB |

### Dieser Rechner

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Prozessor | CPU-Modell des Rechners, auf dem Rhiza läuft. | – | Text |
| Kerne | Zahl der Kerne; so viele DNS-Prozesse lassen sich höchstens wählen. | – | Zahl |
| Last (1 / 5 / 15 min) | Systemlast im Schnitt über 1, 5 und 15 Minuten. | – | Zahlen |

### Meldungen (Gotify)

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Meldungen senden | An / aus. Zum Einschalten braucht es Server und Token. | aus | an / aus |
| Gotify-Server | Adresse des Gotify-Servers. Ohne `http://` wird es ergänzt. | leer | `http(s)://server[:port]`, z. B. http://192.0.2.10:8070 |
| App-Token | Token einer Gotify-App. Wird nie angezeigt; leer = altes behalten. | leer | 8–128 Zeichen, A–Z a–z 0–9 . _ - |
| Was gemeldet wird | Je Ereignis an / aus (Tabelle unten). Gleiche Meldung höchstens einmal je Stunde. | alle an | an / aus |
| Test senden | Schickt eine Probe-Meldung. | – | – |

| Ereignis | Priorität | Wann |
|---|---|---|
| Selbsttest: Leitung gestört | 8 | Antworten kommen nicht wirklich von Root |
| Upstream-DNS-Server fällt aus | 6 | ein Upstream antwortet mehrmals in Folge nicht |
| DNS-Prozess abgestürzt | 6 | Helfer beendet und neu gestartet |
| Verschlüsseltes DNS gestört | 6 | Zertifikat läuft ab, passt nicht, Port belegt, SMB-Abruf scheitert |
| Neues Zertifikat | 3 | neues Zertifikat von der Freigabe übernommen |
| Filterliste/Filter-Aufbau | 4 | Liste nicht ladbar oder Aufbau gescheitert |
| DNS hing | 4 | DNS-Thread hing länger als 1 s |
| Neue Dienste gesperrt | 3 | neue Dienste in AdGuards Liste |
| Sicherheit | 7 | Passwort geändert, viele falsche Anmeldungen |
| OPNsense-Oberfläche hing | 5 | hängende PHP-Prozesse beendet (Monit) |
| Update | 3 | neuer Stand, eingespielt oder gescheitert |
| Auffällig | 4 | Funde aus „Auffällig“ |
| Rhiza gestartet | 2 | bei jedem Start |

### Einbetten (z. B. IP-Symcon)

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Einbetten erlauben | Gibt die Seite `/view.html` mit Lese-Schlüssel frei: nur Weltkarte und Erdkugel, nichts änderbar, keine WAN-Adresse. Nur diese Seite darf in fremden Seiten eingebettet werden. | aus | an / aus |
| Neuer Schlüssel | Erzeugt einen neuen Schlüssel; alle alten Links gehen dann nicht mehr. | – | – |

### Abfrageprotokoll

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Protokoll aktivieren | Jede Anfrage ins Query-Log (Grundlage für Query-Log, Weltkarte, Auffällig). Braucht `query_log` in der Datei. | an | an / aus |
| Client-IP anonymisieren | Speichert IPv4 nur bis /24, IPv6 bis /48. Client-IDs bleiben. | aus | an / aus |
| Aufbewahrung des Abfrageprotokolls | Älteres wird stündlich gelöscht; ein kürzerer Wert räumt sofort auf. | 30 Tage (bzw. `query_log_days`) | 6 h, 24 h, 7 / 30 / 90 Tage oder frei: 1 – 8.760 h |
| Ignorierte Domains | Diese Namen kommen nicht ins Protokoll. Je Zeile `example.de`, `*.example.de` oder `\|\|example.de^`. | leer | Domain-Zeilen |
| Abfrageprotokoll leeren | Löscht das ganze Protokoll. | – | – |

### Statistik

Die Übersicht liest nur die Statistik, nicht das Protokoll.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Statistik aktivieren | Zähler für Übersicht und API. | an | an / aus |
| Statistiken speichern | Aufbewahrung; gilt auch für die Server-Summen der Weltkarte. | 30 Tage | 24 h, 7 / 30 / 90 Tage oder frei: 1 – 8.760 h |
| Ignorierte Domains | Wie beim Protokoll. | leer | Domain-Zeilen |
| Statistik leeren | Löscht alle Zähler. | – | – |

### Zugriff

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Erlaubte Netze | Wer über DNS (einfach) und die Oberfläche fragen darf. Andere bekommen keine Antwort. DoT/DoH/DoQ mit Client-ID gehen auch von außen. Die eigene Adresse muss drin bleiben. | 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, ::1/128, fc00::/7, fe80::/10 (bzw. Datei) | Netze, eine Zeile je Netz |
| Oberfläche lauscht auf | Adresse:Port der Oberfläche, z. B. 192.0.2.1:8053. Leer = nur über die OPNsense (Dienste → Rhiza DNS). Geht nur mit gesetztem Passwort; die Adresse, über die du gerade verbunden bist, muss bleiben. Wirkt sofort; eine Adresse, die es nicht gibt, wird abgelehnt. | leer (bzw. Datei) | Adresse:Port je Zeile |
| Oberfläche im Browser | Aus = die Seite auf dem eigenen Port liefert 403; Rhiza dann nur über die OPNsense. API und eingebettete Weltkarte gehen weiter. Ausschalten nur auf der OPNsense bzw. über den API-Socket. | an | an / aus |
| Anmeldung gilt | Sitzung ohne Klick; jede Nutzung verlängert sie. | 30 min | 5 min – 7 Tage |

### Passwort der Oberfläche

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Bisheriges Passwort | Nur nötig, wenn schon eins gesetzt ist. Ohne Passwort kann jeder aus den erlaubten Netzen alles ändern, außer der Update-Quelle und „Archiv hochladen“. | – | – |
| Neues Passwort (mind. 8 Zeichen) | Wird als PBKDF2-Hash gespeichert. Gilt ab der nächsten Anmeldung. 5 Fehlversuche je Minute und IP, dann gesperrt (auch gleichzeitige, auch beim Ändern). | – | ab 8 Zeichen |
| Wiederholen | Zur Kontrolle. | – | – |

### Antwort bei Sperre

Gilt für Filter, Dienste, Zeitfilter und Länder.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Art | Standard: A 0.0.0.0, AAAA ::, sonst leere Antwort. NXDOMAIN: „gibt es nicht“. REFUSED: abgelehnt. Eigene IP: A/AAAA mit den Adressen darunter, z. B. für eine Hinweisseite. | Standard | Standard, 0.0.0.0 / ::, NXDOMAIN, REFUSED, Eigene IP |
| Eigene IPv4 | Nur bei „Eigene IP“. | 0.0.0.0 | IPv4 |
| Eigene IPv6 | Nur bei „Eigene IP“. | :: | IPv6 |
| TTL | So lange merkt sich das Gerät die Sperre. | 10 s | 0 – 86.400 s |
| Sperrgrund mitschicken (EDE) | Grund in der Antwort (RFC 8914, sichtbar z. B. mit dig). Nur bei Sperren; im Query-Log steht er immer. | an | an / aus |

### Schutz

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Rebind-Schutz | Verwirft A/AAAA mit privaten Adressen für fremde Namen. Ausgenommen: Forward-Zonen, lokale Zonen, eigene Einträge, Domain-Regeln. 127.0.0.0/8 zählt nicht als privat (Spam-Listen antworten so). | an | an / aus |
| Ausnahmen vom Rebind-Schutz | Domains, die private Adressen liefern dürfen, z. B. example.lan – eine je Zeile. | leer | Domains |
| Umgehungsschutz | Schaltet Firefox-DoH (Kanarienvogel), iCloud Private Relay und DDR ab, damit Geräte nicht an Rhiza vorbei fragen. | an | an / aus |
| Lokale Zonen | Private Rückwärtszonen, home.arpa, local. usw. selbst beantworten statt ins Internet (RFC 6303/6761). | an | an / aus |

### Auflösung ab Root

Nur bei „Ab Root“ (Schritt 6). Die Vorgaben passen fast immer.

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| QNAME-Minimierung | Root sieht nur „de.“, nicht den ganzen Namen (RFC 9156). | an | an / aus |
| 0x20 | Zufällige Groß-/Kleinschreibung gegen gefälschte Antworten. | an | an / aus |
| Prefetch | Häufige Einträge kurz vor Ablauf (unter 10 % Rest-TTL) im Hintergrund erneuern. | an | an / aus |
| Timeout je Nameserver | Danach fragt Rhiza den nächsten. | 2 s | 0,3 – 10 s |
| Versuche je Zone | Runden über alle Nameserver einer Zone. | 2 | 1 – 5 |
| EDNS-Puffergröße | Größte UDP-Antwort. 1232 passt in jede Leitung (auch MTU 1280). | 1232 Byte | 512 – 4.096 Byte |

### Aktualisierung

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Filterlisten erneuern | Listen per URL neu laden (mit ETag, bei Ausfall bleibt die Kopie). | 24 h | 1 h – 7 Tage |
| Dienste-Liste erneuern | AdGuards services.json neu laden. | 24 h | 1 h – 7 Tage |
| Selbsttest ab Root | Prüft, ob Antworten wirklich von Root kommen. 0 = nur beim Start. Beim Weiterleiten ruht er. | 6 h | 0 – 7 Tage (Schritt 0,5 h) |

## Einstellungen: Update

Prüft beim Start (nach 1 Minute) und danach alle 24 h, ob es einen neuen Stand gibt, und meldet ihn einmal je Version. Einspielen geht nur auf der OPNsense; Debian/Ubuntu und Docker prüfen nur.

### Stand & Quelle

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Kanal | stabil oder beta. Wechseln geht ohne Passwort. | stabil | stabil, beta |
| Repo-Adresse | GitLab-Projekt, z. B. https://git.example.org/gruppe/rhiza. Ohne Schema = https; http nur für localhost. Keine Zugangsdaten, kein `?` oder `#`. | leer | https-Adresse |
| Branch | Branch, aus dem `dist/channels.json` gelesen wird. | main | A–Z a–z 0–9 . _ / -, bis 100 Zeichen |
| Token | GitLab-Token mit read_repository. Wird nie angezeigt und nie in die Adresse geschrieben. | leer | 8–200 Zeichen |
| Passwort der Oberfläche | Pflicht, um die Quelle zu ändern oder ein Archiv hochzuladen (nicht nötig über die OPNsense-Oberfläche). | – | – |
| Auch ältere oder gleiche Version einspielen | Erlaubt einen Schritt zurück. | aus | an / aus |

### Einspielen

| Feld (wie in der Oberfläche) | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| Jetzt prüfen | Fragt die Quelle sofort. | – | – |
| einspielen | Lädt das Archiv, prüft SHA-256 und Größe, spielt es ein; Rhiza startet dabei neu. Das Ergebnis kommt als Meldung. | – | – |
| Gespeicherte Archive (zurück) | Die letzten 3 Archive; zurück = einspielen mit „Auch ältere …“. | – | – |
| Archiv hochladen | Archiv vom eigenen Rechner einspielen („Hochladen und einspielen“). Nimmt den Download von GitHub („Source code“ als zip oder tar.gz) und selbst gebaute rhiza-….tar.gz. Das Programm darin läuft auf der OPNsense als root: nur Archive aus sicherer Quelle, und das Recht „Services: Rhiza DNS“ nur für Leute, denen du die ganze Firewall anvertraust. | – | bis 6 MB |

## Konfigurationsdatei rhiza.toml

Die Datei ist die Grundkonfiguration. Abschnitte wie `[listener]` dienen nur der Gliederung; jeder Schlüssel darf in jedem Abschnitt stehen. Unbekannte Schlüssel brechen den Start mit einer Fehlermeldung ab. Was die Oberfläche setzt, gilt vor der Datei.

Auf der OPNsense übernimmt `rhiza serve` beim Start alle Werte außer `settings_db`, `settings_xml` und `settings_xml_writer` in die config.xml und lässt in der Datei nur diese drei stehen; vorher legt es `rhiza.toml.bak-<Zeit>` (0600) an. Was später wieder in der Datei steht, wandert beim nächsten Start ebenso hinein. Reihenfolge: Datei vor übernommenen Werten vor Oberfläche.

Die mitgelieferten Vorlagen (Debian/Ubuntu `/etc/rhiza/rhiza.toml`, Docker `/data/rhiza.toml`, OPNsense `/usr/local/etc/rhiza.toml`) setzen die Pfade auf den jeweiligen Datenordner. Die Spalte „Vorgabe“ zeigt den eingebauten Wert, der gilt, wenn der Schlüssel fehlt.

### Empfang und Zugriff

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `listen` | Adressen und Port für DNS (einfach), z. B. `["192.0.2.1:53", "127.0.0.1:53"]`. Erster Port = Port, wenn die Oberfläche eigene Adressen ohne Port hat. | `["0.0.0.0:53"]` | Empfang → DNS (einfach) |
| `allow` | Erlaubte Absender-Netze für DNS und Oberfläche. | 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, ::1/128, fc00::/7, fe80::/10 | Einstellungen → Zugriff → Erlaubte Netze |
| `dns_processes` | Zahl der DNS-Prozesse. | 1 | Einstellungen → DNS-Prozesse |

### Auflösung ab Root

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `ipv6` | Nameserver auch über IPv6 fragen. | false | nur Datei |
| `root_hints` | Eigene Root-Server als `"name=ip"`. Leer = eingebaute Liste. Nur für Tests oder Sonderfälle. | `[]` | nur Datei |
| `upstream_port` | Port, auf dem Nameserver gefragt werden. Nur für Tests. | 53 | nur Datei |
| `qname_minimization` | QNAME-Minimierung. | true | Einstellungen → Auflösung ab Root |
| `case_randomization` | 0x20-Zufallsschreibung. | true | Einstellungen → Auflösung ab Root |
| `edns_payload` | EDNS-Puffergröße in Byte. | 1232 | Einstellungen → Auflösung ab Root |
| `timeout` | Timeout je Nameserver in Sekunden. | 2.0 | Einstellungen → Auflösung ab Root |
| `retries` | Runden je Zone. | 2 | Einstellungen → Auflösung ab Root |
| `concurrency` | Wie viele Nameserver einer Zone gestaffelt gleichzeitig gefragt werden. | 2 | nur Datei |
| `max_depth` | Höchste Verschachtelung (NS-Namen ohne Glue usw.). | 16 | nur Datei |
| `max_cname` | Längste CNAME-Kette. | 12 | nur Datei |
| `max_queries` | Höchstzahl der Fragen nach draußen je Auflösung. | 100 | nur Datei |
| `resolve_timeout` | Gesamtzeit je Auflösung in Sekunden. | 8.0 | nur Datei |

### Weiterleiten

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `upstream_mode` | `"recursive"` (ab Root) oder `"forward"`. | `"recursive"` | Auflösung → Art der Auflösung |
| `upstream_dns` | Upstream-Server und Domain-Regeln, gleiche Schreibweise wie in der Oberfläche. | `[]` | Auflösung → Upstream-DNS-Server, Domain-Regeln |
| `upstream_strategy` | `"load_balance"` oder `"parallel"`. | `"load_balance"` | Auflösung → Verteilung |
| `fallback_dns` | Fallback-Server. | `[]` | Auflösung → Fallback-DNS-Server |
| `bootstrap_dns` | Bootstrap-Server (IPs). Leer = eigene Rekursion. | `[]` | Auflösung → Bootstrap-DNS-Server |
| `upstream_timeout` | Timeout je Upstream in Sekunden. | 3.0 | Auflösung → Timeout je Server |
| `forward_zones` | Tabelle Zone → Server, z. B. `"example.lan." = ["192.0.2.53:53"]`. Wird mit RD gefragt und gecacht; geht vor lokalen Zonen und DHCP-Namen; vom Rebind-Schutz ausgenommen. | `{}` | nur Datei (sonst Domain-Regeln) |

### Cache

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `cache_max_entries` | Höchstzahl der Einträge. | 200000 | Cache → Größe: höchstens |
| `min_ttl` | Mindest-TTL in Sekunden. | 0 | Cache → mindestens behalten |
| `max_ttl` | Höchst-TTL in Sekunden. | 86400 | Cache → höchstens behalten |
| `negative_max_ttl` | Höchst-TTL für „gibt es nicht“. | 3600 | Cache → „Gibt es nicht“ |
| `serve_stale` | Abgelaufene Einträge ausliefern, wenn kein Server antwortet. | true | indirekt: Cache → abgelaufene Einträge (0 = aus) |
| `stale_max_age` | Höchstalter abgelaufener Einträge in Sekunden. | 259200 | Cache → abgelaufene Einträge noch nutzen |
| `stale_answer_ttl` | TTL einer Antwort aus abgelaufenen Einträgen. | 30 | nur Datei |
| `prefetch` | Häufige Einträge vor Ablauf erneuern. | true | Einstellungen → Auflösung ab Root |
| `cache_file` | Datei, in die der Cache gesichert und beim Start geladen wird. Leer = keine Sicherung. | `"cache.json.gz"` | nur Datei |
| `cache_save_interval` | Abstand der Sicherung in Sekunden. | 600 | nur Datei |

### Selbsttest

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `selftest_on_start` | Selbsttest beim Start. | true | nur Datei |
| `selftest_interval` | Abstand in Sekunden; 0 = nur beim Start. | 21600 | Einstellungen → Aktualisierung |
| `selftest_hook` | Shell-Befehl bei einem Befund; bekommt `RHIZA_STATUS` und `RHIZA_DETAILS` als Umgebungsvariablen. Läuft als der Benutzer des Dienstes (auf der OPNsense root). | `""` | nur Datei (Gotify über Einstellungen) |
| `selftest_expect_suffix` | Namensendung, die die Root-Server in ihrer Antwort tragen müssen. | `"root-servers.net."` | nur Datei |
| `selftest_canary` | Adresse, die nie antworten darf; antwortet sie doch, fängt jemand DNS ab. | `"192.0.2.1"` | nur Datei |

### Eigene Einträge, Unbound, DHCP

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `locally_served_zones` | Lokale Zonen selbst beantworten. | true | Einstellungen → Schutz |
| `special_domains` | Umgehungsschutz. | true | Einstellungen → Schutz |
| `local` | Eigene Einträge als `[[local]]`-Blöcke (siehe unten). Werden nie gefiltert und schlagen Unbound-Overrides mit gleichem Namen. | `[]` | nur Datei (lesend unter Umschreibungen) |
| `unbound_host_entries` | Datei mit Unbound-Overrides der OPNsense, z. B. `/var/unbound/host_entries.conf`. Wird bei Änderung neu gelesen. | `""` | nur Datei |
| `unbound_config_xml` | config.xml, aus der Rhiza die Override-Datei selbst neu schreibt, wenn Unbound aus ist (nur OPNsense). | `"/conf/config.xml"` | nur Datei |
| `kea_leases` | Kea-Lease-Datei, z. B. `/var/db/kea/kea-leases4.csv`. Liefert DHCP-Namen als A und PTR. | `""` | nur Datei |
| `kea_config` | `kea-dhcp4.conf` für Domain und Reservierungen. | `""` | nur Datei |
| `dhcp_domain` | Domain für Subnetze ohne `domain-name`. | `"localdomain"` | nur Datei |
| `dhcp_ttl` | TTL der DHCP-Namen. | 60 | nur Datei |

Ein `[[local]]`-Block:

```
[[local]]
name   = "nas.example.lan"     # "*.example.lan" = alle Namen darunter
type   = "A"                   # Vorgabe A
value  = "192.0.2.10"          # oder Liste
ttl    = 300                   # Vorgabe 300
only   = ["192.0.2.0/24"]      # gilt nur für diese Clients
except = ["192.0.2.12/32"]     # diese Clients lösen normal auf
```

Hat ein Name Einträge, aber nicht vom gefragten Typ, antwortet Rhiza leer (wie Unbound „transparent“).

### Rebind-Schutz

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `rebind_protection` | Rebind-Schutz an. | true | Einstellungen → Schutz |
| `private_addresses` | Netze, die als privat gelten. | 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 233.252.0.0/24, ::1/128, 2001:db8::/32, fc00::/8, fd00::/8, fe80::/10 (ohne 127.0.0.0/8) | nur Datei |
| `private_domains` | Domains, die private Adressen liefern dürfen. | `[]` | Einstellungen → Schutz |

### Filter

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `filter_enabled` | Filter und Dienste überhaupt an. | true | nur Datei |
| `filter_rules` | Regeln in AdGuard-Schreibweise; erscheinen als „Konfiguration“. | `[]` | nur Datei (Oberfläche: Filter → Eigene Regeln) |
| `filter_lists` | Listen als Datei oder URL; erscheinen als „Konfiguration“. | `[]` | nur Datei (Oberfläche: DNS-Blocklisten) |
| `blocking_mode` | `default`, `null_ip`, `nxdomain`, `refused`, `custom_ip`. | `"default"` | Einstellungen → Antwort bei Sperre |
| `blocking_ipv4` | Eigene IPv4 bei `custom_ip`. | `"0.0.0.0"` | Einstellungen → Antwort bei Sperre |
| `blocking_ipv6` | Eigene IPv6 bei `custom_ip`. | `"::"` | Einstellungen → Antwort bei Sperre |
| `blocked_response_ttl` | TTL der Sperr-Antwort. | 10 | Einstellungen → Antwort bei Sperre |
| `blocked_ede` | Sperrgrund als EDE mitschicken. | true | Einstellungen → Antwort bei Sperre |
| `filter_db` | SQLite-Datei für den Index der einfachen Regeln (spart Speicher; der Neuaufbau läuft dann in einem eigenen Prozess). Leer = im Speicher. | `""` | nur Datei |
| `filter_list_dir` | Ordner für die Kopien der URL-Listen. | `"lists"` | nur Datei |
| `filter_refresh` | Listen neu laden, in Sekunden. | 86400 | Einstellungen → Aktualisierung |
| `catalog_url` | Adresse des Listen-Katalogs (AdGuard HostlistsRegistry `filters.json`). | AdGuard HostlistsRegistry | nur Datei |
| `catalog_file` | Lokale Kopie des Katalogs. | `""` | nur Datei |

### Gesperrte Dienste

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `blocked_services` | `[[blocked_services]]`-Blöcke mit `services` (IDs oder `group:x`), `clients` (IP/Netz, leer = alle), `rules`, `pause` (Zeiten, in denen die Sperre ruht; über Mitternacht erlaubt). Erscheinen als „Konfiguration“. | `[]` | nur Datei (Oberfläche: Gesperrte Dienste) |
| `services_url` | Adresse von AdGuards `services.json`. | AdGuard HostlistsRegistry | nur Datei |
| `services_file` | Lokale Kopie der Dienste-Liste. | `""` | nur Datei |
| `services_refresh` | Dienste-Liste neu laden, in Sekunden. | 86400 | Einstellungen → Aktualisierung |
| `timezone` | Zeitzone für alle Zeiten (Zeitfilter, Dienst-Zeiten), z. B. `"Europe/Berlin"`. Leer = Systemzeit. | `""` | nur Datei |

```
[[blocked_services]]
services = ["youtube", "group:gaming"]
clients  = ["192.0.2.0/24"]
pause    = { sat = "10:00-20:00", sun = "10:00-20:00" }
```

Tage in `pause`: `mon tue wed thu fri sat sun` oder `all`.

### Speicherorte der Einstellungen

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `settings_db` | Datenbasis der Oberfläche. Ohne diesen Schlüssel ist Bearbeiten aus. Mit `settings_xml` dient die Datei nur noch der einmaligen Übernahme. | `""` | nur Datei (bleibt immer dort) |
| `settings_xml` | XML-Datei der Einstellungen; auf der OPNsense `/conf/config.xml`. Leer = `<settings_db>.xml`. | `""` | nur Datei (bleibt immer dort) |
| `settings_xml_writer` | PHP-Skript, über das Rhiza in die config.xml schreibt (OPNsense). | `/usr/local/opnsense/scripts/OPNsense/Rhiza/settings_write.php` | nur Datei (bleibt immer dort) |

### Weltkarte

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `geoip_file` | Pfad der GeoIP-Datenbank. Leer = Weltkarte und Länder-Sperre aus. | `""` | nur Datei |
| `geoip_url` | Download-Adresse (DB-IP City Lite, `{month}` = Monat). | DB-IP City Lite | nur Datei |
| `home_name` | Name des Standorts. | `""` | Weltkarte → Standort |
| `home_lat` | Breitengrad. | 0.0 | Weltkarte → Standort |
| `home_lon` | Längengrad. | 0.0 | Weltkarte → Standort |
| `home_detect_name` | Name, über den Rhiza die eigene WAN-Adresse erfragt. | `"whoami.akamai.net"` | nur Datei |

### Protokoll, Oberfläche, Schatten, Log

| Schlüssel | Wofür | Vorgabe | Oberfläche |
|---|---|---|---|
| `query_log` | SQLite-Datei des Abfrageprotokolls. Leer = kein Protokoll (dann auch keine Statistik, kein „Auffällig“). | `""` | nur Datei |
| `query_log_days` | Aufbewahrung in Tagen. | 30 | Einstellungen → Abfrageprotokoll |
| `api_listen` | Adresse:Port der Oberfläche und API. Leer = aus (auf der OPNsense geht die Oberfläche dann über den Socket). | `[]` | Einstellungen → Zugriff |
| `api_password_hash` | Passwort-Hash (`pbkdf2_sha256$…`), erzeugt mit `rhiza passwd`. | `""` | Einstellungen → Passwort der Oberfläche |
| `api_session_timeout` | Dauer einer Sitzung in Sekunden. | 1800 | Einstellungen → Zugriff → Anmeldung gilt |
| `web_ui` | Oberfläche im Browser an. | true | Einstellungen → Zugriff |
| `api_socket` | Unix-Socket für die OPNsense-Oberfläche (0600, nur root). `"auto"` = `api.sock` im Datenordner. Anfragen darüber gelten als angemeldet. | `"auto"` | nur Datei |
| `shadow_upstream` | Bisheriger Resolver zum Vergleich (Schattenbetrieb), z. B. `"192.0.2.53:53"`. Leer = aus. Nie Rhiza selbst eintragen. | `""` | nur Datei |
| `shadow_log` | Datei der Abweichungen. | `"shadow.jsonl"` | nur Datei |
| `shadow_sample` | Anteil der Anfragen, die verglichen werden (1.0 = alle). | 1.0 | nur Datei |
| `log_level` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. | `"INFO"` | nur Datei |

## Kommandozeile – alle Optionen

Aufruf: `rhiza [-c DATEI] BEFEHL …` bzw. `python3 -m rhiza …` (auf der OPNsense `python3.13`). Auf Debian/Ubuntu ruft der Wrapper `/usr/local/bin/rhiza` als root die Befehle als Benutzer rhiza auf (außer `passwd` und `init`).

### Allgemeine Optionen

| Option / Befehl | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| `-c DATEI`, `--config DATEI` | TOML-Datei. Steht vor dem Befehl. Gilt für alle Befehle außer `init`. | – | Pfad |
| `--version` | Version und Stand ausgeben. | – | – |
| `-h`, `--help` | Hilfe, auch je Befehl (`rhiza queries -h`). | – | – |

### Befehle

| Option / Befehl | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| `serve` | Startet den Dienst. Auf der OPNsense übernimmt er beim Start die Werte der Datei in die config.xml. | – | – |
| `query NAME [TYP]` | Löst einen Namen auf und zeigt den Ablauf. Geht am laufenden Dienst vorbei. | TYP = A | DNS-Typ |
| `selftest` | Prüft die Leitung bis zu den Root-Servern. Exit 0 = OK, 1 = Befund. | – | – |
| `health [-s HOST:PORT]` | Fragt den laufenden Dienst (für Monit). Ohne `-s`: erste Adresse aus Empfang bzw. `listen`. Exit 0 = OK. | – | HOST:PORT |
| `queries` | Abfrageprotokoll ausgeben (braucht `query_log`). | – | – |
| `queries -n ZAHL`, `--limit ZAHL` | So viele neueste Einträge. | 30 | Zahl |
| `queries --client IP` | Nur dieses Gerät. | – | IP |
| `queries --name TEIL` | Nur Namen, die TEIL enthalten. | – | Text |
| `queries --blocked` | Nur gesperrte (Filter und Dienste). | aus | – |
| `queries --summary` | Auswertung der letzten 24 h statt Einzelzeilen. | aus | – |
| `passwd` | Fragt ein Passwort zweimal ab und gibt die Zeile `api_password_hash = "…"` aus. | – | – |
| `passwd --write DATEI` | Schreibt den Hash direkt in diese TOML-Datei; danach Dienst neu starten. | – | Pfad |
| `shadow-report [DATEI]` | Wertet den Schattenbetrieb aus (erklärt / offen). | shadow.jsonl | Pfad |
| `init DATEI --template VORLAGE` | Erste Einrichtung (install.sh, Docker): legt DATEI aus VORLAGE an (0600), überschreibt nie. Ohne Passwort-Hash: zufälliges Start-Passwort, ausgegeben und in `initial-password` (0600) neben der Datei. | – | Pfade |
| `init … --port N` | DNS-Port statt 53, nur für eine neue Datei. | 53 | 1–65535 |

`dns-worker` startet der Hauptprozess selbst für die Helfer; nicht von Hand aufrufen.

### install.sh und rollout.sh

| Option / Befehl | Wofür / was passiert | Vorgabe | Werte / Bereich |
|---|---|---|---|
| `install.sh [ART]` | Installiert oder aktualisiert. Erkennt OPNsense, dann Debian/Ubuntu, sonst Docker. | erkannt | `opnsense`, `debian`, `docker` |
| `--port N` | DNS-Port für eine neue Konfiguration. | 53 | 1–65535 |
| `--no-start` | Installieren, nicht starten. | aus | – |
| `--listen-lan` | Trägt die internen Adressen des Rechners in `listen` ein (nie WAN). | aus | – |
| `rollout.sh root@host [ART]` | Schickt den eingecheckten Stand per SSH und startet dort `install.sh`. Anderer SSH-Port über `SSH="ssh -p …"`. | – | – |
