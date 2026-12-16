# Echter Absender: die Erweiterung für den Server im Internet

`rhiza-absender` ist ein kleiner Zusatzdienst. Er läuft nicht bei Rhiza, sondern auf dem **Server im Internet** (VPS), über den
deine Geräte von unterwegs zu Rhiza kommen. Er meldet Rhiza, wer dort wirklich anfragt. Alles liegt im Ordner `contrib/vps`.

## Warum braucht man das?

Viele haben zu Hause keine feste Adresse. Dann nimmt ein gemieteter Server die Anfragen von unterwegs an und schickt sie durch
einen Tunnel (z. B. WireGuard) nach Hause. Damit die Antworten denselben Weg zurückfinden, trägt der Server dabei **seine eigene
Tunnel-Adresse** als Absender ein (MASQUERADE). Die echte Adresse geht an dieser Stelle verloren:

```
Handy 203.0.113.7  →  Server im Internet  →  Tunnel  →  Rhiza sieht nur 10.9.0.1
```

| Im Query-Log | ohne Erweiterung | mit Erweiterung |
|---|---|---|
| Handy im Mobilfunk | 10.9.0.1 | 10.9.0.1 · **aus 203.0.113.7, Port 4711** |
| Laptop im Hotel | 10.9.0.1 | 10.9.0.1 · **aus 198.51.100.24, Port 50123** |

Nutzt ein Gerät eine Client-ID, steht statt der Tunnel-Adresse die Client-ID da. Auch dann fehlt ohne die Erweiterung, aus welchem
Netz es fragt.

Das hilft dir:

- **Fremde erkennen:** Du siehst, ob eine Client-ID auch aus einem Netz benutzt wird, das nicht zu dir gehört.
- **Verlorenes oder gestohlenes Gerät:** Die letzte öffentliche Adresse mit Port und Uhrzeit steht im Query-Log. Mit diesen drei
  Angaben kann die Polizei beim Anbieter nachfragen. Im Mobilfunk teilen sich viele Kunden eine Adresse, deshalb zählt der Port.
- **Fehler suchen:** Du siehst, ob ein Gerät gerade über Mobilfunk, ein fremdes WLAN oder das eigene Netz kommt.

**Du brauchst es nicht, wenn**

- deine Geräte nur zu Hause fragen,
- von unterwegs niemand über einen solchen Server kommt, oder
- dein Server die echte Adresse schon durchreicht (kein MASQUERADE). Dann steht sie bereits im Query-Log.

**Was es nicht kann:** Es zeigt nur an. Gruppen, Sperren und „Erlaubte Netze“ richten sich weiter nach der Adresse, die Rhiza selbst
sieht. Der Ort kommt aus der GeoIP-Datei und ist im Mobilfunk meist nur der Standort des Anbieters. Zum Orten taugt er nicht.

## Wie es funktioniert

1. Das Handy fragt beim Server an. Der Server leitet weiter und merkt sich im Linux-Kern, welcher Port im Tunnel zu welcher echten
   Adresse gehört (Verbindungsliste, „conntrack“).
2. `rhiza-absender` liest diese Liste mit und meldet durch den Tunnel an Rhiza: „Mein Port 57550 ist in Wirklichkeit
   203.0.113.7, Port 4711“. Neue Verbindungen meldet er sofort, sonst alle 15 Sekunden ein Lebenszeichen.
3. Rhiza hat dieselbe Anfrage von Port 57550 bekommen, ordnet beides zu und schreibt die echte Adresse ins Query-Log.

Der Dienst **sitzt nicht in der Leitung**: Fällt er aus, läuft DNS normal weiter, nur die Angabe fehlt. Er öffnet keinen Port und
ändert keine Firewall-Regel. Hört Rhiza 45 Sekunden nichts von ihm oder ist eine Zuordnung unsicher, bleibt das Feld leer.

## Was du brauchst

- einen Linux-Server mit Docker (mit oder ohne Portainer) und root-Rechten,
- die fertige Weiterleitung auf diesem Server zu Rhiza, durch einen Tunnel,
- Rhiza ab Version 0.1.398 mit eingeschaltetem Abfrageprotokoll,
- Rhizas Oberfläche vom Server aus erreichbar: Sie muss auf einer Adresse lauschen, die durch den Tunnel geht
  (**Einstellungen → Zugriff → „Oberfläche lauscht auf“**), und die Tunnel-Adresse des Servers muss in „Erlaubte Netze“ stehen.

> **Nur durch den Tunnel melden.** Der Dienst spricht einfaches HTTP, verschlüsselt wird vom Tunnel. Rhizas Oberfläche gehört nicht
> offen ins Internet.

In den Beispielen unten ist `192.0.2.1` die Adresse von Rhiza und `/root/rhiza-absender` der Ordner auf dem Server. Setze deine
eigenen Werte ein.

## Installieren

### 1. Dateien auf den Server bringen

Den Ordner `contrib/vps` aus Rhiza auf den Server kopieren, z. B. vom eigenen Rechner aus:

```sh
scp -r contrib/vps root@dein-server:/root/rhiza-absender
```

### 2. Einstellungen anlegen

Auf dem Server, als root:

```sh
cd /root/rhiza-absender
cp absender.conf.example absender.conf
chown root:root absender.conf && chmod 600 absender.conf
nano absender.conf
```

| Zeile | Bedeutung |
|---|---|
| `rhiza = http://192.0.2.1:8053` | Rhizas Oberfläche, so wie der Server sie durch den Tunnel erreicht. Eine IP-Adresse, kein Name |
| `schluessel =` | bleibt noch leer, kommt in Schritt 5 |
| `ports = 53, 853, 8443` | Ports, auf denen **Rhiza** DNS annimmt. `853` = nur DoT und DoQ, also Handy und Laptop. Mit `53` kommen auch VPN-Geräte und Container auf dem Server dazu, das sind oft viele Zeilen |

Die Datei muss root gehören, sonst kann der Container sie nicht lesen.

### 3. Prüfen, ob der Server Rhiza erreicht

```sh
curl -s -m 5 -o /dev/null -w "%{http_code}\n" http://192.0.2.1:8053/api/auth
```

`200` oder `401` ist gut. `000` heißt: nicht erreichbar (Tunnel, Firewall, „Oberfläche lauscht auf“). `403` heißt: Die
Tunnel-Adresse fehlt in „Erlaubte Netze“.

### 4. Probelauf: nur ansehen, nichts senden

**Mit Portainer:** **Stacks → Add stack → Web editor**, Name `rhiza-absender`, den Inhalt von `portainer.yaml` einfügen, **Deploy the
stack**. Die Ausgabe steht unter **Containers → rhiza-absender → Logs**. Liegt dein Ordner woanders, ändere die beiden Pfade unter
`volumes`.

**Ohne Portainer**, auf der Konsole (Ende mit Strg+C):

```sh
docker compose build && docker compose run --rm rhiza-absender --probe
```

Jetzt an einem Handy WLAN und VPN ausschalten und eine Seite aufrufen. So sieht es richtig aus:

```
Probelauf – es wird nichts gesendet. Verbindungen zu 192.0.2.1, Ports [53, 853, 8443]: 3 gerade offen
18:51:07  tcp  10.9.0.1:57550  ist in Wirklichkeit  203.0.113.7:4711  (Port 853)
```

Die Uhrzeit im Container ist UTC. Sind beide Ports gleich, ist das in Ordnung: Der Server tauscht den Port nur, wenn er schon belegt
ist.

### 5. Einschalten

1. In Rhiza: **Empfang → Echter Absender** einschalten und **Schlüssel erzeugen**. Er wird nur dieses eine Mal angezeigt.
2. Auf dem Server den Schlüssel in `absender.conf` hinter `schluessel =` eintragen. Er gehört nur in diese Datei, nicht in den
   Stack, einen Chat oder eine Mail.
3. Starten:
   - **Portainer:** im Stack auf **Editor**, in der Zeile `command` den Teil `, "--probe"` löschen, **Update the stack**. Ein Neustart
     des Containers allein genügt hier nicht.
   - **Konsole:** `docker compose up -d`
4. Ins Log sehen:

```sh
docker logs --tail 5 rhiza-absender
```

„Verbunden – Rhiza nimmt die Meldungen an“ heißt fertig. In Rhiza steht die Karte auf „verbunden“.

### 6. Nachsehen

Mit dem Handy über Mobilfunk eine Seite aufrufen, dann in Rhiza das **Query-Log** öffnen. Unter dem Gerät steht „aus 203.0.113.7“ mit
Ort, beim Anklicken auch der Port. Die Suche findet diese Adresse ebenfalls. Ältere Einträge bleiben ohne Absender, das lässt sich
nicht nachholen.

## Betrieb

| Was | Wie |
|---|---|
| Einstellung geändert | `docker restart rhiza-absender` – die Datei wird nur beim Start gelesen |
| Server oder Rhiza neu gestartet | nichts zu tun, der Dienst startet mit und verbindet sich selbst wieder |
| Neue Fassung | `rhiza_absender.py` ersetzen, dann neu starten. Ohne Portainer vorher `docker compose build`, danach `docker compose up -d` |
| Schlüssel verloren oder bekannt geworden | in Rhiza **Neuer Schlüssel**, eintragen, neu starten. Der alte gilt sofort nicht mehr |
| Vorübergehend aus | Schalter in Rhiza aus. Die Adresse für Meldungen gibt es dann nicht mehr (404) |
| Entfernen | Schalter aus, Stack in Portainer löschen oder `docker compose down`, Ordner löschen |

Ohne Docker geht es auch: Python 3.9 oder neuer, als root `python3 rhiza_absender.py` starten, Pfad zur Datei in `ABSENDER_CONF`. Es
werden keine weiteren Pakete gebraucht.

## Sicherheit und Datenschutz

- Der Schlüssel kann **nur melden**, und nur für die Adresse, von der die Meldung selbst kommt. Er öffnet weder die Oberfläche noch das
  Query-Log. Rhiza speichert nur eine Prüfsumme davon.
- **Setze ein langes Passwort für Rhizas Oberfläche.** Damit der Server melden kann, muss er Rhizas Oberfläche erreichen (Port 8053).
  Wird der Server gehackt, kann der Angreifer dort Passwörter ausprobieren. Rhiza lässt nur 5 Fehlversuche je Minute zu, ein
  kurzes Passwort hält das auf Dauer trotzdem nicht. Ganz ohne Passwort stünde ihm die Oberfläche offen.
- Der Container hat ein einziges Sonderrecht, `NET_ADMIN` zum Mitlesen der Verbindungsliste. Sein Dateisystem ist schreibgeschützt.
- Die echte Adresse steht nur in Rhizas Abfrageprotokoll und wird mit ihm gelöscht (Einstellungen → Abfrageprotokoll). Mit „Client-IP
  anonymisieren“ wird auch sie gekürzt, der Port fällt weg.
- Nutzen andere deinen DNS mit, sag ihnen, dass diese Adresse gespeichert wird.

## Wenn etwas nicht klappt

| Was du siehst | Ursache und Abhilfe |
|---|---|
| Probelauf – es wird nichts gesendet | `--probe` steht noch im Stack. Löschen und **Update the stack** |
| schluessel fehlt | In `absender.conf` steht hinter `schluessel =` nichts, oder die Datei wurde nicht gespeichert |
| Rhiza nicht erreichbar | Tunnel aus, falsche Adresse, Firewall, oder Rhizas Oberfläche lauscht dort nicht (Einstellungen → Zugriff) |
| In Rhiza ausgeschaltet | Schalter unter Empfang → Echter Absender ist aus, oder Rhiza ist älter als 0.1.398 |
| Rhiza lehnt ab (403) | Schlüssel falsch, oder die Tunnel-Adresse fehlt in „Erlaubte Netze“ |
| Keine Rechte | `cap_add: [NET_ADMIN]` fehlt, oder Docker läuft mit eigenem Benutzer-Namensraum (userns-remap) |
| Permission denied bei `absender.conf` | Die Datei gehört nicht root: `chown root:root absender.conf` |
| Is a directory | Der Stack lief, bevor die Dateien da waren. Docker hat an ihrer Stelle leere Ordner angelegt: Stack löschen, die Ordner `absender.conf` und `rhiza_absender.py` entfernen, Schritt 1 und 2 wiederholen |
| Keine Verbindungen, oder ein Gerät bleibt ohne Absender | Der Port fehlt bei `ports`, die Adresse bei `rhiza` ist nicht das Ziel der Weiterleitung, ein Programm (Proxy) nimmt die Verbindung auf dem Server selbst an, oder das Gerät kommt gar nicht über diesen Server |
