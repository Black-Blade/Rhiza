# iPhone, iPad, Mac: immer über Rhiza (Apple-Profil)

Rhiza baut je Client-ID ein signiertes Profil (`.mobileconfig`): **Empfang → Client-IDs → „Apple-Profil“**.
Welche Felder wie gefüllt werden, hängt davon ab, wie das Gerät Rhiza von unterwegs erreicht – drei Wege unten.

> ## ⚠️ Finger weg: Mac-Einstellung nie auf iPhone oder iPad
>
> Ein DNS-Profil mit **`PayloadScope` = `System`** (das braucht nur der Mac) **zerschießt iPadOS/iOS**. Passiert am
> 11.12.2026 mit einem iPad Pro: kein Netz mehr (weder WLAN noch Kabel), das Profil drehte sich beim Entfernen endlos und
> ließ sich nicht löschen, „Netzwerkeinstellungen zurücksetzen“ half nicht. Gerettet nur per **Wiederherstellungsmodus +
> „Aktualisieren“ im Finder** (Download 11,7 GB, Gerät danach neu eingerichtet).
>
> Regeln – auch für alle, die so ein Profil selbst bauen oder ein fremdes installieren:
> - In Rhiza beim Profil **„Gerät: iPhone / iPad“** wählen. „Mac“ nur für einen Mac – Rhiza fragt dann nach, warnt rot und
>   nennt die Datei `…-NUR-MAC.mobileconfig`, Name und Beschreibung tragen „NUR MAC“.
> - **Eine Datei mit „NUR MAC“ nie aufs iPhone/iPad** schicken (AirDrop, Mail, Safari).
> - Eigenes Profil von Hand gebaut? Für iPhone/iPad **kein `PayloadScope`** setzen (bzw. nur `User`).
> - Fremdes Profil prüfen, bevor es aufs iPhone/iPad geht: `grep -a PayloadScope datei.mobileconfig` – steht `System` da: nicht installieren.
> - Wenn es doch passiert ist: Profil nicht weiter zu entfernen versuchen, iPad per Kabel an den Mac, Wiederherstellungsmodus
>   (Lauter, Leiser, Ein/Aus halten), im Finder **„Aktualisieren“** (nicht „Wiederherstellen“ – das löscht alles). Der Modus
>   endet nach ~15 min; dauert der Download länger, danach einfach noch einmal starten (die Datei bleibt geladen).

## Zuerst: „Verbindungshilfe“ aus

Auf dem iPhone **Einstellungen → WLAN → ⓘ beim WLAN → „Verbindungshilfe verwenden“ ausschalten** – das gilt **je WLAN
einzeln**, also in jedem Heim-WLAN (bei älterem iOS „WLAN-Assist“ unter Mobilfunk, dort für alle). Apple schreibt selbst
dazu: wer einen Werbeblocker verwendet, sollte sie ausschalten.
Ist sie an, schickt iOS Verbindungen auch im WLAN über Mobilfunk und fragt **jeden gesperrten Namen dort noch einmal**.
Ist das Profil im WLAN aus, beantwortet das der DNS des Providers – die Werbung ist da, obwohl Rhiza sperrt.

Gemessen (iPhone, 25.11.2026):

| Einstellung | gesperrte Namen über Mobilfunk nachgefragt | Werbung |
|---|---|---|
| Verbindungshilfe an, Profil mit WLAN-Ausnahme | – (beim Provider, nicht sichtbar) | ja (wetter.com) |
| Verbindungshilfe an, Profil ohne Ausnahme | 42 von 49 (mit NXDOMAIN 46 von 49, ohne EDE 51 von 76) – aber bei Rhiza | nein |
| Verbindungshilfe aus, Profil ohne Ausnahme | 0 von 58 | nein |
| Verbindungshilfe aus, Profil mit WLAN-Ausnahme | 0 (nur 12 Anfragen in einer Sekunde beim Umschalten) | nein |

Freie Namen fragte iOS nie nach. Sperrart (0.0.0.0/NXDOMAIN) und Sperrgrund (EDE) ändern daran nichts.

## WLAN-Ausnahme: ja oder nein

- **Mit Ausnahme** (Heim-WLANs eintragen): zu Hause fragt das Gerät Rhiza über Port 53, überall sonst verschlüsselt.
  **Nur mit Verbindungshilfe aus.**
- **Ohne Ausnahme:** das Profil ist immer an. Schützt auch, wenn die Verbindungshilfe an ist – das Nachfragen landet dann
  bei Rhiza (gesperrte Namen stehen im Query-Log doppelt, einmal mit der IP, einmal mit der Client-ID).

**Heimnetz erkennen (sicherer als der WLAN-Name):** „Heimnetz erkennen“ (DNS-Server + Suchdomain, wie DHCP sie zu Hause
verteilt) schaltet das Profil nur im eigenen Netz ab – WLAN und Kabel, auch für den Mac. Die Suchdomain muss eigen sein, z. B.
`meins.home.arpa` per Kea „Domain search“ (`localdomain, meins.home.arpa`, `localdomain` zuerst, sonst gehen Kurznamen nicht);
`localdomain` und 192.168.5.1 haben viele. Den WLAN-Namen kann jeder nachmachen. Der Haken „Ethernet“ unter „Verschlüsselt über“
würde dagegen jedes Kabel ausnehmen. Ein VPN hat keinen eigenen Schnittstellen-Typ; ob macOS dann das Profil oder den DNS des VPN
nimmt, hängt vom VPN ab.

iOS erkennt das ausgenommene WLAN nur am Namen. **Regel:** Im Profil nur Adressen, hinter denen Rhiza steht – nie einen
fremden DNS-Server als Ersatz.

## Für alle drei Wege gleich

- Client-ID unter **Empfang → Client-IDs** anlegen, Einstieg **„zu Hause wie Port 53, sonst nach 2“**, Heimnetz
  z. B. `192.168.0.0/16`. Zu Hause gelten dann Overrides, Umschreibungen und die Gruppe nach IP wie über Port 53;
  von außen „nach 2“ (öffentliche Adressen).
- DoT **„Zugriff von“**: das Gerät bzw. das Heimnetz erlauben (dazu die Adresse, über die es von außen kommt).
- Zertifikat für `*.servername` (z. B. Let's Encrypt per DNS-Prüfung).
- Profil per AirDrop oder Safari aufs Gerät, installieren, unter **Einstellungen → VPN & Netzwerk → DNS** auswählen.
- **Mac:** Datei doppelklicken, dann **Systemeinstellungen → Allgemein → Geräteverwaltung** → installieren (fragt das
  Admin-Passwort). **Ein Mac-Profil nie auf iPhone/iPad installieren** – es zerschießt dort das System (11.12.2026: iPad ohne Netz, Profil
  nicht mehr entfernbar, nur Wiederherstellung per Finder half). Mac-Profile heißen deshalb `…-NUR-MAC.mobileconfig`, Name und
  Beschreibung tragen „NUR MAC“, der Dialog warnt rot und fragt nach. Im Dialog **Gerät: Mac** wählen – nur dann gilt das Profil fürs ganze Gerät (`PayloadScope` System; iPhone/iPad
  bekommen den Schlüssel nicht). macOS nimmt DNS-Einstellungen nur so an; als
  Benutzer-Profil scheitert es mit „Das „VPN-Dienst“-Payload konnte nicht installiert werden“ (Profile aus Rhiza vor dem
  11.12.2026: neu erzeugen).
- Ein vorhandenes Profil lässt sich im Dialog mit **„Vorhandenes Profil laden“** wieder einlesen (Felder werden gefüllt).

## Weg 1 – feste Adresse von außen (VPS, Tunnel, feste IP)

Ein Server mit fester Adresse leitet TCP 853 zu Rhiza weiter (z. B. VPS → WireGuard → Firewall).

- Profil: **Server-Adressen** `Heimnetz-Adresse, feste Adresse` (z. B. `192.0.2.1, 203.0.113.10`), Heim-WLANs
  ausnehmen oder nicht (siehe oben).
- Zu Hause erreicht das Gerät die Heimnetz-Adresse direkt; über Mobilfunk und unterwegs nimmt es die feste Adresse.

## Weg 2 – wechselnde IP (DynDNS)

1. Öffentlicher Eintrag `*.servername` → WAN-Adresse (DynDNS, oder CNAME der eigenen Domain auf den DynDNS-Namen).
2. Am Router TCP 853 auf Rhiza weiterleiten.
3. In Rhiza eine Umschreibung `*.servername` → Heimnetz-Adresse (Menü „Umschreibungen“, für alle).
4. Profil: **Server-Adressen leer** – das Gerät löst den Servernamen selbst auf.

Zu Hause liefert Rhiza die Heimnetz-Adresse, über Mobilfunk liefert das öffentliche DNS die WAN-Adresse.
Nicht auf einem echten Gerät gemessen (Weg 1 schon).

## Weg 3 – von außen nicht erreichbar (DS-Lite, CGNAT)

Ein Profil hilft hier nicht. Das Gerät nutzt zu Hause Rhiza über Port 53 (per DHCP); was iOS über Mobilfunk schickt,
geht am Filter vorbei. Abhilfe nur mit Weg 1 (z. B. kleiner VPS mit Tunnel) oder einer eigenen öffentlichen IPv4.
