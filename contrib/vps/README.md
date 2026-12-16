# rhiza-absender: echter Absender hinter einem Server

Kommen Geräte von unterwegs über einen Server im Internet und einen Tunnel zu Rhiza, sieht Rhiza nur die Tunnel-Adresse dieses
Servers. Dieser Dienst läuft auf dem Server, liest in der Verbindungsliste des Linux-Kerns mit und meldet Rhiza die echte Adresse
mit Port. Er sitzt nicht in der Leitung, öffnet keinen Port und ändert keine Firewall-Regel.

**Ausführliche Anleitung** (warum, Installation Schritt für Schritt, Hilfe bei Fehlern):
[docs/echter-absender.md](../../docs/echter-absender.md), auch im PDF unter „? Hilfe“ in der Oberfläche.

## Kurzfassung

Auf dem Server, als root, in diesem Ordner:

```sh
cp absender.conf.example absender.conf && chown root:root absender.conf && chmod 600 absender.conf
nano absender.conf                                                        # rhiza = http://IP:Port
docker compose build && docker compose run --rm rhiza-absender --probe    # nur ansehen, Ende mit Strg+C
nano absender.conf                                                        # schluessel = … (Rhiza: Empfang → Echter Absender)
docker compose up -d && docker compose logs -f                            # „Verbunden – Rhiza nimmt die Meldungen an“
```

| Datei | Wofür |
|---|---|
| `rhiza_absender.py` | der Dienst, nur Python-Standardbibliothek |
| `absender.conf.example` | Vorlage für die Einstellungen |
| `compose.yaml`, `Dockerfile` | Start auf der Konsole |
| `portainer.yaml` | Stack für Portainer, ohne eigenes Image |

`absender.conf` enthält den Schlüssel und gehört nicht ins Git.
