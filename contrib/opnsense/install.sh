#!/bin/sh
# Rhiza auf der OPNsense installieren oder aktualisieren (Testbetrieb, Teil 2).
#
#   Aufruf auf der Firewall (Code als tar auf stdin, z. B. vom Mac):
#     git archive --format=tar HEAD | ssh -p 2222 root@192.168.5.1 sh /tmp/install.sh
#   oder aus einem entpackten Repo:   sh contrib/opnsense/install.sh /pfad/zum/repo
#
# Was es tut – und nur das:
#   /usr/local/rhiza/            Programmcode (wird ersetzt; vorher Kopie nach rhiza.alt)
#   /usr/local/etc/rc.d/rhiza    Startdienst (daemon, Neustart bei Absturz)
#   /usr/local/etc/rhiza.toml    Konfiguration – nur wenn noch keine da ist
#   /etc/rc.conf.d/rhiza         rhiza_enable="YES" – nur wenn noch keine da ist
#   /usr/local/etc/newsyslog.conf.d/rhiza.conf   Log-Rotation (7 × 1 MB, bzip2)
#   /var/db/rhiza/               Cache, Protokoll, Filter-Index (700, root)
# Unbound, Kea, AdGuard, Firewall-Regeln und NAT werden NICHT angefasst.
# Rückbau: service rhiza stop; rm -rf /usr/local/rhiza /usr/local/etc/rc.d/rhiza /etc/rc.conf.d/rhiza \
#          /usr/local/etc/newsyslog.conf.d/rhiza.conf   (Daten: /var/db/rhiza, Konfig: /usr/local/etc/rhiza.toml)
set -eu

SRC="${1:-}"
TMP=""
if [ -z "$SRC" ]; then
	TMP=$(mktemp -d /tmp/rhiza-install.XXXXXX)
	tar -xf - -C "$TMP"
	SRC="$TMP"
fi
[ -f "$SRC/rhiza/__init__.py" ] || { echo "Kein Rhiza-Code in $SRC" >&2; exit 1; }

/usr/local/bin/python3.13 -c 'import dns.version, sys; assert sys.version_info >= (3, 11); print("Python", sys.version.split()[0], "dnspython", dns.version.version)'

if [ -d /usr/local/rhiza ]; then
	rm -rf /usr/local/rhiza.alt
	mv /usr/local/rhiza /usr/local/rhiza.alt
fi
mkdir -p /usr/local/rhiza
cp -R "$SRC/rhiza" /usr/local/rhiza/rhiza
find /usr/local/rhiza -name __pycache__ -type d -prune -exec rm -rf {} +

install -m 555 "$SRC/contrib/opnsense/rc.d/rhiza" /usr/local/etc/rc.d/rhiza
install -m 644 "$SRC/contrib/opnsense/newsyslog.conf" /usr/local/etc/newsyslog.conf.d/rhiza.conf
if [ ! -f /usr/local/etc/rhiza.toml ]; then
	install -m 600 "$SRC/contrib/opnsense/rhiza.toml" /usr/local/etc/rhiza.toml
	echo "Konfiguration angelegt: /usr/local/etc/rhiza.toml"
else
	echo "Konfiguration bleibt: /usr/local/etc/rhiza.toml"
fi
if [ ! -f /etc/rc.conf.d/rhiza ]; then
	echo 'rhiza_enable="YES"' > /etc/rc.conf.d/rhiza
fi
mkdir -p /var/db/rhiza && chmod 700 /var/db/rhiza

# Probe: lädt die Konfiguration und alle Module, ohne etwas zu starten
env PYTHONPATH=/usr/local/rhiza /usr/local/bin/python3.13 -c '
from rhiza.config import Config
from rhiza import api, server, filter, services, kea, unbound, querylog
c = Config.load("/usr/local/etc/rhiza.toml")
print("Konfiguration ok:", c.listen, "API", c.api_listen or "aus", "Passwort", "gesetzt" if c.api_password_hash else "FEHLT")
'
if [ -n "$TMP" ]; then rm -rf "$TMP"; fi
echo "Installiert. Start: service rhiza start   Status: service rhiza status   Log: /var/log/rhiza.log"
