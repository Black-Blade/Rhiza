#!/bin/sh
#
# Monit-Prüfung für Rhiza (check program, os-rhiza): Exit 0 = Rhiza antwortet.
# Fragt "localhost." an der ersten listen-Adresse (rhiza health) – prüft den Dienst, nicht die Leitung.
# Absichtlich gestoppt (daemon(8) läuft nicht) = auch 0: Monit startet Rhiza nicht gegen den Willen.
# Abstürze fängt daemon -r selbst ab; Monit ist für den Fall da, dass Rhiza läuft, aber nicht antwortet.

PIDFILE=/var/run/rhiza.pid
MARK=/var/run/rhiza.monit-restart

# Nebenbei: Wächter für die OPNsense-Oberfläche (hängende PHP-Prozesse an Modell-Sperren, s. phplock_fix.sh). Im
# Hintergrund und ohne Warten (lockf -t 0), damit diese Prüfung nicht in Monits Timeout (15 s) läuft.
lockf -t 0 /var/run/rhiza.phplock.lck "$(dirname "$0")/phplock_fix.sh" >/dev/null 2>&1 </dev/null &

# Schonfrist nach einem Neustart durch Monit: Monit wertet ein Programm erst im nächsten Takt aus, die Prüfung läuft also
# neben dem Neustart her – ohne Schonfrist hielt Monit das für den nächsten Fehler und startete alle 30 s neu (gemessen).
if [ -n "$(find "$MARK" -mtime -60s 2>/dev/null)" ] || pgrep -f monit_restart.sh >/dev/null 2>&1; then
	echo "Neustart durch Monit läuft – Schonfrist 60 s"
	exit 0
fi

if ! pgrep -F "$PIDFILE" >/dev/null 2>&1; then
	echo "Rhiza ist gestoppt – keine Prüfung"
	exit 0
fi
exec /usr/local/etc/rc.d/rhiza health
