#!/bin/sh
#
# Monit: Rhiza antwortet mehrmals hintereinander nicht -> neu starten (os-rhiza, "start program").
# "rc.d stop" wartet bei einem hängenden Prozess beliebig lange -> nach 10 s hart beenden (normal: < 1 s).
# Merker /var/run/rhiza.monit-restart = Schonfrist für monit_check.sh.
# Der Grund landet in <Datenordner>/restart-reason; Rhiza nennt ihn beim Start in der Meldung „Rhiza gestartet“ (Gotify).

PIDFILE=/var/run/rhiza.pid
DATA=/var/db/rhiza
LOG=/var/log/rhiza.log
WHY="keine Antwort auf DNS-Anfragen (Monit)"

touch /var/run/rhiza.monit-restart
msg="Monit: Rhiza antwortet nicht – Neustart"
logger -t rhiza "$msg"
echo "$(date '+%Y-%m-%d %H:%M:%S') WARNING rhiza.monit: $msg" >> "$LOG"
if [ -d "$DATA" ]; then
	(umask 077; echo "$WHY" > "$DATA/restart-reason")
fi

timeout 10 /usr/local/etc/rc.d/rhiza stop >/dev/null 2>&1
if pgrep -F "$PIDFILE" >/dev/null 2>&1; then
	pkill -9 -F "$PIDFILE"
fi
# übrig gebliebene Rhiza-Prozesse (Hauptprozess, Helfer, Filter-Aufbau) – nicht "rhiza health"
pkill -9 -f 'python3[.0-9]* -m rhiza( .* (serve|dns-worker)|\.filterproc)' 2>/dev/null
rm -f "$PIDFILE"
exec /usr/local/etc/rc.d/rhiza start
