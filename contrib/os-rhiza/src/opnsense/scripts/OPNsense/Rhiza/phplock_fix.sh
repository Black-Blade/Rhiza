#!/bin/sh
#
# Wächter für die OPNsense-Oberfläche (os-rhiza, läuft mit monit_check.sh in jedem Monit-Takt).
# OPNsense-Fehler (21.11.2026 gefunden): Modelle, die sich gegenseitig referenzieren (WireGuard Server <-> Client),
# verklemmen sich beim Neuaufbau ihrer Zwischenspeicher /var/lib/php/tmp/mdl_cache_*.json (flock). Dahinter staut sich
# alles – damals 18 PHP-Prozesse bis zu 2 Tage, Seiten blieben bei „Lade …“, „service list“ lief in den Timeout.
# Hier: PHP-Prozesse, die mindestens LIMIT Sekunden in lockf warten und eine mdl_cache-Datei offen haben, beenden,
# Zwischenspeicher in einem Prozess neu aufbauen (mdl_cache_warm.php) und melden (Rhiza-Log + Gotify „OPNsense“).
# Kurze Wartezeiten sind normal – darum zählt, wie lange derselbe Prozess schon wartet (Merker STATE), nicht sein Alter.

STATE=${PHPLOCK_STATE:-/var/run/rhiza.phplock}
LIMIT=${PHPLOCK_LIMIT:-120}
WARM=${PHPLOCK_WARM:-$(dirname "$0")/mdl_cache_warm.php}
SOCK=${PHPLOCK_SOCK:-/var/db/rhiza/api.sock}
LOG=${PHPLOCK_LOG:-/var/log/rhiza.log}
KILL=${PHPLOCK_KILL:-kill}                    # Test: Ersatz für das eingebaute kill

now=$(date +%s)
cur=""
for pid in $(ps -ax -o pid= -o wchan= -o comm= | awk '$2 == "lockf" && $3 ~ /^php/ {print $1}'); do
	if procstat -f "$pid" 2>/dev/null | grep -q '/mdl_cache_[^ ]*\.json'; then
		cur="$cur $pid"
	fi
done

keep=""
stuck=""
oldest=0
for pid in $cur; do
	first=$(awk -v p="$pid" '$1 == p {print $2}' "$STATE" 2>/dev/null)
	[ -n "$first" ] || first=$now
	waited=$((now - first))
	if [ "$waited" -ge "$LIMIT" ]; then
		stuck="$stuck $pid"
		[ "$waited" -gt "$oldest" ] && oldest=$waited
	else
		keep="$keep$pid $first
"
	fi
done
printf '%s' "$keep" > "$STATE"
[ -n "$stuck" ] || exit 0

n=$(echo $stuck | wc -w | tr -d ' ')
files=$(for pid in $stuck; do procstat -f "$pid" 2>/dev/null; done | grep -o 'mdl_cache_[A-Za-z0-9_]*' | sed 's/^mdl_cache_//' |
	sort -u | tr '\n' ' ' | sed 's/ $//')
$KILL $stuck 2>/dev/null
sleep 2
for pid in $stuck; do
	$KILL -0 "$pid" 2>/dev/null && $KILL -9 "$pid" 2>/dev/null
done
warm=$(timeout 60 "$WARM" 2>&1 | tail -1)

msg="OPNsense-Oberfläche hing: $n PHP-Prozesse warteten bis $((oldest / 60)) min auf eine Modell-Sperre ($files) – beendet. $warm"
logger -t rhiza "$msg"
# Melden über Rhiza (Log + Gotify); läuft Rhiza nicht, wenigstens ins Log
if ! curl -s -m 5 -o /dev/null -f --unix-socket "$SOCK" -X POST -H 'Content-Type: application/json' \
		--data "{\"message\": \"$(echo "$msg" | sed 's/["\\]//g')\"}" http://localhost/api/rhiza/monit/event; then
	echo "$(date '+%Y-%m-%d %H:%M:%S') WARNING rhiza.monit: $msg" >> "$LOG"
fi
exit 0
