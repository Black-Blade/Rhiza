#!/bin/sh
# Rhiza installieren oder aktualisieren – erkennt selbst, wo es läuft.
#
#   sh install.sh                 auto: OPNsense -> Plugin os-rhiza · Debian/Ubuntu -> systemd · sonst Docker
#   sh install.sh opnsense|debian|docker
#   Optionen:  --port N     DNS-Port für eine NEUE Konfiguration (Vorgabe 53; OPNsense 5300 neben Unbound)
#              --no-start   nur installieren, nicht (neu) starten
#              --listen-lan OPNsense: listen neu setzen = 127.0.0.1 + alle internen Adressen (nie WAN), Port aus
#                           --port oder 5300 – bei einer Neuinstallation geschieht das immer
#
# Von einem anderen Rechner aus (Code als tar über SSH):  sh rollout.sh root@host [Art] [Optionen]
#
# Läuft als root, aus einem entpackten Rhiza-Ordner. Ein zweiter Lauf = Update: Code und Pakete neu, Konfiguration
# und Daten bleiben. Angefasst wird nur, was hier steht – bei Debian/Ubuntu und Docker zusätzlich, falls nötig, der
# DNS-Stub von systemd-resolved (belegt sonst Port 53; wird gemeldet).
set -eu
umask 022                                       # aus Rhiza gestartet (Update) käme 027 mit: Plugin-Dateien wären nur für root lesbar

SRC=$(cd "$(dirname "$0")" && pwd)
MODE=auto
PORT=""
START=1
LISTEN_LAN=0
while [ $# -gt 0 ]; do
	case "$1" in
	auto|opnsense|debian|ubuntu|docker) MODE=$1 ;;
	--port) PORT=${2:?--port braucht eine Zahl}; shift ;;
	--port=*) PORT=${1#--port=} ;;
	--no-start) START=0 ;;
	--listen-lan) LISTEN_LAN=1 ;;
	-h|--help) sed -n '2,15p' "$0"; exit 0 ;;
	*) echo "Unbekannt: $1 (sh install.sh --help)" >&2; exit 2 ;;
	esac
	shift
done
[ "$MODE" = ubuntu ] && MODE=debian

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33m!!  %s\033[0m\n' "$*" >&2; }
die() { printf '\033[31mFEHLER: %s\033[0m\n' "$*" >&2; exit 1; }

[ -f "$SRC/rhiza/__init__.py" ] || die "Kein Rhiza-Code in $SRC (install.sh muss im Rhiza-Ordner liegen)"
[ "$(id -u)" = 0 ] || die "Bitte als root starten (sudo sh install.sh)"
case "$PORT" in ''|*[!0-9]*) [ -z "$PORT" ] || die "--port: Zahl erwartet" ;; esac

is_debian() {
	[ -r /etc/os-release ] || return 1
	# shellcheck disable=SC1091
	. /etc/os-release
	case " ${ID:-} ${ID_LIKE:-} " in *" debian "*|*" ubuntu "*) return 0 ;; esac
	return 1
}

if [ "$MODE" = auto ]; then
	if [ -f /usr/local/opnsense/version/core ]; then MODE=opnsense
	elif is_debian; then MODE=debian
	elif command -v docker >/dev/null 2>&1; then MODE=docker
	else die "Weder OPNsense noch Debian/Ubuntu noch Docker gefunden – Art angeben: sh install.sh docker"
	fi
fi
say "Rhiza: Installation für $MODE (aus $SRC)"
echo "    Privates Projekt, Nutzung auf eigene Gefahr, ohne Gewährleistung und Haftung (LICENSE). Fällt Rhiza aus,"
echo "    geht im ganzen Netz kein Internet mehr: vorher den Weg zurück zum alten DNS-Server kennen."

# --------------------------------------------------------------------------- Port 53 auf Linux
# Wer belegt UDP-Port $1? Ausgabe: leer | resolved | andere Programme
port_user() {
	command -v ss >/dev/null 2>&1 || return 0
	out=$(ss -H -lunp "sport = :$1" 2>/dev/null || true)
	[ -n "$out" ] || return 0
	if echo "$out" | grep -qv 'systemd-resolve'; then
		echo "$out" | sed -n 's/.*users:((("\([^"]*\)".*/\1/p' | grep -v '^rhiza$\|^python' | sort -u | tr '\n' ' '
	else
		echo resolved
	fi
}

# systemd-resolved lauscht mit seinem Stub auf 127.0.0.53:53 -> Rhiza bekäme 0.0.0.0:53 nicht.
# Stub aus, /etc/resolv.conf auf die echte Liste von resolved (die Maschine selbst fragt weiter wie bisher).
free_resolved_stub() {
	say "systemd-resolved belegt Port 53 (Stub 127.0.0.53) – schalte den Stub ab"
	mkdir -p /etc/systemd/resolved.conf.d
	printf '# von Rhiza install.sh: Port 53 für Rhiza frei machen\n[Resolve]\nDNSStubListener=no\n' \
		> /etc/systemd/resolved.conf.d/rhiza.conf
	if [ "$(readlink /etc/resolv.conf 2>/dev/null || true)" != /run/systemd/resolve/resolv.conf ] \
		&& readlink /etc/resolv.conf 2>/dev/null | grep -q 'stub-resolv.conf'; then
		ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
	fi
	systemctl restart systemd-resolved
	echo "    rückgängig: rm /etc/systemd/resolved.conf.d/rhiza.conf && ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf && systemctl restart systemd-resolved"
}

# Port für eine neue Konfiguration festlegen: --port, sonst 53 (Stub von resolved wird frei gemacht),
# sonst – wenn ein anderer DNS-Dienst 53 hat – 5300 daneben.
choose_port() {
	[ -n "$PORT" ] && return 0
	PORT=53
	u=$(port_user 53)
	if [ "$u" = resolved ]; then
		free_resolved_stub
	elif [ -n "$u" ]; then
		warn "Port 53 belegt von: $u– Rhiza lauscht vorerst auf 5300 (später: listen in der Konfiguration)"
		PORT=5300
	fi
}

ip_hint() {
	hostname -I 2>/dev/null | awk '{print $1}' || true
}

# --------------------------------------------------------------------------- Debian / Ubuntu
install_debian() {
	command -v systemctl >/dev/null 2>&1 || die "systemd fehlt – auf diesem System: sh install.sh docker"
	say "Pakete (apt): python3, python3-venv"
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq
	apt-get install -y -qq python3 python3-venv ca-certificates iproute2 >/dev/null
	python3 -c 'import sys; assert sys.version_info >= (3, 11), sys.version' \
		|| die "Python ab 3.11 nötig (Debian 12 / Ubuntu 24.04 oder neuer)"

	id rhiza >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/rhiza --shell /usr/sbin/nologin rhiza
	mkdir -p /opt/rhiza /etc/rhiza /var/lib/rhiza
	chown rhiza:rhiza /var/lib/rhiza && chmod 700 /var/lib/rhiza

	PYV=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
	if [ ! -x /opt/rhiza/venv/bin/python ] || [ "$(/opt/rhiza/venv/bin/python -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null)" != "$PYV" ]; then
		say "Python-Umgebung /opt/rhiza/venv (Python $PYV)"
		rm -rf /opt/rhiza/venv
		python3 -m venv /opt/rhiza/venv
	fi
	say "Pakete (pip): $(grep -v '^#' "$SRC/contrib/requirements.txt" | tr '\n' ' ')"
	/opt/rhiza/venv/bin/pip install -q --disable-pip-version-check -r "$SRC/contrib/requirements.txt"

	say "Code nach /opt/rhiza/app"
	rm -rf /opt/rhiza/app.neu
	mkdir -p /opt/rhiza/app.neu
	cp -R "$SRC/rhiza" /opt/rhiza/app.neu/rhiza
	chmod -R u=rwX,go=rX /opt/rhiza/app.neu      # der Dienst läuft als Benutzer rhiza
	find /opt/rhiza/app.neu -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf /opt/rhiza/app.alt
	[ -d /opt/rhiza/app ] && mv /opt/rhiza/app /opt/rhiza/app.alt
	mv /opt/rhiza/app.neu /opt/rhiza/app
	cp "$SRC/README.md" /opt/rhiza/README.md 2>/dev/null || true

	cat > /usr/local/bin/rhiza <<'W'
#!/bin/sh
# Rhiza-Befehle (rhiza query NAME, rhiza selftest, rhiza health, rhiza queries --summary, rhiza passwd …).
# Als root läuft alles außer passwd/init als Benutzer rhiza – sonst legte z. B. "queries" Dateien in
# /var/lib/rhiza an, die dem Dienst nicht gehören.
set -- -c /etc/rhiza/rhiza.toml "$@"
case "${3:-}" in passwd|init) ;; *)
	[ "$(id -u)" = 0 ] && exec runuser -u rhiza -- env PYTHONPATH=/opt/rhiza/app /opt/rhiza/venv/bin/python -m rhiza "$@" ;;
esac
PYTHONPATH=/opt/rhiza/app exec /opt/rhiza/venv/bin/python -m rhiza "$@"
W
	chmod 755 /usr/local/bin/rhiza

	[ -f /etc/rhiza/rhiza.toml ] || choose_port
	PYTHONPATH=/opt/rhiza/app /opt/rhiza/venv/bin/python -m rhiza init /etc/rhiza/rhiza.toml \
		--template "$SRC/contrib/linux/rhiza.toml" ${PORT:+--port "$PORT"}
	chown root:rhiza /etc/rhiza/rhiza.toml && chmod 640 /etc/rhiza/rhiza.toml

	install -m 644 "$SRC/contrib/linux/rhiza.service" /etc/systemd/system/rhiza.service
	systemctl daemon-reload
	systemctl enable -q rhiza
	if [ "$START" = 1 ]; then
		say "Starte Rhiza neu"
		systemctl restart rhiza
		wait_health "/usr/local/bin/rhiza health" || { journalctl -u rhiza -n 30 --no-pager; die "Rhiza antwortet nicht"; }
	fi
	say "Fertig. Oberfläche: http://$(ip_hint):8053/   Log: journalctl -u rhiza -f   Befehle: rhiza --help"
}

wait_health() {
	i=0
	while [ $i -lt 60 ]; do
		if $1 >/dev/null 2>&1; then echo "    Rhiza antwortet: $($1 2>&1 | head -1)"; return 0; fi
		sleep 1
		i=$((i + 1))
	done
	return 1
}

# --------------------------------------------------------------------------- Docker
install_docker() {
	command -v docker >/dev/null 2>&1 || die "docker fehlt (Debian/Ubuntu: sh install.sh debian für die Installation ohne Docker)"
	say "Baue Bild rhiza:latest"
	docker build -q -t rhiza:latest "$SRC" >/dev/null
	fresh=0
	docker volume inspect rhiza-data >/dev/null 2>&1 || fresh=1
	if [ $fresh = 1 ]; then
		choose_port
		docker volume create rhiza-data >/dev/null
	fi
	[ "$START" = 1 ] || { say "Bild gebaut – Start: docker compose up -d (oder sh install.sh docker)"; return 0; }
	say "Starte Container rhiza (Host-Netz, Daten im Volume rhiza-data)"
	docker rm -f rhiza >/dev/null 2>&1 || true
	docker run -d --name rhiza --restart unless-stopped --network host \
		-v rhiza-data:/data -e TZ="${TZ:-Europe/Berlin}" ${PORT:+-e RHIZA_DNS_PORT="$PORT"} rhiza:latest >/dev/null
	wait_health "docker exec rhiza python -m rhiza -c /data/rhiza.toml health" \
		|| { docker logs --tail 30 rhiza; die "Rhiza antwortet nicht"; }
	docker logs rhiza 2>&1 | grep -A1 'Start-Passwort' || true
	say "Fertig. Oberfläche: http://$(ip_hint):8053/   Log: docker logs -f rhiza   Befehle: docker exec rhiza python -m rhiza -c /data/rhiza.toml --help"
}

# --------------------------------------------------------------------------- OPNsense
# Private IPv4-Adressen der internen Schnittstellen (je Zeile eine). Ausgenommen: Loopback und alles, was in der
# config.xml nach WAN aussieht (Schlüssel „wan“, eigenes Gateway oder Adresse per DHCP/PPPoE) – auch wenn die
# WAN-Adresse privat ist (Router davor).
opnsense_lan_addrs() {
	ex=$(php -r '$x = @simplexml_load_file("/conf/config.xml");
		if ($x && isset($x->interfaces)) foreach ($x->interfaces->children() as $k => $i) {
			if ($k === "wan" || (string)$i->gateway !== "" || !filter_var((string)$i->ipaddr, FILTER_VALIDATE_IP)) echo $i->if, " ";
		}' 2>/dev/null)
	ifconfig -a inet 2>/dev/null | awk -v ex=" $ex " '
		/^[^ \t]/ { dev = $1; sub(/:$/, "", dev) }
		$1 == "inet" && dev != "lo0" && index(ex, " " dev " ") == 0 &&
			$2 ~ /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/ { print $2 }' | sort -u -t . -k1,1n -k2,2n -k3,3n -k4,4n
}

install_opnsense() {
	PY=/usr/local/bin/python3
	[ -x "$PY" ] || die "python3 fehlt auf der OPNsense"
	PYV=$($PY -c 'import sys; print("%d%d" % sys.version_info[:2])')
	say "Pakete (pkg, aus dem OPNsense-Repo): py$PYV-dnspython py$PYV-h2 py$PYV-aioquic py$PYV-httpx git"
	pkg install -y -q "py$PYV-dnspython" "py$PYV-h2" "py$PYV-aioquic" "py$PYV-httpx" git >/dev/null

	if [ ! -f /usr/plugins/Mk/plugins.mk ]; then
		say "Bauwerkzeug: opnsense/plugins (nur Mk Scripts Templates Keywords) nach /usr/plugins"
		[ -e /usr/plugins ] && die "/usr/plugins gibt es, aber ohne Mk/plugins.mk – bitte prüfen"
		git clone -q --depth 1 --filter=blob:none --sparse https://github.com/opnsense/plugins /usr/plugins
		git -C /usr/plugins sparse-checkout set Mk Scripts Templates Keywords
	fi

	fresh=0
	[ -f /usr/local/etc/rhiza.toml ] || fresh=1
	say "Baue und installiere das Plugin os-rhiza"
	sh "$SRC/contrib/os-rhiza/build.sh" "$SRC" install > /tmp/rhiza-build.log 2>&1 \
		|| { tail -20 /tmp/rhiza-build.log; die "Plugin-Bau fehlgeschlagen (ganzes Log: /tmp/rhiza-build.log)"; }
	T=/usr/local/etc/rhiza.toml
	if [ $fresh = 1 ] && [ -n "$PORT" ] && [ "$PORT" != 5300 ]; then
		sed -i '' "s/:5300\"/:$PORT\"/g" "$T"
	fi
	if [ $fresh = 1 ] || [ $LISTEN_LAN = 1 ]; then   # gleich aus dem LAN erreichbar: alle internen Adressen dazu
		P=${PORT:-5300}
		L="\"127.0.0.1:$P\""
		for a in $(opnsense_lan_addrs); do L="$L, \"$a:$P\""; done
		sed -i '' "s|^listen = .*|listen = [$L]   # 127.0.0.1 + interne Schnittstellen (install.sh); WAN nie|" "$T"
	fi
	chmod 600 "$T"

	if [ "$START" = 1 ]; then
		if [ $fresh = 1 ]; then
			say "Aktiviere den Dienst (Dienste → Rhiza DNS → Dienst & Sicherung)"
			php -r 'require_once("script/load_phalcon.php");
				$m = new \OPNsense\Rhiza\General(); $m->enabled = "1"; $m->serializeToConfig();
				\OPNsense\Core\Config::getInstance()->save(["description" => "Rhiza: Dienst aktiviert (install.sh)"]);'
			configctl template reload OPNsense/Rhiza >/dev/null
			configctl rhiza start >/dev/null
		elif grep -q 'YES' /etc/rc.conf.d/rhiza 2>/dev/null; then
			say "Starte Rhiza neu"
			configctl rhiza restart >/dev/null
		else
			warn "Dienst ist in der OPNsense ausgeschaltet – nicht gestartet (Dienste → Rhiza DNS)"
			START=0
		fi
	fi
	if [ "$START" = 1 ]; then
		wait_health "env PYTHONPATH=/usr/local/rhiza $PY -m rhiza -c $T health" || { tail -30 /var/log/rhiza.log; die "Rhiza antwortet nicht"; }
		say "Monit-Prüfung abgleichen (Dienste → Monit, Eintrag rhiza)"
		echo "    $(/usr/local/opnsense/scripts/OPNsense/Rhiza/monit_sync.php 2>&1 | tail -1)"
	fi
	say "Fertig. Oberfläche: OPNsense → Dienste → Rhiza DNS   Log: /var/log/rhiza.log   Konfiguration: $T"
	if [ $fresh = 1 ] || [ $LISTEN_LAN = 1 ]; then
		echo "    Rhiza lauscht auf $(sed -n 's/^listen = \(\[[^]]*\]\).*/\1/p' "$T")"
		echo "    Umstieg auf Port 53 (Unbound vorher aus): sed -i '' '/^listen = /s/:5300\"/:53\"/g' $T; configctl rhiza restart"
	fi
	return 0
}

case "$MODE" in
	opnsense) install_opnsense ;;
	debian) install_debian ;;
	docker) install_docker ;;
esac
