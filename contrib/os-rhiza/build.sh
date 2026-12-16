#!/bin/sh
# Plugin os-rhiza bauen (und auf Wunsch installieren) – auf der OPNsense, aus einem entpackten Rhiza-Repo.
#
#   sh contrib/os-rhiza/build.sh /pfad/zum/repo            -> Paket unter /usr/plugins/dns/rhiza/work/pkg/
#   sh contrib/os-rhiza/build.sh /pfad/zum/repo install    -> zusätzlich installieren (make upgrade)
#
# Braucht eine Kopie von opnsense/plugins unter /usr/plugins (Mk/plugins.mk):
#   git clone --depth 1 https://github.com/opnsense/plugins /usr/plugins
# Python-Code und Oberfläche kommen beim Bauen aus dem Repo dazu (nicht doppelt im Git):
#   rhiza/          -> /usr/local/rhiza/rhiza
#   rhiza/ui/...    -> /usr/local/opnsense/www/js/rhiza/   (= /ui/js/rhiza/ in der OPNsense-Oberfläche)
set -eu
umask 022                                       # sonst fehlen Leserechte, wenn die OPNsense-Oberfläche nicht als root läuft

SRC="${1:?Pfad zum Rhiza-Repo}"
PLUGINS="${PLUGINS:-/usr/plugins}"
[ -f "$SRC/rhiza/__init__.py" ] || { echo "Kein Rhiza-Code in $SRC" >&2; exit 1; }
[ -f "$PLUGINS/Mk/plugins.mk" ] || { echo "opnsense/plugins fehlt unter $PLUGINS" >&2; exit 1; }

D="$PLUGINS/dns/rhiza"
rm -rf "$D"
mkdir -p "$D"
cp -R "$SRC/contrib/os-rhiza/." "$D/"
rm -f "$D/build.sh"
mkdir -p "$D/src/rhiza" "$D/src/opnsense/www/js/rhiza"
cp -R "$SRC/rhiza" "$D/src/rhiza/rhiza"                    # samt ui/ für die eigene Oberfläche (Port 8053)
find "$D/src/rhiza" -name __pycache__ -type d -prune -exec rm -rf {} +
# Paket-Version aus rhiza/VERSION (contrib/pack.sh) – sonst bleibt 0.1 aus dem Makefile
PV=$(sed -n 's/.*"version": *"\([0-9][0-9.]*\)".*/\1/p' "$SRC/rhiza/VERSION" 2>/dev/null || true)
[ -n "$PV" ] && sed -i '' "s/^PLUGIN_VERSION=.*/PLUGIN_VERSION=		$PV/" "$D/Makefile"
cp "$SRC"/rhiza/ui/* "$D/src/opnsense/www/js/rhiza/"        # Seiten im OPNsense-Menü
# OPNsense liefert /ui/js/ mit max-age=180000 (50 h) aus -> Versionskennung, sonst läuft im Browser altes app.js weiter
W="$D/src/opnsense/www/js/rhiza"
V=$(cat "$W/app.js" "$W/app.css" "$W/i18n.js" "$W/en.js" "$W/anleitung.pdf" "$W/hilfe.json" | openssl dgst -sha256 | awk '{print substr($NF, 1, 12)}')
sed -e "s|href=\"app.css\"|href=\"app.css?v=$V\"|" -e "s|src=\"app.js\"|src=\"app.js?v=$V\"|" \
    -e "s|src=\"i18n.js\"|src=\"i18n.js?v=$V\"|" -e "s|src=\"en.js\"|src=\"en.js?v=$V\"|" "$W/embed.html" > "$W/embed.html.neu"
mv "$W/embed.html.neu" "$W/embed.html"
grep -q "app.js?v=$V" "$W/embed.html" || { echo "Versionskennung in embed.html fehlt" >&2; exit 1; }

chmod -R u=rwX,go=rX "$D"                                    # egal, mit welchen Rechten das Archiv ausgepackt wurde

cd "$D"
make package PLUGIN_DEVEL=
ls -l work/pkg/
if [ "${2:-}" = "install" ]; then
	make upgrade PLUGIN_DEVEL=
	# Die Installation leert alle Modell-Zwischenspeicher (system_cache_flush) – sofort in EINEM Prozess neu aufbauen,
	# sonst können sich gleichzeitige Zugriffe beim Neuaufbau verklemmen (WireGuard Server <-> Client, s. mdl_cache_warm.php)
	timeout 60 /usr/local/opnsense/scripts/OPNsense/Rhiza/mdl_cache_warm.php || true
fi
