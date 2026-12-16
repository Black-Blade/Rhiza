#!/bin/sh
# Rhiza von hier aus auf einen anderen Rechner ausrollen (Installation oder Update) – über SSH, ohne Git dort.
#
#   sh rollout.sh root@host                     erkennt dort selbst: OPNsense / Debian-Ubuntu / Docker
#   sh rollout.sh root@host docker --port 5300  Art und Optionen wie bei install.sh
#   SSH="ssh -p 2222" sh rollout.sh root@fw     eigener SSH-Aufruf (Port, Schlüssel …)
#
# Packt den eingecheckten Stand (git archive HEAD), schickt ihn als tar und startet dort install.sh.
# Nicht eingecheckte Änderungen gehen NICHT mit (Absicht: nur, was im Git steht).
set -eu
HOST=${1:?Ziel angeben, z. B. root@192.0.2.10}
shift
SSH=${SSH:-ssh}
cd "$(dirname "$0")"
git diff --quiet HEAD -- rhiza contrib install.sh || echo "Hinweis: nicht eingecheckte Änderungen gehen nicht mit" >&2
ARGS=""
for a in "$@"; do
	case "$a" in *[!A-Za-z0-9=._-]*) echo "Ungültiges Argument: $a" >&2; exit 2 ;; esac
	ARGS="$ARGS $a"
done
# sh -c auf der Gegenseite: root hat auf der OPNsense csh
# Version wie contrib/pack.sh (0.1.<Commits>, Commit, Datum) – sonst zeigt Rhiza 0.1.0-dev
V="{\"version\": \"0.1.$(git rev-list --count HEAD)\", \"commit\": \"$(git rev-parse --short=7 HEAD)\", \"date\": \"$(git log -1 --format=%cs HEAD)\"}"
git archive --format=tar --add-virtual-file="rhiza/VERSION:$V
" HEAD rhiza contrib install.sh README.md Dockerfile compose.yaml .dockerignore \
	| $SSH "$HOST" "sh -c 'D=\$(mktemp -d /tmp/rhiza-src.XXXXXX) && tar -xf - -C \$D && sh \$D/install.sh $ARGS; r=\$?; rm -rf \$D; exit \$r'"
