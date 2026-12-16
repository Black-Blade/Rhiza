#!/bin/sh
# Rhiza packen – Archive für das Update unter Einstellungen (Kanäle stabil / beta).
#
#   sh contrib/pack.sh            beta aus dem eingecheckten Stand (HEAD) bauen und committen
#   sh contrib/pack.sh promote    den geprüften beta-Stand UNVERÄNDERT zu stabil machen (gleiche Datei, gleiche Version)
#   sh contrib/pack.sh --no-commit …   nur die Dateien schreiben
#
# Ergebnis in dist/:
#   rhiza-beta.tar.gz, rhiza-stable.tar.gz   Archive (install.sh + rhiza/ + contrib/ …), darin rhiza/VERSION
#   rhiza.tar.gz                             = stabil (für die Handinstallation, docs/installation-opnsense.md)
#   channels.json                            {stable|beta: {version, commit, date, sha256, size, file}} – das liest Rhiza
#
# Version = 0.1.<Anzahl Commits bis HEAD>, dazu Commit-Kurz-ID und Datum. Nur Eingechecktes kommt ins Archiv.
# Pushen bleibt Handarbeit (git push).
set -eu
cd "$(dirname "$0")/.."
COMMIT=1
[ "${1:-}" = "--no-commit" ] && { COMMIT=0; shift; }
CMD=${1:-beta}
PATHS="rhiza contrib install.sh README.md LICENSE docs Dockerfile compose.yaml .dockerignore"
mkdir -p dist

case "$CMD" in
beta)
	# shellcheck disable=SC2086
	git diff --quiet HEAD -- $PATHS || { echo "Nicht eingecheckte Änderungen – erst committen (sonst fehlen sie im Archiv)" >&2; exit 1; }
	N=$(git rev-list --count HEAD)
	C=$(git rev-parse --short=7 HEAD)
	D=$(git log -1 --format=%cs HEAD)
	V="0.1.$N"
	J="{\"version\": \"$V\", \"commit\": \"$C\", \"date\": \"$D\"}"
	# shellcheck disable=SC2086
	git archive --format=tar.gz --add-virtual-file="rhiza/VERSION:$J
" -o dist/rhiza-beta.tar.gz HEAD $PATHS
	python3 - "$V" "$C" "$D" <<'EOF'
import hashlib, json, os, sys
v, c, d = sys.argv[1:4]
p = "dist/channels.json"
ch = json.load(open(p)) if os.path.exists(p) else {}
raw = open("dist/rhiza-beta.tar.gz", "rb").read()
ch["beta"] = {"version": v, "commit": c, "date": d, "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw),
              "file": "dist/rhiza-beta.tar.gz"}
open(p, "w").write(json.dumps(ch, indent=2, sort_keys=True) + "\n")
print(f"beta {v} ({c}, {d}) – {len(raw)} Byte")
EOF
	MSG="dist: beta $V ($C)"
	;;
promote)
	[ -f dist/rhiza-beta.tar.gz ] || { echo "Kein beta-Stand – erst: sh contrib/pack.sh" >&2; exit 1; }
	cp dist/rhiza-beta.tar.gz dist/rhiza-stable.tar.gz
	cp dist/rhiza-beta.tar.gz dist/rhiza.tar.gz
	V=$(python3 - <<'EOF'
import hashlib, json
p = "dist/channels.json"
ch = json.load(open(p))
raw = open("dist/rhiza-stable.tar.gz", "rb").read()
b = ch["beta"]
if hashlib.sha256(raw).hexdigest() != b["sha256"]:
    raise SystemExit("rhiza-beta.tar.gz passt nicht zu channels.json – neu packen")
ch["stable"] = dict(b, file="dist/rhiza-stable.tar.gz")
open(p, "w").write(json.dumps(ch, indent=2, sort_keys=True) + "\n")
print(b["version"])
EOF
)
	echo "stabil = $V"
	MSG="dist: stabil $V"
	;;
*)
	sed -n '2,15p' "$0"; exit 2 ;;
esac

if [ $COMMIT = 1 ]; then
	git add dist/channels.json dist/rhiza-beta.tar.gz
	[ "$CMD" = promote ] && git add dist/rhiza-stable.tar.gz dist/rhiza.tar.gz
	git commit -q -m "$MSG" -- dist
	echo "committet: $MSG (noch nicht gepusht)"
fi
