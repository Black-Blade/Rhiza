#!/bin/sh
# Öffentlichen Stand bauen: eingecheckter Stand (HEAD) ohne private Teile in einen Checkout des öffentlichen Repos
# kopieren und dort committen (nicht pushen). Prüft vorher alle Dateien gegen scripts/public-deny.txt (lokal, nie im Repo)
# und bricht bei einem Treffer ab.
#   sh contrib/tools/public_export.sh ../rhiza-public
set -eu
ZIEL=${1:?"Aufruf: sh contrib/tools/public_export.sh <Checkout des öffentlichen Repos>"}
ZIEL=$(cd "$ZIEL" && pwd)
cd "$(git rev-parse --show-toplevel)"
DENY=scripts/public-deny.txt
[ -f "$DENY" ] || { echo "fehlt: $DENY (je Zeile ein Muster)"; exit 1; }
git diff --quiet HEAD -- || { echo "Erst committen – exportiert wird nur HEAD."; exit 1; }
[ -d "$ZIEL/.git" ] || { echo "$ZIEL ist kein Git-Checkout"; exit 1; }

TMP=$(mktemp -d); PAT=$(mktemp); trap 'rm -rf "$TMP" "$PAT"' EXIT
git archive HEAD | tar -x -C "$TMP"
rm -rf "$TMP/CLAUDE.md" "$TMP/dist" "$TMP/scripts" "$TMP/contrib/mikrotik"      # nur privat
N=$(git rev-list --count HEAD); C=$(git rev-parse --short HEAD); D=$(git log -1 --format=%cs)
printf '{"version": "0.1.%s", "commit": "%s", "date": "%s"}\n' "$N" "$C" "$D" > "$TMP/rhiza/VERSION"

grep -vE '^[[:space:]]*(#|$)' "$DENY" > "$PAT"
if grep -rilaE -f "$PAT" "$TMP" >/dev/null; then
  echo "STOP – private Muster gefunden:"
  grep -rinaoE -f "$PAT" "$TMP" | sed "s|$TMP/||" | cut -c1-160 | head -40
  exit 1
fi

rsync -a --delete --exclude .git "$TMP"/ "$ZIEL"/
cd "$ZIEL"
git add -A && git add -f rhiza/VERSION
if git diff --cached --quiet; then echo "Nichts Neues (0.1.$N)."; exit 0; fi
git commit -q -m "Rhiza 0.1.$N ($D)"
echo "Committet in $ZIEL: Rhiza 0.1.$N – prüfen, dann: git -C \"$ZIEL\" push"
