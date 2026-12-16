"""Filter-Neuaufbau in eigenem Prozess (aufgerufen von FilterSet, nicht von Hand).

    python -m rhiza.filterproc ZIELDATEI   < Spezifikation (JSON)   > Ergebnis (pickle)

Baut die SQLite-Datei der einfachen Regeln unter ZIELDATEI und schreibt die übrigen
Engine-Daten (komplexe Regeln, Zählungen, Warnungen) als pickle auf stdout. Eigener Prozess =
eigene GIL: der DNS-Dienst wird während des Aufbaus (~17 s bei 2,3 Mio. Regeln) nicht gebremst.
"""

from __future__ import annotations

import json
import os
import pickle
import sys

from .filter import build_engine


def main() -> int:
    path = sys.argv[1]
    spec = json.load(sys.stdin)
    try:
        os.nice(10)                                        # DNS hat Vorrang vor dem Aufbau
    except OSError:
        pass
    e, notes = build_engine(spec, path)
    state = {"engine": e.export(), "notes": notes}
    e.close()
    sys.stdout.buffer.write(pickle.dumps(state, protocol=pickle.HIGHEST_PROTOCOL))
    return 0


if __name__ == "__main__":
    sys.exit(main())
