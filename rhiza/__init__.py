"""Rhiza (ῥίζα, „Wurzel“) – eigener rekursiver DNS-Resolver ab den Root-Servern."""

import json as _json
import os as _os


def _build() -> dict:
    """Version aus rhiza/VERSION (schreibt contrib/pack.sh ins Archiv). Ohne die Datei (Git-Arbeitskopie): 0.1.0-dev."""
    try:
        with open(_os.path.join(_os.path.dirname(__file__), "VERSION"), encoding="utf-8") as f:
            d = _json.load(f)
        return {"version": str(d["version"]), "commit": d.get("commit"), "date": d.get("date")}
    except (OSError, ValueError, KeyError, TypeError):
        return {"version": "0.1.0-dev", "commit": None, "date": None}


BUILD = _build()
__version__ = BUILD["version"]
