"""rhiza/ui/world.json aus Natural Earth (gemeinfrei) erzeugen – Länderformen für die Weltkarte.

    python contrib/tools/make_world.py ne_110m_admin_0_countries.geojson > rhiza/ui/world.json

Quelle: github.com/nvkelso/natural-earth-vector, geojson/ne_110m_admin_0_countries.geojson.
Ausgabe: {"ISO": ["Name (de)", "SVG-Pfad"]} mit x = Länge, y = -Breite (Grad, 0,1° gerundet),
damit Welt- und Europa-Karte dieselbe Geometrie mit anderem viewBox nutzen. Ohne Antarktis.
"""

import json
import sys


def ring(coords) -> str:
    pts, last = [], None
    for lon, lat in coords:
        p = (round(lon, 1), round(-lat, 1))
        if p != last:
            pts.append(p)
            last = p
    if len(pts) < 3:
        return ""
    fmt = lambda v: f"{v:g}"
    return "M" + "L".join(f"{fmt(x)} {fmt(y)}" for x, y in pts) + "Z"


def main(path: str) -> None:
    data = json.load(open(path, encoding="utf-8"))
    out = {}
    for f in data["features"]:
        p = f["properties"]
        cc = p.get("ISO_A2_EH") or p.get("ISO_A2")
        if not cc or cc == "-99" or cc == "AQ":
            continue
        g = f["geometry"]
        polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
        d = "".join(ring(r) for poly in polys for r in poly)
        if d:
            name = p.get("NAME_DE") or p.get("NAME")
            if cc in out:
                out[cc][1] += d
            else:
                out[cc] = [name, d]
    json.dump(out, sys.stdout, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


if __name__ == "__main__":
    main(sys.argv[1])
