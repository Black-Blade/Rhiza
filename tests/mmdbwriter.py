"""Mini-Schreiber für MaxMind-DB-Dateien – nur für Tests (IPv6-Baum, 24-Bit-Einträge, ohne Zeiger).
Nach derselben offenen Formatbeschreibung wie rhiza/geoip.py; IPv4 liegt unter ::/96."""

import ipaddress
import struct


def _ctrl(typ: int, size: int) -> bytes:
    if size < 29:
        s, extra = size, b""
    elif size < 285:
        s, extra = 29, bytes([size - 29])
    elif size < 65821:
        s, extra = 30, (size - 285).to_bytes(2, "big")
    else:
        s, extra = 31, (size - 65821).to_bytes(3, "big")
    if typ <= 7:
        return bytes([(typ << 5) | s]) + extra
    return bytes([s, typ - 7]) + extra


def enc(v) -> bytes:
    if isinstance(v, bool):
        return _ctrl(14, int(v))
    if isinstance(v, str):
        b = v.encode()
        return _ctrl(2, len(b)) + b
    if isinstance(v, float):
        return _ctrl(3, 8) + struct.pack(">d", v)
    if isinstance(v, int):
        b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big") if v else b""
        return _ctrl(6 if v < 2 ** 32 else 9, len(b)) + b
    if isinstance(v, dict):
        return _ctrl(7, len(v)) + b"".join(enc(k) + enc(x) for k, x in v.items())
    if isinstance(v, list):
        return _ctrl(11, len(v)) + b"".join(enc(x) for x in v)
    raise TypeError(v)


def write(path: str, entries: list[tuple[str, dict]], build_epoch: int = 1_793_500_000) -> None:
    nodes: list[list] = [[None, None]]
    data, offsets = b"", {}
    for net, rec in sorted(entries, key=lambda e: ipaddress.ip_network(e[0]).prefixlen
                           + (96 if ipaddress.ip_network(e[0]).version == 4 else 0)):
        n = ipaddress.ip_network(net)          # breitere Netze zuerst, genauere hängen sich darunter
        if n.version == 4:
            bits = "0" * 96 + format(int(n.network_address), "032b")[:n.prefixlen]
        else:
            bits = format(int(n.network_address), "0128b")[:n.prefixlen]
        key = repr(rec)
        if key not in offsets:
            offsets[key] = len(data)
            data += enc(rec)
        node = 0
        for i, b in enumerate(bits):
            b = int(b)
            if i == len(bits) - 1:
                nodes[node][b] = ("data", offsets[key])
            else:
                nxt = nodes[node][b]
                if not isinstance(nxt, int):         # leer oder breiteres Netz: aufteilen, Rest erbt
                    nodes.append([nxt, nxt])
                    nxt = nodes[node][b] = len(nodes) - 1
                node = nxt
    count = len(nodes)

    def rec_val(r):
        if r is None:
            return count
        if isinstance(r, int):
            return r
        return count + 16 + r[1]
    tree = b"".join(rec_val(l).to_bytes(3, "big") + rec_val(r).to_bytes(3, "big") for l, r in nodes)
    meta = {"binary_format_major_version": 2, "binary_format_minor_version": 0, "build_epoch": build_epoch,
            "database_type": "Rhiza-Test", "description": {"en": "Test"}, "ip_version": 6,
            "languages": ["de", "en"], "node_count": count, "record_size": 24}
    with open(path, "wb") as fh:
        fh.write(tree + b"\x00" * 16 + data + b"\xab\xcd\xefMaxMind.com" + enc(meta))


def place(cc, country_de, city, lat, lon, eu):
    return {"city": {"names": {"en": city}}, "country": {"iso_code": cc, "is_in_european_union": eu,
            "names": {"de": country_de, "en": country_de}}, "location": {"latitude": lat, "longitude": lon}}
