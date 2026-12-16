"""Root-Hints: Adressen der 13 Root-Server.

Stand: IANA named.root (abgeglichen mit den eingebauten Hints von Unbound,
inkl. neuer b.root-Adresse 170.247.170.2 / 2801:1b8:10::b seit Nov. 2023).
Beim Start wird per Priming (RFC 8109) die aktuelle Liste von einem
Root-Server geholt; diese Tabelle dient nur als Einstieg.
"""

ROOT_HINTS: list[tuple[str, str, str]] = [
    ("a.root-servers.net.", "198.41.0.4", "2001:503:ba3e::2:30"),
    ("b.root-servers.net.", "170.247.170.2", "2801:1b8:10::b"),
    ("c.root-servers.net.", "192.33.4.12", "2001:500:2::c"),
    ("d.root-servers.net.", "199.7.91.13", "2001:500:2d::d"),
    ("e.root-servers.net.", "192.203.230.10", "2001:500:a8::e"),
    ("f.root-servers.net.", "192.5.5.241", "2001:500:2f::f"),
    ("g.root-servers.net.", "192.112.36.4", "2001:500:12::d0d"),
    ("h.root-servers.net.", "198.97.190.53", "2001:500:1::53"),
    ("i.root-servers.net.", "192.36.148.17", "2001:7fe::53"),
    ("j.root-servers.net.", "192.58.128.30", "2001:503:c27::2:30"),
    ("k.root-servers.net.", "193.0.14.129", "2001:7fd::1"),
    ("l.root-servers.net.", "199.7.83.42", "2001:500:9f::42"),
    ("m.root-servers.net.", "202.12.27.33", "2001:dc3::35"),
]


def parse_hints(entries: list[str] | None, ipv6: bool) -> list[tuple[str, str]]:
    """Liefert [(ns_name, ip)]. `entries` überschreibt die eingebauten Hints
    im Format "name=ip" (für Tests oder Spezialfälle)."""
    if entries:
        out = []
        for e in entries:
            name, ip = e.split("=", 1)
            if not name.endswith("."):
                name += "."
            out.append((name.strip().lower(), ip.strip()))
        return out
    out = [(n, v4) for n, v4, _ in ROOT_HINTS]
    if ipv6:
        out += [(n, v6) for n, _, v6 in ROOT_HINTS]
    return out
