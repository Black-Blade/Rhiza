"""Lab ohne Loopback-Aliase (macOS, FreeBSD/OPNsense).

Linux bedient ganz 127.0.0.0/8, dort laufen die Lab-Server wirklich auf
127.0.0.10, .20, … . macOS und FreeBSD haben auf lo0 nur 127.0.0.1 –
dann wird jede Lab-Adresse auf 127.0.0.1 mit eigenem Port abgebildet:

    (127.0.0.Z, P)  ->  (127.0.0.1, 20000 + Z * 20 + (P - 15350))

Gilt für 127.0.0.2 … 127.0.0.254 und Ports 15350 … 15369. Alles andere bleibt,
wie es ist. Der Resolver sieht weiter die Lab-IPs (Infra, Traces, Asserts),
nur Bind und Versand werden umgeleitet (conftest.py patcht dnspython und
rhiza.server.parse_listen).

RHIZA_LAB_MAP=1 erzwingt die Abbildung, RHIZA_LAB_MAP=0 schaltet sie ab.
"""

from __future__ import annotations

import os
import socket

PORT_LO, PORT_HI = 15350, 15369


def _aliases_missing() -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.10", 0))
        return False
    except OSError:
        return True


_env = os.environ.get("RHIZA_LAB_MAP")
ACTIVE = _aliases_missing() if _env is None else _env == "1"


def addr(ip: str, port: int) -> tuple[str, int]:
    if not ACTIVE or not (PORT_LO <= port <= PORT_HI):
        return ip, port
    parts = ip.split(".")
    if len(parts) != 4 or parts[:3] != ["127", "0", "0"]:
        return ip, port
    z = int(parts[3])
    if not 2 <= z <= 254:
        return ip, port
    return "127.0.0.1", 20000 + z * 20 + (port - PORT_LO)
