"""Komplette Test-Hierarchie: Root -> TLDs -> autoritative Server, alle lokal.

  127.0.0.10  Root a            127.0.0.11  Root b (tot)
  127.0.0.20  de.  ns1          127.0.0.21  de.  ns2 (tot)
  127.0.0.30  com.
  127.0.0.40  example.de
  127.0.0.41  slow.de a (300 ms)   127.0.0.42 slow.de b (schnell)
  127.0.0.43  tc.de (UDP immer TC)  127.0.0.44 nocase.de (kein 0x20)
  127.0.0.45  poison.de (Poisoning-Versuch)
  127.0.0.46  lame.de ns (REFUSED)  127.0.0.47 lame.de ns2 (gut)
  127.0.0.48  broken.de (SERVFAIL)  127.0.0.49 ent.de (NXDOMAIN für Zwischenknoten)
  127.0.0.50  provider.com + outside.de (NS ohne Glue, out-of-bailiwick)
  127.0.0.51  infra.de + dnshost.com    127.0.0.52 zweistufig.de
              (wie netcup: NS ohne Glue, deren Zone wieder NS ohne Glue hat)
  127.0.0.60  Abfang-Box (für den Selbsttest)
"""

from __future__ import annotations

import contextlib

from rhiza.config import Config

from .fakeauth import FakeAuth

PORT = 15353

ROOT = """
$ORIGIN .
$TTL 86400
@ SOA a.rootsrv. admin.rootsrv. 1 3600 600 86400 3600
@ NS a.rootsrv.
@ NS b.rootsrv.
a.rootsrv. A 127.0.0.10
b.rootsrv. A 127.0.0.11
de. 172800 NS ns1.nic.de.
de. 172800 NS ns2.nic.de.
ns1.nic.de. 172800 A 127.0.0.20
ns2.nic.de. 172800 A 127.0.0.21
com. 172800 NS a.gtld.com.
a.gtld.com. 172800 A 127.0.0.30
"""

DE = """
$ORIGIN de.
$TTL 86400
@ SOA ns1.nic admin.nic 1 3600 600 86400 300
@ NS ns1.nic
@ NS ns2.nic
ns1.nic A 127.0.0.20
ns2.nic A 127.0.0.21
example NS ns1.example
ns1.example A 127.0.0.40
outside NS ns.provider.com.
slow NS a.slow
slow NS b.slow
a.slow A 127.0.0.41
b.slow A 127.0.0.42
tc NS ns.tc
ns.tc A 127.0.0.43
nocase NS ns.nocase
ns.nocase A 127.0.0.44
poison NS ns.poison
ns.poison A 127.0.0.45
lame NS ns.lame
lame NS ns2.lame
ns.lame A 127.0.0.46
ns2.lame A 127.0.0.47
broken NS ns.broken
ns.broken A 127.0.0.48
ent NS ns.ent
ns.ent A 127.0.0.49
glueless NS ns.glueless
zweistufig NS a.dnshost.com.
zweistufig NS b.dnshost.com.
infra NS ns1.infra
infra NS ns2.infra
ns1.infra A 127.0.0.51
ns2.infra A 127.0.0.51
"""

COM = """
$ORIGIN com.
$TTL 86400
@ SOA a.gtld admin.gtld 1 3600 600 86400 300
@ NS a.gtld
a.gtld A 127.0.0.30
provider NS ns.provider
ns.provider A 127.0.0.50
dnshost NS ns1.infra.de.
dnshost NS ns2.infra.de.
"""

BIG_TXT = " ".join(f'"{"x" * 200}"' for _ in range(10))

EXAMPLE = f"""
$ORIGIN example.de.
$TTL 3600
@ SOA ns1 admin 1 3600 600 86400 300
@ NS ns1
ns1 A 127.0.0.40
www A 192.0.2.80
www AAAA 2001:db8::80
alias CNAME www
extern CNAME cdn.provider.com.
loop1 CNAME loop2
loop2 CNAME loop1
deep.a.b.c A 192.0.2.99
big TXT {BIG_TXT}
; Rebind-Schutz: öffentliche Namen mit privaten Adressen
intern A 192.168.5.9
intern6 AAAA fd00::5
gemappt AAAA ::ffff:10.0.0.1
gemischt A 192.168.5.138
gemischt A 192.0.2.82
zu-intern CNAME intern
dnsbl A 127.0.0.2
"""

PROVIDER = """
$ORIGIN provider.com.
$TTL 3600
@ SOA ns admin 1 3600 600 86400 300
@ NS ns
ns A 127.0.0.50
cdn A 192.0.2.50
"""

OUTSIDE = """
$ORIGIN outside.de.
$TTL 3600
@ SOA ns.provider.com. admin.provider.com. 1 3600 600 86400 300
@ NS ns.provider.com.
www A 192.0.2.60
"""

SLOW = "\n".join([
    "$ORIGIN slow.de.", "$TTL 3600", "@ SOA a admin 1 3600 600 86400 300",
    "@ NS a", "@ NS b", "a A 127.0.0.41", "b A 127.0.0.42",
    *[f"w{i} A 192.0.2.70" for i in range(40)],
])


def simple(zone: str, ns: str, ip: str, extra: str) -> str:
    return f"""
$ORIGIN {zone}
$TTL 3600
@ SOA {ns} admin 1 3600 600 86400 300
@ NS {ns}
{ns} A {ip}
{extra}
"""


LAME = """
$ORIGIN lame.de.
$TTL 3600
@ SOA ns admin 1 3600 600 86400 300
@ NS ns
@ NS ns2
ns A 127.0.0.46
ns2 A 127.0.0.47
www A 192.0.2.74
"""


# Zweistufig ohne Glue (wie example.de -> *.netcup.net -> *.xaas.systems):
# zweistufig.de NS {a,b}.dnshost.com, dnshost.com NS ns{1,2}.infra.de
INFRA = """
$ORIGIN infra.de.
$TTL 3600
@ SOA ns1 admin 1 3600 600 86400 300
@ NS ns1
@ NS ns2
ns1 A 127.0.0.51
ns2 A 127.0.0.51
"""

DNSHOST = """
$ORIGIN dnshost.com.
$TTL 3600
@ SOA ns1.infra.de. admin 1 3600 600 86400 300
@ NS ns1.infra.de.
@ NS ns2.infra.de.
a A 127.0.0.52
b A 127.0.0.52
"""

ZWEISTUFIG = """
$ORIGIN zweistufig.de.
$TTL 3600
@ SOA a.dnshost.com. admin 1 3600 600 86400 300
@ NS a.dnshost.com.
@ NS b.dnshost.com.
www A 192.0.2.77
"""


LOCALDOMAIN = """
$ORIGIN localdomain.
$TTL 300
@ SOA opnsense admin 1 3600 600 86400 60
@ NS opnsense
opnsense A 192.168.5.1
tablet A 192.168.5.133
tower A 192.168.5.246
"""

REVERSE = """
$ORIGIN 168.192.in-addr.arpa.
$TTL 300
@ SOA opnsense.localdomain. admin.localdomain. 1 3600 600 86400 60
@ NS opnsense.localdomain.
133.5 PTR tablet.localdomain.
246.5 PTR tower.localdomain.
"""


def make_servers() -> dict[str, FakeAuth]:
    p = PORT
    return {
        "root_a": FakeAuth("127.0.0.10", p, [ROOT]),
        "root_b": FakeAuth("127.0.0.11", p, [ROOT], drop=True),
        "de1": FakeAuth("127.0.0.20", p, [DE]),
        "de2": FakeAuth("127.0.0.21", p, [DE], drop=True),
        "com": FakeAuth("127.0.0.30", p, [COM]),
        "example": FakeAuth("127.0.0.40", p, [EXAMPLE]),
        "slow_a": FakeAuth("127.0.0.41", p, [SLOW], delay=0.3),
        "slow_b": FakeAuth("127.0.0.42", p, [SLOW]),
        "tc": FakeAuth("127.0.0.43", p, [simple("tc.de.", "ns", "127.0.0.43", "www A 192.0.2.71")], tc=True),
        "nocase": FakeAuth("127.0.0.44", p, [simple("nocase.de.", "ns", "127.0.0.44", "www A 192.0.2.72")], nocase=True),
        "poison": FakeAuth("127.0.0.45", p, [simple("poison.de.", "ns", "127.0.0.45", "www A 192.0.2.73")], poison=True),
        "lame_bad": FakeAuth("127.0.0.46", p, [LAME], refused=True),
        "lame_good": FakeAuth("127.0.0.47", p, [LAME]),
        "broken": FakeAuth("127.0.0.48", p, [simple("broken.de.", "ns", "127.0.0.48", "www A 192.0.2.1")], servfail=True),
        "ent": FakeAuth("127.0.0.49", p, [simple("ent.de.", "ns", "127.0.0.49", "x.y A 192.0.2.75")], ent_nx=True),
        "provider": FakeAuth("127.0.0.50", p, [PROVIDER, OUTSIDE]),
        "infra": FakeAuth("127.0.0.51", p, [INFRA, DNSHOST]),
        "zweistufig": FakeAuth("127.0.0.52", p, [ZWEISTUFIG]),
        "intercept": FakeAuth("127.0.0.60", p, [], intercept=True),
        "dnsmasq": FakeAuth("127.0.0.70", p, [LOCALDOMAIN, REVERSE]),   # DHCP-Namen wie dnsmasq
    }


# Das Lab nutzt die Doku-Netze 192.0.2.0/24 und 2001:db8::/32 als "öffentliche"
# Adressen. Im echten Betrieb stehen sie auf der Rebind-Liste – im Lab müssen sie durch.
LAB_PRIVATE = [n for n in Config().private_addresses if n not in ("192.0.2.0/24", "2001:db8::/32")]


def lab_config(**over) -> Config:
    cfg = Config(
        root_hints=["a.rootsrv.=127.0.0.10", "b.rootsrv.=127.0.0.11"],
        private_addresses=list(LAB_PRIVATE),
        services_url="",                        # nie ins Internet aus den Tests
        catalog_url="",
        upstream_port=PORT, cache_file="", timeout=0.8, resolve_timeout=6.0,
        selftest_on_start=False, selftest_expect_suffix="rootsrv.",
        selftest_canary="127.0.0.250", listen=[],
    )
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


@contextlib.asynccontextmanager
async def lab():
    servers = make_servers()
    for s in servers.values():
        await s.start()
    try:
        yield servers
    finally:
        for s in servers.values():
            await s.stop()
