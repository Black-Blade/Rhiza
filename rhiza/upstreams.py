"""Upstream-DNS-Server – Weiterleiten statt Rekursion ab Root, Schreibweise wie bei AdGuard Home
(nach deren Beschreibung nachgebaut, kein Code übernommen).

Eine Zeile je Eintrag:
    94.140.14.140            UDP (bei TC weiter per TCP), Port 53
    94.140.14.140:5353       UDP mit Port;  [2a10:50c0::1:ff]:53  IPv6 mit Port
    udp://dns.example        UDP, Name wird aufgelöst
    tcp://9.9.9.9            TCP
    tls://dns.quad9.net      DNS-over-TLS (853)
    https://dns.quad9.net/dns-query      DNS-over-HTTPS (443, HTTP/2 wenn möglich)
    h3://dns.google/dns-query            DNS-over-HTTPS nur über HTTP/3
    quic://dns.adguard-dns.com           DNS-over-QUIC (853)
    [/fritz.box/]192.168.178.1           nur für diese Domain (und alles darunter)
    [/a.de/b.de/]1.1.1.1 9.9.9.9         mehrere Domains, mehrere Server
    [/*.lan/]192.168.5.1                 nur Namen unter lan, nicht lan selbst
    [/heise.de/]#                        für diese Domain der normale Weg
    # Kommentar

Genauere Domain gewinnt. Namen von Servern (tls://dns.quad9.net …) löst Rhiza selbst ab Root auf
(„Bootstrap“), außer es sind eigene Bootstrap-Server eingetragen. Nicht unterstützt: sdns:// (DNSCrypt).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import random
import re
import time
from dataclasses import dataclass, field

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.query
import dns.rdatatype

from . import transport

log = logging.getLogger("rhiza.upstreams")

try:                                   # DoH: httpx (+ h2 für HTTP/2) – auf der OPNsense mit dnspython dabei
    import httpx  # noqa: F401
    HAVE_DOH = True
except ImportError:                    # pragma: no cover
    HAVE_DOH = False
try:
    import h2  # noqa: F401
    HAVE_H2 = True
except ImportError:                    # pragma: no cover – dann DoH über HTTP/1.1
    HAVE_H2 = False
try:                                   # DoQ / HTTP/3: aioquic
    import aioquic  # noqa: F401
    HAVE_QUIC = True
except ImportError:                    # pragma: no cover
    HAVE_QUIC = False

DEFAULT_PORT = {"udp": 53, "tcp": 53, "tls": 853, "https": 443, "h3": 443, "quic": 853}
LABEL = {"udp": "UDP", "tcp": "TCP", "tls": "DoT", "https": "DoH", "h3": "DoH3", "quic": "DoQ"}
_HOST = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?")


class UpstreamError(Exception):
    pass


@dataclass(frozen=True)
class Upstream:
    kind: str                  # udp | tcp | tls | https | h3 | quic
    host: str                  # IP oder Name
    port: int
    path: str = ""             # nur https/h3
    text: str = ""             # wie eingegeben (für Anzeige/Statistik)

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
            return True
        except ValueError:
            return False

    @property
    def url(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        return f"https://{h}{'' if self.port == 443 else f':{self.port}'}{self.path or '/dns-query'}"


def parse_server(token: str) -> Upstream:
    """Ein Server in AdGuard-Schreibweise -> Upstream (oder ValueError mit deutscher Meldung)."""
    t = token.strip()
    if not t:
        raise ValueError("Server fehlt")
    m = re.fullmatch(r"([a-z0-9]+)://(.+)", t, re.I)
    if m:
        scheme, rest = m.group(1).lower(), m.group(2)
        if scheme == "sdns":
            raise ValueError("sdns:// (DNSCrypt-Stempel) wird nicht unterstützt")
        if scheme not in DEFAULT_PORT:
            raise ValueError(f"unbekannte Art {scheme}:// – erlaubt: udp, tcp, tls, https, h3, quic")
    else:
        scheme, rest = "udp", t
    if scheme in ("https", "h3") and not HAVE_DOH:
        raise ValueError("DNS-over-HTTPS nicht verfügbar (Python-Paket httpx fehlt)")
    if scheme in ("quic", "h3") and not HAVE_QUIC:
        raise ValueError("DNS-over-QUIC/HTTP3 nicht verfügbar (Python-Paket aioquic fehlt)")
    path = ""
    if scheme in ("https", "h3"):
        i = rest.find("/")
        if i >= 0:
            rest, path = rest[:i], rest[i:]
        path = path or "/dns-query"
    elif "/" in rest:
        raise ValueError(f"„{t}“: ein Pfad gibt es nur bei https:// und h3://")
    port = DEFAULT_PORT[scheme]
    if rest.startswith("["):                                  # [IPv6]:port
        end = rest.find("]")
        if end < 0:
            raise ValueError(f"„{t}“: ] fehlt")
        host, tail = rest[1:end], rest[end + 1:]
        if tail:
            if not tail.startswith(":"):
                raise ValueError(f"„{t}“: nach ] nur :Port")
            port = _port(tail[1:], t)
    elif rest.count(":") == 1:
        host, p = rest.split(":")
        port = _port(p, t)
    else:
        host = rest                                         # Name, IPv4 oder IPv6 ohne Port
    host = host.strip().rstrip(".")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if ":" in host or not _HOST.fullmatch(host) or len(host) > 253 or host.replace(".", "").isdigit():
            raise ValueError(f"„{t}“: keine gültige IP-Adresse und kein gültiger Name") from None
        host = host.lower()
    return Upstream(scheme, host, port, path, t)


def _port(p: str, t: str) -> int:
    if not p.isdigit() or not 0 < int(p) < 65536:
        raise ValueError(f"„{t}“: Port ungültig")
    return int(p)


@dataclass
class Rule:
    zone: dns.name.Name
    wildcard: bool                       # [/*.x/] – nur darunter, nicht x selbst
    servers: list[Upstream] | None       # None = „#“: normaler Weg


@dataclass
class Spec:
    default: list[Upstream] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)       # „Zeile 3: …“
    _idx: dict = field(default_factory=dict, repr=False)  # Labels der Zone -> [Regeln]

    def index(self) -> "Spec":
        self._idx = {}
        for r in self.rules:
            self._idx.setdefault(tuple(l.lower() for l in r.zone.labels), []).append(r)
        return self


def parse(text: str) -> Spec:
    """Ganzes Upstream-Feld lesen. Fehler sammeln (mit Zeilennummer), gültige Zeilen trotzdem übernehmen."""
    spec = Spec()
    for no, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if line.startswith("[/"):
                end = line.find("/]")
                if end < 0:
                    raise ValueError("„/]“ fehlt – Form: [/domain/]server")
                domains = [d for d in line[2:end].split("/")]
                rest = line[end + 2:].strip()
                if not rest:
                    raise ValueError("nach [/…/] fehlt der Server (oder # für den normalen Weg)")
                if any(d == "" for d in domains):
                    raise ValueError("[//] (Namen ohne Punkt) wird nicht unterstützt – dafür sind Kea/lokale Zonen da")
                servers = None if rest == "#" else [parse_server(tok) for tok in rest.split()]
                for d in domains:
                    wild = d.startswith("*.")
                    base = (d[2:] if wild else d).strip().rstrip(".").lower()
                    if not base or not _HOST.fullmatch(base):
                        raise ValueError(f"„{d}“ ist keine gültige Domain")
                    spec.rules.append(Rule(dns.name.from_text(base + "."), wild, servers))
            else:
                spec.default.extend(parse_server(tok) for tok in line.split())
        except ValueError as e:
            spec.errors.append(f"Zeile {no}: {e}")
    return spec.index()


def split_text(text: str) -> tuple[str, str]:
    """Ein gemischtes Feld (alte Einstellung, TOML) in Server-Zeilen und [/domain/]-Regeln trennen.
    Kommentare gehören zu der Zeile, vor der sie stehen."""
    servers, rules, pending = [], [], []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            pending.append(line)
            continue
        (rules if line.startswith("[/") else servers).extend(pending + [line])
        pending = []
    servers.extend(pending)
    return "\n".join(servers), "\n".join(rules)


def check_fields(servers: str, rules: str) -> tuple[Spec, list[str]]:
    """Beide Felder getrennt prüfen (Meldung nennt Feld und Zeile), dann zu einem Spec zusammenlegen."""
    s, r = parse(servers), parse(rules)
    errors = [f"Upstream-Server, {e}" for e in s.errors] + [f"Domain-Regeln, {e}" for e in r.errors]
    if s.rules:
        errors.append("Upstream-Server: [/domain/]-Zeilen gehören ins Feld „Domain-Regeln“")
    if r.default:
        errors.append("Domain-Regeln: nur Zeilen der Form [/domain/]server – Server ohne Domain gehören ins Feld „Upstream-Server“")
    spec = Spec(default=s.default, rules=s.rules + r.rules, errors=errors)
    return spec.index(), errors


def parse_list(text: str, what: str) -> tuple[list[Upstream], list[str]]:
    """Fallback-/Bootstrap-Feld: nur Server, keine [/…/]-Zeilen."""
    spec = parse(text)
    errs = list(spec.errors)
    if spec.rules:
        errs.append(f"{what}: [/domain/]-Zeilen gehören ins Feld „Upstream-DNS-Server“")
    return spec.default, errs


@dataclass
class Stat:
    n: int = 0
    fails: int = 0
    srtt: float | None = None            # geglättete Antwortzeit (s)
    last_error: str | None = None
    last_ok: float = 0.0
    last_fail: float = 0.0
    recent_fails: int = 0                # in Folge

    def ok(self, rtt: float) -> None:
        self.n += 1
        self.srtt = rtt if self.srtt is None else self.srtt * 0.7 + rtt * 0.3
        self.last_ok, self.recent_fails = time.time(), 0

    def fail(self, why: str) -> None:
        self.n += 1
        self.fails += 1
        self.recent_fails += 1
        self.last_error, self.last_fail = why[:200], time.time()


class Pool:
    """Fragt Upstreams nach Strategie (Lastverteilung | parallel), merkt Laufzeit/Fehler je Server,
    hält DoH-Verbindungen offen. lookup(host) -> [IPs] löst Server-Namen auf (Bootstrap)."""

    def __init__(self, timeout: float = 3.0, strategy: str = "load_balance", lookup=None, edns_payload: int = 1232):
        self.timeout, self.strategy, self.lookup, self.edns_payload = timeout, strategy, lookup, edns_payload
        self.stats: dict[str, Stat] = {}
        self._addr: dict[str, tuple[list[str], float]] = {}   # host -> (IPs, gültig bis)
        self._looking: dict[str, asyncio.Future] = {}          # host -> laufender Bootstrap (nur einmal gleichzeitig)
        self._clients: dict[tuple, object] = {}               # (url, ip) -> httpx.AsyncClient (DoH)

    def stat(self, up: Upstream) -> Stat:
        return self.stats.setdefault(up.text, Stat())

    async def close(self) -> None:
        clients, self._clients = list(self._clients.values()), {}
        for c in clients:
            try:
                await c.aclose()
            except Exception:                                   # noqa: BLE001
                pass

    # ------------------------------------------------------------- Adresse
    async def address(self, up: Upstream) -> str:
        if up.is_ip:
            return up.host
        hit = self._addr.get(up.host)
        if hit is not None and hit[1] > time.monotonic():
            return hit[0][0]
        if self.lookup is None:
            raise UpstreamError(f"{up.host}: kein Bootstrap zum Auflösen")
        running = self._looking.get(up.host)
        if running is not None:                           # gleichzeitige Anfragen: einmal auflösen, alle warten
            ips = await asyncio.shield(running)
        else:
            fut = self._looking[up.host] = asyncio.ensure_future(self.lookup(up.host))
            try:
                ips = await asyncio.shield(fut)
            finally:
                self._looking.pop(up.host, None)
        if not ips:
            raise UpstreamError(f"{up.host}: Name nicht auflösbar (Bootstrap)")
        self._addr[up.host] = (ips, time.monotonic() + 300)
        return ips[0]

    # ------------------------------------------------------------- eine Anfrage
    async def ask_one(self, up: Upstream, qname: dns.name.Name, rdtype: int) -> tuple[dns.message.Message, float, str]:
        """-> (Antwort, Laufzeit s, IP). Wirft UpstreamError."""
        t0 = time.perf_counter()
        ip = "?"
        try:
            ip = await self.address(up)
            q = dns.message.make_query(qname, rdtype, use_edns=0, payload=self.edns_payload)
            q.flags |= dns.flags.RD
            to = self.timeout
            if up.kind == "udp":
                r = (await transport.query(ip, qname, rdtype, port=up.port, timeout=to, use_0x20=False,
                                           edns_payload=self.edns_payload, rd=True)).msg
            elif up.kind == "tcp":
                r = await dns.asyncquery.tcp(q, ip, timeout=to, port=up.port)
            elif up.kind == "tls":
                r = await dns.asyncquery.tls(q, ip, timeout=to, port=up.port, server_hostname=up.host)
            elif up.kind == "https":
                r = await self._doh(up, ip, q, to)
            elif up.kind == "h3":
                r = await dns.asyncquery.https(q, up.url, timeout=to, bootstrap_address=ip,
                                               http_version=dns.query.HTTPVersion.H3)
            elif up.kind == "quic":
                r = await dns.asyncquery.quic(q, ip, timeout=to, port=up.port, server_hostname=up.host)
            else:                                                # pragma: no cover
                raise UpstreamError(f"unbekannte Art {up.kind}")
        except UpstreamError:
            raise
        except (dns.exception.Timeout, asyncio.TimeoutError, TimeoutError):
            raise UpstreamError(f"{up.text}: keine Antwort in {self.timeout:g} s") from None
        except transport.TransportError as e:
            if "Timeout" in str(e):
                raise UpstreamError(f"{up.text}: keine Antwort in {self.timeout:g} s") from None
            raise UpstreamError(f"{up.text}: {e}") from None
        except Exception as e:                                   # noqa: BLE001 – TLS, HTTP, QUIC …
            if up.kind == "https":                               # kaputte Verbindung neu aufbauen
                c = self._clients.pop((up.url, ip), None)
                if c is not None:
                    asyncio.ensure_future(_aclose(c))
            raise UpstreamError(f"{up.text}: {type(e).__name__}: {e}"[:200]) from None
        rtt = time.perf_counter() - t0
        if r.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            raise UpstreamError(f"{up.text}: {dns.rcode.to_text(r.rcode())}")
        return r, rtt, ip

    def _doh_client(self, up: Upstream, ip: str):
        """Eine offene DoH-Verbindung je Server und Adresse – spart den TLS-Handshake je Anfrage."""
        key = (up.url, ip)
        c = self._clients.get(key)
        if c is None:
            import httpx
            c = self._clients[key] = httpx.AsyncClient(http1=True, http2=HAVE_H2, verify=True)
        return c

    async def _doh(self, up: Upstream, ip: str, q: dns.message.Message, timeout: float) -> dns.message.Message:
        """DNS-over-HTTPS (RFC 8484, POST application/dns-message) – selbst über httpx statt dnspythons https():
        dnspython 2.8 verlangt h2 >= 4.2.0, die OPNsense hat 4.1.0 (DoH wäre dort sonst aus). Verbunden wird mit
        der Bootstrap-IP, das Zertifikat wird per SNI gegen den Servernamen geprüft."""
        host = f"[{ip}]" if ":" in ip else ip
        url = f"https://{host}{'' if up.port == 443 else f':{up.port}'}{up.path or '/dns-query'}"
        wire = q.to_wire()
        headers = {"accept": "application/dns-message", "content-type": "application/dns-message",
                   "host": up.host if up.port == 443 else f"{up.host}:{up.port}"}
        ext = {} if up.is_ip else {"sni_hostname": up.host}
        resp = await asyncio.wait_for(self._doh_client(up, ip).post(url, content=wire, headers=headers, extensions=ext),
                                      timeout)
        if resp.status_code != 200:
            raise UpstreamError(f"{up.text}: HTTP {resp.status_code}")
        r = dns.message.from_wire(resp.content)
        if not q.is_response(r):
            raise UpstreamError(f"{up.text}: Antwort passt nicht zur Frage")
        return r

    # ------------------------------------------------------------- Strategien
    def order(self, servers: list[Upstream]) -> list[Upstream]:
        """Lastverteilung: gewichteter Zufall – schnell und zuverlässig zuerst (wie AdGuards load_balance:
        wenige Fehler, kurze Laufzeit). Unbekannte Server bekommen eine Chance (angenommen 100 ms)."""
        def weight(up):
            s = self.stats.get(up.text)
            rtt = (s.srtt if s is not None and s.srtt is not None else 0.1) + 0.005
            w = 1.0 / rtt
            if s is not None and s.recent_fails:
                w /= (1 + 4 * s.recent_fails)
            return w
        rest, out = list(servers), []
        while rest:
            ws = [weight(u) for u in rest]
            pick = random.choices(range(len(rest)), weights=ws)[0]
            out.append(rest.pop(pick))
        return out

    async def ask(self, servers: list[Upstream], qname, rdtype, fallback: list[Upstream] | None = None,
                  trace=None, on_try=None) -> tuple[dns.message.Message, Upstream, float, str]:
        """Strategie anwenden, bei Ausfall die Fallback-Server der Reihe nach. on_try(up, ip, rtt|None)."""
        errors = []

        async def one(up):
            try:
                r, rtt, ip = await self.ask_one(up, qname, rdtype)
            except UpstreamError as e:
                st = self.stat(up)
                st.fail(str(e))
                if st.recent_fails == 3:                    # einmal je Ausfall-Serie (Gotify „upstream“)
                    log.warning("Upstream-DNS-Server %s fällt aus (3 Fehler in Folge): %s", up.text, e)
                errors.append(str(e))
                if on_try is not None:
                    on_try(up, None, None)
                if trace is not None:
                    trace(f"[Upstream] {e}")
                raise
            self.stat(up).ok(rtt)
            if on_try is not None:
                on_try(up, ip, rtt)
            if trace is not None:
                trace(f"[Upstream {LABEL[up.kind]}] {up.text} ({ip}) ? {qname} {dns.rdatatype.to_text(rdtype)}"
                      f" -> {dns.rcode.to_text(r.rcode())} ({rtt * 1000:.0f} ms)")
            return r, up, rtt, ip

        if servers and self.strategy == "parallel" and len(servers) > 1:
            tasks = [asyncio.ensure_future(one(u)) for u in servers]
            try:
                for fut in asyncio.as_completed(tasks):
                    try:
                        return await fut
                    except UpstreamError:
                        continue
            finally:
                for t in tasks:
                    if not t.done():
                        t.cancel()
        else:
            for up in self.order(servers):
                try:
                    return await one(up)
                except UpstreamError:
                    continue
        for up in fallback or []:
            try:
                return await one(up)
            except UpstreamError:
                continue
        raise UpstreamError("; ".join(errors[-3:]) or "keine Upstream-Server")


async def _aclose(c) -> None:
    try:
        await c.aclose()
    except Exception:                                            # noqa: BLE001
        pass


def match(spec: Spec, name: dns.name.Name) -> Rule | None:
    """Genaueste [/domain/]-Regel für name (Platzhalter nur für Namen darunter). Index nach Labels –
    auch bei tausenden Zeilen nur so viele Schritte, wie der Name Labels hat."""
    if not spec._idx:
        return None
    labels = tuple(l.lower() for l in name.labels)
    for i in range(len(labels)):
        rules = spec._idx.get(labels[i:])
        if rules:
            hit = [r for r in rules if not (r.wildcard and i == 0)]
            if hit:
                return next((r for r in hit if not r.wildcard), hit[0])   # gleiche Zone: genau vor Platzhalter
    return None
