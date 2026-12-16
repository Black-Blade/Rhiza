"""Iterativer Resolver ab den Root-Servern.

Ablauf je Name:
  1. Cache (inkl. NXDOMAIN-Schnitt nach RFC 8020)
  2. nächstgelegene bekannte Zone (gecachte NS) – sonst Root
  3. Server der Zone fragen; Referral -> eine Ebene tiefer, bis Antwort
     - QNAME-Minimierung (RFC 9156): jede Ebene sieht nur so viel vom Namen,
       wie sie braucht; "relaxed": bei kaputten Servern Rückfall auf vollen Namen
     - Bailiwick: übernommen wird nur, was die gefragte Zone verantworten darf
  4. CNAME-Ketten werden außen verfolgt (jedes Glied eigenständig aufgelöst)

Schutzmechanismen: Arbeitslimit pro Auflösung, Verschachtelungs- und
CNAME-Limits, Schleifenerkennung, Gesamt-Timeout, Zusammenlegen gleichzeitiger
identischer Anfragen.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import logging
import time
from dataclasses import dataclass, field
from enum import Enum, auto

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from . import transport, upstreams
from .cache import RANK_ADDITIONAL, RANK_ANSWER, RANK_AUTHORITY, Cache, canonical_rrset
from .config import Config
from .infra import Infra
from .kea import KeaHosts
from .local import LOCALLY_SERVED, ForwardZones, LocalZones, ZoneIndex
from .roothints import parse_hints

log = logging.getLogger("rhiza.resolver")

A, AAAA, NS, CNAME, SOA, DS = (dns.rdatatype.A, dns.rdatatype.AAAA, dns.rdatatype.NS,
                               dns.rdatatype.CNAME, dns.rdatatype.SOA, dns.rdatatype.DS)
ROOT = dns.name.root
MAX_MINIMISE_STEPS = 10      # RFC 9156 §2.3: danach vollen Namen senden


def canon(rr: dns.rrset.RRset) -> dns.rrset.RRset:
    """0x20-Echo nicht an Clients weiterreichen (Owner + eingebettete Namen)."""
    return canonical_rrset(rr)


class ResolveError(Exception):
    pass


class Kind(Enum):
    ANSWER = auto()
    CNAME = auto()
    REFERRAL = auto()
    NODATA = auto()
    NXDOMAIN = auto()
    LAME = auto()      # unbrauchbar -> nächster Server


@dataclass
class Answer:
    rcode: int
    answer: list[dns.rrset.RRset] = field(default_factory=list)
    authority: list[dns.rrset.RRset] = field(default_factory=list)
    stale: bool = False
    cached: bool = False
    ede: list[tuple[int, str]] = field(default_factory=list)   # Extended DNS Errors
    # Herkunft fürs Abfrageprotokoll: upstream | cache | local | special | stale | servfail
    # (der Listener setzt zusätzlich blocked | service | rewritten | error)
    origin: str = ""
    note: str = ""                  # Grund nur fürs Abfrageprotokoll (kein EDE an den Client)
    nolog: bool = False             # gar nicht ins Abfrageprotokoll/die Statistik (Empfang: IPv4/IPv6 aus)


@dataclass
class Ctx:
    queries: int = 0
    depth: int = 0
    stack: set = field(default_factory=set)
    trace: list[str] | None = None
    prefetch: set = field(default_factory=set)
    rootonly: bool = False          # Bootstrap: Server-Namen immer selbst ab Root auflösen

    def t(self, msg: str) -> None:
        if self.trace is not None:
            self.trace.append("  " * self.depth + msg)


@dataclass
class Classified:
    kind: Kind
    chain: list[dns.rrset.RRset] = field(default_factory=list)   # ANSWER/CNAME
    zone: dns.name.Name | None = None                            # REFERRAL
    ns: dns.rrset.RRset | None = None
    glue: list[dns.rrset.RRset] = field(default_factory=list)
    soa: dns.rrset.RRset | None = None
    why: str = ""


def classify(msg: dns.message.Message, zone: dns.name.Name,
             qname: dns.name.Name, qtype: int, iterative: bool = True) -> Classified:
    """Bewertet eine Antwort der Server von `zone` auf (qname, qtype).
    iterative=False für Forwarder (die setzen RA zu Recht)."""
    rcode = msg.rcode()
    aa = bool(msg.flags & dns.flags.AA)

    def soa_from_authority():
        for rr in msg.authority:
            if rr.rdtype == SOA and qname.is_subdomain(rr.name) and rr.name.is_subdomain(zone):
                return rr
        return None

    if iterative and zone == ROOT and msg.flags & dns.flags.RA:
        # Echte Root-Server bieten nie Rekursion an -> Antwort stammt von einer Abfang-Box
        return Classified(Kind.LAME, why="RA-Flag von Root-Server – Leitung manipuliert?")
    if rcode == dns.rcode.NXDOMAIN:
        return Classified(Kind.NXDOMAIN, soa=soa_from_authority())
    if rcode != dns.rcode.NOERROR:
        return Classified(Kind.LAME, why=dns.rcode.to_text(rcode))

    # Antwortkette ab qname – nur Glieder innerhalb des Bailiwicks
    chain: list[dns.rrset.RRset] = []
    cur, seen = qname, set()
    while cur not in seen and cur.is_subdomain(zone):
        seen.add(cur)
        direct = next((rr for rr in msg.answer if rr.name == cur and rr.rdtype == qtype), None)
        if direct is not None:
            chain.append(direct)
            return Classified(Kind.ANSWER, chain=chain)
        cn = next((rr for rr in msg.answer if rr.name == cur and rr.rdtype == CNAME), None)
        if cn is None:
            break
        chain.append(cn)
        cur = cn[0].target
    if chain:
        return Classified(Kind.CNAME, chain=chain)
    if msg.answer:
        return Classified(Kind.LAME, why="Antwort passt nicht zur Frage")

    # keine Antwort: Referral oder NODATA
    ns_rr = next((rr for rr in msg.authority if rr.rdtype == NS), None)
    if ns_rr is not None and not aa:
        cut = ns_rr.name
        if cut != zone and cut.is_subdomain(zone) and qname.is_subdomain(cut):
            glue = []
            targets = {rd.target for rd in ns_rr}
            for rr in msg.additional:
                if rr.rdtype in (A, AAAA) and rr.name in targets and rr.name.is_subdomain(zone):
                    glue.append(rr)
            return Classified(Kind.REFERRAL, zone=cut, ns=ns_rr, glue=glue)
        return Classified(Kind.LAME, why=f"Referral nach oben/seitwärts ({cut})")
    soa = soa_from_authority()
    if aa or soa is not None:
        return Classified(Kind.NODATA, soa=soa)
    return Classified(Kind.LAME, why="leere, nicht-autoritative Antwort")


class Resolver:
    def __init__(self, cfg: Config, cache: Cache | None = None, infra: Infra | None = None,
                 clock=time.time):
        self.cfg = cfg
        self.cache = cache or Cache(cfg.cache_max_entries, min_ttl=cfg.min_ttl,
                                    max_ttl=cfg.max_ttl, negative_max_ttl=cfg.negative_max_ttl,
                                    stale_max_age=cfg.stale_max_age,
                                    stale_answer_ttl=cfg.stale_answer_ttl, clock=clock)
        self.infra = infra or Infra()
        self.on_upstream = None          # Rückruf (ip, rtt|None) je Anfrage nach draußen (Weltkarte)
        # Weltkarte Stufe 2: (ips, infra) -> (erlaubte, {ip: Land}) – Nameserver in gesperrten Ländern nicht fragen
        self.ns_filter = None
        self.hints = parse_hints(cfg.root_hints, cfg.ipv6)
        self.forward = ForwardZones(cfg.forward_zones)
        kea = (KeaHosts(cfg.kea_leases, cfg.kea_config, cfg.dhcp_domain, cfg.dhcp_ttl, clock=clock)
               if (cfg.kea_leases or cfg.kea_config) else None)
        self.local = LocalZones(self.forward, cfg.locally_served_zones, cfg.special_domains, kea)
        self._inflight: dict[tuple, asyncio.Future] = {}   # Client-Anfragen
        self._asking: dict[tuple, asyncio.Future] = {}     # Upstream-Fragen (Zone, Name, Typ)
        self._prefetching: set = set()
        self.private_nets = [ipaddress.ip_network(n, strict=False) for n in cfg.private_addresses]
        self.private_domains = [dns.name.from_text(d if d.endswith(".") else d + ".")
                                for d in cfg.private_domains]
        self._private_idx = ZoneIndex(LOCALLY_SERVED + self.private_domains)
        self._private_cache: dict[str, bool] = {}
        self.stats = {"client": 0, "cache_hit": 0, "upstream": 0, "servfail": 0,
                      "stale": 0, "prefetch": 0, "rebind": 0, "rootzone": 0}
        self.rootzone = None                                # Root-Liste lokal (rootzone.Keeper setzt sie), None = Root fragen
        # Weiterleitung an Upstream-DNS-Server (upstreams.py) – Standard: Rekursion ab Root
        self.upstream_mode = "recursive"                    # oder "forward"
        self.upstream_spec = upstreams.Spec()
        self.upstream_fallback: list = []
        self.upstream_bootstrap: list = []
        self.pool = upstreams.Pool(lookup=self._bootstrap, edns_payload=cfg.edns_payload)

    def reload_private(self) -> None:
        """Ausnahmen vom Rebind-Schutz neu (Oberfläche)."""
        self.private_nets = [ipaddress.ip_network(n, strict=False) for n in self.cfg.private_addresses]
        self.private_domains = [dns.name.from_text(d if d.endswith(".") else d + ".") for d in self.cfg.private_domains]
        self._private_idx = ZoneIndex(LOCALLY_SERVED + self.private_domains)
        self._private_cache.clear()

    def reload_local_zones(self) -> None:
        """Lokale Zonen / Umgehungsschutz an/aus (Oberfläche) – Kea bleibt."""
        self.local = LocalZones(self.forward, self.cfg.locally_served_zones, self.cfg.special_domains, self.local.kea)

    def configure_upstreams(self, mode: str, text: str = "", strategy: str = "load_balance",
                            fallback: str = "", bootstrap: str = "", timeout: float = 3.0,
                            flush: bool = False) -> list[str]:
        """Umschalten Rekursion <-> Weiterleiten (Oberfläche/TOML). -> Fehlerliste (gültige Zeilen gelten).
        flush: Cache leeren – sonst liefern Antworten vom alten Weg weiter (z. B. eine CUII-Sperre des
        Provider-Resolvers nach dem Zurückschalten auf „ab Root“), bis ihre TTL abläuft."""
        spec = upstreams.parse(text)
        fb, e1 = upstreams.parse_list(fallback, "Fallback")
        bs, e2 = upstreams.parse_list(bootstrap, "Bootstrap")
        errors = spec.errors + e1 + e2
        bad_bs = [u.text for u in bs if not (u.kind in ("udp", "tcp") and u.is_ip)]
        if bad_bs:
            errors.append("Bootstrap: nur IP-Adressen (UDP/TCP), z. B. 9.9.9.9 – nicht " + ", ".join(bad_bs))
            bs = [u for u in bs if u.kind in ("udp", "tcp") and u.is_ip]
        old = self.pool
        self.pool = upstreams.Pool(timeout=timeout, strategy=strategy, lookup=self._bootstrap,
                                   edns_payload=self.cfg.edns_payload)
        self.pool.stats = old.stats                         # Statistik bleibt über Änderungen
        self.upstream_spec, self.upstream_fallback, self.upstream_bootstrap = spec, fb, bs
        self.upstream_mode = mode if mode in ("recursive", "forward") else "recursive"
        if flush:
            self.cache.flush()
        if self.upstream_mode == "forward" and not spec.default:
            errors.append("Weiterleiten gewählt, aber kein Upstream-Server eingetragen – es bleibt bei Rekursion ab Root")
        try:
            asyncio.get_running_loop().create_task(old.close())
        except RuntimeError:
            pass
        return errors

    @property
    def forwarding(self) -> bool:
        return self.upstream_mode == "forward" and bool(self.upstream_spec.default)

    async def _bootstrap(self, host: str) -> list[str]:
        """IPv4 eines Upstream-Namens: über eingetragene Bootstrap-Server, sonst selbst ab Root."""
        name = dns.name.from_text(host + ".")
        if self.upstream_bootstrap:
            for up in self.upstream_bootstrap:
                try:
                    r = await transport.query(up.host, name, dns.rdatatype.A, port=up.port, timeout=self.cfg.timeout,
                                              use_0x20=False, edns_payload=self.cfg.edns_payload, rd=True,
                                              force_tcp=up.kind == "tcp")
                except transport.TransportError:
                    continue
                ips = [rd.address for rr in r.msg.answer if rr.rdtype == dns.rdatatype.A for rd in rr]
                if ips:
                    return ips
            return []
        ctx = Ctx(rootonly=True)
        ans = await asyncio.wait_for(self._resolve_chain(name, dns.rdatatype.A, ctx), self.cfg.resolve_timeout)
        return [rd.address for rr in ans.answer if rr.rdtype == dns.rdatatype.A for rd in rr]

    # ================================================================ public
    async def prime(self) -> bool:
        """RFC 8109: aktuelle Root-NS-Liste von einem Root-Server holen."""
        ctx = Ctx()
        try:
            ips = [ip for _, ip in self.hints]
            reply, ip = await self._ask_servers(ips, ROOT, NS, ROOT, ctx)
            cl = classify(reply.msg, ROOT, ROOT, NS)
            if cl.kind != Kind.ANSWER:
                return False
            src = self._src(reply, ip, ROOT)
            self.cache.put_rrset(cl.chain[-1], RANK_ANSWER, src)
            targets = {rd.target for rd in cl.chain[-1]}
            for rr in reply.msg.additional:
                if rr.rdtype in (A, AAAA) and rr.name in targets:
                    self.cache.put_rrset(rr, RANK_AUTHORITY, src)
            return True
        except ResolveError as e:
            log.warning("Priming fehlgeschlagen (%s) – nutze eingebaute Root-Hints", e)
            return False

    async def resolve(self, qname: dns.name.Name, rdtype: int,
                      trace: list[str] | None = None) -> Answer:
        self.stats["client"] += 1
        if not qname.is_absolute():
            qname = qname.concatenate(ROOT)
        key = (qname.canonicalize(), int(rdtype))
        if trace is None and key in self._inflight:
            return await asyncio.shield(self._inflight[key])
        fut = asyncio.get_running_loop().create_future()
        if trace is None:
            self._inflight[key] = fut
        try:
            ctx = Ctx(trace=trace)
            try:
                ans = await asyncio.wait_for(self._resolve_chain(qname, rdtype, ctx),
                                             self.cfg.resolve_timeout)
            except GeoAvoided as e:      # nur Nameserver in gesperrten Ländern: Sperre, kein Serve-Stale
                ctx.t(f"GESPERRT: {e}")
                ans = Answer(dns.rcode.SERVFAIL, origin="geo_ns", ede=[(dns.edns.EDECode.BLOCKED, str(e)[:120])])
            except (ResolveError, asyncio.TimeoutError) as e:
                why = "Gesamt-Timeout" if isinstance(e, asyncio.TimeoutError) else str(e)
                ctx.t(f"FEHLER: {why}")
                ans = self._stale_answer(qname, rdtype) if self.cfg.serve_stale else None
                if ans is None:
                    self.stats["servfail"] += 1
                    ans = Answer(dns.rcode.SERVFAIL, origin="servfail",
                                 ede=[(dns.edns.EDECode.NO_REACHABLE_AUTHORITY, why[:80])])
                else:
                    self.stats["stale"] += 1
            ans = self._rebind_filter(qname, rdtype, ans, ctx)
            if self.cfg.prefetch:
                for k in ctx.prefetch:
                    self._schedule_prefetch(*k)
            fut.set_result(ans)
            return ans
        except BaseException as e:
            if not fut.done():
                fut.set_exception(e)
                fut.exception()   # als abgerufen markieren
            raise
        finally:
            if self._inflight.get(key) is fut:
                del self._inflight[key]

    # ================================================================ intern
    def _rebind_filter(self, qname, rdtype, ans: Answer, ctx: Ctx) -> Answer:
        """Rebind-Schutz (wie Unbound private-address): A/AAAA-RRsets aus dem Internet,
        die in eigene Netze zeigen, fliegen aus der Antwort – ganz, auch wenn nur eine
        Adresse privat ist. CNAMEs bleiben. Läuft nach dem Cache, der bleibt neutral."""
        if not self.cfg.rebind_protection or not ans.answer:
            return ans
        keep, bad = [], []
        for rr in ans.answer:
            # erst die (billige, gemerkte) Adressprüfung – private Adressen sind selten; die
            # Namensprüfung kostete vorher bei jeder Antwort ~0,9 ms (Lasttest)
            if (rr.rdtype in (A, AAAA) and any(self._is_private(rd.address) for rd in rr)
                    and not self._may_be_private(rr.name)):
                bad.append(rr)
            else:
                keep.append(rr)
        if not bad:
            return ans
        self.stats["rebind"] += 1
        shown = ", ".join(rd.address for rr in bad for rd in rr)
        ctx.t(f"Rebind-Schutz: {qname} {dns.rdatatype.to_text(rdtype)} -> {shown} entfernt")
        log.info("Rebind-Schutz: %s %s -> %s entfernt", qname, dns.rdatatype.to_text(rdtype), shown)
        return dataclasses.replace(
            ans, answer=keep,
            ede=ans.ede + [(dns.edns.EDECode.BLOCKED, "Rebind-Schutz: private Adresse")])

    def _is_private(self, address: str) -> bool:
        hit = self._private_cache.get(address)
        if hit is not None:
            return hit
        ip = ipaddress.ip_address(address)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped                      # ::ffff:10.0.0.1 ist 10.0.0.1
        res = any(ip in n for n in self.private_nets)
        if len(self._private_cache) > 20_000:
            self._private_cache.clear()
        self._private_cache[address] = res
        return res

    def _may_be_private(self, name: dns.name.Name) -> bool:
        """Forward-Zonen, lokal bediente Zonen (localhost …), Kea-Domains, private_domains."""
        if self.forward.match(name) is not None:
            return True
        rule = upstreams.match(self.upstream_spec, name)       # [/domain/]server wie Forward-Zonen; Weiterleiten
        if rule is not None and rule.servers is not None:      # an die Standard-Upstreams bleibt geschützt
            return True
        if self._private_idx.longest(name) is not None:
            return True
        kea = self.local.kea.zones() if self.local.kea is not None else []
        return ZoneIndex(kea).longest(name) is not None

    def _schedule_prefetch(self, name, rdtype) -> None:
        key = (name.canonicalize(), int(rdtype))
        if key in self._prefetching:
            return
        self._prefetching.add(key)
        self.stats["prefetch"] += 1

        async def run():
            try:
                await asyncio.wait_for(self._resolve_name(name, rdtype, Ctx(), force=True),
                                       self.cfg.resolve_timeout)
            except Exception as e:
                log.debug("Prefetch %s/%s fehlgeschlagen: %s", name, rdtype, e)
            finally:
                self._prefetching.discard(key)
        asyncio.get_running_loop().create_task(run())

    def _stale_answer(self, qname, rdtype) -> Answer | None:
        chain, name = [], qname
        for _ in range(self.cfg.max_cname + 1):
            hit = self.cache.get_rrset(name, rdtype, allow_stale=True)
            if hit:
                return Answer(dns.rcode.NOERROR, chain + [hit.rrset], stale=True, cached=True, origin="stale",
                              ede=[(dns.edns.EDECode.STALE_ANSWER, "")])
            cn = self.cache.get_rrset(name, CNAME, allow_stale=True)
            if cn and rdtype != CNAME:
                chain.append(cn.rrset)
                name = cn.rrset[0].target
                continue
            neg = self.cache.get_negative(name, rdtype, allow_stale=True)
            if neg:
                rcode = dns.rcode.NXDOMAIN if neg.nxdomain else dns.rcode.NOERROR
                return Answer(rcode, chain, [neg.soa] if neg.soa else [], stale=True, cached=True, origin="stale",
                              ede=[(dns.edns.EDECode.STALE_ANSWER, "")])
            return None
        return None

    async def _resolve_chain(self, qname, rdtype, ctx: Ctx) -> Answer:
        chain: list[dns.rrset.RRset] = []
        name, seen, all_cached, ede, origins = qname, {qname}, True, [], set()
        for _ in range(self.cfg.max_cname + 1):
            res = await self._resolve_name(name, rdtype, ctx)
            all_cached &= res.cached
            ede += res.ede
            origins.add(res.origin)
            cn = next((rr for rr in res.answer if rr.rdtype == CNAME and rr.name == name), None)
            if res.rcode == dns.rcode.NOERROR and cn is not None and rdtype not in (CNAME, dns.rdatatype.ANY):
                chain.append(cn)
                target = cn[0].target
                if target in seen:
                    raise ResolveError(f"CNAME-Schleife bei {target}")
                seen.add(target)
                ctx.t(f"CNAME {name} -> {target}")
                name = target
                continue
            origin = next((o for o in ("upstream", "forward", "cache", "special", "local") if o in origins), res.origin)
            return Answer(res.rcode, chain + res.answer, res.authority, cached=all_cached, ede=ede,
                          origin=origin)
        raise ResolveError("CNAME-Kette zu lang")

    def _from_cache(self, name, rdtype, ctx: Ctx) -> Answer | None:
        hit = self.cache.get_rrset(name, rdtype)
        if hit:
            if hit.prefetch:
                ctx.prefetch.add((name, rdtype))
            return Answer(dns.rcode.NOERROR, [hit.rrset], cached=True, origin="cache")
        if rdtype != CNAME:
            cn = self.cache.get_rrset(name, CNAME)
            if cn:
                if cn.prefetch:
                    ctx.prefetch.add((name, rdtype))
                return Answer(dns.rcode.NOERROR, [cn.rrset], cached=True, origin="cache")
        neg = self.cache.get_negative(name, rdtype) or self.cache.nxdomain_cut(name)
        if neg:
            rcode = dns.rcode.NXDOMAIN if neg.nxdomain else dns.rcode.NOERROR
            return Answer(rcode, [], [neg.soa] if neg.soa else [], cached=True, origin="cache")
        return None

    async def _resolve_name(self, name, rdtype, ctx: Ctx, force: bool = False) -> Answer:
        la = self.local.answer(name, rdtype)
        if la is not None:
            ctx.t(f"lokal: {name} {dns.rdatatype.to_text(rdtype)} -> {dns.rcode.to_text(la.rcode)} ({la.reason})")
            special = la.reason.startswith("Umgehungsschutz")
            ede = [(dns.edns.EDECode.BLOCKED, la.reason)] if special else []
            return Answer(la.rcode, la.answer, la.authority, cached=True, ede=ede,
                          origin="special" if special else "local")
        if not force:
            cached = self._from_cache(name, rdtype, ctx)
            if cached is not None:
                self.stats["cache_hit"] += 1
                ctx.t(f"Cache: {name} {dns.rdatatype.to_text(rdtype)} -> "
                      f"{dns.rcode.to_text(cached.rcode)}")
                return cached
        key = (name.canonicalize(), int(rdtype))
        if key in ctx.stack:
            raise ResolveError(f"Schleife bei {name}")
        if ctx.depth >= self.cfg.max_depth:
            raise ResolveError("Verschachtelung zu tief")
        ctx.stack.add(key)
        try:
            fw = self.forward.match(name)
            if not ctx.rootonly:
                rule = upstreams.match(self.upstream_spec, name)
                if rule is not None and (fw is None or len(rule.zone) >= len(fw[0])):
                    if rule.servers is not None:              # [/domain/]server – genaueste Domain gewinnt
                        return await self._via_upstream(name, rdtype, rule.servers, rule.zone, ctx, fallback=False)
                    fw = None                                 # [/domain/]# – normaler Weg
                if fw is None and self.forwarding:
                    return await self._via_upstream(name, rdtype, self.upstream_spec.default, ROOT, ctx,
                                                    fallback=True)
            if fw is not None:
                return await self._forward(name, rdtype, fw, ctx)
            start = name.parent() if (rdtype == DS and name != ROOT) else name
            for zone, nsnames in self._zone_candidates(start):
                try:
                    return await self._iterate(name, rdtype, zone, nsnames, ctx)
                except NoServers as e:
                    ctx.t(f"keine erreichbaren Server für {zone}: {e} – eine Ebene höher")
                    continue
            raise ResolveError("keine Server erreichbar (auch Root nicht)")
        finally:
            ctx.stack.discard(key)

    def _zone_candidates(self, name):
        """Gecachte Zonenschnitte vom tiefsten zur Root."""
        n = name
        while True:
            hit = self.cache.get_rrset(n, NS, min_rank=RANK_AUTHORITY)
            if hit:
                yield n, [rd.target for rd in hit.rrset]
            if n == ROOT:
                break
            n = n.parent()
        yield ROOT, None     # None = Root-Hints

    async def _server_ips(self, zone, nsnames, ctx: Ctx) -> list[str]:
        if nsnames is None:
            return [ip for _, ip in self.hints]
        ips: list[str] = []
        missing = []
        for ns in nsnames:
            found = self.cache.addresses(ns, self.cfg.ipv6)
            ips += found
            if not found:
                missing.append(ns)
        if ips:
            return ips
        if zone == ROOT:
            return [ip for _, ip in self.hints]
        # Glue fehlt: NS-Namen selbst auflösen (je zwei parallel)
        for i in range(0, len(missing), 2):
            batch = missing[i:i + 2]
            ctx.t(f"löse NS-Namen auf: {', '.join(map(str, batch))}")
            results = await asyncio.gather(*(self._resolve_ns_addr(ns, ctx) for ns in batch),
                                           return_exceptions=True)
            for r in results:
                if isinstance(r, list):
                    ips += r
            if ips:
                return ips
        raise NoServers(f"keine Adressen für NS von {zone}")

    async def _resolve_ns_addr(self, ns, ctx: Ctx) -> list[str]:
        sub = Ctx(queries=ctx.queries, depth=ctx.depth + 1, stack=set(ctx.stack),
                  trace=ctx.trace, rootonly=ctx.rootonly)    # Bootstrap: auch NS-Namen nur ab Root (sonst Schleife
                                                             # über den Upstream, der selbst den Bootstrap braucht)
        out = []
        types = [A] + ([AAAA] if self.cfg.ipv6 else [])
        for t in types:
            try:
                ans = await self._resolve_chain(ns, t, sub)
            except ResolveError:
                continue
            for rr in ans.answer:
                if rr.rdtype == t:
                    out += [rd.address for rd in rr]
        ctx.queries = max(ctx.queries, sub.queries)
        return out

    async def _iterate(self, qname, rdtype, zone, nsnames, ctx: Ctx) -> Answer:
        minimize = self.cfg.qname_minimization
        known = zone                     # so weit ist der Name schon "aufgedeckt"
        steps = 0                        # RFC 9156: Minimierung begrenzen
        first_zone = zone
        while True:
            if zone == ROOT and qname != ROOT and self.rootzone is not None:
                got = self._from_rootzone(qname, rdtype, ctx)
                if isinstance(got, Answer):
                    return got
                zone, nsnames = got
                known = zone
            if minimize and known != qname and steps < MAX_MINIMISE_STEPS:
                send = dns.name.Name(qname.labels[-(len(known.labels) + 1):])
                send_type = rdtype if send == qname else A
                steps += 1
            else:
                send, send_type = qname, rdtype

            try:
                ips = await self._server_ips(zone, nsnames, ctx)
                reply, ip = await self._ask_servers(ips, send, send_type, zone, ctx)
            except NoServers as e:
                if zone == first_zone:
                    raise                 # Aufrufer probiert eine Ebene höher
                raise ResolveError(f"Server von {zone} unbrauchbar: {e}") from e
            cl = classify(reply.msg, zone, send, send_type)
            src = self._src(reply, ip, zone)
            ctx.t(f"[{zone}] {ip} ? {send} {dns.rdatatype.to_text(send_type)}"
                  f" -> {cl.kind.name}{' ' + str(cl.zone) if cl.zone else ''}"
                  f" ({'übernommen' if reply.shared else f'{reply.rtt * 1000:.0f} ms'}"
                  f"{', TCP' if reply.tcp else ''})")

            if cl.kind == Kind.REFERRAL:
                ns = canonical_rrset(cl.ns)
                self.cache.put_rrset(ns, RANK_AUTHORITY, src)
                for g in cl.glue:
                    self.cache.put_rrset(g, RANK_ADDITIONAL, src)
                zone, nsnames, known = ns.name, [rd.target for rd in ns], ns.name
                continue

            if send != qname:            # Zwischenschritt der Minimierung
                if cl.kind in (Kind.ANSWER, Kind.NODATA):
                    known = send         # Name existiert, ist aber kein Zonenschnitt
                    continue
                # CNAME/NXDOMAIN auf Zwischennamen: ab hier mit vollem Namen fragen
                ctx.t(f"Minimierung aus ({cl.kind.name} bei {send}) – frage vollen Namen")
                minimize = False
                continue

            if cl.kind in (Kind.ANSWER, Kind.CNAME):
                for rr in cl.chain:
                    self.cache.put_rrset(rr, RANK_ANSWER, src)
                return Answer(dns.rcode.NOERROR, [canon(cl.chain[0])], origin="upstream")
            soa = [canon(cl.soa)] if cl.soa else []
            if cl.kind == Kind.NODATA:
                self.cache.put_negative(qname, rdtype, nxdomain=False, soa=cl.soa, src=src)
                return Answer(dns.rcode.NOERROR, [], soa, origin="upstream")
            if cl.kind == Kind.NXDOMAIN:
                self.cache.put_negative(qname, rdtype, nxdomain=True, soa=cl.soa, src=src)
                return Answer(dns.rcode.NXDOMAIN, [], soa, origin="upstream")
            raise ResolveError(f"unerwartet: {cl.kind}")

    def _from_rootzone(self, qname, rdtype, ctx: Ctx):
        """Schritt „Root fragen“ aus der geprüften lokalen Kopie: -> (Endung, NS-Namen) wie ein Referral, oder die fertige
        Antwort (Endung gibt es nicht, DS der Endung). Herkunft „cache“: es ging nichts nach draußen."""
        rz = self.rootzone
        tld = dns.name.Name(qname.labels[-2:])
        self.stats["rootzone"] += 1
        src = {"server": "Root-Liste (lokale Kopie)", "zone": ".", "proto": "–", "size": None, "rtt_ms": 0.0,
               "at": self.cache.clock(), "forward": False, "shared": False}
        hit = rz.lookup(tld)
        if hit is None:
            ctx.t(f"[.] lokale Root-Liste ? {tld} -> NXDOMAIN")
            self.cache.put_negative(tld, A, nxdomain=True, soa=rz.soa, src=src)
            return Answer(dns.rcode.NXDOMAIN, [], [rz.soa], cached=True, origin="cache")
        ns, glue, ds = hit
        if rdtype == DS and qname == tld:
            if ds is not None:
                self.cache.put_rrset(ds, RANK_ANSWER, src)
                return Answer(dns.rcode.NOERROR, [ds], cached=True, origin="cache")
            self.cache.put_negative(qname, DS, nxdomain=False, soa=rz.soa, src=src)
            return Answer(dns.rcode.NOERROR, [], [rz.soa], cached=True, origin="cache")
        ctx.t(f"[.] lokale Root-Liste ? {tld} -> REFERRAL {tld}")
        ns = canonical_rrset(ns)
        self.cache.put_rrset(ns, RANK_AUTHORITY, src)
        for g in glue:
            self.cache.put_rrset(g, RANK_ADDITIONAL, src)
        return ns.name, [rd.target for rd in ns]

    async def _forward(self, qname, rdtype, fw, ctx: Ctx) -> Answer:
        """Forward-Zone (z. B. localdomain. -> dnsmasq): mit RD fragen, Server der
        Reihe nach, Ergebnis normal cachen. CNAME-Ziele außerhalb der Zone
        werden außen wieder normal aufgelöst."""
        zone, servers = fw
        last = "keine Server"
        for _ in range(self.cfg.retries):
            for ip, port in servers:
                ctx.queries += 1
                if ctx.queries > self.cfg.max_queries:
                    raise ResolveError("Arbeitslimit je Auflösung erreicht")
                try:
                    reply = await transport.query(ip, qname, rdtype, port=port, timeout=self.cfg.timeout,
                                                  use_0x20=False, edns_payload=self.cfg.edns_payload, rd=True)
                except transport.TransportError as e:
                    last = str(e)
                    ctx.t(f"[Forward {zone}] {ip}:{port} ? {qname}: {e}")
                    continue
                m = reply.msg
                cl = classify(m, zone, qname, rdtype, iterative=False)
                if cl.kind == Kind.LAME and m.rcode() == dns.rcode.NOERROR and not m.answer:
                    cl = Classified(Kind.NODATA, soa=cl.soa)        # Forwarder ohne AA/SOA
                ctx.t(f"[Forward {zone}] {ip}:{port} ? {qname} {dns.rdatatype.to_text(rdtype)}"
                      f" -> {cl.kind.name} ({reply.rtt * 1000:.0f} ms)")
                src = self._src(reply, f"{ip}:{port}", zone, forward=True)
                if cl.kind in (Kind.ANSWER, Kind.CNAME):
                    for rr in cl.chain:
                        self.cache.put_rrset(rr, RANK_ANSWER, src)
                    self.stats["upstream"] += 1
                    return Answer(dns.rcode.NOERROR, [canon(cl.chain[0])], origin="forward")
                soa = [canon(cl.soa)] if cl.soa else []
                if cl.kind == Kind.NODATA:
                    self.cache.put_negative(qname, rdtype, nxdomain=False, soa=cl.soa, src=src)
                    return Answer(dns.rcode.NOERROR, [], soa, origin="forward")
                if cl.kind == Kind.NXDOMAIN:
                    self.cache.put_negative(qname, rdtype, nxdomain=True, soa=cl.soa, src=src)
                    return Answer(dns.rcode.NXDOMAIN, [], soa, origin="forward")
                last = f"{ip}:{port}: {cl.why or cl.kind.name}"
        raise ResolveError(f"Forwarder für {zone} unbrauchbar: {last}")

    async def _via_upstream(self, qname, rdtype, servers, zone, ctx: Ctx, fallback: bool) -> Answer:
        """Weiterleiten an Upstream-DNS-Server (UDP/TCP/DoT/DoH/DoQ) nach Strategie; Ergebnis normal cachen."""
        ctx.queries += 1
        if ctx.queries > self.cfg.max_queries:
            raise ResolveError("Arbeitslimit je Auflösung erreicht")

        def report(up, ip, rtt):
            if self.on_upstream is not None and ip:
                self.on_upstream(ip, rtt)
        try:
            r, up, rtt, ip = await self.pool.ask(servers, qname, rdtype,
                                                 self.upstream_fallback if fallback else None,
                                                 trace=ctx.t if ctx.trace is not None else None, on_try=report)
        except upstreams.UpstreamError as e:
            raise ResolveError(f"Upstream: {e}") from None
        cl = classify(r, zone, qname, rdtype, iterative=False)
        if cl.kind == Kind.LAME and r.rcode() == dns.rcode.NOERROR and not r.answer:
            cl = Classified(Kind.NODATA, soa=cl.soa)
        wire = getattr(r, "wire", None)
        src = {"server": f"{up.text} ({ip})" if up.text != ip else ip, "zone": zone.to_text(),
               "proto": upstreams.LABEL[up.kind], "size": len(wire) if wire else None,
               "rtt_ms": round(rtt * 1000, 2), "at": self.cache.clock(), "forward": True, "shared": False}
        self.stats["upstream"] += 1
        if cl.kind in (Kind.ANSWER, Kind.CNAME):
            for rr in cl.chain:
                self.cache.put_rrset(rr, RANK_ANSWER, src)
            return Answer(dns.rcode.NOERROR, [canon(cl.chain[0])], origin="forward")
        soa = [canon(cl.soa)] if cl.soa else []
        if cl.kind == Kind.NODATA:
            self.cache.put_negative(qname, rdtype, nxdomain=False, soa=cl.soa, src=src)
            return Answer(dns.rcode.NOERROR, [], soa, origin="forward")
        if cl.kind == Kind.NXDOMAIN:
            self.cache.put_negative(qname, rdtype, nxdomain=True, soa=cl.soa, src=src)
            return Answer(dns.rcode.NXDOMAIN, [], soa, origin="forward")
        raise ResolveError(f"Upstream {up.text}: {cl.why or cl.kind.name}")

    async def _ask_servers(self, ips, qname, rdtype, zone, ctx: Ctx):
        """Wie _ask_servers_now, aber eine gleiche Frage an dieselbe Zone, die schon
        unterwegs ist, geht nicht ein zweites Mal raus: der Nachzügler übernimmt
        deren Antwort (wie Unbounds "mesh"). Wichtig, wenn NS-Namen ohne Glue
        parallel aufgelöst werden – beide Zweige brauchen dieselben Zwischenschritte
        (gemessen auf der OPNsense: 21 statt ~10 Anfragen für www.example.de)."""
        key = (zone.canonicalize(), qname.canonicalize(), int(rdtype))
        lead = self._asking.get(key)
        if lead is not None:
            try:
                reply, ip = await asyncio.shield(lead)
                return dataclasses.replace(reply, shared=True), ip
            except NoServers:
                raise                    # Server der Zone sind wirklich unbrauchbar
            except (ResolveError, _LeadAborted):
                pass                     # Limit/Abbruch beim anderen – selbst fragen
        fut = asyncio.get_running_loop().create_future()
        self._asking[key] = fut
        try:
            res = await self._ask_servers_now(ips, qname, rdtype, zone, ctx)
            fut.set_result(res)
            return res
        except BaseException as e:
            if not fut.done():
                fut.set_exception(e if isinstance(e, ResolveError) else _LeadAborted())
                fut.exception()          # als abgerufen markieren
            raise
        finally:
            if self._asking.get(key) is fut:
                del self._asking[key]

    async def _ask_servers_now(self, ips, qname, rdtype, zone, ctx: Ctx):
        """Fragt die Server einer Zone: schnellster zuerst, nach kurzer
        Wartezeit zusätzlich der nächste (gestaffelte Parallelität).
        Unbrauchbare Antworten (lame, SERVFAIL ...) -> nächster Server."""
        order = self.infra.ordered(ips)
        if self.ns_filter is not None:
            order, avoided, unknown = self.ns_filter(order, self.infra)
            if not order and unknown:   # Ort laut Datenbank gesperrt, nie gemessen: neutral messen (NS der Zone,
                probe = list(unknown)[:2]                                            # nicht der gefragte Name)
                ctx.queries += len(probe)
                ctx.t(f"[{zone}] messe Laufzeit (Anycast?): {', '.join(probe)}")
                await asyncio.gather(*(self._ask(ip, zone, NS) for ip in probe), return_exceptions=True)
                order, avoided, unknown = self.ns_filter(self.infra.ordered(ips), self.infra)
            if avoided or unknown:
                avoided = {**avoided, **unknown}
                ctx.t(f"[{zone}] übergangen (Land gesperrt): "
                      + ", ".join(f"{ip} ({cc})" for ip, cc in avoided.items()))
                if not order:
                    raise GeoAvoided(f"Nameserver von {zone.to_text(omit_final_dot=True) or '.'} nur in "
                                     + ", ".join(sorted(set(avoided.values()))))
        tries = [ip for _ in range(self.cfg.retries) for ip in order]
        tasks: dict[asyncio.Task, str] = {}
        last = "keine Server"
        i = 0
        try:
            while i < len(tries) or tasks:
                if i < len(tries) and len(tasks) < self.cfg.concurrency:
                    ctx.queries += 1
                    if ctx.queries > self.cfg.max_queries:
                        raise ResolveError("Arbeitslimit je Auflösung erreicht")
                    ip = tries[i]
                    i += 1
                    tasks[asyncio.ensure_future(self._ask(ip, qname, rdtype))] = ip
                    more = i < len(tries) and len(tasks) < self.cfg.concurrency
                    wait = self._stagger(ip) if more else None
                else:
                    wait = None
                if not tasks:
                    continue
                done, _ = await asyncio.wait(tasks, timeout=wait,
                                             return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    ip = tasks.pop(t)
                    try:
                        reply = t.result()
                    except transport.TransportError as e:
                        last = str(e)
                        ctx.t(f"[{zone}] {ip} ? {qname}: {e}")
                        continue
                    except Exception as e:      # defensiv: nie die ganze Auflösung abschießen
                        last = f"{ip}: {type(e).__name__}: {e}"
                        log.warning("Unerwarteter Fehler bei %s: %s", ip, last)
                        continue
                    cl = classify(reply.msg, zone, qname, rdtype)
                    if cl.kind == Kind.LAME:
                        self.infra.failure(ip)
                        last = f"{ip}: {cl.why}"
                        ctx.t(f"[{zone}] {ip} ? {qname}: unbrauchbar ({cl.why})")
                        continue
                    self.stats["upstream"] += 1
                    return reply, ip
            raise NoServers(last)
        finally:
            for t in tasks:
                t.cancel()

    def _src(self, reply: transport.Reply, server: str, zone: dns.name.Name, forward: bool = False) -> dict:
        """Herkunft für die Cache-Ansicht (wie Technitiums responseMetadata)."""
        wire = getattr(reply.msg, "wire", None)
        return {"server": server, "zone": zone.to_text(), "proto": "TCP" if reply.tcp else "UDP",
                "size": len(wire) if wire else None, "rtt_ms": round(reply.rtt * 1000, 2),
                "at": self.cache.clock(), "forward": forward, "shared": reply.shared}

    def _stagger(self, ip: str) -> float:
        srtt = self.infra.get(ip).srtt
        return max(0.05, min(srtt * 1.5 + 0.02, self.cfg.timeout))

    async def _ask(self, ip, qname, rdtype) -> transport.Reply:
        try:
            reply = await self._ask_now(ip, qname, rdtype)
        except transport.TransportError:
            if self.on_upstream is not None:
                self.on_upstream(ip, None)
            raise
        if self.on_upstream is not None:
            self.on_upstream(ip, reply.rtt)
        return reply

    async def _ask_now(self, ip, qname, rdtype) -> transport.Reply:
        info = self.infra.get(ip)
        use_0x20 = self.cfg.case_randomization and not info.no_case
        try:
            reply = await transport.query(ip, qname, rdtype, port=self.cfg.upstream_port,
                                          timeout=self.cfg.timeout, use_0x20=use_0x20,
                                          edns_payload=self.cfg.edns_payload)
        except transport.CaseMismatch:
            info.no_case = True
            log.info("%s spiegelt 0x20 nicht – künftig ohne, jetzt per TCP", ip)
            reply = await transport.query(ip, qname, rdtype, port=self.cfg.upstream_port,
                                          timeout=self.cfg.timeout, force_tcp=True,
                                          edns_payload=self.cfg.edns_payload)
        except transport.QueryTimeout:
            self.infra.timeout(ip, self.cfg.timeout)
            raise
        self.infra.success(ip, reply.rtt)
        return reply


class NoServers(ResolveError):
    pass


class GeoAvoided(ResolveError):
    """Alle Nameserver einer Zone stehen (gemessen) in gesperrten Ländern – Weltkarte Stufe 2."""


class _LeadAborted(Exception):
    """Die Anfrage, auf die ein Nachzügler wartet, wurde abgebrochen."""
