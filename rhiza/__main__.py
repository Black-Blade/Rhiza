"""Kommandozeile.

  python -m rhiza serve     [-c config.toml]   Resolver starten
  python -m rhiza query NAME [TYP] [-c ...]    eine Auflösung mit Ablaufprotokoll (wie dig +trace)
  python -m rhiza selftest  [-c ...]           Leitungs-Selbsttest gegen die Root-Server
  python -m rhiza shadow-report [DATEI]        Auswertung des Schattenbetriebs
  python -m rhiza health [-s HOST:PORT]        läuft der Dienst? (Exit 0/1, für Monit)
  python -m rhiza queries [-n 30] [--client IP] [--name TEIL] [--blocked] [--summary]
                                               Abfrageprotokoll ansehen
  python -m rhiza passwd [--write DATEI]       Passwort-Hash für api_password_hash erzeugen
                                               (--write: direkt in die Konfiguration schreiben)
  python -m rhiza init DATEI --template VORLAGE [--port N]
                                               Installation: Konfiguration anlegen, falls sie fehlt, und ein
                                               Start-Passwort setzen, falls keins da ist (install.sh, Docker)
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import signal
import subprocess
import sys
import time

import dns.name
import dns.rcode
import dns.rdatatype

from . import __version__, health, selftest
from .config import Config
from .resolver import Resolver
from .server import DnsServer, parse_listen
from .shadow import Shadow, report

log = logging.getLogger("rhiza")


class Helpers:
    """Weitere DNS-Prozesse (dns_processes > 1) auf demselben Port: starten, bei Absturz neu starten
    (nach 5 s), beim Beenden mitnehmen. Sie schreiben ins selbe Log (stdout/stderr geerbt)."""

    def __init__(self, cfg: Config, cfg_path: str | None):
        self.cfg, self.cfg_path = cfg, cfg_path
        self.procs: dict[int, subprocess.Popen] = {}
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.resolve_sock: str | None = None         # gemeinsamer Cache: Socket des Hauptprozesses
        self.shared = True                            # False = jeder Helfer mit eigenem Cache (wie vorher)

    def _spawn(self, i: int) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = self.root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        if self.resolve_sock and self.shared:
            from .shared import ENV
            env[ENV] = self.resolve_sock
        cmd = [sys.executable, "-m", "rhiza"] + (["-c", self.cfg_path] if self.cfg_path else []) + ["dns-worker", str(i)]
        self.procs[i] = subprocess.Popen(cmd, cwd=self.root, env=env)
        log.info("DNS-Helfer %d gestartet (PID %d)", i, self.procs[i].pid)

    def start(self, total: int | None = None) -> None:
        self.resize(total if total is not None else self.cfg.dns_processes)

    @property
    def total(self) -> int:
        return 1 + len(self.procs)

    def resize(self, total: int) -> None:
        """Im laufenden Betrieb: auf `total` DNS-Prozesse (inkl. Hauptprozess) bringen."""
        total = max(1, int(total))
        for i in range(1, total):
            if i not in self.procs:
                self._spawn(i)
        for i in [i for i in self.procs if i >= total]:
            p = self.procs.pop(i)
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
            log.info("DNS-Helfer %d beendet (jetzt %d Prozesse)", i, total)

    def restart_all(self) -> None:
        """Helfer neu starten (z. B. Cache-Art gewechselt) – der Hauptprozess antwortet währenddessen weiter."""
        n = self.total
        self.resize(1)
        self.resize(n)

    def status(self) -> list[dict]:
        return [{"index": i, "pid": p.pid, "running": p.poll() is None} for i, p in sorted(self.procs.items())]

    async def watch(self) -> None:
        while True:
            await asyncio.sleep(5)
            for i, p in list(self.procs.items()):
                if p.poll() is not None:
                    log.error("DNS-Helfer %d beendet (Exit %s) – starte neu", i, p.returncode)
                    self._spawn(i)

    def stop(self) -> None:
        for p in self.procs.values():
            if p.poll() is None:
                p.terminate()
        t_end = time.time() + 5
        for p in self.procs.values():
            try:
                p.wait(max(0.1, t_end - time.time()))
            except subprocess.TimeoutExpired:
                p.kill()


async def cmd_dns_worker(cfg: Config, idx: int) -> None:
    """Helfer-Prozess: nur DNS – Filter vom Hauptprozess, Einstellungen aus settings_db. Die Antwort (Schritt 6)
    holt er beim Hauptprozess – ein gemeinsamer Cache. Eigener Resolver nur als Rückfall."""
    from .shared import ENV, RemoteResolver
    resolver = Resolver(cfg)
    sock = os.environ.get(ENV)
    if not sock and cfg.cache_file:
        resolver.cache.load(cfg.cache_file)          # ohne gemeinsamen Cache: eigener (nur lesen)
    res = RemoteResolver(resolver, sock, cfg.resolve_timeout + 2) if sock else resolver
    server = DnsServer(res, cfg, None, follower=True)
    if not sock and not resolver.forwarding:         # gemeinsamer Cache: Hauptprozess löst auf; Weiterleiten: kein Root
        await resolver.prime()
    await server.start()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    await server.stop()


def api_socket_path(cfg: Config) -> str:
    """Unix-Socket der API für die OPNsense-Oberfläche: "auto" = neben settings_db, "" = aus."""
    if cfg.api_socket != "auto":
        return cfg.api_socket
    if not cfg.settings_db:
        return ""
    return os.path.join(os.path.dirname(os.path.abspath(cfg.settings_db)), "api.sock")


def _version_text() -> str:
    from . import BUILD
    return "rhiza " + " · ".join(str(x) for x in (BUILD["version"], BUILD["commit"], BUILD["date"]) if x)


def take_restart_reason(cfg: Config) -> str:
    """Grund eines Neustarts von außen (Monit schreibt <Datenordner>/restart-reason) – einmal lesen, dann löschen."""
    if not cfg.settings_db:
        return ""
    path = os.path.join(os.path.dirname(os.path.abspath(cfg.settings_db)), "restart-reason")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            why = f.read(200).strip()
        os.unlink(path)
    except OSError:
        return ""
    return why


async def cmd_serve(cfg: Config, cfg_path: str | None = None) -> None:
    resolver = Resolver(cfg)
    if cfg.cache_file:
        n = resolver.cache.load(cfg.cache_file)
        log.info("Cache geladen: %d Einträge aus %s", n, cfg.cache_file)
    shadow = Shadow(cfg.shadow_upstream, cfg.shadow_log, cfg.shadow_sample) if cfg.shadow_upstream else None
    server = DnsServer(resolver, cfg, shadow)                 # lädt auch die Auflösungs-Art (ab Root / Weiterleiten)
    server.notifier = None
    if server.settings is not None:                           # Gotify: wichtige Log-Meldungen aufs Handy (nur Hauptprozess)
        from .notify import Notifier
        server.notifier = Notifier(server.settings)
        logging.getLogger("rhiza").addHandler(server.notifier)
    # Erst lauschen, dann Selbsttest/Priming (1–2 s): bei Neustart auf Port 53 ist DNS so kürzer weg.
    # Ohne Priming geht die Auflösung mit den eingebauten Root-Hinweisen.
    await server.start()
    # So wenig Root wie nötig: beim Weiterleiten weder Priming noch Selbsttest – erst beim Umschalten
    first_test = None
    if resolver.forwarding:
        log.info("Weiterleiten: kein Priming, kein Selbsttest ab Root – beides erst beim Umschalten auf „ab Root“")
    else:
        if cfg.selftest_on_start:
            res = await selftest.run(cfg)
            (log.info if res.status == selftest.OK else log.error)(str(res))
            selftest.run_hook(cfg, res)
            first_test = (res, time.time())
        if await resolver.prime():
            log.info("Priming ok – Root-NS-Liste aktuell")
    server.selftest = first_test
    http = None
    api_sock = api_socket_path(cfg)
    if cfg.api_listen or api_sock:
        from .api import Api
        from .web import HttpServer
        if cfg.api_listen and not cfg.api_password_hash:
            log.warning("API ohne Passwort – jeder aus %s kann Sperren abschalten (rhiza passwd)",
                        ", ".join(cfg.allow))
        http = HttpServer(Api(server, cfg).handle, server.allowed)   # erlaubte Netze änderbar in der Oberfläche
        server.http = http                         # Einstellungen → Zugriff: Adressen ohne Neustart ändern
        await http.start(cfg.api_listen)
        if api_sock:
            try:
                await http.start_unix(api_sock)
            except OSError as e:
                log.warning("API-Socket %s: %s", api_sock, e)
    # Zahl der DNS-Prozesse: Oberfläche (settings_db) vor TOML; änderbar im laufenden Betrieb
    helpers = Helpers(cfg, cfg_path)
    server.helpers = helpers
    # Ein Cache für alle DNS-Prozesse: Helfer holen die Antwort über einen Unix-Socket beim Hauptprozess
    import tempfile
    from .shared import ResolveService
    sock_dir = tempfile.mkdtemp(prefix="rhiza-", dir="/tmp" if os.path.isdir("/tmp") else None)   # 0700; kurz (Socket ≤ 104 Zeichen)
    service = ResolveService(resolver, os.path.join(sock_dir, "resolve.sock"))
    await service.start()
    server.resolve_service = service
    helpers.resolve_sock = service.path
    helpers.shared = server.settings.shared_cache() if server.settings is not None else True
    total = (server.settings.dns_processes() if server.settings is not None else None) or cfg.dns_processes
    if total > 1 and not cfg.filter_db and server.filters is not None:
        log.warning("dns_processes > 1 ohne filter_db: jeder Helfer baut den Filter selbst (RAM, Zeit)")
    if server.settings is not None and total > 1:
        # erst den eigenen Stand (z. B. eben übernommene settings.db) in der config.xml – sonst übernähmen ihn die Helfer
        # noch einmal und schrieben ihn je selbst (drei Einträge im OPNsense-Verlauf)
        if not await asyncio.to_thread(server.settings.flush, 60):
            log.warning("Einstellungen noch nicht gespeichert (%s) – Helfer starten trotzdem", server.settings.status()["error"])
    helpers.start(total)
    if server.notifier is not None:
        enc = [n for n, x in (("DoT", server.dot), ("DoH", server.doh), ("DoQ", server.doq)) if x.status()["running"]]
        why = take_restart_reason(cfg)
        if why:
            log.warning("Neustart von außen: %s", why)
        server.notifier.send("start", f"Version {__version__} · " + (f"Neustart: {why} – " if why else "") + f"{total} DNS-Prozess{'e' if total > 1 else ''}, "
                             f"{'Weiterleiten' if resolver.forwarding else 'ab Root'}"
                             + (f", {', '.join(enc)}" if enc else "") + f", Filter {'an' if server.filters else 'aus'}")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)

    async def housekeeping():
        while True:
            await asyncio.sleep(cfg.cache_save_interval)
            if cfg.cache_file:                              # Platte nie im DNS-Thread (hing dort bis 852 ms)
                try:
                    await asyncio.to_thread(resolver.cache.write, cfg.cache_file, resolver.cache.snapshot())
                except OSError as e:
                    log.warning("Cache sichern fehlgeschlagen: %s", e)
            s = resolver.stats
            hit = s["cache_hit"] / max(1, s["cache_hit"] + s["upstream"]) * 100
            log.info("Anfragen %d | Cache-Treffer %.0f %% | Upstream %d | SERVFAIL %d | stale %d"
                     " | Prefetch %d | Rebind %d | gesperrt %d | umgeschrieben %d | Cache %d Einträge%s",
                     s["client"], hit, s["upstream"], s["servfail"], s["stale"], s["prefetch"], s["rebind"],
                     server.stats["blocked"], server.stats["rewritten"], len(resolver.cache),
                     f" | Schatten {dict(shadow.counts)}" if shadow else "")

    tasks = [loop.create_task(housekeeping()), loop.create_task(
        selftest.periodic(cfg, log, lambda r: setattr(server, "selftest", (r, time.time())),
                          skip=lambda: resolver.forwarding))]
    tasks.append(loop.create_task(helpers.watch()))
    await stop.wait()
    log.info("beende …")
    for t in tasks:
        t.cancel()
    helpers.stop()
    await service.stop()
    with contextlib.suppress(OSError):
        os.rmdir(sock_dir)
    if http is not None:
        await http.stop()
    await server.stop()
    if cfg.cache_file:
        n = resolver.cache.save(cfg.cache_file)
        log.info("Cache gesichert: %d Einträge", n)


async def cmd_query(cfg: Config, name: str, rdtype: str) -> None:
    resolver = Resolver(cfg)
    trace: list[str] = []
    t0 = time.perf_counter()
    ans = await resolver.resolve(dns.name.from_text(name), dns.rdatatype.from_text(rdtype), trace=trace)
    dt = (time.perf_counter() - t0) * 1000
    print("\n".join(trace))
    print(f"\n;; Status: {dns.rcode.to_text(ans.rcode)}{' (stale)' if ans.stale else ''}"
          f"   Zeit: {dt:.0f} ms   Upstream-Anfragen: {resolver.stats['upstream']}")
    for rr in ans.answer:
        print(rr.to_text())
    for rr in ans.authority:
        print(";; Authority:", rr.to_text())


def set_toml_key(path: str, key: str, line: str) -> None:
    """Eine Zeile `key = …` ersetzen (auch auskommentiert) oder unter [api] anhängen; Rest bleibt."""
    import re
    import tomllib
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    pat = re.compile(rf"^#?\s*{re.escape(key)}\s*=.*$", re.M)
    if pat.search(text):
        text = pat.sub(lambda _: line, text, count=1)
    elif re.search(r"^\[api\]\s*$", text, re.M):
        text = re.sub(r"^\[api\]\s*$", lambda m: m.group(0) + "\n" + line, text, count=1, flags=re.M)
    else:
        text = text.rstrip("\n") + "\n\n[api]\n" + line + "\n"
    tomllib.loads(text)                                  # nie eine kaputte Datei schreiben
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    import os
    os.chmod(tmp, os.stat(path).st_mode & 0o777)
    os.replace(tmp, path)


def cmd_init(dest: str, template: str, port: int | None = None) -> None:
    """Erste Einrichtung (install.sh, Docker-Start): nichts Vorhandenes überschreiben. Neue Datei aus der Vorlage
    (0600, optional anderer DNS-Port); ohne Passwort-Hash ein zufälliges Start-Passwort – einmal ausgegeben und in
    <Ordner>/initial-password (0600) abgelegt, bis es in der Oberfläche geändert wird."""
    import re
    import secrets
    import shutil
    if not os.path.exists(dest):
        os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
        shutil.copyfile(template, dest)
        os.chmod(dest, 0o600)
        if port and port != 53:
            with open(dest, encoding="utf-8") as fh:
                text = fh.read()
            text = re.sub(r"(?m)^(listen\s*=.*)$", lambda m: m.group(1).replace(":53\"", f":{port}\""), text, count=1)
            with open(dest, "w", encoding="utf-8") as fh:
                fh.write(text)
        print(f"Konfiguration angelegt: {dest}")
    else:
        print(f"Konfiguration bleibt: {dest}")
    cfg = Config.load(dest)
    if cfg.api_password_hash:
        return
    from .api import hash_password
    pw = secrets.token_urlsafe(12)
    set_toml_key(dest, "api_password_hash", f'api_password_hash = "{hash_password(pw)}"')
    keep = os.path.join(os.path.dirname(os.path.abspath(dest)), "initial-password")
    fd = os.open(keep, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(pw + "\n")
    where = ", ".join(cfg.api_listen) or "nur über den API-Socket"
    print(f"Start-Passwort für die Oberfläche ({where}): {pw}\n"
          f"  steht auch in {keep} – bitte unter Einstellungen → Passwort ändern ersetzen")


def cmd_queries(cfg: Config, args) -> None:
    from .querylog import BLOCKED, QueryLog, format_rows
    if not cfg.query_log:
        raise SystemExit("query_log ist in der Konfiguration nicht gesetzt")
    q = QueryLog(cfg.query_log, cfg.query_log_days)
    if args.summary:
        s = q.summary(since=time.time() - 86400)
        print(f"Letzte 24 h: {s['total']} Anfragen von {s['clients']} Clients, "
              f"gesperrt {s['blocked']} ({s['blocked'] / max(1, s['total']) * 100:.1f} %), "
              f"Cache-Anteil {s['cache_ratio'] * 100:.0f} %")
        print("Status:", ", ".join(f"{k} {v}" for k, v in s["by_status"].items() if v))
        for title, key in (("Top-Domains", "top_domains"), ("Top-Gesperrt", "top_blocked"),
                           ("Top-Clients", "top_clients")):
            print(f"\n{title}:")
            for name, n in s[key]:
                print(f"  {n:>7}  {name}")
        return
    rows = q.query(limit=args.limit, client=args.client, name=args.name,
                   status=list(BLOCKED) if args.blocked else None)
    print(format_rows(rows) or "(keine Einträge)")


def main() -> None:
    ap = argparse.ArgumentParser(prog="rhiza", description="Rekursiver DNS-Resolver ab Root")
    ap.add_argument("-c", "--config", help="TOML-Konfiguration")
    ap.add_argument("--version", action="version", version=_version_text())
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    dw = sub.add_parser("dns-worker", help=argparse.SUPPRESS)      # vom Hauptprozess gestartet
    dw.add_argument("index", type=int)
    q = sub.add_parser("query")
    q.add_argument("name")
    q.add_argument("type", nargs="?", default="A")
    sub.add_parser("selftest")
    pw = sub.add_parser("passwd")
    pw.add_argument("--write", metavar="DATEI", help="Hash direkt in diese TOML-Datei schreiben")
    r = sub.add_parser("shadow-report")
    r.add_argument("file", nargs="?", default="shadow.jsonl")
    h = sub.add_parser("health")
    h.add_argument("-s", "--server", help="HOST:PORT (Vorgabe: erste listen-Adresse)")
    ql = sub.add_parser("queries")
    ql.add_argument("-n", "--limit", type=int, default=30)
    ql.add_argument("--client")
    ql.add_argument("--name", help="Teil des Namens")
    ql.add_argument("--blocked", action="store_true", help="nur gesperrte (Filter + Dienste)")
    ql.add_argument("--summary", action="store_true", help="Auswertung der letzten 24 h")
    ini = sub.add_parser("init", help="Konfiguration anlegen (falls sie fehlt) + Start-Passwort (falls keins)")
    ini.add_argument("dest")
    ini.add_argument("--template", required=True)
    ini.add_argument("--port", type=int, help="DNS-Port statt 53 (nur für eine neue Datei)")
    args = ap.parse_args()
    if args.cmd == "init":                           # vor Config.load: die Datei gibt es evtl. noch nicht
        cmd_init(args.dest, args.template, args.port)
        return

    cfg = Config.load(args.config)
    from . import sysconfig
    sysconfig.load(cfg)                              # Werte aus der config.xml vor der TOML
    tag = f"[w{args.index}] " if args.cmd == "dns-worker" else ""
    logging.basicConfig(level=getattr(logging, cfg.log_level.upper(), logging.INFO),
                        format=f"%(asctime)s %(levelname)-7s {tag}%(name)s: %(message)s")
    if args.cmd == "serve":
        sysconfig.take_over(cfg, args.config)        # OPNsense: TOML + Zertifikate in die config.xml (06.12.2026)
        asyncio.run(cmd_serve(cfg, args.config))
    elif args.cmd == "dns-worker":
        asyncio.run(cmd_dns_worker(cfg, args.index))
    elif args.cmd == "query":
        asyncio.run(cmd_query(cfg, args.name, args.type))
    elif args.cmd == "selftest":
        res = asyncio.run(selftest.run(cfg))
        print(res)
        raise SystemExit(0 if res.status == selftest.OK else 1)
    elif args.cmd == "shadow-report":
        print(report(args.file))
    elif args.cmd == "passwd":
        import getpass

        from .api import hash_password
        pw = getpass.getpass("Neues API-Passwort: ")
        if not pw or pw != getpass.getpass("Wiederholen: "):
            raise SystemExit("Leer oder ungleich – nichts geändert")
        line = f'api_password_hash = "{hash_password(pw)}"'
        if args.write:
            set_toml_key(args.write, "api_password_hash", line)
            print(f"api_password_hash in {args.write} gesetzt – Dienst neu starten")
        else:
            print(line)
    elif args.cmd == "queries":
        cmd_queries(cfg, args)
    elif args.cmd == "health":
        if args.server or not cfg.listen:
            host, port = parse_listen(args.server or "127.0.0.1:53")
        else:                                        # Port aus der Oberfläche (Empfang) beachten
            from .server import effective_listen
            from .settings import open_settings
            host, port = effective_listen(cfg, open_settings(cfg))[0][:2]
        ok, msg = asyncio.run(health.check(host, port))
        print(msg)
        raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
