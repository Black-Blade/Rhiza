"""Filterlisten per URL: laden, zwischenspeichern, regelmäßig erneuern.

Jede Liste landet als Datei in `directory` (Name aus URL + Kurzhash) mit einer kleinen
Begleitdatei (.json: ETag, Last-Modified, Stand, Fehler). Erneuert wird alle `refresh`
Sekunden im Hintergrund, mit If-None-Match/If-Modified-Since – unveränderte Listen kosten
nur eine kurze Anfrage (304). Schlägt der Download fehl, gilt die gespeicherte Kopie.

Schutz: nur http/https, höchstens MAX_BYTES je Liste, eine HTML-Seite (Fehler- oder
Anmeldeseite statt Liste) wird verworfen – die alte Kopie bleibt.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("rhiza.lists")

MAX_BYTES = 50 * 1024 * 1024
TIMEOUT = 30


def is_url(s: str) -> bool:
    return s.startswith(("http://", "https://"))


def _slug(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    base = os.path.basename(p.path) or p.hostname or "liste"
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base)[:40].strip("._") or "liste"
    return f"{base}-{hashlib.sha1(url.encode()).hexdigest()[:10]}"


class ListFetcher:
    def __init__(self, urls: list[str], directory: str, refresh: int = 86_400, clock=time.time,
                 background: bool = True, fetch_missing: bool = True):
        self.urls, self.dir, self.refresh = list(urls), directory, refresh
        self.clock, self.background = clock, background
        self._running = False
        self.thread: threading.Thread | None = None
        os.makedirs(self.dir, exist_ok=True)
        if fetch_missing:                                  # erster Start: fehlende Listen sofort holen
            self.fetch_missing()
        self._last = clock()

    def fetch_missing(self) -> None:
        for url in self.urls:
            if not os.path.exists(self.path(url)):
                self.fetch(url)

    # ------------------------------------------------------------- Pfade/Stand
    def path(self, url: str) -> str:
        return os.path.join(self.dir, _slug(url) + ".txt")

    def _meta_path(self, url: str) -> str:
        return os.path.join(self.dir, _slug(url) + ".json")

    def meta(self, url: str) -> dict:
        try:
            with open(self._meta_path(url), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _save_meta(self, url: str, meta: dict) -> None:
        tmp = self._meta_path(url) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(meta, fh)
        os.replace(tmp, self._meta_path(url))

    def status(self) -> list[dict]:
        out = []
        for url in self.urls:
            m = self.meta(url)
            try:
                size = os.path.getsize(self.path(url))
            except OSError:
                size = None
            out.append({"url": url, "bytes": size, "fetched": m.get("fetched"), "changed": m.get("changed"),
                        "error": m.get("error")})
        return out

    # ------------------------------------------------------------- Laden
    def fetch(self, url: str) -> bool:
        """Liste holen; True, wenn sich der Inhalt geändert hat."""
        meta = self.meta(url)
        meta["url"] = url
        headers = {"User-Agent": "rhiza-dns", "Accept": "text/plain, */*"}
        if os.path.exists(self.path(url)):
            if meta.get("etag"):
                headers["If-None-Match"] = meta["etag"]
            if meta.get("last_modified"):
                headers["If-Modified-Since"] = meta["last_modified"]
        try:
            if not is_url(url):
                raise ValueError("nur http/https")
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                body = resp.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    raise ValueError(f"größer als {MAX_BYTES // 1024 // 1024} MB")
                head = body[:2048].decode("utf-8", "replace").lower()
                if "<html" in head or "<!doctype html" in head:
                    raise ValueError("HTML-Seite statt Filterliste")
                tmp = self.path(url) + ".tmp"
                with open(tmp, "wb") as fh:
                    fh.write(body)
                os.replace(tmp, self.path(url))
                meta.update(etag=resp.headers.get("ETag"), last_modified=resp.headers.get("Last-Modified"),
                            fetched=self.clock(), changed=self.clock(), error=None, bytes=len(body))
                self._save_meta(url, meta)
                log.info("Filterliste geladen: %s (%d KB)", url, len(body) // 1024)
                return True
        except urllib.error.HTTPError as e:
            if e.code == 304:
                meta.update(fetched=self.clock(), error=None)
                self._save_meta(url, meta)
                log.debug("Filterliste unverändert: %s", url)
                return False
            err = f"HTTP {e.code}"
        except (OSError, ValueError) as e:
            err = f"{type(e).__name__}: {e}"
        meta.update(error=err, failed=self.clock())
        self._save_meta(url, meta)
        log.warning("Filterliste %s nicht geladen (%s) – %s", url, err,
                    "gespeicherte Kopie bleibt" if os.path.exists(self.path(url)) else "keine Kopie vorhanden")
        return False

    def _fetch_all(self) -> None:
        try:
            for url in self.urls:
                self.fetch(url)
        finally:
            self._running = False

    def poll(self) -> None:
        """Fällig? Dann alle Listen erneuern – im Hintergrund. Der Filter baut danach selbst
        neu auf, weil sich die Dateien geändert haben."""
        if self._running or self.clock() - self._last < self.refresh:
            return
        self._last = self.clock()
        self._running = True
        if not self.background:
            self._fetch_all()
            return
        self.thread = threading.Thread(target=self._fetch_all, daemon=True, name="rhiza-lists")
        self.thread.start()
