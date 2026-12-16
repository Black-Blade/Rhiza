"""Katalog der Filterlisten – AdGuards HostlistsRegistry filters.json.

Zur Laufzeit geladen (nicht im Repo), täglich im Hintergrund erneuert und in `file`
zwischengespeichert; fällt der Download aus, gilt die Kopie. Der Katalog ist nur eine
Auswahlhilfe für die Oberfläche („Blocklisten auswählen“) – welche Listen aktiv sind,
steht in settings_db bzw. der TOML-Konfiguration.

Format: {"filters": [{filterKey, name, description, groupId, homepage, downloadUrl,
deprecated, …}], "groups": [{groupId, groupName}]}.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.request

log = logging.getLogger("rhiza.catalog")

DEFAULT_URL = "https://adguardteam.github.io/HostlistsRegistry/assets/filters.json"
GROUP_KEYS = {1: "general", 2: "other", 3: "regional", 4: "security"}


class Catalog:
    def __init__(self, url: str = DEFAULT_URL, file: str = "", refresh: int = 86_400, clock=time.time):
        self.url, self.file, self.refresh, self.clock = url, file, refresh, clock
        self._items: list[dict] = []
        self._fetched = clock()
        self._running = False
        data = self._download() if url else None
        if data is None:
            data = self._read_cache()
        self._load(data)

    def items(self) -> list[dict]:
        if self.url and not self._running and self.clock() - self._fetched >= self.refresh:
            self._fetched, self._running = self.clock(), True
            threading.Thread(target=self._refresh_bg, daemon=True, name="rhiza-catalog").start()
        return list(self._items)

    def _refresh_bg(self) -> None:
        try:
            data = self._download()
            if data is not None:
                self._load(data)
        finally:
            self._running = False

    def _download(self) -> dict | None:
        try:
            req = urllib.request.Request(self.url, headers={"User-Agent": "rhiza-dns"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read(5 * 1024 * 1024).decode("utf-8"))
            if not isinstance(data.get("filters"), list):
                raise ValueError("kein filters")
        except Exception as e:
            log.warning("Listen-Katalog %s nicht geladen (%s) – nehme Zwischenspeicher", self.url, e)
            return None
        if self.file:
            try:
                os.makedirs(os.path.dirname(self.file) or ".", exist_ok=True)
                tmp = self.file + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
                os.replace(tmp, self.file)
            except OSError as e:
                log.warning("Listen-Katalog nicht gespeichert: %s", e)
        return data

    def _read_cache(self) -> dict | None:
        if not self.file:
            return None
        try:
            with open(self.file, encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:
            log.warning("Listen-Katalog %s unlesbar: %s", self.file, e)
            return None

    def _load(self, data: dict | None) -> None:
        items = []
        for f in (data or {}).get("filters", []):
            url = f.get("downloadUrl") or ""
            if f.get("deprecated") or not url.startswith(("http://", "https://")):
                continue
            items.append({"key": f.get("filterKey") or str(f.get("filterId")), "name": f.get("name", url),
                          "description": f.get("description", ""), "group": GROUP_KEYS.get(f.get("groupId"), "other"),
                          "homepage": f.get("homepage") or None, "url": url,
                          "order": (f.get("groupId", 9), f.get("displayNumber", 999))})
        items.sort(key=lambda x: x["order"])
        for x in items:
            del x["order"]
        self._items = items
        if items:
            log.info("Listen-Katalog: %d Listen", len(items))
