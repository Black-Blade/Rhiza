"""Ausgehende HTTP-Anfragen mit Zugangsdaten im Kopf (GitLab-Token, Gotify-Token).

urllib schickt bei einer Umleitung alle Köpfe an das neue Ziel mit – auch an einen fremden Server. Hier bleiben die
Zugangsdaten auf dem Server, für den sie gedacht sind (gleiches Schema, gleicher Name, gleicher Port; erlaubt ist
zusätzlich derselbe Name von http:80 nach https:443). Eine Umleitung von https auf http wird abgelehnt.
"""

from __future__ import annotations

import urllib.parse
import urllib.request

SECRET_HEADERS = {"private-token", "x-gotify-key", "authorization", "cookie"}


def _origin(url: str) -> tuple[str, str, int | None]:
    u = urllib.parse.urlsplit(url)
    return u.scheme, (u.hostname or "").lower(), u.port or {"http": 80, "https": 443}.get(u.scheme)


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = _origin(req.full_url), _origin(newurl)
        if old[0] == "https" and new[0] != "https":
            raise ValueError("Server leitet von https auf http um – abgelehnt")
        r = super().redirect_request(req, fp, code, msg, headers, newurl)
        upgrade = old[1] == new[1] and old[::2] == ("http", 80) and new[::2] == ("https", 443)
        if r is not None and old != new and not upgrade:
            for k in [k for k in r.headers if k.lower() in SECRET_HEADERS]:
                del r.headers[k]
        return r


def urlopen(req: urllib.request.Request, timeout: float):
    return urllib.request.build_opener(SafeRedirect).open(req, timeout=timeout)     # noqa: S310 – Schema prüft der Aufrufer
