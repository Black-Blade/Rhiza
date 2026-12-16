"""Lab-Adressen abbilden, wenn 127.0.0.x-Aliase fehlen (siehe tests/netmap.py)."""

from __future__ import annotations

import dns.asyncquery
import pytest

import rhiza.server
from tests import netmap


def pytest_report_header(config):
    if netmap.ACTIVE:
        return "Lab: keine 127.0.0.x-Aliase – Server auf 127.0.0.1 mit eigenen Ports (tests/netmap.py)"
    return "Lab: echte Adressen 127.0.0.x"


def _wrap(orig):
    def query(q, where, *args, port=53, **kw):
        where, port = netmap.addr(where, port)
        return orig(q, where, *args, port=port, **kw)
    return query


@pytest.fixture(autouse=True)
def _lab_netmap(monkeypatch):
    if not netmap.ACTIVE:
        yield
        return
    monkeypatch.setattr(dns.asyncquery, "udp", _wrap(dns.asyncquery.udp))
    monkeypatch.setattr(dns.asyncquery, "tcp", _wrap(dns.asyncquery.tcp))
    parse = rhiza.server.parse_listen
    monkeypatch.setattr(rhiza.server, "parse_listen", lambda spec: netmap.addr(*parse(spec)))
    yield
