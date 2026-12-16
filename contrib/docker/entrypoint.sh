#!/bin/sh
# Erster Start: /data/rhiza.toml aus der Vorlage + Start-Passwort; danach Rhiza mit den übergebenen Argumenten.
set -eu
python -m rhiza init /data/rhiza.toml --template /opt/rhiza/rhiza.toml.template ${RHIZA_DNS_PORT:+--port "$RHIZA_DNS_PORT"}
exec python -m rhiza -c /data/rhiza.toml "$@"
