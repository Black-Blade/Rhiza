#!/usr/local/bin/php
<?php

/*
 * Rhiza: /var/unbound/host_entries.conf aus der config.xml neu schreiben – mit OPNsenses eigener Funktion
 * unbound_add_host_entries() (Overrides, Aliase, Firewall-Namen, DHCP-Zuordnungen, PTR – genau wie für Unbound).
 * Ist Unbound aus, macht OPNsense das nicht mehr (unbound_configure_do kehrt früh zurück) – Rhiza liest die Datei
 * aber weiter. Aufgerufen von Rhiza (rhiza/unbound.py, OpnsenseHostSync), wenn sich der Unbound-Teil der config.xml ändert.
 * Exit 0 = geschrieben.
 */

require_once('config.inc');
require_once('interfaces.inc');
require_once('util.inc');
require_once('plugins.inc.d/unbound.inc');

unbound_add_host_entries(legacy_interfaces_details());
