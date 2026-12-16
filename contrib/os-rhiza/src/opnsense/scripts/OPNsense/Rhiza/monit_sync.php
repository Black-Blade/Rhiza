#!/usr/local/bin/php
<?php

/*
 * Monit-Prüfung für Rhiza anlegen/abgleichen (Dienste → Monit), z. B. nach einer Installation per install.sh.
 * Aufgerufen auch per configd (rhiza monit) beim „Speichern“ unter Dienste → Rhiza DNS → Dienst & Sicherung.
 */

require_once('script/load_phalcon.php');

$result = \OPNsense\Rhiza\General::syncMonit();
if ($result === null && empty($argv[1])) {      // Test eben angelegt -> Verknüpfung in einem frischen Prozess
    passthru(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' again', $rc);
    exit($rc);
}
echo ($result ?? 'Monit: Test angelegt, Verknüpfung fehlt noch') . "\n";
