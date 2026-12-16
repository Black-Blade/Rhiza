#!/usr/local/bin/php
<?php

/*
 * Rhiza -> config.xml: <settings>…</settings> von stdin als OPNsense/rhiza/settings einsetzen.
 * Aufgerufen von Rhiza (rhiza/xmlstore.py, OpnsenseStore) nach jeder Änderung in der Oberfläche.
 * Über OPNsenses Config-Klasse: Sperre, Verlauf (System → Konfiguration → Verlauf), Sicherung, config-event.
 * --quiet: ohne Sicherung in /conf/backup (Laufzeit-Stand wie „Auffällig“, alle 10 min).
 * Exit 0 = gespeichert, 2 = Eingabe ungültig, 3 = Speichern fehlgeschlagen, 5 = zu spät (--until).
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;

/* --until=<Zeit>: danach nicht mehr anfangen zu speichern – Rhiza wartet dann nicht mehr und hat evtl. schon Neueres */
function too_late($argv)
{
    foreach ($argv as $a) {
        if (strpos($a, '--until=') === 0) {
            return time() > (int)substr($a, 8);
        }
    }
    return false;
}

$raw = stream_get_contents(STDIN);
$in = new DOMDocument();
if ($raw === false || trim($raw) === '' || !@$in->loadXML($raw, LIBXML_NONET) || $in->documentElement->nodeName !== 'settings') {
    fwrite(STDERR, "kein gültiges <settings> auf stdin\n");
    exit(2);
}

$cnf = Config::getInstance();
try {
    $cnf->lock();                                    // exklusiv + frisch geladen: nichts von anderen geht verloren
    if (too_late($argv)) {
        $cnf->unlock();
        fwrite(STDERR, "config.xml war zu lange gesperrt\n");
        exit(5);
    }
    $root = dom_import_simplexml($cnf->object());
    $doc = $root->ownerDocument;
    $parent = $root;
    foreach (['OPNsense', 'rhiza'] as $name) {
        $next = null;
        foreach ($parent->childNodes as $c) {
            if ($c->nodeType === XML_ELEMENT_NODE && $c->nodeName === $name) {
                $next = $c;
                break;
            }
        }
        if ($next === null) {
            $next = $parent->appendChild($doc->createElement($name));
        }
        $parent = $next;
    }
    $new = $doc->importNode($in->documentElement, true);
    $old = null;
    foreach ($parent->childNodes as $c) {
        if ($c->nodeType === XML_ELEMENT_NODE && $c->nodeName === 'settings') {
            $old = $c;
            break;
        }
    }
    if ($old !== null) {
        $parent->replaceChild($new, $old);
    } else {
        $parent->appendChild($new);
    }
    if (in_array('--quiet', $argv, true)) {
        // nur Laufzeit-Stand (Auffällig): in die config.xml, aber ohne Sicherung/Verlaufseintrag – sonst wären die
        // Sicherungen in /conf/backup nach zwei Tagen nur noch Rhiza-Stände
        $cnf->save(['description' => 'Rhiza: Zustand (Auffällig)'], false);
    } else {
        $cnf->save(['description' => 'Rhiza: Einstellungen geändert']);
    }
    $cnf->unlock();
} catch (\Throwable $e) {
    $cnf->unlock();
    fwrite(STDERR, 'config.xml nicht gespeichert: ' . $e->getMessage() . "\n");
    exit(3);
}
exit(0);
