#!/usr/local/bin/php
<?php

/*
 * Rhiza -> Zertifikat der OPNsense-Weboberfläche (System → Sicherheit → Zertifikate, System → Einstellungen → Verwaltung).
 * Aufgerufen von Rhiza (rhiza/webguicert.py); das Prüfen, der Neustart der Oberfläche und das Zurückstellen passieren dort.
 *
 * stdin: {"ref": Kennung von Rhizas Eintrag, "entry": {"crt": PEM, "prv": PEM} | null, "use": Kennung | null, "remove": true|false}
 *   entry   Rhizas Eintrag anlegen bzw. im selben Eintrag den Inhalt tauschen
 *   use     dieses Zertifikat für die Weboberfläche auswählen (muss es geben)
 *   remove  Rhizas Eintrag löschen – außer etwas anderes in der config.xml benutzt ihn
 * Alle anderen Zertifikate bleiben unberührt. stdout: {"changed": bool, "removed": bool}
 * Exit 0 = ok, 2 = Eingabe ungültig, 3 = Speichern fehlgeschlagen, 4 = ausgewähltes Zertifikat gibt es nicht, 5 = zu spät (--until).
 * Was danach wirklich in der config.xml steht, liest Rhiza bei jedem Fehler selbst nach.
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;

function stop($code, $text)
{
    fwrite(STDERR, $text . "\n");
    exit($code);
}

function child($node, $name)
{
    foreach ($node->childNodes as $c) {
        if ($c->nodeType === XML_ELEMENT_NODE && $c->nodeName === $name) {
            return $c;
        }
    }
    return null;
}

/* Text eines Unterknotens setzen (fehlt er, anlegen) -> true, wenn sich etwas geändert hat */
function put($node, $name, $value)
{
    $c = child($node, $name);
    if ($c !== null && $c->textContent === $value) {
        return false;
    }
    $c = $c ?? $node->appendChild($node->ownerDocument->createElement($name));
    while ($c->firstChild) {
        $c->removeChild($c->firstChild);
    }
    $c->appendChild($node->ownerDocument->createTextNode($value));
    return true;
}

function find_cert($root, $ref)
{
    foreach ($root->childNodes as $c) {
        if ($c->nodeType === XML_ELEMENT_NODE && $c->nodeName === 'cert' && ($r = child($c, 'refid')) && $r->textContent === $ref) {
            return $c;
        }
    }
    return null;
}

/* Benutzt außer dem Eintrag selbst noch etwas diese Kennung? (Auswahlfelder können mehrere, mit Komma getrennt, enthalten) */
function in_use($node, $ref, $skip)
{
    foreach ($node->childNodes as $c) {
        if ($c->isSameNode($skip)) {
            continue;
        }
        if ($c->nodeType === XML_ELEMENT_NODE ? in_use($c, $ref, $skip) : in_array($ref, array_map('trim', explode(',', (string)$c->nodeValue)), true)) {
            return true;
        }
    }
    return false;
}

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

$in = json_decode(stream_get_contents(STDIN), true);
$ref = $in['ref'] ?? '';
$entry = $in['entry'] ?? null;
if (!is_array($in) || !is_string($ref) || !preg_match('/^[a-z0-9]{8,32}$/', $ref)) {
    stop(2, 'ref fehlt');
}
if ($entry !== null) {
    $crt = is_string($entry['crt'] ?? null) ? $entry['crt'] : '';
    $prv = is_string($entry['prv'] ?? null) ? $entry['prv'] : '';
    if (@openssl_x509_parse($crt) === false || !@openssl_x509_check_private_key($crt, $prv)) {
        stop(2, 'Zertifikat und Schlüssel passen nicht zusammen');
    }
}

$cnf = Config::getInstance();
try {
    $cnf->lock();                                    // exklusiv + frisch geladen: nichts von anderen geht verloren
    if (too_late($argv)) {
        $cnf->unlock();
        stop(5, 'config.xml war zu lange gesperrt');
    }
    $root = dom_import_simplexml($cnf->object());
    $doc = $root->ownerDocument;
    $changed = $removed = false;
    $cert = find_cert($root, $ref);
    if ($entry !== null) {
        if ($cert === null) {
            $cert = $root->appendChild($doc->createElement('cert'));
            $b = random_bytes(16);
            $b[6] = chr(ord($b[6]) & 0x0f | 0x40);
            $b[8] = chr(ord($b[8]) & 0x3f | 0x80);
            $cert->setAttribute('uuid', vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4)));
            foreach (['refid' => $ref, 'descr' => 'Rhiza: Weboberfläche (automatisch)', 'caref' => ''] as $k => $v) {
                put($cert, $k, $v);
            }
        }
        $changed = put($cert, 'crt', base64_encode($crt)) || $changed;
        $changed = put($cert, 'prv', base64_encode($prv)) || $changed;
    }
    if (($in['use'] ?? null) !== null) {
        $gui = ($system = child($root, 'system')) ? child($system, 'webgui') : null;
        if ($gui === null || find_cert($root, (string)$in['use']) === null) {
            $cnf->unlock();
            stop(4, 'Das ausgewählte Zertifikat gibt es in der OPNsense nicht (mehr)');
        }
        $changed = put($gui, 'ssl-certref', (string)$in['use']) || $changed;
    }
    if (!empty($in['remove']) && $cert !== null && !in_use($root, $ref, $cert)) {
        $root->removeChild($cert);
        $changed = $removed = true;
    }
    if ($changed) {
        $cnf->save(['description' => 'Rhiza: Zertifikat der Weboberfläche']);
    }
    $cnf->unlock();
} catch (\Throwable $e) {
    $cnf->unlock();
    stop(3, 'config.xml nicht gespeichert: ' . $e->getMessage());
}
echo json_encode(['changed' => $changed, 'removed' => $removed]) . "\n";
