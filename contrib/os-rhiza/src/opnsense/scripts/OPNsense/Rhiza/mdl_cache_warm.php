#!/usr/local/bin/php
<?php

/*
 * OPNsense-Modell-Zwischenspeicher (/var/lib/php/tmp/mdl_cache_*.json) neu aufbauen, ohne sich zu verklemmen (os-rhiza).
 *
 * OPNsense-Fehler (gemessen 21.11.2026, OPNsense 26.1.8): BaseModel::getCachedData() hält die eigene Datei mit LOCK_EX,
 * während es den Inhalt baut. Verweisen zwei Modelle per ModelRelationField aufeinander (WireGuard Server.peers ->
 * Client, Client.servers -> Server) und fehlen BEIDE Dateien, holt sich derselbe Prozess über den Umweg die eigene
 * Sperre ein zweites Mal (neues flock auf derselben Datei) und wartet ewig – gemessen: ein einzelner Aufruf
 * Server::getCachedData() hing, bis timeout ihn beendete. Alles dahinter staut sich (18 PHP-Prozesse bis zu 2 Tage,
 * „service list“ im Timeout, Oberfläche bei „Lade …“). system_cache_flush() (jede Plugin-Installation, Firmware-Update)
 * löscht alle Dateien – genau dieser Zustand.
 *
 * Ausweg: bei einem Paar, das sich gegenseitig braucht und beide ungültig sind, zuerst für B einen leeren, aber gültigen
 * Platzhalter schreiben -> A bauen (liest B ohne zweite Sperre auf A) -> B richtig bauen (A ist gültig) -> A noch einmal
 * richtig bauen. Danach ist immer höchstens eine Datei des Paars ungültig – das verklemmt nicht.
 * Aufgerufen von build.sh (nach der Installation) und phplock_fix.sh (Wächter in Monit).
 */

require_once('script/load_phalcon.php');

use OPNsense\Base\BaseModel;
use OPNsense\Core\AppConfig;
use OPNsense\Core\FileObject;

$t0 = microtime(true);
$base = '/usr/local/opnsense/mvc/app/models/';
$refs = [];                                              // Modell -> Modelle, auf die es per <source> verweist
$want = ['OPNsense\\Firewall\\Alias' => 1];              // nutzt OPNsense auch direkt (Regeln, Aliase)
foreach (glob($base . '*/*/*.xml') ?: [] as $xml) {
    $cls = str_replace('/', '\\', substr($xml, strlen($base), -4));
    if (preg_match_all('#<source>([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)</source>#', (string)@file_get_contents($xml), $m)) {
        foreach ($m[1] as $src) {
            $to = str_replace('.', '\\', $src);
            $want[$to] = 1;
            if (strcasecmp($to, $cls) !== 0) {
                $refs[strtolower($cls)][strtolower($to)] = $to;
            }
        }
    }
}

$tmp = (new AppConfig())->application->tempDir;
function model($cls)
{
    return class_exists($cls) && is_subclass_of($cls, BaseModel::class) ? (new ReflectionClass($cls))->getName() : null;
}
function cache_file($cls)
{
    global $tmp;
    return sprintf('%s/mdl_cache_%s.json', $tmp, str_replace('\\', '_', $cls));
}
function cacheable($cls)
{
    return $cls::persistedAt() != -1;
}
function valid($cls)
{
    $p = json_decode((string)@file_get_contents(cache_file($cls)), true);
    return is_array($p) && isset($p['persisted_at']) && $p['persisted_at'] == $cls::persistedAt();
}
/* Zwischenstände von ModelRelationField im eigenen Prozess vergessen (sonst bliebe der leere Platzhalter hängen) */
function forget()
{
    (new ReflectionProperty('OPNsense\\Base\\FieldTypes\\ModelRelationField', 'internalCacheModelStruct'))->setValue(null, []);
}
function build($cls)
{
    forget();
    $cls::getCachedData();
}

$done = 0;
$pairs = [];
$failed = [];
foreach (array_keys($want) as $name) {
    try {
        $a = model($name);
        if ($a === null || !cacheable($a) || valid($a)) {
            continue;
        }
        $partners = [];
        foreach ($refs[strtolower($a)] ?? [] as $to) {
            $b = model($to);
            if ($b !== null && isset($refs[strtolower($b)][strtolower($a)]) && cacheable($b) && !valid($b)) {
                $partners[] = $b;
            }
        }
        foreach ($partners as $b) {                      // Platzhalter: gültig, aber leer
            $f = new FileObject(cache_file($b), 'a+', 0660, LOCK_EX, 'wwwonly:wheel');
            $f->truncate(0)->writeJson(['persisted_at' => $b::persistedAt(), 'content' => []]);
            unset($f);
        }
        build($a);
        foreach ($partners as $b) {
            $b::flushCacheData();
            build($b);
            $pairs[] = substr(strrchr($a, '\\'), 1) . '↔' . substr(strrchr($b, '\\'), 1);
        }
        if ($partners) {
            $a::flushCacheData();
            build($a);
        }
        $done++;
    } catch (\Throwable $e) {
        $failed[] = $name;
    }
}
printf("Modell-Zwischenspeicher vorgewärmt: %d neu in %d ms%s%s\n", $done, (microtime(true) - $t0) * 1000,
    $pairs ? ' (Paare ' . implode(', ', $pairs) . ')' : '', $failed ? ' (nicht: ' . implode(', ', $failed) . ')' : '');
