<?php

namespace OPNsense\Rhiza;

use OPNsense\Base\BaseModel;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Monit\Monit;

class General extends BaseModel
{
    const SOCKET = '/var/db/rhiza/api.sock';
    const SCRIPTS = '/usr/local/opnsense/scripts/OPNsense/Rhiza';
    const MONIT_SERVICE = 'rhiza';
    const MONIT_TEST = 'RhizaAntwortetNicht';

    /** Felder eines Knotens setzen; true, wenn sich etwas geändert hat */
    private static function put($node, array $values)
    {
        $changed = false;
        foreach ($values as $k => $v) {
            if ((string)$node->$k !== (string)$v) {
                $node->$k = $v;
                $changed = true;
            }
        }
        return $changed;
    }

    /**
     * Monit-Eintrag „rhiza“ (check program monit_check.sh, 3× Fehler -> restart = monit_restart.sh) an den Stand dieses
     * Modells angleichen. Speichert die config.xml nur bei einer Änderung (sonst bei jedem Ausrollen ein Verlaufseintrag).
     * -> kurzer Text für Log/Antwort, null = Test eben gespeichert, in einem neuen Prozess noch einmal aufrufen
     */
    public static function syncMonit()
    {
        $rhiza = new General();
        $want = (string)$rhiza->enabled == '1' && (string)$rhiza->monit == '1';
        $mdl = new Monit();
        $changed = false;

        $test = null;
        $testUuid = null;
        foreach ($mdl->test->iterateItems() as $uuid => $node) {
            if ((string)$node->name == self::MONIT_TEST) {
                $test = $node;
                $testUuid = $uuid;
            }
        }
        if ($test === null && $want) {
            $test = $mdl->test->Add();
            $testUuid = $test->getAttributes()['uuid'];
            $changed = true;
        }
        if ($test !== null) {
            // Typ passend zur Bedingung setzen. Monits Prüfung lehnt Typwechsel ab, sobald der Test mit einem Dienst
            // verknüpft ist, und merkt sich die Testliste je PHP-Prozess (statisch) – deshalb: Test speichern, und die
            // Verknüpfung macht ein frischer Prozess (monit_sync.php ruft sich bei null selbst noch einmal auf).
            if (self::put($test, ['name' => self::MONIT_TEST, 'type' => 'ProgramStatus',
                'condition' => 'status != 0 for 3 cycles', 'action' => 'restart'])) {
                $mdl->serializeToConfig();
                Config::getInstance()->save(['description' => 'Rhiza: Monit-Test angelegt']);
                return null;
            }
        }

        $svc = null;
        foreach ($mdl->service->iterateItems() as $node) {
            if ((string)$node->name == self::MONIT_SERVICE) {
                $svc = $node;
            }
        }
        if ($svc === null && $want) {
            $svc = $mdl->service->Add();
            $changed = true;
        }
        if ($svc !== null) {
            $changed = self::put($svc, [
                'enabled' => $want ? '1' : '0',
                'name' => self::MONIT_SERVICE,
                'description' => 'Rhiza DNS antwortet (os-rhiza)',
                'type' => 'custom',
                'path' => self::SCRIPTS . '/monit_check.sh',
                'timeout' => '15',
                'start' => self::SCRIPTS . '/monit_restart.sh monit',
                'stop' => '',
                'starttimeout' => '60',
                'tests' => $testUuid,
            ]) || $changed;
        }

        if ($want) {
            $changed = self::put($mdl->general, ['enabled' => '1', 'interval' => (string)$rhiza->monit_interval]) || $changed;
        }

        if ($changed) {
            $mdl->serializeToConfig();
            Config::getInstance()->save(['description' => $want ? 'Rhiza: Monit-Prüfung eingerichtet' : 'Rhiza: Monit-Prüfung aus']);
        }
        if (!$changed && !$want) {
            return 'Monit: nichts zu tun';
        }

        $backend = new Backend();
        $tpl = trim($backend->configdpRun('template reload', ['OPNsense/Monit']));
        if ($tpl !== 'OK') {
            return 'Monit: Vorlage fehlgeschlagen (' . $tpl . ')';
        }
        $check = trim($backend->configdRun('monit check'));
        if (strpos($check, 'Control file syntax OK') === false) {
            return 'Monit: Konfiguration fehlerhaft (' . $check . ')';
        }
        if ((string)$mdl->general->enabled != '1') {
            return 'Monit: aus';
        }
        $running = strpos($backend->configdRun('monit status'), 'is running') !== false;
        $backend->configdRun($running ? 'monit reload' : 'monit start');
        return $want ? ('Monit: rhiza alle ' . $rhiza->monit_interval . ' s geprüft') : 'Monit: rhiza nicht überwacht';
    }

    /** Anfrage an Rhizas API über den Unix-Socket -> [Status, JSON] */
    public static function rhiza($method, $path, $body = null)
    {
        if (!file_exists(self::SOCKET)) {
            return [503, ['error' => ['hint' => 'Rhiza läuft nicht']]];
        }
        $ch = curl_init('http://localhost' . $path);
        $opts = [
            CURLOPT_UNIX_SOCKET_PATH => self::SOCKET,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 60,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Expect:'],
        ];
        if ($body !== null) {
            $opts[CURLOPT_POSTFIELDS] = json_encode($body);
        }
        curl_setopt_array($ch, $opts);
        $raw = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($raw === false) {
            return [502, ['error' => ['hint' => 'Rhiza antwortet nicht: ' . $err]]];
        }
        return [$status, json_decode($raw, true)];
    }
}
