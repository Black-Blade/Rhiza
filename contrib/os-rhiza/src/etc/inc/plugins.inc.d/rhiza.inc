<?php

/* Plugin os-rhiza – Dienst in der OPNsense-Dienstliste (Start/Stop/Neustart, Status) */

function rhiza_enabled()
{
    $model = new \OPNsense\Rhiza\General();
    return (string)$model->enabled == '1';
}

/* Ports von einfachem DNS – OPNsense trägt 127.0.0.1 nur in /etc/resolv.conf ein, wenn ein Dienst Port 53 meldet
   (system_resolvconf_generate); außerdem erkennt es so Port-Konflikte mit Unbound/Dnsmasq. Rhiza legt die Ports, auf denen
   es wirklich lauscht (auch aus der Oberfläche, Schritt 1 „Empfang“), in /var/run/rhiza.dns_ports ab; fehlt die Datei:
   "listen = [...]" aus rhiza.toml. */
function rhiza_dns_ports()
{
    $ports = [];
    $file = @file_get_contents('/var/run/rhiza.dns_ports');
    if ($file !== false) {
        foreach (preg_split('/\s+/', trim($file)) as $port) {
            if (ctype_digit($port)) {
                $ports[$port] = 1;
            }
        }
        if (!empty($ports)) {
            return array_map('strval', array_keys($ports));
        }
    }
    $toml = @file_get_contents('/usr/local/etc/rhiza.toml');
    if ($toml !== false && preg_match('/^\s*listen\s*=\s*\[(.*?)\]\s*(#.*)?$/ms', $toml, $m)) {
        preg_match_all('/:(\d+)["\']/', $m[1], $pm);
        foreach ($pm[1] as $port) {
            $ports[$port] = 1;
        }
    }
    return array_map('strval', array_keys($ports));
}

function rhiza_services()
{
    $services = [];

    if (!rhiza_enabled()) {
        return $services;
    }

    $services[] = [
        'dns_ports' => rhiza_dns_ports(),
        'description' => gettext('Rhiza DNS'),
        'configd' => [
            'restart' => ['rhiza restart'],
            'start' => ['rhiza start'],
            'stop' => ['rhiza stop'],
        ],
        'pidfile' => '/var/run/rhiza.pid',
        'name' => 'rhiza',
    ];

    return $services;
}
