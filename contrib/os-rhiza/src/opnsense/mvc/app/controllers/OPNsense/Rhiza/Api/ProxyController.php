<?php

namespace OPNsense\Rhiza\Api;

use OPNsense\Base\ApiControllerBase;

/**
 * Reicht Anfragen der Rhiza-Seiten (embed.html im iframe) an Rhizas API auf dem Unix-Socket weiter.
 * /api/rhiza/proxy/call?p=/api/...  – OPNsense prüft vorher Sitzung, Rechte (ACL) und bei POST den CSRF-Token.
 * Änderungen kommen immer als POST, die echte Methode steht in X-Rhiza-Method (sonst ginge PATCH ohne CSRF-Prüfung).
 * Der Socket gehört root (0600) – Rhiza behandelt Anfragen darüber als angemeldet.
 */
class ProxyController extends ApiControllerBase
{
    const SOCKET = '/var/db/rhiza/api.sock';
    const METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

    private function fail($status, $key, $hint)
    {
        $this->response->setStatusCode($status);
        return ['error' => ['key' => $key, 'message' => $key, 'hint' => $hint]];
    }

    public function callAction()
    {
        $path = (string)($_GET['p'] ?? '');
        if (!preg_match('#^/api/[A-Za-z0-9_/.\-]*(\?[^\s\#]*)?$#', $path) || strpos($path, '..') !== false) {
            return $this->fail(400, 'bad_request', 'ungültiger Pfad');
        }
        $method = 'GET';
        if (!$this->request->isGet()) {
            if (!$this->request->isPost()) {
                return $this->fail(405, 'method_not_allowed', 'nur GET und POST');
            }
            $method = strtoupper($this->request->getHeader('X-Rhiza-Method') ?: 'POST');
            if (!in_array($method, self::METHODS, true)) {
                return $this->fail(400, 'bad_request', 'unbekannte Methode');
            }
        }
        if (!file_exists(self::SOCKET)) {
            return $this->fail(503, 'unavailable', 'Rhiza läuft nicht (kein ' . self::SOCKET . ')');
        }
        $ch = curl_init('http://localhost' . $path);
        $disposition = '';                          // Dateien (Apple-Profil): Dateiname/„attachment“ durchreichen
        $opts = [
            CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$disposition) {
                if (stripos($line, 'Content-Disposition:') === 0) {
                    $disposition = trim(substr($line, strlen('Content-Disposition:')));
                }
                return strlen($line);
            },
            CURLOPT_UNIX_SOCKET_PATH => self::SOCKET,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 120,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Expect:'],
        ];
        $client = (string)$this->request->getClientAddress();   // Browser-IP: Vorgabe für „dieses Gerät“, nie Anmeldung
        if (filter_var($client, FILTER_VALIDATE_IP)) {
            $opts[CURLOPT_HTTPHEADER][] = 'X-Rhiza-Client: ' . $client;
        }
        if ($method !== 'GET') {
            $opts[CURLOPT_POSTFIELDS] = $this->request->getRawBody();
        }
        curl_setopt_array($ch, $opts);
        $body = curl_exec($ch);
        if ($body === false) {
            $err = curl_error($ch);
            curl_close($ch);
            return $this->fail(502, 'bad_gateway', 'Rhiza antwortet nicht: ' . $err);
        }
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $ctype = (string)curl_getinfo($ch, CURLINFO_CONTENT_TYPE);
        curl_close($ch);
        $this->response->setStatusCode($status ?: 502);
        $this->response->setHeader('Content-Type', $ctype !== '' ? $ctype : 'application/json; charset=utf-8');
        $this->response->setHeader('Cache-Control', 'no-store');
        if ($disposition !== '' && preg_match('/^attachment; filename="[A-Za-z0-9._-]+"$/', $disposition)) {
            $this->response->setHeader('Content-Disposition', $disposition);
        }
        return $body;
    }
}
