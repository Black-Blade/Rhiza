<?php

namespace OPNsense\Rhiza\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\Rhiza\General';
    protected static $internalServiceEnabled = 'enabled';
    protected static $internalServiceTemplate = 'OPNsense/Rhiza';
    protected static $internalServiceName = 'rhiza';

    /** Speichern unter „Dienst & Sicherung“: Dienst wie üblich, danach die Monit-Prüfung abgleichen */
    public function reconfigureAction()
    {
        $result = parent::reconfigureAction();
        if ($this->request->isPost()) {
            $result['monit'] = trim((new Backend())->configdRun('rhiza monit'));   // eigener Prozess (s. monit_sync.php)
        }
        return $result;
    }
}
