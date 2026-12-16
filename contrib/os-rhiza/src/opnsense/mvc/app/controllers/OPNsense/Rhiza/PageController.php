<?php

namespace OPNsense\Rhiza;

/**
 * Rhiza-Seiten im OPNsense-Menü: /ui/rhiza/page/<name> zeigt Rhizas Oberfläche (embed.html) im iframe.
 * Nur Namen aus PAGES – sonst Übersicht.
 */
class PageController extends \OPNsense\Base\IndexController
{
    const PAGES = [
        'uebersicht' => 'Übersicht', 'abfragen' => 'Query-Log', 'auffaellig' => 'Auffällig', 'empfang' => 'Empfang',
        'umschreibungen' => 'Umschreibungen', 'zeitfilter' => 'Zeitfilter', 'filter' => 'Filter',
        'dienste' => 'Gesperrte Dienste', 'aufloesung' => 'Auflösung', 'weltkarte' => 'Weltkarte',
        'clients' => 'Clients & Gruppen', 'cache' => 'Cache', 'domain' => 'Domain',
        'einstellungen' => 'Einstellungen', 'update' => 'Update',
    ];

    private function render($page)
    {
        if (!isset(self::PAGES[$page])) {
            $page = 'uebersicht';
        }
        $this->view->rhizaPage = $page;
        // embed.html liegt unter /ui/js/ (Browser hält 50 h) – Änderungszeit als Kennung, neu nach jedem Einspielen
        $this->view->rhizaVer = (string)@filemtime('/usr/local/opnsense/www/js/rhiza/embed.html');
        $this->view->title = 'Rhiza: ' . self::PAGES[$page];
        $this->view->pick('OPNsense/Rhiza/page');
    }

    public function indexAction()
    {
        $this->render('uebersicht');
    }

    public function __call($name, $arguments)
    {
        if (substr($name, -6) == 'Action') {
            $this->render(substr($name, 0, -6));
        }
    }
}
