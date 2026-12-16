<script>
    $(document).ready(function() {
        mapDataToFormUI({'frm_general_settings': "/api/rhiza/general/get"}).done(function() {
            $('.selectpicker').selectpicker('refresh');
        });
        updateServiceControlUI('rhiza');

        $("#saveAct").click(function() {
            saveFormToEndpoint("/api/rhiza/general/set", 'frm_general_settings', function() {
                $("#saveAct_progress").addClass("fa fa-spinner fa-pulse");
                ajaxCall("/api/rhiza/service/reconfigure", {}, function() {
                    $("#saveAct_progress").removeClass("fa fa-spinner fa-pulse");
                    updateServiceControlUI('rhiza');
                });
            });
        });
    });
</script>

<div class="content-box" style="padding-bottom: 1.5em;">
    {{ partial("layout_partials/base_form", ['fields':generalForm,'id':'frm_general_settings']) }}
    <div class="col-md-12">
        <hr />
        <button class="btn btn-primary" id="saveAct" type="button"><b>{{ lang._('Save') }}</b> <i id="saveAct_progress"></i></button>
    </div>
</div>

<div class="content-box" style="padding: 1em 1.5em 1.5em; margin-top: 1em;">
    <h3>Einstellungen und Sicherung</h3>
    <p>Rhizas Einstellungen (Listen, Gruppen, Umschreibungen, Zeiten, Dienste, Upstreams, Zugänge) stehen als
       XML-Felder in der OPNsense-Konfiguration (<code>OPNsense/rhiza/settings</code> in /conf/config.xml) und kommen so
       mit jeder OPNsense-Sicherung mit. Jede Änderung erscheint unter System → Konfiguration → Verlauf als
       „Rhiza: Einstellungen geändert“.</p>
    <p>Zurückholen: einen früheren Stand im Verlauf oder eine Sicherung wiederherstellen – Rhiza übernimmt ihn nach
       spätestens 2 Sekunden, ohne Neustart.</p>
</div>
