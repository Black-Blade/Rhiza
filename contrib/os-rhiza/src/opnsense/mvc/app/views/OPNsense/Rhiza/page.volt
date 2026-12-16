{#
 # Rhiza-Seite: Rhizas eigene Oberfläche (embed.html) im iframe – gleicher Ursprung, eigenes CSS ohne Konflikt
 # mit Bootstrap. Die Seite holt den CSRF-Token von hier (window.rhizaCsrf) und spricht über /api/rhiza/proxy.
 #}
<script>
    window.rhizaCsrf = "{{ csrf_token }}";
    $(function() {
        var frame = document.getElementById('rhiza_frame');
        function fit() {
            var top = frame.getBoundingClientRect().top + window.scrollY;
            frame.style.height = Math.max(480, window.innerHeight - top - 16) + 'px';
        }
        fit();
        $(window).on('resize', fit);
    });
</script>
<style>
    #rhiza_frame { width: 100%; border: 0; display: block; border-radius: 4px; background: #0E1014; }
</style>
<iframe id="rhiza_frame" title="Rhiza" src="/ui/js/rhiza/embed.html?v={{ rhizaVer }}#/{{ rhizaPage }}"></iframe>
