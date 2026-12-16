# Rhiza DNS als Container.  Bauen + starten: sh install.sh docker   (oder: docker compose up -d --build)
# Daten und Konfiguration im Volume /data (rhiza.toml wird beim ersten Start angelegt, Start-Passwort steht im Log).
FROM python:3.13-slim-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends libcap2-bin tzdata \
 && rm -rf /var/lib/apt/lists/*

COPY contrib/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt \
 && setcap cap_net_bind_service=+ep "$(readlink -f /usr/local/bin/python3)" \
 && apt-get purge -y libcap2-bin && apt-get autoremove -y \
 && useradd --system --uid 10053 --home-dir /data --shell /usr/sbin/nologin rhiza \
 && mkdir -p /data && chown rhiza:rhiza /data && chmod 700 /data

COPY rhiza /opt/rhiza/rhiza
COPY contrib/docker/rhiza.toml /opt/rhiza/rhiza.toml.template
COPY contrib/docker/entrypoint.sh /opt/rhiza/entrypoint.sh

ENV PYTHONPATH=/opt/rhiza PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TZ=Europe/Berlin
WORKDIR /data
USER rhiza
VOLUME ["/data"]
# DNS, Oberfläche, DoT/DoQ, DoH
EXPOSE 53/udp 53/tcp 8053/tcp 853/tcp 853/udp 8443/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD ["python", "-m", "rhiza", "-c", "/data/rhiza.toml", "health"]
ENTRYPOINT ["/bin/sh", "/opt/rhiza/entrypoint.sh"]
CMD ["serve"]
