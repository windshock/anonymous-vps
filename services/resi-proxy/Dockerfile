# resi-proxy-lookup: in-memory residential-proxy lookup + single-puller/bloom builder.
# numpy is the one non-stdlib dep (sorted uint32 arrays + searchsorted for /lookup).
FROM python:3.12-slim

RUN pip install --no-cache-dir numpy
# rclone: only the refresh CronJob uses it (optional Drive publish). Static binary.
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl unzip ca-certificates \
 && curl -fsSL https://downloads.rclone.org/rclone-current-linux-amd64.zip -o /tmp/rclone.zip \
 && unzip -j /tmp/rclone.zip '*/rclone' -d /usr/local/bin \
 && chmod +x /usr/local/bin/rclone \
 && rm -rf /tmp/rclone.zip /var/lib/apt/lists/*

WORKDIR /srv
COPY app/ /srv/app/

ENV FEED_PATH=/data/feed/residential_proxies.csv.gz \
    PROVIDER_MAP_PATH=/data/feed/provider_map.csv \
    BLOOM_OUT=/work/intel/resi-proxy/alwayson.bloom \
    PORT=8080

EXPOSE 8080
# Default: the lookup server. The refresh CronJob overrides command to run app/refresh.py.
CMD ["python", "/srv/app/server.py"]
