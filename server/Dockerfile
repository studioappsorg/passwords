# Build from the repository root:  docker build -f server/Dockerfile .
#
# One image, two programs: the Passwords app (its screen, signing in with StudioHub, StudioHub's
# calls) and Vaultwarden, which it runs beside it, one per StudioHub account, on 127.0.0.1 only.

# 1. Vaultwarden, unmodified (AGPL-3.0): its own release image, whose program is built for musl
#    and needs nothing else, and Bitwarden's web vault as Vaultwarden ships it.
FROM docker.io/vaultwarden/server:1.37.5-alpine@sha256:bbe684a02d6b0db54256ff88eac9754f4519284a7b26314afc241fd7d0918191 AS vaultwarden

# 2. The app
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PASSWORDS_DATA_DIR=/data \
    PASSWORDS_VAULTWARDEN_BIN=/usr/local/bin/vaultwarden \
    PASSWORDS_VAULTWARDEN_WEB=/usr/share/vaultwarden/web-vault

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app passwords
WORKDIR /app

COPY server/pyproject.toml server/README.md ./server/
COPY server/studioapps/passwords ./server/studioapps/passwords
RUN pip install --no-cache-dir ./server && mkdir -p /data && chown passwords /data
COPY --from=vaultwarden /vaultwarden /usr/local/bin/vaultwarden
COPY --from=vaultwarden /web-vault /usr/share/vaultwarden/web-vault
RUN mkdir -p /usr/share/doc/vaultwarden && printf 'Vaultwarden 1.37.5, unmodified (AGPL-3.0).\nSource: https://github.com/dani-garcia/vaultwarden/tree/1.37.5\nWeb vault: https://github.com/dani-garcia/bw_web_builds (GPL-3.0)\n' > /usr/share/doc/vaultwarden/SOURCE

USER passwords
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health')"

CMD ["passwords", "serve", "--host", "0.0.0.0", "--port", "8080"]
