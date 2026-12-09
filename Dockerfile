FROM python:3.15-slim

LABEL org.opencontainers.image.title="PangoGate" \
      org.opencontainers.image.description="Let your Plex users whitelist their IP on a Pangolin resource" \
      org.opencontainers.image.source="https://github.com/2nistechworld/pangogate" \
      org.opencontainers.image.licenses="MIT"

# Release number shown in the page footer (set by CI from the git tag)
ARG APP_VERSION=dev
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data TZ=UTC APP_VERSION=$APP_VERSION
WORKDIR /srv

# Debian security fixes, even when the base image has not been rebuilt with them yet
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends tzdata \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# pip and setuptools are only needed to install: remove them (and the libraries they bundle)
RUN pip install --no-cache-dir -r requirements.txt \
 && pip uninstall -y pip setuptools wheel \
 && rm -rf /usr/local/lib/python3*/ensurepip \
 && useradd --system --uid 10001 --home /srv app \
 && mkdir -p /data && chown app /data

COPY app ./app
USER app
EXPOSE 8080
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')"

# One worker on purpose: rule changes are serialized with an in-process lock
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-server-header"]
