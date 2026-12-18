# --- Stage 1: build the React dashboard ------------------------------------------------
FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- Stage 2: API, CLI, jadx -----------------------------------------------------------
FROM python:3.11-slim

ARG JADX_VERSION=1.5.7

RUN apt-get update \
 && apt-get install -y --no-install-recommends default-jre-headless curl unzip \
 && curl -fsSL -o /tmp/jadx.zip "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
 && mkdir -p /opt/jadx && unzip -q /tmp/jadx.zip -d /opt/jadx && rm /tmp/jadx.zip \
 && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
 && apt-get purge -y curl unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY apkscope ./apkscope
RUN pip install --no-cache-dir .
COPY --from=web /web/dist /app/frontend/dist

RUN useradd --create-home --uid 1000 apkscope && mkdir -p /data && chown apkscope /data
USER apkscope

ENV APKSCOPE_DATA_DIR=/data \
    APKSCOPE_FRONTEND_DIR=/app/frontend/dist \
    PYTHONUNBUFFERED=1
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')"

ENTRYPOINT ["apkscope"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
