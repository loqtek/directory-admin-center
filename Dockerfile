# ---------- frontend build ----------
FROM node:20-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---------- runtime ----------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data STATIC_DIR=/app/static
RUN apt-get update && apt-get install -y --no-install-recommends openssl tini \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/app ./app
COPY backend/entrypoint.sh /entrypoint.sh
COPY --from=ui /ui/dist ./static
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh \
    && useradd -r -u 10001 -d /app dac && mkdir -p /data && chown dac /data
# entrypoint.sh starts as root only to hand /etc/resolv.conf to dac, then drops to dac for good
VOLUME /data
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import ssl,urllib.request;urllib.request.urlopen('https://127.0.0.1:8443/api/health',context=ssl._create_unverified_context())" || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "/entrypoint.sh"]
