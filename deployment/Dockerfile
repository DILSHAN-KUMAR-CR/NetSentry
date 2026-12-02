FROM node:22-alpine AS frontend
RUN --mount=type=bind,source=frontend,target=/source \
    --mount=type=secret,id=proxy_ca \
    set -eu; \
    if [ -f /run/secrets/proxy_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/proxy_ca; fi; \
    mkdir /ui && cp -R /source/. /ui/ && cd /ui; \
    npm ci --no-audit --no-fund && npm run build; \
    mv dist /compiled-ui && cd / && rm -rf /ui /root/.npm

FROM python:3.12-slim-bookworm
ARG INSTALL_CLOUD_SDKS=false
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/backend NETSENTRY_DATA=/data
RUN --mount=type=bind,target=/source \
    --mount=type=bind,from=frontend,source=/compiled-ui,target=/compiled-ui \
    --mount=type=secret,id=proxy_ca \
    set -eu; \
    if [ -f /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca; fi; \
    pip install --no-cache-dir -r /source/backend/requirements.txt; \
    if [ "$INSTALL_CLOUD_SDKS" = "true" ]; then pip install --no-cache-dir -r /source/backend/requirements-cloud.in; fi; \
    useradd --create-home --uid 10001 netsentry; \
    mkdir -p /data /app/frontend/dist; \
    cp -R /source/backend /app/ && cp /source/alembic.ini /app/; \
    cp -R /compiled-ui/. /app/frontend/dist/; \
    chmod -R a+rX /app && chown netsentry:netsentry /data
WORKDIR /app
USER netsentry
EXPOSE 8765
CMD ["uvicorn","netsentry.main:app","--host","0.0.0.0","--port","8765","--no-access-log"]

