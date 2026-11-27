FROM node:22-bookworm-slim AS frontend
WORKDIR /ui
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/backend NETSENTRY_DATA=/data
WORKDIR /app
COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt && useradd --create-home --uid 10001 netsentry && mkdir -p /data && chown netsentry:netsentry /data
COPY backend /app/backend
COPY alembic.ini /app/
COPY --from=frontend /ui/dist /app/frontend/dist
USER netsentry
EXPOSE 8765
CMD ["uvicorn","netsentry.main:app","--host","0.0.0.0","--port","8765","--no-access-log"]

