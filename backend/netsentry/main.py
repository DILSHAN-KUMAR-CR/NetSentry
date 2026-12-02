import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from . import (
    accounts,
    analysis_api,
    cases,
    enrichment,
    reports,
    workspaces,
    inventory,
    architecture,
    live,
    telemetry,
    signals,
    knowledge,
    cloud,
)
from .config import MAX_BYTES
from .db import Session
from .worker import seed
from .logging_setup import configure


@asynccontextmanager
async def lifespan(app):
    configure()
    with Session() as db:
        seed(db)
    yield


app = FastAPI(
    title="NetSentry",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan
)
log = logging.getLogger("netsentry.api")


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse(
        {"detail": "Input validation failed.", "fields": [list(e["loc"]) for e in exc.errors()]},
        status_code=422,
    )


@app.middleware("http")
async def protections(request: Request, call_next):
    start = time.monotonic()
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        if (
            request.headers.get("x-netsentry-request") != "1"
            or request.headers.get("sec-fetch-site") == "cross-site"
        ):
            return JSONResponse({"detail": "Same-origin client header required."}, status_code=403)
        raw = request.headers.get("content-length", "")
        cap = (
            MAX_BYTES
            if request.url.path == "/api/captures"
            else 524288
            if request.url.path.startswith("/api/knowledge/documents")
            else 65536
            if request.url.path.startswith(
                ("/api/sensor/telemetry", "/api/telemetry/import/", "/api/indicators/import")
            )
            else 16384
        )
        if raw and (not raw.isdecimal() or len(raw) > 12 or int(raw) > cap):
            return JSONResponse({"detail": "Request exceeds its size limit."}, status_code=413)
        if request.url.path != "/api/captures" and not raw:
            return JSONResponse({"detail": "Content-Length required."}, status_code=411)
    response = await call_next(request)
    response.headers.update(
        {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store" if request.url.path.startswith("/api/") else "no-cache",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'",
        }
    )
    route = request.scope.get("route")
    log.info(
        "http_request",
        extra={
            "status_code": response.status_code,
            "route": getattr(route, "path", "asset"),
            "elapsed_ms": round((time.monotonic() - start) * 1000),
        },
    )
    return response


for module in (
    accounts,
    analysis_api,
    cases,
    enrichment,
    reports,
    workspaces,
    inventory,
    architecture,
    live,
    telemetry,
    signals,
    knowledge,
    cloud,
):
    app.include_router(module.router)


@app.get("/api/health")
def health():
    with Session() as db:
        db.execute(text("select 1"))
    return {"api": "online", "database": "online", "worker": analysis_api.worker_status()}


dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if (dist / "assets").is_dir() and (dist / "index.html").is_file():
    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/")
    def index():
        return FileResponse(dist / "index.html")
