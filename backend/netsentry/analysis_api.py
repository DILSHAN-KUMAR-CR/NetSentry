import asyncio
import hashlib
import os
import time
import uuid
from collections import Counter
from pathlib import PureWindowsPath
import psutil
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import distinct, func, select
from sqlalchemy.exc import IntegrityError
from .config import DATA, MAX_BYTES
from .db import audit
from .models import Alert, Capture, Device, Flow, Incident, PacketSample
from .packets import HEADER_LIMIT, CaptureError, header
from .workspaces import require, scoped_db, wid, capture_ids
from .security import current

router = APIRouter(prefix="/api", dependencies=[Depends(current)])
upload_slots = asyncio.Semaphore(2)


def record(obj, *fields):
    return {k: getattr(obj, k) for k in fields}


def capture_view(c):
    return record(c, "id", "name", "digest", "size", "created", "status", "stats", "error")


def alert_view(a):
    return record(
        a,
        "id",
        "capture_id",
        "rule",
        "timestamp",
        "severity",
        "confidence",
        "subject",
        "summary",
        "evidence",
        "recommendation",
        "status",
        "incident_id",
    )


def worker_status():
    beat = DATA / "worker.heartbeat"
    return "online" if beat.exists() and time.time() - beat.stat().st_mtime < 300 else "unavailable"


@router.post("/captures", status_code=202, dependencies=[Depends(require("captures.import"))])
async def upload(
    request: Request,
    response: Response,
    name: str = Query(min_length=1, max_length=160),
    user=Depends(current),
    db=Depends(scoped_db),
):
    if request.headers.get("content-type", "").split(";")[0] != "application/octet-stream":
        raise HTTPException(415, "Send a classic PCAP as application/octet-stream.")
    if upload_slots.locked():
        raise HTTPException(429, "Both upload slots are in use. Retry shortly.")
    async with upload_slots:
        count = db.scalar(
            select(func.count(Capture.id)).where(
                Capture.workspace_id == wid(db), Capture.status.in_(["queued", "processing"])
            )
        )
        if count >= 16:
            raise HTTPException(429, "The analysis queue is full.")
        key = uuid.uuid4().hex + ".spool"
        path = DATA / key
        retained = False
        try:
            h = hashlib.sha256()
            size = 0
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise HTTPException(413, "Capture exceeds 16 MiB.")
                    output.write(chunk)
                    h.update(chunk)
            with path.open("rb") as stream:
                try:
                    header(stream.read(24))
                except CaptureError as exc:
                    raise HTTPException(422, str(exc)) from exc
            digest = h.hexdigest()
            existing = db.scalar(
                select(Capture).where(Capture.workspace_id == wid(db), Capture.digest == digest)
            )
            if existing and existing.status != "failed":
                response.status_code = 200
                return capture_view(existing)
            if existing:
                existing.file_key = key
                existing.status = "queued"
                existing.error = None
                job = existing
            else:
                safe_name = (
                    "".join(c for c in PureWindowsPath(name).name if c.isprintable())[:160] or "capture.pcap"
                )
                job = Capture(
                    workspace_id=wid(db),
                    name=safe_name,
                    digest=digest,
                    size=size,
                    uploader=user.id,
                    status="queued",
                    file_key=key,
                )
                db.add(job)
            try:
                db.flush()
                audit(db, user.id, "capture.queue", f"Capture {job.id}")
                db.commit()
            except IntegrityError:
                db.rollback()
                existing = db.scalar(
                    select(Capture).where(Capture.workspace_id == wid(db), Capture.digest == digest)
                )
                if existing is None:
                    raise
                response.status_code = 200
                return capture_view(existing)
            retained = True
            return capture_view(job)
        finally:
            if not retained:
                path.unlink(missing_ok=True)


@router.get("/captures")
def captures(offset: int = Query(0, ge=0), db=Depends(scoped_db)):
    return [
        capture_view(c)
        for c in db.scalars(
            select(Capture)
            .where(Capture.workspace_id == wid(db))
            .order_by(Capture.id.desc())
            .offset(offset)
            .limit(50)
        )
    ]


@router.get("/devices")
def devices(offset: int = Query(0, ge=0), q: str = Query("", max_length=100), db=Depends(scoped_db)):
    stmt = (
        select(
            Device.ip,
            func.min(Device.first_seen).label("first_seen"),
            func.max(Device.last_seen).label("last_seen"),
            func.sum(Device.packets).label("packets"),
            func.count(Device.id).label("captures"),
            func.max(Device.mac).label("observed_mac"),
        )
        .where(Device.capture_id.in_(capture_ids(db)), Device.ip.contains(q, autoescape=True))
        .group_by(Device.ip)
        .order_by(func.sum(Device.packets).desc(), Device.ip)
        .offset(offset)
        .limit(50)
    )
    return [dict(r) for r in db.execute(stmt).mappings()]


@router.get("/flows")
def flows(offset: int = Query(0, ge=0), db=Depends(scoped_db)):
    rows = db.scalars(
        select(Flow)
        .where(Flow.capture_id.in_(capture_ids(db)))
        .order_by(Flow.last_seen.desc(), Flow.id)
        .offset(offset)
        .limit(50)
    )
    return [
        record(
            f,
            "id",
            "capture_id",
            "src",
            "dst",
            "sport",
            "dport",
            "protocol",
            "packets",
            "byte_count",
            "syns",
            "resets",
            "first_seen",
            "last_seen",
        )
        for f in rows
    ]


@router.get("/host")
def host(db=Depends(scoped_db)):
    if wid(db) != 1:
        raise HTTPException(404, "No host telemetry configured for this workspace.")
    counters = psutil.net_io_counters()
    if counters is None:
        raise HTTPException(503, "Host interface counters unavailable.")
    return {
        "sampled_at": time.time(),
        "bytes_sent": counters.bytes_sent,
        "bytes_received": counters.bytes_recv,
        "packets_sent": counters.packets_sent,
        "packets_received": counters.packets_recv,
    }


@router.get("/overview")
def overview(db=Depends(scoped_db)):
    completed = list(
        db.scalars(
            select(Capture)
            .where(Capture.workspace_id == wid(db), Capture.status == "complete")
            .order_by(Capture.id.desc())
            .limit(30)
        )
    )
    ids = [c.id for c in completed]
    protocols = Counter()
    trend = Counter()
    total = 0
    for c in completed:
        protocols.update(c.stats["protocols"])
        trend.update(dict(c.stats["trend"]))
        total += c.stats["parsed"]
    severity = dict(
        db.execute(
            select(Alert.severity, func.count()).where(Alert.capture_id.in_(ids)).group_by(Alert.severity)
        ).all()
    )
    signals = list(
        db.scalars(
            select(Alert)
            .where(Alert.capture_id.in_(ids))
            .order_by(Alert.timestamp.desc(), Alert.id.desc())
            .limit(6)
        )
    )
    detection_trend = Counter(
        {
            t: n
            for t, n in db.execute(
                select(Alert.timestamp, func.count())
                .where(Alert.capture_id.in_(ids))
                .group_by(Alert.timestamp)
            )
        }
    )
    return {
        "captures": len(ids),
        "packets": total,
        "devices": db.scalar(select(func.count(distinct(Device.ip))).where(Device.capture_id.in_(ids))),
        "open_alerts": db.scalar(
            select(func.count(Alert.id)).where(Alert.capture_id.in_(ids), Alert.status != "resolved")
        ),
        "incidents": db.scalar(select(func.count(Incident.id)).where(Incident.workspace_id == wid(db))),
        "protocols": protocols,
        "severity": severity,
        "traffic": compact(trend),
        "detections": compact(detection_trend),
        "recent": [alert_view(a) for a in signals],
        "worker": worker_status(),
        "queued": db.scalar(
            select(func.count(Capture.id)).where(
                Capture.workspace_id == wid(db), Capture.status.in_(["processing", "queued"])
            )
        ),
    }


def compact(counts, limit=60):
    if not counts:
        return []
    lo, hi = min(counts), max(counts)
    width = max(60, ((hi - lo) // (60 * limit) + 1) * 60)
    bins = Counter()
    for t, n in counts.items():
        bins[(t - lo) // width] += n
    return [[lo + i * width, bins[i]] for i in range(int((hi - lo) // width) + 1)]


@router.get("/captures/{cid}/packets")
def inspect_packets(cid: int, db=Depends(scoped_db)):
    capture = db.scalar(select(Capture).where(Capture.id == cid, Capture.workspace_id == wid(db)))
    if capture is None:
        raise HTTPException(404, "Capture not found.")
    sample = db.get(PacketSample, cid)
    return {
        "name": capture.name,
        "status": capture.status,
        "total": capture.stats.get("parsed", 0),
        "limit": HEADER_LIMIT,
        "available": sample is not None,
        "packets": sample.headers if sample else [],
    }


@router.get("/captures/{cid}")
def capture_detail(cid: int, db=Depends(scoped_db)):
    capture = db.scalar(select(Capture).where(Capture.id == cid, Capture.workspace_id == wid(db)))
    if capture is None:
        raise HTTPException(404, "Capture not found.")
    return capture_view(capture)
