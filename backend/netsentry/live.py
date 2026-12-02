"""Workspace capture control. The agent holds a short lease and only sends header aggregates."""

import asyncio
import ipaddress
import time
from collections import Counter
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress
from sqlalchemy import select, update, func
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from .accounts import reserve_attempt
from .analysis_api import record
from .db import Session, audit, database
from .inventory import authenticated_sensor, sensor_for, sensor_view
from .models import (
    Asset,
    Incident,
    LiveSession,
    Membership,
    Sensor,
    SensorAgent,
    SessionToken,
    Telemetry,
    TelemetrySignal,
)
from .permissions import PERMISSIONS
from .security import digest
from .signals import signal_view
from .telemetry import Observation, ingest
from .workspaces import require, scoped_db, wid

router = APIRouter(prefix="/api")
LEASE = 20
WINDOW = 400


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Interface(Strict):
    id: str = Field(min_length=1, max_length=192)
    name: str = Field(min_length=1, max_length=160)
    addresses: list[IPvAnyAddress] = Field(max_length=20)
    mac: str = Field(max_length=32)
    up: bool


class AgentStatus(Strict):
    hostname: str = Field(min_length=1, max_length=128)
    os: str = Field(max_length=96)
    version: str = Field(max_length=32)
    uptime: int = Field(ge=0, le=2**40)
    rss_bytes: int = Field(ge=0, le=2**50)
    interfaces: list[Interface] = Field(max_length=24)
    processing_errors: int = Field(default=0, ge=0, le=2**63 - 1)
    capture_available: bool
    error: Literal["", "interface unavailable", "capture failed"] = ""


class Start(Strict):
    sensor_id: int
    interface: str = Field(min_length=1, max_length=192)
    duration: int = Field(default=300, ge=0, le=86400)
    protocol: Literal["all", "tcp", "udp", "icmp"] = "all"
    sample: int = Field(default=1, ge=1, le=100)
    buffer: int = Field(default=32, ge=1, le=40)
    max_rows: int = Field(default=5000, ge=40, le=20000)


def finish(row, state, error=None):
    row.slot = None
    row.state = state
    row.ended = time.time()
    row.error = error


def expire(row):
    if row and row.slot is not None:
        now = time.time()
        if now - (row.confirmed or row.created) > LEASE:
            finish(row, "interrupted", "Sensor lease expired.")
        elif row.config["duration"] and now >= row.created + row.config["duration"]:
            finish(row, "completed")
    return row


def session_for(db, key):
    row = db.scalar(select(LiveSession).where(LiveSession.workspace_id == wid(db), LiveSession.id == key))
    if row is None:
        raise HTTPException(404, "Session not found.")
    return row


def view(row):
    data = record(
        row,
        "id",
        "sensor_id",
        "interface",
        "config",
        "created",
        "started",
        "ended",
        "confirmed",
        "sequence",
        "state",
        "packets",
        "byte_count",
        "dropped",
        "observations",
        "error",
    )
    if row.slot and time.time() - (row.confirmed or row.created) > LEASE:
        data.update(state="interrupted", error="Sensor lease expired.")
    return data


def lock_sensor(db, key):
    s = sensor_for(db, key)
    db.execute(update(Sensor).where(Sensor.id == key).values(live=Sensor.live))
    db.refresh(s)
    return s


def active(db, sid):
    return expire(db.scalar(select(LiveSession).where(LiveSession.slot == sid)))


@router.get("/live/sensors")
def catalog(db=Depends(scoped_db)):
    rows = db.execute(
        select(Sensor, SensorAgent)
        .join(Asset, Asset.id == Sensor.asset_id)
        .outerjoin(SensorAgent, SensorAgent.sensor_id == Sensor.id)
        .where(Asset.workspace_id == wid(db))
        .order_by(Sensor.id)
        .limit(200)
    )
    return [
        {
            **sensor_view(s),
            "inventory": a.inventory if a else {},
            "enabled": a.enabled if a else True,
            "heartbeat": a.heartbeat if a else None,
        }
        for s, a in rows
    ]


class Enable(Strict):
    enabled: bool


@router.put("/live/sensors/{key}/enabled")
def enable(key: int, body: Enable, user=Depends(require("sensors.manage")), db=Depends(scoped_db)):
    s = lock_sensor(db, key)
    a = db.get(SensorAgent, s.id)
    if not a or s.revoked:
        raise HTTPException(409, "Sensor unavailable.")
    a.enabled = body.enabled
    if not a.enabled:
        s.live = False
        row = active(db, key)
        if row and row.slot:
            row.state = "stopping"
    audit(db, user.id, "sensor.enable" if a.enabled else "sensor.disable", str(key))
    db.commit()
    return {"enabled": a.enabled}


@router.get("/live/sessions")
def history(db=Depends(scoped_db)):
    return [
        view(r)
        for r in db.scalars(
            select(LiveSession)
            .where(LiveSession.workspace_id == wid(db))
            .order_by(LiveSession.id.desc())
            .limit(100)
        )
    ]


@router.post("/live/sessions", status_code=201)
def start(body: Start, user=Depends(require("sensors.manage")), db=Depends(scoped_db)):
    reserve_attempt(db, digest(f"live-start/{wid(db)}/{user.id}"), 30, "Capture start rate limit reached.")
    s = lock_sensor(db, body.sensor_id)
    a = db.get(SensorAgent, s.id)
    if s.revoked or not a or not a.enabled or not a.heartbeat or time.time() - a.heartbeat >= LEASE:
        raise HTTPException(409, "An online capture agent is required.")
    if not a.inventory.get("capture_available") or not any(
        i["id"] == body.interface and i["up"] for i in a.inventory.get("interfaces", [])
    ):
        raise HTTPException(422, "Choose an available interface advertised by the agent.")
    r = active(db, s.id)
    if r and r.slot:
        raise HTTPException(409, "This sensor already has an active session.")
    db.flush()
    row = LiveSession(
        workspace_id=wid(db),
        sensor_id=s.id,
        interface=body.interface,
        slot=s.id,
        state="starting",
        config=body.model_dump(exclude={"sensor_id", "interface"}),
    )
    db.add(row)
    try:
        db.flush()
        audit(db, user.id, "live.start", f"sensor {s.id} / session {row.id}")
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Capture already requested.") from exc
    return view(row)


@router.post("/live/sessions/{key}/{action}")
def control(
    key: int,
    action: Literal["pause", "resume", "stop", "export"],
    user=Depends(require("workspace.read")),
    db=Depends(scoped_db),
):
    role = db.get(Membership, (wid(db), user.id)).role
    permission = "reports.export" if action == "export" else "sensors.manage"
    if permission not in PERMISSIONS.get(role, set()):
        raise HTTPException(403, "Workspace permission required.")
    row = session_for(db, key)
    if action == "export":
        result = snapshot(db, key)
    else:
        lock_sensor(db, row.sensor_id)
        db.refresh(row)
        expire(row)
        allowed = {
            "pause": {"running"},
            "resume": {"paused"},
            "stop": {"starting", "running", "pausing", "paused", "resuming"},
        }
        if row.state not in allowed[action]:
            raise HTTPException(409, "Session state has changed.")
        row.state = {"stop": "stopping", "pause": "pausing", "resume": "resuming"}[action]
        result = view(row)
    audit(db, user.id, "live." + action, f"session {key}")
    db.commit()
    return result


@router.post("/sensor/live/poll")
def poll(body: AgentStatus, s=Depends(authenticated_sensor), db=Depends(database)):
    agent = db.get(SensorAgent, s.id)
    if not agent:
        agent = SensorAgent(sensor_id=s.id)
        db.add(agent)
    now = time.time()
    if agent.heartbeat and now - agent.heartbeat < 0.4:
        raise HTTPException(429, "Poll less frequently.")
    agent.heartbeat = now
    agent.inventory = body.model_dump(mode="json")
    s.version = body.version
    row = active(db, s.id)
    if row and row.slot:
        row.confirmed = now
    command = view(row) if row and row.slot else None
    network = db.get(Asset, s.asset_id).network
    db.commit()
    return {"session": command, "network": network, "lease_seconds": LEASE}


class FlowEvent(Strict):
    src: IPvAnyAddress
    dst: IPvAnyAddress
    sport: int | None = Field(default=None, ge=0, le=65535)
    dport: int | None = Field(default=None, ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=12, pattern=r"^[A-Z0-9]+$")
    observed: float = Field(ge=0, allow_inf_nan=False, le=253402300799)
    packets: int = Field(ge=1, le=100000000)
    byte_count: int = Field(ge=0, le=2**40)
    first: float | None = Field(default=None, ge=0, le=253402300799, allow_inf_nan=False)
    app: Literal["DNS", "DHCP", "TLS", "HTTP", ""] = ""
    src_mac: str | None = Field(default=None, pattern=r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
    dst_mac: str | None = Field(default=None, pattern=r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
    dns_label_length: int | None = Field(default=None, ge=0, le=63)


class Report(Strict):
    sequence: int = Field(gt=0, le=2**31 - 1)
    state: Literal["running", "paused", "stopped", "error"]
    error: Literal["", "capture failed", "interface unavailable", "interface busy"] = ""
    dropped: int = Field(default=0, ge=0, le=2**31 - 1)
    events: list[FlowEvent] = Field(default_factory=list, max_length=40)


@router.post("/sensor/live/{key}/report")
def report(key: int, body: Report, s=Depends(authenticated_sensor), db=Depends(database)):
    row = session_for(db, key)
    if row.sensor_id != s.id:
        raise HTTPException(404, "Session not found.")
    if body.sequence == row.sequence:
        return {"accepted": 0, "sequence": row.sequence}
    expire(row)
    if not row.slot or body.sequence != row.sequence + 1:
        raise HTTPException(409, "Expired or out-of-sequence report.")
    if row.state == "paused" and body.events:
        raise HTTPException(409, "Session is paused.")
    network = ipaddress.ip_network(db.get(Asset, s.asset_id).network)
    scope = f"live:{key}"
    events = []
    headers = {}
    for index, event in enumerate(body.events):
        if event.src not in network and event.dst not in network:
            raise HTTPException(422, "Outside authorized sensor scope.")
        evidence = event.model_dump(include={"first", "app", "src_mac", "dst_mac"}, exclude_none=True)
        event_id = f"{body.sequence}/{index}"
        headers[event_id] = evidence
        events.append(
            Observation(**event.model_dump(exclude=set(evidence)), event_id=event_id, resource=scope)
        )
    if row.observations + len(events) > row.config["max_rows"]:
        finish(row, "completed", "Session storage limit reached.")
    else:
        count = (
            ingest(db, events, "sensor", scope=scope, sensor_id=s.id, asset_id=s.asset_id, headers=headers)
            if events
            else 0
        )
        row.observations += count
        row.packets += sum(e.packets for e in events)
        row.byte_count += sum(e.byte_count for e in events)
        row.dropped += body.dropped
        if body.state == "error":
            finish(row, "error", body.error or "capture failed")
        elif body.state == "stopped":
            finish(row, "stopped")
        elif body.state == "paused" and row.state == "pausing":
            row.state = "paused"
        elif body.state == "running" and row.state in ("starting", "resuming"):
            row.state = "running"
            row.started = row.started or time.time()
    row.sequence = body.sequence
    row.confirmed = time.time()
    db.commit()
    return {"sequence": row.sequence, "state": row.state}


def snapshot(db, key):
    row = session_for(db, key)
    where = (
        Telemetry.workspace_id == wid(db),
        Telemetry.sensor_id == row.sensor_id,
        Telemetry.resource == f"live:{key}",
        Telemetry.source == "sensor",
    )
    records = db.scalars(select(Telemetry).where(*where).order_by(Telemetry.id.desc()).limit(WINDOW)).all()
    flows, devices, traffic = {}, {}, {}
    protocols, sources, destinations, ports = Counter(), Counter(), Counter(), Counter()
    apps = Counter()
    now = time.time()
    for r in records:
        header = r.evidence.get("headers", {})
        first = header.get("first", r.observed)
        if header.get("app"):
            apps[header["app"]] += r.packets
        pair = sorted(((r.src, r.sport or 0), (r.dst, r.dport or 0)))
        fk = (r.protocol, *pair)
        f = flows.setdefault(
            fk,
            dict(
                a=pair[0][0],
                b=pair[1][0],
                port_a=pair[0][1],
                port_b=pair[1][1],
                protocol=r.protocol,
                packets=0,
                bytes=0,
                last=r.observed,
            ),
        )
        f["last"] = max(f["last"], r.observed)
        f["packets"] += r.packets
        f["bytes"] += r.byte_count
        for addr in {r.src, r.dst}:
            d = devices.setdefault(
                addr, dict(address=addr, first=first, last=r.observed, bytes=0, protocols=[])
            )
            d["first"], d["last"] = min(d["first"], first), max(d["last"], r.observed)
            d["bytes"] += r.byte_count
            if r.protocol not in d["protocols"]:
                d["protocols"].append(r.protocol)
        protocols[r.protocol] += r.packets
        sources[r.src] += r.byte_count
        destinations[r.dst] += r.byte_count
        if r.dport is not None:
            ports[str(r.dport)] += r.packets
        ts = int(r.observed) // 5 * 5
        b = traffic.setdefault(ts, [ts, 0, 0])
        b[1] += r.packets
        b[2] += r.byte_count
    signals = db.scalars(
        select(TelemetrySignal)
        .join(Telemetry, Telemetry.id == TelemetrySignal.telemetry_id)
        .where(TelemetrySignal.workspace_id == wid(db), *where)
        .order_by(TelemetrySignal.id.desc())
        .limit(24)
    )
    return {
        "session": view(row),
        "as_of": now,
        "window": len(records),
        "protocols": dict(protocols),
        "apps": dict(apps),
        "sources": sources.most_common(8),
        "destinations": destinations.most_common(8),
        "ports": ports.most_common(8),
        "flows": sorted(flows.values(), key=lambda f: -f["bytes"])[:40],
        "active_flows": sum(now - 60 <= f["last"] <= now for f in flows.values()),
        "devices": sorted(devices.values(), key=lambda d: -d["bytes"])[:60],
        "device_count": len(devices),
        "traffic": sorted(traffic.values())[-60:],
        "signals": [signal_view(s) for s in signals],
        "workspace_incidents": db.scalar(
            select(func.count(Incident.id)).where(Incident.workspace_id == wid(db))
        ),
    }


@router.get("/live/sessions/{key}")
def detail(key: int, db=Depends(scoped_db)):
    return snapshot(db, key)


def authorized_snapshot(cookie, workspace, key):
    with Session() as db:
        t = db.get(SessionToken, digest(cookie))
        if not t or t.expires <= time.time():
            raise HTTPException(401)
        member = db.get(Membership, (workspace, t.user_id))
        if not member or "workspace.read" not in PERMISSIONS.get(member.role, set()):
            raise HTTPException(403)
        db.info["workspace_id"] = workspace
        return snapshot(db, key)


_streams = 0


@router.websocket("/live/stream/{key}")
async def stream(ws: WebSocket, key: int, workspace_id: int):
    global _streams
    origin = ("https" if ws.url.scheme == "wss" else "http") + "://" + ws.url.netloc
    if ws.headers.get("origin") != origin or not ws.cookies.get("ns_session") or _streams >= 32:
        await ws.close(code=1008)
        return
    _streams += 1
    try:
        while True:
            data = await run_in_threadpool(authorized_snapshot, ws.cookies["ns_session"], workspace_id, key)
            if ws.client_state.name == "CONNECTING":
                await ws.accept()
            await asyncio.wait_for(ws.send_json(data), timeout=4)
            await asyncio.sleep(3)
    except HTTPException:
        await ws.close(code=1008)
    except (WebSocketDisconnect, RuntimeError, OSError, asyncio.TimeoutError):
        pass
    finally:
        _streams -= 1
