"""Registered monitoring scope, authenticated sensor control and workspace indicators."""

import hashlib
import ipaddress
import re
import secrets
import time
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from .analysis_api import record
from .db import audit, database
from .models import Asset, Indicator, Sensor, SensorAgent, LiveSession
from .workspaces import require, scoped_db, wid

router = APIRouter(prefix="/api")


class AssetBody(BaseModel):
    name: str = Field(min_length=1, max_length=100, pattern=r".*\S.*")
    network: str = Field(min_length=1, max_length=64)
    provider: Literal["local", "aws", "azure", "gcp", "remote"] = "local"
    resource: str = Field("", max_length=256)


def asset_view(a):
    return record(a, "id", "name", "network", "provider", "resource", "classification")


@router.get("/assets")
def assets(db=Depends(scoped_db), offset: int = 0):
    return [
        asset_view(a)
        for a in db.scalars(
            select(Asset)
            .where(Asset.workspace_id == wid(db))
            .order_by(Asset.id)
            .offset(max(0, offset))
            .limit(200)
        )
    ]


def asset_for(db, key):
    a = db.scalar(select(Asset).where(Asset.id == key, Asset.workspace_id == wid(db)))
    if not a:
        raise HTTPException(404, "Asset not found.")
    return a


@router.post("/assets", status_code=201)
def new_asset(body: AssetBody, user=Depends(require("assets.manage")), db=Depends(scoped_db)):
    try:
        net = ipaddress.ip_network(body.network, strict=True)
    except ValueError as exc:
        raise HTTPException(422, "Use a valid address or aligned IPv4/IPv6 CIDR.") from exc
    a = Asset(
        workspace_id=wid(db),
        name=body.name.strip(),
        network=str(net),
        provider=body.provider,
        resource=body.resource,
        classification="global" if net.is_global else "non-global",
    )
    db.add(a)
    audit(db, user.id, "asset.register", f"{a.name} / {a.network} / {a.provider}")
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Network and resource already registered.") from exc
    return asset_view(a)


@router.get("/assets/{key}/topology")
def topology(key: int, db=Depends(scoped_db)):
    a = asset_for(db, key)
    net = ipaddress.ip_network(a.network)
    peers = db.scalars(
        select(Asset).where(Asset.workspace_id == wid(db), Asset.id != key, Asset.provider == a.provider)
    )
    return [
        {"id": p.id, "network": p.network, "relation": "contains" if n.subnet_of(net) else "within"}
        for p in peers
        if (n := ipaddress.ip_network(p.network)).version == net.version and n.overlaps(net)
    ]


class SensorConfig(BaseModel):
    interface: str = Field("", max_length=128)
    live: bool = False


class Enrollment(SensorConfig):
    name: str = Field(min_length=1, max_length=100)
    asset_id: int


class Heartbeat(BaseModel):
    version: str = Field(min_length=1, max_length=64)


def token_hash(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def issue(db, sensor):
    db.flush()
    agent = db.get(SensorAgent, sensor.id)
    if agent is None:
        agent = SensorAgent(sensor_id=sensor.id)
        db.add(agent)
    sensor.secret_digest = None
    agent.heartbeat = None
    token = secrets.token_urlsafe(32)
    agent.enrollment_digest = token_hash(token)
    agent.expires = time.time() + 600
    return token


@router.post("/sensor/exchange")
def exchange(request: Request, db=Depends(database)):
    trusted_transport(request)
    raw = request.headers.get("authorization", "")
    if not raw.startswith("Bearer ") or len(raw) > 128:
        raise HTTPException(401, "Invalid enrollment code.")
    # Browser sessions never receive the agent credential.
    if request.headers.get("origin") or request.cookies or request.headers.get("sec-fetch-mode"):
        raise HTTPException(403, "Exchange the code from the sensor agent.")
    sid = db.scalar(
        update(SensorAgent)
        .where(SensorAgent.enrollment_digest == token_hash(raw[7:]), SensorAgent.expires > time.time())
        .values(enrollment_digest=None, expires=None)
        .returning(SensorAgent.sensor_id)
    )
    sensor = db.get(Sensor, sid) if sid is not None else None
    if not sensor or sensor.revoked:
        raise HTTPException(401, "Invalid or expired enrollment code.")
    db.info["workspace_id"] = db.get(Asset, sensor.asset_id).workspace_id
    token = activate(sensor)
    audit(db, None, "sensor.exchange", str(sid))
    db.commit()
    return {"token": token}


def activate(sensor):
    token = secrets.token_urlsafe(32)
    sensor.secret_digest = token_hash(token)
    return token


def sensor_for(db, key):
    s = db.scalar(select(Sensor).join(Asset).where(Sensor.id == key, Asset.workspace_id == wid(db)))
    if not s:
        raise HTTPException(404, "Sensor not found.")
    return s


def sensor_view(s):
    return {
        **record(s, "id", "asset_id", "name", "version", "last_seen", "live", "interface"),
        "status": "revoked"
        if s.revoked
        else "pending"
        if s.last_seen is None
        else "online"
        if time.time() - s.last_seen < 120
        else "disconnected",
    }


@router.get("/sensors")
def sensors(db=Depends(scoped_db)):
    return [
        sensor_view(s)
        for s in db.scalars(
            select(Sensor).join(Asset).where(Asset.workspace_id == wid(db)).order_by(Sensor.id)
        )
    ]


@router.post("/sensors", status_code=201)
def enroll(body: Enrollment, user=Depends(require("sensors.manage")), db=Depends(scoped_db)):
    asset_for(db, body.asset_id)
    if body.live and not body.interface:
        raise HTTPException(422, "Choose an authorized interface.")
    s = Sensor(**body.model_dump())
    db.add(s)
    token = issue(db, s)
    audit(db, user.id, "sensor.enroll", s.name)
    db.commit()
    return {**sensor_view(s), "token": token}


@router.patch("/sensors/{key}")
def configure(key: int, body: SensorConfig, user=Depends(require("sensors.manage")), db=Depends(scoped_db)):
    s = sensor_for(db, key)
    if body.live and not body.interface:
        raise HTTPException(422, "Choose an authorized interface.")
    s.live, s.interface = body.live, body.interface
    audit(db, user.id, "sensor.configure", str(key))
    db.commit()
    return sensor_view(s)


@router.post("/sensors/{key}/{action}")
def credentials(
    key: int,
    action: Literal["rotate", "revoke"],
    user=Depends(require("sensors.manage")),
    db=Depends(scoped_db),
):
    s = sensor_for(db, key)
    if s.revoked:
        raise HTTPException(409, "Re-enroll this revoked sensor.")
    db.execute(
        update(LiveSession)
        .where(LiveSession.slot == s.id)
        .values(slot=None, state="stopped", ended=time.time(), error="Sensor credential changed.")
    )
    result = {}
    if action == "revoke":
        s.revoked = True
        s.secret_digest = None
    else:
        result["token"] = issue(db, s)
    audit(db, user.id, "sensor." + action, str(key))
    db.commit()
    return {**sensor_view(s), **result}


def trusted_transport(request):
    if request.url.scheme != "https" and (
        not request.client or request.client.host not in {"127.0.0.1", "::1", "testclient"}
    ):
        raise HTTPException(403, "Remote sensor traffic requires HTTPS.")


def authenticated_sensor(request: Request, db=Depends(database)):
    trusted_transport(request)
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer ") or len(auth) > 128:
        raise HTTPException(401, "Invalid sensor credential.")
    condition = (Sensor.secret_digest == token_hash(auth[7:])) & Sensor.revoked.is_(False)
    # Serialize admission with token rotation/revocation through commit.
    sid = db.scalar(update(Sensor).where(condition).values(last_seen=time.time()).returning(Sensor.id))
    if sid is None:
        raise HTTPException(401, "Invalid sensor credential.")
    s = db.get(Sensor, sid)
    db.info["workspace_id"] = db.get(Asset, s.asset_id).workspace_id
    return s


@router.post("/sensor/heartbeat")
def heartbeat(body: Heartbeat, s=Depends(authenticated_sensor), db=Depends(database)):
    s.version = body.version
    db.commit()
    return {**record(s, "id", "asset_id", "interface", "live"), "network": db.get(Asset, s.asset_id).network}


class IndicatorBody(BaseModel):
    kind: Literal["ip", "domain", "sha256"]
    value: str = Field(min_length=1, max_length=255)
    confidence: int = Field(ge=0, le=100)
    expires: float = Field(gt=0, allow_inf_nan=False)
    source: str = Field(min_length=1, max_length=160)


def canonical(kind, value):
    value = value.lower().strip()
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    if kind == "sha256" and re.fullmatch("[0-9a-f]{64}", value):
        return value
    if kind == "domain":
        domain = value.rstrip(".")
        if len(domain) <= 253 and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in domain.split(".")
        ):
            return domain
    raise HTTPException(422, "Invalid indicator value.")


@router.get("/indicators")
def indicators(db=Depends(scoped_db), offset: int = 0):
    return [
        record(i, "id", "kind", "value", "confidence", "expires", "source")
        for i in db.scalars(
            select(Indicator)
            .where(Indicator.workspace_id == wid(db))
            .order_by(Indicator.id.desc())
            .offset(max(0, offset))
            .limit(200)
        )
    ]


@router.post("/indicators", status_code=201)
def indicator(body: IndicatorBody, user=Depends(require("intel.manage")), db=Depends(scoped_db)):
    if body.expires <= time.time():
        raise HTTPException(422, "Expiry must be in the future.")
    values = body.model_dump()
    values["value"] = canonical(body.kind, body.value)
    row = Indicator(workspace_id=wid(db), **values)
    db.add(row)
    audit(db, user.id, "indicator.add", body.kind)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Indicator already exists.") from exc
    return {"id": row.id}


class Feed(BaseModel):
    indicators: list[IndicatorBody] = Field(min_length=1, max_length=40)


@router.post("/indicators/import")
def import_feed(body: Feed, user=Depends(require("intel.manage")), db=Depends(scoped_db)):
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    accepted = 0
    for item in body.indicators:
        values = item.model_dump()
        values["value"] = canonical(item.kind, item.value)
        if item.expires <= time.time():
            raise HTTPException(422, "Feed contains an expired indicator.")
        stmt = (
            insert(Indicator)
            .values(workspace_id=wid(db), **values)
            .on_conflict_do_nothing(index_elements=["workspace_id", "kind", "value"])
            .returning(Indicator.id)
        )
        accepted += db.scalar(stmt) is not None
    audit(db, user.id, "indicator.import", f"{accepted} new indicators")
    db.commit()
    return {"accepted": accepted, "duplicates": len(body.indicators) - accepted}


@router.get("/assets/{key}/history")
def asset_history(key: int, db=Depends(scoped_db)):
    from .models import Telemetry

    asset_for(db, key)
    return [
        record(e, "id", "source", "observed", "src", "dst", "protocol", "byte_count")
        for e in db.scalars(
            select(Telemetry)
            .where(Telemetry.workspace_id == wid(db), Telemetry.asset_id == key)
            .order_by(Telemetry.observed.desc(), Telemetry.id.desc())
            .limit(50)
        )
    ]
