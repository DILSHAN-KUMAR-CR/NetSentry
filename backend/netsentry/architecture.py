"""Passive, bounded views of evidence already held by the authenticated workspace."""

import json
import os
import ipaddress
import socket
import time
from typing import Literal
import psutil
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from .accounts import reserve_attempt
from .db import audit
from .inventory import asset_for, sensor_view
from .models import Asset, Device, Flow, Sensor, Setting, Telemetry
from .security import digest
from .workspaces import access, capture_ids, require, scoped_db, wid

router = APIRouter(prefix="/api/architecture")
ROW_LIMIT = 1000
NODE_LIMIT = 72
LINK_LIMIT = 140
Category = Literal["other", "router", "server", "switch", "access-point", "workstation", "laptop"]


class ScopePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved: bool
    category: Category = "other"


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str = Field(min_length=1, max_length=100)
    asset_id: int = Field(gt=0)


def bounds(value):
    value = value.strip()
    try:
        if "%" in value:
            raise ValueError
        if "-" in value:
            a, b = (ipaddress.ip_address(part.strip()) for part in value.split("-"))
        else:
            n = ipaddress.ip_network(value, strict=True)
            a, b = n.network_address, n.broadcast_address
        if a.version != b.version or int(a) > int(b):
            raise ValueError
        return a, b
    except ValueError as exc:
        raise HTTPException(
            422, "Enter an IP, an aligned CIDR, or an ordered range of the same IP version."
        ) from exc


def catalog(db):
    rows = list(db.scalars(select(Asset).where(Asset.workspace_id == wid(db)).order_by(Asset.id).limit(501)))
    policies = dict(
        db.execute(
            select(Setting.key, Setting.value).where(
                Setting.workspace_id == wid(db), Setting.key.in_([f"architecture.{a.id}" for a in rows])
            )
        ).all()
    )
    return [
        dict(
            id=a.id,
            name=a.name,
            provider=a.provider,
            network=a.network,
            **policies.get(f"architecture.{a.id}", {"approved": False, "category": "other"}),
        )
        for a in rows[:500]
    ], len(rows) > 500


@router.get("/scopes")
def scopes(request: Request, db=Depends(scoped_db)):
    assets, limited = catalog(db)
    nets = [ipaddress.ip_network(a["network"]) for a in assets if a["approved"] and a["provider"] == "local"]
    detected = []
    if (
        nets
        and str(wid(db)) == os.getenv("NETSENTRY_LOCAL_WORKSPACE", "1")
        and request.client
        and request.client.host in ("127.0.0.1", "::1")
    ):
        for addresses in psutil.net_if_addrs().values():
            for item in addresses:
                if item.family not in (socket.AF_INET, socket.AF_INET6):
                    continue
                ip = ipaddress.ip_address(item.address.split("%")[0])
                if any(ip in n for n in nets):
                    detected.append(str(ip))
    return {"assets": assets, "local_addresses": sorted(set(detected)), "limited": limited}


@router.put("/scopes/{key}")
def approve(key: int, body: ScopePolicy, user=Depends(require("assets.manage")), db=Depends(scoped_db)):
    asset = asset_for(db, key)
    if body.category != "other" and ipaddress.ip_network(asset.network).num_addresses != 1:
        raise HTTPException(422, "Device categories apply to individual addresses.")
    db.merge(Setting(workspace_id=wid(db), key=f"architecture.{key}", value=body.model_dump()))
    audit(
        db, user.id, "architecture.scope", f"Asset {key} / passive analysis {body.approved} / {body.category}"
    )
    db.commit()
    return body


def graph(db, interval=None, scope=None):
    assets, limited = catalog(db)
    networks = [
        (ipaddress.ip_network(a["network"]), a)
        for a in assets
        if scope is None
        or (
            a["provider"] == scope.provider
            and ipaddress.ip_network(a["network"]).version == ipaddress.ip_network(scope.network).version
            and ipaddress.ip_network(a["network"]).subnet_of(ipaddress.ip_network(scope.network))
        )
    ]
    networks.sort(key=lambda row: -row[0].prefixlen)
    nodes = {}
    links = {}
    sensor_info = {}
    asset_providers = {a["id"]: a["provider"] for a in assets}
    deadline = time.monotonic() + 3

    def sample(stmt):
        nonlocal limited
        rows = db.execute(stmt.limit(ROW_LIMIT + 1)).all()
        if len(rows) > ROW_LIMIT:
            limited = True
        for row in rows[:ROW_LIMIT]:
            if time.monotonic() > deadline:
                limited = True
                break
            yield row

    def endpoint(ip, seen, source, sensor_id=None, realm="local", provider="local"):
        nonlocal limited
        address = ipaddress.ip_address(ip)
        if interval and (address.version != interval[0].version or not interval[0] <= address <= interval[1]):
            return None
        key = realm + ":ip:" + str(address)
        if key not in nodes:
            if len(nodes) >= NODE_LIMIT:
                limited = True
                return None
            matched = next(
                ((net, a) for net, a in networks if address in net and a["provider"] == provider), None
            )
            net, a = matched if matched else (None, None)
            subnet = next(
                (
                    str(n)
                    for n, a in networks
                    if n.num_addresses > 1 and a["provider"] == provider and address in n
                ),
                None,
            )
            single = bool(a and net.num_addresses == 1)
            nodes[key] = {
                "id": key,
                "name": a["name"] if single else str(address),
                "ip": str(address),
                "category": a["category"] if single else "other",
                "status": "unknown",
                "subnet": subnet,
                "last_seen": seen,
                "sources": set(),
                "sensors": set(),
            }
        n = nodes[key]
        n["last_seen"] = max(n["last_seen"], seen)
        n["sources"].add(source)
        if sensor_id:
            n["sensors"].add(sensor_id)
        return key

    def edge(a, b, kind, source):
        nonlocal limited
        if not a or not b or a == b:
            return
        key = (kind, *sorted((a, b)))
        if key not in links:
            if len(links) >= LINK_LIMIT:
                limited = True
                return
            links[key] = {"from": key[1], "to": key[2], "kind": kind, "sources": set()}
        links[key]["sources"].add(source)

    sensor_query = select(Sensor, Asset).join(Asset).where(Asset.workspace_id == wid(db))
    if scope:
        sensor_query = sensor_query.where(Asset.id == scope.id)
    for s, a in sample(sensor_query.order_by(Sensor.id)):
        raw = sensor_view(s)["status"]
        status = {
            "online": "online",
            "disconnected": "offline",
            "revoked": "offline",
            "pending": "unknown",
        }.get(raw, "unknown")
        if raw == "online" and s.last_seen and time.time() - s.last_seen > 75:
            status = "warning"
        key = f"sensor:{s.id}"
        if len(nodes) >= NODE_LIMIT // 2:
            limited = True
            break
        network = ipaddress.ip_network(a.network)
        nodes[key] = {
            "id": key,
            "name": s.name,
            "ip": None,
            "category": "sensor",
            "status": status,
            "subnet": str(network),
            "last_seen": s.last_seen,
            "sources": {"Enrollment · " + raw},
            "sensors": set(),
        }
        sensor_info[s.id] = key

    telemetry = select(
        Telemetry.src,
        Telemetry.dst,
        Telemetry.observed,
        Telemetry.source,
        Telemetry.sensor_id,
        Telemetry.asset_id,
        Telemetry.resource,
    ).where(Telemetry.workspace_id == wid(db))
    if scope:
        telemetry = telemetry.where(Telemetry.asset_id == scope.id)
    for src, dst, seen, source, sid, aid, resource in sample(telemetry.order_by(Telemetry.id.desc())):
        provider = asset_providers.get(aid, source if source in {"aws", "azure", "gcp"} else "local")
        realm = (provider + ":" + str(aid or resource or "unmapped")) if provider != "local" else "local"
        a = endpoint(src, seen, source, sid, realm, provider)
        b = endpoint(dst, seen, source, sid, realm, provider)
        edge(a, b, "observed", source)
        if sid in sensor_info:
            for point in (a, b):
                edge(sensor_info[sid], point, "association", "Reporting sensor")
    if scope is None or scope.provider == "local":
        for src, dst, seen in sample(
            select(Flow.src, Flow.dst, Flow.last_seen)
            .where(Flow.capture_id.in_(capture_ids(db)))
            .order_by(Flow.id.desc())
        ):
            edge(endpoint(src, seen, "PCAP"), endpoint(dst, seen, "PCAP"), "observed", "PCAP")
        for ip, seen in sample(
            select(Device.ip, Device.last_seen)
            .where(Device.capture_id.in_(capture_ids(db)))
            .order_by(Device.id.desc())
        ):
            endpoint(ip, seen, "PCAP")
    for node in nodes.values():
        node["sources"] = sorted(node["sources"])
        node["sensors"] = sorted(node["sensors"])
    for link in links.values():
        link["sources"] = sorted(link["sources"])
    hosts = [n for n in nodes.values() if n["ip"]]
    return {
        "nodes": list(nodes.values()),
        "links": list(links.values()),
        "limited": limited,
        "stats": {
            "devices": len(hosts),
            "connections": sum(link["kind"] == "observed" for link in links.values()),
            "subnets": len({str(n) for n, _ in networks if n.num_addresses > 1}),
            "sensors": len(sensor_info),
            "healthy_sensors": sum(nodes[key]["status"] == "online" for key in sensor_info.values()),
            **{
                status: sum(n["status"] == status for n in nodes.values())
                for status in ("online", "warning", "offline", "unknown")
            },
        },
    }


@router.get("")
def architecture(db=Depends(scoped_db)):
    return graph(db)


@router.post("/analyze")
def analyze(body: Target, user=Depends(require("network.analyze")), db=Depends(scoped_db)):
    reserve_attempt(
        db, digest(f"architecture/{wid(db)}/{user.id}"), 12, "Analysis limit reached. Retry in five minutes."
    )
    try:
        interval = bounds(body.target)
        asset = asset_for(db, body.asset_id)
        policy = db.get(Setting, (wid(db), f"architecture.{asset.id}"))
        net = ipaddress.ip_network(asset.network)
        if not policy or not policy.value.get("approved") or any(ip not in net for ip in interval):
            raise HTTPException(403, "Target must be within an explicitly approved asset scope.")
    except HTTPException as exc:
        audit(db, user.id, "architecture.analysis.denied", f"Asset {body.asset_id} / {exc.status_code}")
        db.commit()
        raise
    result = graph(db, interval, asset)
    result["target"] = body.model_dump()
    audit(
        db,
        user.id,
        "architecture.analysis",
        f"Asset {asset.id} / {interval[0]} - {interval[1]} / {result['stats']['devices']} observed",
    )
    db.commit()
    return result


@router.post("/export")
def export_graph(
    body: Target | None = None,
    member=Depends(access),
    user=Depends(require("reports.export")),
    db=Depends(scoped_db),
):
    from .permissions import PERMISSIONS

    if body:
        if "network.analyze" not in PERMISSIONS.get(member.role, set()):
            raise HTTPException(403, "Targeted analysis permission required.")
        result = analyze(body, user, db)
    else:
        result = graph(db)
    audit(db, user.id, "architecture.export", f"{len(result['nodes'])} visible nodes")
    db.commit()
    return Response(
        json.dumps(result),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="netsentry-topology.json"'},
    )
