"""Normalize metadata without assuming that an unobserved field is zero."""

import hashlib
import ipaddress
import json
import time
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, IPvAnyAddress, field_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from .analysis_api import record
from .db import database
from .inventory import authenticated_sensor
from .models import Asset, Capture, Flow, Indicator, Telemetry
from .workspaces import require, scoped_db, wid
from .signals import correlate
from .db import audit

router = APIRouter(prefix="/api")


class Observation(BaseModel):
    event_id: str = Field(min_length=1, max_length=256)
    observed: float = Field(ge=0, le=253402300799, allow_inf_nan=False)
    src: IPvAnyAddress
    dst: IPvAnyAddress
    sport: int | None = Field(None, ge=0, le=65535)
    dport: int | None = Field(None, ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=32)
    byte_count: int | None = Field(None, ge=0, le=2**63 - 1)
    packets: int | None = Field(None, ge=0, le=2**63 - 1)
    direction: Literal["inbound", "outbound", "internal", "unknown"] = "unknown"
    resource: str = Field("", max_length=256)
    rejected: bool | None = None
    vendor_alert: str | None = Field(None, min_length=1, max_length=160)
    dns_label_length: int | None = Field(None, ge=0, le=63)

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, value):
        number = {"1": "ICMP", "6": "TCP", "17": "UDP", "58": "ICMPV6", "IPV6-ICMP": "ICMPV6"}
        value = value.strip().upper()
        if not value:
            raise ValueError("Missing protocol")
        return number.get(value, value)


CAPABILITIES = {
    "sensor": {"high_volume", "ip_indicator"},
    "live": {"high_volume", "ip_indicator", "long_dns_label"},
    "zeek": {"high_volume", "ip_indicator"},
    "suricata": {"high_volume", "long_dns_label", "vendor_alert", "ip_indicator"},
    "aws": {"high_volume", "flow_rejected", "ip_indicator"},
    "azure": {"high_volume", "flow_rejected", "ip_indicator"},
    "gcp": {"high_volume", "ip_indicator"},
}


@router.get("/telemetry/capabilities")
def capabilities(db=Depends(scoped_db)):
    return {
        **{source: sorted(fields) for source, fields in CAPABILITIES.items()},
        "pcap": ["captured_headers", "syns", "resets", "decoded_byte_count", "dns_label_length"],
    }


class Batch(BaseModel):
    events: list[Observation] = Field(min_length=1, max_length=40)


def evaluate(obs, indicators, source):
    matches = [
        {"id": i.id, "value": i.value, "confidence": i.confidence}
        for i in indicators
        if i.value in (str(obs.src), str(obs.dst))
    ]

    def rule(key, value, hit):
        return {
            "state": "unsupported"
            if key not in CAPABILITIES[source]
            else "unavailable"
            if value is None
            else "matched"
            if hit
            else "evaluated_clear",
            "observed": value,
        }

    return {
        "vendor_alert": rule("vendor_alert", obs.vendor_alert, bool(obs.vendor_alert)),
        "ip_indicator": {
            "state": "matched" if matches else "evaluated_clear" if indicators else "unavailable",
            "matches": matches,
        },
        "high_volume": rule("high_volume", obs.byte_count, (obs.byte_count or 0) >= 1024 * 1024),
        "long_dns_label": rule("long_dns_label", obs.dns_label_length, (obs.dns_label_length or 0) >= 45),
        "flow_rejected": rule("flow_rejected", obs.rejected, obs.rejected is True),
    }


def ingest(db, events, source, *, asset_id=None, sensor_id=None, scope="", headers=None):
    insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    addresses = {str(ip) for obs in events for ip in (obs.src, obs.dst)}
    active = (
        (Indicator.workspace_id == wid(db)) & (Indicator.kind == "ip") & (Indicator.expires > time.time())
    )
    indicators = list(db.scalars(select(Indicator).where(active, Indicator.value.in_(addresses))))
    has_feed = db.scalar(select(Indicator.id).where(active).limit(1)) is not None
    added = 0
    for obs in events:
        values = obs.model_dump(
            mode="json", exclude={"event_id", "dns_label_length", "rejected", "vendor_alert"}
        )
        evidence = evaluate(obs, indicators, "live" if headers is not None else source)
        if headers is not None:
            evidence["headers"] = headers[obs.event_id]
        if has_feed and not evidence["ip_indicator"]["matches"]:
            evidence["ip_indicator"]["state"] = "evaluated_clear"
        key = hashlib.sha256(json.dumps([scope, sensor_id, obs.event_id]).encode()).hexdigest()
        stmt = insert(Telemetry).values(
            **values,
            source_key=key,
            source=source,
            asset_id=asset_id,
            sensor_id=sensor_id,
            workspace_id=wid(db),
            evidence=evidence,
        )
        inserted_id = db.scalar(
            stmt.on_conflict_do_nothing(index_elements=["workspace_id", "source", "source_key"]).returning(
                Telemetry.id
            )
        )
        if inserted_id is not None:
            correlate(db, insert, inserted_id, obs, evidence, source, sensor_id, scope)
            added += 1
    return added


@router.post("/sensor/telemetry")
def receive(body: Batch, s=Depends(authenticated_sensor), db=Depends(database)):
    if any(e.resource.startswith("live:") for e in body.events):
        raise HTTPException(422, "Reserved capture session reference.")
    if not s.live:
        raise HTTPException(403, "Telemetry collection is disabled for this sensor.")
    network = ipaddress.ip_network(db.get(Asset, s.asset_id).network)
    if any(e.src not in network and e.dst not in network for e in body.events):
        raise HTTPException(422, "Event falls outside the registered asset.")
    count = ingest(db, body.events, "sensor", asset_id=s.asset_id, sensor_id=s.id)
    db.commit()
    return {"accepted": count, "duplicates": len(body.events) - count}


@router.get("/telemetry")
def recent(source: str = "", offset: int = Query(0, ge=0), db=Depends(scoped_db)):
    if source == "pcap":
        rows = db.scalars(
            select(Flow)
            .join(Capture)
            .where(Capture.workspace_id == wid(db))
            .order_by(Flow.last_seen.desc(), Flow.id.desc())
            .offset(offset)
            .limit(50)
        )
        return [
            {
                **record(
                    f, "id", "src", "dst", "sport", "dport", "protocol", "byte_count", "packets", "capture_id"
                ),
                "observed": f.last_seen,
                "direction": "unknown",
                "source": "pcap",
                "workspace_id": wid(db),
                "evidence": {"syns": f.syns, "resets": f.resets},
            }
            for f in rows
        ]
    query = select(Telemetry).where(Telemetry.workspace_id == wid(db))
    if source:
        query = query.where(Telemetry.source == source)
    return [
        record(
            e,
            "id",
            "workspace_id",
            "asset_id",
            "sensor_id",
            "observed",
            "source",
            "src",
            "dst",
            "sport",
            "dport",
            "protocol",
            "byte_count",
            "packets",
            "direction",
            "resource",
            "evidence",
        )
        for e in db.scalars(
            query.order_by(Telemetry.observed.desc(), Telemetry.id.desc()).offset(offset).limit(50)
        )
    ]


class OfflineLog(BaseModel):
    rows: list[dict] = Field(min_length=1, max_length=40)
    stream: str = Field(min_length=1, max_length=100)


def offline_event(source, row):
    if source == "zeek":
        # Zeek conn.log is a directional observation. Missing counters stay unknown.
        byte_pair = [row.get("orig_bytes"), row.get("resp_bytes")]
        pkt_pair = [row.get("orig_pkts"), row.get("resp_pkts")]
        return Observation(
            event_id=row["uid"],
            observed=row["ts"],
            src=row["id.orig_h"],
            dst=row["id.resp_h"],
            sport=row.get("id.orig_p"),
            dport=row.get("id.resp_p"),
            protocol=row["proto"],
            byte_count=sum(byte_pair) if None not in byte_pair else None,
            packets=sum(pkt_pair) if None not in pkt_pair else None,
        )
    from datetime import datetime

    kind = row["event_type"]
    if kind not in ("flow", "alert", "dns"):
        raise ValueError("Unsupported EVE event type")
    ts = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
    if ts.tzinfo is None:
        raise ValueError("Expected timezone")
    flow = row.get("flow", {})
    name = row.get("dns", {}).get("rrname")
    question_length = (
        max((len(label.encode()) for label in name.rstrip(".").split(".")), default=0)
        if isinstance(name, str)
        else None
    )

    def total(field):
        values = [flow.get(field + "_toserver"), flow.get(field + "_toclient")]
        return sum(values) if None not in values else None

    return Observation(
        event_id=hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest(),
        observed=ts.timestamp(),
        src=row["src_ip"],
        dst=row["dest_ip"],
        protocol=row["proto"],
        sport=row.get("src_port"),
        dport=row.get("dest_port"),
        byte_count=total("bytes"),
        packets=total("pkts"),
        dns_label_length=question_length,
        vendor_alert=row["alert"]["signature"] if kind == "alert" else None,
    )


@router.post("/telemetry/import/{source}")
def import_logs(
    source: Literal["zeek", "suricata"],
    body: OfflineLog,
    user=Depends(require("captures.import")),
    db=Depends(scoped_db),
):
    events = []
    for pos, row in enumerate(body.rows, 1):
        try:
            events.append(offline_event(source, row))
        except (ValueError, KeyError, AttributeError, TypeError, OverflowError, OSError) as exc:
            raise HTTPException(422, f"Analysis failed for {source} row {pos}. Batch was rejected.") from exc
    count = ingest(db, events, source, scope=body.stream)
    audit(db, user.id, "telemetry.import", f"{source} / {count} observations")
    db.commit()
    return {"accepted": count, "duplicates": len(events) - count}
