"""Minute-window correlation and analyst dispositions for normalized observations."""

import hashlib
import json
import time
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from .analysis_api import record
from .db import audit
from .models import Incident, Telemetry, TelemetrySignal
from .workspaces import require, scoped_db, wid

router = APIRouter(prefix="/api/signals")
RULES = {
    "ip_indicator": ("high", "medium"),
    "high_volume": ("low", "low"),
    "flow_rejected": ("low", "high"),
    "long_dns_label": ("medium", "low"),
    "vendor_alert": ("medium", "medium"),
}


def correlate(db, insert, row_id, obs, evidence, source, sensor_id, scope):
    stream = hashlib.sha256(json.dumps([source, sensor_id, scope]).encode()).hexdigest()
    for rule, (severity, confidence) in RULES.items():
        if evidence.get(rule, {}).get("state") != "matched":
            continue
        stmt = insert(TelemetrySignal).values(
            workspace_id=wid(db),
            telemetry_id=row_id,
            stream=stream,
            src=str(obs.src),
            dst=str(obs.dst),
            rule=rule,
            minute=int(obs.observed) // 60,
            severity=severity,
            confidence=confidence,
            occurrences=1,
            status="open",
        )
        db.execute(
            stmt.on_conflict_do_update(
                index_elements=["workspace_id", "stream", "rule", "src", "dst", "minute"],
                set_={"occurrences": TelemetrySignal.occurrences + 1},
            )
        )


def signal_view(s):
    return record(
        s,
        "id",
        "rule",
        "src",
        "dst",
        "minute",
        "occurrences",
        "status",
        "severity",
        "confidence",
        "incident_id",
        "telemetry_id",
    )


def scoped(key, db):
    s = db.scalar(
        select(TelemetrySignal).where(TelemetrySignal.workspace_id == wid(db), TelemetrySignal.id == key)
    )
    if not s:
        raise HTTPException(404, "Signal not found.")
    return s


@router.get("")
def recent(offset: int = Query(0, ge=0), db=Depends(scoped_db)):
    return [
        signal_view(s)
        for s in db.scalars(
            select(TelemetrySignal)
            .where(TelemetrySignal.workspace_id == wid(db))
            .order_by(TelemetrySignal.minute.desc(), TelemetrySignal.id.desc())
            .offset(offset)
            .limit(50)
        )
    ]


@router.get("/{key}")
def detail(key: int, db=Depends(scoped_db)):
    s = scoped(key, db)
    obs = db.scalar(
        select(Telemetry).where(Telemetry.workspace_id == wid(db), Telemetry.id == s.telemetry_id)
    )
    return {
        **signal_view(s),
        "source": obs.source,
        "evidence": obs.evidence[s.rule],
        "observed": obs.observed,
    }


State = Literal["open", "acknowledged", "resolved", "false_positive"]


class Disposition(BaseModel):
    expected: State
    status: State
    reason: str = Field(min_length=1, max_length=160, pattern=r".*\S.*")


@router.patch("/{key}")
def triage(key: int, body: Disposition, user=Depends(require("alerts.manage")), db=Depends(scoped_db)):
    s = scoped(key, db)
    changed = db.scalar(
        update(TelemetrySignal)
        .where(
            TelemetrySignal.id == s.id,
            TelemetrySignal.workspace_id == wid(db),
            TelemetrySignal.status == body.expected,
        )
        .values(status=body.status)
        .returning(TelemetrySignal.id)
    )
    if changed is None:
        raise HTTPException(409, "Signal changed. Refresh before retrying.")
    audit(db, user.id, "signal.disposition", f"{key} / {body.status} / {body.reason}")
    db.commit()
    return signal_view(s)


class Case(BaseModel):
    title: str = Field(min_length=1, max_length=100, pattern=r".*\S.*")


@router.post("/{key}/incident", status_code=201)
def open_case(key: int, body: Case, user=Depends(require("incidents.manage")), db=Depends(scoped_db)):
    s = scoped(key, db)
    case = Incident(workspace_id=wid(db), title=body.title.strip(), owner_id=user.id, created=time.time())
    db.add(case)
    db.flush()
    linked = db.scalar(
        update(TelemetrySignal)
        .where(
            TelemetrySignal.id == s.id,
            TelemetrySignal.workspace_id == wid(db),
            TelemetrySignal.incident_id.is_(None),
        )
        .values(incident_id=case.id)
        .returning(TelemetrySignal.id)
    )
    if linked is None:
        raise HTTPException(409, "Signal already belongs to an incident.")
    audit(db, user.id, "incident.open", f"Incident {case.id} / telemetry signal {key}")
    db.commit()
    return {"id": case.id}
