import time
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, update
from .analysis_api import alert_view, record
from .signals import signal_view
from .models import TelemetrySignal
from .db import audit
from .models import Action, Alert, Incident, User
from .workspaces import require, scoped_db, wid, capture_ids
from .security import current

router = APIRouter(prefix="/api", dependencies=[Depends(current)])


def lookup(db, model, key):
    if model is Alert:
        row = db.scalar(select(Alert).where(Alert.id == key, Alert.capture_id.in_(capture_ids(db))))
    elif model is Incident:
        row = db.scalar(select(Incident).where(Incident.id == key, Incident.workspace_id == wid(db)))
    else:
        row = db.get(model, (wid(db), key))
    if row is None:
        raise HTTPException(404, "Record not found.")
    return row


class Disposition(BaseModel):
    status: Literal["open", "acknowledged", "resolved"]
    expected: Literal["open", "acknowledged", "resolved"]
    note: str = Field("", max_length=320)


class NewIncident(BaseModel):
    title: str = Field(min_length=3, max_length=140, pattern=r".*\S.*")
    alert_id: int = Field(gt=0)


@router.get("/alerts")
def alerts(
    q: str = Query("", max_length=100),
    severity: str = "",
    status: str = "",
    offset: int = Query(0, ge=0),
    db=Depends(scoped_db),
):
    stmt = select(Alert).where(Alert.capture_id.in_(capture_ids(db)))
    if q:
        stmt = stmt.where(
            or_(
                Alert.subject.contains(q, autoescape=True),
                Alert.rule.contains(q, autoescape=True),
                Alert.summary.contains(q, autoescape=True),
            )
        )
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if status:
        stmt = stmt.where(Alert.status == status)
    rows = db.scalars(stmt.order_by(Alert.timestamp.desc(), Alert.id.desc()).offset(offset).limit(50))
    return [alert_view(a) for a in rows]


@router.get("/alerts/{aid}")
def alert_detail(aid: int, db=Depends(scoped_db)):
    a = lookup(db, Alert, aid)
    history = db.execute(
        select(Action.at, Action.message, User.username)
        .join(User, User.id == Action.user_id)
        .where(Action.alert_id == aid)
        .order_by(Action.id)
    )
    return {**alert_view(a), "history": [dict(r._mapping) for r in history]}


@router.patch("/alerts/{aid}", dependencies=[Depends(require("alerts.manage"))])
def disposition(aid: int, body: Disposition, user=Depends(current), db=Depends(scoped_db)):
    lookup(db, Alert, aid)
    changed = db.execute(
        update(Alert)
        .where(Alert.capture_id.in_(capture_ids(db)), Alert.id == aid, Alert.status == body.expected)
        .values(status=body.status)
    )
    if changed.rowcount != 1:
        raise HTTPException(409, "The alert changed. Refresh and try again.")
    message = f"{body.expected} → {body.status}" + (f" · {body.note}" if body.note else "")
    db.add(Action(alert_id=aid, user_id=user.id, message=message))
    audit(db, user.id, "alert.disposition", f"Alert {aid}: {body.status}")
    db.commit()
    return alert_detail(aid, db)


@router.get("/incidents")
def incidents(offset: int = Query(0, ge=0), db=Depends(scoped_db)):
    return [
        record(i, "id", "title", "created", "owner_id")
        for i in db.scalars(
            select(Incident)
            .where(Incident.workspace_id == wid(db))
            .order_by(Incident.id.desc())
            .offset(offset)
            .limit(50)
        )
    ]


@router.post("/incidents", status_code=201, dependencies=[Depends(require("incidents.manage"))])
def open_case(body: NewIncident, user=Depends(current), db=Depends(scoped_db)):
    lookup(db, Alert, body.alert_id)
    i = Incident(workspace_id=wid(db), title=body.title.strip(), owner_id=user.id, created=time.time())
    db.add(i)
    db.flush()
    attach(db, i.id, body.alert_id, user.id, opened=True)
    db.commit()
    return record(i, "id", "title", "created", "owner_id")


@router.get("/incidents/{iid}")
def case_detail(iid: int, db=Depends(scoped_db)):
    incident = lookup(db, Incident, iid)
    rows = db.scalars(
        select(Alert)
        .where(Alert.capture_id.in_(capture_ids(db)), Alert.incident_id == iid)
        .order_by(Alert.id)
    )
    return {
        **record(incident, "id", "title", "created", "owner_id"),
        "alerts": [alert_detail(a.id, db) for a in rows],
        "signals": [
            signal_view(s)
            for s in db.scalars(
                select(TelemetrySignal)
                .where(TelemetrySignal.workspace_id == wid(db), TelemetrySignal.incident_id == iid)
                .order_by(TelemetrySignal.id)
            )
        ],
    }


class LinkAlert(BaseModel):
    alert_id: int = Field(gt=0)


def attach(db, iid, aid, uid, opened=False):
    changed = db.execute(
        update(Alert)
        .where(Alert.capture_id.in_(capture_ids(db)), Alert.id == aid, Alert.incident_id.is_(None))
        .values(incident_id=iid)
    )
    if changed.rowcount != 1:
        raise HTTPException(409, "This alert already belongs to an incident.")
    message = "Opened incident" if opened else "Linked to incident"
    db.add(Action(user_id=uid, alert_id=aid, message=f"{message} #{iid}"))
    audit(db, uid, "incident.open" if opened else "incident.link", f"Incident {iid} / alert {aid}")


@router.post("/incidents/{iid}/alerts", dependencies=[Depends(require("incidents.manage"))])
def link_alert(iid: int, body: LinkAlert, user=Depends(current), db=Depends(scoped_db)):
    lookup(db, Incident, iid)
    lookup(db, Alert, body.alert_id)
    attach(db, iid, body.alert_id, user.id)
    db.commit()
    return {"incident_id": iid, "alert_id": body.alert_id}
