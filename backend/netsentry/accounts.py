import secrets
import time
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, SecretStr, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from .analysis_api import record
from .cases import lookup
from .config import SECURE_COOKIE, SESSION_SECONDS
from .db import audit, database
from .models import Audit, LoginAttempt, Rule, SessionToken, Setting, User
from .rules import RULES
from .security import admin, create_user, current, digest, dummy_hash, verify

router = APIRouter(prefix="/api")


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: SecretStr = Field(min_length=1, max_length=256)


class NewUser(Login):
    role: Literal["analyst", "administrator"] = "analyst"

    @field_validator("password")
    @classmethod
    def strong(cls, v):
        if len(v.get_secret_value()) < 12:
            raise ValueError("Use at least 12 characters.")
        return v


class RuleEdit(BaseModel):
    threshold: int = Field(ge=1, le=1000000000)
    enabled: bool


class Retention(BaseModel):
    days: int = Field(ge=1, le=3650)


@router.post("/login")
def login(body: Login, request: Request, response: Response, db=Depends(database)):
    now = time.time()
    origin = digest(request.client.host if request.client else "local")
    db.execute(delete(LoginAttempt).where(LoginAttempt.at < now - 300))
    db.execute(delete(SessionToken).where(SessionToken.expires <= now))
    n = db.scalar(select(func.count(LoginAttempt.id)).where(LoginAttempt.origin == origin))
    if n >= 10:
        raise HTTPException(429, "Too many sign-in attempts. Try again in five minutes.")
    attempt = LoginAttempt(origin=origin, at=now)
    db.add(attempt)
    db.commit()
    user = db.scalar(select(User).where(User.username == body.username))
    if not verify(user.password_hash if user else dummy_hash, body.password.get_secret_value()) or not user:
        audit(db, None, "login.denied", "Credentials rejected")
        db.commit()
        raise HTTPException(401, "Username or password is incorrect.")
    db.delete(attempt)
    raw = secrets.token_urlsafe(32)
    previous = request.cookies.get("ns_session")
    if previous:
        db.execute(delete(SessionToken).where(SessionToken.digest == digest(previous)))
    db.add(SessionToken(digest=digest(raw), user_id=user.id, expires=now + SESSION_SECONDS))
    audit(db, user.id, "login.success")
    db.commit()
    response.set_cookie(
        "ns_session",
        raw,
        httponly=True,
        secure=SECURE_COOKIE,
        samesite="strict",
        max_age=SESSION_SECONDS,
        path="/",
    )
    return record(user, "id", "username", "role")


@router.get("/me")
def me(user=Depends(current)):
    return record(user, "id", "username", "role")


@router.post("/logout")
def logout(request: Request, response: Response, user=Depends(current), db=Depends(database)):
    db.execute(delete(SessionToken).where(SessionToken.digest == digest(request.cookies["ns_session"])))
    audit(db, user.id, "logout")
    db.commit()
    response.delete_cookie("ns_session", path="/", samesite="strict", secure=SECURE_COOKIE, httponly=True)
    return {"ok": True}


@router.get("/rules")
def rules(user=Depends(current), db=Depends(database)):
    return [
        {
            **record(r, "key", "enabled", "threshold"),
            "title": RULES[r.key].title,
            "unit": RULES[r.key].unit,
            "severity": RULES[r.key].severity,
        }
        for r in db.scalars(select(Rule).order_by(Rule.key))
    ]


@router.put("/rules/{key}")
def edit_rule(key: str, body: RuleEdit, user=Depends(admin), db=Depends(database)):
    r = lookup(db, Rule, key)
    if key == "protocol_mix" and body.threshold > 100:
        raise HTTPException(422, "A percentage cannot exceed 100.")
    r.enabled, r.threshold = body.enabled, body.threshold
    audit(db, user.id, "rule.update", f"{key} / {body.threshold} / enabled={body.enabled}")
    db.commit()
    return record(r, "key", "enabled", "threshold")


@router.get("/settings")
def settings(user=Depends(admin), db=Depends(database)):
    return {
        "retention_days": lookup(db, Setting, "retention_days").value,
        "users": [record(u, "username", "role") for u in db.scalars(select(User).order_by(User.id))],
        "audit": [
            record(e, "at", "event", "user_id", "detail")
            for e in db.scalars(select(Audit).order_by(Audit.id.desc()).limit(50))
        ],
    }


@router.put("/settings/retention")
def retention(body: Retention, user=Depends(admin), db=Depends(database)):
    lookup(db, Setting, "retention_days").value = body.days
    audit(db, user.id, "retention.configure", f"{body.days} days")
    db.commit()
    return {"retention_days": body.days}


@router.post("/users", status_code=201)
def new_user(body: NewUser, user=Depends(admin), db=Depends(database)):
    try:
        added = create_user(db, body.username, body.password.get_secret_value(), body.role)
        audit(db, user.id, "account.create", added.username)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Username already exists.") from exc
    return record(added, "username", "role")
