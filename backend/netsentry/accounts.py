import secrets
import time
from .permissions import WorkspaceRole
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from sqlalchemy import delete, func, select, update, text
from sqlalchemy.exc import IntegrityError
from .analysis_api import record
from .cases import lookup
from .config import SECURE_COOKIE, SESSION_SECONDS
from .db import audit, database
from .models import Audit, LoginAttempt, WorkspaceRule, Membership, SessionToken, Setting, User
from .rules import RULES
from .security import create_user, current, digest, dummy_hash, verify

from .workspaces import scoped_db, manager, wid, require

router = APIRouter(prefix="/api")


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: SecretStr = Field(min_length=1, max_length=256)


class Register(Login):
    model_config = ConfigDict(extra="forbid")

    @field_validator("password")
    @classmethod
    def strong(cls, v):
        if len(v.get_secret_value()) < 12:
            raise ValueError("Use at least 12 characters.")
        return v


class NewUser(Register):
    role: WorkspaceRole = "analyst"


class RuleEdit(BaseModel):
    threshold: int = Field(ge=1, le=1000000000)
    enabled: bool


class Retention(BaseModel):
    days: int = Field(ge=1, le=3650)


def reserve_attempt(db, origin: str, limit: int, detail: str) -> LoginAttempt:
    # SQLite serializes writers on the initial DELETE. PostgreSQL needs a per-origin lock.
    if db.get_bind().dialect.name == "postgresql":
        key = int.from_bytes(bytes.fromhex(origin)[:8], "big", signed=True)
        db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})
    now = time.time()
    db.execute(delete(LoginAttempt).where(LoginAttempt.at < now - 300))
    n = db.scalar(select(func.count(LoginAttempt.id)).where(LoginAttempt.origin == origin))
    if n >= limit:
        raise HTTPException(429, detail, headers={"Retry-After": "300"})
    attempt = LoginAttempt(origin=origin, at=now)
    db.add(attempt)
    db.commit()
    return attempt


def registration_limit(request: Request, db=Depends(database)):
    host = request.client.host if request.client else "local"
    reserve_attempt(
        db, digest("register:" + host), 5, "Too many registration attempts. Try again in five minutes."
    )


@router.post("/register", status_code=201, dependencies=[Depends(registration_limit)])
def register(body: Register, db=Depends(database)):
    return provision_account(db, body, "analyst", actor=None)


@router.post("/login")
def login(body: Login, request: Request, response: Response, db=Depends(database)):
    origin = digest(request.client.host if request.client else "local")
    attempt = reserve_attempt(db, origin, 10, "Too many sign-in attempts. Try again in five minutes.")
    user = db.scalar(select(User).where(User.username == body.username))
    if not verify(user.password_hash if user else dummy_hash, body.password.get_secret_value()) or not user:
        audit(db, None, "login.denied", "Credentials rejected")
        db.commit()
        raise HTTPException(401, "Username or password is incorrect.")
    # Serialize session issuance with password reset after expensive hash verification.
    valid = db.execute(
        update(User)
        .where(User.id == user.id, User.password_hash == user.password_hash)
        .values(password_hash=User.password_hash)
    )
    if valid.rowcount != 1:
        raise HTTPException(401, "Credentials changed. Sign in again.")
    now = time.time()
    db.execute(delete(SessionToken).where(SessionToken.expires <= now))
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
def rules(user=Depends(current), db=Depends(scoped_db)):
    return [
        {
            **record(r, "key", "enabled", "threshold"),
            "title": RULES[r.key].title,
            "unit": RULES[r.key].unit,
            "severity": RULES[r.key].severity,
        }
        for r in db.scalars(
            select(WorkspaceRule).where(WorkspaceRule.workspace_id == wid(db)).order_by(WorkspaceRule.key)
        )
    ]


@router.put("/rules/{key}")
def edit_rule(key: str, body: RuleEdit, user=Depends(require("settings.manage")), db=Depends(scoped_db)):
    r = lookup(db, WorkspaceRule, key)
    if key == "protocol_mix" and body.threshold > 100:
        raise HTTPException(422, "A percentage cannot exceed 100.")
    r.enabled, r.threshold = body.enabled, body.threshold
    audit(db, user.id, "rule.update", f"{key} / {body.threshold} / enabled={body.enabled}")
    db.commit()
    return record(r, "key", "enabled", "threshold")


@router.get("/settings")
def settings(user=Depends(manager), db=Depends(scoped_db)):
    return {
        "retention_days": lookup(db, Setting, "retention_days").value,
        "users": [
            dict(row._mapping)
            for row in db.execute(
                select(User.username, Membership.role)
                .join(Membership)
                .where(Membership.workspace_id == wid(db))
                .order_by(User.id)
            )
        ],
        "audit": [
            record(e, "at", "event", "user_id", "detail")
            for e in db.scalars(
                select(Audit).where(Audit.workspace_id == wid(db)).order_by(Audit.id.desc()).limit(50)
            )
        ],
    }


@router.put("/settings/retention")
def retention(body: Retention, user=Depends(require("settings.manage")), db=Depends(scoped_db)):
    lookup(db, Setting, "retention_days").value = body.days
    audit(db, user.id, "retention.configure", f"{body.days} days")
    db.commit()
    return {"retention_days": body.days}


@router.post("/users", status_code=201)
def new_user(body: NewUser, user=Depends(manager), db=Depends(scoped_db)):
    return provision_account(db, body, body.role, actor=user)


def provision_account(db, body: Register, role: str, actor: User | None):
    try:
        added = create_user(db, body.username, body.password.get_secret_value(), "analyst")
        if actor is None:
            audit(db, added.id, "account.register", added.username)
            from .local_labs import signup_lab

            signup_lab(db, added)
        else:
            db.add(Membership(workspace_id=wid(db), user_id=added.id, role=role))
            audit(db, actor.id, "account.create", added.username)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if db.scalar(select(User.id).where(User.username == body.username)) is None:
            raise
        raise HTTPException(409, "Username already exists.") from exc
    return {"username": added.username, "role": role}


class PersonalDetails(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(max_length=100)
    email: str = Field(max_length=254, pattern=r"^$|^[^\s@]+@[^\s@]+\.[^\s@]+$")


@router.get("/me/profile")
def profile(user=Depends(current), db=Depends(database)):
    from .models import Profile
    from .workspaces import memberships

    entry = db.get(Profile, user.id)
    created = db.scalar(
        select(Audit.at)
        .where(Audit.user_id == user.id, Audit.event.in_(["account.register", "account.bootstrap"]))
        .order_by(Audit.id)
        .limit(1)
    )
    return {
        **record(user, "id", "username", "role"),
        "name": entry.name if entry else "",
        "email": entry.email if entry else "",
        "memberships": memberships(user, db),
        "created": created,
        "status": "Active",
    }


@router.put("/me/profile")
def edit_profile(body: PersonalDetails, user=Depends(current), db=Depends(database)):
    from .models import Profile
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert

    insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    values = body.model_dump()
    db.execute(
        insert(Profile)
        .values(user_id=user.id, **values)
        .on_conflict_do_update(index_elements=["user_id"], set_=values)
    )
    audit(db, user.id, "profile.update", "Personal contact details updated")
    db.commit()
    return profile(user, db)
