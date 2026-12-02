"""Resolve workspace membership on every data request, including direct downloads."""

from .permissions import PERMISSIONS, WorkspaceRole
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from .db import audit, database
from .models import Capture, Membership, User, Workspace
from .security import current
from .worker import seed_workspace

router = APIRouter(prefix="/api")


def access(workspace_id: int | None = Query(None, gt=0), user=Depends(current), db=Depends(database)):
    stmt = select(Membership).where(Membership.user_id == user.id)
    if workspace_id is not None:
        stmt = stmt.where(Membership.workspace_id == workspace_id)
    rows = list(db.scalars(stmt.limit(2)))
    if len(rows) != 1 or "workspace.read" not in PERMISSIONS.get(rows[0].role, set()):
        raise HTTPException(403, "Select an authorized workspace.")
    db.info["workspace_id"] = rows[0].workspace_id
    return rows[0]


def scoped_db(member=Depends(access), db=Depends(database)):
    return db


def require(permission):
    def check(member=Depends(access), user=Depends(current)):
        if permission not in PERMISSIONS.get(member.role, set()):
            raise HTTPException(403, "Workspace permission required.")
        return user

    return check


manager = require("members.manage")


def wid(db):
    return db.info["workspace_id"]


def capture_ids(db):
    return select(Capture.id).where(Capture.workspace_id == wid(db))


class WorkspaceName(BaseModel):
    name: str = Field(min_length=1, max_length=100, pattern=r".*\S.*")


class Grant(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    role: WorkspaceRole = "analyst"


@router.get("/workspaces")
def memberships(user=Depends(current), db=Depends(database)):
    rows = db.execute(
        select(Workspace.id, Workspace.name, Membership.role)
        .join(Membership)
        .where(Membership.user_id == user.id)
        .order_by(Workspace.id)
    )
    return [dict(row._mapping) for row in rows]


@router.post("/workspaces", status_code=201)
def create(body: WorkspaceName, user=Depends(current), db=Depends(database)):
    space = Workspace(name=body.name.strip())
    db.add(space)
    db.flush()
    db.add(Membership(user_id=user.id, workspace_id=space.id, role="administrator"))
    seed_workspace(db, space.id)
    db.info["workspace_id"] = space.id
    audit(db, user.id, "workspace.create", space.name)
    db.commit()
    return {"id": space.id, "name": space.name, "role": "administrator"}


@router.post("/workspace/members", status_code=201)
def grant(body: Grant, user=Depends(manager), db=Depends(scoped_db)):
    lock_admin(db, user)
    target = db.scalar(select(User.id).where(User.username == body.username))
    if target is None:
        raise HTTPException(404, "Account not found.")
    db.add(Membership(workspace_id=wid(db), user_id=target, role=body.role))
    audit(db, user.id, "workspace.member.add", f"{body.username} / {body.role}")
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if db.get(Membership, (wid(db), target)) is None:
            raise
        raise HTTPException(409, "Account is already a member.") from exc
    return {"username": body.username, "role": body.role}


@router.get("/workspace/permissions")
def permissions(member=Depends(access)):
    return {"role": member.role, "permissions": sorted(PERMISSIONS[member.role]), "roles": list(PERMISSIONS)}


@router.get("/workspace/audit")
def events(offset: int = Query(0, ge=0), user=Depends(require("audit.read")), db=Depends(scoped_db)):
    from .models import Audit

    stmt = (
        select(Audit.at, Audit.event, Audit.user_id, Audit.detail)
        .where(Audit.workspace_id == wid(db))
        .order_by(Audit.id.desc())
        .offset(offset)
        .limit(50)
    )
    return [dict(row._mapping) for row in db.execute(stmt)]


class RoleChange(BaseModel):
    role: WorkspaceRole


def editable_member(db, username, actor_id):
    target = db.scalar(
        select(Membership).join(User).where(User.username == username, Membership.workspace_id == wid(db))
    )
    if not target:
        raise HTTPException(404, "Workspace member not found.")
    if target.user_id == actor_id:
        raise HTTPException(409, "A second administrator must change your membership.")
    return target


def lock_admin(db, user):
    # Serialize concurrent changes, then recheck the actor under the lock.
    from sqlalchemy import update

    db.execute(update(Workspace).where(Workspace.id == wid(db)).values(name=Workspace.name))
    role = db.scalar(
        select(Membership.role).where(Membership.workspace_id == wid(db), Membership.user_id == user.id)
    )
    if "members.manage" not in PERMISSIONS.get(role, set()):
        raise HTTPException(403, "Workspace permission required.")


@router.patch("/workspace/members/{username}")
def change_role(username: str, body: RoleChange, user=Depends(manager), db=Depends(scoped_db)):
    lock_admin(db, user)
    member = editable_member(db, username, user.id)
    audit(db, user.id, "workspace.member.role", f"{username}: {member.role} -> {body.role}")
    member.role = body.role
    db.commit()
    return {"role": body.role}


@router.delete("/workspace/members/{username}")
def revoke_member(username: str, user=Depends(manager), db=Depends(scoped_db)):
    lock_admin(db, user)
    db.delete(editable_member(db, username, user.id))
    audit(db, user.id, "workspace.member.revoke", username)
    db.commit()
    return {"revoked": True}
