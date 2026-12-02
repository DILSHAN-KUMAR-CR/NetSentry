import hashlib
import secrets
import time
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from fastapi import Depends, HTTPException, Request
from .db import database
from .models import Role, SessionToken, User

hasher = PasswordHasher(memory_cost=32768, time_cost=3, parallelism=2)
dummy_hash = hasher.hash(secrets.token_urlsafe(32))


def verify(stored, password):
    try:
        return hasher.verify(stored, password)
    except VerifyMismatchError:
        return False


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def current(request: Request, db=Depends(database)):
    token = db.get(SessionToken, digest(request.cookies.get("ns_session", "")))
    if token is None or token.expires <= time.time():
        raise HTTPException(401, "Sign in to your workspace.")
    return db.get(User, token.user_id)


def admin(user=Depends(current)):
    if user.role != "administrator":
        raise HTTPException(403, "Administrator access required.")
    return user


def create_user(db, username, password, role):
    if not db.get(Role, role):
        insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
        db.execute(insert(Role).values(name=role).on_conflict_do_nothing(index_elements=["name"]))
    user = User(username=username, password_hash=hasher.hash(password), role=role)
    db.add(user)
    db.flush()
    return user
