"""Interactive, OS-administrator-only recovery. No recovery HTTP route."""

import getpass
import os
import sys

from sqlalchemy import delete, select

from .db import Session, audit
from .models import SessionToken, User
from .security import hasher


def elevated():
    if os.name == "nt":
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def recover_admin(username: str) -> None:
    if not elevated() or not sys.stdin.isatty():
        raise SystemExit("Recovery requires an interactive elevated local terminal.")
    first = getpass.getpass("New administrator password (12–256 characters): ")
    if not 12 <= len(first) <= 256:
        raise SystemExit("Password length must be between 12 and 256 characters.")
    if first != getpass.getpass("Confirm new password: "):
        raise SystemExit("Passwords do not match.")
    with Session.begin() as db:
        user = db.scalar(
            select(User).where(User.username == username, User.role == "administrator").with_for_update()
        )
        if not user:
            raise SystemExit("Administrator account not found.")
        user.password_hash = hasher.hash(first)
        db.execute(delete(SessionToken).where(SessionToken.user_id == user.id))
        audit(db, user.id, "account.recover", "Local OS administrator reset password and revoked sessions.")
    print("Password updated and existing sessions revoked.")
