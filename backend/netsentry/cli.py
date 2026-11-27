import argparse
import getpass
import json
import os
import time
from sqlalchemy import delete, func, select
from .accounts import NewUser
from .db import Session, audit
from .models import Capture, Intel, Setting, User
from .security import create_user
from .worker import seed


def main():
    parser = argparse.ArgumentParser(description="NetSentry local administration")
    sub = parser.add_subparsers(dest="action", required=True)
    add = sub.add_parser("create-user")
    add.add_argument("username")
    add.add_argument("--role", choices=["administrator", "analyst"], default="administrator")
    purge = sub.add_parser("retention")
    purge.add_argument("--confirm", action="store_true", help="Permanently remove eligible records")
    args = parser.parse_args()
    with Session() as db:
        seed(db)
        if args.action == "create-user":
            pw = os.getenv("NETSENTRY_NEW_PASSWORD") or getpass.getpass("New password (12+ characters): ")
            body = NewUser(username=args.username, password=pw, role=args.role)
            if db.scalar(select(User).where(User.username == body.username)):
                parser.error("Account already exists")
            u = create_user(db, body.username, pw, body.role)
            audit(db, u.id, "account.bootstrap", u.username)
            db.commit()
            print("Account created.")
        else:
            cutoff = time.time() - db.get(Setting, "retention_days").value * 86400
            eligible = (Capture.created < cutoff) & Capture.status.in_(["complete", "failed"])
            print(
                json.dumps(
                    {
                        "eligible_captures": db.scalar(select(func.count(Capture.id)).where(eligible)),
                        "confirmed": args.confirm,
                    }
                )
            )
            if args.confirm:
                db.execute(delete(Capture).where(eligible))
                db.execute(delete(Intel).where(Intel.at < cutoff))
                audit(db, None, "retention.run", "Local operator confirmed retention")
                db.commit()


if __name__ == "__main__":
    main()
