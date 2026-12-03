import argparse
import getpass
import json
import os
import time
from sqlalchemy import delete, func, select
from .admin_recovery import recover_admin
from .accounts import NewUser
from .db import Session, audit
from .models import Telemetry, TelemetrySignal, Capture, Intel, Setting, User, Membership, Workspace
from .security import create_user
from .worker import seed


def main():
    parser = argparse.ArgumentParser(description="NetSentry local administration")
    sub = parser.add_subparsers(dest="action", required=True)
    add = sub.add_parser("create-user")
    add.add_argument("username")
    add.add_argument("--role", choices=["administrator", "analyst"], default="administrator")
    purge = sub.add_parser("retention")
    for cmd in (add, purge):
        cmd.add_argument("--workspace", type=int, default=1, help="Workspace ID (default: original lab)")
    purge.add_argument("--confirm", action="store_true", help="Permanently remove eligible records")
    sub.add_parser(
        "reset-password", aliases=["reset-admin"], help="Reset an existing administrator password locally"
    ).add_argument("username")
    args = parser.parse_args()
    if args.action in {"reset-password", "reset-admin"}:
        recover_admin(args.username)
        return
    with Session() as db:
        if not db.get(Workspace, args.workspace):
            parser.error("Unknown workspace")
        db.info["workspace_id"] = args.workspace
        seed(db)
        if args.action == "create-user":
            pw = os.getenv("NETSENTRY_NEW_PASSWORD") or getpass.getpass("New password (12+ characters): ")
            body = NewUser(username=args.username, password=pw, role=args.role)
            if db.scalar(select(User).where(User.username == body.username)):
                parser.error("Account already exists")
            u = create_user(db, body.username, pw, body.role)
            db.add(Membership(workspace_id=args.workspace, user_id=u.id, role=body.role))
            audit(db, u.id, "account.bootstrap", u.username)
            db.commit()
            print("Account created.")
        else:
            cutoff = time.time() - db.get(Setting, (args.workspace, "retention_days")).value * 86400
            eligible = (
                (Capture.workspace_id == args.workspace)
                & (Capture.created < cutoff)
                & Capture.status.in_(["complete", "failed"])
            )
            live_eligible = (
                (Telemetry.workspace_id == args.workspace)
                & (Telemetry.source == "sensor")
                & Telemetry.resource.startswith("live:")
                & (Telemetry.observed < cutoff)
                & ~select(TelemetrySignal.id).where(TelemetrySignal.telemetry_id == Telemetry.id).exists()
            )
            print(
                json.dumps(
                    {
                        "eligible_live_records": db.scalar(
                            select(func.count(Telemetry.id)).where(live_eligible)
                        ),
                        "eligible_captures": db.scalar(select(func.count(Capture.id)).where(eligible)),
                        "confirmed": args.confirm,
                    }
                )
            )
            if args.confirm:
                db.execute(delete(Telemetry).where(live_eligible))
                db.execute(delete(Capture).where(eligible))
                db.execute(delete(Intel).where(Intel.workspace_id == args.workspace, Intel.at < cutoff))
                audit(db, None, "retention.run", "Local operator confirmed retention")
                db.commit()


if __name__ == "__main__":
    main()
