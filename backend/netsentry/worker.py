import logging
import time
from sqlalchemy import insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from filelock import FileLock
from .logging_setup import configure
from .config import DATA
from .db import Session, audit
from .models import Alert, Capture, Device, Flow, Rule, Setting, PacketSample, WorkspaceRule
from .packets import CaptureError, parse
from .rules import RULES, detect

log = logging.getLogger("netsentry.worker")


def seed(db):
    create = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    rows = [{"key": k, "threshold": v.threshold, "enabled": True} for k, v in RULES.items()]
    db.execute(create(Rule).values(rows).on_conflict_do_nothing(index_elements=["key"]))
    seed_workspace(db, 1)
    db.commit()


def seed_workspace(db, workspace_id):
    create = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    rows = [
        {"workspace_id": workspace_id, "key": k, "threshold": v.threshold, "enabled": True}
        for k, v in RULES.items()
    ]
    db.execute(
        create(WorkspaceRule).values(rows).on_conflict_do_nothing(index_elements=["workspace_id", "key"])
    )
    db.execute(
        create(Setting)
        .values(workspace_id=workspace_id, key="retention_days", value=30)
        .on_conflict_do_nothing(index_elements=["workspace_id", "key"])
    )


def process_one():
    with Session() as db:
        job = db.scalar(select(Capture).where(Capture.status == "queued").order_by(Capture.id).limit(1))
        if job is None:
            return False
        db.info["workspace_id"] = job.workspace_id
        job.status = "processing"
        db.commit()
        path = DATA / job.file_key
        try:
            result = parse(path)
            settings = {
                r.key: (r.threshold, r.enabled)
                for r in db.scalars(
                    select(WorkspaceRule).where(WorkspaceRule.workspace_id == job.workspace_id)
                )
            }
            alerts = detect(result.windows, settings)
            for model, rows in [
                (Device, list(result.devices.values())),
                (Flow, list(result.flows.values())),
                (Alert, alerts),
            ]:
                for offset in range(0, len(rows), 500):
                    db.execute(
                        insert(model), [dict(capture_id=job.id, **r) for r in rows[offset : offset + 500]]
                    )
            db.add(PacketSample(capture_id=job.id, headers=result.headers))
            job.status = "complete"
            job.stats = result.stats()
            audit(db, job.uploader, "capture.complete", f"Capture {job.id}; {len(alerts)} signals")
            db.commit()
        except Exception as exc:
            db.rollback()
            job.status = "failed"
            job.error = (
                str(exc) if isinstance(exc, CaptureError) else "Analysis failed. Review the worker log."
            )
            log.exception("Analysis failed for capture %s", job.id)
            db.commit()
        # Preserve the source if persisting the final job state itself failed.
        path.unlink(missing_ok=True)
        return True


def recover():
    with Session() as db:
        db.execute(update(Capture).where(Capture.status == "processing").values(status="queued"))
        seed(db)
        for key in db.scalars(select(Capture.file_key).where(Capture.status.in_(["complete", "failed"]))):
            (DATA / key).unlink(missing_ok=True)
        active = set(db.scalars(select(Capture.file_key).where(Capture.status == "queued")))
        for path in DATA.glob("*.spool"):
            if path.name not in active and path.stat().st_mtime < time.time() - 3600:
                path.unlink(missing_ok=True)


def main():
    configure()
    with FileLock(str(DATA / "worker.lock"), timeout=0):
        recover()
        while True:
            (DATA / "worker.heartbeat").touch()
            if not process_one():
                time.sleep(0.7)


if __name__ == "__main__":
    main()
