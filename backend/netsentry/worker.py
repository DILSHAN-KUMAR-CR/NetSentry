import logging
import time
from sqlalchemy import insert, select, update
from filelock import FileLock
from .config import DATA
from .db import Session, audit
from .models import Alert, Capture, Device, Flow, Rule, Setting
from .packets import CaptureError, parse
from .rules import RULES, detect

log=logging.getLogger("netsentry.worker")

def seed(db):
    for key,definition in RULES.items():
        if not db.get(Rule,key):
            db.add(Rule(key=key,threshold=definition.threshold,enabled=True))
    if not db.get(Setting,"retention_days"):
        db.add(Setting(key="retention_days",value=30))
    db.commit()

def process_one():
    with Session() as db:
        job=db.scalar(select(Capture).where(Capture.status=="queued").order_by(Capture.id).limit(1))
        if job is None:
            return False
        job.status="processing"
        db.commit()
        path=DATA/job.file_key
        try:
            result=parse(path)
            settings={r.key:(r.threshold,r.enabled) for r in db.scalars(select(Rule))}
            alerts=detect(result.windows,settings)
            for model,rows in [(Device,list(result.devices.values())),(Flow,list(result.flows.values())),(Alert,alerts)]:
                for offset in range(0,len(rows),500):
                    db.execute(insert(model),[dict(capture_id=job.id,**r) for r in rows[offset:offset+500]])
            job.status="complete"
            job.stats=result.stats()
            audit(db,job.uploader,"capture.complete",f"Capture {job.id}; {len(alerts)} signals")
            db.commit()
        except Exception as exc:
            db.rollback()
            job.status="failed"
            job.error=str(exc) if isinstance(exc,CaptureError) else "Analysis failed. Review the worker log."
            log.exception("Analysis failed for capture %s",job.id)
            db.commit()
        finally:
            path.unlink(missing_ok=True)
        return True

def recover():
    with Session() as db:
        db.execute(update(Capture).where(Capture.status=="processing").values(status="queued"))
        seed(db)
        for key in db.scalars(select(Capture.file_key).where(Capture.status.in_(["complete","failed"]))):
            (DATA/key).unlink(missing_ok=True)
        active=set(db.scalars(select(Capture.file_key).where(Capture.status=="queued")))
        for path in DATA.glob("*.spool"):
            if path.name not in active and path.stat().st_mtime<time.time()-3600:
                path.unlink(missing_ok=True)

def main():
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(name)s %(message)s')
    with FileLock(str(DATA/"worker.lock"),timeout=0):
        recover()
        while True:
            (DATA/"worker.heartbeat").touch()
            if not process_one():
                time.sleep(0.7)

if __name__=="__main__":
    main()

