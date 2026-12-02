from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from .config import DATABASE
from .models import Audit

engine = create_engine(
    DATABASE,
    pool_pre_ping=True,
    **(
        {"connect_args": {"check_same_thread": False, "timeout": 30}} if DATABASE.startswith("sqlite") else {}
    ),
)
if engine.dialect.name == "sqlite":

    @event.listens_for(engine, "connect")
    def sqlite_setup(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")


Session = sessionmaker(bind=engine, expire_on_commit=False)


def database():
    with Session() as db:
        yield db


def audit(db, user_id, event, detail=""):
    db.add(Audit(workspace_id=db.info.get("workspace_id"), user_id=user_id, event=event, detail=detail))
