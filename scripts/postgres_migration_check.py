"""Rehearse a populated Phase 2 upgrade on an explicitly empty disposable PostgreSQL database."""

import os
import sys
from pathlib import Path
from alembic import command
from alembic.config import Config
from sqlalchemy import MetaData, create_engine, inspect, select, text
from sqlalchemy.engine import make_url


def run():
    url = make_url(os.environ["NETSENTRY_MIGRATION_TEST_DATABASE"])
    if url.get_backend_name() != "postgresql" or url.database != "netsentry_migration_test":
        raise RuntimeError("Expected a disposable PostgreSQL database named netsentry_migration_test.")
    engine = create_engine(url)
    if inspect(engine).get_table_names():
        raise RuntimeError("The rehearsal requires an empty database.")
    os.environ["DATABASE_URL"] = url.render_as_string(hide_password=False)
    sys.path.insert(0, str(Path("backend").resolve()))
    config = Config("alembic.ini")
    command.upgrade(config, "c82d39ba2104")
    with engine.begin() as db:
        db.execute(text("INSERT INTO roles(name) VALUES ('analyst') ON CONFLICT DO NOTHING"))
        db.execute(
            text(
                "INSERT INTO users (id,username,password_hash,role) VALUES (202,'rehearsal','unused','analyst')"
            )
        )
        db.execute(
            text("INSERT INTO workspace_memberships (user_id,workspace_id,role) VALUES (202,1,'analyst')")
        )
        db.execute(
            text(
                "INSERT INTO incidents (id,title,created,owner_id,workspace_id) VALUES (301,'Migration fixture',1,202,1)"
            )
        )
        db.execute(
            text(
                "INSERT INTO audit_events (id,user_id,workspace_id,at,event,detail) VALUES (401,202,1,1,'fixture','rehearsal')"
            )
        )
    old = MetaData()
    old.reflect(bind=engine)

    def snapshot():
        with engine.connect() as conn:
            return {
                t.name: list(conn.execute(select(t).order_by(*t.primary_key.columns)).tuples())
                for t in old.sorted_tables
                if t.name != "alembic_version"
            }

    before = snapshot()
    command.upgrade(config, "head")
    if before != snapshot():
        raise RuntimeError("Upgrade changed pre-existing rows.")
    command.check(config)
    print(
        f"Populated PostgreSQL migration preserved every row in {len(before)} pre-existing tables; Alembic found no drift."
    )
    engine.dispose()


if __name__ == "__main__":
    run()
