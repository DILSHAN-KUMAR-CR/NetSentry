"""Compare a Phase 1 SQLite snapshot with a freshly migrated database, read-only."""

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path


def identifier(name):
    return '"' + name.replace('"', '""') + '"'


def verify(before: Path, after: Path):
    with closing(sqlite3.connect(after.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("ATTACH DATABASE ? AS original", (before.resolve().as_uri() + "?mode=ro",))
        if db.execute("SELECT version_num FROM original.alembic_version").fetchone() != ("e31716022c61",):
            raise ValueError("Expected the Phase 1 backup")
        if db.execute("SELECT version_num FROM main.alembic_version").fetchone() != ("c82d39ba2104",):
            raise ValueError("Unexpected migration revision")
        if (
            db.execute("PRAGMA main.integrity_check").fetchone() != ("ok",)
            or db.execute("PRAGMA main.foreign_key_check").fetchone()
        ):
            raise ValueError("Database integrity check failed")
        tables = db.execute(
            "SELECT name FROM original.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'alembic_version'"
        ).fetchall()
        for (name,) in tables:
            table = identifier(name)
            cols = ", ".join(
                identifier(r[1]) for r in db.execute("PRAGMA original.table_info(" + table + ")")
            )
            old = f"SELECT {cols} FROM original.{table}"
            new = f"SELECT {cols} FROM main.{table}"
            if (
                db.execute(old + " EXCEPT " + new + " LIMIT 1").fetchone()
                or db.execute(new + " EXCEPT " + old + " LIMIT 1").fetchone()
            ):
                raise ValueError("Record mismatch in " + name)
        if db.execute("SELECT id,name FROM workspaces").fetchall() != [(1, "Legacy lab")]:
            raise ValueError("Incorrect initial workspace")
        for table in ("captures", "incidents", "settings", "intel", "audit_events"):
            if db.execute(f"SELECT 1 FROM main.{table} WHERE workspace_id IS NOT 1 LIMIT 1").fetchone():
                raise ValueError("Incorrect legacy ownership in " + table)
        for old, new in [
            (
                "SELECT 1,id,role FROM original.users",
                "SELECT workspace_id,user_id,role FROM workspace_memberships",
            ),
            (
                "SELECT 1,key,threshold,enabled FROM original.rules",
                "SELECT workspace_id,key,threshold,enabled FROM workspace_rules",
            ),
        ]:
            if db.execute(old + " EXCEPT " + new).fetchone() or db.execute(new + " EXCEPT " + old).fetchone():
                raise ValueError("Backfill mismatch")
        print(
            f"Verified all original columns across {len(tables)} tables, memberships, rules and foreign keys."
        )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    args = p.parse_args()
    verify(args.before, args.after)
