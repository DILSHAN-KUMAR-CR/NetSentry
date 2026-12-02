"""Read-only verification that an upgrade preserved every Phase 2 record."""

import argparse
from contextlib import closing
from pathlib import Path
import sqlite3

HEAD = "cf13c441bcf4"


def verify(before, after, before_revision="c82d39ba2104", after_revision=HEAD):
    with closing(sqlite3.connect(Path(after).resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("ATTACH DATABASE ? AS original", (Path(before).resolve().as_uri() + "?mode=ro",))
        for schema, revision in [("original", before_revision), ("main", after_revision)]:
            if db.execute(f"SELECT version_num FROM {schema}.alembic_version").fetchone() != (revision,):
                raise ValueError("Unexpected revision in " + schema)
            if (
                db.execute(f"PRAGMA {schema}.integrity_check").fetchone() != ("ok",)
                or db.execute(f"PRAGMA {schema}.foreign_key_check").fetchone()
            ):
                raise ValueError("Integrity check failed in " + schema)
        tables = list(
            db.execute(
                "SELECT name FROM original.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name!='alembic_version'"
            )
        )
        for (name,) in tables:
            quoted = '"' + name.replace('"', '""') + '"'
            cols = ", ".join(
                '"' + c[1].replace('"', '""') + '"'
                for c in db.execute(f"PRAGMA original.table_info({quoted})")
            )
            old = f"SELECT {cols} FROM original.{quoted}"
            new = f"SELECT {cols} FROM main.{quoted}"
            if (
                db.execute(old + " EXCEPT " + new + " LIMIT 1").fetchone()
                or db.execute(new + " EXCEPT " + old + " LIMIT 1").fetchone()
            ):
                raise ValueError("Record mismatch in " + name)
        print(
            f"Verified {len(tables)} original tables, preserved identifiers and relationships, integrity and revision {after_revision}."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--before-revision", default="c82d39ba2104")
    parser.add_argument("--after-revision", default=HEAD)
    args = parser.parse_args()
    verify(args.before, args.after, args.before_revision, args.after_revision)
