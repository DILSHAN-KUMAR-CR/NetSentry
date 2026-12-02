from pathlib import Path
import os
import shutil
import sqlite3
import subprocess
import sys

from scripts.verify_workspace_migration import verify


def test_populated_phase1_upgrade(tmp_path):
    original = tmp_path / "before.db"
    working = tmp_path / "after.db"

    def migrate(path, rev):
        env = {
            **os.environ,
            "PYTHONPATH": str(Path("backend").resolve()),
            "NETSENTRY_DATA": str(tmp_path),
            "DATABASE_URL": "sqlite:///" + path.as_posix(),
        }
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", rev], env=env, check=True)

    migrate(original, "e31716022c61")
    with sqlite3.connect(original) as c:
        c.executescript("""
            INSERT INTO roles VALUES ('administrator');
            INSERT INTO users VALUES(24,'migrated','test-hash','administrator');
            INSERT INTO rules(key,threshold,enabled) VALUES('syn_burst',77,0);
            INSERT INTO incidents (id,title,created,owner_id) VALUES (19,'case',1,24);
            INSERT INTO captures (id,name,digest,file_key,size,created,uploader,status,stats) VALUES (32,'fixture','test','spool',32,1,24,'complete','{}');
            INSERT INTO alerts(id,capture_id,rule,timestamp,severity,confidence,subject,summary,evidence,recommendation,status,incident_id)
            VALUES(57,32,'syn_burst',2,'low','low','subject','summary','{}','review','open',19);
            INSERT INTO analyst_actions(id,alert_id,user_id,at,message) VALUES(7,57,24,3,'reviewed');
            INSERT INTO packet_samples(capture_id,headers) VALUES(32,'[]');
            INSERT INTO audit_events(id,user_id,at,event,detail) VALUES(99,24,3,'legacy','detail');
        """)
    c.close()
    shutil.copyfile(original, working)
    migrate(working, "c82d39ba2104")
    verify(original, working)
    with sqlite3.connect(working) as c:
        assert "status IN" in c.execute("SELECT sql FROM sqlite_master WHERE name='captures'").fetchone()[0]
    c.close()
