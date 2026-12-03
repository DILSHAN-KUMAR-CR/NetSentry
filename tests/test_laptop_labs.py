import secrets
import pytest
from filelock import Timeout
from sqlalchemy import select
from netsentry import local_labs
from netsentry.db import Session
from netsentry.models import Workspace, Sensor, Setting
from netsentry.local_labs import enroll_lab
from scripts.live_sensor import Capture


def test_private_signup_and_all_lab_enrollment(client, monkeypatch, tmp_path):
    monkeypatch.setattr(local_labs, "DATA", tmp_path)
    (tmp_path / "laptop-labs.enabled").touch()
    master = secrets.token_bytes(32)
    credential = {"username": "newtest", "password": "sample-password-only"}
    client.post("/api/register", json=credential).raise_for_status()
    client.post("/api/login", json=credential).raise_for_status()
    labs = client.get("/api/workspaces").json()
    assert len(labs) == 1 and labs[0]["name"] == "newtest's lab" and labs[0]["role"] == "administrator"
    extra = client.post("/api/workspaces", json={"name": "New lab"}).json()["id"]
    with Session() as db:
        ids = db.scalars(select(Workspace.id)).all()
        identities = [enroll_lab(db, i, "192.0.2.0/24", master) for i in ids]
        db.commit()
        assert len(set(token for _, token in identities)) == len(ids)
        assert identities == [enroll_lab(db, i, "192.0.2.0/24", master) for i in ids]
        db.commit()
    assert client.get("/api/live/sensors?workspace_id=1").status_code == 403
    assert len(client.get(f"/api/live/sensors?workspace_id={extra}").json()) == 1
    with Session() as db:
        sensor = db.get(Sensor, db.get(Setting, (extra, "managed_laptop_sensor")).value)
        sensor.revoked = True
        db.commit()
        assert enroll_lab(db, extra, "192.0.2.0/24", master) is None


def test_shared_interface_lock_released_after_stop(monkeypatch, tmp_path):
    import scripts.live_sensor as agent
    from scapy import all as scapy

    class Sniffer:
        running = False

        def __init__(self, started_callback, **kw):
            self.ready = started_callback

        def start(self):
            self.running = True
            self.ready()

        def stop(self):
            self.running = False

    monkeypatch.setattr(scapy, "AsyncSniffer", Sniffer)
    monkeypatch.setattr(agent.tempfile, "gettempdir", lambda: str(tmp_path))
    session = {"id": 1, "interface": "fixture", "config": {"protocol": "all", "sample": 1, "buffer": 20}}
    a, b = Capture(), Capture()
    try:
        a.start(session, "192.0.2.0/24")
        with pytest.raises(Timeout):
            b.start(dict(session, id=2), "192.0.2.0/24")
        b.stop()
        a.stop()
        b.start(dict(session, id=2), "192.0.2.0/24")
        assert b.sniffer.running
    finally:
        a.stop()
        b.stop()
