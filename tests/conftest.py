# ruff: noqa: E402 -- isolate database configuration before importing the application.
import os
import tempfile
from pathlib import Path

os.environ["NETSENTRY_DATA"] = tempfile.mkdtemp(prefix="netsentry-test-")
# PostgreSQL runs must target a disposable, explicitly named test database.
test_url = os.getenv("NETSENTRY_TEST_DATABASE")
if test_url and not test_url.endswith("/netsentry_test"):
    raise RuntimeError("Use a disposable database named netsentry_test")
os.environ["DATABASE_URL"] = (
    test_url or "sqlite:///" + (Path(os.environ["NETSENTRY_DATA"]) / "test.db").as_posix()
)
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from netsentry.db import Session, engine
from netsentry.main import app
from netsentry.models import Base, Workspace, Membership
from netsentry.security import create_user
from netsentry.worker import seed


@pytest.fixture(scope="session", autouse=True)
def migrate():
    command.upgrade(Config("alembic.ini"), "head")
    yield


@pytest.fixture
def client():
    from sqlalchemy import delete

    with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            conn.execute(delete(table))
    with Session() as db:
        db.add(Workspace(id=1, name="Legacy lab"))
        db.flush()
        seed(db)
        admin = create_user(db, "admin", "test-password-local", "administrator")
        analyst = create_user(db, "analyst", "test-password-local", "analyst")
        db.add_all([Membership(workspace_id=1, user_id=u.id, role=u.role) for u in (admin, analyst)])
        db.commit()
    with TestClient(app, headers={"X-NetSentry-Request": "1"}) as c:
        yield c


@pytest.fixture
def signed(client):
    assert (
        client.post("/api/login", json={"username": "admin", "password": "test-password-local"}).status_code
        == 200
    )
    return client


@pytest.fixture
def sample():
    return Path("datasets/observatory.pcap").read_bytes()


@pytest.fixture
def processed(signed, sample):
    from netsentry.worker import process_one

    res = signed.post(
        "/api/captures?name=observatory.pcap",
        content=sample,
        headers={"content-type": "application/octet-stream"},
    )
    assert res.status_code == 202
    assert process_one()
    return signed
