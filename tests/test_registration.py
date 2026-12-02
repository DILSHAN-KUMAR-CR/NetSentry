from concurrent.futures import ThreadPoolExecutor
import time

import pytest
from sqlalchemy import func, select, update

from netsentry.db import Session
from netsentry.models import Audit, LoginAttempt, User
from netsentry.security import verify


def credentials(username="student"):
    return {"username": username, "password": "disposable-test-password"}


def test_register_then_sign_in_and_out(client):
    body = credentials()
    res = client.post("/api/register", json=body)
    assert res.status_code == 201
    assert res.json() == {"username": "student", "role": "analyst"}
    assert "set-cookie" not in res.headers
    assert client.get("/api/me").status_code == 401
    with Session() as db:
        user = db.scalar(select(User).where(User.username == "student"))
        assert user.password_hash.startswith("$argon2id$") and verify(user.password_hash, body["password"])
        event = db.scalar(select(Audit).where(Audit.event == "account.register"))
        assert event.user_id == user.id and event.detail == "student"
    assert client.post("/api/login", json=body).status_code == 200
    assert client.get("/api/overview").status_code == 403
    assert client.get("/api/workspaces").json() == []
    # An explicit administrator grant opens the workspace to this account.
    with Session.begin() as db:
        from netsentry.models import Membership

        db.add(Membership(workspace_id=1, user_id=user.id, role="analyst"))
    assert client.get("/api/overview").status_code == 200
    assert client.get("/api/settings").status_code == 403
    assert (
        client.post("/api/users", json={**credentials("other"), "role": "administrator"}).status_code == 403
    )
    assert client.post("/api/logout", json={}).status_code == 200
    assert client.get("/api/overview").status_code == 401


def test_registration_is_atomic_on_duplicate(client):
    for name, expected in [("admin", 409), ("new", 201), ("new", 409)]:
        assert client.post("/api/register", json=credentials(name)).status_code == expected
    with Session() as db:
        assert db.scalar(select(func.count(User.id))) == 3
        assert db.scalar(select(func.count(Audit.id)).where(Audit.event == "account.register")) == 1
        admin = db.scalar(select(User).where(User.username == "admin"))
        assert admin.role == "administrator" and verify(admin.password_hash, "test-password-local")


@pytest.mark.parametrize(
    "changes", [{"username": "bad space"}, {"password": "short"}, {"role": "administrator"}]
)
def test_registration_validation(client, changes):
    res = client.post("/api/register", json={**credentials(), **changes})
    assert res.status_code == 422
    with Session() as db:
        assert db.scalar(select(func.count(User.id))) == 2
        assert db.scalar(select(func.count(Audit.id)).where(Audit.event == "account.register")) == 0


def test_registration_window_and_separate_login_budget(client):
    for _ in range(5):
        assert client.post("/api/register", json=credentials("admin")).status_code == 409
    res = client.post("/api/register", json=credentials())
    assert res.status_code == 429 and res.headers["retry-after"] == "300"
    assert (
        client.post("/api/login", json={"username": "admin", "password": "test-password-local"}).status_code
        == 200
    )
    with Session.begin() as db:
        db.execute(update(LoginAttempt).values(at=time.time() - 301))
    assert client.post("/api/register", json=credentials()).status_code == 201


def test_simultaneous_registrations_respect_limit(client):
    with ThreadPoolExecutor(max_workers=7) as pool:
        results = list(
            pool.map(
                lambda i: client.post("/api/register", json=credentials(f"student{i}")).status_code, range(7)
            )
        )
    assert sorted(results) == [201] * 5 + [429] * 2


def test_anonymous_routes_and_mutation_guard(client):
    for path in [
        "overview",
        "captures",
        "captures/1/packets",
        "flows",
        "devices",
        "alerts",
        "incidents",
        "settings",
        "rules",
        "host",
    ]:
        assert client.get("/api/" + path).status_code == 401, path
    assert client.post("/api/users", json=credentials()).status_code == 401
    res = client.post("/api/register", json=credentials(), headers={"X-NetSentry-Request": "0"})
    assert res.status_code == 403
