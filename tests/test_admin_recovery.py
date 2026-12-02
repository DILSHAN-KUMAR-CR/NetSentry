import pytest
from netsentry import admin_recovery as recovery
from netsentry.db import Session
from netsentry.models import Audit
from sqlalchemy import select


def interactive(monkeypatch, password):
    monkeypatch.setattr(recovery, "elevated", lambda: True)
    monkeypatch.setattr(recovery.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(recovery.getpass, "getpass", lambda *_: password)


def test_denied_without_elevation(client, monkeypatch):
    monkeypatch.setattr(recovery, "elevated", lambda: False)
    with pytest.raises(SystemExit, match="elevated"):
        recovery.recover_admin("admin")


def test_reset_revokes_and_audits(signed, monkeypatch):
    interactive(monkeypatch, "disposable-replacement")
    recovery.recover_admin("admin")
    assert signed.get("/api/me").status_code == 401
    assert (
        signed.post("/api/login", json={"username": "admin", "password": "test-password-local"}).status_code
        == 401
    )
    assert (
        signed.post(
            "/api/login", json={"username": "admin", "password": "disposable-replacement"}
        ).status_code
        == 200
    )
    with Session() as db:
        row = db.scalar(select(Audit).where(Audit.event == "account.recover"))
        assert row and "disposable" not in row.detail


def test_target_and_length(client, monkeypatch):
    interactive(monkeypatch, "short")
    with pytest.raises(SystemExit, match="length"):
        recovery.recover_admin("admin")
    interactive(monkeypatch, "disposable-replacement")
    with pytest.raises(SystemExit, match="not found"):
        recovery.recover_admin("analyst")


def test_wrong_confirmation_preserves_account(signed, monkeypatch):
    interactive(monkeypatch, "")
    replies = iter(["disposable-password-A", "disposable-password-B"])
    monkeypatch.setattr(recovery.getpass, "getpass", lambda *_: next(replies))
    with pytest.raises(SystemExit, match="match"):
        recovery.recover_admin("admin")
    assert signed.get("/api/me").status_code == 200
    with Session() as db:
        assert db.scalar(select(Audit).where(Audit.event == "account.recover")) is None


def test_cli_reset_preserves_investigation_and_other_sessions(processed, monkeypatch):
    from netsentry.cli import main
    from netsentry.models import Base, SessionToken, User
    from netsentry.security import digest

    client = processed
    admin_session = client.cookies["ns_session"]
    client.cookies.clear()
    assert (
        client.post("/api/login", json={"username": "admin", "password": "test-password-local"}).status_code
        == 200
    )
    second_session = client.cookies["ns_session"]
    client.cookies.clear()
    assert (
        client.post("/api/login", json={"username": "analyst", "password": "test-password-local"}).status_code
        == 200
    )

    def investigation(db):
        return {
            table.name: db.execute(select(table).order_by(*table.primary_key.columns)).all()
            for table in Base.metadata.sorted_tables
            if table.name not in {"users", "audit_events", "sessions", "login_attempts"}
        }

    with Session() as db:
        before = investigation(db)
        users = db.execute(select(User.id, User.username, User.role).order_by(User.id)).all()
        history = db.scalars(select(Audit.id)).all()
    interactive(monkeypatch, "disposable-replacement")
    monkeypatch.setattr(recovery.sys, "argv", ["netsentry", "reset-password", "admin"])
    main()
    assert client.get("/api/me").json()["username"] == "analyst"
    with Session() as db:
        assert db.get(SessionToken, digest(admin_session)) is None
        assert db.get(SessionToken, digest(second_session)) is None
        assert users == db.execute(select(User.id, User.username, User.role).order_by(User.id)).all()
        assert set(history).issubset(db.scalars(select(Audit.id)))
        assert before == investigation(db)


def test_missing_admin_and_noninteractive_reset(client, monkeypatch):
    interactive(monkeypatch, "disposable-replacement")
    with pytest.raises(SystemExit, match="not found"):
        recovery.recover_admin("missing")
    monkeypatch.setattr(recovery.sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit, match="interactive"):
        recovery.recover_admin("admin")
