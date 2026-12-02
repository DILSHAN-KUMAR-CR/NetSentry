import pytest
from netsentry.models import Membership
from netsentry.db import Session
from sqlalchemy import select


@pytest.mark.parametrize(
    "role,upload,triage,export,audit",
    [
        ("viewer", False, False, False, False),
        ("auditor", False, False, True, True),
        ("junior", False, True, False, False),
        ("analyst", True, True, True, False),
    ],
)
def test_role_permissions(processed, role, upload, triage, export, audit):
    client = processed
    aid = client.get("/api/alerts").json()[0]["id"]
    assert client.patch("/api/workspace/members/analyst", json={"role": role}).status_code == 200
    client.post("/api/logout", json={})
    client.post("/api/login", json={"username": "analyst", "password": "test-password-local"})
    assert client.get("/api/overview").status_code == 200
    assert (
        client.post(
            "/api/captures?name=test", content=b"", headers={"content-type": "application/octet-stream"}
        ).status_code
        != 403
    ) == upload
    assert (
        client.patch(f"/api/alerts/{aid}", json={"expected": "open", "status": "acknowledged"}).status_code
        == 200
    ) == triage
    assert (client.get(f"/api/reports/{aid}.csv").status_code == 200) == export
    assert (client.get("/api/workspace/audit").status_code == 200) == audit
    assert client.request("DELETE", "/api/workspace/members/admin", json={}).status_code == 403


def test_revoke_preserves_account_and_audits(signed):
    assert signed.request("DELETE", "/api/workspace/members/admin", json={}).status_code == 409
    assert signed.request("DELETE", "/api/workspace/members/analyst", json={}).status_code == 200
    assert signed.get("/api/workspace/audit").json()[0]["event"] == "workspace.member.revoke"
    with Session() as db:
        assert len(list(db.scalars(select(Membership)))) == 1
