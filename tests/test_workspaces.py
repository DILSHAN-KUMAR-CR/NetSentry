from fastapi.testclient import TestClient
from sqlalchemy import select
from netsentry.db import Session
from netsentry.main import app
from netsentry.models import Audit, Membership
from netsentry.worker import process_one


def register(client, name):
    credentials = {"username": name, "password": "temporary-phase2-test"}
    assert client.post("/api/register", json=credentials).status_code == 201
    assert client.post("/api/login", json=credentials).status_code == 200


def create(client, name):
    response = client.post("/api/workspaces", json={"name": name})
    assert response.status_code == 201
    return response.json()["id"]


def upload(client, wid, sample):
    response = client.post(
        "/api/captures",
        params={"workspace_id": wid, "name": "lab.pcap"},
        content=sample,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code in (200, 202)
    return response.json()["id"]


def test_two_workspaces_end_to_end(client, sample):
    a = client
    with TestClient(app, headers={"x-netsentry-request": "1"}) as b:
        register(a, "alice")
        register(b, "bob")
        wa = create(a, "Workspace A")
        wb = create(b, "Workspace B")
        assert a.get("/api/workspaces").json() == [{"id": wa, "name": "Workspace A", "role": "administrator"}]
        ca = upload(a, wa, sample)
        cb = upload(b, wb, sample)
        assert ca != cb and upload(a, wa, sample) == ca and upload(b, wb, sample) == cb
        # Same frames; different rule settings must give different worker results.
        assert b.put("/api/rules/port_fanout", json={"threshold": 12, "enabled": False}).status_code == 200
        assert b.put("/api/settings/retention", json={"days": 7}).status_code == 200
        assert process_one() and process_one() and not process_one()
        aa = a.get("/api/alerts").json()
        ab = b.get("/api/alerts").json()
        assert len(aa) == 6 and len(ab) == 4
        assert all(row["capture_id"] == ca for row in aa)
        assert all(row["capture_id"] == cb for row in ab)
        aid, bid = aa[0]["id"], ab[0]["id"]
        ia = a.post("/api/incidents", json={"title": "Alice private case", "alert_id": aid}).json()["id"]
        ib = b.post("/api/incidents", json={"title": "Bob private case", "alert_id": bid}).json()["id"]
        assert [r["id"] for r in a.get("/api/incidents").json()] == [ia]
        assert [r["id"] for r in a.get("/api/captures").json()] == [ca]
        assert {r["capture_id"] for r in a.get("/api/flows").json()} == {ca}
        assert all(r["captures"] == 1 for r in a.get("/api/devices").json())
        assert a.get("/api/overview").json()["incidents"] == 1
        assert a.get(f"/api/captures/{ca}/packets").json()["total"] == 252
        for path in [
            f"captures/{cb}",
            f"captures/{cb}/packets",
            f"alerts/{bid}",
            f"incidents/{ib}",
            f"reports/{bid}.csv",
            f"reports/{bid}.pdf",
        ]:
            assert a.get("/api/" + path).status_code == 404, path
        assert (
            a.patch(f"/api/alerts/{bid}", json={"status": "resolved", "expected": "open"}).status_code == 404
        )
        assert a.post(f"/api/alerts/{bid}/explain", json={"external": True}).status_code == 404
        assert a.post(f"/api/incidents/{ia}/alerts", json={"alert_id": bid}).status_code == 404
        for path in ["settings", "alerts", "devices", "flows", "overview", "rules", "captures", "incidents"]:
            assert a.get("/api/" + path, params={"workspace_id": wb}).status_code == 403
        details = a.get("/api/settings").json()
        assert details["retention_days"] == 30
        assert details["users"] == [{"username": "alice", "role": "administrator"}]
        assert all("Bob" not in row["detail"] for row in details["audit"])
        assert not any(row["event"] == "rule.update" for row in details["audit"])
        with Session() as db:
            for row in db.scalars(select(Audit).where(Audit.event == "capture.complete")):
                assert (row.workspace_id, row.detail.split(";")[0]) in [
                    (wa, f"Capture {ca}"),
                    (wb, f"Capture {cb}"),
                ]


def test_membership_selection_and_role_boundary(signed):
    a = signed
    second = create(a, "Second")
    assert a.get("/api/overview").status_code == 403
    assert a.get("/api/overview", params={"workspace_id": second}).status_code == 200
    with TestClient(app, headers={"x-netsentry-request": "1"}) as b:
        register(b, "newcomer")
        assert b.get("/api/workspaces").json() == []
        assert b.get("/api/overview", params={"workspace_id": second}).status_code == 403
        assert (
            a.post(
                "/api/workspace/members", params={"workspace_id": second}, json={"username": "newcomer"}
            ).status_code
            == 201
        )
        assert b.get("/api/workspaces").json() == [{"id": second, "name": "Second", "role": "analyst"}]
        assert b.get("/api/overview").status_code == 200
        assert b.get("/api/settings").status_code == 403
        assert b.get("/api/overview?workspace_id=1").status_code == 403
        assert b.post("/api/workspace/members", json={"username": "analyst"}).status_code == 403
        with Session.begin() as db:
            member = db.scalar(
                select(Membership).where(Membership.workspace_id == second, Membership.role == "analyst")
            )
            db.delete(member)
        assert b.get(f"/api/overview?workspace_id={second}").status_code == 403
