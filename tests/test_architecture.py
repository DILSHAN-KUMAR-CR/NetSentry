import pytest
from fastapi import HTTPException
from netsentry.architecture import bounds


@pytest.mark.parametrize(
    "value",
    ["", "bad-host", "10.0.0.1/24", "192.0.2.5-192.0.2.1", "::1-127.0.0.1", "fe80::1%eth0", "2001:db8::/129"],
)
def test_bad_target(value):
    with pytest.raises(HTTPException) as err:
        bounds(value)
    assert err.value.status_code == 422


def test_scope_is_separate_and_workspace_owned(processed):
    c = processed
    assert c.get("/api/architecture").json()["stats"]["connections"] > 0
    asset = c.post("/api/assets", json={"name": "Lab", "network": "192.0.2.0/24"}).json()["id"]
    body = {"asset_id": asset, "target": "192.0.2.2-192.0.2.8"}

    def analyze():
        return c.post("/api/architecture/analyze", json=body)

    assert analyze().status_code == 403
    url = f"/api/architecture/scopes/{asset}"
    assert c.put(url, json={"approved": True, "category": "router"}).status_code == 422
    c.put(url, json={"approved": True}).raise_for_status()
    assert analyze().status_code == 200
    body["target"] = "192.0.2.0/23"
    assert analyze().status_code == 403
    body["target"] = "bad"
    assert analyze().status_code == 422
    assert c.get("/api/workspace/audit").json()[0]["event"] == "architecture.analysis.denied"
    other = c.post("/api/workspaces", json={"name": "Other"}).json()["id"]
    assert c.get(f"/api/architecture?workspace_id={other}").json()["nodes"] == []
    assert c.get(f"/api/architecture/scopes?workspace_id={other}").json()["assets"] == []
    assert c.put(url + f"?workspace_id={other}", json={"approved": True}).status_code == 404
    body["target"] = "192.0.2.1"
    assert c.post(f"/api/architecture/analyze?workspace_id={other}", json=body).status_code == 404
    c.put(url + "?workspace_id=1", json={"approved": False}).raise_for_status()
    assert c.post("/api/architecture/analyze?workspace_id=1", json=body).status_code == 403


def test_real_topology_and_roles(signed):
    c = signed
    a = c.post("/api/assets", json={"name": "Lab IPv6", "network": "2001:db8::/64"}).json()["id"]
    assert c.get("/api/architecture").json()["nodes"] == []
    c.put(f"/api/architecture/scopes/{a}", json={"approved": True}).raise_for_status()
    s = c.post(
        "/api/sensors", json={"name": "Tap", "asset_id": a, "live": True, "interface": "fixture"}
    ).json()
    event = {"event_id": "e", "observed": 120, "src": "2001:db8::2", "dst": "2001:db8::3", "protocol": "TCP"}
    from fastapi.testclient import TestClient
    from netsentry.main import app

    with TestClient(app, headers={"X-NetSentry-Request": "1"}) as agent:
        token = agent.post(
            "/api/sensor/exchange", headers={"Authorization": "Bearer " + s["token"]}, json={}
        ).json()["token"]
    h = {"Authorization": "Bearer " + token}
    c.post("/api/sensor/heartbeat", headers=h, json={"version": "fixture"}).raise_for_status()
    c.post("/api/sensor/telemetry", headers=h, json={"events": [event]}).raise_for_status()
    g = c.get("/api/architecture").json()
    assert g["stats"] == dict(
        devices=2,
        connections=1,
        subnets=1,
        sensors=1,
        healthy_sensors=1,
        online=1,
        warning=0,
        offline=0,
        unknown=2,
    )
    assert sum(e["kind"] == "association" for e in g["links"]) == 2
    body = {"target": "2001:db8::2", "asset_id": a}
    result = c.post("/api/architecture/analyze", json=body).json()
    assert result["stats"]["devices"] == 1 and result["stats"]["connections"] == 0
    c.patch("/api/workspace/members/analyst", json={"role": "viewer"}).raise_for_status()
    c.post("/api/logout", json={})
    c.post("/api/login", json={"username": "analyst", "password": "test-password-local"})
    assert c.get("/api/architecture").status_code == 200
    assert c.post("/api/architecture/analyze", json=body).status_code == 403
    assert c.put(f"/api/architecture/scopes/{a}", json={"approved": True}).status_code == 403


def test_analysis_rate_limit(signed):
    body = {"target": "bad", "asset_id": 1}
    for _ in range(12):
        assert signed.post("/api/architecture/analyze", json=body).status_code == 422
    assert signed.post("/api/architecture/analyze", json=body).status_code == 429


def test_profile_self_only(client):
    assert client.get("/api/me/profile").status_code == 401
    client.post("/api/login", json={"username": "admin", "password": "test-password-local"})
    values = {"name": "Alex", "email": "alex@example.invalid"}
    for extra in [{"user_id": 2}, {"role": "administrator"}, {"email": "bad"}]:
        assert client.put("/api/me/profile", json={**values, **extra}).status_code == 422
    profile = client.put("/api/me/profile", json=values).json()
    assert profile["name"] == "Alex" and profile["memberships"][0]["name"] == "Legacy lab"
    assert set(profile) == {"id", "name", "email", "username", "role", "memberships", "created", "status"}
    client.post("/api/logout", json={})
    client.post("/api/login", json={"username": "analyst", "password": "test-password-local"})
    assert client.get("/api/me/profile?user_id=" + str(profile["id"])).json()["email"] == ""


def test_export_rechecks_scope_and_role(signed):
    c = signed
    asset = c.post("/api/assets", json={"name": "Lab", "network": "192.0.2.0/24"}).json()["id"]
    scope = f"/api/architecture/scopes/{asset}"
    target = {"asset_id": asset, "target": "192.0.2.12"}
    c.put(scope, json={"approved": True}).raise_for_status()
    c.post("/api/architecture/analyze", json=target).raise_for_status()
    c.put(scope, json={"approved": False}).raise_for_status()
    assert c.post("/api/architecture/export", json=target).status_code == 403
    assert (
        c.post(
            "/api/architecture/export", content="null", headers={"Content-Type": "application/json"}
        ).status_code
        == 200
    )
    assert c.get("/api/workspace/audit").json()[0]["event"] == "architecture.export"
    c.patch("/api/workspace/members/analyst", json={"role": "viewer"}).raise_for_status()
    c.post("/api/logout", json={})
    c.post("/api/login", json={"username": "analyst", "password": "test-password-local"})
    assert c.post("/api/architecture/export", json=target).status_code == 403
