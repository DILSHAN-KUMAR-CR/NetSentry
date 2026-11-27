import csv
import io
import time
from netsentry.db import Session
from netsentry.models import SessionToken
from netsentry.worker import process_one
from sqlalchemy import select


def upload(client, body):
    return client.post(
        "/api/captures?name=demo.pcap", content=body, headers={"content-type": "application/octet-stream"}
    )


def test_session_boundary(client):
    assert client.get("/api/overview").status_code == 401
    assert (
        client.post(
            "/api/login",
            json={"username": "x", "password": "does-not-exist"},
            headers={"X-NetSentry-Request": ""},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/login",
            json={"username": "x", "password": "wrong"},
            headers={"sec-fetch-site": "cross-site"},
        ).status_code
        == 403
    )
    res = client.post("/api/login", json={"username": "analyst", "password": "test-password-local"})
    assert "HttpOnly" in res.headers["set-cookie"] and "SameSite=strict" in res.headers["set-cookie"]
    assert client.get("/api/settings").status_code == 403
    assert client.put("/api/rules/syn_burst", json={"threshold": 1, "enabled": False}).status_code == 403
    token = client.cookies["ns_session"]
    with Session() as db:
        stored = db.scalar(select(SessionToken))
        assert stored.digest != token
        stored.expires = time.time() - 1
        db.commit()
    assert client.get("/api/me").status_code == 401


def test_rate_limit(client):
    for _ in range(10):
        assert client.post("/api/login", json={"username": "unknown", "password": "bad"}).status_code == 401
    assert client.post("/api/login", json={"username": "unknown", "password": "bad"}).status_code == 429


def test_input_limits_and_failed_atomicity(signed, sample):
    assert upload(signed, b"bad").status_code == 422
    assert upload(signed, b"x" * (16 * 1024 * 1024 + 1)).status_code == 413
    assert upload(signed, sample[:-1]).status_code == 202
    assert process_one()
    assert signed.get("/api/captures").json()[0]["status"] == "failed"
    assert signed.get("/api/flows").json() == []
    assert signed.get("/api/alerts").json() == []


def test_pipeline(processed, sample):
    c = processed
    assert upload(c, sample).status_code == 200
    assert not process_one()
    overview = c.get("/api/overview").json()
    assert (overview["packets"], overview["devices"], overview["open_alerts"], overview["captures"]) == (
        252,
        5,
        6,
        1,
    )
    assert sum(v for _, v in overview["traffic"]) == 252
    assert sum(v for _, v in overview["detections"]) == 6
    assert len(c.get("/api/flows").json()) == 50
    assert len(c.get("/api/flows?offset=50").json()) == 22
    assert len(c.get("/api/devices?q=192.0.2.").json()) == 5
    assert c.get("/api/captures").json()[0]["stats"]["protocols"] == {
        "DNS": 12,
        "TCP": 216,
        "ICMP": 12,
        "HTTP": 12,
    }
    assert c.get("/api/host").json()["bytes_received"] >= 0
    assert len(c.get("/api/alerts?severity=high&q=fanout").json()) == 2


def test_case_management_and_exports(processed):
    c = processed
    aid = c.get("/api/alerts").json()[0]["id"]
    base = f"/api/alerts/{aid}"
    update = {"expected": "open", "status": "acknowledged", "note": "Correlated endpoint logs."}
    assert c.patch(base, json=update).status_code == 200
    assert c.patch(base, json=update).status_code == 409
    body = {"title": "Investigate service checks", "alert_id": aid}
    i = c.post("/api/incidents", json=body).json()["id"]
    assert c.post("/api/incidents", json=body).status_code == 409
    assert len(c.get(f"/api/incidents/{i}").json()["alerts"][0]["history"]) == 2
    for fmt in ["csv", "pdf"]:
        r = c.get(f"/api/reports/{aid}.{fmt}")
        assert r.status_code == 200
        if fmt == "pdf":
            assert r.content.startswith(b"%PDF") and b"%%EOF" in r.content
        else:
            fields = dict(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
            assert fields["Incident"] == str(i) and "Correlated" in fields["Action 1"]
    assert c.get("/api/settings").json()["audit"][0]["event"] == "report.export"


def test_admin_settings_and_log_out(signed):
    assert signed.put("/api/rules/protocol_mix", json={"threshold": 101, "enabled": True}).status_code == 422
    assert signed.put("/api/settings/retention", json={"days": 14}).json()["retention_days"] == 14
    values = {"username": "reviewer", "password": "another-password", "role": "analyst"}
    assert signed.post("/api/users", json=values).status_code == 201
    assert signed.post("/api/users", json=values).status_code == 409
    assert signed.post("/api/logout", json={}).status_code == 200
    assert signed.get("/api/me").status_code == 401


def test_fallback_and_consent(processed, monkeypatch):
    c = processed
    aid = c.get("/api/alerts").json()[0]["id"]
    monkeypatch.delenv("LLM_ENDPOINT", raising=False)
    exp = c.post(f"/api/alerts/{aid}/explain", json={"external": True}).json()
    assert exp["mode"] == "deterministic" and exp["findings"] and exp["hypothesis"]
    assert c.post("/api/intelligence/bad", json={}).status_code == 422
    monkeypatch.setenv("ABUSEIPDB_KEY", "test-mocked-key")
    calls = []

    async def fake(method, url, **kw):
        calls.append(kw)
        return {"data": {"abuseConfidenceScore": 37}}

    monkeypatch.setattr("netsentry.enrichment.get_json", fake)
    for ip, consent in [("192.0.2.3", True), ("8.8.8.8", False)]:
        assert (
            c.post("/api/intelligence/" + ip, json={"external": consent}).json()["source"]
            == "local classification"
        )
    assert not calls
    for source in ["AbuseIPDB", "AbuseIPDB (cached)"]:
        assert c.post("/api/intelligence/8.8.8.8", json={"external": True}).json()["source"] == source
    assert len(calls) == 1
