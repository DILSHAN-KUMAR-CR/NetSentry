import io
import time
import zipfile
from fastapi.testclient import TestClient
from netsentry.main import app
from netsentry.cloud import normalize
from netsentry import cloud
import pytest


def test_assets_sensor_and_telemetry(signed):
    c = signed
    a = c.post("/api/assets", json={"name": "Lab", "network": "192.0.2.0/24"}).json()["id"]
    b = c.post("/api/assets", json={"name": "Server", "network": "192.0.2.8"}).json()["id"]
    assert c.get(f"/api/assets/{a}/topology").json()[0]["id"] == b
    assert c.post("/api/assets", json={"name": "bad", "network": "not-an-address"}).status_code == 422
    assert c.post("/api/assets", json={"name": "v6", "network": "2001:db8::/48"}).status_code == 201
    s = c.post("/api/sensors", json={"name": "sensor", "asset_id": a}).json()
    path = f"/api/sensors/{s['id']}"
    assert s["status"] == "pending" and "token" not in c.get("/api/sensors").json()[0]
    assert c.post("/api/sensor/heartbeat", json={"version": "1"}).status_code == 401
    from fastapi.testclient import TestClient
    from netsentry.main import app

    with TestClient(app, headers={"X-NetSentry-Request": "1"}) as agent:
        token = agent.post(
            "/api/sensor/exchange", headers={"Authorization": "Bearer " + s["token"]}, json={}
        ).json()["token"]
    h = {"Authorization": "Bearer " + token}
    assert c.post("/api/sensor/heartbeat", headers=h, json={"version": "1"}).status_code == 200
    assert c.get("/api/sensors").json()[0]["status"] == "online"
    c.post(
        "/api/indicators",
        json={
            "kind": "ip",
            "value": "192.0.2.8",
            "source": "fixture",
            "expires": time.time() + 3600,
            "confidence": 60,
        },
    ).raise_for_status()
    e = {
        "event_id": "record-1",
        "src": "192.0.2.8",
        "dst": "198.51.100.10",
        "protocol": "TCP",
        "observed": 100,
    }
    assert c.post("/api/sensor/telemetry", headers=h, json={"events": [e]}).status_code == 403
    c.patch(path, json={"interface": "fixture", "live": True}).raise_for_status()
    assert c.post("/api/sensor/telemetry", headers=h, json={"events": [e]}).json()["accepted"] == 1
    assert c.post("/api/sensor/telemetry", headers=h, json={"events": [e]}).json()["duplicates"] == 1
    ev = c.get("/api/telemetry").json()[0]["evidence"]
    assert ev["long_dns_label"]["state"] == "unsupported" and ev["ip_indicator"]["state"] == "matched"
    assert (
        c.post("/api/sensor/telemetry", headers=h, json={"events": [dict(e, src="10.0.0.1")]}).status_code
        == 422
    )
    other = c.post("/api/workspaces", json={"name": "other"}).json()["id"]
    assert c.get(f"/api/telemetry?workspace_id={other}").json() == []
    assert c.post(path + f"/rotate?workspace_id={other}", json={}).status_code == 404
    rotated = c.post(path + "/rotate?workspace_id=1", json={}).json()["token"]
    assert c.post("/api/sensor/heartbeat", json={"version": "1"}, headers=h).status_code == 401
    assert c.post(path + "/revoke?workspace_id=1", json={}).status_code == 200
    assert (
        c.post(
            "/api/sensor/heartbeat", json={"version": "1"}, headers={"Authorization": "Bearer " + rotated}
        ).status_code
        == 401
    )


def test_knowledge_acl_history_and_version(signed):
    d = signed.post(
        "/api/knowledge/documents?name=guide.md",
        content=b"Outage triage: verify DNS configuration.",
        headers={"Content-Type": "application/octet-stream"},
    ).json()
    k = d["id"]
    with TestClient(app, headers={"x-netsentry-request": "1"}) as c:
        c.post(
            "/api/login", json={"username": "analyst", "password": "test-password-local"}
        ).raise_for_status()
        assert c.get("/api/knowledge/search?q=outage").json() == []
        assert c.get(f"/api/knowledge/documents/{k}").status_code == 404
        assert (
            signed.put(
                f"/api/knowledge/documents/{k}/access",
                json={"classification": "confidential", "roles": ["analyst"], "version": 1},
            ).status_code
            == 200
        )
        result = c.post("/api/knowledge/investigate", json={"question": "outage"}).json()
        assert result["citations"][0]["document_id"] == k and result["interpretation"] is None
        assert len(c.get("/api/knowledge/history").json()) == 1
        assert c.request("DELETE", f"/api/knowledge/documents/{k}", json={}).status_code == 403
        signed.put(
            f"/api/knowledge/documents/{k}/access", json={"classification": "restricted", "version": 2}
        ).raise_for_status()
        assert (
            c.get("/api/knowledge/history").json() == []
            and c.get("/api/knowledge/search?q=outage").json() == []
        )
        other = c.post("/api/workspaces", json={"name": "other"}).json()["id"]
        assert c.get(f"/api/knowledge/documents/{k}?workspace_id={other}").status_code == 404


@pytest.mark.parametrize(
    "provider,row",
    [
        (
            "aws",
            {
                "eventId": "a",
                "message": "2 acct eni-1 192.0.2.1 198.51.100.1 44000 443 6 5 200 125 155 ACCEPT OK",
            },
        ),
        (
            "azure",
            {
                "TimeGenerated": "2025-01-01T00:00:00Z",
                "SrcIp": "192.0.2.1",
                "DestIp": "198.51.100.1",
                "DestPort": 443,
                "L4Protocol": "TCP",
            },
        ),
        (
            "gcp",
            {
                "timestamp": "2025-01-01T00:00:00Z",
                "insertId": "id",
                "jsonPayload": {
                    "connection": {
                        "src_ip": "192.0.2.1",
                        "dest_ip": "198.51.100.1",
                        "dest_port": 443,
                        "protocol": 6,
                    }
                },
            },
        ),
    ],
)
def test_provider_sync(signed, monkeypatch, provider, row):
    monkeypatch.setattr(cloud, "configuration", lambda ws, p: {"workspace": ws} if p == provider else None)
    calls = []

    def provider_page(p, b, cursor):
        calls.append(cursor)
        return [row], "next" if not cursor else None

    monkeypatch.setattr(cloud, "flow_page", provider_page)
    for count in (1, 0):
        assert signed.post(f"/api/cloud/{provider}/sync", json={}).json()["accepted"] == count
    assert calls == [None, "next"]
    found = signed.get("/api/telemetry?source=" + provider).json()
    assert (
        len(found) == 1
        and found[0]["dport"] == 443
        and found[0]["evidence"]["long_dns_label"]["state"] == "unsupported"
    )
    assert normalize(provider, row).event_id


def test_docx_validation(signed):
    def docx(xml):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("word/document.xml", xml)
        return buf.getvalue()

    url = "/api/knowledge/documents?name=lab.docx"
    h = {"content-type": "application/octet-stream"}
    assert (
        signed.post(
            url,
            content=docx(
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:t>Outage</w:t></w:document>'
            ),
            headers=h,
        ).status_code
        == 201
    )
    assert signed.post(url, content=docx("<!DOCTYPE x><x/>"), headers=h).status_code == 422


def test_correlated_eve_import_disposition_cases_and_exports(signed):
    c = signed

    def event(stamp):
        return {
            "event_type": "alert",
            "timestamp": stamp,
            "src_ip": "192.0.2.3",
            "dest_ip": "198.51.100.1",
            "proto": "TCP",
            "dest_port": 443,
            "alert": {"signature": "Synthetic lab observation"},
        }

    rows = [event("2025-01-01T00:00:10Z"), event("2025-01-01T00:00:12Z")]

    def ingest(rows):
        return c.post("/api/telemetry/import/suricata", json={"stream": "lab", "rows": rows})

    assert ingest([rows[0], {}]).status_code == 422
    assert c.get("/api/signals").json() == []
    assert ingest(rows).json() == {"accepted": 2, "duplicates": 0}
    assert ingest(rows).json() == {"accepted": 0, "duplicates": 2}
    (sig,) = c.get("/api/signals").json()
    assert sig["occurrences"] == 2
    path = f"/api/signals/{sig['id']}"
    assert c.get(path).json()["evidence"]["observed"] == "Synthetic lab observation"
    assert (
        c.patch(
            path, json={"status": "false_positive", "expected": "open", "reason": "Expected lab event"}
        ).status_code
        == 200
    )
    assert c.patch(path, json={"status": "open", "expected": "open", "reason": "Stale"}).status_code == 409
    case = c.post(path + "/incident", json={"title": "Fixture investigation"}).json()["id"]
    assert c.post(path + "/incident", json={"title": "Duplicate"}).status_code == 409
    assert len(c.get("/api/incidents").json()) == 1
    assert c.get(f"/api/incidents/{case}").json()["signals"][0]["status"] == "false_positive"
    assert b"Correlated signals,1" in c.get("/api/workspace/report.csv").content
    assert c.get("/api/workspace/report.pdf").content.startswith(b"%PDF")
    response = c.post(
        "/api/knowledge/investigate", json={"question": "Observation", "incident_id": case}
    ).json()
    assert "2 observations" in response["rule_findings"][0]
    note = c.get("/api/knowledge/history").json()[0]
    assert c.get(f"/api/knowledge/history/{note['id']}/report.pdf").content.startswith(b"%PDF")
    other = c.post("/api/workspaces", json={"name": "second"}).json()["id"]
    assert c.get(f"{path}?workspace_id={other}").status_code == 404
    assert c.get(f"/api/signals?workspace_id={other}").json() == []
    assert b"Correlated signals,0" in c.get(f"/api/workspace/report.csv?workspace_id={other}").content


def test_feed_and_zeek_use_real_fields(signed, monkeypatch):
    from netsentry import enrichment

    called = []

    async def fixture(method, url, **kwargs):
        called.append(url)
        return {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "harmless": 5}}}}

    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "fixture")
    monkeypatch.setattr(enrichment, "get_json", fixture)
    r = {
        "kind": "domain",
        "value": "EXAMPLE.ORG.",
        "confidence": 40,
        "expires": time.time() + 600,
        "source": "lab",
    }
    assert signed.post("/api/indicators/import", json={"indicators": [r, r]}).json() == {
        "accepted": 1,
        "duplicates": 1,
    }
    i = signed.get("/api/indicators").json()[0]
    path = f"/api/indicators/{i['id']}/enrich"
    assert signed.post(path, json={}).json()["source"] == "lab" and called == []
    assert signed.post(path, json={"external": True}).json()["verdict_counts"]["malicious"] == 2
    assert called == ["https://www.virustotal.com/api/v3/domains/example.org"]
    row = {
        "ts": 100.0,
        "uid": "example",
        "id.orig_h": "2001:db8::1",
        "id.resp_h": "2001:db8::2",
        "proto": "tcp",
        "orig_bytes": 123,
    }
    assert (
        signed.post("/api/telemetry/import/zeek", json={"stream": "lab", "rows": [row]}).json()["accepted"]
        == 1
    )
    (e,) = signed.get("/api/telemetry?source=zeek").json()
    assert e["byte_count"] is None and e["evidence"]["high_volume"]["state"] == "unavailable"
    assert e["protocol"] == "TCP"
    assert "long_dns_label" not in signed.get("/api/telemetry/capabilities").json()["aws"]


def test_provider_bounded_aws_sdk_contract(monkeypatch):
    class Stub:
        def describe_instances(self, **kwargs):
            assert kwargs == {"MaxResults": 50, "NextToken": "next"}
            return {
                "Reservations": [
                    {"Instances": [{"InstanceId": "i-fixture", "PrivateIpAddress": "192.0.2.6"}]}
                ]
            }

        def filter_log_events(self, **kwargs):
            assert kwargs == {
                "startTime": 1000,
                "endTime": 3000,
                "logGroupName": "fixture",
                "limit": 100,
                "nextToken": "p",
            }
            return {"events": []}

    monkeypatch.setattr(cloud, "aws_client", lambda binding, service: Stub())
    assert cloud.inventory("aws", {}, "instances", "next") == (
        [{"id": "i-fixture", "detail": "192.0.2.6"}],
        None,
    )
    assert cloud.flow_page("aws", {"_window": [1, 3], "log_group": "fixture"}, "p") == ([], None)


def test_document_bounds_stale_updates_and_pdf(signed):
    from reportlab.pdfgen import canvas

    blob = io.BytesIO()
    pdf = canvas.Canvas(blob)
    pdf.drawString(25, 800, "Fixture outage evidence")
    pdf.save()
    h = {"content-type": "application/octet-stream"}
    res = signed.post("/api/knowledge/documents?name=guide.pdf", content=blob.getvalue(), headers=h)
    assert res.status_code == 201
    assert signed.get("/api/knowledge/search?q=outage").json()[0]["name"] == "guide.pdf"
    assert (
        signed.post("/api/knowledge/documents?name=bad.pdf", content=b"%PDF-bad", headers=h).status_code
        == 422
    )
    d = signed.post("/api/knowledge/documents?name=f.txt", content=b"one", headers=h).json()["id"]
    path = f"/api/knowledge/documents/{d}"
    assert signed.put(path + "/content?version=1", content=b"two", headers=h).status_code == 200
    assert signed.put(path + "/access", json={"version": 1, "classification": "public"}).status_code == 409
    assert signed.get(path).json()["text"] == "two"
    assert (
        signed.post("/api/knowledge/documents?name=large.txt", content=b"x" * 524289, headers=h).status_code
        == 413
    )


def test_partial_azure_and_gcp_cursor_contract(monkeypatch):
    import sys
    from types import SimpleNamespace, ModuleType
    from unittest.mock import MagicMock
    from datetime import datetime, UTC

    cred = MagicMock()
    client = MagicMock()
    for key, attrs in [
        ("azure.identity", {"DefaultAzureCredential": lambda: cred}),
        ("azure.monitor.query", {"LogsQueryClient": lambda c: client}),
    ]:
        module = ModuleType(key)
        for attr, v in attrs.items():
            setattr(module, attr, v)
        monkeypatch.setitem(sys.modules, key, module)
    query = client.__enter__.return_value.query_workspace
    query.return_value = SimpleNamespace(status="PartialError")
    with pytest.raises(ValueError, match="Partial"):
        cloud.flow_page("azure", {"_window": [1, 9], "log_workspace": "lab"}, None)
    assert query.call_args.kwargs["timespan"] == (
        datetime.fromtimestamp(1, UTC),
        datetime.fromtimestamp(9, UTC),
    )
    google = ModuleType("google")
    auth = ModuleType("google.auth")
    google.auth = auth
    auth.default = MagicMock(return_value=(object(), "lab"))
    client = MagicMock()
    client.entries.return_value.list.return_value.execute.return_value = {
        "entries": [],
        "nextPageToken": "page2",
    }
    discovery = ModuleType("googleapiclient.discovery")
    discovery.build = MagicMock(return_value=client)
    for name, mod in [("google", google), ("google.auth", auth), ("googleapiclient.discovery", discovery)]:
        monkeypatch.setitem(sys.modules, name, mod)
    assert cloud.flow_page("gcp", {"project": "lab", "_window": [1, 9]}, "page1") == ([], "page2")
    body = client.entries.return_value.list.call_args.kwargs["body"]
    assert (
        body["resourceNames"] == ["projects/lab"]
        and body["pageToken"] == "page1"
        and "1970-01-01T00:00:09" in body["filter"]
    )
    client.close.assert_called_once()


def test_invalid_cloud_rows_are_distinct_from_no_data(signed, monkeypatch):
    monkeypatch.setattr(cloud, "configuration", lambda ws, p: {"region": "fixture"})
    monkeypatch.setattr(cloud, "flow_page", lambda *args: ([{"message": None}], None))
    status = signed.post("/api/cloud/aws/sync", json={}).json()
    assert status["analysis_state"] == "analysis_failed" and status["invalid"] == 1
    monkeypatch.setattr(cloud, "flow_page", lambda *args: ([], None))
    status = signed.post("/api/cloud/aws/sync", json={}).json()
    assert status["analysis_state"] == "unavailable" and status["invalid"] == 0
