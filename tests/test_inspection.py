from sqlalchemy import delete
from netsentry.db import Session
from netsentry.models import PacketSample
from netsentry.packets import HEADER_LIMIT, parse
from test_workflows import upload
from netsentry.worker import process_one


def test_correct_headers_and_no_payload(processed):
    cid = processed.get("/api/captures").json()[0]["id"]
    data = processed.get(f"/api/captures/{cid}/packets").json()
    assert data["available"] and len(data["packets"]) == 252
    dns, http, icmp = data["packets"][:3]
    assert (dns["frame"], dns["protocol"], dns["detail"], dns["dport"]) == (
        1,
        "DNS",
        "DNS question type 1",
        53,
    )
    assert (http["protocol"], http["detail"], http["flags"]) == ("HTTP", "HTTP GET", "PA")
    assert icmp["dport"] is None and icmp["captured"] == icmp["wire"]
    assert "service.example" not in str(data) and "GET /" not in str(data)
    assert processed.get("/api/captures/99999/packets").status_code == 404


def test_header_sample_bounded(tmp_path, sample):
    path = tmp_path / "twice.pcap"
    path.write_bytes(sample + sample[24:])
    result = parse(path)
    assert result.parsed == 504 and len(result.headers) == HEADER_LIMIT
    assert result.headers[-1]["frame"] == HEADER_LIMIT


def test_legacy_import_vs_empty_capture(processed, sample):
    old = processed.get("/api/captures").json()[0]["id"]
    with Session() as db:
        db.execute(delete(PacketSample).where(PacketSample.capture_id == old))
        db.commit()
    legacy = processed.get(f"/api/captures/{old}/packets").json()
    assert not legacy["available"] and legacy["total"] == 252
    new = upload(processed, sample[:24]).json()["id"]
    assert process_one()
    empty = processed.get(f"/api/captures/{new}/packets").json()
    assert empty["available"] and empty["total"] == 0 and empty["packets"] == []


def test_link_related_alerts(processed):
    first, second = processed.get("/api/alerts").json()[:2]
    cid = processed.post(
        "/api/incidents", json={"title": "Investigate related signals", "alert_id": first["id"]}
    ).json()["id"]
    path = f"/api/incidents/{cid}/alerts"
    assert processed.post(path, json={"alert_id": second["id"]}).status_code == 200
    assert processed.post(path, json={"alert_id": second["id"]}).status_code == 409
    case = processed.get(f"/api/incidents/{cid}").json()
    assert {a["id"] for a in case["alerts"]} == {first["id"], second["id"]}
    assert processed.get("/api/settings").json()["audit"][0]["event"] == "incident.link"
