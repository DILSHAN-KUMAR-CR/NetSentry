import struct
import time
from datetime import UTC, datetime
from email.utils import format_datetime
from pathlib import Path
import httpx
import pytest
from sqlalchemy import select
from netsentry.config import DATA
from netsentry.db import Session
from netsentry.models import Capture
from netsentry.packets import CaptureError, parse
from netsentry.reports import csv_cell
from netsentry.worker import recover, process_one
from netsentry.enrichment import retry_delay
from test_workflows import upload


def test_recovery_retains_raw_until_commit_and_releases_after(signed, sample):
    job = upload(signed, sample).json()
    with Session() as db:
        c = db.get(Capture, job["id"])
        c.status = "processing"
        path = DATA / c.file_key
        db.commit()
    assert path.is_file()
    recover()
    assert process_one() and not path.exists()
    assert signed.get("/api/overview").json()["open_alerts"] == 6


def test_csv_cell_escaping():
    for text in ["=SUM(1)", "  +sum", "-1", "@test", "\tvalue"]:
        assert csv_cell(text).startswith("'")
    assert csv_cell("observation") == "observation"


def test_file_size_boundary(tmp_path):
    p = tmp_path / "large.pcap"
    with p.open("wb") as f:
        f.truncate(16 * 1024 * 1024 + 1)
    with pytest.raises(CaptureError, match="16 MiB"):
        parse(p)


def test_length_forgery_and_bad_timestamp(tmp_path, sample):
    path = tmp_path / "bad.pcap"
    for record in [(1, 0, 1, 0), (1, 1000000, 1, 1), (1, 0, 300000, 300000)]:
        path.write_bytes(sample[:24] + struct.pack("<IIII", *record))
        with pytest.raises(CaptureError, match="Invalid record"):
            parse(path)


def test_per_capture_saved_threshold(processed, sample):
    before = processed.get("/api/alerts?severity=high").json()
    assert processed.put("/api/rules/port_fanout", json={"enabled": True, "threshold": 60}).status_code == 200
    new = bytearray(sample)
    new[24:28] = struct.pack("<I", 1735732801)
    upload(processed, bytes(new))
    assert process_one()
    after = processed.get("/api/alerts?severity=high").json()
    assert before == after and after[0]["evidence"]["threshold"] == 12


def test_provider_failures_and_bounded_model_disclosure(processed, monkeypatch):
    c = processed
    aid = c.get("/api/alerts").json()[0]["id"]
    monkeypatch.setenv("ABUSEIPDB_KEY", "offline-test")
    monkeypatch.setenv("LLM_ENDPOINT", "https://model.example/completions")
    monkeypatch.setenv("LLM_API_KEY", "offline-test")
    monkeypatch.setenv("LLM_MODEL", "test")
    payloads = []

    async def fake(method, url, **kw):
        payloads.append((url, kw))
        if method == "POST":
            return {"choices": [{"message": {"content": "A scheduled check is one possibility."}}]}
        req = httpx.Request("GET", url)
        raise httpx.HTTPStatusError(
            "limited", request=req, response=httpx.Response(429, headers={"Retry-After": "120"}, request=req)
        )

    monkeypatch.setattr("netsentry.enrichment.get_json", fake)
    assert (
        c.post("/api/intelligence/1.1.1.1", json={"external": True}).json()["source"]
        == "local classification"
    )
    assert "cooldown" in c.post("/api/intelligence/8.8.8.8", json={"external": True}).json()["note"]
    assert (
        c.post(f"/api/alerts/{aid}/explain", json={"external": True}).json()["mode"] == "external hypothesis"
    )
    assert (
        len(payloads) == 2 and "192.0.2." not in str(payloads[-1][1]) and "ports" not in str(payloads[-1][1])
    )


def test_retry_after():
    assert retry_delay("180") == 180
    assert retry_delay("bogus") == 86400
    assert 95 < retry_delay(format_datetime(datetime.fromtimestamp(time.time() + 100, UTC))) <= 100


def test_empty_import_and_reports_not_found(signed, sample):
    assert upload(signed, sample[:24]).status_code == 202 and process_one()
    assert signed.get("/api/overview").json()["packets"] == 0
    assert signed.get("/api/reports/999.pdf").status_code == 404


def test_automatic_privacy_cleanup_does_not_remove_unfinished_jobs(signed, sample):
    upload(signed, sample)
    with Session() as db:
        job = db.scalar(select(Capture))
        p = Path(DATA / job.file_key)
    assert p.exists()
    recover()
    assert p.exists() and process_one()
