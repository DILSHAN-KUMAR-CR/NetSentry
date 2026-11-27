import sys
import time
from concurrent.futures import ThreadPoolExecutor
from sqlalchemy import select
from netsentry.cli import main
from netsentry.db import Session
from netsentry.models import Capture
from netsentry.worker import process_one
from test_workflows import upload


def test_duplicate_submissions(signed, sample):
    with ThreadPoolExecutor(2) as pool:
        responses = list(pool.map(lambda _: upload(signed, sample), range(2)))
    assert sorted(r.status_code for r in responses) == [200, 202]
    assert responses[0].json()["id"] == responses[1].json()["id"]
    assert process_one() and not process_one()


def test_retention_preview_then_confirm(processed, monkeypatch, capsys):
    with Session() as db:
        job = db.scalar(select(Capture))
        job.created = time.time() - 40 * 86400
        db.commit()
    monkeypatch.setattr(sys, "argv", ["netsentry", "retention"])
    main()
    assert '"eligible_captures": 1' in capsys.readouterr().out
    assert len(processed.get("/api/alerts").json()) == 6
    monkeypatch.setattr(sys, "argv", ["netsentry", "retention", "--confirm"])
    main()
    assert processed.get("/api/captures").json() == []
    assert processed.get("/api/devices").json() == []
    assert processed.get("/api/flows").json() == []
    assert processed.get("/api/alerts").json() == []
    assert processed.get("/api/settings").json()["audit"][0]["event"] == "retention.run"


def test_aggregated_metadata_and_fixture_specificity(processed):
    row = processed.get("/api/captures").json()[0]
    assert row["stats"]["application_metadata"] == {"HTTP GET": 12, "DNS question type 1": 12}
    alerts = processed.get("/api/alerts").json()
    expected = {
        (t, r, src)
        for t in (1735733160, 1735733400)
        for (r, src) in [("port_fanout", "192.0.2.40"), ("syn_burst", "192.0.2.40"), ("resets", "192.0.2.20")]
    }
    assert {(a["timestamp"], a["rule"], a["subject"]) for a in alerts} == expected
    assert all(a["evidence"]["threshold"] <= a["evidence"]["observed"] for a in alerts)
