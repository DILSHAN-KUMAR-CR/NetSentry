"""Serve authorized local workspace identities using the existing outbound capture agent."""

import base64
import json
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from filelock import FileLock
import httpx
from sqlalchemy import select
from netsentry.config import DATA
from netsentry.db import Session
from netsentry.local_labs import enroll_lab
from netsentry.models import Workspace
from scripts.live_sensor import AgentLink, health_status, interfaces


def run():
    master = base64.b64decode(os.environ.pop("NETSENTRY_LABS_KEY"), validate=True)
    if len(master) != 32:
        raise ValueError("Invalid host credential")
    policy = json.loads((DATA / "laptop-labs.enabled").read_text(encoding="utf-8-sig"))
    started = time.monotonic()
    links = {}
    last = float("-inf")

    def poll(item):
        sid, (link, token) = item
        try:
            link.tick(
                client,
                health_status(adapters, available, started, link),
                {"Authorization": "Bearer " + token},
            )
        except httpx.HTTPError as exc:
            link.capture.stop()
            if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (404, 409, 422):
                link.pending = None
        except Exception:
            link.capture.stop()
            logging.exception("Laptop sensor %s failed", sid)

    with (
        FileLock(str(DATA / "laptop-labs.lock"), timeout=0),
        httpx.Client(
            base_url="http://127.0.0.1:8765/",
            trust_env=False,
            follow_redirects=False,
            timeout=4,
            headers={"X-NetSentry-Request": "1"},
        ) as client,
        ThreadPoolExecutor(max_workers=4) as pool,
    ):
        try:
            while (DATA / "laptop-labs.enabled").is_file():
                if time.monotonic() - last >= 8:
                    devices, available = interfaces()
                    adapters = [a for a in devices if a["id"] == policy["interface"]]
                    with Session() as db:
                        identities = {}
                        for wid in db.scalars(select(Workspace.id).order_by(Workspace.id)).all():
                            identity = enroll_lab(db, wid, policy["network"], master)
                            if identity:
                                sid, token = identity
                                identities[sid] = links.get(sid) or (AgentLink(), token)
                        db.commit()
                    for sid in links.keys() - identities.keys():
                        links[sid][0].capture.stop()
                    links = identities
                    last = time.monotonic()
                list(pool.map(poll, links.items()))
                time.sleep(2)
        finally:
            for link, _ in links.values():
                link.capture.stop()


if __name__ == "__main__":
    run()
