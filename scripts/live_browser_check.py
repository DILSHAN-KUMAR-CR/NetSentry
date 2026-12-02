"""Explicit hardware acceptance check. Keeps private observations in a disposable loopback lab."""

import argparse
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

import httpx
from alembic import command
from alembic.config import Config
from playwright.sync_api import expect, sync_playwright
import uvicorn


def check(interface, network, pcap):
    with tempfile.TemporaryDirectory(prefix="netsentry-live-check-") as folder:
        os.environ.update(
            NETSENTRY_DATA=folder, DATABASE_URL="sqlite:///" + (Path(folder) / "lab.db").as_posix()
        )
        sys.path.insert(0, str(Path.cwd()))
        sys.path.insert(0, str(Path("backend").resolve()))
        from netsentry.main import app
        from netsentry.db import engine
        from scripts.live_sensor import interfaces, Window

        adapters, available = interfaces()
        adapter = next((a for a in adapters if a["up"] and interface in (a["name"], a["id"])), None)
        if not adapter or not available:
            raise RuntimeError("Selected hardware capture interface is unavailable.")
        if pcap:
            from scapy.utils import PcapReader

            buf = Window({"sample": 1, "buffer": 40}, network)
            with PcapReader(pcap) as reader:
                for i, pkt in enumerate(reader):
                    if i >= 10000:
                        break
                    buf.observe(pkt)
            rows, _ = buf.drain()
            assert rows, "No matching PCAP metadata"
            print("Historical PCAP replay: scoped metadata extracted.", flush=True)
        command.upgrade(Config("alembic.ini"), "head")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{sock.getsockname()[1]}"
            server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False))
            thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
            thread.start()
            agent = None
            try:
                for _ in range(100):
                    if server.started:
                        break
                    time.sleep(0.1)
                h = {"X-NetSentry-Request": "1"}
                with httpx.Client(base_url=url, headers=h) as client, sync_playwright() as pw:
                    creds = {"username": "acceptance", "password": secrets.token_urlsafe(24)}
                    client.post("/api/register", json=creds).raise_for_status()
                    client.post("/api/login", json=creds).raise_for_status()
                    w = client.post("/api/workspaces", json={"name": "Hardware acceptance"}).json()["id"]
                    asset = client.post(
                        "/api/assets", json={"name": "Authorized interface", "network": network}
                    ).json()["id"]
                    sensor = client.post(
                        "/api/sensors", json={"name": "Local Wi-Fi", "asset_id": asset}
                    ).json()
                    token = httpx.post(
                        url + "/api/sensor/exchange",
                        json={},
                        headers={**h, "Authorization": "Bearer " + sensor["token"]},
                    ).json()["token"]
                    agent = subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "scripts.live_sensor",
                            "--url",
                            url,
                            "--allow-interface",
                            adapter["id"],
                        ],
                        env={**os.environ, "NETSENTRY_SENSOR_TOKEN": token},
                    )
                    browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM_EXECUTABLE") or None)
                    page = browser.new_page()
                    page.goto(url)
                    page.get_by_label("Username", exact=True).fill(creds["username"])
                    page.get_by_label("Password", exact=True).fill(creds["password"])
                    page.get_by_role("button", name="Sign in", exact=True).click()
                    expect(
                        page.get_by_role("button", name="Switch workspace: Hardware acceptance")
                    ).to_be_visible()
                    page.goto(f"{url}/?workspace_id={w}#monitoring")
                    start = page.get_by_role("button", name="Start monitoring")
                    expect(start).to_be_enabled(timeout=30000)
                    assert adapter["name"] in page.get_by_label("Network interface", exact=True).inner_text()
                    start.click()
                    pause = page.get_by_role("button", name="Pause", exact=True)
                    expect(pause).to_be_visible(timeout=30000)
                    expect(page.get_by_text("Live stream", exact=False).first).to_be_visible(timeout=20000)
                    key = client.get("/api/live/sessions").json()[0]["id"]
                    endpoint = f"/api/live/sessions/{key}"
                    for _ in range(45):
                        snap = client.get(endpoint).json()
                        if snap["device_count"] and snap["flows"] and snap["session"]["packets"]:
                            break
                        time.sleep(1)
                    else:
                        raise RuntimeError("No scoped packets observed during hardware test.")
                    expect(page.locator("tbody tr").first).to_be_visible(timeout=15000)
                    pause.click()
                    resume = page.get_by_role("button", name="Resume", exact=True)
                    expect(resume).to_be_visible(timeout=20000)
                    resume.click()
                    expect(pause).to_be_visible(timeout=20000)
                    page.set_viewport_size({"width": 390, "height": 844})
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.get_by_role("button", name="Stop monitoring").click()
                    expect(page.get_by_role("heading", name=f"Session {key} · stopped")).to_be_visible(
                        timeout=20000
                    )
                    with page.expect_download():
                        page.get_by_role("button", name="Export current view").click()
                    final = client.get(endpoint).json()
                    assert final["session"]["ended"] and final["session"]["packets"] > 0
                    print(
                        "Live hardware browser passed:",
                        adapter["name"],
                        final["session"]["packets"],
                        "recorded packets;",
                        len(final["flows"]),
                        "displayed flows;",
                        final["device_count"],
                        "observed endpoints; socket, pause, resume, mobile stop and export.",
                        flush=True,
                    )
                    browser.close()
            finally:
                if agent:
                    agent.terminate()
                    agent.wait(timeout=10)
                server.should_exit = True
                thread.join(timeout=15)
                engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--network", required=True)
    parser.add_argument("--pcap")
    a = parser.parse_args()
    check(a.interface, a.network, a.pcap)
