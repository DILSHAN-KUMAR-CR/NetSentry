"""Exercise workspace selection and access through the built console in a disposable SQLite lab."""

import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

from alembic import command
from alembic.config import Config
from playwright.sync_api import expect, sync_playwright
import uvicorn


def run():
    with tempfile.TemporaryDirectory(prefix="netsentry-workspace-") as tmp:
        os.environ["NETSENTRY_DATA"] = tmp
        os.environ["DATABASE_URL"] = "sqlite:///" + (Path(tmp) / "browser.db").as_posix()
        sys.path.insert(0, str(Path("backend").resolve()))
        from netsentry.main import app
        from netsentry.db import engine

        command.upgrade(Config("alembic.ini"), "head")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{listener.getsockname()[1]}"
            server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False))
            thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
            thread.start()
            try:
                for _ in range(100):
                    if server.started:
                        break
                    time.sleep(0.05)
                with sync_playwright() as p:
                    browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM_EXECUTABLE") or None)

                    def enter(username, workspace):
                        page = browser.new_page()
                        password = secrets.token_urlsafe(24)
                        page.goto(url)
                        page.get_by_role("button", name="Create account").click()
                        page.get_by_label("Username", exact=True).fill(username)
                        page.get_by_label("Password", exact=True).fill(password)
                        page.get_by_label("Confirm password").fill(password)
                        page.get_by_role("button", name="Register", exact=True).click()
                        expect(page.get_by_role("status")).to_contain_text("Account created")
                        page.get_by_label("Password", exact=True).fill(password)
                        page.get_by_role("button", name="Sign in", exact=True).click()
                        page.get_by_label("Workspace name").fill(workspace)
                        page.get_by_role("button", name="Create workspace").click()
                        expect(
                            page.get_by_role("button", name="Switch workspace: " + workspace)
                        ).to_be_visible()
                        return page

                    a = enter("alice", "Workspace A")
                    b = enter("bob", "Workspace B")
                    url_a = a.url
                    url_b = b.url
                    b.goto(url_a)
                    expect(b.get_by_role("heading", name="Workspaces", exact=True)).to_be_visible()
                    expect(b.get_by_role("link", name="Workspace A", exact=True)).to_have_count(0)
                    a.get_by_role("link", name="Administration").click()
                    a.get_by_label("Existing username").fill("bob")
                    a.get_by_role("button", name="Add existing member").click()
                    expect(a.locator(".health").filter(has_text="bob")).to_be_visible()
                    b.goto(url_b)
                    b.get_by_role("button", name="Switch workspace: Workspace B").click()
                    b.get_by_role("link", name="Workspace A", exact=True).click()
                    expect(b.get_by_role("link", name="Explore Network", exact=True)).to_be_visible()
                    expect(b.get_by_role("link", name="Administration")).to_have_count(0)
                    b.get_by_role("button", name="Switch workspace: Workspace A").click()
                    b.get_by_role("link", name="Workspace B", exact=True).click()
                    expect(b.get_by_role("link", name="Administration")).to_be_visible()
                    a.goto(url_a.split("#")[0] + "#assets")
                    a.get_by_label("Name", exact=True).fill("Lab subnet")
                    a.get_by_label("Address or CIDR").fill("192.0.2.0/24")
                    a.get_by_role("button", name="Register asset", exact=True).click()
                    expect(a.get_by_role("button", name="Topology")).to_be_visible()
                    a.goto(url_a.split("#")[0] + "#sensors")
                    a.get_by_label("Sensor name").fill("Heartbeat fixture")
                    a.get_by_label("Registered scope").select_option(label="Lab subnet · 192.0.2.0/24")
                    a.get_by_role("button", name="Enroll", exact=True).click()
                    token = a.get_by_label("Enter this code during sensor setup").input_value()
                    import httpx

                    token = httpx.post(
                        url + "/api/sensor/exchange",
                        json={},
                        headers={"Authorization": "Bearer " + token, "X-NetSentry-Request": "1"},
                    ).json()["token"]
                    subprocess.run(
                        [sys.executable, "scripts/sensor_agent.py", "--url", url, "--once"],
                        env={**os.environ, "NETSENTRY_SENSOR_TOKEN": token},
                        timeout=20,
                        check=True,
                    )
                    a.reload()
                    expect(a.get_by_text("online", exact=False).first).to_be_visible()
                    print(
                        "Native sensor enrollment and loopback heartbeat passed. Collection remained disabled."
                    )
                    a.goto(url_a.split("#")[0] + "#knowledge")
                    a.locator('input[type="file"]').first.set_input_files(
                        {
                            "name": "runbook.md",
                            "mimeType": "text/markdown",
                            "buffer": b"Fixture outage runbook.",
                        }
                    )
                    a.get_by_role("button", name="Index document").click()
                    expect(a.locator("summary").filter(has_text="runbook.md")).to_be_visible()
                    b.goto(url_a.split("#")[0] + "#knowledge")
                    expect(b.get_by_text("No documents available.")).to_be_visible()
                    b.get_by_label("Search terms").fill("outage")
                    b.get_by_role("button", name="Search documents").click()
                    expect(b.get_by_text("No matching authorized passages.")).to_be_visible()
                    print("Browser asset registration, document upload and restricted retrieval passed.")
                    from design_browser import verify_design

                    verify_design(a, url_a, os.getenv("NETSENTRY_SCREENSHOTS"))
                    browser.close()
                    print(
                        "Browser workspace creation, denied deep link, explicit grant and role-aware switching passed."
                    )
            finally:
                server.should_exit = True
                thread.join(10)
                engine.dispose()


if __name__ == "__main__":
    run()
