"""Exercise the redesigned console in the workspace browser check's disposable lab."""

from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import time
from playwright.sync_api import expect


def verify_design(page, url_a, shots=None):
    parts = urlsplit(url_a)
    base = f"{parts.scheme}://{parts.netloc}"
    ws = parse_qs(parts.query)["workspace_id"][0]

    def send(method, path, body, headers=None):
        response = page.request.fetch(
            base + "/api" + path + "?workspace_id=" + ws,
            method=method,
            data=body,
            headers={"X-NetSentry-Request": "1", **(headers or {})},
        )
        assert response.ok, (path, response.status)
        return response.json()

    page.set_viewport_size({"width": 1440, "height": 960})
    page.emulate_media(reduced_motion="reduce")
    page.goto(url_a.split("#")[0] + "#home")
    expect(page.get_by_role("heading", level=1)).to_contain_text("Your Intelligence.")
    page.get_by_role("link", name="Open profile for alice").click()
    page.get_by_label("Name", exact=True).fill("Alice Morgan")
    page.get_by_role("button", name="Save profile").click()
    expect(page.get_by_text("Alice Morgan", exact=True)).to_be_visible()
    page.get_by_role("link", name="NetSentry Home").click()
    page.get_by_role("link", name="Analyst Console").click()
    expect(page.get_by_role("heading", name="AI analyst", exact=True)).to_be_visible()
    subnet = send("POST", "/assets", {"name": "Observatory network", "network": "198.51.100.0/24"})["id"]
    send("PUT", f"/architecture/scopes/{subnet}", {"approved": True})
    for last, name, kind in [
        (1, "Core gateway", "router"),
        (10, "Build server", "server"),
        (11, "File server", "server"),
        (21, "Lab workstation", "workstation"),
        (40, "Access switch", "switch"),
        (41, "Wireless AP", "access-point"),
    ]:
        asset = send("POST", "/assets", {"name": name, "network": f"198.51.100.{last}"})["id"]
        send("PUT", f"/architecture/scopes/{asset}", {"approved": False, "category": kind})
    s = send(
        "POST",
        "/sensors",
        {"name": "Lab sensor", "asset_id": subnet, "live": True, "interface": "offline-fixture"},
    )
    h = {"Authorization": "Bearer " + s["token"]}
    send("POST", "/sensor/heartbeat", {"version": "fixture"}, h)
    send(
        "POST",
        "/sensor/telemetry",
        {
            "events": [
                dict(
                    event_id=str(i),
                    src=f"198.51.100.{a}",
                    dst=f"198.51.100.{b}",
                    protocol="TCP",
                    observed=time.time(),
                )
                for i, (a, b) in enumerate([(1, 10), (1, 11), (1, 21), (1, 40), (40, 41), (21, 11)])
            ]
        },
        h,
    )
    page.get_by_role("link", name="NetSentry Home").click()
    expect(page.get_by_text("Observed devices", exact=True).locator("..")).to_contain_text("6")
    page.get_by_label("IP, range or CIDR").fill("198.51.100.0/24")
    if shots:
        shots = Path(shots)
        shots.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=shots / "home.png", animations="disabled")
    page.get_by_role("button", name="Analyze Network").click()
    expect(page.get_by_role("status")).to_contain_text("6 observed devices")
    page.get_by_role("button", name="View analysis map").click()
    expect(page.get_by_role("button", name="Analysis result")).to_have_attribute("aria-pressed", "true")
    page.get_by_role("link", name="NetSentry Home").click()
    page.get_by_role("link", name="Explore Network Architecture", exact=True).click()
    node = page.get_by_role("button", name="Core gateway details")
    node.focus()
    node.press("Enter")
    expect(page.get_by_label("Select a device")).to_have_value("local:ip:198.51.100.1")
    start_position = node.get_attribute("transform")
    node.press("ArrowRight")
    assert node.get_attribute("transform") != start_position
    before = node.get_attribute("transform")
    box = node.bounding_box()
    x = box["x"] + box["width"] / 2
    y = box["y"] + box["height"] / 3
    page.mouse.move(x, y)
    page.mouse.down()
    page.mouse.move(x + 26, y + 16, steps=5)
    page.mouse.up()
    assert node.get_attribute("transform") != before
    canvas = page.get_by_label("Interactive network topology")
    group = canvas.locator(":scope > g")
    before = group.get_attribute("transform")
    canvas_box = canvas.bounding_box()
    x = canvas_box["x"] + 14
    y = canvas_box["y"] + 60
    page.mouse.move(x, y)
    page.mouse.down()
    page.mouse.move(x + 40, y + 12, steps=4)
    page.mouse.up()
    assert group.get_attribute("transform") != before
    page.get_by_label("Zoom in", exact=True).click()
    page.get_by_label("Zoom out", exact=True).click()
    page.get_by_label("Fit to screen").click()
    page.get_by_label("Fullscreen", exact=True).click()
    assert page.evaluate("!!document.fullscreenElement")
    page.evaluate("document.exitFullscreen()")
    with page.expect_download() as result:
        page.get_by_role("button", name="Export topology JSON").click()
    assert result.value.suggested_filename == "netsentry-topology.json"
    page.get_by_text("Device legend", exact=True).click()
    if shots:
        page.evaluate("window.scrollTo(0,0)")
        page.screenshot(path=shots / "architecture.png", animations="disabled", full_page=True)
    for target in ("architecture", "home"):
        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(url_a.split("#")[0] + "#" + target)
        expect(page.get_by_role("heading", level=1)).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        if shots:
            page.screenshot(path=shots / (target + "-mobile.png"), animations="disabled", full_page=True)
    page.get_by_role("button", name="Toggle navigation").click()
    page.get_by_role("link", name="Open profile for alice").click()
    page.get_by_role("button", name="Sign out", exact=True).click()
    expect(page.get_by_role("heading", name="Workspace sign in")).to_be_visible()
    print(
        "Home, profile, AI navigation, scope validation, topology gestures, export, mobile layout and logout passed."
    )
