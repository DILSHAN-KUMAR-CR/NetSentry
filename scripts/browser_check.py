"""Run against a disposable workspace using the real backend and compiled UI."""

import argparse
import os
from pathlib import Path
from playwright.sync_api import expect, sync_playwright


def run(base, user, password, folder):
    folder.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM_EXECUTABLE") or None)
        page = browser.new_page(viewport={"width": 1440, "height": 1000}, device_scale_factor=1)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.goto(base)
        expect(page.get_by_role("heading", name="Workspace sign in")).to_be_visible()
        page.get_by_label("Username", exact=True).fill(user)
        page.get_by_label("Password", exact=True).fill(password)
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.get_by_role("link", name="PCAP analysis").click()
        page.locator("input[type=file]").set_input_files("datasets/observatory.pcap")
        page.get_by_role("checkbox").check()
        page.get_by_role("button", name="Queue capture").click()
        expect(page.locator("summary").filter(has_text="observatory.pcap").first).to_contain_text(
            "complete", timeout=45000
        )
        page.locator("summary").filter(has_text="observatory.pcap").first.click()
        page.get_by_role("link", name="Inspect packet headers").first.click()
        expect(page.get_by_role("heading", name="Packet inspection")).to_be_visible()
        page.get_by_label("Protocol filter", exact=False).select_option("DNS")
        expect(page.locator("tbody tr")).to_have_count(12)
        expect(page.locator("tbody tr").first).to_contain_text("DNS question type 1")
        page.screenshot(path=folder / "packets.png")
        page.get_by_role("link", name="Security overview").click()
        expect(page.locator(".metric").filter(has_text="Analyzed packets")).to_contain_text("252")
        expect(page.locator("canvas")).to_be_visible()
        page.screenshot(path=folder / "overview.png")
        page.get_by_role("button", name="Detections", exact=True).click()
        expect(page.locator("canvas")).to_have_attribute("aria-label", "Detections by capture time, 6 total")
        page.get_by_role("link", name="Alert management").click()
        page.get_by_label("Severity", exact=True).select_option("high")
        page.get_by_role("button", name="Destination port fan-out", exact=True).first.click()
        expect(page.get_by_role("heading", name="Detection evidence")).to_be_visible()
        page.get_by_label("Status", exact=True).select_option("acknowledged")
        page.get_by_label("Investigation note").fill("Reviewed the supplied offline fixture.")
        page.get_by_role("button", name="Save disposition").click()
        expect(page.get_by_text("Reviewed the supplied offline fixture.", exact=False).last).to_be_visible()
        page.get_by_role("button", name="Explain evidence").click()
        expect(page.get_by_role("heading", name="Verified findings")).to_be_visible()
        with page.expect_download() as result:
            page.get_by_role("link", name="PDF report").click()
        assert result.value.suggested_filename.endswith(".pdf")
        page.screenshot(path=folder / "investigation.png")
        if page.get_by_label("Incident title").count():
            page.get_by_label("Incident title").fill("Lab service validation")
            page.get_by_role("button", name="Open incident", exact=True).click()
            expect(page.get_by_role("heading", name="Lab service validation")).to_be_visible()
        for link, heading in [
            ("Network monitoring", "Network monitoring"),
            ("Device inventory", "Device inventory"),
            ("Threat detection", "Threat detection"),
            ("Threat intelligence", "Threat intelligence"),
            ("AI analyst", "AI analyst"),
            ("Reports", "Investigation reports"),
            ("Administration", "Administration"),
        ]:
            page.get_by_role("link", name=link, exact=True).click()
            expect(page.get_by_role("heading", name=heading, exact=True).first).to_be_visible()
        page.get_by_role("link", name="Security overview").click()
        page.set_viewport_size({"width": 390, "height": 844})
        expect(page.locator(".metric").first).to_contain_text("252")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.screenshot(path=folder / "mobile.png", full_page=True)
        page.get_by_role("button", name="Toggle navigation").click()
        page.get_by_role("link", name="Open profile for " + user).click()
        page.get_by_role("button", name="Sign out").click()
        expect(page.get_by_role("heading", name="Workspace sign in")).to_be_visible()
        assert not errors, errors
        browser.close()
    print(
        "Browser workflow passed: sign-in, PCAP upload, six detections, investigation, PDF, navigation, mobile layout and sign-out."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="http://127.0.0.1:8765")
    parser.add_argument("--screenshots", type=Path, default=Path("test-results/screenshots"))
    args = parser.parse_args()
    run(args.base, os.environ["NETSENTRY_TEST_USER"], os.environ["NETSENTRY_TEST_PASSWORD"], args.screenshots)
