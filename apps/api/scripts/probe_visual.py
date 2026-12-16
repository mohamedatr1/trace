"""Browser visual QA: Brave via Playwright against web:3000 + api:8011.

Registers a fresh user, collects example.com via API (real geo data),
then screenshots login/overview/graph-geospatial/tablet with console-error
and horizontal-overflow checks. Shots -> %TEMP%/ocx/trace-qa/.
"""
import json
import os
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

API = "http://127.0.0.1:8011"
import os as _os
WEB = f"http://127.0.0.1:{_os.environ.get('TRACE_WEB_PORT', '3000')}"
BRAVE = r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
OUT = Path(os.environ.get("TEMP", r"C:\Users\IT DOCTOR\AppData\Local\Temp")) / "ocx" / "trace-qa"
OUT.mkdir(parents=True, exist_ok=True)

summary = {"shots": [], "console_errors": [], "page_errors": [], "checks": {}}


def shot(page, name):
    path = OUT / name
    page.screenshot(path=str(path))
    summary["shots"].append(str(path))
    print("shot", path)


def overflow(page):
    return page.evaluate(
        "() => ({sw: document.documentElement.scrollWidth, iw: window.innerWidth, "
        "overflow: document.documentElement.scrollWidth > window.innerWidth + 1})")


def main():
    # --- seed real data via API ---
    email = f"qa-{int(time.time())}@example.com"
    c = httpx.Client(base_url=API, timeout=180)
    r = c.post("/api/v1/auth/register", json={
        "email": email, "password": "qa-password-123", "display_name": "QA Analyst"})
    assert r.status_code == 201, r.text
    auth = r.json()
    token, user = auth["access_token"], auth["user"]
    h = {"Authorization": f"Bearer {token}"}
    ws = c.get("/api/v1/workspaces", headers=h).json()[0]["id"]
    r = c.post("/api/v1/collect", headers=h, json={"workspace_id": ws, "target": "example.com"})
    assert r.status_code == 200, r.text
    print("seed collect:", [(s["source_id"], s["status"]) for s in r.json()["sources"]])

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=BRAVE, headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("console", lambda m: summary["console_errors"].append(m.text[:300])
                if m.type == "error" else None)
        page.on("pageerror", lambda e: summary["page_errors"].append(str(e)[:300]))

        page.goto(WEB, wait_until="load", timeout=180000)
        page.wait_for_timeout(1500)
        shot(page, "01-login.png")
        summary["checks"]["login_overflow"] = overflow(page)

        page.evaluate(
            "([t, u]) => { localStorage.setItem('trace_token', t); "
            "localStorage.setItem('trace_user', JSON.stringify(u)); }",
            [token, user])
        page.reload(wait_until="load", timeout=180000)
        # App auto-navigates to Graph when data exists; go to Overview explicitly.
        page.get_by_role("button", name="Overview", exact=True).first.click()
        try:
            page.get_by_text("IP concealment", exact=False).first.wait_for(timeout=90000)
        except Exception:
            print("BODY DUMP:\n", page.inner_text("body")[:2000])
            raise
        page.wait_for_timeout(1200)
        shot(page, "02-overview.png")
        summary["checks"]["overview_overflow"] = overflow(page)
        body = page.inner_text("body")
        summary["checks"]["egress_panel_visible"] = "IP concealment" in body
        summary["checks"]["tor_active_visible"] = "TOR ACTIVE" in body
        summary["checks"]["simple_guide_visible"] = "New here?" in body

        # Switch to Expert mode so the full console (Control Center etc.) is visible
        _expert = page.get_by_role("button", name="Expert mode", exact=False)
        if _expert.count():
            _expert.first.click()
            page.wait_for_timeout(1200)

        # Control Center is platform-admin only: a plain analyst must not
        # even see the nav entry (no dead 403 panels). Admin coverage lives
        # in probe_admin.py against a fresh (owner) account.
        summary["checks"]["control_hidden_for_analyst"] = \
            page.get_by_role("button", name="Control Center", exact=True).count() == 0
        shot(page, "06-overview-expert.png")
        summary["checks"]["control_overflow"] = overflow(page)

        # Every-page tour: each nav view must render real content, no page errors
        for label in ["Search", "Investigations", "Entities", "Threat Intel",
                      "Monitoring", "Evidence", "Reports", "Sources", "Audit"]:
            slug = label.lower().replace(" ", "-")
            try:
                page.get_by_role("button", name=label, exact=True).first.click(timeout=20000)
                page.wait_for_timeout(1800)
                shot(page, f"view-{slug}.png")
                summary["checks"][f"view_{slug}_ok"] = len(page.inner_text("body")) > 200
            except Exception as exc:
                summary["checks"][f"view_{slug}_ok"] = False
                summary["console_errors"].append(f"view {label}: {str(exc)[:160]}")

        # AI Analyst: ask about a new person — TRACE must research it first
        try:
            page.get_by_role("button", name="AI Analyst", exact=True).first.click()
            page.wait_for_timeout(1500)
            page.fill("#cop-q", "Start the OSINT against Jane Doe")
            page.get_by_role("button", name="Ask analyst", exact=False).first.click()
            page.wait_for_selector("text=researched", timeout=300000)
            summary["checks"]["copilot_autocollect"] = True
            shot(page, "view-ai-analyst-autocollect.png")
        except Exception as exc:
            summary["checks"]["copilot_autocollect"] = False
            summary["console_errors"].append(f"copilot autocollect: {str(exc)[:200]}")

        page.get_by_role("button", name="Graph", exact=True).first.click()
        page.wait_for_function(
            "() => /[1-9]\\d*\\/\\d+ nodes/.test(document.body.innerText || '')",
            timeout=120000)
        page.wait_for_timeout(2500)
        shot(page, "02b-graph-standard.png")
        page.get_by_role("button", name="Geospatial", exact=True).first.click()
        page.wait_for_timeout(2000)
        shot(page, "03-graph-geospatial.png")
        summary["checks"]["graph_overflow"] = overflow(page)
        gbody = page.inner_text("body")
        summary["checks"]["geo_panel_visible"] = "Geospatial" in gbody and "unlocated" in gbody.lower()

        # Trigger a real in-flight request through the UI collect button
        # (goes through lib/api.ts request(), which drives the pulses).
        page.get_by_role("button", name="Overview", exact=True).first.click()
        page.wait_for_selector("#ov-target:not([disabled])", timeout=90000)
        page.wait_for_timeout(500)
        page.fill("#ov-target", "example.net")
        page.get_by_role("button", name="Collect", exact=False).first.click()
        page.wait_for_timeout(700)
        page.get_by_role("button", name="Graph", exact=True).first.click()
        page.wait_for_timeout(800)
        page.get_by_role("button", name="Geospatial", exact=True).first.click()
        page.wait_for_timeout(1200)
        pulses = page.evaluate("() => document.querySelectorAll('animateMotion').length")
        summary["checks"]["request_pulses_present"] = pulses
        shot(page, "04-graph-requests-in-flight.png")

        page.set_viewport_size({"width": 768, "height": 1024})
        page.wait_for_timeout(1500)
        shot(page, "05-graph-tablet.png")
        summary["checks"]["tablet_overflow"] = overflow(page)

        browser.close()
    print(json.dumps(summary, indent=1)[:4000])


if __name__ == "__main__":
    main()
