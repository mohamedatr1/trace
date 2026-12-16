"""Admin browser check: register FIRST user (platform owner), open Control
Center, start worker, run monitoring now, run eval, run benchmarks.
Screenshots -> %TEMP%/ocx/trace-qa/07..09.
"""
import json
import os
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

API = "http://127.0.0.1:8011"
WEB = f"http://127.0.0.1:{_os.environ.get('TRACE_WEB_PORT', '3000')}"
BRAVE = r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
OUT = Path(os.environ.get("TEMP", r"C:\Users\IT DOCTOR\AppData\Local\Temp")) / "ocx" / "trace-qa"
OUT.mkdir(parents=True, exist_ok=True)
summary = {"console_errors": [], "steps": {}}

email = f"admin-{int(time.time())}@example.com"
c = httpx.Client(base_url=API, timeout=120)
r = c.post("/api/v1/auth/register", json={
    "email": email, "password": "qa-password-123", "display_name": "Platform Owner"})
assert r.status_code == 201, r.text
auth = r.json()
print("first-user role:", auth["user"]["role"])
token, user = auth["access_token"], auth["user"]

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=BRAVE, headless=True)
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.on("console", lambda m: summary["console_errors"].append(m.text[:200])
            if m.type == "error" else None)
    page.on("pageerror", lambda e: summary["console_errors"].append("PAGEERR " + str(e)[:200]))
    page.goto(WEB, wait_until="load", timeout=180000)
    page.evaluate(
        "([t, u]) => { localStorage.setItem('trace_token', t); "
        "localStorage.setItem('trace_user', JSON.stringify(u)); }",
        [token, user])
    page.reload(wait_until="load", timeout=180000)
    _expert = page.get_by_role("button", name="Expert mode", exact=False)
    if _expert.count():
        _expert.first.click()
        page.wait_for_timeout(1000)
    page.get_by_role("button", name="Control Center", exact=True).first.click()
    page.get_by_text("Background worker", exact=False).first.wait_for(timeout=60000)
    page.wait_for_timeout(2500)
    page.screenshot(path=str(OUT / "07-control-admin.png"))
    body = page.inner_text("body")
    summary["steps"]["admin_error_banner_absent"] = "Platform admin role" not in body
    summary["steps"]["settings_loaded"] = "opencode-go" in body

    page.get_by_role("button", name="Start", exact=True).first.click()
    page.wait_for_timeout(2500)
    summary["steps"]["worker_running"] = "RUNNING" in page.inner_text("body")

    page.get_by_role("button", name="Run evaluation", exact=False).first.click()
    page.wait_for_selector("text=Eval complete", timeout=180000)
    summary["steps"]["eval_complete"] = True

    page.get_by_role("button", name="Run benchmarks", exact=False).first.click()
    page.wait_for_selector("text=Benchmarks complete", timeout=300000)
    summary["steps"]["benchmark_complete"] = True

    # Durable job queue: enqueue an async collect and watch it finish
    page.get_by_role("button", name="Enqueue collect job", exact=False).first.click()
    page.wait_for_selector("text=Job queued", timeout=60000)
    summary["steps"]["job_queued"] = True

    # Backup now
    page.get_by_role("button", name="Run backup now", exact=False).first.click()
    page.wait_for_selector("text=Backup created", timeout=120000)
    summary["steps"]["backup_created"] = True

    # Install drill (preflight + backup + real TLS handshake)
    page.get_by_role("button", name="Run install drill", exact=False).first.click()
    page.wait_for_selector("text=TLS handshake drill", timeout=300000)
    summary["steps"]["drill_ran"] = True
    page.wait_for_timeout(1000)
    page.screenshot(path=str(OUT / "08-control-after-runs.png"))
    browser.close()

print(json.dumps(summary, indent=1)[:3000])
