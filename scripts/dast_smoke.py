#!/usr/bin/env python3
"""Local DAST smoke test for TRACE API (+ optional web frontend).

Exercises security headers, unauthenticated access denial, cross-workspace
authorization, executable upload rejection, audit chain validity, and (last)
API rate limiting. Uses only httpx from the API venv and refuses non-localhost
targets.

Usage:
    apps/api/.venv/Scripts/python.exe scripts/dast_smoke.py \
        --api-url http://127.0.0.1:8799 \
        [--web-url http://127.0.0.1:3799]

Notes:
    * Assumes a disposable/fresh API database: the first registered account
      (alice) becomes platform owner, which the rate-limit step requires.
    * The rate-limit step runs LAST and leaves RATE_LIMIT_PER_MIN lowered
      for the remainder of the 60s window. Do not point this at production.
    * Exits 0 only if every check passes; prints PASS/FAIL per check.
"""
import argparse
import sys
import uuid
from urllib.parse import urlparse

import httpx

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
RATE_LIMIT_SETTING = "15"


class Checker:
    def __init__(self):
        self.failures = []
        self.total = 0

    def check(self, name, ok, detail=""):
        self.total += 1
        status = "PASS" if ok else "FAIL"
        line = f"[{status}] {name}"
        if detail:
            line += f" -- {detail}"
        print(line)
        if not ok:
            self.failures.append((name, detail))
        return bool(ok)

    def summarize(self):
        passed = self.total - len(self.failures)
        print(f"\n{passed}/{self.total} checks passed")
        if self.failures:
            print("Failed checks:")
            for name, detail in self.failures:
                print(f"  - {name}: {detail}")
        return 0 if not self.failures else 1


def _require_localhost(url, label):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise SystemExit(f"{label} must be an http(s) URL: {url!r}")
    if (parsed.hostname or "").lower() not in LOCAL_HOSTS:
        raise SystemExit(
            f"{label} must target localhost/127.0.0.1/::1, refusing {url!r}")
    return url.rstrip("/")


def _token(resp):
    try:
        return (resp.json() or {}).get("access_token")
    except Exception:
        return None


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def run(args):
    api = _require_localhost(args.api_url, "--api-url")
    web = _require_localhost(args.web_url, "--web-url") if args.web_url else None
    c = Checker()
    run_id = uuid.uuid4().hex[:10]
    password = "Dast-Smoke-Passw0rd!"
    timeout = httpx.Timeout(args.timeout)

    api_client = httpx.Client(base_url=api, timeout=timeout, trust_env=False,
                              follow_redirects=False)
    unauth = httpx.Client(base_url=api, timeout=timeout, trust_env=False,
                          follow_redirects=False)
    bob = httpx.Client(base_url=api, timeout=timeout, trust_env=False,
                       follow_redirects=False)
    web_client = None

    try:
        # 1. Security headers -------------------------------------------------
        r = api_client.get("/api/v1/health")
        c.check("GET /api/v1/health returns 200", r.status_code == 200,
                f"status={r.status_code}")
        headers = {k.lower(): v for k, v in r.headers.items()}
        c.check("API X-Content-Type-Options nosniff",
                headers.get("x-content-type-options") == "nosniff",
                f"value={headers.get('x-content-type-options')!r}")
        c.check("API X-Frame-Options DENY",
                headers.get("x-frame-options") == "DENY",
                f"value={headers.get('x-frame-options')!r}")
        c.check("API Referrer-Policy no-referrer",
                headers.get("referrer-policy") == "no-referrer",
                f"value={headers.get('referrer-policy')!r}")
        c.check("API Cache-Control no-store",
                headers.get("cache-control") == "no-store",
                f"value={headers.get('cache-control')!r}")

        # 2. Unauthenticated protected endpoints must be 401 ------------------
        for path in ("/api/v1/workspaces", "/api/v1/entities",
                     "/api/v1/admin/settings", "/api/v1/audit"):
            r = unauth.get(path)
            c.check(f"Unauthenticated GET {path} -> 401",
                    r.status_code == 401, f"status={r.status_code}")

        # 3. Register two users + ownership/authorization checks --------------
        alice_email = f"alice-{run_id}@example.com"
        bob_email = f"bob-{run_id}@example.com"
        r = api_client.post("/api/v1/auth/register", json={
            "email": alice_email, "password": password, "display_name": "Alice DAST"})
        alice_token = _token(r)
        c.check("Register alice (201 + token)",
                r.status_code == 201 and bool(alice_token),
                f"status={r.status_code}")
        if not alice_token:
            return c.summarize()
        alice_h = _bearer(alice_token)

        r = bob.post("/api/v1/auth/register", json={
            "email": bob_email, "password": password, "display_name": "Bob DAST"})
        bob_token = _token(r)
        c.check("Register bob (201 + token)",
                r.status_code == 201 and bool(bob_token),
                f"status={r.status_code}")
        if not bob_token:
            return c.summarize()
        bob_h = _bearer(bob_token)

        r = api_client.post("/api/v1/workspaces", headers=alice_h,
                            json={"name": f"DAST Smoke {run_id}"})
        ws_id = (r.json() or {}).get("id") if r.status_code < 400 else None
        c.check("Alice creates workspace", r.status_code == 201 and bool(ws_id),
                f"status={r.status_code}")
        if not ws_id:
            return c.summarize()

        r = api_client.post("/api/v1/investigations", headers=alice_h, json={
            "workspace_id": ws_id, "title": "DAST Smoke Investigation"})
        inv_id = (r.json() or {}).get("id") if r.status_code < 400 else None
        c.check("Alice creates investigation",
                r.status_code == 201 and bool(inv_id), f"status={r.status_code}")

        marker = f"dast smoke evidence {run_id}"
        r = api_client.post(
            "/api/v1/evidence/upload", headers=alice_h,
            data={"workspace_id": ws_id, "investigation_id": inv_id or ""},
            files={"file": ("note.txt", marker.encode(), "text/plain")})
        ev_id = (r.json() or {}).get("id") if r.status_code < 400 else None
        ent_id = (r.json() or {}).get("entity_id") if r.status_code < 400 else None
        c.check("Alice uploads text evidence (201)",
                r.status_code == 201 and bool(ev_id), f"status={r.status_code}")

        r = api_client.post("/api/v1/reports", headers=alice_h, json={
            "workspace_id": ws_id, "investigation_id": inv_id,
            "title": "DAST Smoke Report", "body": "smoke report body"})
        report_id = (r.json() or {}).get("id") if r.status_code < 400 else None
        c.check("Alice creates persisted report (201)",
                r.status_code == 201 and bool(report_id), f"status={r.status_code}")

        # Bob sees none of Alice's workspace data.
        r = bob.get("/api/v1/workspaces", headers=bob_h)
        try:
            bob_ws_ids = {w.get("id") for w in (r.json() or [])}
        except Exception:
            bob_ws_ids = set()
        c.check("Bob workspace list excludes Alice's workspace",
                r.status_code == 200 and ws_id not in bob_ws_ids,
                f"status={r.status_code}")

        bob_reads = [
            ("Alice investigation", f"/api/v1/investigations/{inv_id}"),
            ("Alice entity", f"/api/v1/entities/{ent_id}"),
            ("Alice graph", f"/api/v1/graph?workspace_id={ws_id}"),
            ("Alice evidence", f"/api/v1/evidence/{ev_id}"),
            ("Alice evidence list", f"/api/v1/evidence?workspace_id={ws_id}"),
            ("Alice report", f"/api/v1/reports/{report_id}"),
            ("Alice report export", f"/api/v1/reports/{inv_id}/export?format=json"),
            ("Alice audit", f"/api/v1/audit?workspace_id={ws_id}"),
        ]
        for label, path in bob_reads:
            if path.endswith("None") or "None?" in path:
                c.check(f"Bob denied {label}", False, "missing resource id")
                continue
            r = bob.get(path, headers=bob_h)
            c.check(f"Bob denied GET {label} (403/404)",
                    r.status_code in (403, 404), f"status={r.status_code}")

        # Bob cannot write into Alice's workspace.
        r = bob.post("/api/v1/collect", headers=bob_h,
                     json={"workspace_id": ws_id, "target": "example.com"})
        c.check("Bob denied POST /collect into Alice workspace (403/404)",
                r.status_code in (403, 404), f"status={r.status_code}")
        r = bob.post(
            "/api/v1/evidence/upload", headers=bob_h,
            data={"workspace_id": ws_id},
            files={"file": ("bob.txt", b"bob was here", "text/plain")})
        c.check("Bob denied POST /evidence/upload into Alice workspace (403/404)",
                r.status_code in (403, 404), f"status={r.status_code}")
        r = bob.post("/api/v1/investigations", headers=bob_h, json={
            "workspace_id": ws_id, "title": "bob probe"})
        c.check("Bob denied POST /investigations into Alice workspace (403/404)",
                r.status_code in (403, 404), f"status={r.status_code}")
        r = bob.post("/api/v1/jobs", headers=bob_h, json={
            "workspace_id": ws_id, "kind": "collect", "target": "example.com"})
        c.check("Bob denied POST /jobs into Alice workspace (403/404)",
                r.status_code in (403, 404), f"status={r.status_code}")

        # Cross-workspace investigation_id must be rejected (IDOR guard).
        if inv_id:
            r = bob.post(
                "/api/v1/evidence/upload", headers=bob_h,
                data={"workspace_id": ws_id, "investigation_id": inv_id},
                files={"file": ("bob.txt", b"bob was here", "text/plain")})
            # Bob has no access to Alice workspace at all -> 403/404. Also test
            # against Bob's own workspace referencing Alice's investigation.
            bob_ws = (bob.get("/api/v1/workspaces", headers=bob_h).json() or [{}])[0]
            bob_ws_id = bob_ws.get("id")
            if bob_ws_id:
                r = bob.post(
                    "/api/v1/evidence/upload", headers=bob_h,
                    data={"workspace_id": bob_ws_id, "investigation_id": inv_id},
                    files={"file": ("bob.txt", b"bob was here", "text/plain")})
                c.check("Cross-workspace investigation_id upload rejected (4xx)",
                        r.status_code in (400, 403, 404, 422),
                        f"status={r.status_code}")

        # 4. Executable upload rejected ---------------------------------------
        r = api_client.post(
            "/api/v1/evidence/upload", headers=alice_h,
            data={"workspace_id": ws_id},
            files={"file": ("malware.exe", b"MZ\x90\x00fake-exe", "application/octet-stream")})
        c.check("Upload .exe rejected (4xx)",
                400 <= r.status_code < 500, f"status={r.status_code}")
        r = api_client.post(
            "/api/v1/evidence/upload", headers=alice_h,
            data={"workspace_id": ws_id},
            files={"file": ("notes.txt", b"MZ\x90\x00fake-mz-in-txt", "text/plain")})
        c.check("Upload MZ executable signature in .txt rejected (4xx)",
                400 <= r.status_code < 500, f"status={r.status_code}")

        # 6. Audit chain valid after actions ----------------------------------
        r = api_client.get(f"/api/v1/audit?workspace_id={ws_id}", headers=alice_h)
        valid = None
        try:
            valid = (r.json() or {}).get("chain_valid")
        except Exception:
            valid = None
        c.check("Alice audit chain_valid is true",
                r.status_code == 200 and valid is True,
                f"status={r.status_code} chain_valid={valid!r}")

        # 7. Optional web frontend checks -------------------------------------
        if web:
            web_client = httpx.Client(base_url=web, timeout=timeout, trust_env=False,
                                      follow_redirects=False)
            r = web_client.get("/")
            c.check("Web GET / returns 200", r.status_code == 200,
                    f"status={r.status_code}")
            h = {k.lower(): v for k, v in r.headers.items()}
            csp = h.get("content-security-policy", "")
            c.check("Web Content-Security-Policy present", bool(csp),
                    f"value={csp[:120]!r}")
            c.check("Web CSP contains default-src 'self'",
                    "default-src 'self'" in csp, f"csp={csp[:200]!r}")
            c.check("Web CSP contains frame-ancestors 'none'",
                    "frame-ancestors 'none'" in csp, f"csp={csp[:200]!r}")
            c.check("Web X-Content-Type-Options nosniff",
                    h.get("x-content-type-options") == "nosniff",
                    f"value={h.get('x-content-type-options')!r}")
            c.check("Web frame protection (X-Frame-Options DENY or CSP frame-ancestors)",
                    h.get("x-frame-options") == "DENY" or "frame-ancestors 'none'" in csp,
                    f"x-frame-options={h.get('x-frame-options')!r}")
            c.check("Web Referrer-Policy present", bool(h.get("referrer-policy")),
                    f"value={h.get('referrer-policy')!r}")
            c.check("Web Permissions-Policy present", bool(h.get("permissions-policy")),
                    f"value={h.get('permissions-policy')!r}")
            body = r.text or ""
            c.check("Web body has html root marker and is non-empty",
                    len(body) > 50 and "<html" in body.lower(),
                    f"bytes={len(body)}")

        # 5. Rate limiting (LAST: leaves the disposable test server limited) --
        r = api_client.put("/api/v1/admin/settings", headers=alice_h,
                           json={"values": {"RATE_LIMIT_PER_MIN": RATE_LIMIT_SETTING}})
        c.check(f"Alice (platform owner) sets RATE_LIMIT_PER_MIN={RATE_LIMIT_SETTING}",
                r.status_code == 200, f"status={r.status_code}")
        if r.status_code == 200:
            statuses = []
            rate_limited_code = False
            for _ in range(25):
                br = api_client.get("/api/v1/health", headers=alice_h)
                statuses.append(br.status_code)
                if br.status_code == 429:
                    try:
                        if (br.json() or {}).get("code") == "rate_limited":
                            rate_limited_code = True
                    except Exception:
                        pass
            c.check("Burst > limit produces 429 rate_limited",
                    429 in statuses and rate_limited_code,
                    f"statuses={sorted(set(statuses))} code_ok={rate_limited_code}")
            print("NOTE: script assumes a disposable API server; "
                  "RATE_LIMIT_PER_MIN was intentionally left lowered for this run.")
    finally:
        for cl in (api_client, unauth, bob, web_client):
            if cl is not None:
                try:
                    cl.close()
                except Exception:
                    pass
    return c.summarize()


def main():
    parser = argparse.ArgumentParser(description="TRACE local DAST smoke test")
    parser.add_argument("--api-url", default="http://127.0.0.1:8799",
                        help="Local TRACE API base URL (default http://127.0.0.1:8799)")
    parser.add_argument("--web-url", default=None,
                        help="Optional local TRACE web base URL (e.g. http://127.0.0.1:3799)")
    parser.add_argument("--timeout", type=float, default=20.0,
                        help="Per-request timeout in seconds (default 20)")
    args = parser.parse_args()
    sys.exit(run(args))


if __name__ == "__main__":
    main()
