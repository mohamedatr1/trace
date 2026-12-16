#!/usr/bin/env python3
"""Sustained-load / soak test for a running TRACE API instance.

Usage (from repo root, API venv Python -- needs httpx):
    apps\\api\\.venv\\Scripts\\python.exe scripts\\soak_test.py ^
        --base-url http://127.0.0.1:8899 --duration 180 --concurrency 8 ^
        --output C:\\Users\\...\\soak_summary.json

The script registers (or logs in) a user, creates a workspace, an
investigation, several small text evidence uploads and a report, then runs
concurrent worker threads for --duration seconds mixing:

  * GET  /health
  * GET  /api/v1/search?q=zephyrion&workspace_id=...
  * GET  /api/v1/entities?workspace_id=...
  * GET  /api/v1/graph?workspace_id=...
  * GET  /api/v1/audit?limit=50
  * POST /api/v1/investigations              (write)
  * POST /api/v1/reports                     (write)
  * POST /api/v1/evidence/upload (multipart) (write)

It reports total requests, 2xx/4xx/5xx/transport errors, latency p50/p95/p99/
max, per-endpoint breakdown, and throughput. Summary JSON is written to the
--output path, or stdout when omitted. Setup/usage errors exit non-zero.

Only local API traffic is generated. No external hosts are contacted.
"""
import argparse
import json
import os
import random
import statistics
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

try:
    import httpx
except ImportError as exc:  # pragma: no cover
    print("soak_test.py requires httpx (run with apps/api/.venv/Scripts/python.exe): "
          f"{exc}", file=sys.stderr)
    raise SystemExit(2)

DEFAULT_PASSWORD = "SoakPass-2026!Load"
SEARCH_TOKEN = "zephyrion"

# Weighted workload (percent). Reads = 82%, writes = 18%.
WORKLOAD = [
    ("health", 20),
    ("search", 20),
    ("entities", 15),
    ("graph", 15),
    ("audit", 12),
    ("create_investigation", 9),
    ("create_report", 6),
    ("upload_evidence", 3),
]
WORKLOAD_TOTAL = sum(w for _, w in WORKLOAD)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def latency_stats(values) -> dict:
    """Percentile/max/mean latency stats in milliseconds (linear interpolation)."""
    vals = sorted(float(v) for v in values)
    if not vals:
        return {"count": 0, "p50_ms": None, "p95_ms": None, "p99_ms": None,
                "max_ms": None, "mean_ms": None}

    def pct(p: float):
        if len(vals) == 1:
            return vals[0]
        k = (len(vals) - 1) * p
        lo = int(k)
        hi = min(lo + 1, len(vals) - 1)
        frac = k - lo
        return vals[lo] + (vals[hi] - vals[lo]) * frac

    return {
        "count": len(vals),
        "p50_ms": round(pct(0.50), 3),
        "p95_ms": round(pct(0.95), 3),
        "p99_ms": round(pct(0.99), 3),
        "max_ms": round(vals[-1], 3),
        "mean_ms": round(statistics.fmean(vals), 3),
    }


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="TRACE API sustained-load soak test")
    p.add_argument("--base-url", default="http://127.0.0.1:8000",
                   help="API origin (default http://127.0.0.1:8000)")
    p.add_argument("--duration", type=float, default=30.0,
                   help="Load window in seconds (default 30)")
    p.add_argument("--concurrency", type=int, default=8,
                   help="Concurrent worker threads (default 8)")
    p.add_argument("--email", default=None,
                   help="Existing/desired account email (default: unique soak user)")
    p.add_argument("--password", default=None,
                   help="Account password (default: generated)")
    p.add_argument("--output", default=None,
                   help="Write summary JSON to this path (default stdout)")
    p.add_argument("--think-ms", type=float, default=0.0,
                   help="Optional per-iteration sleep per worker in ms (default 0)")
    p.add_argument("--timeout", type=float, default=20.0,
                   help="Per-request timeout seconds (default 20)")
    p.add_argument("--seed", type=int, default=42,
                   help="RNG seed for workload selection")
    args = p.parse_args(argv)
    if args.duration <= 0:
        p.error("--duration must be > 0")
    if args.concurrency < 1:
        p.error("--concurrency must be >= 1")
    args.base_url = args.base_url.rstrip("/")
    return args


def wait_for_health(client, base_url: str, timeout_s: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout_s
    last_err = None
    attempts = 0
    t0 = time.monotonic()
    while time.monotonic() < deadline:
        attempts += 1
        try:
            r = client.get(base_url + "/health")
            if r.status_code == 200:
                return {
                    "ok": True,
                    "attempts": attempts,
                    "wait_ms": round((time.monotonic() - t0) * 1000, 1),
                    "body": _safe_json(r),
                }
            last_err = f"HTTP {r.status_code}"
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        time.sleep(0.4)
    raise RuntimeError(f"API not healthy at {base_url}/health within {timeout_s}s: {last_err}")


def _safe_json(resp):
    try:
        return resp.json()
    except Exception:
        return None


def auth_setup(client, base_url: str, email: str | None, password: str | None) -> dict:
    stamp = int(time.time())
    provided = bool(email)
    email = (email or f"soak-{stamp}-{os.getpid()}-{uuid.uuid4().hex[:6]}@trace.local").strip().lower()
    password = password or DEFAULT_PASSWORD
    payload = {"email": email, "password": password, "display_name": "Soak Runner"}

    t0 = time.perf_counter()
    r = client.post(base_url + "/api/v1/auth/register", json=payload)
    action = "register"
    if provided and r.status_code != 201:
        # Explicit credentials: prefer logging into the existing account.
        action = "login"
        r = client.post(base_url + "/api/v1/auth/login", json={
            "email": email, "password": password})
    if r.status_code not in (200, 201):
        raise RuntimeError(
            f"auth {action} failed -> {r.status_code}: {r.text[:400]}")
    body = _safe_json(r) or {}
    if body.get("mfa_required"):
        raise RuntimeError("account requires MFA; soak test does not support MFA accounts")
    token = body.get("access_token")
    if not token:
        raise RuntimeError(f"auth {action} response missing access_token: {r.text[:300]}")
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    return {
        "action": action,
        "email": email,
        "user": body.get("user"),
        "access_token": token,
        "duration_ms": elapsed_ms,
    }


def seed_soak_context(client, base_url: str, token: str) -> dict:
    """Create workspace, investigation, evidence uploads, and baseline report."""
    headers = {"Authorization": f"Bearer {token}"}
    stamp = time.strftime("%Y%m%d-%H%M%S")
    ctx = {"headers": headers, "stamp": stamp, "setup_timings_ms": {}}

    t0 = time.perf_counter()
    r = client.post(base_url + "/api/v1/workspaces",
                    headers=headers, json={"name": f"Soak Workspace {stamp}"})
    if r.status_code != 201:
        raise RuntimeError(f"create workspace -> {r.status_code}: {r.text[:400]}")
    ws_id = r.json()["id"]
    ctx["workspace_id"] = ws_id
    ctx["setup_timings_ms"]["workspace_create"] = round((time.perf_counter() - t0) * 1000, 1)

    t0 = time.perf_counter()
    r = client.post(base_url + "/api/v1/investigations", headers=headers, json={
        "workspace_id": ws_id,
        "title": "Soak Investigation",
        "scope": "Sustained-load soak test",
        "targets": ["soak-drill.example"],
    })
    if r.status_code != 201:
        raise RuntimeError(f"create investigation -> {r.status_code}: {r.text[:400]}")
    inv_id = r.json()["id"]
    ctx["investigation_id"] = inv_id
    ctx["setup_timings_ms"]["investigation_create"] = round((time.perf_counter() - t0) * 1000, 1)

    # Several small text evidence files (multipart upload -> search_terms rows).
    t0 = time.perf_counter()
    evidence_ids = []
    for i in range(4):
        content = (
            f"TRACE soak evidence document {i}.\n"
            f"Unique codename {SEARCH_TOKEN} repeated for search ranking.\n"
            f"Target soak-drill.example resolves to 203.0.113.{10 + i}.\n"
            f"Baseline marker soak-token-{i}.\n"
        ).encode("utf-8")
        r = client.post(
            base_url + "/api/v1/evidence/upload",
            headers=headers,
            data={"workspace_id": ws_id, "investigation_id": inv_id},
            files={"file": (f"soak_seed_{i}.txt", content, "text/plain")},
        )
        if r.status_code != 201:
            raise RuntimeError(f"seed upload {i} -> {r.status_code}: {r.text[:400]}")
        evidence_ids.append(r.json()["id"])
    ctx["seed_evidence_ids"] = evidence_ids
    ctx["setup_timings_ms"]["seed_uploads"] = round((time.perf_counter() - t0) * 1000, 1)

    # Baseline report.
    t0 = time.perf_counter()
    r = client.post(base_url + "/api/v1/reports", headers=headers, json={
        "workspace_id": ws_id,
        "investigation_id": inv_id,
        "title": "Soak Baseline Report",
        "body": "Baseline report for sustained-load soak test (zephyrion).",
    })
    if r.status_code != 201:
        raise RuntimeError(f"create report -> {r.status_code}: {r.text[:400]}")
    ctx["report_id"] = r.json()["id"]
    ctx["setup_timings_ms"]["report_create"] = round((time.perf_counter() - t0) * 1000, 1)

    # Sanity: search returns the seeded evidence (200 + non-empty result).
    t0 = time.perf_counter()
    r = client.get(base_url + "/api/v1/search", headers=headers,
                   params={"q": SEARCH_TOKEN, "workspace_id": ws_id})
    if r.status_code != 200:
        raise RuntimeError(f"seed search -> {r.status_code}: {r.text[:400]}")
    results = (r.json() or {}).get("results") or []
    if not results:
        raise RuntimeError("seed search returned no results")
    ctx["seed_search_results"] = len(results)
    ctx["setup_timings_ms"]["seed_search"] = round((time.perf_counter() - t0) * 1000, 1)
    return ctx


def choose_op(rng: random.Random) -> str:
    pick = rng.uniform(0, WORKLOAD_TOTAL)
    acc = 0.0
    for name, weight in WORKLOAD:
        acc += weight
        if pick <= acc:
            return name
    return WORKLOAD[-1][0]


def worker_loop(idx: int, args, ctx: dict, barrier: threading.Barrier,
                start_event: threading.Event, window: dict, records: list,
                failures: list, fail_lock: threading.Lock) -> None:
    """One concurrent worker. Appends (op, status, latency_ms, error) tuples."""
    base = args.base_url
    ws_id = ctx["workspace_id"]
    inv_id = ctx["investigation_id"]
    headers = ctx["headers"]
    rng = random.Random(args.seed + idx * 1009)
    local = []
    counter = 0
    client = httpx.Client(
        timeout=httpx.Timeout(args.timeout),
        limits=httpx.Limits(max_connections=4, max_keepalive_connections=4),
        follow_redirects=False,
    )
    try:
        barrier.wait(timeout=120)
        start_event.wait(timeout=120)
        deadline = window["deadline"]
        think_s = max(0.0, args.think_ms) / 1000.0
        while time.monotonic() < deadline:
            counter += 1
            op = choose_op(rng)
            status = None
            error = None
            sample = None
            t0 = time.perf_counter()
            try:
                if op == "health":
                    resp = client.get(base + "/health")
                elif op == "search":
                    resp = client.get(base + "/api/v1/search", headers=headers,
                                      params={"q": SEARCH_TOKEN, "workspace_id": ws_id})
                elif op == "entities":
                    resp = client.get(base + "/api/v1/entities", headers=headers,
                                      params={"workspace_id": ws_id, "limit": 50})
                elif op == "graph":
                    resp = client.get(base + "/api/v1/graph", headers=headers,
                                      params={"workspace_id": ws_id, "limit": 200})
                elif op == "audit":
                    resp = client.get(base + "/api/v1/audit", headers=headers,
                                      params={"limit": 50})
                elif op == "create_investigation":
                    resp = client.post(base + "/api/v1/investigations", headers=headers,
                                       json={"workspace_id": ws_id,
                                             "title": f"Soak investigation w{idx}-{counter}",
                                             "scope": "load", "targets": ["soak-drill.example"]})
                elif op == "create_report":
                    resp = client.post(base + "/api/v1/reports", headers=headers,
                                       json={"workspace_id": ws_id,
                                             "investigation_id": inv_id,
                                             "title": f"Soak report w{idx}-{counter}",
                                             "body": "Concurrent soak report body."})
                elif op == "upload_evidence":
                    content = (
                        f"Soak upload worker {idx} request {counter}.\n"
                        f"{SEARCH_TOKEN} soak-drill.example 203.0.113.55.\n"
                    ).encode("utf-8")
                    resp = client.post(
                        base + "/api/v1/evidence/upload", headers=headers,
                        data={"workspace_id": ws_id, "investigation_id": inv_id},
                        files={"file": (f"soak_w{idx}_{counter}.txt", content, "text/plain")},
                    )
                else:  # pragma: no cover
                    raise RuntimeError(f"unknown op {op}")
                status = int(resp.status_code)
                if status >= 400 and len(failures) < 20:
                    sample = resp.text[:240]
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"[:240]
            latency_ms = (time.perf_counter() - t0) * 1000.0
            local.append((op, status, latency_ms, error))
            if (error is not None or (status is not None and status >= 400)) and sample:
                with fail_lock:
                    if len(failures) < 20:
                        failures.append({"worker": idx, "op": op, "status": status,
                                         "error": error, "body": sample})
            if think_s:
                time.sleep(think_s)
    except Exception as exc:  # pragma: no cover - barrier/thread setup failure
        with fail_lock:
            failures.append({"worker": idx, "op": "worker_loop", "status": None,
                             "error": f"worker crashed: {type(exc).__name__}: {exc}",
                             "body": None})
    finally:
        try:
            client.close()
        except Exception:
            pass
        records.extend(local)

def build_summary(args, ctx, auth_info, health, records, failures,
                  actual_s, window_start_iso, window_end_iso) -> dict:
    total = len(records)
    errors = sum(1 for _, st, _, _ in records if st is None)
    successes = sum(1 for _, st, _, _ in records
                    if st is not None and 200 <= st < 300)
    c4xx = sum(1 for _, st, _, _ in records
                if st is not None and 400 <= st < 500)
    c5xx = sum(1 for _, st, _, _ in records
                if st is not None and 500 <= st < 600)
    other = total - successes - c4xx - c5xx - errors
    status_counts = {}
    for _, st, _, _ in records:
        key = "error" if st is None else str(st)
        status_counts[key] = status_counts.get(key, 0) + 1

    all_lat = [lat for _, _, lat, _ in records]
    ok_lat = [lat for _, st, lat, _ in records
              if st is not None and 200 <= st < 300]

    by_op = {}
    for name, _weight in WORKLOAD:
        rows = [r for r in records if r[0] == name]
        ops_lat = [r[2] for r in rows]
        st_counts = {}
        for r in rows:
            key = "error" if r[1] is None else str(r[1])
            st_counts[key] = st_counts.get(key, 0) + 1
        by_op[name] = {
            "count": len(rows),
            "rps": round(len(rows) / actual_s, 2) if actual_s > 0 else None,
            "successes_2xx": sum(1 for r in rows if r[1] is not None and 200 <= r[1] < 300),
            "client_errors_4xx": sum(1 for r in rows if r[1] is not None and 400 <= r[1] < 500),
            "server_errors_5xx": sum(1 for r in rows if r[1] is not None and 500 <= r[1] < 600),
            "errors": sum(1 for r in rows if r[1] is None),
            "status_counts": st_counts,
            "latency_ms": latency_stats(ops_lat),
        }

    setup_summary = {
        k: v for k, v in ctx.items()
        if k not in ("headers",)
    }
    return {
        "soak": True,
        "ok": True,
        "started_at": window_start_iso,
        "finished_at": window_end_iso,
        "base_url": args.base_url,
        "config": {
            "duration_s": args.duration,
            "concurrency": args.concurrency,
            "think_ms": args.think_ms,
            "timeout_s": args.timeout,
            "seed": args.seed,
            "workload_weights_pct": {k: w for k, w in WORKLOAD},
        },
        "client": {
            "httpx_version": httpx.__version__,
            "python": sys.version.split()[0],
            "pid": os.getpid(),
        },
        "setup": {
            "health": health,
            "auth": auth_info,
            "context": setup_summary,
        },
        "window": {
            "target_duration_s": args.duration,
            "actual_duration_s": round(actual_s, 3),
        },
        "summary": {
            "total_requests": total,
            "successes_2xx": successes,
            "client_errors_4xx": c4xx,
            "server_errors_5xx": c5xx,
            "other_status": other,
            "transport_errors": errors,
            "success_rate_pct": round(100.0 * successes / total, 3) if total else 0.0,
            "throughput_rps": round(total / actual_s, 2) if actual_s > 0 else None,
            "status_counts": status_counts,
            "latency_ms": latency_stats(all_lat),
            "latency_2xx_ms": latency_stats(ok_lat),
        },
        "by_endpoint": by_op,
        "failure_samples": failures[:20],
    }


def emit(summary: dict, output_path: str | None) -> None:
    text = json.dumps(summary, indent=2, default=str)
    if output_path:
        out = os.path.abspath(output_path)
        parent = os.path.dirname(out)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        log(f"soak summary written to {out}")
    else:
        print(text)


def main(argv=None) -> int:
    args = parse_args(argv)
    started = now_iso()
    t_proc = time.perf_counter()
    summary = {
        "soak": True,
        "ok": False,
        "started_at": started,
        "base_url": args.base_url,
        "config": {
            "duration_s": args.duration,
            "concurrency": args.concurrency,
            "think_ms": args.think_ms,
            "timeout_s": args.timeout,
            "seed": args.seed,
            "workload_weights_pct": {k: w for k, w in WORKLOAD},
        },
        "client": {
            "httpx_version": httpx.__version__,
            "python": sys.version.split()[0],
            "pid": os.getpid(),
        },
    }
    exit_code = 0
    client = None
    try:
        client = httpx.Client(timeout=httpx.Timeout(args.timeout), follow_redirects=False)
        log(f"[soak] waiting for {args.base_url}/health ...")
        health = wait_for_health(client, args.base_url, 60.0)
        log(f"[soak] health OK after {health['wait_ms']} ms")

        auth = auth_setup(client, args.base_url, args.email, args.password)
        token = auth.pop("access_token")
        log(f"[soak] auth {auth['action']} as {auth['email']} ({auth['duration_ms']} ms)")

        ctx = seed_soak_context(client, args.base_url, token)
        log(f"[soak] seeded workspace={ctx['workspace_id']} investigation={ctx['investigation_id']} "
            f"evidence={len(ctx['seed_evidence_ids'])} search_results={ctx['seed_search_results']}")
        try:
            client.close()
        finally:
            client = None

        records = []
        failures = []
        fail_lock = threading.Lock()
        ready = threading.Barrier(args.concurrency + 1)
        start_event = threading.Event()
        window = {}
        threads = []
        for i in range(args.concurrency):
            t = threading.Thread(
                target=worker_loop,
                args=(i, args, ctx, ready, start_event, window, records, failures, fail_lock),
                name=f"soak-worker-{i}", daemon=True)
            t.start()
            threads.append(t)
        ready.wait(timeout=120)
        window_start_iso = now_iso()
        log(f"[soak] starting load: duration={args.duration}s concurrency={args.concurrency}")
        t0 = time.monotonic()
        window["deadline"] = t0 + args.duration
        start_event.set()
        for t in threads:
            t.join(timeout=args.duration + args.timeout + 30)
        t_end = time.monotonic()
        window_end_iso = now_iso()
        actual_s = max(0.001, t_end - t0)
        alive = [t.name for t in threads if t.is_alive()]
        log(f"[soak] load window finished in {actual_s:.2f}s; collected {len(records)} records")

        final = build_summary(args, ctx, auth, health, records, failures,
                              actual_s, window_start_iso, window_end_iso)
        if alive:
            final["worker_threads_still_alive"] = alive
        # Preserve wall-clock test timestamps in addition to worker window.
        final["started_at"] = started
        final["finished_at"] = window_end_iso
        final["total_script_duration_s"] = round(time.perf_counter() - t_proc, 3)
        final["ok"] = True
        summary = final
    except Exception as exc:
        exit_code = 1
        summary["ok"] = False
        summary["error"] = f"{type(exc).__name__}: {exc}"
        summary["finished_at"] = now_iso()
        summary["total_script_duration_s"] = round(time.perf_counter() - t_proc, 3)
        log(f"[soak] FAILED: {summary['error']}")
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    emit(summary, args.output)
    if summary.get("ok"):
        s = summary["summary"]
        lat = s["latency_ms"]
        log(
            "[soak] OK: total=%d 2xx=%d 4xx=%d 5xx=%d errors=%d rps=%.2f "
            "p50=%.2fms p95=%.2fms p99=%.2fms max=%.2fms" % (
                s["total_requests"], s["successes_2xx"], s["client_errors_4xx"],
                s["server_errors_5xx"], s["transport_errors"],
                s["throughput_rps"] or 0.0,
                lat["p50_ms"] or 0.0, lat["p95_ms"] or 0.0,
                lat["p99_ms"] or 0.0, lat["max_ms"] or 0.0))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())