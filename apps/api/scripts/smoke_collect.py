"""Real-network collect smoke test for the TRACE API.

Usage (from anywhere, using the venv interpreter):
    python scripts/smoke_collect.py [target]     # default target: example.com

Starts the real uvicorn server on a free localhost port with a throwaway
SQLite database, registers a user, creates a workspace + investigation,
POSTs /api/v1/collect against REAL public sources (no mocks, no stubs), then
queries /api/v1/search, /api/v1/graph, /api/v1/sources and /api/v1/copilot/ask.
The server is always shut down afterwards. A JSON report is printed to stdout.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

import httpx

API_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _now():
    return datetime.now(timezone.utc).isoformat()


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    port = _free_port()
    tmpdir = tempfile.mkdtemp(prefix="trace-smoke-")
    db_path = os.path.join(tmpdir, "smoke.db").replace("\\", "/")
    env = dict(os.environ)
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    # Force the no-key copilot path for a deterministic smoke.
    for key in ("LLM_API_KEY", "LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL",
                "LLM_MODEL_FAST", "LLM_MODEL_SMART"):
        env.pop(key, None)
    base = f"http://127.0.0.1:{port}"
    log_path = os.path.join(tmpdir, "uvicorn.log")
    logf = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=API_DIR, env=env, stdout=logf, stderr=subprocess.STDOUT,
    )
    report = {"target": target, "base_url": base, "db_path": db_path,
              "started_at": _now(), "steps": []}
    client = httpx.Client(base_url=base, timeout=150)
    try:
        healthy = False
        r = None
        for _ in range(80):
            try:
                r = client.get("/health")
                if r.status_code == 200:
                    healthy = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        report["steps"].append({"step": "GET /health",
                                "status": r.status_code if r is not None else None,
                                "body": r.json() if healthy else None})
        if not healthy:
            raise RuntimeError("server did not become healthy: "
                               + open(log_path, encoding="utf-8", errors="ignore").read()[-1500:])

        email = f"smoke-{int(time.time())}@example.com"
        r = client.post("/api/v1/auth/register",
                        json={"email": email, "password": "smoke-password-123",
                              "display_name": "Smoke"})
        report["steps"].append({"step": "POST /api/v1/auth/register",
                                "status": r.status_code, "email": email})
        r.raise_for_status()
        token = r.json()["access_token"]
        h = {"Authorization": f"Bearer {token}"}

        r = client.get("/api/v1/workspaces", headers=h)
        report["steps"].append({"step": "GET /api/v1/workspaces",
                                "status": r.status_code, "body": r.json()})
        r = client.post("/api/v1/workspaces", headers=h,
                        json={"name": "Smoke Workspace"})
        report["steps"].append({"step": "POST /api/v1/workspaces",
                                "status": r.status_code})
        r.raise_for_status()
        ws = r.json()["id"]

        r = client.post("/api/v1/investigations", headers=h,
                        json={"workspace_id": ws, "title": f"Smoke {target}",
                              "targets": [target]})
        report["steps"].append({"step": "POST /api/v1/investigations",
                                "status": r.status_code,
                                "id": r.json().get("id")})
        r.raise_for_status()
        inv_id = r.json()["id"]

        t0 = time.time()
        r = client.post("/api/v1/collect", headers=h,
                        json={"workspace_id": ws, "investigation_id": inv_id,
                              "target": target})
        elapsed = round(time.time() - t0, 2)
        rb = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        report["steps"].append({
            "step": "POST /api/v1/collect", "status": r.status_code,
            "elapsed_seconds": elapsed,
            "sources": rb.get("sources"),
            "evidence_count": len(rb.get("evidence_ids", [])),
            "entity_count": len(rb.get("entities", [])),
            "relationship_count": len(rb.get("relationships", [])),
            "entities_sample": [
                {"type": e["type"], "value": e["normalized_value"],
                 "confidence": e["confidence"]}
                for e in rb.get("entities", [])[:15]],
            "relationships": [
                {"type": x["type"], "confidence": x["confidence"],
                 "evidence_ids": len(x["evidence_ids"])}
                for x in rb.get("relationships", [])],
        })
        r.raise_for_status()

        r = client.get("/api/v1/search", headers=h,
                       params={"q": target, "workspace_id": ws})
        sj = r.json()
        report["steps"].append({
            "step": "GET /api/v1/search", "status": r.status_code,
            "query": sj.get("query"), "coverage_note": sj.get("coverage_note"),
            "result_count": len(sj.get("results", [])),
            "top_results": [
                {"kind": x["kind"], "title": x["title"],
                 "entity_type": x["entity_type"], "source_id": x["source_id"],
                 "score": x["score"], "why": x["why"]}
                for x in sj.get("results", [])[:6]],
        })

        r = client.get("/api/v1/graph", headers=h, params={"workspace_id": ws})
        gj = r.json()
        report["steps"].append({
            "step": "GET /api/v1/graph", "status": r.status_code,
            "count": gj.get("count"), "edge_count": len(gj.get("edges", [])),
            "truncated": gj.get("truncated"),
            "node_types": sorted({n["type"] for n in gj.get("nodes", [])}),
            "edge_types": sorted({e["type"] for e in gj.get("edges", [])}),
        })

        r = client.get("/api/v1/sources", headers=h)
        report["steps"].append({
            "step": "GET /api/v1/sources", "status": r.status_code,
            "sources": [{"source_id": s["source_id"], "status": s["status"],
                         "evidence_count": s["evidence_count"],
                         "last_success_at": s["last_success_at"]}
                        for s in r.json()],
        })

        r = client.post("/api/v1/copilot/ask", headers=h,
                        json={"workspace_id": ws, "investigation_id": inv_id,
                              "question": f"What does {target} resolve to?"})
        cj = r.json()
        report["steps"].append({
            "step": "POST /api/v1/copilot/ask", "status": r.status_code,
            "mode": cj.get("mode"), "provider": cj.get("provider"),
            "citations": cj.get("citations"),
            "insufficient_evidence": cj.get("insufficient_evidence"),
            "answer": (cj.get("answer") or "")[:400],
        })
        report["ok"] = True
    except Exception as exc:  # noqa: BLE001
        report["ok"] = False
        report["error"] = repr(exc)
    finally:
        try:
            client.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        logf.close()
        report["server_stopped"] = proc.poll() is not None
        report["server_log_tail"] = open(log_path, encoding="utf-8", errors="ignore").read()[-1200:]
        report["finished_at"] = _now()
    print(json.dumps(report, indent=2, default=str))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
