"""Performance benchmarks (dashboard-runnable, measured not invented).

Runs bounded in-process load against the real FastAPI app via TestClient:
search/graph/entities/health latency distributions, report generation
(JSON + PDF), concurrent search throughput/error rate, and DB row counts.
Every run persists as a BenchmarkRun row so regressions are visible.
"""
import statistics
import time
from concurrent.futures import ThreadPoolExecutor


def _stats(name, samples_ms, errors=0):
    if not samples_ms:
        return {"name": name, "count": 0, "errors": errors,
                "mean_ms": None, "p50_ms": None, "p95_ms": None, "max_ms": None}
    s = sorted(samples_ms)
    p95 = s[min(len(s) - 1, int(len(s) * 0.95))]
    return {
        "name": name,
        "count": len(s),
        "errors": errors,
        "mean_ms": round(statistics.mean(s), 2),
        "p50_ms": round(statistics.median(s), 2),
        "p95_ms": round(p95, 2),
        "max_ms": round(max(s), 2),
    }


def run_benchmarks(db, workspace_id, user_id):
    from fastapi.testclient import TestClient

    from .main import app as fastapi_app
    from .models import BenchmarkRun, Entity, Evidence, Investigation, Relationship
    from .security import create_session

    token = create_session(db, user_id)
    db.commit()
    headers = {"Authorization": f"Bearer {token}"}

    def timed(client, method, path, **kw):
        t0 = time.time()
        r = client.request(method, path, headers=headers, **kw)
        return (time.time() - t0) * 1000, r

    metrics = {}
    with TestClient(fastapi_app) as client:
        # health
        samples, errors = [], 0
        for _ in range(20):
            ms, r = timed(client, "GET", "/health")
            errors += 0 if r.status_code == 200 else 1
            samples.append(ms)
        metrics["health"] = _stats("health", samples, errors)

        # search (exact + miss)
        samples, errors = [], 0
        for q in ("example", "example.com", "nomatch-xyz", "dns") * 4:
            ms, r = timed(client, "GET",
                          f"/api/v1/search?q={q}&workspace_id={workspace_id}&limit=25")
            errors += 0 if r.status_code == 200 else 1
            samples.append(ms)
        metrics["search"] = _stats("search", samples, errors)

        # graph query
        samples, errors = [], 0
        for _ in range(10):
            ms, r = timed(client, "GET",
                          f"/api/v1/graph?workspace_id={workspace_id}&limit=300")
            errors += 0 if r.status_code == 200 else 1
            samples.append(ms)
        metrics["graph_query"] = _stats("graph_query", samples, errors)

        # entities list
        samples, errors = [], 0
        for _ in range(10):
            ms, r = timed(client, "GET",
                          f"/api/v1/entities?workspace_id={workspace_id}&limit=100")
            errors += 0 if r.status_code == 200 else 1
            samples.append(ms)
        metrics["entities_list"] = _stats("entities_list", samples, errors)

        # concurrent search: 8 threads x 5 requests, per-thread client
        def worker():
            out = []
            with TestClient(fastapi_app) as tc:
                for _ in range(5):
                    ms, r = timed(tc, "GET",
                                  f"/api/v1/search?q=example&workspace_id={workspace_id}&limit=10")
                    out.append((ms, r.status_code))
            return out

        conc_samples, conc_errors = [], 0
        with ThreadPoolExecutor(max_workers=8) as ex:
            for batch in ex.map(lambda _: worker(), range(8)):
                for ms, code in batch:
                    conc_samples.append(ms)
                    conc_errors += 0 if code == 200 else 1
        metrics["search_concurrent_8"] = _stats(
            "search_concurrent_8", conc_samples, conc_errors)

        # report generation (JSON always; PDF when an investigation exists)
        inv = db.query(Investigation).filter(
            Investigation.workspace_id == workspace_id).first()
        if inv:
            samples, errors = [], 0
            for _ in range(3):
                ms, r = timed(client, "GET",
                              f"/api/v1/reports/{inv.id}/export?format=json")
                errors += 0 if r.status_code == 200 else 1
                samples.append(ms)
            metrics["report_json"] = _stats("report_json", samples, errors)
            ms, r = timed(client, "GET",
                          f"/api/v1/reports/{inv.id}/export?format=pdf")
            metrics["report_pdf"] = {
                **_stats("report_pdf", [ms], 0 if r.status_code == 200 else 1),
                "bytes": len(r.content) if r.status_code == 200 else 0,
            }
        else:
            metrics["report_json"] = _stats("report_json", [], 0)
            metrics["report_pdf"] = {**_stats("report_pdf", [], 0), "bytes": 0}

    counts = {
        "entities": db.query(Entity).filter(Entity.workspace_id == workspace_id).count(),
        "evidence": db.query(Evidence).filter(Evidence.workspace_id == workspace_id).count(),
        "relationships": db.query(Relationship).filter(
            Relationship.workspace_id == workspace_id).count(),
    }
    summary = {"counts": counts, "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    run = BenchmarkRun(workspace_id=workspace_id, triggered_by=user_id,
                       summary=summary, metrics=metrics)
    db.add(run)
    db.flush()
    return {"id": run.id, "summary": summary, "metrics": metrics,
            "created_at": run.created_at.isoformat() if run.created_at else None}
