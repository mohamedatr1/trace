"""Background worker: DB-backed job queue + scheduled monitoring passes.

Jobs (collect/monitor) are persisted in the `jobs` table and claimed with an
atomic status transition, so queued work survives API restarts and can be
picked up by any worker process pointing at the same database. The
monitoring scheduler, scheduled retention purges, and scheduled backups
run from the same loop. Controlled from the dashboard (/api/v1/admin/*).
"""
import threading
import time
from datetime import datetime, timedelta


class Scheduler:
    def __init__(self):
        self._thread = None
        self._stop = threading.Event()
        self.interval_minutes = 0
        self.last_run_at = None
        self.last_result = None
        self._next_monitor_due = None
        self._last_daily_check = None
        self._lock = threading.Lock()

    # -- lifecycle -----------------------------------------------------------
    def start(self, interval_minutes: int):
        interval_minutes = max(1, int(interval_minutes or 0))
        with self._lock:
            self.interval_minutes = interval_minutes
            if self._thread and self._thread.is_alive():
                return {"running": True, "interval_minutes": interval_minutes,
                        "already_running": True}
            self._stop.clear()
            self._next_monitor_due = datetime.utcnow() + timedelta(seconds=5)
            self._thread = threading.Thread(
                target=self._loop, name="trace-worker", daemon=True)
            self._thread.start()
            return {"running": True, "interval_minutes": interval_minutes,
                    "already_running": False}

    def stop(self):
        self._stop.set()
        with self._lock:
            t = self._thread
            self._thread = None
        if t and t.is_alive():
            t.join(timeout=5)
        return {"running": False, "interval_minutes": self.interval_minutes}

    def set_interval(self, interval_minutes: int):
        with self._lock:
            self.interval_minutes = max(1, int(interval_minutes or 0))
        return self.status()

    def status(self):
        running = bool(self._thread and self._thread.is_alive())
        return {
            "running": running,
            "interval_minutes": self.interval_minutes,
            "last_run_at": self.last_run_at.isoformat() + "Z" if self.last_run_at else None,
            "last_result": self.last_result,
            "next_monitor_at": self._next_monitor_due.isoformat() + "Z" if self._next_monitor_due else None,
        }

    # -- monitoring (unchanged public behavior) --------------------------------
    def run_all_now(self):
        from . import collectors
        from .db import SessionLocal
        from .models import Watch, Workspace

        db = SessionLocal()
        try:
            ws_ids = [w.id for w in db.query(Workspace).all()
                      if db.query(Watch).filter(Watch.workspace_id == w.id).first()]
            total_checks = 0
            total_alerts = 0
            per_workspace = []
            for ws_id in ws_ids:
                result = collectors.run_monitoring_for_workspace(db, ws_id)
                total_checks += len(result["checks"])
                total_alerts += len(result["alerts_created"])
                per_workspace.append({
                    "workspace_id": ws_id,
                    "checks": len(result["checks"]),
                    "alerts_created": len(result["alerts_created"]),
                })
            db.commit()
            out = {"workspaces": len(ws_ids), "checks": total_checks,
                   "alerts_created": total_alerts, "per_workspace": per_workspace,
                   "ran_at": datetime.utcnow().isoformat() + "Z"}
            self.last_run_at = datetime.utcnow()
            self.last_result = out
            return out
        finally:
            db.close()

    # -- durable job queue -------------------------------------------------------
    def process_next_job(self) -> bool:
        """Claim and execute one queued job. Returns True if one ran."""
        from .db import SessionLocal
        from .models import Job

        db = SessionLocal()
        try:
            job = (db.query(Job).filter(Job.status == "queued")
                   .order_by(Job.created_at.asc()).first())
            if not job:
                return False
            claimed = (db.query(Job)
                       .filter(Job.id == job.id, Job.status == "queued")
                       .update({"status": "running",
                                "started_at": datetime.utcnow()},
                               synchronize_session=False))
            db.commit()
            if not claimed:
                return True  # another worker took it; loop again
            db.refresh(job)
            try:
                from . import collectors

                if job.kind == "collect":
                    payload = job.payload or {}
                    result = collectors.process_collection(
                        db, job.workspace_id, payload.get("investigation_id"),
                        job.created_by, payload.get("target") or "",
                        sources=payload.get("sources"))
                    job.result = {
                        "run_id": result["run_id"],
                        "evidence_count": len(result["evidence_ids"]),
                        "entities": len(result["entities"]),
                        "relationships": len(result["relationships"]),
                        "sources": [s["status"] for s in result["sources"]],
                    }
                elif job.kind == "monitor":
                    res = collectors.run_monitoring_for_workspace(db, job.workspace_id)
                    job.result = {"checks": len(res["checks"]),
                                  "alerts_created": len(res["alerts_created"])}
                else:
                    raise ValueError(f"unknown job kind {job.kind}")
                job.status = "completed"
            except Exception as exc:
                job.status = "failed"
                job.error = str(exc)[:1000]
            job.finished_at = datetime.utcnow()
            db.commit()
            return True
        finally:
            db.close()

    # -- scheduled backups / retention -------------------------------------------
    def _daily_tasks(self):
        from . import adminops
        from .config import get_settings

        settings = get_settings()
        if getattr(settings, "backup_enabled", False):
            try:
                adminops.run_backup()
            except Exception:
                pass
        days = int(getattr(settings, "retention_days", 0) or 0)
        if days > 0:
            try:
                from .db import SessionLocal
                from .models import Evidence, SearchTerm, Workspace

                db = SessionLocal()
                try:
                    cutoff = datetime.utcnow() - timedelta(days=days)
                    for ws in db.query(Workspace).all():
                        _old = db.query(Evidence.id).filter(
                            Evidence.workspace_id == ws.id,
                            Evidence.collected_at < cutoff)
                        db.query(SearchTerm).filter(
                            SearchTerm.evidence_id.in_(_old)).delete(
                            synchronize_session=False)
                        (db.query(Evidence)
                         .filter(Evidence.workspace_id == ws.id,
                                 Evidence.collected_at < cutoff)
                         .delete(synchronize_session=False))
                    db.commit()
                finally:
                    db.close()
            except Exception:
                pass

    def _loop(self):
        while not self._stop.is_set():
            try:
                if self.process_next_job():
                    continue
            except Exception:
                pass
            now = datetime.utcnow()
            if self._next_monitor_due and now >= self._next_monitor_due:
                try:
                    self.run_all_now()
                except Exception:
                    self.last_result = {"error": "scheduled run failed (see server logs)"}
                    self.last_run_at = datetime.utcnow()
                self._next_monitor_due = now + timedelta(
                    minutes=self.interval_minutes or 60)
            if (self._last_daily_check is None
                    or now - self._last_daily_check > timedelta(hours=20)):
                self._last_daily_check = now
                try:
                    self._daily_tasks()
                except Exception:
                    pass
            self._stop.wait(timeout=2)


scheduler = Scheduler()
