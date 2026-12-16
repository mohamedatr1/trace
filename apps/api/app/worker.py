"""Background worker: DB-backed job queue + scheduled monitoring passes.

Jobs (collect/monitor) are persisted in the `jobs` table and claimed with an
atomic status transition, so queued work survives API restarts and can be
picked up by any worker process pointing at the same database. Each claim is
leased to a unique worker_id and renewed by a heartbeat thread; stale leases
(from crashed workers or legacy rows without lease fields) are reclaimed and
either requeued or failed once attempts are exhausted. Collect retries clean
up prior partial evidence runs linked by CollectionRun.job_id. The monitoring
scheduler, scheduled retention purges, and scheduled backups run from the same
loop. Controlled from the dashboard (/api/v1/admin/*).
"""
import os
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta


def _setting(env_name: str, attr_name: str, default, cast=float):
    """Read a job setting from env, then settings attr fallback, then default."""
    raw = os.getenv(env_name)
    if raw is None or str(raw).strip() == "":
        try:
            from .config import get_settings

            raw = getattr(get_settings(), attr_name, None)
        except Exception:
            raw = None
    if raw is None or str(raw).strip() == "":
        return default
    try:
        value = cast(raw)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def job_lease_seconds() -> float:
    return max(0.1, float(_setting("JOB_LEASE_SECONDS", "job_lease_seconds", 120.0, float)))


def job_heartbeat_seconds(lease_seconds: float) -> float:
    default = max(0.05, lease_seconds / 3.0)
    return max(0.01, float(_setting("JOB_HEARTBEAT_SECONDS", "job_heartbeat_seconds",
                                    default, float)))


def job_max_attempts() -> int:
    return max(1, int(_setting("JOB_MAX_ATTEMPTS", "job_max_attempts", 3, int)))


def _make_worker_id() -> str:
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


def _same_value(column, value):
    return column.is_(None) if value is None else column == value


def _cleanup_previous_collect_runs(db, job_id: str, workspace_id: str) -> int:
    """Delete partial data from earlier attempts of the same collect job.

    Removes SearchTerm rows, Evidence rows, prior CollectionRun rows, and
    either strips deleted evidence ids from Relationships or deletes a
    Relationship when all of its evidence ids belong to the deleted set.
    Observation/Alert references to deleted evidence are detached (nullable FK).
    Remote network sources are re-fetched by the retry; only local persisted
    state is cleaned here.
    """
    from .models import (
        Alert,
        CollectionRun,
        Evidence,
        Observation,
        Relationship,
        SearchTerm,
    )

    run_rows = (
        db.query(CollectionRun.id)
        .filter(CollectionRun.job_id == job_id,
                CollectionRun.workspace_id == workspace_id)
        .all()
    )
    run_ids = [r[0] for r in run_rows]
    if not run_ids:
        return 0
    ev_rows = (
        db.query(Evidence.id)
        .filter(Evidence.collection_run_id.in_(run_ids),
                Evidence.workspace_id == workspace_id)
        .all()
    )
    ev_ids = [r[0] for r in ev_rows]
    if ev_ids:
        ev_set = set(ev_ids)
        db.query(SearchTerm).filter(
            SearchTerm.evidence_id.in_(ev_ids)
        ).delete(synchronize_session=False)
        db.query(Observation).filter(
            Observation.evidence_id.in_(ev_ids)
        ).update({"evidence_id": None}, synchronize_session=False)
        db.query(Alert).filter(
            Alert.evidence_id.in_(ev_ids)
        ).update({"evidence_id": None}, synchronize_session=False)
        rels = db.query(Relationship).filter(
            Relationship.workspace_id == workspace_id
        ).all()
        for rel in rels:
            ids = list(rel.evidence_ids or [])
            if not any(i in ev_set for i in ids):
                continue
            remaining = [i for i in ids if i not in ev_set]
            if remaining:
                rel.evidence_ids = remaining
            else:
                db.delete(rel)
        db.flush()
        db.query(Evidence).filter(
            Evidence.id.in_(ev_ids)
        ).delete(synchronize_session=False)
    db.query(CollectionRun).filter(
        CollectionRun.id.in_(run_ids)
    ).delete(synchronize_session=False)
    db.commit()
    return len(run_ids)


class Scheduler:
    def __init__(self):
        self._thread = None
        self._stop = threading.Event()
        self.interval_minutes = 0
        self.last_run_at = None
        self.last_result = None
        self._next_monitor_due = None
        self._last_daily_check = None
        self._last_reclaim_check = None
        self._lock = threading.Lock()
        self.worker_id = _make_worker_id()

    # -- lifecycle -----------------------------------------------------------
    def start(self, interval_minutes: int):
        interval_minutes = max(1, int(interval_minutes or 0))
        with self._lock:
            self.interval_minutes = interval_minutes
            if self._thread and self._thread.is_alive():
                return {"running": True, "interval_minutes": interval_minutes,
                        "already_running": True}
            try:
                self.reclaim_stale_jobs()
            except Exception:
                pass
            self._last_reclaim_check = datetime.utcnow()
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

    # -- leases / recovery -------------------------------------------------------
    def reclaim_stale_jobs(self) -> int:
        """Requeue or fail running jobs whose lease has expired.

        A running job is stale when lease_expires_at < now, or for legacy rows
        with no lease field when lease_expires_at IS NULL and started_at is
        older than the lease duration (started_at NULL also counts as stale).
        Each transition is a conditional UPDATE matching id, status=running,
        worker_id and attempts, so concurrent reclaimers/workers cannot double
        process a job. Returns the number of jobs transitioned.
        """
        from sqlalchemy import and_, or_

        from .db import SessionLocal
        from .models import Job

        lease_seconds = job_lease_seconds()
        now = datetime.utcnow()
        legacy_cutoff = now - timedelta(seconds=lease_seconds)
        default_max = job_max_attempts()
        db = SessionLocal()
        transitioned = 0
        try:
            lease_expired = or_(
                Job.lease_expires_at < now,
                and_(
                    Job.lease_expires_at.is_(None),
                    or_(Job.started_at.is_(None),
                        Job.started_at < legacy_cutoff),
                ),
            )
            stale = (
                db.query(Job)
                .filter(Job.status == "running", lease_expired)
                .order_by(Job.created_at.asc())
                .all()
            )
            candidates = [
                (j.id, j.worker_id, j.attempts, j.max_attempts) for j in stale
            ]
            for job_id, worker_id, attempts, max_attempts in candidates:
                attempts_n = int(attempts or 0)
                max_attempts_n = int(max_attempts or default_max)
                if attempts_n >= max_attempts_n:
                    values = {
                        "status": "failed",
                        "error": f"job lease expired after {attempts_n} attempts",
                        "finished_at": now,
                    }
                else:
                    values = {"status": "queued",
                              "error": "lease expired; requeued"}
                values.update({
                    "worker_id": None,
                    "lease_expires_at": None,
                    "heartbeat_at": None,
                })
                updated = (
                    db.query(Job)
                    .filter(
                        Job.id == job_id,
                        Job.status == "running",
                        _same_value(Job.worker_id, worker_id),
                        _same_value(Job.attempts, attempts),
                        # Re-check freshness in the UPDATE itself: a heartbeat
                        # may have renewed the lease between our SELECT and
                        # this write. Without this a renewed live job could be
                        # requeued and double-executed by another worker.
                        lease_expired,
                    )
                    .update(values, synchronize_session=False)
                )
                try:
                    db.commit()
                except Exception:
                    db.rollback()
                    continue
                if updated:
                    transitioned += 1
            return transitioned
        finally:
            db.close()

    def _heartbeat_loop(self, job_id: str, lease_seconds: float,
                        stop_event: threading.Event):
        """Renew this worker's job lease on an independent DB connection."""
        from .db import SessionLocal
        from .models import Job

        interval = job_heartbeat_seconds(lease_seconds)
        worker_id = self.worker_id
        while not stop_event.wait(timeout=interval):
            db = SessionLocal()
            try:
                now = datetime.utcnow()
                updated = (
                    db.query(Job)
                    .filter(Job.id == job_id,
                            Job.status == "running",
                            Job.worker_id == worker_id)
                    .update({
                        "heartbeat_at": now,
                        "lease_expires_at": now + timedelta(seconds=lease_seconds),
                    }, synchronize_session=False)
                )
                db.commit()
                if not updated:
                    break  # lease was reclaimed/lost; stop heartbeating
            except Exception:
                try:
                    db.rollback()
                except Exception:
                    pass
            finally:
                db.close()

    def _start_heartbeat(self, job_id: str, lease_seconds: float):
        stop_event = threading.Event()
        thread = threading.Thread(
            target=self._heartbeat_loop,
            args=(job_id, lease_seconds, stop_event),
            name=f"trace-job-heartbeat-{job_id[:8]}",
            daemon=True,
        )
        thread.start()
        return stop_event, thread

    # -- durable job queue -------------------------------------------------------
    def process_next_job(self) -> bool:
        """Claim and execute one queued job. Returns True if one ran."""
        from sqlalchemy import func

        from .db import SessionLocal
        from .models import Job

        lease_seconds = job_lease_seconds()
        now = datetime.utcnow()
        db = SessionLocal()
        try:
            job = (db.query(Job).filter(Job.status == "queued")
                   .order_by(Job.created_at.asc()).first())
            if not job:
                return False
            claimed = (db.query(Job)
                       .filter(Job.id == job.id, Job.status == "queued")
                       .update({
                           "status": "running",
                           "worker_id": self.worker_id,
                           "started_at": now,
                           "heartbeat_at": now,
                           "lease_expires_at": now + timedelta(seconds=lease_seconds),
                           "attempts": func.coalesce(Job.attempts, 0) + 1,
                           "error": None,
                       }, synchronize_session=False))
            db.commit()
            if not claimed:
                return True  # another worker took it; loop again
            db.refresh(job)
            if job.max_attempts is None:
                job.max_attempts = job_max_attempts()
                db.commit()
            job_id = job.id
            kind = job.kind
            workspace_id = job.workspace_id
            created_by = job.created_by
            payload = dict(job.payload or {})
            attempts = int(job.attempts or 0)
            db.commit()  # close the claim/refresh read transaction
            stop_event, hb_thread = self._start_heartbeat(job_id, lease_seconds)
            final = {
                "finished_at": datetime.utcnow(),
                "worker_id": None,
                "lease_expires_at": None,
                "heartbeat_at": None,
            }
            try:
                try:
                    from . import collectors

                    if kind == "collect":
                        if attempts > 1:
                            _cleanup_previous_collect_runs(db, job_id, workspace_id)
                        result = collectors.process_collection(
                            db, workspace_id, payload.get("investigation_id"),
                            created_by, payload.get("target") or "",
                            sources=payload.get("sources"), job_id=job_id)
                        final["status"] = "completed"
                        final["result"] = {
                            "run_id": result["run_id"],
                            "evidence_count": len(result["evidence_ids"]),
                            "entities": len(result["entities"]),
                            "relationships": len(result["relationships"]),
                            "sources": [s["status"] for s in result["sources"]],
                        }
                        final["error"] = None
                    elif kind == "monitor":
                        res = collectors.run_monitoring_for_workspace(db, workspace_id)
                        final["status"] = "completed"
                        final["result"] = {"checks": len(res["checks"]),
                                           "alerts_created": len(res["alerts_created"])}
                        final["error"] = None
                    else:
                        raise ValueError(f"unknown job kind {kind}")
                except Exception as exc:
                    try:
                        db.rollback()
                    except Exception:
                        pass
                    final["status"] = "failed"
                    final["error"] = str(exc)[:1000]
                final["finished_at"] = datetime.utcnow()
                # Finalize only if this worker still owns the running lease.
                (db.query(Job)
                 .filter(Job.id == job_id, Job.status == "running",
                         Job.worker_id == self.worker_id)
                 .update(final, synchronize_session=False))
                db.commit()
                return True
            finally:
                stop_event.set()
                if hb_thread is not None:
                    hb_thread.join(timeout=2)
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

    def _reclaim_interval_seconds(self) -> float:
        return max(1.0, min(30.0, job_lease_seconds() / 2.0))

    def _loop(self):
        while not self._stop.is_set():
            now = datetime.utcnow()
            if (self._last_reclaim_check is None
                    or (now - self._last_reclaim_check).total_seconds()
                    >= self._reclaim_interval_seconds()):
                self._last_reclaim_check = now
                try:
                    self.reclaim_stale_jobs()
                except Exception:
                    pass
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
