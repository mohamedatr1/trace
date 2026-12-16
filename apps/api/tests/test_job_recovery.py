"""Job lease recovery, heartbeat, and retry idempotency tests (offline)."""
import hashlib
import json
import time
from datetime import datetime, timedelta

import app.collectors as collectors
from app.db import SessionLocal
from app.models import (
    CollectionRun,
    Entity,
    Evidence,
    Job,
    Relationship,
    SearchTerm,
    Workspace,
)
from app.worker import Scheduler


def _make_workspace():
    db = SessionLocal()
    try:
        ws = Workspace(name="Lease WS")
        db.add(ws)
        db.commit()
        db.refresh(ws)
        return ws.id
    finally:
        db.close()


def _stub_dns(monkeypatch, records=None):
    records = records or [{"rdtype": "A", "value": "93.184.216.34"}]
    monkeypatch.setattr(
        collectors, "dns_source",
        lambda ctx: collectors.SourceResult("dns", "success", records=records))
    # Offline / deterministic: never call public geo HTTP APIs during DNS handling.
    monkeypatch.setattr(collectors, "_geo_for_ip", lambda ip: None)
    return records


def _dns_content_hash(records):
    payload = json.dumps(records, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _make_collect_job(ws_id, target="example.com", sources=("dns",), **overrides):
    db = SessionLocal()
    try:
        job = Job(
            workspace_id=ws_id,
            kind="collect",
            payload={"target": target, "sources": list(sources),
                     "investigation_id": None},
            status="queued",
        )
        for key, value in overrides.items():
            setattr(job, key, value)
        db.add(job)
        db.commit()
        db.refresh(job)
        return job.id
    finally:
        db.close()


def test_crashed_collect_job_reclaimed_and_retried_without_duplicate_evidence(monkeypatch):
    ws_id = _make_workspace()
    records = _stub_dns(monkeypatch)
    content_hash = _dns_content_hash(records)
    job_id = _make_collect_job(ws_id)
    now = datetime.utcnow()

    # Simulate a dead worker: job left running with expired lease and a
    # partially persisted CollectionRun + Evidence + SearchTerm + Relationship.
    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.id == job_id).first()
        job.status = "running"
        job.worker_id = "dead-worker"
        job.attempts = 1
        job.started_at = now - timedelta(seconds=300)
        job.heartbeat_at = now - timedelta(seconds=300)
        job.lease_expires_at = now - timedelta(seconds=60)
        partial_run = CollectionRun(
            workspace_id=ws_id, job_id=job_id, target_raw="example.com",
            target_type="domain", status="running", sources=[])
        db.add(partial_run)
        db.flush()
        partial_ev = Evidence(
            workspace_id=ws_id, collection_run_id=partial_run.id,
            source_id="dns", title="dns: example.com",
            content_hash=content_hash, raw_excerpt="partial attempt",
            meta={"partial": True})
        db.add(partial_ev)
        db.flush()
        db.add(SearchTerm(workspace_id=ws_id, term="example",
                          evidence_id=partial_ev.id, tf=1))
        e1 = Entity(workspace_id=ws_id, type="domain",
                    normalized_value="partial-a.example", display_value="partial-a.example",
                    confidence=0.5, verification="unverified", meta={})
        e2 = Entity(workspace_id=ws_id, type="domain",
                    normalized_value="partial-b.example", display_value="partial-b.example",
                    confidence=0.5, verification="unverified", meta={})
        db.add_all([e1, e2])
        db.flush()
        rel = Relationship(
            workspace_id=ws_id, source_entity_id=e1.id, target_entity_id=e2.id,
            type="references", confidence=0.5, evidence_ids=[partial_ev.id])
        db.add(rel)
        db.commit()
        partial_ev_id = partial_ev.id
        partial_run_id = partial_run.id
    finally:
        db.close()

    s = Scheduler()
    assert s.reclaim_stale_jobs() >= 1

    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.id == job_id).first()
        assert job.status == "queued"
        assert job.attempts == 1
        assert job.worker_id is None
        assert job.lease_expires_at is None
        assert job.heartbeat_at is None
    finally:
        db.close()

    assert s.process_next_job() is True

    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.id == job_id).first()
        assert job.status == "completed", job.error
        assert job.attempts == 2
        assert job.worker_id is None
        assert job.lease_expires_at is None
        assert job.heartbeat_at is None
        assert job.finished_at is not None
        assert job.error is None

        # Partial attempt data was cleaned up before the retry ran.
        assert db.query(Evidence).filter(Evidence.id == partial_ev_id).first() is None
        assert db.query(CollectionRun).filter(
            CollectionRun.id == partial_run_id).first() is None
        assert db.query(SearchTerm).filter(
            SearchTerm.evidence_id == partial_ev_id).count() == 0
        assert db.query(Relationship).filter(
            Relationship.type == "references").count() == 0

        # Exactly one evidence row for the dns source / content hash remains.
        evs = db.query(Evidence).filter(
            Evidence.workspace_id == ws_id, Evidence.source_id == "dns").all()
        assert len(evs) == 1
        assert evs[0].content_hash == content_hash
        assert evs[0].collection_run_id == job.result["run_id"]
        runs = db.query(CollectionRun).filter(
            CollectionRun.job_id == job_id).all()
        assert len(runs) == 1
    finally:
        db.close()


def test_lease_expiry_after_max_attempts_marks_failed():
    ws_id = _make_workspace()
    now = datetime.utcnow()
    job_id = _make_collect_job(
        ws_id, status="running", worker_id="w-exhausted", attempts=3,
        max_attempts=3, started_at=now - timedelta(seconds=600),
        heartbeat_at=now - timedelta(seconds=300),
        lease_expires_at=now - timedelta(seconds=10))

    s = Scheduler()
    assert s.reclaim_stale_jobs() == 1

    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.id == job_id).first()
        assert job.status == "failed"
        assert "job lease expired after 3 attempts" in job.error
        assert job.finished_at is not None
        assert job.worker_id is None
        assert job.lease_expires_at is None
        assert job.heartbeat_at is None
    finally:
        db.close()


def test_live_lease_not_reclaimed():
    ws_id = _make_workspace()
    now = datetime.utcnow()
    lease = now + timedelta(seconds=120)
    job_id = _make_collect_job(
        ws_id, status="running", worker_id="w-live", attempts=1,
        max_attempts=3, started_at=now, heartbeat_at=now,
        lease_expires_at=lease)

    s = Scheduler()
    assert s.reclaim_stale_jobs() == 0

    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.id == job_id).first()
        assert job.status == "running"
        assert job.worker_id == "w-live"
        assert job.lease_expires_at == lease
        assert job.attempts == 1
    finally:
        db.close()


def test_legacy_running_job_without_lease_is_reclaimed():
    ws_id = _make_workspace()
    now = datetime.utcnow()
    job_id = _make_collect_job(
        ws_id, status="running", worker_id=None, attempts=1, max_attempts=3,
        started_at=now - timedelta(seconds=600),
        lease_expires_at=None, heartbeat_at=None)

    s = Scheduler()
    assert s.reclaim_stale_jobs() == 1

    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.id == job_id).first()
        assert job.status == "queued"
        assert job.worker_id is None
        assert job.attempts == 1
        assert job.error == "lease expired; requeued"
    finally:
        db.close()


def test_heartbeat_extends_lease_during_slow_job(monkeypatch):
    ws_id = _make_workspace()
    monkeypatch.setenv("JOB_LEASE_SECONDS", "1")
    monkeypatch.setenv("JOB_HEARTBEAT_SECONDS", "0.1")
    job_id = _make_collect_job(ws_id)

    observed = {"job_ids": [], "leases": [], "worker_ids": []}

    def slow_process_collection(db, workspace_id, investigation_id, user_id,
                                target_raw, sources=None, job_id=None):
        observed["job_ids"].append(job_id)
        start = time.time()
        while time.time() - start < 0.6:
            sdb = SessionLocal()
            try:
                j = sdb.query(Job).filter(Job.id == job_id).first()
                if j is not None:
                    observed["leases"].append(j.lease_expires_at)
                    observed["worker_ids"].append(j.worker_id)
            finally:
                sdb.close()
            time.sleep(0.05)
        return {"run_id": "fake-run", "evidence_ids": ["e1"],
                "entities": [], "relationships": [],
                "sources": [{"status": "success"}]}

    monkeypatch.setattr(collectors, "process_collection", slow_process_collection)

    s = Scheduler()
    assert s.process_next_job() is True
    assert observed["job_ids"] == [job_id]

    leases = [x for x in observed["leases"] if isinstance(x, datetime)]
    assert len(leases) >= 2
    assert all(x is not None for x in leases)
    # The heartbeat renewed the lease while the slow job was still running.
    assert max(leases) > leases[0]
    assert all(w == s.worker_id for w in observed["worker_ids"])

    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.id == job_id).first()
        assert job.status == "completed"
        assert job.attempts == 1
        assert job.worker_id is None
        assert job.lease_expires_at is None
        assert job.heartbeat_at is None
        assert job.finished_at is not None
    finally:
        db.close()


def test_success_and_failure_clear_lease_fields(monkeypatch):
    ws_id = _make_workspace()
    _stub_dns(monkeypatch)
    job_ok = _make_collect_job(ws_id)
    s = Scheduler()

    assert s.process_next_job() is True
    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.id == job_ok).first()
        assert job.status == "completed"
        assert job.attempts == 1
        assert job.worker_id is None
        assert job.lease_expires_at is None
        assert job.heartbeat_at is None
        assert job.finished_at is not None
        assert job.error is None
    finally:
        db.close()

    def boom(*args, **kwargs):
        raise RuntimeError("collector exploded")

    monkeypatch.setattr(collectors, "process_collection", boom)
    job_fail = _make_collect_job(ws_id)
    assert s.process_next_job() is True
    db = SessionLocal()
    try:
        job = db.query(Job).filter(Job.id == job_fail).first()
        assert job.status == "failed"
        assert "collector exploded" in job.error
        assert job.attempts == 1
        assert job.worker_id is None
        assert job.lease_expires_at is None
        assert job.heartbeat_at is None
        assert job.finished_at is not None
    finally:
        db.close()
