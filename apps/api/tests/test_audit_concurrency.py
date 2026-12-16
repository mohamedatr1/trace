"""Concurrent audit appends must produce one unbroken hash chain per scope."""
import json
import threading

from app.db import SessionLocal
from app.models import AuditEvent, record_audit, verify_audit_chain


def _run_concurrent(workspace_id, n_threads=8):
    barrier = threading.Barrier(n_threads)
    errors = []

    def worker(index):
        db = SessionLocal()
        try:
            barrier.wait(timeout=10)
            record_audit(db, workspace_id, "user-concurrent",
                         "test.concurrent", {"i": index})
            db.commit()
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)
            try:
                db.rollback()
            except Exception:
                pass
        finally:
            db.close()

    threads = [threading.Thread(target=worker, args=(i,))
               for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert all(not t.is_alive() for t in threads), "audit writer thread hung"
    assert not errors, errors


def _assert_single_chain(workspace_id, expected, expected_indices=None):
    db = SessionLocal()
    try:
        ok, count = verify_audit_chain(db, workspace_id)
        assert ok is True
        assert count == expected
        rows = (
            db.query(AuditEvent)
            .filter(AuditEvent.workspace_id == workspace_id)
            .order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc())
            .all()
        )
        assert len(rows) == expected
        prev = "0" * 64
        seen = []
        for row in rows:
            assert row.prev_hash == prev
            prev = row.hash
            seen.append(json.loads(row.detail)["i"])
        if expected_indices is None:
            expected_indices = list(range(expected))
        assert sorted(seen) == sorted(expected_indices)
        # timestamps must be strictly increasing after serialization
        for a, b in zip(rows, rows[1:]):
            assert b.created_at > a.created_at
    finally:
        db.close()


def test_concurrent_audit_same_workspace_forms_single_chain():
    ws_id = "ws-concurrent-audit"
    _run_concurrent(ws_id, n_threads=8)
    _assert_single_chain(ws_id, 8)


def test_concurrent_audit_global_scope_forms_single_chain():
    _run_concurrent(None, n_threads=6)
    _assert_single_chain(None, 6)


def test_concurrent_audit_mixed_workspace_and_global_scopes():
    ws_id = "ws-concurrent-mixed"
    barrier = threading.Barrier(8)
    errors = []

    def worker(index):
        scope = ws_id if index % 2 == 0 else None
        db = SessionLocal()
        try:
            barrier.wait(timeout=10)
            record_audit(db, scope, "user-concurrent", "test.mixed",
                         {"i": index})
            db.commit()
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)
            try:
                db.rollback()
            except Exception:
                pass
        finally:
            db.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert all(not t.is_alive() for t in threads), "audit writer thread hung"
    assert not errors, errors

    _assert_single_chain(ws_id, 4, expected_indices=[0, 2, 4, 6])
    _assert_single_chain(None, 4, expected_indices=[1, 3, 5, 7])
