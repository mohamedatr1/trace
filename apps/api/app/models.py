"""SQLAlchemy models. No Postgres-only SQL/types in core paths."""
import hashlib
import json
import threading
import uuid
from datetime import datetime, timedelta

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    Index,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import relationship

from .db import Base


def _uuid():
    return uuid.uuid4().hex


def _now():
    return datetime.utcnow()


class User(Base):
    __tablename__ = "users"

    id = Column(String(32), primary_key=True, default=_uuid)
    email = Column(String(320), unique=True, nullable=False, index=True)
    password_hash = Column(String(512), nullable=False)
    display_name = Column(String(200), nullable=True)
    role = Column(String(32), nullable=False, default="analyst")
    mfa_secret = Column(String(64), nullable=True)
    mfa_enabled = Column(Boolean, nullable=False, default=False)
    mfa_recovery_hashes = Column(JSON, nullable=False, default=list)
    email_verified = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=_now)


class Session(Base):
    """Opaque session token; only its sha256 hash is stored."""

    __tablename__ = "sessions"

    id = Column(String(32), primary_key=True, default=_uuid)
    user_id = Column(String(32), ForeignKey("users.id"), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=_now)


class LoginAttempt(Base):
    """Failed/successful login attempts for throttling (per email)."""

    __tablename__ = "login_attempts"

    id = Column(String(32), primary_key=True, default=_uuid)
    email = Column(String(320), nullable=False, index=True)
    success = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=_now, index=True)


class Workspace(Base):
    __tablename__ = "workspaces"

    id = Column(String(32), primary_key=True, default=_uuid)
    name = Column(String(200), nullable=False)
    created_by = Column(String(32), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_now)


class WorkspaceMember(Base):
    __tablename__ = "workspace_members"
    __table_args__ = (UniqueConstraint("workspace_id", "user_id", name="uq_ws_user"),)

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(
        String(32), ForeignKey("workspaces.id"), nullable=False, index=True
    )
    user_id = Column(String(32), ForeignKey("users.id"), nullable=False, index=True)
    role = Column(String(32), nullable=False, default="analyst")  # owner|admin|analyst|viewer
    created_at = Column(DateTime, nullable=False, default=_now)


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(
        String(32), ForeignKey("workspaces.id"), nullable=False, index=True
    )
    title = Column(String(500), nullable=False)
    scope = Column(Text, nullable=True)
    targets = Column(JSON, nullable=False, default=list)
    status = Column(String(32), nullable=False, default="draft")
    owner_id = Column(String(32), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_now)
    updated_at = Column(DateTime, nullable=False, default=_now, onupdate=_now)


class CollectionRun(Base):
    __tablename__ = "collection_runs"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(
        String(32), ForeignKey("workspaces.id"), nullable=False, index=True
    )
    investigation_id = Column(
        String(32), ForeignKey("investigations.id"), nullable=True, index=True
    )
    job_id = Column(String(32), nullable=True, index=True)
    user_id = Column(String(32), ForeignKey("users.id"), nullable=True)
    target_raw = Column(String(2000), nullable=False)
    target_type = Column(String(32), nullable=False)
    status = Column(String(32), nullable=False, default="completed")
    sources = Column(JSON, nullable=False, default=list)  # per-source result dicts
    created_at = Column(DateTime, nullable=False, default=_now)


class Entity(Base):
    __tablename__ = "entities"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id", "type", "normalized_value", name="uq_entity_ws_type_value"
        ),
        Index("ix_entity_ws_type", "workspace_id", "type"),
    )

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(
        String(32), ForeignKey("workspaces.id"), nullable=False, index=True
    )
    type = Column(String(32), nullable=False)  # domain|ip|url|organization|certificate|vulnerability|document
    normalized_value = Column(String(2000), nullable=False)
    display_value = Column(String(2000), nullable=True)
    confidence = Column(Float, nullable=False, default=0.5)
    verification = Column(String(32), nullable=False, default="unverified")
    meta = Column(JSON, nullable=False, default=dict)
    first_seen = Column(DateTime, nullable=False, default=_now)
    last_seen = Column(DateTime, nullable=False, default=_now, onupdate=_now)


class Relationship(Base):
    """Evidence-backed edge. Never asserts confirmed ownership."""

    __tablename__ = "relationships"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id",
            "source_entity_id",
            "target_entity_id",
            "type",
            name="uq_rel_ws_src_tgt_type",
        ),
    )

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(
        String(32), ForeignKey("workspaces.id"), nullable=False, index=True
    )
    investigation_id = Column(
        String(32), ForeignKey("investigations.id"), nullable=True, index=True
    )
    source_entity_id = Column(
        String(32), ForeignKey("entities.id"), nullable=False, index=True
    )
    target_entity_id = Column(
        String(32), ForeignKey("entities.id"), nullable=False, index=True
    )
    type = Column(String(64), nullable=False)
    confidence = Column(Float, nullable=False, default=0.8)
    evidence_ids = Column(JSON, nullable=False, default=list)
    first_seen = Column(DateTime, nullable=False, default=_now)
    last_seen = Column(DateTime, nullable=False, default=_now, onupdate=_now)


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(
        String(32), ForeignKey("workspaces.id"), nullable=False, index=True
    )
    investigation_id = Column(
        String(32), ForeignKey("investigations.id"), nullable=True, index=True
    )
    collection_run_id = Column(
        String(32), ForeignKey("collection_runs.id"), nullable=True, index=True
    )
    source_id = Column(String(64), nullable=False, index=True)
    title = Column(String(500), nullable=True)
    content_hash = Column(String(64), nullable=False, index=True)
    raw_excerpt = Column(Text, nullable=True)
    meta = Column(JSON, nullable=False, default=dict)
    collected_at = Column(DateTime, nullable=False, default=_now)


class Observation(Base):
    __tablename__ = "observations"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(
        String(32), ForeignKey("workspaces.id"), nullable=False, index=True
    )
    watch_id = Column(String(32), ForeignKey("watches.id"), nullable=True, index=True)
    target = Column(String(2000), nullable=False)
    source_id = Column(String(64), nullable=False, default="dns")
    value_hash = Column(String(64), nullable=False)
    meta = Column(JSON, nullable=False, default=dict)
    evidence_id = Column(String(32), ForeignKey("evidence.id"), nullable=True)
    collected_at = Column(DateTime, nullable=False, default=_now)


class Watch(Base):
    __tablename__ = "watches"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(
        String(32), ForeignKey("workspaces.id"), nullable=False, index=True
    )
    user_id = Column(String(32), ForeignKey("users.id"), nullable=True)
    target = Column(String(2000), nullable=False)
    normalized_target = Column(String(2000), nullable=False)
    target_type = Column(String(32), nullable=False, default="domain")
    created_at = Column(DateTime, nullable=False, default=_now)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id", "dedupe_hash", name="uq_alert_ws_dedupe"
        ),
    )

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(
        String(32), ForeignKey("workspaces.id"), nullable=False, index=True
    )
    watch_id = Column(String(32), ForeignKey("watches.id"), nullable=True)
    target = Column(String(2000), nullable=False)
    change_type = Column(String(64), nullable=False)
    old_value = Column(String(2000), nullable=True)
    new_value = Column(String(2000), nullable=True)
    dedupe_hash = Column(String(64), nullable=False)
    evidence_id = Column(String(32), ForeignKey("evidence.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_now)


class AuditEvent(Base):
    """Tamper-evident hash-chained audit events (prev_hash chain)."""

    __tablename__ = "audit_events"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(String(32), nullable=True, index=True)
    user_id = Column(String(32), nullable=True, index=True)
    action = Column(String(128), nullable=False)
    detail = Column(Text, nullable=False, default="{}")
    prev_hash = Column(String(64), nullable=False)
    hash = Column(String(64), nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=_now)


GENESIS_HASH = "0" * 64


def audit_hash(prev_hash, workspace_id, user_id, action, detail, created_at_iso):
    payload = "|".join(
        [
            prev_hash or GENESIS_HASH,
            workspace_id or "",
            user_id or "",
            action,
            detail or "",
            created_at_iso,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


_AUDIT_LOCK = threading.RLock()


def _audit_dialect(db):
    try:
        bind = db.get_bind()
        return bind.dialect.name if bind is not None and bind.dialect is not None else ""
    except Exception:
        return ""


def record_audit(db, workspace_id, user_id, action, detail_dict=None):
    """Append one hash-chained audit event, serialized across writers.

    Serialization strategy:
    - A process-wide RLock covers read-tail + insert so in-process callers
      cannot interleave.
    - PostgreSQL: take a transaction-scoped advisory lock keyed by chain scope
      ('trace-audit:' + workspace_id or 'global') before reading the tail.
      The xact lock is held until the caller's commit, so other sessions and
      processes block until the new row is visible.
    - SQLite: execute a harmless no-op UPDATE first to acquire the database
      write lock before reading the tail. Other writers wait on busy_timeout
      until this transaction commits, so they cannot read a stale tail.
    A single timestamp is used per event and bumped by 1 microsecond when it
    would collide with the previous row, so insertion order matches
    verify_audit_chain's (created_at asc, id asc) order.
    """
    detail = json.dumps(detail_dict or {}, sort_keys=True, default=str)
    # Chain is per (workspace_id) scope; None scope = global/auth chain.
    scope = "trace-audit:" + (str(workspace_id) if workspace_id else "global")
    with _AUDIT_LOCK:
        dialect = _audit_dialect(db)
        if dialect == "postgresql":
            db.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:scope))"),
                {"scope": scope},
            )
        elif dialect == "sqlite":
            # Acquire SQLite's write lock before reading the current tail.
            db.execute(text("UPDATE audit_events SET prev_hash = prev_hash WHERE 0"))
        last = (
            db.query(AuditEvent)
            .filter(AuditEvent.workspace_id == workspace_id)
            .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
            .first()
        )
        prev_hash = last.hash if last else GENESIS_HASH
        now = _now()
        if last is not None and last.created_at is not None and now <= last.created_at:
            now = last.created_at + timedelta(microseconds=1)
        ev_hash = audit_hash(prev_hash, workspace_id, user_id, action, detail, now.isoformat())
        ev = AuditEvent(
            workspace_id=workspace_id,
            user_id=user_id,
            action=action,
            detail=detail,
            prev_hash=prev_hash,
            hash=ev_hash,
            created_at=now,
        )
        db.add(ev)
        db.flush()
        return ev


class AppSetting(Base):
    """Dashboard-managed runtime setting (key/value, overrides env)."""

    __tablename__ = "app_settings"

    key = Column(String(128), primary_key=True)
    value = Column(Text, nullable=False, default="")
    updated_at = Column(DateTime, nullable=False, default=_now, onupdate=_now)


class Report(Base):
    """Persisted investigation report (authored in the dashboard)."""

    __tablename__ = "reports"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(String(32), ForeignKey("workspaces.id"), nullable=False, index=True)
    investigation_id = Column(String(32), ForeignKey("investigations.id"), nullable=True, index=True)
    title = Column(String(500), nullable=False)
    body = Column(Text, nullable=False, default="")
    status = Column(String(32), nullable=False, default="draft")  # draft|final
    version = Column(Integer, nullable=False, default=1)
    created_by = Column(String(32), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_now)
    updated_at = Column(DateTime, nullable=False, default=_now, onupdate=_now)


class ReportVersion(Base):
    """Snapshot of a Report at each save (version history / rollback source)."""

    __tablename__ = "report_versions"

    id = Column(String(32), primary_key=True, default=_uuid)
    report_id = Column(String(32), ForeignKey("reports.id"), nullable=False, index=True)
    version = Column(Integer, nullable=False)
    title = Column(String(500), nullable=False)
    body = Column(Text, nullable=False, default="")
    status = Column(String(32), nullable=False, default="draft")
    created_by = Column(String(32), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_now)


class EvalRun(Base):
    """One formal AI-evaluation run (cases + summary, JSON)."""

    __tablename__ = "eval_runs"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(String(32), ForeignKey("workspaces.id"), nullable=True, index=True)
    triggered_by = Column(String(32), ForeignKey("users.id"), nullable=True)
    summary = Column(JSON, nullable=False, default=dict)
    cases = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime, nullable=False, default=_now)


class BenchmarkRun(Base):
    """One performance-benchmark run (measured metrics, JSON)."""

    __tablename__ = "benchmark_runs"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(String(32), ForeignKey("workspaces.id"), nullable=True, index=True)
    triggered_by = Column(String(32), ForeignKey("users.id"), nullable=True)
    summary = Column(JSON, nullable=False, default=dict)
    metrics = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, nullable=False, default=_now)


class AgentRun(Base):
    """One deterministic agent execution (planner/extractor/verifier)."""

    __tablename__ = "agent_runs"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(String(32), ForeignKey("workspaces.id"), nullable=False, index=True)
    user_id = Column(String(32), ForeignKey("users.id"), nullable=True)
    agent_name = Column(String(64), nullable=False, index=True)
    target = Column(String(500), nullable=False, default="")
    status = Column(String(32), nullable=False, default="completed")
    output = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, nullable=False, default=_now)


class Job(Base):
    """Durable background job (claim-based queue processed by the worker)."""

    __tablename__ = "jobs"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(String(32), ForeignKey("workspaces.id"), nullable=False, index=True)
    kind = Column(String(64), nullable=False, index=True)  # collect|monitor
    payload = Column(JSON, nullable=False, default=dict)
    status = Column(String(32), nullable=False, default="queued", index=True)
    result = Column(JSON, nullable=True)
    error = Column(Text, nullable=True)
    created_by = Column(String(32), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_now, index=True)
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    # Lease-based worker ownership + retry bookkeeping.
    worker_id = Column(String(128), nullable=True)
    lease_expires_at = Column(DateTime, nullable=True)
    heartbeat_at = Column(DateTime, nullable=True)
    attempts = Column(Integer, nullable=False, default=0, server_default=text("0"))
    max_attempts = Column(Integer, nullable=False, default=3, server_default=text("3"))


class SearchTerm(Base):
    """Inverted index row: term -> evidence document frequency for BM25."""

    __tablename__ = "search_terms"
    __table_args__ = (UniqueConstraint("workspace_id", "term", "evidence_id",
                                       name="uq_search_term_doc"),)

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(String(32), ForeignKey("workspaces.id"), nullable=False, index=True)
    term = Column(String(128), nullable=False, index=True)
    evidence_id = Column(String(32), ForeignKey("evidence.id"), nullable=False, index=True)
    tf = Column(Integer, nullable=False, default=1)


class ModelUsage(Base):
    """LLM usage accounting per copilot call."""

    __tablename__ = "model_usage"

    id = Column(String(32), primary_key=True, default=_uuid)
    workspace_id = Column(String(32), ForeignKey("workspaces.id"), nullable=True, index=True)
    user_id = Column(String(32), ForeignKey("users.id"), nullable=True)
    provider = Column(String(64), nullable=False, default="")
    model = Column(String(128), nullable=False, default="")
    mode = Column(String(32), nullable=False, default="")
    prompt_tokens = Column(Integer, nullable=False, default=0)
    completion_tokens = Column(Integer, nullable=False, default=0)
    est_cost_usd = Column(Float, nullable=False, default=0.0)
    created_at = Column(DateTime, nullable=False, default=_now, index=True)


class AuthTokenRequest(Base):
    """Single-use password-reset / email-verification tokens (hashed)."""

    __tablename__ = "auth_token_requests"

    id = Column(String(32), primary_key=True, default=_uuid)
    user_id = Column(String(32), ForeignKey("users.id"), nullable=False, index=True)
    kind = Column(String(32), nullable=False, index=True)  # password_reset|email_verify
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=_now)


def verify_audit_chain(db, workspace_id):
    """Recompute the chain for a workspace scope following stored prev_hash.

    Returns (valid, count). Rows are ordered by created_at then id; each row's
    stored prev_hash must equal the previous row's stored hash, and its hash
    must recompute from its fields.
    """
    rows = (
        db.query(AuditEvent)
        .filter(AuditEvent.workspace_id == workspace_id)
        .order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc())
        .all()
    )
    prev = GENESIS_HASH
    for r in rows:
        if r.prev_hash != prev:
            return False, len(rows)
        recomputed = audit_hash(
            r.prev_hash, r.workspace_id, r.user_id, r.action, r.detail, r.created_at.isoformat()
        )
        if recomputed != r.hash:
            return False, len(rows)
        prev = r.hash
    return True, len(rows)
