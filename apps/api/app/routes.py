"""All /api/v1 endpoints. Workspace membership enforced on every endpoint."""
import csv
import hashlib
import io
import json
import re
import threading
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from . import collectors, llm, rls
from .db import get_db
from .config import get_settings
from .models import (
    Alert,
    AuditEvent,
    CollectionRun,
    Entity,
    Evidence,
    Investigation,
    LoginAttempt,
    ModelUsage,
    Observation,
    Relationship,
    User,
    Watch,
    Workspace,
    WorkspaceMember,
    record_audit,
    verify_audit_chain,
)
from .schemas import (
    AuthOut,
    CollectIn,
    CopilotIn,
    InvestigationIn,
    InvestigationPatch,
    LoginIn,
    MergeIn,
    MonitoringRunIn,
    RegisterIn,
    UserOut,
    WatchIn,
    WorkspaceIn,
)
from .security import (
    clear_token_cookie,
    create_session,
    get_bearer,
    get_current_user,
    hash_password,
    invalidate_session,
    require_member,
    set_token_cookie,
    verify_password,
)

router = APIRouter(prefix="/api/v1")

STATUSES = {"draft", "running", "paused", "completed", "cancelled"}
LIMITATIONS = (
    "This report covers only evidence collected into this workspace via TRACE "
    "connectors (DNS, RDAP, Certificate Transparency, TLS, SSRF-validated web "
    "fetch, CISA KEV). It is not whole-internet coverage. Shared IPs and "
    "certificates do not prove ownership. Email checks are limited to syntax "
    "and domain DNS. Absence of a record means 'not observed/collected', not "
    "'does not exist'."
)


def _iso(dt):
    return dt.isoformat() if dt else None


def _user_out(u: User):
    return UserOut(id=u.id, email=u.email, display_name=u.display_name, role=u.role,
                   mfa_enabled=bool(getattr(u, "mfa_enabled", False)),
                   email_verified=bool(getattr(u, "email_verified", False)))


def _ws_out(ws, role):
    return {"id": ws.id, "name": ws.name, "role": role, "created_at": _iso(ws.created_at)}


def _inv_out(inv):
    return {
        "id": inv.id, "workspace_id": inv.workspace_id, "title": inv.title,
        "scope": inv.scope, "status": inv.status, "owner_id": inv.owner_id,
        "created_at": _iso(inv.created_at), "updated_at": _iso(inv.updated_at),
        "targets": inv.targets or [],
    }


def _ev_out(ev):
    return {
        "id": ev.id, "workspace_id": ev.workspace_id,
        "investigation_id": ev.investigation_id,
        "collection_run_id": ev.collection_run_id, "source_id": ev.source_id,
        "title": ev.title, "content_hash": ev.content_hash,
        "raw_excerpt": ev.raw_excerpt, "meta": ev.meta or {},
        "collected_at": _iso(ev.collected_at),
    }


def _ent_out(e):
    return {
        "id": e.id, "workspace_id": e.workspace_id, "type": e.type,
        "normalized_value": e.normalized_value, "display_value": e.display_value,
        "confidence": e.confidence, "verification": e.verification,
        "meta": e.meta or {}, "first_seen": _iso(e.first_seen),
        "last_seen": _iso(e.last_seen),
    }


def _rel_out(r):
    return {
        "id": r.id, "workspace_id": r.workspace_id,
        "investigation_id": r.investigation_id,
        "source_entity_id": r.source_entity_id,
        "target_entity_id": r.target_entity_id, "type": r.type,
        "confidence": r.confidence, "evidence_ids": r.evidence_ids or [],
        "first_seen": _iso(r.first_seen), "last_seen": _iso(r.last_seen),
    }


def _paginate(query, limit, offset):
    total = query.count()
    rows = query.offset(offset).limit(limit).all()
    return rows, total


_CSV_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(cell):
    """Neutralize spreadsheet formula injection in a CSV cell.

    Any string starting with = + - @ tab or CR (also after leading
    whitespace) is prefixed with a single quote. Non-strings and benign
    strings are returned unchanged.
    """
    if isinstance(cell, str) and cell:
        if cell[0] in _CSV_FORMULA_LEAD:
            return "'" + cell
        stripped = cell.lstrip(" \t\r\n")
        if stripped and stripped[0] in ("=", "+", "-", "@"):
            return "'" + cell
    return cell


def _check_investigation(db, workspace_id, investigation_id):
    if not investigation_id:
        return None
    inv = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id,
                Investigation.workspace_id == workspace_id)
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return inv


def _member_workspaces(db, user_id):
    rows = (
        db.query(WorkspaceMember)
        .filter(WorkspaceMember.user_id == user_id)
        .all()
    )
    return rows


# ------------------------------- auth -------------------------------

# Serializes the first-user owner bootstrap decision across threads (and via a
# PostgreSQL advisory xact lock across processes) so two concurrent signups on
# a fresh database cannot both become platform owner.
_BOOTSTRAP_LOCK = threading.Lock()


@router.post("/auth/register", status_code=201)
def register(request: Request, body: RegisterIn, db: Session = Depends(get_db)):
    # Public signup creates a user, workspace, membership and global audit row.
    rls.allow_all(db)
    email = (body.email or "").strip().lower()
    if "@" not in email or not body.password:
        raise HTTPException(status_code=400, detail="Valid email and password required")
    if len(body.password) < 10:
        raise HTTPException(status_code=422,
                            detail="Password must be at least 10 characters")
    with _BOOTSTRAP_LOCK:
        try:
            if db.get_bind().dialect.name == "postgresql":
                db.execute(text("SELECT pg_advisory_xact_lock(hashtext('trace-bootstrap'))"))
        except Exception:
            pass
        existing = db.query(User).filter(User.email == email).first()
        if existing:
            raise HTTPException(status_code=409, detail="Email already registered")
        # First account on a fresh install becomes platform owner (dashboard admin);
        # everyone else registers as analyst and is elevated explicitly.
        _is_first_user = db.query(User).count() == 0
        user = User(email=email, password_hash=hash_password(body.password),
                    display_name=body.display_name,
                    role="owner" if _is_first_user else "analyst")
        db.add(user)
        db.flush()
        ws = Workspace(name="Default Workspace", created_by=user.id)
        db.add(ws)
        db.flush()
        db.add(WorkspaceMember(workspace_id=ws.id, user_id=user.id, role="owner"))
        db.flush()
        token = create_session(db, user.id)
        record_audit(db, None, user.id, "auth.register",
                     {"email": email, "workspace_id": ws.id})
        db.commit()
    resp = JSONResponse(status_code=201, content={
        "access_token": token, "user": _user_out(user).model_dump(mode="json")})
    return set_token_cookie(resp, token, request)


@router.post("/auth/login")
def login(request: Request, body: LoginIn, db: Session = Depends(get_db)):
    # Public login touches users/login_attempts and the global audit chain.
    rls.allow_all(db)
    from datetime import timedelta

    settings = get_settings()
    email = (body.email or "").strip().lower()
    since = datetime.utcnow() - timedelta(minutes=settings.login_window_minutes)
    failures = (
        db.query(LoginAttempt)
        .filter(LoginAttempt.email == email, LoginAttempt.success.is_(False),
                LoginAttempt.created_at >= since)
        .count()
    )
    if failures >= settings.login_max_failed:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts; retry after {settings.login_window_minutes} minutes")
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(body.password, user.password_hash):
        db.add(LoginAttempt(email=email, success=False))
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password")
    db.add(LoginAttempt(email=email, success=True))
    db.flush()
    if user.mfa_enabled:
        # Password accepted; MFA step required before a session is issued.
        from .control import make_mfa_token

        mfa_token = make_mfa_token(db, user.id)
        record_audit(db, None, user.id, "auth.login.mfa_required", {"email": email})
        db.commit()
        return JSONResponse(content={
            "mfa_required": True, "mfa_token": mfa_token,
            "user": _user_out(user).model_dump(mode="json")})
    token = create_session(db, user.id)
    record_audit(db, None, user.id, "auth.login", {"email": email})
    db.commit()
    resp = JSONResponse(content={
        "access_token": token, "user": _user_out(user).model_dump(mode="json")})
    return set_token_cookie(resp, token, request)


@router.get("/auth/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return _user_out(user)


@router.post("/auth/logout")
def logout(token: str | None = Depends(get_bearer), user: User = Depends(get_current_user),
           db: Session = Depends(get_db)):
    # Logout writes a global audit event (workspace_id NULL -> system scope).
    rls.allow_all(db)
    invalidate_session(db, token)
    record_audit(db, None, user.id, "auth.logout", {})
    db.commit()
    return clear_token_cookie(JSONResponse(content={"ok": True}))


# ------------------------------- workspaces -------------------------------

@router.post("/workspaces", status_code=201)
def create_workspace(body: WorkspaceIn, user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    # The new workspace id is not yet in the caller's RLS scope.
    rls.allow_all(db)
    ws = Workspace(name=body.name, created_by=user.id)
    db.add(ws)
    db.flush()
    db.add(WorkspaceMember(workspace_id=ws.id, user_id=user.id, role="owner"))
    db.flush()
    record_audit(db, ws.id, user.id, "workspace.create", {"name": body.name})
    db.commit()
    return _ws_out(ws, "owner")


@router.get("/workspaces")
def list_workspaces(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    out = []
    for m in _member_workspaces(db, user.id):
        ws = db.query(Workspace).filter(Workspace.id == m.workspace_id).first()
        if ws:
            out.append(_ws_out(ws, m.role))
    return out


# ------------------------------- investigations -------------------------------

@router.post("/investigations", status_code=201)
def create_investigation(body: InvestigationIn, user: User = Depends(get_current_user),
                         db: Session = Depends(get_db)):
    require_member(db, user.id, body.workspace_id, "analyst")
    inv = Investigation(workspace_id=body.workspace_id, title=body.title,
                        scope=body.scope, targets=body.targets or [],
                        status="draft", owner_id=user.id)
    db.add(inv)
    db.flush()
    record_audit(db, body.workspace_id, user.id, "investigation.create",
                 {"investigation_id": inv.id, "title": body.title,
                  "targets": body.targets or []})
    db.commit()
    out = _inv_out(inv)
    out["targets"] = body.targets or []
    return out


@router.get("/investigations")
def list_investigations(workspace_id: str | None = Query(default=None),
                        user: User = Depends(get_current_user),
                        db: Session = Depends(get_db),
                        limit: int = Query(default=100, ge=1, le=500),
                        offset: int = Query(default=0, ge=0)):
    q = db.query(Investigation)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(Investigation.workspace_id == workspace_id)
    else:
        ws_ids = [m.workspace_id for m in _member_workspaces(db, user.id)]
        q = q.filter(Investigation.workspace_id.in_(ws_ids))
    rows, _total = _paginate(q.order_by(Investigation.created_at.desc()), limit, offset)
    return [_inv_out(r) for r in rows]


@router.get("/investigations/{investigation_id}")
def get_investigation(investigation_id: str, user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    require_member(db, user.id, inv.workspace_id, "viewer")
    return _inv_out(inv)


@router.patch("/investigations/{investigation_id}")
def patch_investigation(investigation_id: str, body: InvestigationPatch,
                        user: User = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    require_member(db, user.id, inv.workspace_id, "analyst")
    if body.status is not None:
        if body.status not in STATUSES:
            raise HTTPException(status_code=400,
                                detail=f"Invalid status; allowed: {sorted(STATUSES)}")
        inv.status = body.status
    if body.title is not None:
        inv.title = body.title
    inv.updated_at = datetime.utcnow()
    record_audit(db, inv.workspace_id, user.id, "investigation.update",
                 {"investigation_id": inv.id, "status": inv.status})
    db.commit()
    return _inv_out(inv)


# ------------------------------- collect -------------------------------

@router.post("/collect")
def collect(body: CollectIn, user: User = Depends(get_current_user),
            db: Session = Depends(get_db)):
    require_member(db, user.id, body.workspace_id, "analyst")
    _check_investigation(db, body.workspace_id, body.investigation_id)
    if not (body.target or "").strip():
        raise HTTPException(status_code=400, detail="target is required")
    if body.sources:
        _unknown = [s for s in body.sources if s not in collectors.SOURCE_FUNCS]
        if _unknown:
            raise HTTPException(status_code=400,
                                detail=f"unknown source(s): {', '.join(sorted(_unknown))}")
    result = collectors.process_collection(
        db, body.workspace_id, body.investigation_id, user.id, body.target,
        sources=body.sources)
    record_audit(db, body.workspace_id, user.id, "collect",
                 {"target": body.target, "run_id": result["run_id"],
                  "target_type": result["target_type"],
                  "sources": result["sources"]})
    db.commit()
    return {
        "run_id": result["run_id"],
        "sources": result["sources"],
        "evidence_ids": result["evidence_ids"],
        "entities": result["entities"],
        "relationships": result["relationships"],
    }


# ------------------------------- sources -------------------------------

@router.get("/sources")
def list_sources(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws_ids = [m.workspace_id for m in _member_workspaces(db, user.id)]
    out = []
    for entry in collectors.SOURCE_REGISTRY:
        q = db.query(Evidence).filter(
            Evidence.source_id == entry["source_id"],
            Evidence.workspace_id.in_(ws_ids))
        count = q.count()
        last = q.order_by(Evidence.collected_at.desc()).first()
        out.append({
            **entry,
            "status": "operational" if count else "ready",
            "last_success_at": _iso(last.collected_at) if last else None,
            "evidence_count": count,
        })
    return out


# ------------------------------- egress / IP concealment -------------------------------

@router.get("/egress")
def get_egress(user: User = Depends(get_current_user),
               refresh: bool = Query(default=False)):
    """Operator exit-IP report: direct vs proxy vs Tor (proves IP concealment)."""
    return collectors.check_egress(force=refresh)


# ------------------------------- search -------------------------------

def _score_match(query_l: str, values: list[str]) -> tuple[float, str]:
    for v in values:
        if v and v.lower() == query_l:
            return 100.0, "exact match"
    for v in values:
        if v and v.lower().startswith(query_l):
            return 50.0, "prefix match"
    for v in values:
        if v and query_l in v.lower():
            return 25.0, "partial match"
    qtoks = set(re.findall(r"[a-z0-9_\-\.]{2,}", query_l))
    best = 0.0
    for v in values:
        if not v:
            continue
        vtoks = set(re.findall(r"[a-z0-9_\-\.]{2,}", v.lower()))
        if qtoks:
            best = max(best, 10.0 * len(qtoks & vtoks) / len(qtoks))
    if best > 0:
        return best, "term overlap"
    return 0.0, ""


def _bm25_scores(query_l: str, docs):
    """BM25 ranking over evidence documents (own local search index).

    docs: list of (id, text). Returns {id: (score, terms_matched)} for docs
    with score > 0. k1=1.5, b=0.75 (standard defaults).
    """
    import math
    import re as _re

    def tok(text):
        return _re.findall(r"[a-z0-9][a-z0-9_\-\.]*", (text or "").lower())

    qtokens = list(dict.fromkeys(tok(query_l)))
    if not qtokens or not docs:
        return {}
    tokenized = [(doc_id, tok(text)) for doc_id, text in docs]
    avgdl = (sum(len(t) for _, t in tokenized) / len(tokenized)) or 1.0
    df = {}
    for _id, toks in tokenized:
        for term in set(qtokens) & set(toks):
            df[term] = df.get(term, 0) + 1
    n_docs = len(tokenized)
    out = {}
    k1, b = 1.5, 0.75
    for doc_id, toks in tokenized:
        if not toks:
            continue
        tf = {}
        for t in toks:
            tf[t] = tf.get(t, 0) + 1
        score, matched = 0.0, 0
        for term in qtokens:
            f = tf.get(term, 0)
            if not f:
                continue
            matched += 1
            idf = math.log(1 + (n_docs - df.get(term, 0) + 0.5) / (df.get(term, 0) + 0.5))
            score += idf * (f * (k1 + 1)) / (f + k1 * (1 - b + b * len(toks) / avgdl))
        if score > 0:
            out[doc_id] = (score, matched)
    return out


@router.get("/search")
def search(q: str = Query(default=""), workspace_id: str | None = Query(default=None),
           entity_type: str | None = Query(default=None),
           limit: int = Query(default=25, ge=1, le=100),
           user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    query_l = (q or "").strip().lower()
    coverage_note = (
        "Search covers only entities and evidence in this workspace, including pages from "
        "TRACE's own crawler (local BM25 index over collected pages). It is not "
        "whole-internet coverage — collect a target (domain, company name, phrase) first "
        "to grow the index."
    )
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        ws_filter = [workspace_id]
    else:
        ws_filter = [m.workspace_id for m in _member_workspaces(db, user.id)]
    if not query_l:
        return {"query": q, "results": [], "coverage_note": coverage_note}
    results = []
    entities = (
        db.query(Entity).filter(Entity.workspace_id.in_(ws_filter)).all()
        if ws_filter else []
    )
    if entity_type:
        entities = [e for e in entities if e.type == entity_type]
    evidences = (
        db.query(Evidence).filter(Evidence.workspace_id.in_(ws_filter)).all()
        if ws_filter else []
    )
    ev_by_id = {ev.id: ev for ev in evidences}
    # entity -> evidence ids (relationships + evidence meta entity_ids)
    ent_evidence = {e.id: [] for e in entities}
    for rel in db.query(Relationship).filter(
            Relationship.workspace_id.in_(ws_filter)).all() if ws_filter else []:
        for eid in rel.evidence_ids or []:
            for ent_id in (rel.source_entity_id, rel.target_entity_id):
                if ent_id in ent_evidence and eid not in ent_evidence[ent_id]:
                    ent_evidence[ent_id].append(eid)
    for ev in evidences:
        for ent_id in (ev.meta or {}).get("entity_ids", []) or []:
            if ent_id in ent_evidence and ev.id not in ent_evidence[ent_id]:
                ent_evidence[ent_id].append(ev.id)
    def _lev(a: str, b: str) -> int:
        if abs(len(a) - len(b)) > 2:
            return 99
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            cur = [i]
            for j, cb in enumerate(b, 1):
                cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                               prev[j - 1] + (0 if ca == cb else 1)))
            prev = cur
        return prev[-1]

    for e in entities:
        score, why = _score_match(query_l, [e.normalized_value, e.display_value or ""])
        if score <= 0:
            # Typo-tolerant entity match (edit distance <= 2 on long tokens).
            _qtoks = [t for t in re.findall(r"[a-z0-9][a-z0-9_\-\.]*", query_l) if len(t) >= 5]
            _etoks = re.findall(r"[a-z0-9][a-z0-9_\-\.]*",
                                f"{e.normalized_value} {e.display_value or ''}".lower())
            if any(_lev(qt, et) <= 2 for qt in _qtoks for et in _etoks if len(et) >= 5):
                score, why = 35.0, "fuzzy entity match (edit distance<=2)"
            else:
                continue
        ev_ids = ent_evidence.get(e.id, [])
        snippet = ""
        if ev_ids and ev_ids[0] in ev_by_id:
            snippet = (ev_by_id[ev_ids[0]].raw_excerpt or "")[:300]
        results.append({
            "kind": "entity", "id": e.id,
            "title": e.display_value or e.normalized_value,
            "snippet": snippet or e.normalized_value,
            "entity_type": e.type, "confidence": e.confidence,
            "evidence_ids": ev_ids, "source_id": None,
            "collected_at": _iso(e.last_seen), "score": score,
            "why": f"entity {why}: {e.normalized_value}",
        })
    if not entity_type:
        # Own local BM25 index over the collected corpus (evidence text +
        # crawled-page excerpts stored in evidence meta). No third-party
        # search API is involved — ranking is computed over workspace data.
        def _doc_text(ev):
            # Title is field-weighted (repeated 3x) — titles carry the
            # strongest relevance signal in OSINT documents.
            parts = [ev.title or "", ev.title or "", ev.title or "",
                     ev.raw_excerpt or ""]
            for page in ((ev.meta or {}).get("pages") or []):
                if isinstance(page, dict):
                    parts.append(f"{page.get('title') or ''} {page.get('excerpt') or ''}")
            return " ".join(parts)

        # Prefer the persisted inverted index when it covers this workspace:
        # candidates come from term lookups instead of a full corpus scan.
        from .models import SearchTerm

        _qtoks = list(dict.fromkeys(
            re.findall(r"[a-z0-9][a-z0-9_\-\.]*", query_l)))
        _indexed_ids = set()
        if _qtoks and ws_filter:
            _rows = (db.query(SearchTerm.evidence_id)
                     .filter(SearchTerm.workspace_id.in_(ws_filter),
                             SearchTerm.term.in_([t[:128] for t in _qtoks]))
                     .distinct().all())
            _indexed_ids = {r[0] for r in _rows}
        if _indexed_ids:
            _cand = [ev for ev in evidences if ev.id in _indexed_ids]
            bm25 = _bm25_scores(query_l, [(ev.id, _doc_text(ev)) for ev in _cand])
        else:
            bm25 = _bm25_scores(query_l, [(ev.id, _doc_text(ev)) for ev in evidences])
        _ent_label = {e.id: (e.display_value or e.normalized_value or e.id)
                      for e in entities}
        for ev in evidences:
            if query_l == (ev.title or "").lower():
                score, why = 100.0, "exact title match"
            elif ev.id in bm25:
                raw, matched = bm25[ev.id]
                score = min(95.0, 12.0 + raw * 4.0)
                why = f"full-text match · {matched} term(s)"
            else:
                score, why = _score_match(query_l, [ev.raw_excerpt or "", ev.title or ""])
                if score <= 0:
                    continue
            # Exact quoted-phrase boost (professional search behavior).
            _phrases = re.findall(r'"([^"]{2,})"', q or "")
            for _ph in _phrases:
                if _ph.lower() in _doc_text(ev).lower():
                    score = min(98.0, score + 30.0)
                    why = f"{why}; exact phrase \"{_ph}\""
                    break
            ent_ids = (ev.meta or {}).get("entity_ids", []) or []
            _linked = [str(_ent_label.get(i, "")).strip()[:28] for i in ent_ids]
            _linked = [x for x in _linked if x]
            _why_full = f"evidence {why}" + (
                f" · linked: {', '.join(_linked[:2])}" if _linked else "")
            results.append({
                "kind": "evidence", "id": ev.id, "title": ev.title or ev.source_id,
                "snippet": (ev.raw_excerpt or "")[:300],
                "entity_type": None, "confidence": None,
                "evidence_ids": [ev.id], "source_id": ev.source_id,
                "collected_at": _iso(ev.collected_at), "score": score,
                "why": _why_full,
            })
    results.sort(key=lambda r: -r["score"])
    return {"query": q, "results": results[:limit], "coverage_note": coverage_note}


# ------------------------------- entities -------------------------------

@router.get("/entities")
def list_entities(workspace_id: str | None = Query(default=None),
                  type: str | None = Query(default=None),
                  q: str | None = Query(default=None),
                  user: User = Depends(get_current_user),
                  db: Session = Depends(get_db),
                  limit: int = Query(default=100, ge=1, le=500),
                  offset: int = Query(default=0, ge=0)):
    query = db.query(Entity)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        query = query.filter(Entity.workspace_id == workspace_id)
    else:
        ws_ids = [m.workspace_id for m in _member_workspaces(db, user.id)]
        query = query.filter(Entity.workspace_id.in_(ws_ids))
    if type:
        query = query.filter(Entity.type == type)
    if q:
        like = f"%{q.lower()}%"
        query = query.filter(Entity.normalized_value.ilike(like))
    rows, _t = _paginate(query.order_by(Entity.last_seen.desc()), limit, offset)
    return [_ent_out(r) for r in rows]


@router.get("/entities/{entity_id}")
def get_entity(entity_id: str, user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    ent = db.query(Entity).filter(Entity.id == entity_id).first()
    if not ent:
        raise HTTPException(status_code=404, detail="Entity not found")
    require_member(db, user.id, ent.workspace_id, "viewer")
    rels = (
        db.query(Relationship)
        .filter(Relationship.workspace_id == ent.workspace_id)
        .filter((Relationship.source_entity_id == entity_id)
                | (Relationship.target_entity_id == entity_id))
        .all()
    )
    rel_out = []
    evidence_ids = set()
    for r in rels:
        other_id = r.target_entity_id if r.source_entity_id == entity_id else r.source_entity_id
        direction = "out" if r.source_entity_id == entity_id else "in"
        other = db.query(Entity).filter(
            Entity.id == other_id, Entity.workspace_id == ent.workspace_id).first()
        rel_out.append({
            "direction": direction, "type": r.type,
            "other": _ent_out(other) if other else {"id": other_id},
            "confidence": r.confidence, "evidence_ids": r.evidence_ids or [],
        })
        evidence_ids.update(r.evidence_ids or [])
    for ev in db.query(Evidence).filter(Evidence.workspace_id == ent.workspace_id).all():
        if entity_id in ((ev.meta or {}).get("entity_ids") or []):
            evidence_ids.add(ev.id)
    ev_rows = []
    for eid in evidence_ids:
        ev = db.query(Evidence).filter(
            Evidence.id == eid, Evidence.workspace_id == ent.workspace_id).first()
        if ev:
            ev_rows.append(_ev_out(ev))
    out = _ent_out(ent)
    out["relationships"] = rel_out
    out["evidence"] = ev_rows
    return out


@router.post("/entities/merge")
def merge_entity(body: MergeIn, user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    """Merge one entity into another (identity resolution, analyst-driven).

    Relationships are re-pointed (deduped on the unique constraint),
    metadata is merged (target wins on scalar conflicts), confidence
    takes the max, evidence_links are rewritten, and the source entity
    is removed. Fully audited. Never merges across types silently:
    types must match or the caller gets a 400.
    """
    require_member(db, user.id, body.workspace_id, "analyst")
    src = db.query(Entity).filter(Entity.id == body.source_id,
                                  Entity.workspace_id == body.workspace_id).first()
    tgt = db.query(Entity).filter(Entity.id == body.target_id,
                                  Entity.workspace_id == body.workspace_id).first()
    if not src or not tgt:
        raise HTTPException(status_code=404, detail="Source or target entity not found")
    if src.id == tgt.id:
        raise HTTPException(status_code=400, detail="Cannot merge an entity into itself")
    if (src.type or "") != (tgt.type or ""):
        raise HTTPException(status_code=400,
                            detail=f"Entity type mismatch: {src.type} vs {tgt.type}")

    moved = deduped = 0
    rels = db.query(Relationship).filter(
        Relationship.workspace_id == body.workspace_id).filter(
        (Relationship.source_entity_id == src.id)
        | (Relationship.target_entity_id == src.id)).all()
    for rel in rels:
        new_src = tgt.id if rel.source_entity_id == src.id else rel.source_entity_id
        new_tgt = tgt.id if rel.target_entity_id == src.id else rel.target_entity_id
        if new_src == new_tgt:
            db.delete(rel)
            deduped += 1
            continue
        clash = db.query(Relationship).filter(
            Relationship.workspace_id == body.workspace_id,
            Relationship.source_entity_id == new_src,
            Relationship.target_entity_id == new_tgt,
            Relationship.type == rel.type).first()
        if clash:
            _ev = list(dict.fromkeys((clash.evidence_ids or []) + (rel.evidence_ids or [])))
            clash.evidence_ids = _ev
            clash.confidence = max(clash.confidence or 0, rel.confidence or 0)
            db.delete(rel)
            deduped += 1
        else:
            rel.source_entity_id = new_src
            rel.target_entity_id = new_tgt
            moved += 1
    db.flush()

    # Rewrite evidence provenance links (meta.entity_ids) to the target.
    for ev in db.query(Evidence).filter(
            Evidence.workspace_id == body.workspace_id).all():
        ids = (ev.meta or {}).get("entity_ids") or []
        if src.id in ids:
            meta = dict(ev.meta or {})
            meta["entity_ids"] = list(dict.fromkeys(
                tgt.id if i == src.id else i for i in ids))
            ev.meta = meta

    merged_meta = dict(src.meta or {})
    merged_meta.update(tgt.meta or {})
    tgt.meta = merged_meta
    tgt.confidence = max(tgt.confidence or 0, src.confidence or 0)
    merged_keys = sorted(set((src.meta or {}).keys()) - set((tgt.meta or {}).keys()))
    src_id, tgt_id = src.id, tgt.id
    db.delete(src)
    record_audit(db, body.workspace_id, user.id, "entity.merge", {
        "source_id": src_id, "target_id": tgt_id,
        "relationships_moved": moved, "relationships_deduped": deduped})
    db.commit()
    return {"merged_into": tgt_id, "source_id": src_id,
            "relationships_moved": moved, "relationships_deduped": deduped,
            "meta_keys_merged": merged_keys}


# ------------------------------- graph -------------------------------

@router.get("/graph")
def graph(workspace_id: str | None = Query(default=None),
          investigation_id: str | None = Query(default=None),
          limit: int = Query(default=300, ge=1, le=1000),
          aggregate_leaves: bool = Query(default=True),
          user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Investigation graph with relevance-ranked truncation.

    Nodes are ranked by degree + type weight (hubs and infrastructure first,
    low-value leaf documents last) before the limit is applied, so a large
    result set keeps the entities an analyst actually navigates by. With
    aggregate_leaves=true (default), pendant URL/document leaves are folded
    into their single neighbor as meta.aggregated_leaves/samples instead of
    flooding the canvas; pass aggregate_leaves=false to get every node.
    """
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        ws_filter = [workspace_id]
    else:
        ws_filter = [m.workspace_id for m in _member_workspaces(db, user.id)]
    if investigation_id:
        inv = db.query(Investigation).filter(
            Investigation.id == investigation_id).first()
        if not inv or inv.workspace_id not in ws_filter:
            raise HTTPException(status_code=404, detail="Investigation not found")
    rel_q = db.query(Relationship).filter(Relationship.workspace_id.in_(ws_filter))
    if investigation_id:
        rel_q = rel_q.filter(Relationship.investigation_id == investigation_id)
    rels = rel_q.all()
    ent_ids = set()
    for r in rels:
        ent_ids.add(r.source_entity_id)
        ent_ids.add(r.target_entity_id)
    if investigation_id:
        for ev in db.query(Evidence).filter(
                Evidence.investigation_id == investigation_id,
                Evidence.workspace_id.in_(ws_filter)).all():
            ent_ids.update((ev.meta or {}).get("entity_ids", []) or [])
    if not investigation_id:
        all_ents = db.query(Entity).filter(Entity.workspace_id.in_(ws_filter)).all()
        for e in all_ents:
            ent_ids.add(e.id)

    entities_by_id = {}
    if ent_ids:
        for e in db.query(Entity).filter(
                Entity.id.in_(ent_ids),
                Entity.workspace_id.in_(ws_filter)).all():
            entities_by_id[e.id] = e

    degree: dict[str, int] = {}
    for r in rels:
        degree[r.source_entity_id] = degree.get(r.source_entity_id, 0) + 1
        degree[r.target_entity_id] = degree.get(r.target_entity_id, 0) + 1
    type_weight = {"organization": 3.0, "domain": 3.0, "ip": 2.5,
                   "certificate": 2.0, "vulnerability": 2.0, "person": 2.0,
                   "event": 1.0, "url": 0.5, "document": 0.5}

    def relevance(eid):
        e = entities_by_id.get(eid)
        if not e:
            return -1.0
        return (degree.get(eid, 0) * 2.0 + type_weight.get(e.type, 1.0)
                + float(e.confidence or 0))

    truncated = len(ent_ids) > limit
    ent_ids_sorted = sorted(ent_ids, key=lambda i: (-relevance(i), i))[:limit]
    nodes = []
    for eid in ent_ids_sorted:
        e = entities_by_id.get(eid)
        if not e:
            continue
        nodes.append({
            "id": e.id, "label": e.display_value or e.normalized_value,
            "type": e.type, "confidence": e.confidence,
            "verification": e.verification, "meta": dict(e.meta or {}),
        })
    keep = {n["id"] for n in nodes}
    edges = []
    for r in rels:
        if r.source_entity_id not in keep or r.target_entity_id not in keep:
            continue
        edges.append({
            "id": r.id, "source": r.source_entity_id, "target": r.target_entity_id,
            "type": r.type, "confidence": r.confidence,
            "evidence_ids": r.evidence_ids or [],
            "first_seen": _iso(r.first_seen), "last_seen": _iso(r.last_seen),
        })

    aggregated = 0
    if aggregate_leaves:
        # Fold pendant document/url leaves into their single neighbor.
        adj: dict[str, set] = {}
        for ed in edges:
            adj.setdefault(ed["source"], set()).add(ed["target"])
            adj.setdefault(ed["target"], set()).add(ed["source"])
        node_by_id = {n["id"]: n for n in nodes}
        leaf_ids = {
            n["id"] for n in nodes
            if n["type"] in ("url", "document") and len(adj.get(n["id"], set())) == 1
        }
        if leaf_ids:
            neighbor_of = {}
            for ed in edges:
                if ed["source"] in leaf_ids and ed["target"] not in leaf_ids:
                    neighbor_of[ed["source"]] = ed["target"]
                elif ed["target"] in leaf_ids and ed["source"] not in leaf_ids:
                    neighbor_of[ed["target"]] = ed["source"]
            counts: dict[str, int] = {}
            samples: dict[str, list] = {}
            for leaf_id, nb in neighbor_of.items():
                counts[nb] = counts.get(nb, 0) + 1
                if len(samples.setdefault(nb, [])) < 5:
                    samples[nb].append(node_by_id[leaf_id]["label"])
            for nb, cnt in counts.items():
                if nb in node_by_id:
                    meta = node_by_id[nb].setdefault("meta", {})
                    meta["aggregated_leaves"] = int(meta.get("aggregated_leaves") or 0) + cnt
                    cur = list(meta.get("aggregated_samples") or [])
                    for s in samples.get(nb, []):
                        if s not in cur and len(cur) < 5:
                            cur.append(s)
                    meta["aggregated_samples"] = cur
            nodes = [n for n in nodes if n["id"] not in leaf_ids]
            edges = [e for e in edges
                     if e["source"] in keep - leaf_ids and e["target"] in keep - leaf_ids]
            aggregated = len(leaf_ids)

    return {"nodes": nodes, "edges": edges, "truncated": truncated,
            "count": len(nodes), "aggregated_leaves": aggregated}


# ------------------------------- evidence -------------------------------

@router.get("/evidence")
def list_evidence(workspace_id: str | None = Query(default=None),
                  investigation_id: str | None = Query(default=None),
                  user: User = Depends(get_current_user),
                  db: Session = Depends(get_db),
                  limit: int = Query(default=100, ge=1, le=500),
                  offset: int = Query(default=0, ge=0)):
    q = db.query(Evidence)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(Evidence.workspace_id == workspace_id)
    else:
        ws_ids = [m.workspace_id for m in _member_workspaces(db, user.id)]
        q = q.filter(Evidence.workspace_id.in_(ws_ids))
    if investigation_id:
        q = q.filter(Evidence.investigation_id == investigation_id)
    rows, _t = _paginate(q.order_by(Evidence.collected_at.desc()), limit, offset)
    return [_ev_out(r) for r in rows]


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: str, user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found")
    require_member(db, user.id, ev.workspace_id, "viewer")
    return _ev_out(ev)


# ------------------------------- copilot -------------------------------

_RESEARCH_TARGET_RE = None


def _extract_research_target(question: str):
    """Extract a named research target from an analyst question, if any.

    Handles: "start the osint against X", "investigate X", "who is X",
    "what do we know about X", "research X", "look up X", or a bare short
    phrase. Returns None for generic questions.
    """
    global _RESEARCH_TARGET_RE
    if _RESEARCH_TARGET_RE is None:
        import re as _re

        _RESEARCH_TARGET_RE = _re.compile(
            r"(?:osint\s+(?:against|on|for)|investigate|research|look\s+up|"
            r"find\s+(?:out\s+)?(?:about\s+)?|who\s+is|what\s+do\s+we\s+know\s+about|"
            r"tell\s+me\s+about|start\s+(?:the\s+)?osint\s+against|"
            r"start\s+(?:the\s+)?osint\s+on|profile)\s+(.+)$",
            _re.IGNORECASE)
    q = " ".join((question or "").split()).strip().rstrip("?.! ")
    m = _RESEARCH_TARGET_RE.search(q)
    if m:
        target = m.group(1).strip().rstrip("?.! ")
        # strip trailing instruction tails
        target = re.split(r"\s+(?:and|with|using|based on)\s+", target, flags=re.I)[0].strip()
        return target[:120] if len(target) >= 2 else None
    words = q.split()
    if 1 <= len(words) <= 6 and not re.search(
            r"\b(hi|hello|thanks|thank you|help)\b", q, re.I):
        return q[:120]
    return None


@router.post("/copilot/ask")
def copilot_ask(body: CopilotIn, user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    require_member(db, user.id, body.workspace_id, "viewer")  # viewers may ask
    _check_investigation(db, body.workspace_id, body.investigation_id)
    result = llm.ask(db, body.workspace_id, body.investigation_id, body.question)
    # Auto-research: if the question names a target the workspace has no
    # relevant evidence for, run a real collection first, then answer from
    # the fresh evidence. This is what makes the Analyst a working OSINT
    # entry point instead of a dead end on new names.
    if result.get("insufficient_evidence"):
        _target = _extract_research_target(body.question or "")
        if _target:
            try:
                _col = collectors.process_collection(
                    db, body.workspace_id, body.investigation_id, user.id, _target)
                db.flush()
                record_audit(db, body.workspace_id, user.id, "copilot.auto_collect",
                             {"target": _target,
                              "evidence": len(_col.get("evidence_ids") or [])})
                db.commit()
                result2 = llm.ask(db, body.workspace_id, body.investigation_id,
                                  body.question)
                result2["collected"] = {
                    "target": _target,
                    "evidence_count": len(_col.get("evidence_ids") or []),
                    "sources": [{"source_id": s.get("source_id"),
                                 "status": s.get("status")}
                                for s in _col.get("sources") or []],
                }
                result = result2
            except Exception:
                db.rollback()
    try:
        import json as _json
        import os as _os

        _usage = result.get("usage") or {}
        _pricing = {}
        try:
            _pricing = _json.loads(_os.getenv("LLM_PRICING_JSON", "{}") or "{}")
        except Exception:
            _pricing = {}
        _rates = _pricing.get(result.get("model") or "", [0, 0])
        _cost = ((_usage.get("prompt_tokens", 0) * float(_rates[0])) +
                 (_usage.get("completion_tokens", 0) * float(_rates[1]))) / 1_000_000
        db.add(ModelUsage(
            workspace_id=body.workspace_id, user_id=user.id,
            provider=result.get("provider") or "", model=result.get("model") or "",
            mode=result.get("mode") or "",
            prompt_tokens=int(_usage.get("prompt_tokens") or 0),
            completion_tokens=int(_usage.get("completion_tokens") or 0),
            est_cost_usd=round(float(_cost), 6)))
    except Exception:
        pass
    record_audit(db, body.workspace_id, user.id, "copilot.ask",
                 {"question": (body.question or "")[:500],
                  "mode": result.get("mode"), "provider": result.get("provider"),
                  "citations": result.get("citations"),
                  "insufficient_evidence": result.get("insufficient_evidence")})
    db.commit()
    return result


# ------------------------------- monitoring -------------------------------

@router.post("/monitoring/watch", status_code=201)
@router.post("/monitoring/watches", status_code=201)
def create_watch(body: WatchIn, user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    require_member(db, user.id, body.workspace_id, "analyst")
    ttype, ctx = collectors.classify_target(body.target)
    watch = Watch(workspace_id=body.workspace_id, user_id=user.id,
                  target=body.target, normalized_target=ctx["normalized"],
                  target_type=ttype)
    db.add(watch)
    db.flush()
    record_audit(db, body.workspace_id, user.id, "monitoring.watch",
                 {"watch_id": watch.id, "target": body.target})
    db.commit()
    return {"id": watch.id, "workspace_id": watch.workspace_id, "target": watch.target,
            "normalized_target": watch.normalized_target,
            "target_type": watch.target_type, "created_at": _iso(watch.created_at)}


@router.get("/monitoring/watches")
def list_watches(workspace_id: str | None = Query(default=None),
                 user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    q = db.query(Watch)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(Watch.workspace_id == workspace_id)
    else:
        ws_ids = [m.workspace_id for m in _member_workspaces(db, user.id)]
        q = q.filter(Watch.workspace_id.in_(ws_ids))
    return [{"id": w.id, "workspace_id": w.workspace_id, "target": w.target,
             "normalized_target": w.normalized_target, "target_type": w.target_type,
             "created_at": _iso(w.created_at)} for w in q.order_by(Watch.created_at.desc()).all()]


def _alert_dedupe_hash(workspace_id, target, change_type, new_value):
    raw = f"{workspace_id}|{target}|{change_type}|{new_value}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@router.post("/monitoring/run")
def monitoring_run(body: MonitoringRunIn, user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    require_member(db, user.id, body.workspace_id, "analyst")
    result = collectors.run_monitoring_for_workspace(db, body.workspace_id)
    record_audit(db, body.workspace_id, user.id, "monitoring.run",
                 {"watches": len(result["checks"]),
                  "alerts_created": len(result["alerts_created"])})
    db.commit()
    return result


@router.get("/monitoring/alerts")
def list_alerts(workspace_id: str | None = Query(default=None),
                user: User = Depends(get_current_user),
                db: Session = Depends(get_db),
                limit: int = Query(default=100, ge=1, le=500),
                offset: int = Query(default=0, ge=0)):
    q = db.query(Alert)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(Alert.workspace_id == workspace_id)
    else:
        ws_ids = [m.workspace_id for m in _member_workspaces(db, user.id)]
        q = q.filter(Alert.workspace_id.in_(ws_ids))
    rows, _t = _paginate(q.order_by(Alert.created_at.desc()), limit, offset)
    return [{"id": a.id, "workspace_id": a.workspace_id, "watch_id": a.watch_id,
             "target": a.target, "change_type": a.change_type,
             "old_value": a.old_value, "new_value": a.new_value,
             "dedupe_hash": a.dedupe_hash, "evidence_id": a.evidence_id,
             "created_at": _iso(a.created_at)} for a in rows]


# ------------------------------- reports -------------------------------

@router.get("/reports/{investigation_id}/export")
def export_report(investigation_id: str, format: str = Query(default="json"),
                  user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        # Persisted-report ids share this path shape; delegate when the id is
        # a persisted Report rather than an investigation.
        from .models import Report as _PersistedReport

        if db.query(_PersistedReport).filter(
                _PersistedReport.id == investigation_id).first():
            from .control import export_persisted_report

            return export_persisted_report(investigation_id, format=format,
                                           user=user, db=db)
        raise HTTPException(status_code=404, detail="Investigation not found")
    require_member(db, user.id, inv.workspace_id, "viewer")
    fmt = (format or "json").lower()
    if fmt not in ("json", "csv", "html", "pdf"):
        raise HTTPException(status_code=400, detail="format must be json, csv, html, or pdf")
    ws_id = inv.workspace_id
    entities = db.query(Entity).filter(Entity.workspace_id == ws_id).all()
    rels = db.query(Relationship).filter(Relationship.workspace_id == ws_id).all()
    ev_q = db.query(Evidence).filter(Evidence.workspace_id == ws_id)
    ev_q = ev_q.filter((Evidence.investigation_id == investigation_id)
                       | (Evidence.investigation_id.is_(None)))
    evidences = ev_q.order_by(Evidence.collected_at.asc()).all()
    runs = db.query(CollectionRun).filter(
        CollectionRun.investigation_id == investigation_id,
        CollectionRun.workspace_id == ws_id).order_by(
        CollectionRun.created_at.asc()).all()
    timeline = []
    timeline.append({"at": _iso(inv.created_at), "kind": "investigation.created",
                     "id": inv.id, "title": inv.title})
    for r in runs:
        timeline.append({"at": _iso(r.created_at), "kind": "collection_run",
                         "id": r.id, "title": f"collect {r.target_raw} ({r.target_type})"})
    for ev in evidences:
        timeline.append({"at": _iso(ev.collected_at), "kind": "evidence",
                         "id": ev.id, "title": ev.title})
    timeline.sort(key=lambda t: t["at"] or "")
    bundle = {
        "investigation": _inv_out(inv),
        "entities": [_ent_out(e) for e in entities],
        "edges": [_rel_out(r) for r in rels],
        "evidence": [_ev_out(e) for e in evidences],
        "timeline": timeline,
        "limitations": LIMITATIONS,
        "generated_at": _iso(datetime.utcnow()),
    }
    record_audit(db, ws_id, user.id, "report.export",
                 {"investigation_id": investigation_id, "format": fmt})
    db.commit()
    fname = f"trace-report-{investigation_id}"
    if fmt == "json":
        return Response(content=json.dumps(bundle, indent=2, default=str),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{fname}.json"'})
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)

        def _row(cells):
            w.writerow([_csv_safe(cell) for cell in cells])

        _row(["section", "id", "title_or_type", "source_id", "content_hash",
              "collected_at", "detail"])
        for e in entities:
            _row(["entity", e.id, e.normalized_value, "", "", _iso(e.last_seen), e.type])
        for r in rels:
            _row(["relationship", r.id, r.type, "", "", _iso(r.last_seen),
                  f"{r.source_entity_id} -> {r.target_entity_id} ev={','.join(r.evidence_ids or [])}"])
        for ev in evidences:
            _row(["evidence", ev.id, ev.title, ev.source_id, ev.content_hash,
                  _iso(ev.collected_at), (ev.raw_excerpt or "")[:500]])
        for t in timeline:
            _row(["timeline", t["id"], t["title"], t["kind"], "", t["at"], ""])
        return Response(content=buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{fname}.csv"'})
    if fmt == "pdf":
        # Real PDF via reportlab platypus: same bundle content as JSON export.
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )

        buf = io.BytesIO()

        def _p(text, style):
            safe = (str(text or "")
                    .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                    .replace("\n", " "))
            return Paragraph(safe[:2000], style)

        styles = getSampleStyleSheet()
        doc = SimpleDocTemplate(buf, pagesize=A4,
                                leftMargin=15 * mm, rightMargin=15 * mm,
                                topMargin=15 * mm, bottomMargin=15 * mm,
                                title=f"TRACE Report — {inv.title}")
        story = [
            _p(f"TRACE Investigation Report — {inv.title}", styles["Title"]),
            _p(f"Status: {inv.status} · Scope: {inv.scope or '—'} · "
               f"Generated: {_iso(datetime.utcnow())}", styles["Normal"]),
            Spacer(1, 4 * mm),
            _p("Limitations", styles["Heading2"]),
            _p(LIMITATIONS, styles["BodyText"]),
            Spacer(1, 3 * mm),
            _p(f"Entities ({len(entities)})", styles["Heading2"]),
        ]
        tbl = [[_p(h, styles["BodyText"]) for h in
                ("Type", "Value", "Confidence", "Verification")]]
        for e in entities:
            tbl.append([_p(e.type, styles["BodyText"]),
                        _p(e.normalized_value, styles["BodyText"]),
                        _p(e.confidence, styles["BodyText"]),
                        _p(e.verification, styles["BodyText"])])
        story.append(Table(tbl, repeatRows=1, hAlign="LEFT"))
        story += [Spacer(1, 3 * mm),
                  _p(f"Relationships ({len(rels)})", styles["Heading2"])]
        tbl = [[_p(h, styles["BodyText"]) for h in
                ("Type", "Source", "Target", "Evidence IDs")]]
        ent_by_id = {e.id: e.normalized_value for e in entities}
        for r in rels:
            tbl.append([_p(r.type, styles["BodyText"]),
                        _p(ent_by_id.get(r.source_entity_id, r.source_entity_id), styles["BodyText"]),
                        _p(ent_by_id.get(r.target_entity_id, r.target_entity_id), styles["BodyText"]),
                        _p(", ".join(r.evidence_ids or []), styles["BodyText"])])
        story.append(Table(tbl, repeatRows=1, hAlign="LEFT"))
        story += [Spacer(1, 3 * mm),
                  _p(f"Evidence ({len(evidences)})", styles["Heading2"])]
        tbl = [[_p(h, styles["BodyText"]) for h in
                ("Source", "Title", "SHA256", "Collected")]]
        for ev in evidences:
            tbl.append([_p(ev.source_id, styles["BodyText"]),
                        _p(ev.title, styles["BodyText"]),
                        _p(ev.content_hash, styles["BodyText"]),
                        _p(_iso(ev.collected_at), styles["BodyText"])])
        story.append(Table(tbl, repeatRows=1, hAlign="LEFT"))
        story += [Spacer(1, 3 * mm), _p("Timeline", styles["Heading2"])]
        tbl = [[_p(h, styles["BodyText"]) for h in ("At", "Kind", "Title")]]
        for t in timeline:
            tbl.append([_p(t["at"], styles["BodyText"]),
                        _p(t["kind"], styles["BodyText"]),
                        _p(t["title"], styles["BodyText"])])
        story.append(Table(tbl, repeatRows=1, hAlign="LEFT"))
        # Evidence excerpts (truncated) — provenance is the point of the report.
        story += [Spacer(1, 3 * mm), _p("Evidence Excerpts", styles["Heading2"])]
        for ev in evidences:
            story.append(_p(f"{ev.source_id} — {ev.title} "
                            f"[{ev.content_hash}] collected {_iso(ev.collected_at)}",
                            styles["Heading3"]))
            story.append(_p((ev.raw_excerpt or "")[:1500], styles["Code"]))
        doc.build(story)
        return Response(content=buf.getvalue(), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{fname}.pdf"'})
    # html (printable)
    def esc(s):
        return (str(s or "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    rows_ent = "".join(
        f"<tr><td>{esc(e.type)}</td><td>{esc(e.normalized_value)}</td>"
        f"<td>{e.confidence}</td><td>{esc(e.verification)}</td></tr>" for e in entities)
    rows_ev = "".join(
        f"<tr><td>{esc(ev.source_id)}</td><td>{esc(ev.title)}</td>"
        f"<td class='hash'>{esc(ev.content_hash)}</td><td>{esc(_iso(ev.collected_at))}</td>"
        f"<td><pre>{esc((ev.raw_excerpt or '')[:1000])}</pre></td></tr>" for ev in evidences)
    rows_tl = "".join(
        f"<tr><td>{esc(t['at'])}</td><td>{esc(t['kind'])}</td><td>{esc(t['title'])}</td></tr>"
        for t in timeline)
    html = f"""<!DOCTYPE html><html><head><meta charset='utf-8'>
<title>TRACE Report — {esc(inv.title)}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#111}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}th,td{{border:1px solid #ccc;padding:.4rem;text-align:left;vertical-align:top}}
.hash{{font-family:monospace;word-break:break-all}}pre{{white-space:pre-wrap;max-height:12rem;overflow:hidden}}
@media print{{body{{margin:1rem}}}}</style></head><body>
<h1>TRACE Investigation Report</h1>
<p><strong>{esc(inv.title)}</strong> · status: {esc(inv.status)} · generated {_iso(datetime.utcnow())}</p>
<h2>Limitations</h2><p>{esc(LIMITATIONS)}</p>
<h2>Entities ({len(entities)})</h2><table><tr><th>Type</th><th>Value</th><th>Confidence</th><th>Verification</th></tr>{rows_ent}</table>
<h2>Evidence ({len(evidences)})</h2><table><tr><th>Source</th><th>Title</th><th>SHA256</th><th>Collected</th><th>Excerpt</th></tr>{rows_ev}</table>
<h2>Timeline</h2><table><tr><th>At</th><th>Kind</th><th>Title</th></tr>{rows_tl}</table>
</body></html>"""
    return Response(content=html, media_type="text/html; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{fname}.html"'})


# ------------------------------- audit -------------------------------

@router.get("/audit")
def get_audit(workspace_id: str | None = Query(default=None),
              user: User = Depends(get_current_user),
              db: Session = Depends(get_db),
              limit: int = Query(default=200, ge=1, le=1000),
              offset: int = Query(default=0, ge=0)):
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        valid, _count = verify_audit_chain(db, workspace_id)
        q = db.query(AuditEvent).filter(AuditEvent.workspace_id == workspace_id)
    else:
        ws_ids = [m.workspace_id for m in _member_workspaces(db, user.id)]
        q = db.query(AuditEvent).filter(AuditEvent.workspace_id.in_(ws_ids))
        valid = all(verify_audit_chain(db, w)[0] for w in ws_ids) if ws_ids else True
    rows, _t = _paginate(q.order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()), limit, offset)
    events = []
    for r in rows:
        try:
            detail = json.loads(r.detail or "{}")
        except Exception:
            detail = {"raw": r.detail}
        events.append({
            "id": r.id, "workspace_id": r.workspace_id, "user_id": r.user_id,
            "action": r.action, "detail": detail, "prev_hash": r.prev_hash,
            "hash": r.hash, "created_at": _iso(r.created_at),
        })
    return {"events": events, "chain_valid": valid, "count": len(events)}
