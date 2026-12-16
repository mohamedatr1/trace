"""Control-plane endpoints: dashboard administration (settings, worker,
Tor, migrations, evals, benchmarks, preflight/deployment), MFA TOTP,
OIDC SSO, and persisted report authoring. Mounted alongside routes.router.
"""
import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import time
from datetime import datetime

import httpx
import pyotp
import segno
from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from . import adminops, bench, collectors, evals, rls
from .config import get_settings
from .db import get_db
from .models import (
    AppSetting,
    AuthTokenRequest,
    BenchmarkRun,
    EvalRun,
    Job,
    ModelUsage,
    Report,
    ReportVersion,
    User,
    Workspace,
    WorkspaceMember,
    record_audit,
)
from .security import (
    create_session,
    generate_token,
    get_current_user,
    hash_password,
    require_member,
    verify_password,
)
from .worker import scheduler

router = APIRouter(prefix="/api/v1")


def _iso(dt):
    return dt.isoformat() if dt else None


def _user_out(u: User):
    return {"id": u.id, "email": u.email, "display_name": u.display_name,
            "role": u.role, "mfa_enabled": bool(u.mfa_enabled),
            "email_verified": bool(getattr(u, "email_verified", False))}


def _admin(db, user):
    adminops.require_platform_admin(db, user)


# ------------------------------- settings -------------------------------

@router.get("/admin/settings")
def get_admin_settings(user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    _admin(db, user)
    return adminops.settings_view()


@router.put("/admin/settings")
def put_admin_settings(payload: dict = Body(...), user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    values = payload.get("values") if isinstance(payload, dict) else None
    if not isinstance(values, dict):
        raise HTTPException(status_code=422, detail="Expected {values: {...}}")
    applied = adminops.save_runtime_settings(db, values)
    record_audit(db, None, user.id, "admin.settings.update",
                 {"keys": sorted(applied.keys())})
    db.commit()
    return {"applied": applied, "settings": adminops.settings_view()}


# ------------------------------- worker / scheduler -------------------------------

@router.get("/admin/worker/status")
def worker_status(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    return scheduler.status()


@router.post("/admin/worker/start")
def worker_start(payload: dict = Body(...), user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    interval = int(payload.get("interval_minutes") or get_settings().worker_interval_minutes or 60)
    out = scheduler.start(interval)
    record_audit(db, None, user.id, "admin.worker.start", out)
    db.commit()
    return {**out, "status": scheduler.status()}


@router.post("/admin/worker/stop")
def worker_stop(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    out = scheduler.stop()
    record_audit(db, None, user.id, "admin.worker.stop", out)
    db.commit()
    return out


@router.post("/admin/worker/run-now")
def worker_run_now(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    out = scheduler.run_all_now()
    record_audit(db, None, user.id, "admin.worker.run_now",
                 {"workspaces": out["workspaces"], "alerts_created": out["alerts_created"]})
    db.commit()
    return out


# ------------------------------- Tor control -------------------------------

@router.get("/admin/tor/status")
def tor_status_ep(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    return adminops.tor_status()


@router.post("/admin/tor/start")
def tor_start_ep(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    out = adminops.start_tor()
    record_audit(db, None, user.id, "admin.tor.start", {"pid": out.get("pid")})
    db.commit()
    return out


@router.post("/admin/tor/stop")
def tor_stop_ep(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    out = adminops.stop_tor()
    record_audit(db, None, user.id, "admin.tor.stop", {"stopped": out.get("stopped")})
    db.commit()
    return out


# ------------------------------- migrations -------------------------------

@router.get("/admin/migrate/status")
def migrate_status_ep(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    return adminops.migrate_status()


@router.post("/admin/migrate/run")
def migrate_run_ep(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    out = adminops.migrate_run()
    record_audit(db, None, user.id, "admin.migrate.run", {"head": out.get("head")})
    db.commit()
    return out


# ------------------------------- preflight / deployment -------------------------------

@router.get("/admin/preflight")
def preflight_ep(backend_port: int = Query(default=8000), web_port: int = Query(default=3000),
                 user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    return adminops.preflight(backend_port=backend_port, web_port=web_port)


@router.get("/admin/deployment/configs")
def deployment_configs_ep(backend_port: int = Query(default=8000),
                          web_port: int = Query(default=3000),
                          host: str = Query(default="127.0.0.1"),
                          user: User = Depends(get_current_user),
                          db: Session = Depends(get_db)):
    _admin(db, user)
    return adminops.deployment_configs(backend_port=backend_port, web_port=web_port, host=host)


# ------------------------------- AI eval harness -------------------------------

@router.post("/admin/eval/run")
def eval_run_ep(payload: dict = Body(...), user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    _admin(db, user)
    ws_id = payload.get("workspace_id")
    if not ws_id:
        raise HTTPException(status_code=422, detail="workspace_id required")
    require_member(db, user.id, ws_id, "analyst")
    out = evals.run_eval(db, ws_id, user.id)
    record_audit(db, ws_id, user.id, "admin.eval.run", {"summary": out["summary"]})
    db.commit()
    return out


@router.get("/admin/eval/runs")
def eval_runs_ep(workspace_id: str | None = Query(default=None),
                 user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    q = db.query(EvalRun)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(EvalRun.workspace_id == workspace_id)
    rows = q.order_by(EvalRun.created_at.desc()).limit(20).all()
    return [{"id": r.id, "workspace_id": r.workspace_id, "summary": r.summary,
             "cases": r.cases, "created_at": _iso(r.created_at)} for r in rows]


# ------------------------------- benchmarks -------------------------------

@router.post("/admin/benchmark/run")
def benchmark_run_ep(payload: dict = Body(...), user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    _admin(db, user)
    ws_id = payload.get("workspace_id")
    if not ws_id:
        raise HTTPException(status_code=422, detail="workspace_id required")
    require_member(db, user.id, ws_id, "viewer")
    out = bench.run_benchmarks(db, ws_id, user.id)
    record_audit(db, ws_id, user.id, "admin.benchmark.run", {"summary": out["summary"]})
    db.commit()
    return out


@router.get("/admin/benchmark/runs")
def benchmark_runs_ep(workspace_id: str | None = Query(default=None),
                      user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    q = db.query(BenchmarkRun)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(BenchmarkRun.workspace_id == workspace_id)
    rows = q.order_by(BenchmarkRun.created_at.desc()).limit(20).all()
    return [{"id": r.id, "workspace_id": r.workspace_id, "summary": r.summary,
             "metrics": r.metrics, "created_at": _iso(r.created_at)} for r in rows]


# ------------------------------- MFA (TOTP) -------------------------------

def _mfa_signing_key(db) -> str:
    row = db.query(AppSetting).filter(AppSetting.key == "MFA_SIGNING_KEY").first()
    if row and row.value:
        return adminops.decrypt_value(row.value)
    key = secrets.token_hex(32)
    db.add(AppSetting(key="MFA_SIGNING_KEY", value=adminops.encrypt_value(key)))
    db.flush()
    return key


def make_mfa_token(db, user_id: str) -> str:
    payload = f"{user_id}.{int(time.time()) + 600}"
    sig = hmac.new(_mfa_signing_key(db).encode(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}.{sig}".encode()).decode()


def verify_mfa_token(db, token: str):
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        payload, sig = raw.rsplit(".", 1)
        user_id, exp = payload.rsplit(".", 1)
        if int(exp) < int(time.time()):
            return None
        expected = hmac.new(_mfa_signing_key(db).encode(),
                            payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        return user_id
    except Exception:
        return None


def _new_recovery_codes(user) -> list[str]:
    codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(8)]
    user.mfa_recovery_hashes = [
        hashlib.sha256(c.encode()).hexdigest() for c in codes]
    return codes


@router.post("/auth/mfa/enroll")
def mfa_enroll(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    secret = pyotp.random_base32()
    user.mfa_secret = secret
    user.mfa_enabled = False
    recovery_codes = _new_recovery_codes(user)
    db.commit()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=user.email, issuer_name="TRACE")
    qr_svg = segno.make(uri).svg_data_uri(scale=4, border=1)
    return {"secret": secret, "otpauth_uri": uri, "qr_svg": qr_svg,
            "issuer": "TRACE", "account": user.email,
            "recovery_codes": recovery_codes}


@router.post("/auth/mfa/verify")
def mfa_verify(payload: dict = Body(...), user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    code = str(payload.get("code") or "").strip()
    if not user.mfa_secret or not pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1):
        raise HTTPException(status_code=401, detail="Invalid MFA code")
    user.mfa_enabled = True
    record_audit(db, None, user.id, "auth.mfa.enable", {})
    db.commit()
    return {"mfa_enabled": True}


@router.post("/auth/mfa/disable")
def mfa_disable(payload: dict = Body(...), user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    code = str(payload.get("code") or "").strip()
    if not verify_password(str(payload.get("password") or ""), user.password_hash):
        raise HTTPException(status_code=401, detail="Password incorrect")
    if not user.mfa_secret or not pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1):
        raise HTTPException(status_code=401, detail="Invalid MFA code")
    user.mfa_secret = None
    user.mfa_enabled = False
    record_audit(db, None, user.id, "auth.mfa.disable", {})
    db.commit()
    return {"mfa_enabled": False}


@router.post("/auth/mfa/login")
def mfa_login(request: Request, payload: dict = Body(...), db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    from .security import set_token_cookie

    user_id = verify_mfa_token(db, str(payload.get("mfa_token") or ""))
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired MFA token")
    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.mfa_enabled or not user.mfa_secret:
        raise HTTPException(status_code=401, detail="MFA not enabled for this account")
    code = str(payload.get("code") or "").strip()
    ok = pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1)
    if not ok:
        # Single-use recovery codes (hashed at rest, consumed on use).
        digest = hashlib.sha256(code.encode()).hexdigest()
        hashes = list(user.mfa_recovery_hashes or [])
        if digest in hashes:
            hashes.remove(digest)
            user.mfa_recovery_hashes = hashes
            ok = True
    if not ok:
        raise HTTPException(status_code=401, detail="Invalid MFA code")
    token = create_session(db, user.id)
    record_audit(db, None, user.id, "auth.login.mfa", {})
    db.commit()
    resp = JSONResponse(content={"access_token": token, "user": _user_out(user)})
    return set_token_cookie(resp, token, request)


@router.post("/auth/mfa/recovery/regenerate")
def mfa_regenerate_recovery(payload: dict = Body(...),
                            user: User = Depends(get_current_user),
                            db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    if not user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is not enabled")
    if not verify_password(str(payload.get("password") or ""), user.password_hash):
        raise HTTPException(status_code=401, detail="Password incorrect")
    codes = _new_recovery_codes(user)
    record_audit(db, None, user.id, "auth.mfa.recovery_regenerate", {})
    db.commit()
    return {"recovery_codes": codes}


# ------------------------------- OIDC SSO -------------------------------

@router.get("/auth/oidc/status")
def oidc_status():
    """Public: is SSO configured? (drives the Sign-in-with-SSO button)"""
    return {"configured": _oidc_cfg() is not None}


def _fetch_json(url, **kw):
    with httpx.Client(timeout=20, **kw) as client:
        resp = client.get(url) if "data" not in kw and "json" not in kw else client.request(
            kw.pop("method", "GET"), url, **kw)
        resp.raise_for_status()
        return resp.json()


def _oidc_cfg():
    s = get_settings()
    if not (s.oidc_issuer and s.oidc_client_id):
        return None
    return {"issuer": s.oidc_issuer.rstrip("/"), "client_id": s.oidc_client_id,
            "client_secret": s.oidc_client_secret}


def _oidc_discovery(issuer: str):
    return _fetch_json(f"{issuer}/.well-known/openid-configuration")


@router.get("/auth/oidc/login")
def oidc_login(request: Request, db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    redirect_uri = str(request.base_url).rstrip("/") + "/api/v1/auth/oidc/callback"
    cfg = _oidc_cfg()
    if not cfg:
        raise HTTPException(status_code=503, detail="SSO is not configured (OIDC_ISSUER / OIDC_CLIENT_ID / OIDC_CLIENT_SECRET)")
    try:
        disc = _oidc_discovery(cfg["issuer"])
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"OIDC discovery failed: {exc}") from exc
    state = secrets.token_urlsafe(24)
    row = db.query(AppSetting).filter(AppSetting.key == "OIDC_STATE").first()
    value = json.dumps({"state": state, "exp": int(time.time()) + 600})
    if row:
        row.value = value
    else:
        db.add(AppSetting(key="OIDC_STATE", value=value))
    db.commit()
    params = {
        "response_type": "code",
        "client_id": cfg["client_id"],
        "redirect_uri": redirect_uri,
        "scope": "openid email profile",
        "state": state,
    }
    from urllib.parse import urlencode

    return RedirectResponse(url=f"{disc['authorization_endpoint']}?{urlencode(params)}",
                            status_code=307)


@router.get("/auth/oidc/callback")
def oidc_callback(request: Request, code: str = Query(...), state: str = Query(...),
                  db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    redirect_uri = str(request.base_url).rstrip("/") + "/api/v1/auth/oidc/callback"
    cfg = _oidc_cfg()
    if not cfg:
        raise HTTPException(status_code=503, detail="SSO is not configured")
    row = db.query(AppSetting).filter(AppSetting.key == "OIDC_STATE").first()
    try:
        saved = json.loads(row.value) if row else {}
    except Exception:
        saved = {}
    if not saved or saved.get("state") != state or int(saved.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=400, detail="Invalid or expired SSO state")
    db.delete(row)
    disc = _oidc_discovery(cfg["issuer"])
    token_resp = _fetch_json(
        disc["token_endpoint"], method="POST",
        data={"grant_type": "authorization_code", "code": code,
              "redirect_uri": redirect_uri},
        auth=(cfg["client_id"], cfg["client_secret"]))
    access_token = token_resp.get("access_token")
    if not access_token:
        raise HTTPException(status_code=502, detail="SSO token exchange returned no access token")
    userinfo = _fetch_json(disc["userinfo_endpoint"],
                           headers={"Authorization": f"Bearer {access_token}"})
    email = (userinfo.get("email") or "").strip().lower()
    if "@" not in email:
        sub = str(userinfo.get("sub") or "user")
        email = f"{sub}@oidc.local"
    user = db.query(User).filter(User.email == email).first()
    if not user:
        is_first = db.query(User).count() == 0
        user = User(email=email,
                    password_hash=hash_password(secrets.token_urlsafe(32)),
                    display_name=userinfo.get("name") or userinfo.get("preferred_username"),
                    role="owner" if is_first else "analyst")
        db.add(user)
        db.flush()
        ws = Workspace(name="Default Workspace", created_by=user.id)
        db.add(ws)
        db.flush()
        db.add(WorkspaceMember(workspace_id=ws.id, user_id=user.id, role="owner"))
        db.flush()
    token = create_session(db, user.id)
    record_audit(db, None, user.id, "auth.login.oidc", {"email": email})
    db.commit()
    from .security import set_token_cookie

    resp = RedirectResponse(url=f"{get_settings().frontend_origin}/",
                            status_code=307)
    return set_token_cookie(resp, token, request)


# ------------------------------- persisted reports -------------------------------

def _report_out(r: Report):
    return {"id": r.id, "workspace_id": r.workspace_id,
            "investigation_id": r.investigation_id, "title": r.title,
            "body": r.body, "status": r.status, "version": r.version,
            "created_by": r.created_by, "created_at": _iso(r.created_at),
            "updated_at": _iso(r.updated_at)}


def _get_report_member(db, user, report_id):
    r = db.query(Report).filter(Report.id == report_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    require_member(db, user.id, r.workspace_id, "viewer")
    return r


@router.post("/reports", status_code=201)
def create_report(payload: dict = Body(...), user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    ws_id = payload.get("workspace_id")
    title = str(payload.get("title") or "").strip()
    if not ws_id or not title:
        raise HTTPException(status_code=422, detail="workspace_id and title required")
    require_member(db, user.id, ws_id, "analyst")
    inv_id = payload.get("investigation_id") or None
    if inv_id:
        from .routes import _check_investigation

        _check_investigation(db, ws_id, inv_id)
    r = Report(workspace_id=ws_id, investigation_id=inv_id,
               title=title[:500], body=str(payload.get("body") or ""),
               status=str(payload.get("status") or "draft"), version=1,
               created_by=user.id)
    db.add(r)
    db.flush()
    db.add(ReportVersion(report_id=r.id, version=1, title=r.title, body=r.body,
                         status=r.status, created_by=user.id))
    record_audit(db, ws_id, user.id, "report.create", {"report_id": r.id, "title": r.title})
    db.commit()
    return _report_out(r)


@router.get("/reports")
def list_reports(workspace_id: str | None = Query(default=None),
                 user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    q = db.query(Report)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(Report.workspace_id == workspace_id)
    else:
        from .routes import _member_workspaces

        ws_ids = [m.workspace_id for m in _member_workspaces(db, user.id)]
        q = q.filter(Report.workspace_id.in_(ws_ids))
    return [_report_out(r) for r in q.order_by(Report.updated_at.desc()).all()]


@router.get("/reports/{report_id}")
def get_report(report_id: str, user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    return _report_out(_get_report_member(db, user, report_id))


@router.patch("/reports/{report_id}")
def patch_report(report_id: str, payload: dict = Body(...),
                 user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    r = _get_report_member(db, user, report_id)
    require_member(db, user.id, r.workspace_id, "analyst")
    if "title" in payload and str(payload["title"]).strip():
        r.title = str(payload["title"])[:500]
    if "body" in payload:
        r.body = str(payload["body"] or "")
    if "status" in payload and str(payload["status"]).strip():
        r.status = str(payload["status"])[:32]
    r.version += 1
    db.flush()
    db.add(ReportVersion(report_id=r.id, version=r.version, title=r.title,
                         body=r.body, status=r.status, created_by=user.id))
    record_audit(db, r.workspace_id, user.id, "report.update",
                 {"report_id": r.id, "version": r.version})
    db.commit()
    return _report_out(r)


@router.get("/reports/{report_id}/versions")
def report_versions(report_id: str, user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    r = _get_report_member(db, user, report_id)
    rows = (db.query(ReportVersion).filter(ReportVersion.report_id == r.id)
            .order_by(ReportVersion.version.asc()).all())
    return [{"version": v.version, "title": v.title, "status": v.status,
             "created_by": v.created_by, "created_at": _iso(v.created_at)} for v in rows]


@router.get("/reports/{report_id}/export")
def export_persisted_report(report_id: str, format: str = Query(default="json"),
                            user: User = Depends(get_current_user),
                            db: Session = Depends(get_db)):
    r = _get_report_member(db, user, report_id)
    fmt = (format or "json").lower()
    if fmt not in ("json", "pdf"):
        raise HTTPException(status_code=400, detail="format must be json or pdf")
    versions = (db.query(ReportVersion).filter(ReportVersion.report_id == r.id)
                .order_by(ReportVersion.version.asc()).all())
    bundle = {
        "report": _report_out(r),
        "versions": [{"version": v.version, "title": v.title, "body": v.body,
                      "status": v.status, "created_at": _iso(v.created_at)} for v in versions],
        "generated_at": datetime.utcnow().isoformat() + "Z",
    }
    record_audit(db, r.workspace_id, user.id, "report.export.persisted",
                 {"report_id": r.id, "format": fmt, "version": r.version})
    db.commit()
    if fmt == "json":
        return Response(content=json.dumps(bundle, indent=2, default=str),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="trace-persisted-report-{r.id}.json"'})
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    buf = io.BytesIO()
    styles = getSampleStyleSheet()

    def _p(text, style):
        safe = (str(text or "").replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\n", "<br/>"))
        return Paragraph(safe, style)

    story = [
        _p(f"TRACE Report — {r.title}", styles["Title"]),
        _p(f"Version {r.version} · Status {r.status} · Updated {_iso(r.updated_at)}",
           styles["BodyText"]),
        Spacer(1, 4 * mm),
    ]
    for para in (r.body or "").split("\n\n"):
        if para.strip():
            story.append(_p(para.strip(), styles["BodyText"]))
            story.append(Spacer(1, 2 * mm))
    story.append(_p(f"Version history: {len(versions)} version(s). "
                    f"Generated {datetime.utcnow().isoformat()}Z", styles["BodyText"]))
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                      topMargin=15 * mm, bottomMargin=15 * mm,
                      title=f"TRACE Report — {r.title}").build(story)
    return Response(content=buf.getvalue(), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="trace-persisted-report-{r.id}.pdf"'})


# ------------------------------- evidence upload / deletion / retention -------------------------------

_UPLOAD_MAX_BYTES = 10 * 1024 * 1024
_UPLOAD_EXTS = {".txt", ".md", ".csv", ".json", ".html", ".pdf", ".png", ".jpg", ".jpeg"}


def _sniff_upload(name: str, data: bytes):
    """Return (kind, text_excerpt) or raise 422. Signature-based, never executes."""
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in _UPLOAD_EXTS:
        raise HTTPException(status_code=422, detail=f"File type {ext or '(none)'} is not allowed")
    if data[:4] == b"%PDF":
        if ext != ".pdf":
            raise HTTPException(status_code=422, detail="File signature (PDF) does not match extension")
        # Parse in a subprocess with a hard timeout: untrusted PDFs never run
        # their parser in the API process.
        import subprocess as _sp
        import sys as _sys
        import tempfile as _tf

        code = (
            "import sys\n"
            "from pypdf import PdfReader\n"
            "r = PdfReader(sys.argv[1])\n"
            "sys.stdout.write('\\n'.join((p.extract_text() or '') for p in r.pages[:20]))\n"
        )
        try:
            with _tf.TemporaryDirectory(prefix="trace-pdf-") as td:
                fpath = os.path.join(td, "doc.pdf")
                with open(fpath, "wb") as fh:
                    fh.write(data)
                proc = _sp.run([_sys.executable, "-c", code, fpath],
                               capture_output=True, text=True, timeout=15)
            if proc.returncode != 0:
                raise HTTPException(status_code=422,
                                    detail=f"Could not parse PDF: {proc.stderr[:200]}")
            text = proc.stdout
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Could not parse PDF: {exc}") from exc
        return "pdf", text[:20000]
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        if ext != ".png":
            raise HTTPException(status_code=422, detail="File signature (PNG) does not match extension")
        return "png", ""
    if data[:3] == b"\xff\xd8\xff":
        if ext not in (".jpg", ".jpeg"):
            raise HTTPException(status_code=422, detail="File signature (JPEG) does not match extension")
        return "jpeg", ""
    # HTML/text-like signatures only beyond this point.
    if data[:2] == b"MZ" or b"\x7fELF" in data[:4]:
        raise HTTPException(status_code=422, detail="Executable files are not accepted")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=422, detail="Binary content is not accepted for this extension")
    return "text", text[:20000]


@router.post("/evidence/upload", status_code=201)
async def upload_evidence(workspace_id: str = Form(...),
                          investigation_id: str | None = Form(default=None),
                          file: UploadFile = File(...),
                          user: User = Depends(get_current_user),
                          db: Session = Depends(get_db)):
    require_member(db, user.id, workspace_id, "analyst")
    if investigation_id:
        from .routes import _check_investigation

        _check_investigation(db, workspace_id, investigation_id)
    data = await file.read(_UPLOAD_MAX_BYTES + 1)
    if len(data) > _UPLOAD_MAX_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 10MB limit")
    if not data:
        raise HTTPException(status_code=422, detail="Empty file")
    filename = (file.filename or "upload").replace("\\", "/").split("/")[-1][:200]
    kind, text = _sniff_upload(filename, data)
    content_hash = hashlib.sha256(data).hexdigest()
    from .models import Entity, Evidence, Relationship

    ev = Evidence(
        workspace_id=workspace_id,
        investigation_id=investigation_id or None,
        collection_run_id=None,
        source_id="upload",
        title=filename,
        content_hash=content_hash,
        raw_excerpt=text[:4000],
        meta={"filename": filename, "content_kind": kind, "bytes": len(data),
              "declared_content_type": file.content_type},
    )
    db.add(ev)
    db.flush()
    doc = Entity(workspace_id=workspace_id, type="document",
                 normalized_value=f"upload:{content_hash[:16]}",
                 display_value=filename, confidence=0.9, verification="unverified",
                 meta={"source": "upload", "content_hash": content_hash})
    db.add(doc)
    db.flush()
    # Media metadata over the uploaded bytes (stdlib EXIF first, optional
    # ExifTool as breadth fallback). GPS becomes a location entity.
    _media_meta: dict = {}
    try:
        if data[:2] == b"\xff\xd8":
            _media_meta = collectors._parse_jpeg_exif(data)
        elif data[:8] == b"\x89PNG\r\n\x1a\n":
            _media_meta = collectors._parse_png_metadata(data)
        if not _media_meta:
            _media_meta = collectors._exiftool_metadata(data, filename)
    except Exception:
        _media_meta = {}
    _entity_ids = [doc.id]
    if _media_meta:
        doc.meta = {**(doc.meta or {}), "media": _media_meta}
        _lat = _media_meta.get("gps_latitude")
        _lon = _media_meta.get("gps_longitude")
        if isinstance(_lat, (int, float)) and isinstance(_lon, (int, float)):
            _loc = Entity(workspace_id=workspace_id, type="location",
                          normalized_value=f"{_lat},{_lon}",
                          display_value=f"{_lat},{_lon}", confidence=0.8,
                          verification="unverified",
                          meta={"source": "upload_exif",
                                "latitude": _lat, "longitude": _lon})
            db.add(_loc)
            db.flush()
            db.add(Relationship(
                workspace_id=workspace_id,
                investigation_id=investigation_id or None,
                source_entity_id=doc.id, target_entity_id=_loc.id,
                type="located_at", confidence=0.8, evidence_ids=[ev.id]))
            db.flush()
            _entity_ids.append(_loc.id)
    ev.meta = {**(ev.meta or {}), "entity_ids": _entity_ids,
               **({"media": _media_meta} if _media_meta else {})}
    db.flush()
    collectors.index_evidence(db, ev)
    record_audit(db, workspace_id, user.id, "evidence.upload",
                 {"evidence_id": ev.id, "filename": filename, "bytes": len(data)})
    db.commit()
    return {"id": ev.id, "title": ev.title, "source_id": "upload",
            "content_hash": ev.content_hash, "content_kind": kind, "bytes": len(data),
            "media": _media_meta or None,
            "collected_at": _iso(ev.collected_at), "entity_id": doc.id}


@router.delete("/evidence/{evidence_id}")
def delete_evidence(evidence_id: str, user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    from .models import Evidence

    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found")
    require_member(db, user.id, ev.workspace_id, "analyst")
    ws_id = ev.workspace_id
    title = ev.title
    from .models import SearchTerm

    db.query(SearchTerm).filter(SearchTerm.evidence_id == ev.id).delete(
        synchronize_session=False)
    db.delete(ev)
    record_audit(db, ws_id, user.id, "evidence.delete",
                 {"evidence_id": evidence_id, "title": title})
    db.commit()
    return {"deleted": True, "id": evidence_id}


@router.post("/admin/retention/run")
def retention_run(payload: dict = Body(...), user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    _admin(db, user)
    ws_id = payload.get("workspace_id")
    days = int(payload.get("days") or 0)
    if not ws_id or days <= 0:
        raise HTTPException(status_code=422, detail="workspace_id and days>0 required")
    require_member(db, user.id, ws_id, "admin")
    from datetime import timedelta

    from .models import Evidence

    cutoff = datetime.utcnow() - timedelta(days=days)
    from .models import SearchTerm

    _old_ids = db.query(Evidence.id).filter(
        Evidence.workspace_id == ws_id, Evidence.collected_at < cutoff)
    db.query(SearchTerm).filter(SearchTerm.evidence_id.in_(_old_ids)).delete(
        synchronize_session=False)
    deleted = (db.query(Evidence)
               .filter(Evidence.workspace_id == ws_id, Evidence.collected_at < cutoff)
               .delete(synchronize_session=False))
    record_audit(db, ws_id, user.id, "admin.retention.run",
                 {"days": days, "deleted_evidence": deleted})
    db.commit()
    return {"workspace_id": ws_id, "days": days, "deleted_evidence": int(deleted),
            "cutoff": cutoff.isoformat() + "Z"}


@router.get("/admin/workspace-export")
def workspace_export(workspace_id: str = Query(...),
                     user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    _admin(db, user)
    require_member(db, user.id, workspace_id, "viewer")
    from .models import (
        AgentRun,
        Alert,
        AuditEvent,
        BenchmarkRun,
        CollectionRun,
        Entity,
        EvalRun,
        Evidence,
        Investigation,
        Job,
        Observation,
        Relationship,
        Report,
        ReportVersion,
        SearchTerm,
        Watch,
        Workspace,
        WorkspaceMember,
    )

    def ent_out(e):
        return {"id": e.id, "type": e.type, "normalized_value": e.normalized_value,
                "display_value": e.display_value, "confidence": e.confidence,
                "verification": e.verification, "meta": e.meta or {},
                "first_seen": _iso(e.first_seen), "last_seen": _iso(e.last_seen)}

    def ev_out(e):
        return {"id": e.id, "source_id": e.source_id, "title": e.title,
                "content_hash": e.content_hash, "raw_excerpt": e.raw_excerpt,
                "investigation_id": e.investigation_id,
                "collection_run_id": e.collection_run_id,
                "meta": e.meta or {}, "collected_at": _iso(e.collected_at)}

    def rel_out(r):
        return {"id": r.id, "source_entity_id": r.source_entity_id,
                "target_entity_id": r.target_entity_id, "type": r.type,
                "investigation_id": r.investigation_id,
                "confidence": r.confidence, "evidence_ids": r.evidence_ids or []}

    def inv_out(i):
        return {"id": i.id, "workspace_id": i.workspace_id, "title": i.title, "scope": i.scope,
                "targets": i.targets or [], "status": i.status,
                "owner_id": i.owner_id, "created_at": _iso(i.created_at),
                "updated_at": _iso(i.updated_at)}

    def run_out(r):
        return {"id": r.id, "workspace_id": r.workspace_id, "investigation_id": r.investigation_id,
                "job_id": r.job_id,
                "user_id": r.user_id, "target_raw": r.target_raw,
                "target_type": r.target_type, "status": r.status,
                "sources": r.sources or [], "created_at": _iso(r.created_at)}

    def watch_out(w):
        return {"id": w.id, "workspace_id": w.workspace_id, "user_id": w.user_id, "target": w.target,
                "normalized_target": w.normalized_target,
                "target_type": w.target_type, "created_at": _iso(w.created_at)}

    def obs_out(o):
        return {"id": o.id, "workspace_id": o.workspace_id, "watch_id": o.watch_id, "target": o.target,
                "source_id": o.source_id, "value_hash": o.value_hash,
                "meta": o.meta or {}, "evidence_id": o.evidence_id,
                "collected_at": _iso(o.collected_at)}

    def alert_out(a):
        return {"id": a.id, "workspace_id": a.workspace_id, "watch_id": a.watch_id, "target": a.target,
                "change_type": a.change_type, "old_value": a.old_value,
                "new_value": a.new_value, "dedupe_hash": a.dedupe_hash,
                "evidence_id": a.evidence_id, "created_at": _iso(a.created_at)}

    def version_out(v):
        return {"id": v.id, "report_id": v.report_id, "version": v.version,
                "title": v.title, "body": v.body, "status": v.status,
                "created_by": v.created_by, "created_at": _iso(v.created_at)}

    def report_out(r, versions):
        v_out = [version_out(v) for v in versions]
        return {"id": r.id, "workspace_id": r.workspace_id,
                "investigation_id": r.investigation_id,
                "title": r.title, "body": r.body, "status": r.status,
                "version": r.version, "created_by": r.created_by,
                "created_at": _iso(r.created_at),
                "updated_at": _iso(r.updated_at),
                "versions": v_out, "report_versions": v_out}

    def job_out(j):
        return {"id": j.id, "workspace_id": j.workspace_id, "kind": j.kind,
                "payload": j.payload or {},
                "status": j.status, "result": j.result, "error": j.error,
                "created_by": j.created_by, "created_at": _iso(j.created_at),
                "started_at": _iso(j.started_at), "finished_at": _iso(j.finished_at)}

    def agent_run_out(a):
        return {"id": a.id, "workspace_id": a.workspace_id, "user_id": a.user_id,
                "agent_name": a.agent_name,
                "target": a.target, "status": a.status, "output": a.output or {},
                "created_at": _iso(a.created_at)}

    def eval_run_out(e):
        return {"id": e.id, "workspace_id": e.workspace_id,
                "triggered_by": e.triggered_by,
                "summary": e.summary or {}, "cases": e.cases or [],
                "created_at": _iso(e.created_at)}

    def bench_run_out(b):
        return {"id": b.id, "workspace_id": b.workspace_id,
                "triggered_by": b.triggered_by,
                "summary": b.summary or {}, "metrics": b.metrics or {},
                "created_at": _iso(b.created_at)}

    def usage_out(u):
        return {"id": u.id, "workspace_id": u.workspace_id, "user_id": u.user_id,
                "provider": u.provider,
                "model": u.model, "mode": u.mode,
                "prompt_tokens": u.prompt_tokens,
                "completion_tokens": u.completion_tokens,
                "est_cost_usd": u.est_cost_usd, "created_at": _iso(u.created_at)}

    def audit_out(a):
        try:
            detail = json.loads(a.detail or "{}")
        except Exception:
            detail = {"raw": a.detail}
        return {"id": a.id, "workspace_id": a.workspace_id, "user_id": a.user_id,
                "action": a.action, "detail": detail, "prev_hash": a.prev_hash,
                "hash": a.hash, "created_at": _iso(a.created_at)}

    def search_term_out(s):
        return {"id": s.id, "workspace_id": s.workspace_id, "term": s.term,
                "evidence_id": s.evidence_id,
                "tf": s.tf}

    reports = (db.query(Report).filter(Report.workspace_id == workspace_id)
               .order_by(Report.created_at.asc()).all())
    report_ids = [r.id for r in reports]
    versions_by_report: dict = {}
    report_versions = []
    if report_ids:
        rv_rows = (db.query(ReportVersion)
                   .filter(ReportVersion.report_id.in_(report_ids))
                   .order_by(ReportVersion.version.asc()).all())
        for v in rv_rows:
            report_versions.append(version_out(v))
            versions_by_report.setdefault(v.report_id, []).append(v)

    ws_row = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    member_rows = (db.query(WorkspaceMember)
                   .filter(WorkspaceMember.workspace_id == workspace_id)
                   .order_by(WorkspaceMember.created_at.asc()).all())
    bundle = {
        "workspace_id": workspace_id,
        "workspace": ({"id": ws_row.id, "name": ws_row.name,
                       "created_by": ws_row.created_by,
                       "created_at": _iso(ws_row.created_at)} if ws_row else None),
        "workspace_members": [
            {"id": m.id, "workspace_id": m.workspace_id, "user_id": m.user_id,
             "role": m.role, "created_at": _iso(m.created_at)} for m in member_rows
        ],
        "entities": [ent_out(e) for e in db.query(Entity).filter(Entity.workspace_id == workspace_id).all()],
        "evidence": [ev_out(e) for e in db.query(Evidence).filter(Evidence.workspace_id == workspace_id).order_by(Evidence.collected_at.asc()).all()],
        "relationships": [rel_out(r) for r in db.query(Relationship).filter(Relationship.workspace_id == workspace_id).all()],
        "investigations": [inv_out(i) for i in db.query(Investigation).filter(Investigation.workspace_id == workspace_id).order_by(Investigation.created_at.asc()).all()],
        "collection_runs": [run_out(r) for r in db.query(CollectionRun).filter(CollectionRun.workspace_id == workspace_id).order_by(CollectionRun.created_at.asc()).all()],
        "watches": [watch_out(w) for w in db.query(Watch).filter(Watch.workspace_id == workspace_id).order_by(Watch.created_at.asc()).all()],
        "observations": [obs_out(o) for o in db.query(Observation).filter(Observation.workspace_id == workspace_id).order_by(Observation.collected_at.asc()).all()],
        "alerts": [alert_out(a) for a in db.query(Alert).filter(Alert.workspace_id == workspace_id).order_by(Alert.created_at.asc()).all()],
        "reports": [report_out(r, versions_by_report.get(r.id, [])) for r in reports],
        "report_versions": report_versions,
        "jobs": [job_out(j) for j in db.query(Job).filter(Job.workspace_id == workspace_id).order_by(Job.created_at.asc()).all()],
        "agent_runs": [agent_run_out(a) for a in db.query(AgentRun).filter(AgentRun.workspace_id == workspace_id).order_by(AgentRun.created_at.asc()).all()],
        "eval_runs": [eval_run_out(e) for e in db.query(EvalRun).filter(EvalRun.workspace_id == workspace_id).order_by(EvalRun.created_at.asc()).all()],
        "benchmark_runs": [bench_run_out(b) for b in db.query(BenchmarkRun).filter(BenchmarkRun.workspace_id == workspace_id).order_by(BenchmarkRun.created_at.asc()).all()],
        "model_usage": [usage_out(u) for u in db.query(ModelUsage).filter(ModelUsage.workspace_id == workspace_id).order_by(ModelUsage.created_at.asc()).all()],
        "audit_events": [audit_out(a) for a in db.query(AuditEvent).filter(AuditEvent.workspace_id == workspace_id).order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc()).all()],
        "search_terms": [search_term_out(s) for s in db.query(SearchTerm).filter(SearchTerm.workspace_id == workspace_id).all()],
        "generated_at": datetime.utcnow().isoformat() + "Z",
    }
    record_audit(db, workspace_id, user.id, "admin.workspace.export",
                 {"entities": len(bundle["entities"]), "evidence": len(bundle["evidence"])})
    db.commit()
    return Response(content=json.dumps(bundle, indent=2, default=str),
                    media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="trace-workspace-{workspace_id}.json"'})

@router.get("/admin/agents/runs")
def agent_runs(workspace_id: str | None = Query(default=None),
               user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    from .models import AgentRun

    q = db.query(AgentRun)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(AgentRun.workspace_id == workspace_id)
    rows = q.order_by(AgentRun.created_at.desc()).limit(30).all()
    return [{"id": r.id, "workspace_id": r.workspace_id, "agent_name": r.agent_name,
             "target": r.target, "status": r.status, "output": r.output,
             "created_at": _iso(r.created_at)} for r in rows]


# ------------------------------- durable jobs -------------------------------

def _job_out(j: Job):
    return {"id": j.id, "workspace_id": j.workspace_id, "kind": j.kind,
            "payload": j.payload, "status": j.status, "result": j.result,
            "error": j.error, "created_by": j.created_by,
            "created_at": _iso(j.created_at), "started_at": _iso(j.started_at),
            "finished_at": _iso(j.finished_at)}


@router.post("/jobs", status_code=202)
def create_job(payload: dict = Body(...), user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    ws_id = payload.get("workspace_id")
    kind = str(payload.get("kind") or "collect")
    if not ws_id or kind not in ("collect", "monitor"):
        raise HTTPException(status_code=422, detail="workspace_id and kind (collect|monitor) required")
    require_member(db, user.id, ws_id, "analyst")
    if payload.get("investigation_id"):
        from .routes import _check_investigation

        _check_investigation(db, ws_id, payload.get("investigation_id"))
    if kind == "collect" and not str(payload.get("target") or "").strip():
        raise HTTPException(status_code=422, detail="target required for collect jobs")
    _srcs = payload.get("sources")
    job = Job(workspace_id=ws_id, kind=kind,
              payload={"target": payload.get("target"),
                       "investigation_id": payload.get("investigation_id"),
                       "sources": _srcs if isinstance(_srcs, list) else None},
              status="queued", created_by=user.id)
    db.add(job)
    db.flush()
    record_audit(db, ws_id, user.id, "job.create", {"job_id": job.id, "kind": kind})
    db.commit()
    if not scheduler.status()["running"]:
        scheduler.start(int(get_settings().worker_interval_minutes or 60))
    return _job_out(job)


@router.get("/jobs")
def list_jobs(workspace_id: str | None = Query(default=None),
              status: str | None = Query(default=None),
              user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    q = db.query(Job)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(Job.workspace_id == workspace_id)
    else:
        from .routes import _member_workspaces

        ws_ids = [m.workspace_id for m in _member_workspaces(db, user.id)]
        q = q.filter(Job.workspace_id.in_(ws_ids))
    if status:
        q = q.filter(Job.status == status)
    return [_job_out(j) for j in q.order_by(Job.created_at.desc()).limit(50).all()]


@router.get("/jobs/{job_id}")
def get_job(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    j = db.query(Job).filter(Job.id == job_id).first()
    if not j:
        raise HTTPException(status_code=404, detail="Job not found")
    require_member(db, user.id, j.workspace_id, "viewer")
    return _job_out(j)


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    j = db.query(Job).filter(Job.id == job_id).first()
    if not j:
        raise HTTPException(status_code=404, detail="Job not found")
    require_member(db, user.id, j.workspace_id, "analyst")
    if j.status == "queued":
        j.status = "cancelled"
        j.finished_at = datetime.utcnow()
        db.commit()
    return _job_out(j)


@router.get("/jobs/{job_id}/stream")
async def job_stream(job_id: str, user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    """SSE progress stream for one job (polls DB; cookie or bearer auth)."""
    import asyncio

    from fastapi.responses import StreamingResponse

    j = db.query(Job).filter(Job.id == job_id).first()
    if not j:
        raise HTTPException(status_code=404, detail="Job not found")
    require_member(db, user.id, j.workspace_id, "viewer")
    ws_id = j.workspace_id

    async def gen():
        last = None
        while True:
            from .db import SessionLocal

            sdb = SessionLocal()
            try:
                rls.set_scope(sdb, [ws_id])
                cur = sdb.query(Job).filter(Job.id == job_id).first()
                if not cur:
                    yield "data: {\"status\": \"missing\"}\n\n"
                    return
                require_member(sdb, user.id, ws_id, "viewer")
                payload = json.dumps(_job_out(cur))
            finally:
                sdb.close()
            if payload != last:
                yield f"data: {payload}\n\n"
                last = payload
            cur_status = json.loads(payload)["status"]
            if cur_status in ("completed", "failed", "cancelled"):
                return
            await asyncio.sleep(0.7)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ------------------------------- async collect -------------------------------

@router.post("/collect/async", status_code=202)
def collect_async(payload: dict = Body(...), user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    return create_job({"workspace_id": payload.get("workspace_id"), "kind": "collect",
                       "target": payload.get("target"),
                       "sources": payload.get("sources"),
                       "investigation_id": payload.get("investigation_id")},
                      user=user, db=db)


# ------------------------------- backup / drill / usage -------------------------------

@router.post("/admin/backup/run")
def backup_run(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    out = adminops.run_backup()
    record_audit(db, None, user.id, "admin.backup.run", {"path": out["path"]})
    db.commit()
    return out


@router.post("/admin/deployment/drill")
def deployment_drill_ep(payload: dict = Body(default={}),
                        user: User = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    port = int((payload or {}).get("backend_port") or 8443)
    out = adminops.deployment_drill(backend_port=port)
    record_audit(db, None, user.id, "admin.deployment.drill",
                 {"passed": out["passed"], "total": out["total"]})
    db.commit()
    return out


@router.get("/admin/usage/summary")
def usage_summary(workspace_id: str | None = Query(default=None),
                  user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _admin(db, user)
    q = db.query(ModelUsage)
    if workspace_id:
        require_member(db, user.id, workspace_id, "viewer")
        q = q.filter(ModelUsage.workspace_id == workspace_id)
    rows = q.all()
    by_model: dict = {}
    for r in rows:
        key = f"{r.provider}/{r.model or r.mode}"
        b = by_model.setdefault(key, {"calls": 0, "prompt_tokens": 0,
                                      "completion_tokens": 0, "est_cost_usd": 0.0})
        b["calls"] += 1
        b["prompt_tokens"] += r.prompt_tokens or 0
        b["completion_tokens"] += r.completion_tokens or 0
        b["est_cost_usd"] = round(b["est_cost_usd"] + (r.est_cost_usd or 0.0), 6)
    return {"total_calls": len(rows), "by_model": by_model,
            "total_est_cost_usd": round(sum(b["est_cost_usd"] for b in by_model.values()), 6)}


# ------------------------------- sessions -------------------------------

@router.get("/auth/sessions")
def list_sessions(request: Request, user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    from .security import hash_token
    from .models import Session as SessionModel

    presented = request.cookies.get("trace_token") or ""
    if not presented:
        auth_h = request.headers.get("authorization") or ""
        parts = auth_h.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            presented = parts[1]
    presented_hash = hash_token(presented) if presented else ""
    rows = (db.query(SessionModel).filter(SessionModel.user_id == user.id)
            .order_by(SessionModel.created_at.desc()).all())
    return [{"id": r.id, "created_at": _iso(r.created_at),
             "current": bool(presented_hash) and r.token_hash == presented_hash}
            for r in rows]


@router.delete("/auth/sessions/{session_id}")
def revoke_session(session_id: str, user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    from .models import Session as SessionModel

    row = (db.query(SessionModel)
           .filter(SessionModel.id == session_id, SessionModel.user_id == user.id).first())
    if not row:
        raise HTTPException(status_code=404, detail="Session not found")
    db.delete(row)
    record_audit(db, None, user.id, "auth.session.revoke", {"session_id": session_id})
    db.commit()
    return {"revoked": True, "id": session_id}


@router.post("/auth/cookie-exchange")
def cookie_exchange(request: Request, payload: dict = Body(...),
                    db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    """Exchange a legacy bearer token (e.g. SSO ?token= landing or an old
    localStorage token) for an HttpOnly cookie session."""
    from .models import Session as SessionModel
    from .security import hash_token, set_token_cookie

    raw = str(payload.get("token") or "")
    if not raw:
        raise HTTPException(status_code=401, detail="Token required")
    row = (db.query(SessionModel)
           .filter(SessionModel.token_hash == hash_token(raw)).first())
    if not row:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = db.query(User).filter(User.id == row.user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token")
    resp = JSONResponse(content={"user": _user_out(user)})
    return set_token_cookie(resp, raw, request)


# ------------------------------- password reset / email verification -------------------------------

def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _issue_auth_token(db, user, kind: str, hours: int = 1) -> str:
    from datetime import timedelta

    # invalidate prior unused tokens of same kind
    for t in (db.query(AuthTokenRequest)
              .filter(AuthTokenRequest.user_id == user.id,
                      AuthTokenRequest.kind == kind,
                      AuthTokenRequest.used_at.is_(None)).all()):
        t.used_at = datetime.utcnow()
    raw = secrets.token_urlsafe(32)
    db.add(AuthTokenRequest(user_id=user.id, kind=kind, token_hash=_hash_token(raw),
                            expires_at=datetime.utcnow() + timedelta(hours=hours)))
    db.flush()
    return raw


def _consume_auth_token(db, raw: str, kind: str):
    if not raw:
        return None
    row = (db.query(AuthTokenRequest)
           .filter(AuthTokenRequest.token_hash == _hash_token(raw),
                   AuthTokenRequest.kind == kind, AuthTokenRequest.used_at.is_(None)).first())
    if not row or row.expires_at < datetime.utcnow():
        return None
    row.used_at = datetime.utcnow()
    user = db.query(User).filter(User.id == row.user_id).first()
    db.flush()
    return user


def _send_mail(to: str, subject: str, body: str) -> bool:
    s = get_settings()
    if not s.smtp_host:
        return False
    import smtplib
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["From"] = s.smtp_from or "trace@localhost"
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    with smtplib.SMTP(s.smtp_host, int(s.smtp_port or 587), timeout=20) as srv:
        if s.smtp_tls:
            srv.starttls()
        if s.smtp_username:
            srv.login(s.smtp_username, s.smtp_password)
        srv.send_message(msg)
    return True


def _token_delivery(request, to_email, subject, link_path_token):
    """Returns (sent, dev_url or None). Dev URL is only exposed on loopback
    when no SMTP is configured (local single-operator mode)."""
    s = get_settings()
    link = f"{s.frontend_origin}/?{link_path_token}"
    sent = False
    if s.smtp_host:
        try:
            sent = _send_mail(to_email, subject, f"Open this link (valid 1 hour):\n{link}\n")
        except Exception:
            sent = False
    dev_url = None
    client_host = ""
    try:
        client_host = request.client.host if request and request.client else ""
    except Exception:
        client_host = ""
    # A loopback peer is NOT proof of a local operator: behind a local
    # reverse proxy (Caddy/nginx in the deployment templates) every external
    # request arrives from 127.0.0.1. Returning the raw reset link there
    # would let anyone take over any account by email. Expose the link only
    # for the in-process test client, or for real servers that explicitly
    # opt in with TRACE_DEV_AUTH_LINKS=1 (local single-operator dev mode).
    dev_opt_in = os.getenv("TRACE_DEV_AUTH_LINKS", "").strip().lower() in (
        "1", "true", "yes")
    if not s.smtp_host and (
        client_host == "testclient"
        or (client_host in ("127.0.0.1", "::1") and dev_opt_in)
    ):
        dev_url = link
    return sent, dev_url


@router.post("/auth/password-reset/request")
def password_reset_request(request: Request, payload: dict = Body(...),
                           db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    email = str(payload.get("email") or "").strip().lower()
    user = db.query(User).filter(User.email == email).first() if email else None
    dev_url = None
    if user:
        raw = _issue_auth_token(db, user, "password_reset", hours=1)
        _sent, dev_url = _token_delivery(
            request, email, "TRACE password reset",
            f"reset_token={raw}")
        record_audit(db, None, user.id, "auth.password_reset.request", {})
        db.commit()
    out = {"ok": True, "message": "If that account exists, a reset link is on its way."}
    if dev_url:
        out["dev_reset_url"] = dev_url
    return out


@router.post("/auth/password-reset/confirm")
def password_reset_confirm(payload: dict = Body(...), db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    new_pw = str(payload.get("password") or "")
    if len(new_pw) < 10:
        raise HTTPException(status_code=422, detail="Password must be at least 10 characters")
    user = _consume_auth_token(db, str(payload.get("token") or ""), "password_reset")
    if not user:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")
    user.password_hash = hash_password(new_pw)
    from .models import Session as SessionModel

    db.query(SessionModel).filter(SessionModel.user_id == user.id).delete(
        synchronize_session=False)
    record_audit(db, None, user.id, "auth.password_reset.confirm", {})
    db.commit()
    return {"ok": True}


@router.post("/admin/password-reset/link")
def admin_password_reset_link(payload: dict = Body(...),
                              user: User = Depends(get_current_user),
                              db: Session = Depends(get_db)):
    _admin(db, user)
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    email = str(payload.get("email") or "").strip().lower()
    target = db.query(User).filter(User.email == email).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    raw = _issue_auth_token(db, target, "password_reset", hours=1)
    record_audit(db, None, user.id, "admin.password_reset.link", {"email": email})
    db.commit()
    return {"reset_url": f"{get_settings().frontend_origin}/?reset_token={raw}"}


@router.post("/auth/email-verification/request")
def email_verification_request(request: Request,
                               user: User = Depends(get_current_user),
                               db: Session = Depends(get_db)):
    raw = _issue_auth_token(db, user, "email_verify", hours=24)
    _sent, dev_url = _token_delivery(
        request, user.email, "TRACE verify your email", f"verify_token={raw}")
    db.commit()
    out = {"ok": True}
    if dev_url:
        out["dev_verify_url"] = dev_url
    return out


@router.post("/auth/email-verification/confirm")
def email_verification_confirm(payload: dict = Body(...), db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    user = _consume_auth_token(db, str(payload.get("token") or ""), "email_verify")
    if not user:
        raise HTTPException(status_code=400, detail="Invalid or expired verification token")
    user.email_verified = True
    record_audit(db, None, user.id, "auth.email_verify.confirm", {})
    db.commit()
    return {"ok": True, "email_verified": True}


# ------------------------------- SCIM-lite provisioning -------------------------------

def _scim_auth(request: Request):
    expected = (get_settings().scim_token or "").strip()
    if not expected:
        raise HTTPException(status_code=503, detail="SCIM is not configured (set SCIM_TOKEN)")
    auth = request.headers.get("authorization") or ""
    presented = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if not hmac.compare_digest(presented, expected):
        raise HTTPException(status_code=401, detail="Invalid SCIM token")


def _scim_user_out(u: User):
    return {"id": u.id, "userName": u.email,
            "name": {"formatted": u.display_name or u.email},
            "active": True, "emails": [{"value": u.email, "primary": True}],
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"]}


@router.get("/scim/v2/Users")
def scim_list_users(request: Request, db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    _scim_auth(request)
    users = db.query(User).all()
    return {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ListResponse"],
            "totalResults": len(users),
            "Resources": [_scim_user_out(u) for u in users]}


@router.post("/scim/v2/Users", status_code=201)
def scim_create_user(request: Request, payload: dict = Body(...),
                     db: Session = Depends(get_db)):
    # RLS system scope required (global/non-tenant path)
    rls.allow_all(db)
    _scim_auth(request)
    email = str(payload.get("userName") or "").strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=422, detail="userName (email) required")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="User already exists")
    is_first = db.query(User).count() == 0
    user = User(email=email,
                password_hash=hash_password(secrets.token_urlsafe(24)),
                display_name=(payload.get("name") or {}).get("formatted") or email,
                role="owner" if is_first else "analyst")
    db.add(user)
    db.flush()
    ws = Workspace(name="Default Workspace", created_by=user.id)
    db.add(ws)
    db.flush()
    db.add(WorkspaceMember(workspace_id=ws.id, user_id=user.id, role="owner"))
    _scim_ws = (get_settings().scim_default_workspace_id or "").strip()
    if _scim_ws and _scim_ws != ws.id and db.query(Workspace).filter(
            Workspace.id == _scim_ws).first():
        existing = (db.query(WorkspaceMember)
                    .filter(WorkspaceMember.workspace_id == _scim_ws,
                            WorkspaceMember.user_id == user.id).first())
        if not existing:
            db.add(WorkspaceMember(workspace_id=_scim_ws, user_id=user.id, role="analyst"))
    record_audit(db, None, user.id, "admin.scim.user.create", {"email": email})
    db.commit()
    return _scim_user_out(user)


@router.delete("/workspaces/{workspace_id}")
def delete_workspace(workspace_id: str, user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    """Owner-only workspace deletion (cascade). Audited before deletion."""
    ws = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    if not ws:
        raise HTTPException(status_code=404, detail="Workspace not found")
    member = (db.query(WorkspaceMember)
              .filter(WorkspaceMember.workspace_id == workspace_id,
                      WorkspaceMember.user_id == user.id).first())
    if not member or member.role != "owner":
        raise HTTPException(status_code=403, detail="Only the workspace owner can delete it")
    from .models import (AgentRun, Alert, AuditEvent, BenchmarkRun, CollectionRun, Entity,
                         EvalRun, Evidence, Investigation, Job, ModelUsage,
                         Observation, Relationship, Report, SearchTerm, Watch)

    # Owner verified above; widen DB scope for the erasure transaction so the
    # global accountability record (workspace_id NULL) and workspace-scoped
    # audit rows can be handled under PostgreSQL RLS.
    rls.allow_all(db)
    record_audit(db, None, user.id, "workspace.delete",
                 {"workspace_id": workspace_id, "name": ws.name})
    db.flush()
    from .models import ReportVersion as _RV

    db.query(_RV).filter(
        _RV.report_id.in_(
            db.query(Report.id).filter(Report.workspace_id == workspace_id))
    ).delete(synchronize_session=False)
    for model in (SearchTerm, AgentRun, EvalRun, BenchmarkRun, ModelUsage, Job,
                  Report, Alert, Observation, Watch, Relationship, Evidence,
                  CollectionRun, Entity, Investigation):
        db.query(model).filter(model.workspace_id == workspace_id).delete(
            synchronize_session=False)
    # report_versions hang off reports: delete via report ids first
    from .models import ReportVersion

    db.query(ReportVersion).filter(
        ReportVersion.report_id.in_(
            db.query(Report.id).filter(Report.workspace_id == workspace_id))
    ).delete(synchronize_session=False)
    db.query(WorkspaceMember).filter(
        WorkspaceMember.workspace_id == workspace_id).delete(synchronize_session=False)
    # Erase workspace-scoped audit trail too; the global chain keeps the
    # workspace.delete accountability event above.
    db.query(AuditEvent).filter(
        AuditEvent.workspace_id == workspace_id).delete(synchronize_session=False)
    db.delete(ws)
    db.commit()
    return {"deleted": True, "id": workspace_id}


@router.post("/admin/index/rebuild")
def rebuild_index(payload: dict = Body(...), user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    """Rebuild the BM25 inverted index for a workspace from stored evidence."""
    _admin(db, user)
    ws_id = payload.get("workspace_id")
    if not ws_id:
        raise HTTPException(status_code=422, detail="workspace_id required")
    require_member(db, user.id, ws_id, "analyst")
    from .collectors import index_evidence
    from .models import Evidence, SearchTerm

    db.query(SearchTerm).filter(SearchTerm.workspace_id == ws_id).delete(
        synchronize_session=False)
    docs = db.query(Evidence).filter(Evidence.workspace_id == ws_id).all()
    total_terms = 0
    for ev in docs:
        total_terms += index_evidence(db, ev)
    record_audit(db, ws_id, user.id, "admin.index.rebuild",
                 {"documents": len(docs), "terms": total_terms})
    db.commit()
    return {"workspace_id": ws_id, "documents": len(docs), "index_rows": total_terms}
