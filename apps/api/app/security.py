"""Password hashing (pbkdf2_hmac stdlib), opaque sessions, RBAC helpers."""
import hashlib
import hmac
import secrets
from datetime import timedelta

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from . import rls
from .config import get_settings
from .db import get_db
from .models import Session as SessionModel
from .models import User, WorkspaceMember

PBKDF2_ITERATIONS = 260_000

ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2, "owner": 3}


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _algo, iters, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_bearer(request: Request = None,
               authorization: str | None = Header(default=None)) -> str | None:
    """Bearer header wins; fall back to the HttpOnly trace_token cookie."""
    if authorization:
        parts = authorization.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1]
    if request is not None:
        return request.cookies.get("trace_token")
    return None


def set_token_cookie(response, token: str, request: Request = None):
    ttl_h = get_settings().session_ttl_hours or 168
    secure = bool(request and request.url.scheme == "https")
    response.set_cookie("trace_token", token, httponly=True, samesite="lax",
                        path="/", max_age=int(ttl_h) * 3600, secure=secure)
    return response


def clear_token_cookie(response):
    response.delete_cookie("trace_token", path="/")
    return response


def get_current_user(
    token: str | None = Depends(get_bearer), db: Session = Depends(get_db)
) -> User:
    if not token:
        raise HTTPException(status_code=401, detail="Missing bearer token")
    row = (
        db.query(SessionModel).filter(SessionModel.token_hash == hash_token(token)).first()
    )
    if not row:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    # Session expiry: tokens older than SESSION_TTL_HOURS are dead.
    ttl = get_settings().session_ttl_hours
    if row.created_at and ttl > 0:
        from datetime import datetime

        if row.created_at < datetime.utcnow() - timedelta(hours=ttl):
            db.delete(row)
            db.flush()
            raise HTTPException(status_code=401, detail="Session expired")
    user = db.query(User).filter(User.id == row.user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    if rls.is_postgres(db):
        # Resolve memberships under a temporary system scope, then narrow
        # the request's transaction scope to exactly those workspaces.
        rls.allow_all(db)
        ws_ids = [
            m.workspace_id
            for m in db.query(WorkspaceMember)
            .filter(WorkspaceMember.user_id == user.id)
            .all()
        ]
        rls.set_scope(db, ws_ids)
    return user


def get_member(db: Session, user_id: str, workspace_id: str) -> WorkspaceMember | None:
    return (
        db.query(WorkspaceMember)
        .filter(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == user_id,
        )
        .first()
    )


def require_member(db: Session, user_id: str, workspace_id: str, min_role: str = "viewer"):
    """404 for non-members (avoid cross-tenant existence leaks), 403 for role."""
    from fastapi import HTTPException as _HE

    member = get_member(db, user_id, workspace_id)
    if not member:
        raise _HE(status_code=404, detail="Workspace not found")
    if ROLE_RANK.get(member.role, -1) < ROLE_RANK.get(min_role, 99):
        raise _HE(status_code=403, detail="Insufficient role for this operation")
    return member


def create_session(db: Session, user_id: str) -> str:
    token = generate_token()
    db.add(SessionModel(user_id=user_id, token_hash=hash_token(token)))
    db.flush()
    return token


def invalidate_session(db: Session, token: str | None):
    if not token:
        return
    row = (
        db.query(SessionModel).filter(SessionModel.token_hash == hash_token(token)).first()
    )
    if row:
        db.delete(row)
        db.flush()
