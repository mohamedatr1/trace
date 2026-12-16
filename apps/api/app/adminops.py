"""Platform administration operations: dashboard-managed settings, Tor
sidecar control, Alembic migration status/run, preflight checks and
generated deployment configs. All of it is driven from the web dashboard.
"""
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import inspect as sa_inspect

from . import config as config_mod
from .config import get_settings

API_ROOT = Path(__file__).resolve().parent.parent
TOR_EXE = API_ROOT / "tools" / "tor" / "tor.exe"
TOR_DATADIR = Path(os.environ.get("TEMP", str(API_ROOT))) / "trace-tor" / "data"
TOR_PIDFILE = TOR_DATADIR.parent / "tor.pid"
SECRET_KEYS = {"LLM_API_KEY", "OIDC_CLIENT_SECRET", "NVD_API_KEY", "SMTP_PASSWORD", "SCIM_TOKEN", "HIBP_API_KEY", "VT_API_KEY"}

# ------------------------------- secret encryption at rest -------------------------------

_ENC_PREFIX = "enc:v1:"


def _fernet():
    from cryptography.fernet import Fernet

    key = os.getenv("TRACE_SECRET_KEY", "").strip()
    if not key:
        keyfile = API_ROOT / ".secret_key"
        if keyfile.exists():
            key = keyfile.read_text(encoding="utf-8").strip()
        else:
            key = Fernet.generate_key().decode()
            keyfile.write_text(key, encoding="utf-8")
            try:
                keyfile.chmod(0o600)
            except Exception:
                pass
    return Fernet(key.encode() if isinstance(key, str) else key)


def encrypt_value(value: str) -> str:
    if not value or value.startswith(_ENC_PREFIX):
        return value
    return _ENC_PREFIX + _fernet().encrypt(value.encode()).decode()


def decrypt_value(value: str) -> str:
    if not value or not value.startswith(_ENC_PREFIX):
        return value or ""
    try:
        return _fernet().decrypt(value[len(_ENC_PREFIX):].encode()).decode()
    except Exception:
        return ""


# ------------------------------- platform admin -------------------------------

def is_platform_admin(db, user) -> bool:
    return (user.role or "").lower() in ("owner", "admin")


def require_platform_admin(db, user):
    if not is_platform_admin(db, user):
        raise HTTPException(status_code=403,
                            detail="Platform admin role (owner/admin) required")


# ------------------------------- settings store -------------------------------

def load_runtime_settings(db):
    from .models import AppSetting

    try:
        rows = db.query(AppSetting).all()
        values = {}
        for r in rows:
            v = r.value
            if r.key in SECRET_KEYS or r.key == "MFA_SIGNING_KEY":
                v = decrypt_value(v)
            values[r.key] = v
        config_mod.set_runtime_overrides(values)
    except Exception:
        # Table may not exist on very first boot before create_all in tests;
        # lifespan calls init_db first, so this is only a safety net.
        pass


def save_runtime_settings(db, values: dict):
    """Persist dashboard settings (AppSetting rows) and apply immediately.

    Empty string deletes the override (falls back to env/file value).
    Unknown keys are ignored. Returns the masked settings view.
    """
    from .models import AppSetting

    applied = {}
    for key, val in (values or {}).items():
        if key not in config_mod.OVERRIDABLE:
            continue
        val = "" if val is None else str(val)
        row = db.query(AppSetting).filter(AppSetting.key == key).first()
        if val.strip() == "":
            if row:
                db.delete(row)
            applied[key] = ""
        else:
            stored = encrypt_value(val) if key in SECRET_KEYS else val
            if row:
                row.value = stored
            else:
                db.add(AppSetting(key=key, value=stored))
            applied[key] = val
    db.flush()
    load_runtime_settings(db)
    return applied


def settings_view():
    """Effective settings with secrets masked (configured booleans only)."""
    s = get_settings()
    overrides = config_mod.get_runtime_overrides()
    out = {}
    for key, attr in config_mod.OVERRIDABLE.items():
        val = getattr(s, attr)
        if attr in ("trace_use_doh", "host_probe_enabled"):
            val = bool(val)
        elif attr in ("session_ttl_hours", "login_max_failed",
                      "login_window_minutes", "worker_interval_minutes"):
            val = int(val)
        elif attr == "cors_origins":
            val = ",".join(val)
        else:
            val = str(val or "")
        if key in SECRET_KEYS:
            out[key] = ""
            out[key + "_CONFIGURED"] = bool(val)
        else:
            out[key] = val
        out[key + "_OVERRIDDEN"] = key in overrides
    return out


# ------------------------------- Tor sidecar control --------------------------

def _tor_port_open() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 9050), timeout=1.0):
            return True
    except OSError:
        return False


def tor_status() -> dict:
    pid = None
    try:
        if TOR_PIDFILE.exists():
            pid = int(TOR_PIDFILE.read_text().strip() or 0) or None
    except Exception:
        pid = None
    return {
        "bundle_present": TOR_EXE.exists(),
        "exe_path": str(TOR_EXE),
        "running": _tor_port_open(),
        "pid": pid,
        "socks_url": get_settings().trace_tor_socks_url,
    }


def start_tor() -> dict:
    if not TOR_EXE.exists():
        raise HTTPException(
            status_code=409,
            detail="Tor bundle not present. Run scripts/download_tor.py on the host first (see Control Center deployment panel).")
    if _tor_port_open():
        return {"started": False, "already_running": True, **tor_status()}
    TOR_DATADIR.mkdir(parents=True, exist_ok=True)
    kwargs = {}
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    proc = subprocess.Popen(
        [str(TOR_EXE), "--SocksPort", "127.0.0.1:9050",
         "--DataDirectory", str(TOR_DATADIR), "--quiet"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)
    TOR_PIDFILE.write_text(str(proc.pid))
    for _ in range(30):
        if _tor_port_open():
            return {"started": True, "already_running": False, **tor_status()}
        if proc.poll() is not None:
            break
        import time
        time.sleep(0.5)
    raise HTTPException(status_code=503,
                        detail=f"Tor started (pid {proc.pid}) but SOCKS 9050 did not open within 15s; check the bundle/datadir.")


def stop_tor() -> dict:
    pid = tor_status()["pid"]
    stopped = False
    if pid:
        try:
            if sys.platform.startswith("win"):
                subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                               capture_output=True, timeout=10)
            else:
                os.kill(pid, 15)
            stopped = True
        except Exception:
            pass
    try:
        TOR_PIDFILE.unlink(missing_ok=True)
    except Exception:
        pass
    # Give the process a moment to release the SOCKS port.
    import time

    for _ in range(20):
        if not _tor_port_open():
            break
        time.sleep(0.25)
    return {"stopped": stopped, **tor_status()}


# ------------------------------- Alembic migrations ---------------------------

def _alembic_cfg():
    from alembic.config import Config

    cfg = Config(str(API_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(API_ROOT / "alembic"))
    url = get_settings().database_url.replace("%", "%%")
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


def migrate_status() -> dict:
    from alembic.script import ScriptDirectory

    from .db import engine

    cfg = _alembic_cfg()
    script = ScriptDirectory.from_config(cfg)
    head = script.get_current_head()
    inspector = sa_inspect(engine)
    tables = sorted(inspector.get_table_names())
    current = None
    if "alembic_version" in tables:
        with engine.connect() as conn:
            row = conn.exec_driver_sql("SELECT version_num FROM alembic_version").fetchone()
            current = row[0] if row else None
    return {
        "head": head,
        "current": current,
        "up_to_date": current == head,
        "tables": tables,
        "table_count": len(tables),
        "database_url_kind": "sqlite" if get_settings().database_url.startswith("sqlite") else "postgres",
    }


def migrate_run() -> dict:
    from alembic import command

    try:
        command.upgrade(_alembic_cfg(), "head")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Migration failed: {exc}") from exc
    return {"upgraded": True, **migrate_status()}


def ensure_stamped():
    """Bring the database to head on startup (idempotent, best-effort).

    Existing create_all databases from before Alembic was introduced have
    tables but no alembic_version and may be missing newer columns/tables:
    0001 creates missing tables, 0002 adds missing columns. Databases
    already at head skip the work entirely (no lock contention on boot).
    """
    try:
        from alembic import command

        from .db import engine

        inspector = sa_inspect(engine)
        if "alembic_version" in inspector.get_table_names():
            with engine.connect() as conn:
                row = conn.exec_driver_sql(
                    "SELECT version_num FROM alembic_version").fetchone()
            from alembic.script import ScriptDirectory

            head = ScriptDirectory.from_config(_alembic_cfg()).get_current_head()
            if row and row[0] == head:
                return
        command.upgrade(_alembic_cfg(), "head")
    except Exception:
        pass


# ------------------------------- preflight / deployment -----------------------

def _port_state(port: int) -> dict:
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port))
        return {"port": port, "free": True}
    except OSError:
        return {"port": port, "free": False}
    finally:
        s.close()


def preflight(backend_port: int = 8000, web_port: int = 3000) -> dict:
    s = get_settings()
    checks = []

    def add(name, ok, detail):
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})

    add("Python version", sys.version_info >= (3, 10),
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    node = shutil.which("node")
    node_ver = "not found"
    if node:
        try:
            node_ver = subprocess.run([node, "--version"], capture_output=True,
                                      text=True, timeout=5).stdout.strip()
        except Exception:
            node_ver = "found (version probe failed)"
    add("Node.js (web build/run)", bool(node), node_ver)
    add("Backend venv", (API_ROOT / ".venv").exists(), str(API_ROOT / ".venv"))
    add("Tor bundle", TOR_EXE.exists(), str(TOR_EXE))
    add("Local env file (.env.local)", (API_ROOT / ".env.local").exists(),
        "present (values never shown)" if (API_ROOT / ".env.local").exists() else "missing — dashboard Settings can configure everything without it")
    add(f"Backend port {backend_port}", _port_state(backend_port)["free"],
        "free" if _port_state(backend_port)["free"] else "in use (pick another port in run-dev / service config)")
    add(f"Web port {web_port}", _port_state(web_port)["free"],
        "free" if _port_state(web_port)["free"] else "in use")
    add("Tor SOCKS port 9050", _tor_port_open() or _port_state(9050)["free"],
        "Tor running" if _tor_port_open() else "free (Tor not running)")
    try:
        usage = shutil.disk_usage(str(API_ROOT))
        add("Disk space", usage.free > 200 * 1024 * 1024,
            f"{usage.free // (1024 * 1024)} MiB free")
    except Exception as exc:
        add("Disk space", False, str(exc)[:120])
    add("LLM provider configured", bool(resolve_llm_configured()),
        resolve_llm_configured() or "no provider/key — copilot runs extractive-only")
    add("Clearnet proxy", bool(s.trace_proxy_url),
        "configured (collectors hide your IP)" if s.trace_proxy_url
        else "not configured — clearnet collectors run DIRECT (your IP visible)")
    add("Frontend origin", bool(s.frontend_origin), s.frontend_origin)
    db_ok = False
    db_detail = ""
    try:
        from .db import SessionLocal
        from .models import User

        db = SessionLocal()
        try:
            db.query(User).count()
            db_ok = True
            db_detail = "database reachable"
        finally:
            db.close()
    except Exception as exc:
        db_detail = str(exc)[:160]
    add("Database reachable", db_ok, db_detail)
    return {"checks": checks, "ok_count": sum(1 for c in checks if c["ok"]),
            "total": len(checks)}


def resolve_llm_configured() -> str:
    try:
        from .llm import resolve_provider

        cfg = resolve_provider()
        if not cfg:
            return ""
        return f"{cfg.get('provider')} / {cfg.get('model')}"
    except Exception:
        return ""


def run_backup() -> dict:
    """Create a timestamped database backup under apps/api/backups/.

    SQLite: VACUUM INTO a copy (consistent even while the app runs).
    Postgres: pg_dump subprocess when available.
    Keeps the most recent 14 backups.
    """
    backups_dir = API_ROOT / "backups"
    backups_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime_now_stamp()
    url = get_settings().database_url
    if url.startswith("sqlite"):
        target = _unique_backup_path(backups_dir, stamp, ".db")
        from .db import engine

        escaped = str(target).replace("'", "''")
        with engine.connect() as conn:
            conn.exec_driver_sql(f"VACUUM INTO '{escaped}'")
        kind = "sqlite-vacuum"
    else:
        pg_dump = shutil.which("pg_dump")
        if not pg_dump:
            raise HTTPException(status_code=503,
                                detail="pg_dump not found on this host; cannot back up Postgres automatically")
        target = _unique_backup_path(backups_dir, stamp, ".dump")
        proc = subprocess.run([pg_dump, "--dbname", url, "-Fc", "-f", str(target)],
                              capture_output=True, text=True, timeout=600)
        if proc.returncode != 0:
            raise HTTPException(status_code=500,
                                detail=f"pg_dump failed: {proc.stderr[:400]}")
        kind = "pg_dump"
    # prune to newest 14
    files = sorted(backups_dir.glob("trace-*"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in files[14:]:
        try:
            old.unlink()
        except OSError:
            pass
    return {"kind": kind, "path": str(target), "bytes": target.stat().st_size}


def _unique_backup_path(backups_dir, stamp: str, suffix: str):
    """Return a backup path that does not exist yet.

    Two backups can start within the same second (dashboard button, deployment
    drill), and SQLite VACUUM INTO refuses an existing target, so collisions
    get a numeric suffix instead of overwriting or failing.
    """
    target = backups_dir / f"trace-{stamp}{suffix}"
    counter = 1
    while target.exists():
        target = backups_dir / f"trace-{stamp}-{counter}{suffix}"
        counter += 1
    return target


def datetime_now_stamp() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def deployment_drill(backend_port: int = 8443) -> dict:
    """Clean-host style drill executed against THIS host, from the dashboard:
    preflight + backup + a real TLS handshake against a throwaway
    self-signed uvicorn instance serving /health. Returns per-step results.
    """
    import tempfile
    import time as _time

    steps = []

    def add(name, ok, detail):
        steps.append({"name": name, "ok": bool(ok), "detail": str(detail)[:300]})

    pre = preflight(backend_port=backend_port, web_port=3000)
    add("Preflight checks", pre["ok_count"] >= pre["total"] - 3,
        f"{pre['ok_count']}/{pre['total']} checks OK")
    try:
        b = run_backup()
        add("Database backup", True, f"{b['kind']} -> {b['path']} ({b['bytes']} bytes)")
    except Exception as exc:
        add("Database backup", False, str(exc)[:200])
    # TLS handshake drill with a throwaway self-signed cert.
    proc = None
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import ipaddress as _ip
        from datetime import datetime, timedelta, timezone

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=7))
                .add_extension(x509.SubjectAlternativeName([
                    x509.IPAddress(_ip.ip_address("127.0.0.1")),
                    x509.DNSName("localhost")]), critical=False)
                .sign(key, hashes.SHA256()))
        tmp = Path(tempfile.mkdtemp(prefix="trace-drill-"))
        (tmp / "key.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        (tmp / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        env = dict(os.environ)
        env["DATABASE_URL"] = get_settings().database_url
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(backend_port), "--ssl-keyfile", str(tmp / "key.pem"),
             "--ssl-certfile", str(tmp / "cert.pem")],
            cwd=str(API_ROOT), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        import httpx as _httpx

        ok = False
        detail = "no response"
        for _ in range(30):
            if proc.poll() is not None:
                detail = f"server exited early (code {proc.returncode})"
                break
            try:
                # Loopback-only health probe against this drill's throwaway
                # self-signed cert; no remote host or credential is involved.
                r = _httpx.get(f"https://127.0.0.1:{backend_port}/health",
                               verify=False,  # nosec B501
                               timeout=3)
                if r.status_code == 200:
                    ok = True
                    detail = f"HTTPS /health {r.status_code} with self-signed cert on :{backend_port}"
                    break
                detail = f"HTTPS status {r.status_code}"
            except Exception:
                _time.sleep(1)
        add("TLS handshake drill (self-signed uvicorn)", ok, detail)
    except Exception as exc:
        add("TLS handshake drill (self-signed uvicorn)", False, str(exc)[:200])
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    passed = sum(1 for s in steps if s["ok"])
    return {"steps": steps, "passed": passed, "total": len(steps),
            "all_ok": passed == len(steps)}


def deployment_configs(backend_port: int = 8000, web_port: int = 3000,
                       host: str = "127.0.0.1") -> dict:
    api_root = str(API_ROOT).replace("\\", "/")
    systemd = f"""[Unit]
Description=TRACE API (FastAPI/uvicorn)
After=network.target postgresql.service

[Service]
Type=simple
WorkingDirectory={api_root}
ExecStart={api_root}/.venv/bin/python -m uvicorn app.main:app --host {host} --port {backend_port} --proxy-headers --forwarded-allow-ips=127.0.0.1
EnvironmentFile={api_root}/.env.local
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
"""
    windows_ps1 = f"""# Install TRACE services on Windows via NSSM (https://nssm.cc).
# Run from an elevated PowerShell. Adjust paths/ports to taste.
$api = "{api_root}"
nssm install trace-api "$api\\.venv\\Scripts\\python.exe" "-m uvicorn app.main:app --host {host} --port {backend_port} --proxy-headers --forwarded-allow-ips=127.0.0.1"
nssm set trace-api AppDirectory $api
nssm set trace-api Start SERVICE_AUTO_START
nssm install trace-web "node" ".next\\standalone\\server.js"
nssm set trace-web AppDirectory "$api\\..\\web"
nssm set trace-web AppEnvironmentExtra "PORT={web_port}" "HOSTNAME={host}"
nssm set trace-web Start SERVICE_AUTO_START
nssm start trace-api; nssm start trace-web
"""
    csp = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
        "font-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    permissions_policy = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    caddy = f"""trace.example.com {{
    header Content-Security-Policy "{csp}"
    header X-Content-Type-Options "nosniff"
    header Referrer-Policy "no-referrer"
    header X-Frame-Options "DENY"
    header Permissions-Policy "{permissions_policy}"
    reverse_proxy /api/* {host}:{backend_port}
    reverse_proxy /health {host}:{backend_port}
    reverse_proxy {host}:{web_port}
    encode gzip
}}
"""
    nginx = f"""server {{
    listen 443 ssl http2;
    server_name trace.example.com;

    add_header Content-Security-Policy "{csp}" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header X-Frame-Options "DENY" always;
    add_header Permissions-Policy "{permissions_policy}" always;

    # Preserve the real client IP/scheme for rate limiting, audit and Secure
    # cookies (uvicorn trusts 127.0.0.1 via --forwarded-allow-ips).
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;

    location /api/ {{ proxy_pass http://{host}:{backend_port}; }}
    location = /health {{ proxy_pass http://{host}:{backend_port}; }}
    location / {{ proxy_pass http://{host}:{web_port}; }}
}}
"""
    return {"systemd_unit": systemd, "windows_service_ps1": windows_ps1,
            "caddyfile": caddy, "nginx_conf": nginx}
