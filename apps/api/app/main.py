"""TRACE API entrypoint. Run: uvicorn app.main:app --host 0.0.0.0 --port 8000"""
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import get_settings
from .db import SessionLocal, init_db
from .routes import router


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    # Dashboard-managed runtime settings override env/file config.
    try:
        from . import adminops

        _db = SessionLocal()
        try:
            adminops.load_runtime_settings(_db)
        finally:
            _db.close()
        adminops.ensure_stamped()
        interval = get_settings().worker_interval_minutes
        if interval and int(interval) > 0:
            from .worker import scheduler

            scheduler.start(int(interval))
        if getattr(get_settings(), "tor_autostart", False):
            try:
                adminops.start_tor()
            except Exception:
                pass
    except Exception:
        pass  # settings/worker are enhancements; never block startup
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    import os as _os

    _docs_off = _os.getenv("TRACE_DISABLE_DOCS", "").strip().lower() in ("1", "true", "yes")
    app = FastAPI(title="TRACE API", version="1.0.0", lifespan=lifespan,
                  docs_url=None if _docs_off else "/docs",
                  redoc_url=None if _docs_off else "/redoc",
                  openapi_url=None if _docs_off else "/openapi.json")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    # Per-IP fixed-window rate limiting for /api/v1 (login has its own
    # stricter account throttle). Limit is dashboard-configurable.
    import time as _time
    from collections import deque as _deque

    _buckets: dict = {}

    @app.middleware("http")
    async def rate_limit(request: Request, call_next):
        if request.url.path.startswith("/api/v1/"):
            raw_limit = get_settings().rate_limit_per_min
            limit = 600 if raw_limit is None else int(raw_limit)
            if limit > 0:
                now = _time.time()
                key = request.client.host if request.client else "unknown"
                dq = _buckets.setdefault(key, _deque())
                while dq and dq[0] < now - 60:
                    dq.popleft()
                if len(dq) >= limit:
                    return JSONResponse(
                        status_code=429,
                        content={"detail": "Rate limit exceeded; slow down and retry shortly",
                                 "code": "rate_limited"},
                        headers={
                            "X-Content-Type-Options": "nosniff",
                            "X-Frame-Options": "DENY",
                            "Referrer-Policy": "no-referrer",
                            "Cache-Control": "no-store",
                        })
                dq.append(now)
                # Bound per-IP bucket memory (evict the oldest entries).
                if len(_buckets) > 10000:
                    for old_key in list(_buckets.keys())[:1000]:
                        _buckets.pop(old_key, None)
        return await call_next(request)

    # Consistent structured errors: {detail, code}
    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "code": f"http_{exc.status_code}"},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={"detail": "Validation error", "code": "validation_error",
                     "errors": exc.errors()},
        )

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "trace-api", "version": "1.0.0"}

    @app.get("/api/v1/health")
    def health_v1():
        return {"status": "ok", "service": "trace-api", "version": "1.0.0"}

    @app.get("/")
    def root():
        return {"service": "TRACE API", "version": "1.0.0",
                "docs": "/docs", "health": "/health", "api_base": "/api/v1"}

    app.include_router(router)
    from .control import router as control_router

    app.include_router(control_router)
    return app


app = create_app()
