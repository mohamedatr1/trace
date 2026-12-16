"""Test setup: throwaway SQLite DB must be configured BEFORE importing app."""
import os
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_API_ROOT = os.path.dirname(_HERE)
if _API_ROOT not in sys.path:
    sys.path.insert(0, _API_ROOT)

_tmpdir = tempfile.mkdtemp(prefix="trace-test-")
os.environ["DATABASE_URL"] = f"sqlite:///{os.path.join(_tmpdir, 'test.db')}"
# Copilot tests exercise the no-key path deterministically.
for _k in ("LLM_API_KEY", "LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL",
           "LLM_MODEL_FAST", "LLM_MODEL_SMART"):
    os.environ.pop(_k, None)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, SessionLocal, engine  # noqa: E402
import app.models  # noqa: E402,F401  (register mappers before importing main)
from app.main import app as fastapi_app  # noqa: E402

# app.config loads apps/api/.env.local at import; re-clear secrets/proxy so
# tests stay deterministic and offline (no live LLM, no proxied egress).
for _k in ("LLM_API_KEY", "LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL",
           "LLM_MODEL_FAST", "LLM_MODEL_SMART", "TRACE_PROXY_URL",
           "TRACE_USE_DOH"):
    os.environ.pop(_k, None)


def _reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


@pytest.fixture(autouse=True)
def clean_db():
    _reset_db()
    yield
    _reset_db()


@pytest.fixture()
def client():
    with TestClient(fastapi_app) as c:
        yield c


def register(client, email="alice@example.com", password="secret1234", name="Alice"):
    r = client.post("/api/v1/auth/register",
                    json={"email": email, "password": password, "display_name": name})
    assert r.status_code == 201, r.text
    return r.json()


def auth(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def user_a(client):
    data = register(client, "alice@example.com")
    return {"token": data["access_token"], "user": data["user"],
            "headers": auth(data["access_token"])}


@pytest.fixture()
def user_b(client):
    data = register(client, "bob@example.com", name="Bob")
    return {"token": data["access_token"], "user": data["user"],
            "headers": auth(data["access_token"])}


@pytest.fixture()
def workspace_a(client, user_a):
    r = client.get("/api/v1/workspaces", headers=user_a["headers"])
    assert r.status_code == 200
    ws = r.json()
    assert len(ws) == 1 and ws[0]["name"] == "Default Workspace"
    return ws[0]
