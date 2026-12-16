"""Pydantic v2 request/response schemas."""
from typing import Any, List, Optional

from pydantic import BaseModel, Field


class RegisterIn(BaseModel):
    email: str
    password: str = Field(min_length=1)
    display_name: Optional[str] = None


class LoginIn(BaseModel):
    email: str
    password: str


class UserOut(BaseModel):
    id: str
    email: str
    display_name: Optional[str] = None
    role: str
    mfa_enabled: bool = False
    email_verified: bool = False


class AuthOut(BaseModel):
    access_token: str
    user: UserOut


class WorkspaceIn(BaseModel):
    name: str


class WorkspaceOut(BaseModel):
    id: str
    name: str
    role: str
    created_at: Optional[str] = None


class InvestigationIn(BaseModel):
    workspace_id: str
    title: str
    scope: Optional[str] = None
    targets: Optional[List[str]] = None


class InvestigationPatch(BaseModel):
    status: Optional[str] = None
    title: Optional[str] = None


class InvestigationOut(BaseModel):
    id: str
    workspace_id: str
    title: str
    scope: Optional[str] = None
    status: str
    owner_id: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class CollectIn(BaseModel):
    workspace_id: str
    investigation_id: Optional[str] = None
    target: str
    # Optional source subset (entity-panel transforms). Intersected with
    # the target-type plan in process_collection; unknown ids are a 400.
    sources: Optional[List[str]] = None


class CollectOut(BaseModel):
    run_id: str
    sources: List[dict]
    evidence_ids: List[str]
    entities: List[dict]
    relationships: List[dict]


class CopilotIn(BaseModel):
    workspace_id: str
    investigation_id: Optional[str] = None
    question: str


class MergeIn(BaseModel):
    workspace_id: str
    source_id: str
    target_id: str


class WatchIn(BaseModel):
    workspace_id: str
    target: str


class MonitoringRunIn(BaseModel):
    workspace_id: str
