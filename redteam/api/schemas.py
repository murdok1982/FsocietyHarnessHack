"""Modelos Pydantic de la API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    role: Literal["admin", "user"] = "user"
    tenant_id: str = Field(default="default", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    expires_at: datetime | None = None


class UserOut(BaseModel):
    id: str
    username: str
    role: str
    tenant_id: str = "default"
    active: bool
    created_at: str
    expires_at: str | None = None
    revoked_at: str | None = None


class UserCreated(UserOut):
    api_key: str


class ScopeOut(BaseModel):
    engagement: str
    authorized_until: str
    targets: list[str]
    signed: bool


class MissionCreate(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    mode: Literal["simulation", "live"] = "simulation"
    attack_profile: str = Field(default="full_kill_chain", max_length=80)
    ports: str = Field(default="top-1000", max_length=80)


class MissionOut(BaseModel):
    id: str
    owner_id: str
    target: str
    mode: str
    profile: str
    status: str
    report_path: str | None
    result: dict[str, Any] | None
    error: str | None
    created_at: str
    updated_at: str


class EventOut(BaseModel):
    id: int
    event_id: str
    correlation_id: str
    topic: str
    type: str
    source: str
    payload: dict[str, Any]
    timestamp: str


class HealthOut(BaseModel):
    status: str
    version: str
    ready: bool = True
    checks: dict[str, str] = Field(default_factory=dict)
