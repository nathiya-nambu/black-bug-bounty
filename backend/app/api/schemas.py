from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class DependencyStatus(BaseModel):
    status: Literal["ok", "error"]
    latency_ms: float
    detail: str | None = None


class LivenessResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str
    timestamp_utc: datetime


class ReadinessResponse(BaseModel):
    status: Literal["ready", "degraded"]
    service: str
    version: str
    timestamp_utc: datetime
    dependencies: dict[str, DependencyStatus]


class SystemInfoResponse(BaseModel):
    service: str
    version: str
    environment: str
    scope_defaults: dict[str, object] = Field(default_factory=dict)
    implemented_phases: list[str]
