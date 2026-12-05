from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

HumanFindingStatus = Literal[
    "hypothesis",
    "needs_review",
    "confirmed",
    "false_positive",
    "duplicate",
    "remediated",
]
SeverityLevel = Literal["info", "low", "medium", "high", "critical"]


class LLMHealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    provider: str
    base_url: str
    default_model: str
    default_model_available: bool
    installed_models: list[str] = Field(default_factory=list)
    latency_ms: int
    detail: str | None = None


class FindingDetailResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    program_id: uuid.UUID
    fingerprint_hash: str
    title: str
    owasp_category: str | None
    status: str
    severity: str
    cvss_vector: str | None
    cvss_score: float | None
    confidence: float
    description: str
    impact: str | None
    remediation: str | None
    validation_limitations: str | None
    created_at: datetime


class TriageActionResponse(BaseModel):
    finding: FindingDetailResponse
    used_fallback: bool
    provider: str
    model_name: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: int
    rationale: str
    warnings: list[str] = Field(default_factory=list)


class HumanReviewRequest(BaseModel):
    status: HumanFindingStatus
    severity: SeverityLevel | None = None
    reason: str = Field(min_length=5, max_length=500)


class ModelUsageItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    agent_run_id: uuid.UUID | None
    provider: str
    model_name: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: int
    is_local: bool
    status: str
    created_at: datetime


class ModelUsageSummaryResponse(BaseModel):
    total_calls: int
    total_prompt_tokens: int
    total_completion_tokens: int
    avg_latency_ms: float
    recent_calls: list[ModelUsageItem] = Field(default_factory=list)
