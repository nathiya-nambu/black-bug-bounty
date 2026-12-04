from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

ProgramAuthStatus = Literal["draft", "verified", "suspended", "expired"]
ScopeRuleType = Literal["include", "exclude"]
ScopeAssetType = Literal["domain", "wildcard", "url_prefix", "ip_cidr", "repository"]
ExecutionMode = Literal[
    "passive_recon",
    "static_analysis",
    "evidence_ingest",
    "active_safe_check",
    "authenticated_check",
]


class CreateProgramRequest(BaseModel):
    name: str = Field(min_length=3, max_length=150)
    platform: str = Field(default="self_hosted", min_length=2, max_length=64)
    program_url: str | None = Field(default=None, max_length=512)
    authorization_reference: str = Field(
        min_length=5,
        max_length=512,
        description="Signed authorization doc ID, bug bounty policy URL, or local lab reference.",
    )
    testing_window_start: datetime | None = None
    testing_window_end: datetime | None = None
    max_requests_per_second: float = Field(default=2.0, gt=0.0, le=100.0)
    allow_private_ips: bool = False
    policy_notes: str | None = None
    prohibited_techniques: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_window(self) -> CreateProgramRequest:
        if (
            self.testing_window_start is not None
            and self.testing_window_end is not None
            and self.testing_window_end <= self.testing_window_start
        ):
            raise ValueError("testing_window_end must be after testing_window_start.")
        return self


class UpdateAuthorizationRequest(BaseModel):
    authorization_status: ProgramAuthStatus
    reason: str = Field(min_length=5, max_length=500)


class CreateScopeRuleRequest(BaseModel):
    rule_type: ScopeRuleType
    asset_type: ScopeAssetType
    raw_pattern: str = Field(min_length=1, max_length=512)
    allowed_modes: list[ExecutionMode] = Field(default_factory=lambda: ["passive_recon"])


class CreateTargetIntakeRequest(BaseModel):
    raw_input: str = Field(min_length=1, max_length=512)
    target_type: Literal["web_domain", "api_endpoint", "repository", "ip_service"] = "web_domain"
    execution_mode: ExecutionMode = "passive_recon"


class ScopeValidateRequest(BaseModel):
    target: str = Field(min_length=1, max_length=512)
    execution_mode: ExecutionMode = "passive_recon"
    human_approved: bool = False
    redirect_location: str | None = Field(
        default=None,
        max_length=1024,
        description="Optional HTTP Location header to validate as a redirect hop from target.",
    )


class ScopeRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    program_id: uuid.UUID
    rule_type: str
    asset_type: str
    raw_pattern: str
    normalized_pattern: str
    allowed_modes: list[str]
    is_active: bool
    created_at: datetime


class TargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    program_id: uuid.UUID
    raw_input: str
    normalized_root: str
    target_type: str
    status: str
    validation_summary: dict[str, Any]
    created_at: datetime


class ProgramResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    platform: str
    program_url: str | None
    authorization_reference: str
    authorization_status: str
    testing_window_start: datetime | None
    testing_window_end: datetime | None
    max_requests_per_second: float
    allow_private_ips: bool
    policy_notes: str | None
    prohibited_techniques: list[str]
    created_by: uuid.UUID | None
    created_at: datetime


class ProgramDetailResponse(ProgramResponse):
    scope_rules: list[ScopeRuleResponse] = Field(default_factory=list)
    targets: list[TargetResponse] = Field(default_factory=list)


class ScopeDecisionResponse(BaseModel):
    allowed: bool
    reason_code: str
    reason_message: str
    normalized_url: str | None = None
    hostname: str | None = None
    matched_rule_id: str | None = None
    matched_pattern: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    effective_max_rps: float = 0.0
    requires_human_approval: bool = False


class AnalyzePolicyRequest(BaseModel):
    policy_text: str = Field(min_length=10, max_length=50000)


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    program_id: uuid.UUID
    target_id: uuid.UUID | None
    asset_type: str
    normalized_value: str
    resolved_ips: list[str]
    http_status: int | None
    tech_stack: dict[str, Any]
    in_scope_verified: bool
    first_seen_at: datetime
    last_seen_at: datetime
