from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AllowlistedToolInfo(BaseModel):
    name: str
    binary: str
    installed: bool
    category: str
    execution_mode: str
    requires_human_approval: bool
    max_timeout_seconds: int
    allowed_flags: list[str]
    description: str


class SarifIngestRequest(BaseModel):
    sarif_payload: dict[str, Any] = Field(description="Valid SARIF 2.1.0 JSON object.")
    source_label: str = Field(default="manual_sarif_upload", min_length=2, max_length=120)


class SarifIngestResponse(BaseModel):
    program_id: uuid.UUID
    artifact_sha256: str
    artifact_path: str
    total_parsed: int
    findings_created: int
    findings_deduplicated: int


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    program_id: uuid.UUID
    title: str
    description: str
    severity: str
    status: str
    owasp_category: str | None
    fingerprint_hash: str
    cvss_score: float | None
    confidence: float
    impact: str | None
    remediation: str | None
    validation_limitations: str | None
    created_at: datetime
