from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class KnowledgeStatsResponse(BaseModel):
    total_chunks: int
    by_corpus: dict[str, int]
    by_roe_tier: dict[str, int]
    top_vuln_classes: dict[str, int]


class KnowledgeSearchHit(BaseModel):
    id: str
    source_corpus: str
    skill_name: str
    section_heading: str
    vuln_class: str
    roe_tier: str
    tech_tags: list[str]
    excerpt: str
    rank_score: float


class CoverageEntryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    program_id: uuid.UUID
    asset_id: uuid.UUID | None
    endpoint_id: uuid.UUID | None
    vuln_class: str
    playbook_skill: str
    owasp_2025_category: str | None
    status: str
    priority: str
    matched_tech_tags: list[str]
    notes: str | None
    last_tested_at: datetime | None
    created_at: datetime


class UpdateCoverageRequest(BaseModel):
    status: Literal["planned", "in_progress", "tested_clean", "finding_flagged", "not_applicable"]
    notes: str | None = Field(default=None, max_length=2000)


class ScopeImportRequest(BaseModel):
    raw_payload: str = Field(min_length=3, max_length=250_000)
    format_hint: Literal["auto", "hackerone_json", "hackerone_csv", "text_lines"] = "auto"


class ScopeImportResponse(BaseModel):
    program_id: uuid.UUID
    rules_created: int
    rules_deduplicated: int
    skipped: list[str]
    authorization_status: str
