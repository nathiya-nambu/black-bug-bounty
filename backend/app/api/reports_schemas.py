from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class CreateReportRequest(BaseModel):
    report_format: Literal["markdown", "html"] = "markdown"
    title: str | None = Field(default=None, min_length=3, max_length=255)
    include_unconfirmed: bool = True


class ReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    program_id: uuid.UUID
    job_id: uuid.UUID | None
    generated_by: uuid.UUID | None
    title: str
    report_format: str
    storage_path: str
    sha256_hash: str
    summary_stats: dict[str, Any]
    created_at: datetime
