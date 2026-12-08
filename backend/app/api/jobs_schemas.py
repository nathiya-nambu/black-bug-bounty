from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer


class CreateJobRequest(BaseModel):
    program_id: uuid.UUID
    target_id: uuid.UUID | None = None
    workflow_code: Literal["WF-01", "WF-02", "WF-03", "WF-04", "WF-05", "WF-06", "WF-07", "WF-08", "WF-09", "WF-10", "WF-11", "WF-17"]
    budget_seconds: int = Field(default=600, ge=30, le=3600)
    config: dict[str, Any] = Field(default_factory=dict)


class JobApprovalRequest(BaseModel):
    approved: bool
    reason: str = Field(min_length=5, max_length=500)


class AgentRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    job_step_id: uuid.UUID
    agent_code: str
    status: str
    input_payload: dict[str, Any]
    output_payload: dict[str, Any]
    latency_ms: int | None
    error_message: str | None
    created_at: datetime


class JobStepResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    job_id: uuid.UUID
    step_order: int
    step_name: str
    status: str
    retry_count: int
    started_at: datetime | None
    completed_at: datetime | None
    error_detail: str | None
    agent_runs: list[AgentRunResponse] = Field(default_factory=list)


class JobSummaryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    program_id: uuid.UUID
    target_id: uuid.UUID | None
    workflow_code: str
    status: str
    approval_status: str
    approved_by: uuid.UUID | None
    initiated_by: uuid.UUID | None
    config: dict[str, Any]
    budget_seconds: int

    @field_serializer("config")
    def redact_transient_credentials(self, config: dict[str, Any]) -> dict[str, Any]:
        """Never expose WF-11 session/API credentials in job API responses."""
        if self.workflow_code != "WF-11" or not isinstance(config, dict):
            return config
        safe_config = dict(config)
        for key in ("user_a_headers", "user_b_headers"):
            headers = safe_config.get(key)
            if isinstance(headers, dict):
                safe_config[key] = {str(name): "[REDACTED]" for name in headers}
        if any(key in safe_config for key in ("user_a_headers", "user_b_headers")):
            safe_config["credentials_scrubbed_for_api"] = True
        return safe_config
    started_at: datetime | None
    completed_at: datetime | None
    error_message: str | None
    created_at: datetime


class JobDetailResponse(JobSummaryResponse):
    steps: list[JobStepResponse] = Field(default_factory=list)


class WorkflowCatalogItem(BaseModel):
    workflow_code: str
    name: str
    description: str
    default_execution_mode: str
    requires_target: bool
    requires_human_approval: bool
    step_names: list[str]


class OrchestratorHealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    broker: str
    queue_depth: int
    workers_online: int
    worker_names: list[str]
    jobs_by_status: dict[str, int]
