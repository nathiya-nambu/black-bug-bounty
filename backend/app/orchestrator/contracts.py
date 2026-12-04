from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, Field


class AgentInput(BaseModel):
    job_id: str
    job_step_id: str
    program_id: str
    target_id: str | None = None
    workflow_code: str
    execution_mode: str = "passive_recon"
    human_approved: bool = False
    context: dict[str, Any] = Field(default_factory=dict)


class AgentOutput(BaseModel):
    agent_code: str
    status: Literal["succeeded", "failed"] = "succeeded"
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


@dataclass(frozen=True)
class StepSpec:
    step_order: int
    step_name: str
    agent_code: str
    description: str


@dataclass(frozen=True)
class WorkflowDefinition:
    workflow_code: str
    name: str
    description: str
    default_execution_mode: str
    requires_target: bool
    requires_human_approval: bool
    steps: tuple[StepSpec, ...]
