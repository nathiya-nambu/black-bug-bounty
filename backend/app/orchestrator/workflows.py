from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.agents.passive_recon import run_passive_recon
from app.db.models import Job, Program, Target
from app.orchestrator.contracts import AgentInput, AgentOutput, StepSpec, WorkflowDefinition
from app.orchestrator.recovery import (
    PermanentWorkflowError,
    TransientWorkflowError,
    mark_stale_running_jobs,
)
from app.scope_engine.dns_ssrf import DnsResolverFunc
from app.scope_engine.normalizer import normalize_target_url
from app.scope_engine.service import build_scope_guardian_for_program

StepHandler = Callable[[Session, Job, AgentInput, DnsResolverFunc | None], AgentOutput]

WORKFLOW_REGISTRY: dict[str, WorkflowDefinition] = {
    "WF-01": WorkflowDefinition(
        workflow_code="WF-01",
        name="Scope Validation Workflow",
        description="Validates program authorization, scope rules, DNS safety, and SSRF controls via Agent 02.",
        default_execution_mode="passive_recon",
        requires_target=True,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_02_scope_validation",
                agent_code="agent_02_scope_guardian",
                description="Run deterministic fail-closed Scope Guardian checks on target.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Aggregate validated scope policy and generate final job summary.",
            ),
        ),
    ),
    "WF-02": WorkflowDefinition(
        workflow_code="WF-02",
        name="Passive Reconnaissance Workflow",
        description="Validates scope via Agent 02, then collects public DNS and CT subdomains via Agent 03.",
        default_execution_mode="passive_recon",
        requires_target=True,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_02_scope_validation",
                agent_code="agent_02_scope_guardian",
                description="Verify target authorization, scope rules, and SSRF safety before recon.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_03_passive_recon",
                agent_code="agent_03_passive_recon",
                description="Collect public DNS records and CT subdomains; persist verified in-scope assets.",
            ),
            StepSpec(
                step_order=3,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize discovered assets, filtered out-of-scope hosts, and warnings.",
            ),
        ),
    ),
    "WF-06": WorkflowDefinition(
        workflow_code="WF-06",
        name="Approval-Gated Validation Pre-Flight",
        description="Requires explicit administrator approval before verifying active-check scope authorization.",
        default_execution_mode="active_safe_check",
        requires_target=True,
        requires_human_approval=True,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_00_approval_verification",
                agent_code="agent_00_orchestrator",
                description="Fail-closed verification that an administrator approved this active workflow.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_02_scope_validation",
                agent_code="agent_02_scope_guardian",
                description="Validate target against active_safe_check scope rules and SSRF guard.",
            ),
            StepSpec(
                step_order=3,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Record approved pre-flight validation readiness summary.",
            ),
        ),
    ),
    "WF-10": WorkflowDefinition(
        workflow_code="WF-10",
        name="Recovery & Stale-Job Sweep",
        description="Runs Agent 12 recovery checks to detect and safely terminate budget-expired jobs.",
        default_execution_mode="passive_recon",
        requires_target=False,
        requires_human_approval=False,
        steps=(
            StepSpec(
                step_order=1,
                step_name="agent_12_stale_job_scan",
                agent_code="agent_12_workflow_recovery",
                description="Scan PostgreSQL for running jobs past budget_seconds and mark them failed.",
            ),
            StepSpec(
                step_order=2,
                step_name="agent_00_execution_summary",
                agent_code="agent_00_orchestrator",
                description="Summarize recovery sweep counts and operational status.",
            ),
        ),
    ),
}


def get_workflow_definition(workflow_code: str) -> WorkflowDefinition | None:
    return WORKFLOW_REGISTRY.get(workflow_code.upper())


def _step_approval_verification(
    _db: Session,
    job: Job,
    agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    if job.approval_status != "approved" or job.approved_by is None or not agent_input.human_approved:
        raise PermanentWorkflowError(
            "approval_required",
            "Active workflow cannot run without explicit administrator approval.",
        )
    return AgentOutput(
        agent_code="agent_00_orchestrator",
        status="succeeded",
        summary="Administrator approval verified.",
        data={
            "approval_status": job.approval_status,
            "approved_by": str(job.approved_by),
        },
    )


def _step_scope_validation(
    db: Session,
    job: Job,
    agent_input: AgentInput,
    resolver: DnsResolverFunc | None,
) -> AgentOutput:
    if job.target_id is None:
        raise PermanentWorkflowError(
            "missing_target",
            "Scope validation requires an associated target_id.",
        )

    stmt = (
        select(Program)
        .where(Program.id == job.program_id)
        .options(selectinload(Program.scope_rules))
    )
    program = db.execute(stmt).scalar_one_or_none()
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")

    target = db.get(Target, job.target_id)
    if target is None or target.program_id != program.id:
        raise PermanentWorkflowError("target_not_found", "Associated target no longer exists.")

    guardian = build_scope_guardian_for_program(program, resolver=resolver)
    decision = guardian.evaluate(
        target.raw_input,
        execution_mode=agent_input.execution_mode,
        human_approved=agent_input.human_approved,
        check_dns=True,
    )

    if decision.reason_code == "dns_timeout":
        raise TransientWorkflowError("dns_timeout", decision.reason_message)

    if not decision.allowed:
        raise PermanentWorkflowError(
            "scope_denied",
            f"Scope Guardian denied target '{target.raw_input}' ({decision.reason_code}): "
            f"{decision.reason_message}",
        )

    return AgentOutput(
        agent_code="agent_02_scope_guardian",
        status="succeeded",
        summary=decision.reason_message,
        data={
            "allowed": decision.allowed,
            "reason_code": decision.reason_code,
            "normalized_url": decision.normalized_url,
            "hostname": decision.hostname,
            "matched_rule_id": decision.matched_rule_id,
            "matched_pattern": decision.matched_pattern,
            "resolved_ips": decision.resolved_ips,
            "effective_max_rps": decision.effective_max_rps,
        },
    )


def _step_passive_recon(
    db: Session,
    job: Job,
    _agent_input: AgentInput,
    resolver: DnsResolverFunc | None,
) -> AgentOutput:
    if job.target_id is None:
        raise PermanentWorkflowError("missing_target", "Passive recon requires an associated target_id.")

    stmt = (
        select(Program)
        .where(Program.id == job.program_id)
        .options(selectinload(Program.scope_rules))
    )
    program = db.execute(stmt).scalar_one_or_none()
    if program is None:
        raise PermanentWorkflowError("program_not_found", "Associated program no longer exists.")

    target = db.get(Target, job.target_id)
    if target is None or target.program_id != program.id:
        raise PermanentWorkflowError("target_not_found", "Associated target no longer exists.")

    normalized = normalize_target_url(target.raw_input)
    if normalized.is_ip_literal:
        raise PermanentWorkflowError(
            "ip_literal_not_supported_for_passive_dns",
            "Passive DNS/CT subdomain enumeration requires a domain hostname, not an IP literal.",
        )

    summary = run_passive_recon(
        db,
        program=program,
        target=target,
        root_hostname=normalized.hostname,
        resolver=resolver,
    )
    return AgentOutput(
        agent_code="agent_03_passive_recon",
        status="succeeded",
        summary=(
            f"Passive recon on {summary.root_domain}: saved {summary.in_scope_assets_saved} new "
            f"asset(s), updated {summary.in_scope_assets_updated}, filtered {summary.filtered_out_of_scope} out-of-scope."
        ),
        data=summary.model_dump(mode="json"),
        warnings=summary.warnings,
    )


def _step_stale_job_scan(
    db: Session,
    job: Job,
    _agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    recovered_ids = mark_stale_running_jobs(db, exclude_job_id=str(job.id))
    return AgentOutput(
        agent_code="agent_12_workflow_recovery",
        status="succeeded",
        summary=f"Recovery sweep inspected running jobs; recovered {len(recovered_ids)} stale job(s).",
        data={
            "recovered_count": len(recovered_ids),
            "recovered_job_ids": recovered_ids,
        },
    )


def _step_execution_summary(
    _db: Session,
    job: Job,
    agent_input: AgentInput,
    _resolver: DnsResolverFunc | None,
) -> AgentOutput:
    prior_steps: dict[str, Any] = agent_input.context.get("prior_outputs", {})
    return AgentOutput(
        agent_code="agent_00_orchestrator",
        status="succeeded",
        summary=(
            f"Workflow {job.workflow_code} completed cleanly across "
            f"{len(prior_steps) + 1} stage(s)."
        ),
        data={
            "workflow_code": job.workflow_code,
            "program_id": str(job.program_id),
            "target_id": str(job.target_id) if job.target_id else None,
            "completed_prior_steps": sorted(prior_steps.keys()),
        },
    )


STEP_HANDLERS: dict[str, StepHandler] = {
    "agent_00_approval_verification": _step_approval_verification,
    "agent_02_scope_validation": _step_scope_validation,
    "agent_03_passive_recon": _step_passive_recon,
    "agent_12_stale_job_scan": _step_stale_job_scan,
    "agent_00_execution_summary": _step_execution_summary,
}


def validate_uuid(raw_id: str) -> uuid.UUID:
    return uuid.UUID(str(raw_id))
