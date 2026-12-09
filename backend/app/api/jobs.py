from __future__ import annotations

import asyncio
import hashlib
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import desc, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.jobs_schemas import (
    CreateJobRequest,
    JobApprovalRequest,
    JobDetailResponse,
    JobSummaryResponse,
    OrchestratorHealthResponse,
    WorkflowCatalogItem,
)
from app.core.audit import write_audit_log
from app.core.deps import get_current_user, require_roles
from app.core.exceptions import AppError
from app.core.redis_client import get_redis
from app.core.wf11_credentials import encrypt_wf11_credentials
from app.db.models import Job, JobStep, Program, Target, User
from app.db.session import get_async_db
from app.orchestrator.celery_app import celery_app
from app.orchestrator.tasks import execute_job
from app.orchestrator.workflows import WORKFLOW_REGISTRY, get_workflow_definition

router = APIRouter(prefix="/api/v1", tags=["Jobs & Orchestrator"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def dispatch_job_execution(job_id: str) -> str:
    """Dispatches a job onto the Celery Redis broker and returns the task ID."""
    async_result = execute_job.delay(job_id)
    return str(async_result.id)


async def _load_job_detail(db: AsyncSession, job_id: uuid.UUID) -> Job:
    stmt = (
        select(Job)
        .where(Job.id == job_id)
        .options(selectinload(Job.steps).selectinload(JobStep.agent_runs))
    )
    job = (await db.execute(stmt)).scalar_one_or_none()
    if job is None:
        raise AppError(
            message="Job not found.",
            code="job_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    job.steps.sort(key=lambda s: s.step_order)
    return job


@router.get(
    "/workflows",
    response_model=list[WorkflowCatalogItem],
    summary="List available automation workflows registered in Agent 00",
)
async def list_workflows(_user: User = Depends(get_current_user)) -> list[WorkflowCatalogItem]:
    return [
        WorkflowCatalogItem(
            workflow_code=wf.workflow_code,
            name=wf.name,
            description=wf.description,
            default_execution_mode=wf.default_execution_mode,
            requires_target=wf.requires_target,
            requires_human_approval=wf.requires_human_approval,
            step_names=[s.step_name for s in wf.steps],
        )
        for wf in WORKFLOW_REGISTRY.values()
    ]


@router.post(
    "/jobs",
    response_model=JobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create and queue an orchestrated workflow job (or hold for human approval)",
)
async def create_job(
    payload: CreateJobRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> JobDetailResponse:
    workflow = get_workflow_definition(payload.workflow_code)
    if workflow is None:
        raise AppError(
            message=f"Unsupported workflow code '{payload.workflow_code}'.",
            code="unknown_workflow",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )

    program = await db.get(Program, payload.program_id)
    if program is None:
        raise AppError(
            message="Program not found.",
            code="program_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    if workflow.requires_target and payload.target_id is None:
        raise AppError(
            message=f"Workflow '{workflow.workflow_code}' requires a target_id.",
            code="target_required",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )

    if payload.target_id is not None:
        target = await db.get(Target, payload.target_id)
        if target is None or target.program_id != program.id:
            raise AppError(
                message="Target not found under the specified program.",
                code="target_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

    # Database advisory lock serializes duplicate checks for a program/target/workflow
    # key across API workers. The existing SELECT alone races under concurrent POSTs.
    target_key = str(payload.target_id or "none")
    lock_key = f"{program.id}:{target_key}:{workflow.workflow_code}"
    lock_hash = int.from_bytes(hashlib.sha256(lock_key.encode()).digest()[:8], "big", signed=True)
    await db.execute(text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": lock_hash})

    dup_stmt = select(Job).where(
        Job.program_id == payload.program_id,
        Job.target_id == payload.target_id,
        Job.workflow_code == workflow.workflow_code,
        Job.status.in_(("queued", "awaiting_approval", "running")),
    )
    existing_active = (await db.execute(dup_stmt)).scalar_one_or_none()
    if existing_active is not None:
        raise AppError(
            message="An active job for this program, target, and workflow is already in progress.",
            code="duplicate_active_job",
            status_code=status.HTTP_409_CONFLICT,
            details={"existing_job_id": str(existing_active.id)},
        )

    initial_status = "awaiting_approval" if workflow.requires_human_approval else "queued"
    initial_approval = "pending" if workflow.requires_human_approval else "not_required"

    merged_config = dict(payload.config)
    merged_config.setdefault("execution_mode", workflow.default_execution_mode)
    if workflow.workflow_code == "WF-11":
        try:
            merged_config = encrypt_wf11_credentials(merged_config)
        except ValueError as exc:
            raise AppError(
                message=str(exc),
                code="wf11_credentials_invalid",
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            ) from exc

    job = Job(
        program_id=program.id,
        target_id=payload.target_id,
        workflow_code=workflow.workflow_code,
        status=initial_status,
        approval_status=initial_approval,
        initiated_by=user.id,
        config=merged_config,
        budget_seconds=payload.budget_seconds,
    )
    db.add(job)
    await db.flush()

    for spec in workflow.steps:
        db.add(
            JobStep(
                job_id=job.id,
                step_order=spec.step_order,
                step_name=spec.step_name,
                status="pending",
            )
        )

    await write_audit_log(
        db,
        action="job.created",
        resource_type="job",
        resource_id=str(job.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={
            "program_id": str(program.id),
            "target_id": str(payload.target_id) if payload.target_id else None,
            "workflow_code": workflow.workflow_code,
            "initial_status": initial_status,
        },
    )
    await db.commit()

    if initial_status == "queued":
        dispatch_job_execution(str(job.id))

    loaded = await _load_job_detail(db, job.id)
    return JobDetailResponse.model_validate(loaded)


@router.get(
    "/jobs",
    response_model=list[JobSummaryResponse],
    summary="List workflow jobs with optional filters",
)
async def list_jobs(
    program_id: uuid.UUID | None = Query(default=None),
    job_status: str | None = Query(default=None, alias="status"),
    workflow_code: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> list[JobSummaryResponse]:
    stmt = select(Job).order_by(desc(Job.created_at)).limit(limit)
    if program_id:
        stmt = stmt.where(Job.program_id == program_id)
    if job_status:
        stmt = stmt.where(Job.status == job_status)
    if workflow_code:
        stmt = stmt.where(Job.workflow_code == workflow_code.upper())
    rows = (await db.execute(stmt)).scalars().all()
    return [JobSummaryResponse.model_validate(r) for r in rows]


@router.get(
    "/jobs/{job_id}",
    response_model=JobDetailResponse,
    summary="Inspect job status, step history, and agent runs",
)
async def get_job(
    job_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> JobDetailResponse:
    job = await _load_job_detail(db, job_id)
    return JobDetailResponse.model_validate(job)


@router.post(
    "/jobs/{job_id}/approve",
    response_model=JobDetailResponse,
    summary="Approve or deny an active workflow job awaiting human approval (admin only)",
)
async def approve_or_deny_job(
    job_id: uuid.UUID,
    payload: JobApprovalRequest,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_async_db),
) -> JobDetailResponse:
    now = datetime.now(timezone.utc)

    values = {
        "approved_by": admin.id,
        "approval_status": "approved" if payload.approved else "denied",
        "status": "queued" if payload.approved else "cancelled",
    }

    if not payload.approved:
        values["completed_at"] = now
        values["error_message"] = f"Denied by administrator: {payload.reason}"

    result = await db.execute(
        update(Job)
        .where(
            Job.id == job_id,
            Job.status == "awaiting_approval",
            Job.approval_status == "pending",
        )
        .values(**values)
        .returning(Job.id)
        .execution_options(synchronize_session="fetch")
    )

    transitioned_job_id = result.scalar_one_or_none()

    if transitioned_job_id is None:
        await db.rollback()

        existing = await db.get(Job, job_id)
        if existing is None:
            raise AppError(
                message="Job not found.",
                code="job_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )

        raise AppError(
            message=f"Job is not awaiting approval (current status: '{existing.status}').",
            code="job_not_awaiting_approval",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    await write_audit_log(
        db,
        action="job.approval_updated",
        resource_type="job",
        resource_id=str(transitioned_job_id),
        user_id=admin.id,
        source_ip=_client_ip(request),
        details={"approved": payload.approved, "reason": payload.reason},
    )

    await db.commit()

    if payload.approved:
        dispatch_job_execution(str(transitioned_job_id))

    refreshed = await _load_job_detail(db, transitioned_job_id)
    return JobDetailResponse.model_validate(refreshed)

@router.post(
    "/jobs/{job_id}/cancel",
    response_model=JobDetailResponse,
    summary="Cancel a queued or approval-pending job",
)
async def cancel_job(
    job_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> JobDetailResponse:
    # Use a conditional UPDATE as the state transition's compare-and-set.
    # A prior read followed by ORM mutation allowed approval/dispatch to race
    # with cancellation and overwrite a newer job state.
    now = datetime.now(timezone.utc)
    result = await db.execute(
        update(Job)
        .where(
            Job.id == job_id,
            Job.status.in_(("queued", "awaiting_approval")),
        )
        .values(
            status="cancelled",
            completed_at=now,
            error_message=f"Cancelled by {user.username}.",
        )
        .returning(Job.id)
        .execution_options(synchronize_session="fetch")
    )
    cancelled_job_id = result.scalar_one_or_none()

    if cancelled_job_id is None:
        await db.rollback()
        existing = await db.get(Job, job_id)
        if existing is None:
            raise AppError(
                message="Job not found.",
                code="job_not_found",
                status_code=status.HTTP_404_NOT_FOUND,
            )
        raise AppError(
            message=(
                "Only queued or awaiting_approval jobs can be cancelled "
                f"(current: '{existing.status}')."
            ),
            code="job_cannot_be_cancelled",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    await write_audit_log(
        db,
        action="job.cancelled",
        resource_type="job",
        resource_id=str(cancelled_job_id),
        user_id=user.id,
        source_ip=_client_ip(request),
    )
    await db.commit()
    refreshed = await _load_job_detail(db, cancelled_job_id)
    return JobDetailResponse.model_validate(refreshed)


@router.post(
    "/jobs/{job_id}/resume",
    response_model=JobDetailResponse,
    summary="Agent 12: Resume a failed job from its first incomplete step without duplicating completed work",
)
async def resume_failed_job(
    job_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> JobDetailResponse:
    # Atomic compare-and-set prevents two simultaneous resume requests from
    # resetting and dispatching the same failed job twice.
    transition = await db.execute(
        update(Job)
        .where(Job.id == job_id, Job.status == "failed")
        .values(
            status="queued",
            started_at=None,
            completed_at=None,
            error_message=None,
        )
        .returning(Job.id)
        .execution_options(synchronize_session="fetch")
    )
    resumed_id = transition.scalar_one_or_none()
    if resumed_id is None:
        await db.rollback()
        existing = await _load_job_detail(db, job_id)
        raise AppError(
            message=f"Only failed jobs can be resumed (current status: '{existing.status}').",
            code="job_not_resumable",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    job = await _load_job_detail(db, resumed_id)

    reset_steps: list[str] = []
    for step in job.steps:
        if step.status in ("failed", "retrying", "running"):
            step.status = "pending"
            step.retry_count = 0
            step.error_detail = None
            step.completed_at = None
            reset_steps.append(step.step_name)

    await write_audit_log(
        db,
        action="job.resumed",
        resource_type="job",
        resource_id=str(job.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={"reset_steps": reset_steps},
    )
    await db.commit()

    dispatch_job_execution(str(job.id))

    refreshed = await _load_job_detail(db, job.id)
    return JobDetailResponse.model_validate(refreshed)


@router.get(
    "/orchestrator/health",
    response_model=OrchestratorHealthResponse,
    summary="WF-10: Monitor Redis queue depth, live Celery workers, and job status counts",
)
async def orchestrator_health(
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> OrchestratorHealthResponse:
    async with get_redis() as r:
        queue_depth = int(await r.llen("celery"))

    counts_stmt = select(Job.status, func.count(Job.id)).group_by(Job.status)
    rows = (await db.execute(counts_stmt)).all()
    jobs_by_status = {str(status_val): int(cnt) for status_val, cnt in rows}

    # Run blocking Celery inspect ping off the FastAPI async event loop
    ping_reply = await asyncio.to_thread(celery_app.control.ping, timeout=1.5)
    worker_names = [next(iter(item.keys())) for item in (ping_reply or []) if item]

    return OrchestratorHealthResponse(
        status="ok" if worker_names else "degraded",
        broker="redis",
        queue_depth=queue_depth,
        workers_online=len(worker_names),
        worker_names=worker_names,
        jobs_by_status=jobs_by_status,
    )
