from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.config import settings
from app.db.models import Job


class WorkflowError(Exception):
    """Base error raised by workflow steps with structured machine-readable codes."""

    def __init__(self, error_code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.retryable = retryable


class TransientWorkflowError(WorkflowError):
    """Retryable failure (e.g., temporary network/DNS timeout or upstream rate limit)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(error_code=error_code, message=message, retryable=True)


class PermanentWorkflowError(WorkflowError):
    """Non-retryable failure (e.g., scope denied, approval missing, invalid config)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(error_code=error_code, message=message, retryable=False)


@dataclass(frozen=True)
class RecoveryDecision:
    should_retry: bool
    backoff_seconds: int
    category: str  # "transient" | "permanent" | "retry_exhausted"
    error_code: str
    remediation: str


_REMEDIATION_HINTS: dict[str, str] = {
    "scope_denied": "Verify program authorization status is 'verified' and the target matches an active include rule without hitting exclusions or SSRF blocks.",
    "approval_required": "Have an administrator approve this job via POST /api/v1/jobs/{job_id}/approve before executing active workflows.",
    "budget_exceeded": "Increase job budget_seconds or split the target into smaller workflow runs, then resume the job.",
    "dns_timeout": "Check local DNS resolver connectivity in Kali/Docker and retry once DNS responds normally.",
    "tool_timeout": "Verify target responsiveness and adjust tool timeout/rate limits before resuming.",
    "transient_network_error": "Temporary connectivity failure detected; safe automatic retry with exponential backoff.",
}


def classify_failure(
    exc: Exception,
    *,
    current_retry_count: int,
    max_retries: int | None = None,
) -> RecoveryDecision:
    """Agent 12: Deterministic failure classifier preventing infinite retry loops."""
    retry_limit = (
        max_retries if max_retries is not None else settings.orchestrator_max_step_retries
    )

    if isinstance(exc, PermanentWorkflowError):
        remediation = _REMEDIATION_HINTS.get(
            exc.error_code,
            "Fix the underlying policy, authorization, or input issue before creating or resuming the job.",
        )
        return RecoveryDecision(
            should_retry=False,
            backoff_seconds=0,
            category="permanent",
            error_code=exc.error_code,
            remediation=remediation,
        )

    is_transient = isinstance(exc, (TransientWorkflowError, TimeoutError, ConnectionError))
    error_code = (
        exc.error_code
        if isinstance(exc, WorkflowError)
        else ("transient_network_error" if is_transient else "unexpected_step_error")
    )

    if is_transient:
        if current_retry_count < retry_limit:
            backoff = min(60, 2 ** (current_retry_count + 1))  # 2s, 4s, 8s ... capped at 60s
            return RecoveryDecision(
                should_retry=True,
                backoff_seconds=backoff,
                category="transient",
                error_code=error_code,
                remediation=_REMEDIATION_HINTS.get(
                    error_code,
                    "Transient failure; Agent 12 scheduled a bounded exponential backoff retry.",
                ),
            )
        return RecoveryDecision(
            should_retry=False,
            backoff_seconds=0,
            category="retry_exhausted",
            error_code=error_code,
            remediation=(
                f"Maximum retry ceiling ({retry_limit}) reached for '{error_code}'. "
                "Inspect worker logs, resolve the underlying cause, and call POST /api/v1/jobs/{job_id}/resume."
            ),
        )

    return RecoveryDecision(
        should_retry=False,
        backoff_seconds=0,
        category="permanent",
        error_code=error_code,
        remediation="Inspect backend/worker structured logs for the exception trace before resuming.",
    )


def mark_stale_running_jobs(
    db: Session,
    *,
    now_utc: datetime | None = None,
    exclude_job_id: str | None = None,
) -> list[str]:
    """Agent 12: Marks running jobs that exceeded their budget_seconds deadline as failed."""
    now = now_utc or datetime.now(timezone.utc)
    stmt = (
        select(Job)
        .where(Job.status == "running")
        .options(selectinload(Job.steps))
    )
    running_jobs = list(db.execute(stmt).scalars().all())
    recovered_ids: list[str] = []

    for job in running_jobs:
        if exclude_job_id and str(job.id) == exclude_job_id:
            continue
        if job.started_at is None:
            continue
        deadline = job.started_at + timedelta(seconds=job.budget_seconds)
        if now <= deadline:
            continue

        for step in job.steps:
            if step.status in ("running", "retrying"):
                step.status = "failed"
                step.completed_at = now
                step.error_detail = (
                    "Marked failed by Agent 12: job exceeded budget_seconds without completing."
                )

        job.status = "failed"
        job.completed_at = now
        job.error_message = (
            f"[budget_exceeded] Job exceeded budget of {job.budget_seconds}s. "
            f"{_REMEDIATION_HINTS['budget_exceeded']}"
        )
        recovered_ids.append(str(job.id))

    if recovered_ids:
        db.flush()
    return recovered_ids
