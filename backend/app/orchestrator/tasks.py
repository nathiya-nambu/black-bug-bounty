from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import redis
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.db.models import AgentRun, AuditLog, Job, JobStep
from app.db.session import SyncSessionLocal
from app.orchestrator.celery_app import celery_app
from app.orchestrator.contracts import AgentInput, AgentOutput
from app.orchestrator.recovery import (
    PermanentWorkflowError,
    classify_failure,
)
from app.orchestrator.workflows import STEP_HANDLERS, StepHandler, get_workflow_definition
from app.scope_engine.dns_ssrf import DnsResolverFunc

logger = logging.getLogger("bbb.orchestrator")


def _acquire_job_lock(job_id: str, ttl_seconds: int) -> tuple[redis.Redis, str] | None:
    client = redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        password=settings.redis_password,
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    lock_token = uuid.uuid4().hex
    acquired = client.set(f"bbb:lock:job:{job_id}", lock_token, nx=True, ex=max(60, ttl_seconds))
    if not acquired:
        client.close()
        return None
    return client, lock_token


def _release_job_lock(lock_handle: tuple[redis.Redis, str] | None, job_id: str) -> None:
    if lock_handle is None:
        return
    client, token = lock_handle
    key = f"bbb:lock:job:{job_id}"
    try:
        # Release only if we still own the lock token
        current = client.get(key)
        if current == token:
            client.delete(key)
    finally:
        client.close()


def _write_sync_audit(
    db,
    *,
    action: str,
    job: Job,
    details: dict[str, Any],
) -> None:
    db.add(
        AuditLog(
            user_id=job.initiated_by,
            actor_type="orchestrator",
            action=action,
            resource_type="job",
            resource_id=str(job.id),
            details=details,
        )
    )


def run_job_orchestration(
    job_id: str,
    *,
    resolver: DnsResolverFunc | None = None,
    custom_handlers: dict[str, StepHandler] | None = None,
    max_retries: int | None = None,
) -> dict[str, Any]:
    """Agent 00 core state-machine runner. Safe to invoke from Celery or integration tests."""
    parsed_job_id = uuid.UUID(str(job_id))
    handlers = dict(STEP_HANDLERS)
    if custom_handlers:
        handlers.update(custom_handlers)

    lock_handle: tuple[redis.Redis, str] | None = None

    with SyncSessionLocal() as db:
        stmt = (
            select(Job)
            .where(Job.id == parsed_job_id)
            .options(selectinload(Job.steps).selectinload(JobStep.agent_runs))
        )
        job = db.execute(stmt).scalar_one_or_none()
        if job is None:
            return {"job_id": job_id, "status": "not_found"}

        if job.status in ("completed", "cancelled"):
            return {"job_id": job_id, "status": job.status, "skipped": True}

        if job.status == "awaiting_approval" or job.approval_status == "pending":
            return {
                "job_id": job_id,
                "status": "awaiting_approval",
                "reason": "human_approval_pending",
            }

        if job.approval_status == "denied":
            job.status = "cancelled"
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
            return {"job_id": job_id, "status": "cancelled", "reason": "approval_denied"}

        workflow = get_workflow_definition(job.workflow_code)
        if workflow is None:
            job.status = "failed"
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = f"Unsupported workflow code: {job.workflow_code}"
            db.commit()
            return {"job_id": job_id, "status": "failed", "error": job.error_message}

        lock_handle = _acquire_job_lock(job_id, ttl_seconds=job.budget_seconds + 60)
        if lock_handle is None:
            return {"job_id": job_id, "status": "locked_duplicate_prevented"}

        try:
            now = datetime.now(timezone.utc)
            if job.started_at is None:
                job.started_at = now
            job.status = "running"
            job.error_message = None
            db.commit()

            deadline = job.started_at + timedelta(seconds=job.budget_seconds)
            ordered_steps = sorted(job.steps, key=lambda s: s.step_order)
            step_agent_map = {s.step_name: s.agent_code for s in workflow.steps}

            # Rehydrate prior completed outputs so resumed jobs never duplicate finished steps
            prior_outputs: dict[str, Any] = {}
            for step in ordered_steps:
                if step.status == "completed":
                    succeeded_runs = [r for r in step.agent_runs if r.status == "succeeded"]
                    if succeeded_runs:
                        prior_outputs[step.step_name] = succeeded_runs[-1].output_payload

            execution_mode = str(
                (job.config or {}).get("execution_mode", workflow.default_execution_mode)
            )
            human_approved = job.approval_status == "approved"

            for step in ordered_steps:
                if step.status in ("completed", "skipped"):
                    continue

                if datetime.now(timezone.utc) > deadline:
                    exc = PermanentWorkflowError(
                        "budget_exceeded",
                        f"Job exceeded execution budget of {job.budget_seconds}s before step '{step.step_name}'.",
                    )
                    decision = classify_failure(exc, current_retry_count=step.retry_count, max_retries=max_retries)
                    step.status = "failed"
                    step.completed_at = datetime.now(timezone.utc)
                    step.error_detail = f"[{decision.error_code}] {exc.message} | Remediation: {decision.remediation}"
                    job.status = "failed"
                    job.completed_at = datetime.now(timezone.utc)
                    job.error_message = step.error_detail
                    _write_sync_audit(
                        db,
                        action="job.failed",
                        job=job,
                        details={"step": step.step_name, "error_code": decision.error_code},
                    )
                    db.commit()
                    return {
                        "job_id": job_id,
                        "status": "failed",
                        "error_code": decision.error_code,
                        "should_retry": False,
                    }

                agent_code = step_agent_map.get(step.step_name, "agent_00_orchestrator")
                handler = handlers.get(step.step_name)
                if handler is None:
                    raise PermanentWorkflowError(
                        "unknown_step_handler",
                        f"No registered handler for step '{step.step_name}'.",
                    )

                step.status = "running"
                step.started_at = datetime.now(timezone.utc)
                step.error_detail = None

                agent_input = AgentInput(
                    job_id=str(job.id),
                    job_step_id=str(step.id),
                    program_id=str(job.program_id),
                    target_id=str(job.target_id) if job.target_id else None,
                    workflow_code=job.workflow_code,
                    execution_mode=execution_mode,
                    human_approved=human_approved,
                    context={
                        "config": job.config or {},
                        "prior_outputs": prior_outputs,
                    },
                )

                persisted_input = agent_input.model_dump(mode="json")
                # WF-11 credentials are transient execution material. Keep the
                # keys for auditability, but never persist token/session values
                # in AgentRun.input_payload (job.config is scrubbed by handler).
                persisted_config = (
                    persisted_input.get("context", {}).get("config")
                    if isinstance(persisted_input.get("context"), dict)
                    else None
                )
                if job.workflow_code == "WF-11" and isinstance(persisted_config, dict):
                    for credential_key in ("user_a_headers", "user_b_headers"):
                        headers = persisted_config.get(credential_key)
                        if isinstance(headers, dict):
                            persisted_config[credential_key] = {
                                str(header_name): "[REDACTED]" for header_name in headers
                            }
                    persisted_config["credentials_scrubbed_for_audit"] = True

                agent_run = AgentRun(
                    job_step_id=step.id,
                    agent_code=agent_code,
                    status="running",
                    input_payload=persisted_input,
                )
                db.add(agent_run)
                db.commit()

                start_ts = time.perf_counter()
                try:
                    raw_output = handler(db, job, agent_input, resolver)
                    validated_output = AgentOutput.model_validate(raw_output)
                    elapsed_ms = int((time.perf_counter() - start_ts) * 1000)

                    agent_run.status = "succeeded"
                    agent_run.output_payload = validated_output.model_dump(mode="json")
                    agent_run.latency_ms = elapsed_ms

                    step.status = "completed"
                    step.completed_at = datetime.now(timezone.utc)
                    prior_outputs[step.step_name] = agent_run.output_payload
                    db.commit()

                except Exception as exc:
                    elapsed_ms = int((time.perf_counter() - start_ts) * 1000)
                    decision = classify_failure(
                        exc,
                        current_retry_count=step.retry_count,
                        max_retries=max_retries,
                    )
                    agent_run.status = "failed"
                    agent_run.latency_ms = elapsed_ms
                    agent_run.error_message = str(exc)

                    if decision.should_retry:
                        step.retry_count += 1
                        step.status = "retrying"
                        step.error_detail = (
                            f"[{decision.error_code}] Attempt {step.retry_count}: {exc} | "
                            f"Next retry in {decision.backoff_seconds}s."
                        )
                        job.error_message = step.error_detail
                        _write_sync_audit(
                            db,
                            action="job.step_retrying",
                            job=job,
                            details={
                                "step": step.step_name,
                                "retry_count": step.retry_count,
                                "backoff_seconds": decision.backoff_seconds,
                                "error_code": decision.error_code,
                            },
                        )
                        db.commit()
                        return {
                            "job_id": job_id,
                            "status": "retrying",
                            "step": step.step_name,
                            "retry_count": step.retry_count,
                            "backoff_seconds": decision.backoff_seconds,
                            "error_code": decision.error_code,
                            "should_retry": True,
                            "error_message": str(exc),
                        }

                    step.status = "failed"
                    step.completed_at = datetime.now(timezone.utc)
                    step.error_detail = (
                        f"[{decision.error_code}] {exc} | Remediation: {decision.remediation}"
                    )
                    job.status = "failed"
                    job.completed_at = datetime.now(timezone.utc)
                    job.error_message = step.error_detail
                    _write_sync_audit(
                        db,
                        action="job.failed",
                        job=job,
                        details={
                            "step": step.step_name,
                            "category": decision.category,
                            "error_code": decision.error_code,
                        },
                    )
                    db.commit()
                    return {
                        "job_id": job_id,
                        "status": "failed",
                        "step": step.step_name,
                        "category": decision.category,
                        "error_code": decision.error_code,
                        "remediation": decision.remediation,
                        "should_retry": False,
                    }

            # All steps finished cleanly
            job.status = "completed"
            job.completed_at = datetime.now(timezone.utc)
            job.error_message = None
            _write_sync_audit(
                db,
                action="job.completed",
                job=job,
                details={
                    "workflow_code": job.workflow_code,
                    "steps_completed": len(ordered_steps),
                },
            )
            db.commit()
            return {
                "job_id": job_id,
                "status": "completed",
                "steps_completed": len(ordered_steps),
            }
        finally:
            _release_job_lock(lock_handle, job_id)


@celery_app.task(name="orchestrator.ping")
def ping_worker(echo: str = "pong") -> dict[str, Any]:
    """Lightweight worker health verification task."""
    return {
        "status": "ok",
        "echo": echo,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@celery_app.task(bind=True, name="orchestrator.execute_job")
def execute_job(self, job_id: str) -> dict[str, Any]:
    """Celery task entry point for Agent 00 Supervisor orchestration."""
    logger.info("Worker picked up job %s", job_id)
    result = run_job_orchestration(job_id)

    if result.get("should_retry"):
        countdown = int(result.get("backoff_seconds", 4))
        raise self.retry(
            exc=RuntimeError(result.get("error_message", "Transient workflow failure")),
            countdown=countdown,
            max_retries=settings.orchestrator_max_step_retries,
        )

    return result
