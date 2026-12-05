from __future__ import annotations

import asyncio
import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.agents.triage_agent import triage_finding_payload
from app.api.triage_schemas import (
    FindingDetailResponse,
    HumanReviewRequest,
    LLMHealthResponse,
    ModelUsageItem,
    ModelUsageSummaryResponse,
    TriageActionResponse,
)
from app.core.audit import write_audit_log
from app.core.deps import get_current_user, require_roles
from app.core.exceptions import AppError
from app.db.models import Finding, ModelUsage, User
from app.db.session import get_async_db
from app.knowledge.retriever import format_rag_context, search_knowledge_async
from app.llm.ollama_client import check_ollama_health

router = APIRouter(prefix="/api/v1", tags=["AI Triage & LLM Telemetry"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get(
    "/llm/health",
    response_model=LLMHealthResponse,
    summary="Check live local Ollama connectivity and installed models",
)
async def llm_health(_user: User = Depends(get_current_user)) -> LLMHealthResponse:
    report = await asyncio.to_thread(check_ollama_health)
    return LLMHealthResponse(**report)


@router.get(
    "/llm/usage",
    response_model=ModelUsageSummaryResponse,
    summary="Inspect local LLM token usage, latency averages, and recent calls",
)
async def llm_usage(
    limit: int = Query(default=25, ge=1, le=100),
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> ModelUsageSummaryResponse:
    agg_stmt = select(
        func.count(ModelUsage.id),
        func.coalesce(func.sum(ModelUsage.prompt_tokens), 0),
        func.coalesce(func.sum(ModelUsage.completion_tokens), 0),
        func.coalesce(func.avg(ModelUsage.latency_ms), 0.0),
    )
    total_calls, prompt_sum, comp_sum, avg_lat = (await db.execute(agg_stmt)).one()

    recent_stmt = select(ModelUsage).order_by(desc(ModelUsage.created_at)).limit(limit)
    recent_rows = (await db.execute(recent_stmt)).scalars().all()

    return ModelUsageSummaryResponse(
        total_calls=int(total_calls),
        total_prompt_tokens=int(prompt_sum),
        total_completion_tokens=int(comp_sum),
        avg_latency_ms=round(float(avg_lat), 2),
        recent_calls=[ModelUsageItem.model_validate(r) for r in recent_rows],
    )


@router.post(
    "/findings/{finding_id}/triage",
    response_model=TriageActionResponse,
    summary="Agent 07: Run local LLM triage with fail-closed guardrails on a single finding",
)
async def triage_single_finding(
    finding_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> TriageActionResponse:
    stmt = (
        select(Finding)
        .where(Finding.id == finding_id)
        .options(selectinload(Finding.evidence_items))
    )
    finding = (await db.execute(stmt)).scalar_one_or_none()
    if finding is None:
        raise AppError(
            message="Finding not found.",
            code="finding_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    ev_meta = [e.metadata_json for e in finding.evidence_items]
    rag_hits = await search_knowledge_async(
        db, query=f"{finding.title} {finding.description[:160]}", limit=3
    )
    decision = await asyncio.to_thread(
        triage_finding_payload,
        title=finding.title,
        description=finding.description,
        current_severity=finding.severity,
        existing_owasp=finding.owasp_category,
        evidence_metadata=ev_meta,
        knowledge_context=format_rag_context(rag_hits),
    )

    finding.status = decision.recommended_status
    finding.severity = decision.recommended_severity
    finding.owasp_category = decision.owasp_category
    finding.cvss_score = decision.cvss_score
    finding.confidence = decision.confidence
    finding.impact = decision.impact
    finding.remediation = decision.remediation
    finding.validation_limitations = decision.validation_limitations

    db.add(
        ModelUsage(
            agent_run_id=None,
            provider=decision.provider,
            model_name=decision.model_name,
            prompt_tokens=decision.prompt_tokens,
            completion_tokens=decision.completion_tokens,
            latency_ms=decision.latency_ms,
            is_local=True,
            status="fallback" if decision.used_fallback else "succeeded",
        )
    )

    await write_audit_log(
        db,
        action="finding.triaged",
        resource_type="finding",
        resource_id=str(finding.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={
            "status": finding.status,
            "severity": finding.severity,
            "used_fallback": decision.used_fallback,
            "model_name": decision.model_name,
        },
    )
    await db.commit()
    await db.refresh(finding)

    return TriageActionResponse(
        finding=FindingDetailResponse.model_validate(finding),
        used_fallback=decision.used_fallback,
        provider=decision.provider,
        model_name=decision.model_name,
        prompt_tokens=decision.prompt_tokens,
        completion_tokens=decision.completion_tokens,
        latency_ms=decision.latency_ms,
        rationale=decision.rationale,
        warnings=decision.warnings,
    )


@router.patch(
    "/findings/{finding_id}/status",
    response_model=FindingDetailResponse,
    summary="Human-in-the-loop finding review (only path allowed to set confirmed/remediated)",
)
async def review_finding_status(
    finding_id: uuid.UUID,
    payload: HumanReviewRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> FindingDetailResponse:
    finding = await db.get(Finding, finding_id)
    if finding is None:
        raise AppError(
            message="Finding not found.",
            code="finding_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    previous_status = finding.status
    finding.status = payload.status
    if payload.severity is not None:
        finding.severity = payload.severity

    await write_audit_log(
        db,
        action="finding.status_reviewed",
        resource_type="finding",
        resource_id=str(finding.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={
            "previous_status": previous_status,
            "new_status": finding.status,
            "severity": finding.severity,
            "reason": payload.reason,
        },
    )
    await db.commit()
    await db.refresh(finding)
    return FindingDetailResponse.model_validate(finding)
