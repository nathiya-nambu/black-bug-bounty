from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.attack_planner import AttackPlanSummary, build_attack_coverage_plan
from app.api.knowledge_schemas import (
    CoverageEntryResponse,
    KnowledgeSearchHit,
    KnowledgeStatsResponse,
    ScopeImportRequest,
    ScopeImportResponse,
    UpdateCoverageRequest,
)
from app.core.audit import write_audit_log
from app.core.deps import get_current_user, require_roles
from app.core.exceptions import AppError
from app.db.models import CoverageLedger, KnowledgeChunk, Program, ScopeRule, User
from app.db.session import SyncSessionLocal, get_async_db
from app.knowledge.retriever import search_knowledge_async
from app.scope_engine.importer import parse_platform_scope

router = APIRouter(prefix="/api/v1", tags=["Knowledge Base, Coverage Ledger & Scope Import"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get(
    "/knowledge/stats",
    response_model=KnowledgeStatsResponse,
    summary="Inspect indexed RoE-filtered playbook counts across Claude-BugHunter and Claude-Red-Snail corpora",
)
async def get_knowledge_stats(
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> KnowledgeStatsResponse:
    total = int((await db.execute(select(func.count(KnowledgeChunk.id)))).scalar_one())
    corpus_rows = (
        await db.execute(
            select(KnowledgeChunk.source_corpus, func.count(KnowledgeChunk.id)).group_by(
                KnowledgeChunk.source_corpus
            )
        )
    ).all()
    tier_rows = (
        await db.execute(
            select(KnowledgeChunk.roe_tier, func.count(KnowledgeChunk.id)).group_by(
                KnowledgeChunk.roe_tier
            )
        )
    ).all()
    vuln_rows = (
        await db.execute(
            select(KnowledgeChunk.vuln_class, func.count(KnowledgeChunk.id))
            .group_by(KnowledgeChunk.vuln_class)
            .order_by(desc(func.count(KnowledgeChunk.id)))
            .limit(15)
        )
    ).all()
    return KnowledgeStatsResponse(
        total_chunks=total,
        by_corpus={str(k): int(v) for k, v in corpus_rows},
        by_roe_tier={str(k): int(v) for k, v in tier_rows},
        top_vuln_classes={str(k): int(v) for k, v in vuln_rows},
    )


@router.get(
    "/knowledge/search",
    response_model=list[KnowledgeSearchHit],
    summary="Full-text weighted search across indexed playbooks and disclosed-report patterns",
)
async def search_knowledge(
    q: str = Query(default="", max_length=250),
    vuln_class: str | None = Query(default=None, max_length=64),
    roe_tier: str | None = Query(default=None, max_length=24),
    corpus: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=6, ge=1, le=25),
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> list[KnowledgeSearchHit]:
    hits = await search_knowledge_async(
        db,
        query=q,
        vuln_class=vuln_class,
        roe_tier=roe_tier,
        corpus=corpus,
        limit=limit,
    )
    return [KnowledgeSearchHit(**h.__dict__) for h in hits]


@router.get(
    "/programs/{program_id}/coverage",
    response_model=list[CoverageEntryResponse],
    summary="List Autopilot Attack Coverage Ledger entries for a program",
)
async def list_program_coverage(
    program_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> list[CoverageEntryResponse]:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError("Program not found.", "program_not_found", status.HTTP_404_NOT_FOUND)
    stmt = (
        select(CoverageLedger)
        .where(CoverageLedger.program_id == program_id)
        .order_by(CoverageLedger.vuln_class, CoverageLedger.playbook_skill)
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [CoverageEntryResponse.model_validate(r) for r in rows]


@router.post(
    "/programs/{program_id}/coverage/plan",
    response_model=AttackPlanSummary,
    summary="Agent 04: Generate or refresh a tech-stack-routed OWASP 2025 coverage ledger",
)
async def plan_program_coverage(
    program_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> AttackPlanSummary:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError("Program not found.", "program_not_found", status.HTTP_404_NOT_FOUND)

    sync_db = SyncSessionLocal()
    try:
        sync_prog = sync_db.get(Program, program_id)
        assert sync_prog is not None
        summary = build_attack_coverage_plan(sync_db, program=sync_prog)
        sync_db.commit()
    finally:
        sync_db.close()

    await write_audit_log(
        db,
        action="coverage.planned",
        resource_type="program",
        resource_id=str(program_id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details=summary.model_dump(mode="json"),
    )
    await db.commit()
    return summary


@router.patch(
    "/coverage/{entry_id}",
    response_model=CoverageEntryResponse,
    summary="Update coverage ledger status and analyst testing notes",
)
async def update_coverage_entry(
    entry_id: uuid.UUID,
    payload: UpdateCoverageRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> CoverageEntryResponse:
    entry = await db.get(CoverageLedger, entry_id)
    if entry is None:
        raise AppError("Coverage entry not found.", "coverage_not_found", status.HTTP_404_NOT_FOUND)

    entry.status = payload.status
    if payload.notes is not None:
        entry.notes = payload.notes
    if payload.status in ("tested_clean", "finding_flagged"):
        entry.last_tested_at = datetime.now(timezone.utc)

    await write_audit_log(
        db,
        action="coverage.updated",
        resource_type="coverage_ledger",
        resource_id=str(entry.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={"status": entry.status, "vuln_class": entry.vuln_class},
    )
    await db.commit()
    await db.refresh(entry)
    return CoverageEntryResponse.model_validate(entry)


@router.post(
    "/programs/{program_id}/import-scope",
    response_model=ScopeImportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Import HackerOne JSON/CSV or Bugcrowd policy scope into ScopeRule rows (never auto-authorizes)",
)
async def import_program_scope(
    program_id: uuid.UUID,
    payload: ScopeImportRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> ScopeImportResponse:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError("Program not found.", "program_not_found", status.HTTP_404_NOT_FOUND)

    try:
        parsed = parse_platform_scope(payload.raw_payload, format_hint=payload.format_hint)
    except ValueError as exc:
        raise AppError(
            message=f"Could not parse scope payload: {exc}",
            code="invalid_scope_import_payload",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        ) from exc

    existing_rows = (
        await db.execute(select(ScopeRule).where(ScopeRule.program_id == program.id))
    ).scalars().all()
    existing_keys = {(r.rule_type, r.asset_type, r.normalized_pattern) for r in existing_rows}

    created = 0
    deduped = 0
    for rule in parsed.rules:
        key = (rule.rule_type, rule.asset_type, rule.normalized_pattern)
        if key in existing_keys:
            deduped += 1
            continue
        db.add(
            ScopeRule(
                program_id=program.id,
                rule_type=rule.rule_type,
                asset_type=rule.asset_type,
                raw_pattern=rule.raw_pattern,
                normalized_pattern=rule.normalized_pattern,
                allowed_modes=rule.allowed_modes,
                is_active=True,
            )
        )
        existing_keys.add(key)
        created += 1

    await write_audit_log(
        db,
        action="scope.imported",
        resource_type="program",
        resource_id=str(program.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={
            "format_hint": payload.format_hint,
            "rules_created": created,
            "rules_deduplicated": deduped,
            "skipped_count": len(parsed.skipped),
        },
    )
    await db.commit()

    return ScopeImportResponse(
        program_id=program.id,
        rules_created=created,
        rules_deduplicated=deduped,
        skipped=parsed.skipped[:30],
        authorization_status=program.authorization_status,
    )
