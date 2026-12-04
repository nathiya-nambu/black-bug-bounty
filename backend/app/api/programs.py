from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.programs_schemas import (
    CreateProgramRequest,
    CreateScopeRuleRequest,
    CreateTargetIntakeRequest,
    ProgramDetailResponse,
    ProgramResponse,
    ScopeDecisionResponse,
    ScopeRuleResponse,
    ScopeValidateRequest,
    TargetResponse,
    AnalyzePolicyRequest,
    AssetResponse,
    UpdateAuthorizationRequest,
)
from app.core.audit import write_audit_log
from app.core.deps import get_current_user, require_roles
from app.core.exceptions import AppError
from app.agents.program_intel import ProgramIntelligenceResult, analyze_program_policy
from app.db.models import Asset, Program, ScopeRule, Target, User
from app.db.session import get_async_db
from app.scope_engine.normalizer import (
    NormalizationError,
    normalize_scope_pattern,
    normalize_target_url,
)
from app.scope_engine.service import build_scope_guardian_for_program

router = APIRouter(prefix="/api/v1/programs", tags=["Programs, Scope & Target Intake"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def _load_program_with_relations(db: AsyncSession, program_id: uuid.UUID) -> Program:
    stmt = (
        select(Program)
        .where(Program.id == program_id)
        .options(selectinload(Program.scope_rules), selectinload(Program.targets))
    )
    program = (await db.execute(stmt)).scalar_one_or_none()
    if program is None:
        raise AppError(
            message="Program not found.",
            code="program_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return program


@router.post(
    "",
    response_model=ProgramResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new bug bounty program in draft status",
)
async def create_program(
    payload: CreateProgramRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> ProgramResponse:
    if payload.allow_private_ips and user.role != "admin":
        raise AppError(
            message="Only administrators can configure allow_private_ips for local lab programs.",
            code="forbidden_private_ip_flag",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    program = Program(
        name=payload.name.strip(),
        platform=payload.platform.strip(),
        program_url=payload.program_url.strip() if payload.program_url else None,
        authorization_reference=payload.authorization_reference.strip(),
        authorization_status="draft",  # Always starts draft; requires explicit admin verification
        testing_window_start=payload.testing_window_start,
        testing_window_end=payload.testing_window_end,
        max_requests_per_second=payload.max_requests_per_second,
        allow_private_ips=payload.allow_private_ips,
        policy_notes=payload.policy_notes,
        prohibited_techniques=payload.prohibited_techniques,
        created_by=user.id,
    )
    db.add(program)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(
            message="A program with that name already exists.",
            code="program_already_exists",
            status_code=status.HTTP_409_CONFLICT,
        ) from exc

    await write_audit_log(
        db,
        action="program.created",
        resource_type="program",
        resource_id=str(program.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={"name": program.name, "authorization_status": program.authorization_status},
    )
    await db.commit()
    await db.refresh(program)
    return ProgramResponse.model_validate(program)


@router.get(
    "",
    response_model=list[ProgramResponse],
    summary="List registered bug bounty programs",
)
async def list_programs(
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> list[ProgramResponse]:
    result = await db.execute(select(Program).order_by(desc(Program.created_at)))
    return [ProgramResponse.model_validate(p) for p in result.scalars().all()]


@router.get(
    "/{program_id}",
    response_model=ProgramDetailResponse,
    summary="Get program details including scope rules and targets",
)
async def get_program(
    program_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> ProgramDetailResponse:
    program = await _load_program_with_relations(db, program_id)
    return ProgramDetailResponse.model_validate(program)


@router.patch(
    "/{program_id}/authorization",
    response_model=ProgramResponse,
    summary="Verify, suspend, or expire program authorization (admin only)",
)
async def update_program_authorization(
    program_id: uuid.UUID,
    payload: UpdateAuthorizationRequest,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_async_db),
) -> ProgramResponse:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError(
            message="Program not found.",
            code="program_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    previous_status = program.authorization_status
    program.authorization_status = payload.authorization_status

    await write_audit_log(
        db,
        action="program.authorization_updated",
        resource_type="program",
        resource_id=str(program.id),
        user_id=admin.id,
        source_ip=_client_ip(request),
        details={
            "previous_status": previous_status,
            "new_status": payload.authorization_status,
            "reason": payload.reason,
        },
    )
    await db.commit()
    await db.refresh(program)
    return ProgramResponse.model_validate(program)


@router.post(
    "/{program_id}/scope-rules",
    response_model=ScopeRuleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add a normalized include or exclude scope rule to a program",
)
async def add_scope_rule(
    program_id: uuid.UUID,
    payload: CreateScopeRuleRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> ScopeRuleResponse:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError(
            message="Program not found.",
            code="program_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    try:
        normalized_pattern = normalize_scope_pattern(payload.asset_type, payload.raw_pattern)
    except NormalizationError as exc:
        raise AppError(
            message=exc.message,
            code=exc.code,
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        ) from exc

    rule = ScopeRule(
        program_id=program.id,
        rule_type=payload.rule_type,
        asset_type=payload.asset_type,
        raw_pattern=payload.raw_pattern.strip(),
        normalized_pattern=normalized_pattern,
        allowed_modes=list(dict.fromkeys(payload.allowed_modes)),
        is_active=True,
    )
    db.add(rule)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(
            message="An identical scope rule already exists for this program.",
            code="scope_rule_duplicate",
            status_code=status.HTTP_409_CONFLICT,
        ) from exc

    await write_audit_log(
        db,
        action="scope_rule.created",
        resource_type="scope_rule",
        resource_id=str(rule.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={
            "program_id": str(program.id),
            "rule_type": rule.rule_type,
            "asset_type": rule.asset_type,
            "normalized_pattern": rule.normalized_pattern,
        },
    )
    await db.commit()
    await db.refresh(rule)
    return ScopeRuleResponse.model_validate(rule)


@router.get(
    "/{program_id}/scope-rules",
    response_model=list[ScopeRuleResponse],
    summary="List scope rules for a program",
)
async def list_scope_rules(
    program_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> list[ScopeRuleResponse]:
    program = await _load_program_with_relations(db, program_id)
    return [ScopeRuleResponse.model_validate(r) for r in program.scope_rules]


@router.delete(
    "/{program_id}/scope-rules/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    response_model=None,
    summary="Remove a scope rule from a program",
)
async def delete_scope_rule(
    program_id: uuid.UUID,
    rule_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> Response:
    rule = await db.get(ScopeRule, rule_id)
    if rule is None or rule.program_id != program_id:
        raise AppError(
            message="Scope rule not found.",
            code="scope_rule_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    pattern = rule.normalized_pattern
    rule_type = rule.rule_type
    await db.delete(rule)

    await write_audit_log(
        db,
        action="scope_rule.deleted",
        resource_type="scope_rule",
        resource_id=str(rule_id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={"program_id": str(program_id), "rule_type": rule_type, "normalized_pattern": pattern},
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{program_id}/targets",
    response_model=TargetResponse,
    status_code=status.HTTP_201_CREATED,
    summary="WF-00 / WF-01: Register a target and run fail-closed Scope Guardian validation",
)
async def intake_target(
    program_id: uuid.UUID,
    payload: CreateTargetIntakeRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> TargetResponse:
    program = await _load_program_with_relations(db, program_id)
    guardian = build_scope_guardian_for_program(program)

    decision = guardian.evaluate(
        payload.raw_input,
        execution_mode=payload.execution_mode,
        human_approved=False,
        check_dns=True,
    )

    # Determine canonical storage root even if scope evaluation rejected it
    if decision.normalized_url:
        normalized_root = decision.normalized_url
    else:
        try:
            normalized_root = normalize_target_url(payload.raw_input).canonical_url
        except NormalizationError:
            normalized_root = payload.raw_input.strip().lower()[:512]

    target_status = "authorized" if decision.allowed else "rejected"
    validation_summary = {
        "allowed": decision.allowed,
        "reason_code": decision.reason_code,
        "reason_message": decision.reason_message,
        "hostname": decision.hostname,
        "matched_rule_id": decision.matched_rule_id,
        "matched_pattern": decision.matched_pattern,
        "resolved_ips": decision.resolved_ips,
        "effective_max_rps": decision.effective_max_rps,
        "requires_human_approval": decision.requires_human_approval,
    }

    target = Target(
        program_id=program.id,
        raw_input=payload.raw_input.strip(),
        normalized_root=normalized_root,
        target_type=payload.target_type,
        status=target_status,
        validation_summary=validation_summary,
    )
    db.add(target)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(
            message="This normalized target is already registered under the program.",
            code="target_already_exists",
            status_code=status.HTTP_409_CONFLICT,
        ) from exc

    await write_audit_log(
        db,
        action="target.intake_evaluated",
        resource_type="target",
        resource_id=str(target.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={
            "program_id": str(program.id),
            "normalized_root": target.normalized_root,
            "status": target.status,
            "reason_code": decision.reason_code,
        },
    )
    await db.commit()
    await db.refresh(target)
    return TargetResponse.model_validate(target)


@router.get(
    "/{program_id}/targets",
    response_model=list[TargetResponse],
    summary="List registered targets for a program",
)
async def list_targets(
    program_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> list[TargetResponse]:
    program = await _load_program_with_relations(db, program_id)
    return [TargetResponse.model_validate(t) for t in program.targets]


@router.post(
    "/{program_id}/scope/validate",
    response_model=ScopeDecisionResponse,
    summary="WF-01: Dry-run Agent 02 Scope Guardian check for a URL or redirect hop",
)
async def validate_scope_dry_run(
    program_id: uuid.UUID,
    payload: ScopeValidateRequest,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> ScopeDecisionResponse:
    program = await _load_program_with_relations(db, program_id)
    guardian = build_scope_guardian_for_program(program)

    if payload.redirect_location is not None:
        decision = guardian.validate_redirect(
            source_url=payload.target,
            location_header=payload.redirect_location,
            execution_mode=payload.execution_mode,
            human_approved=payload.human_approved,
            check_dns=True,
        )
    else:
        decision = guardian.evaluate(
            payload.target,
            execution_mode=payload.execution_mode,
            human_approved=payload.human_approved,
            check_dns=True,
        )

    return ScopeDecisionResponse(
        allowed=decision.allowed,
        reason_code=decision.reason_code,
        reason_message=decision.reason_message,
        normalized_url=decision.normalized_url,
        hostname=decision.hostname,
        matched_rule_id=decision.matched_rule_id,
        matched_pattern=decision.matched_pattern,
        resolved_ips=decision.resolved_ips,
        effective_max_rps=decision.effective_max_rps,
        requires_human_approval=decision.requires_human_approval,
    )


@router.post(
    "/analyze-policy",
    response_model=ProgramIntelligenceResult,
    summary="Agent 01: Extract draft scope rules, rate limits, and restrictions from raw policy text",
)
async def analyze_policy_text(
    payload: AnalyzePolicyRequest,
    _user: User = Depends(require_roles("admin", "analyst")),
) -> ProgramIntelligenceResult:
    return analyze_program_policy(payload.policy_text)


@router.get(
    "/{program_id}/assets",
    response_model=list[AssetResponse],
    summary="List verified in-scope assets discovered for a program",
)
async def list_program_assets(
    program_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> list[AssetResponse]:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError(
            message="Program not found.",
            code="program_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    stmt = (
        select(Asset)
        .where(Asset.program_id == program_id)
        .order_by(desc(Asset.last_seen_at))
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [AssetResponse.model_validate(a) for a in rows]
