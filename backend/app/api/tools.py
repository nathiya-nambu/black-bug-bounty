from __future__ import annotations

import json
import shutil
import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import desc, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.tools_schemas import (
    AllowlistedToolInfo,
    FindingResponse,
    SarifIngestRequest,
    SarifIngestResponse,
)
from app.core.audit import write_audit_log
from app.core.deps import get_current_user, require_roles
from app.core.exceptions import AppError
from app.db.models import Evidence, Finding, Program, User
from app.db.session import get_async_db
from app.tools.parsers import parse_sarif_210
from app.tools.runner import ToolSandboxError, load_tool_allowlist, save_artifact_bytes

router = APIRouter(prefix="/api/v1", tags=["Sandboxed Tools & Findings"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get(
    "/tools/allowlist",
    response_model=list[AllowlistedToolInfo],
    summary="List allowlisted security tools, permitted flags, and installation status",
)
async def get_tool_allowlist(
    _user: User = Depends(get_current_user),
) -> list[AllowlistedToolInfo]:
    try:
        al = load_tool_allowlist()
    except ToolSandboxError as exc:
        raise AppError(
            message=exc.message,
            code=exc.code,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        ) from exc

    return [
        AllowlistedToolInfo(
            name=p.name,
            binary=p.binary,
            installed=shutil.which(p.binary) is not None,
            category=p.category,
            execution_mode=p.execution_mode,
            requires_human_approval=p.requires_human_approval,
            max_timeout_seconds=p.max_timeout_seconds,
            allowed_flags=sorted(p.allowed_flags),
            description=p.description,
        )
        for p in al.tools.values()
    ]


@router.post(
    "/programs/{program_id}/sarif/ingest",
    response_model=SarifIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a SARIF 2.1.0 report, store SHA-256 evidence, and deduplicate findings",
)
async def ingest_sarif_report(
    program_id: uuid.UUID,
    payload: SarifIngestRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> SarifIngestResponse:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError(
            message="Program not found.",
            code="program_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    try:
        try:
        normalized = parse_sarif_210(str(program.id), payload.sarif_payload)
    except ValueError as exc:
        raise AppError(
            message=str(exc),
            code="invalid_sarif_payload",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        ) from exc
    except ValueError as exc:
        raise AppError(
            message=str(exc),
            code="invalid_sarif_payload",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        ) from exc

    raw_bytes = json.dumps(payload.sarif_payload, sort_keys=True).encode("utf-8")
    if len(raw_bytes) > 5_000_000:
        raise AppError(
            message="SARIF payload exceeds the 5 MB ingestion limit.",
            code="sarif_payload_too_large",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )
    artifact_path, sha256_digest = save_artifact_bytes(str(program.id), raw_bytes, extension="sarif")

    created = 0
    deduped = 0

    for item in normalized:
        existing_stmt = select(Finding).where(
            Finding.program_id == program.id,
            Finding.fingerprint_hash == item.dedup_hash,
        )
        existing = (await db.execute(existing_stmt)).scalar_one_or_none()
        if existing is not None:
            deduped += 1
            continue

        insert_finding = (
            pg_insert(Finding)
            .values(
                program_id=program.id,
                title=item.title,
                description=item.description,
                severity=item.severity,
                status="hypothesis",
                owasp_category=item.owasp_category,
                fingerprint_hash=item.dedup_hash,
                confidence=0.6,
            )
            .on_conflict_do_nothing(
                index_elements=[Finding.program_id, Finding.fingerprint_hash]
            )
            .returning(Finding.id)
        )
        finding_id = (await db.execute(insert_finding)).scalar_one_or_none()
        if finding_id is None:
            deduped += 1
            continue

        db.add(
            Evidence(
                finding_id=finding_id,
                artifact_type="sarif",
                storage_path=artifact_path,
                sha256_hash=sha256_digest,
                redaction_applied=True,
                metadata_json={
                    "source_label": payload.source_label,
                    "tool_name": item.tool_name,
                    "rule_id": item.rule_id,
                    **item.raw_metadata,
                },
            )
        )
        created += 1

    await write_audit_log(
        db,
        action="sarif.ingested",
        resource_type="program",
        resource_id=str(program.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={
            "source_label": payload.source_label,
            "artifact_sha256": sha256_digest,
            "total_parsed": len(normalized),
            "findings_created": created,
            "findings_deduplicated": deduped,
        },
    )
    await db.commit()

    return SarifIngestResponse(
        program_id=program.id,
        artifact_sha256=sha256_digest,
        artifact_path=artifact_path,
        total_parsed=len(normalized),
        findings_created=created,
        findings_deduplicated=deduped,
    )


@router.get(
    "/programs/{program_id}/findings",
    response_model=list[FindingResponse],
    summary="List normalized findings for a program",
)
async def list_program_findings(
    program_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> list[FindingResponse]:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError(
            message="Program not found.",
            code="program_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    stmt = (
        select(Finding)
        .where(Finding.program_id == program_id)
        .order_by(desc(Finding.created_at))
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [FindingResponse.model_validate(f) for f in rows]
