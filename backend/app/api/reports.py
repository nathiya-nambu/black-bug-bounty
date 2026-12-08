from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.report_generator import (
    generate_program_report,
    verify_and_read_report_artifact,
)
from app.api.reports_schemas import CreateReportRequest, ReportResponse
from app.core.audit import write_audit_log
from app.core.deps import get_current_user, require_roles
from app.core.exceptions import AppError
from app.db.models import Asset, Finding, Program, Report, User
from app.db.session import get_async_db

router = APIRouter(prefix="/api/v1", tags=["Reports & Exports"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post(
    "/programs/{program_id}/reports",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Agent 09: Generate and persist a SHA-256 verified Markdown or HTML report",
)
async def create_program_report(
    program_id: uuid.UUID,
    payload: CreateReportRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> ReportResponse:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError(
            message="Program not found.",
            code="program_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    findings = list(
        (await db.execute(select(Finding).where(Finding.program_id == program.id))).scalars().all()
    )
    assets = list(
        (await db.execute(select(Asset).where(Asset.program_id == program.id))).scalars().all()
    )

    artifact = generate_program_report(
        program=program,
        findings=findings,
        assets=assets,
        report_format=payload.report_format,
        title=payload.title,
        include_unconfirmed=payload.include_unconfirmed,
    )

    report = Report(
        program_id=program.id,
        job_id=None,
        generated_by=user.id,
        title=artifact.title,
        report_format=artifact.report_format,
        storage_path=artifact.storage_path,
        sha256_hash=artifact.sha256_hash,
        summary_stats=artifact.summary_stats,
    )
    db.add(report)
    await db.flush()

    await write_audit_log(
        db,
        action="report.generated",
        resource_type="report",
        resource_id=str(report.id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={
            "program_id": str(program.id),
            "report_format": report.report_format,
            "sha256_hash": report.sha256_hash,
            "findings_included": artifact.summary_stats["total_findings_included"],
        },
    )
    await db.commit()
    await db.refresh(report)
    return ReportResponse.model_validate(report)


@router.get(
    "/programs/{program_id}/reports",
    response_model=list[ReportResponse],
    summary="List generated reports for a program",
)
async def list_program_reports(
    program_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> list[ReportResponse]:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError(
            message="Program not found.",
            code="program_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    stmt = (
        select(Report)
        .where(Report.program_id == program_id)
        .order_by(desc(Report.created_at))
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [ReportResponse.model_validate(r) for r in rows]


@router.get(
    "/reports/{report_id}/download",
    summary="Verify SHA-256 artifact integrity and download report file",
)
async def download_report(
    report_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> Response:
    report = await db.get(Report, report_id)
    if report is None:
        raise AppError(
            message="Report not found.",
            code="report_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    try:
        content = verify_and_read_report_artifact(report.storage_path, report.sha256_hash)
    except PermissionError as exc:
        raise AppError(
            message=str(exc),
            code="report_path_violation",
            status_code=status.HTTP_403_FORBIDDEN,
        ) from exc
    except FileNotFoundError as exc:
        raise AppError(
            message="Stored report file is missing on disk.",
            code="report_artifact_missing",
            status_code=status.HTTP_404_NOT_FOUND,
        ) from exc
    except ValueError as exc:
        raise AppError(
            message=str(exc),
            code="report_integrity_mismatch",
            status_code=status.HTTP_409_CONFLICT,
        ) from exc

    if report.report_format == "html":
        media_type = "text/html; charset=utf-8"
        ext = "html"
    else:
        media_type = "text/markdown; charset=utf-8"
        ext = "md"

    filename = f"bbb_report_{report.id}.{ext}"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Report-SHA256": report.sha256_hash,
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline';",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store, max-age=0",
        "Pragma": "no-cache",
        "Referrer-Policy": "no-referrer",
    }
    return Response(content=content, media_type=media_type, headers=headers)
