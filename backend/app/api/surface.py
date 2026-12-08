from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.agents.surface_discovery import (
    upsert_endpoints,
    upsert_http_asset,
    validate_url_with_guardian,
)
from app.agents.surface_extractors import parse_har_entries
from app.core.audit import write_audit_log
from app.core.deps import get_current_user, require_roles
from app.core.exceptions import AppError
from app.db.models import Asset, Endpoint, Program, Target, User
from app.db.session import SyncSessionLocal, get_async_db
from app.scope_engine.service import build_scope_guardian_for_program

router = APIRouter(prefix="/api/v1", tags=["Surface Discovery, HAR Bridge & IDOR"])


class SurfaceEndpointItem(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    origin: str
    http_method: str
    normalized_path: str
    sample_paths: list[str] = Field(default_factory=list)
    auth_boundary: str
    owasp_wstg_categories: list[str] = Field(default_factory=list)
    discovery_source: str
    created_at: datetime


class SurfaceTargetItem(BaseModel):
    id: uuid.UUID
    raw_input: str
    normalized_root: str
    status: str


class SurfaceOverviewResponse(BaseModel):
    program_id: uuid.UUID
    endpoints: list[SurfaceEndpointItem]
    targets: list[SurfaceTargetItem]
    waf_vendors: list[str] = Field(default_factory=list)


class HarIngestRequest(BaseModel):
    raw_har_json: str = Field(min_length=2, max_length=2_000_000)


class HarIngestResponse(BaseModel):
    program_id: uuid.UUID
    endpoints_created: int
    endpoints_deduplicated: int
    out_of_scope_skipped: int
    hosts_ingested: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get(
    "/programs/{program_id}/surface",
    response_model=SurfaceOverviewResponse,
    summary="List discovered API/web endpoints, WAF fingerprints, and targets for a program",
)
async def get_program_surface(
    program_id: uuid.UUID,
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db),
) -> SurfaceOverviewResponse:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError("Program not found.", "program_not_found", status.HTTP_404_NOT_FOUND)

    assets = (
        await db.execute(select(Asset).where(Asset.program_id == program_id))
    ).scalars().all()
    asset_origin = {a.id: a.normalized_value for a in assets}

    wafs: set[str] = set()
    for a in assets:
        for v in (a.tech_stack or {}).get("waf_vendors") or []:
            wafs.add(str(v))

    endpoints: list[SurfaceEndpointItem] = []
    if asset_origin:
        ep_rows = (
            await db.execute(
                select(Endpoint)
                .where(Endpoint.asset_id.in_(list(asset_origin.keys())))
                .order_by(Endpoint.created_at.desc())
                .limit(200)
            )
        ).scalars().all()
        for ep in ep_rows:
            samples = [str(s) for s in ((ep.parameters or {}).get("sample_paths") or [])]
            endpoints.append(
                SurfaceEndpointItem(
                    id=ep.id,
                    asset_id=ep.asset_id,
                    origin=asset_origin.get(ep.asset_id, ""),
                    http_method=ep.http_method,
                    normalized_path=ep.normalized_path,
                    sample_paths=samples,
                    auth_boundary=ep.auth_boundary,
                    owasp_wstg_categories=list(ep.owasp_wstg_categories or []),
                    discovery_source=ep.discovery_source,
                    created_at=ep.created_at,
                )
            )

    t_rows = (
        await db.execute(select(Target).where(Target.program_id == program_id).order_by(Target.created_at.desc()))
    ).scalars().all()
    targets = [
        SurfaceTargetItem(id=t.id, raw_input=t.raw_input, normalized_root=t.normalized_root, status=t.status)
        for t in t_rows
    ]

    return SurfaceOverviewResponse(
        program_id=program_id,
        endpoints=endpoints,
        targets=targets,
        waf_vendors=sorted(wafs),
    )


@router.post(
    "/programs/{program_id}/traffic/ingest",
    response_model=HarIngestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest Burp Suite / DevTools HAR traffic into endpoints with Agent 02 scope filtering and secret scrubbing",
)
async def ingest_har_traffic(
    program_id: uuid.UUID,
    payload: HarIngestRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "analyst")),
    db: AsyncSession = Depends(get_async_db),
) -> HarIngestResponse:
    program = await db.get(Program, program_id)
    if program is None:
        raise AppError("Program not found.", "program_not_found", status.HTTP_404_NOT_FOUND)

    try:
        parsed_json: Any = json.loads(payload.raw_har_json)
    except ValueError as exc:
        raise AppError(
            f"Invalid HAR/JSON payload: {exc}",
            "invalid_har_json",
            status.HTTP_422_UNPROCESSABLE_ENTITY,
        ) from exc

    try:
        har_entries = parse_har_entries(parsed_json)
    except ValueError as exc:
        raise AppError(
            message=str(exc),
            code="invalid_har_payload",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        ) from exc

    sync_db = SyncSessionLocal()
    try:
        sync_prog = (
            sync_db.execute(
                select(Program).where(Program.id == program_id).options(selectinload(Program.scope_rules))
            )
            .scalar_one()
        )
        guardian = build_scope_guardian_for_program(sync_prog)

        by_origin: dict[str, list[Any]] = {}
        out_of_scope = 0
        warnings: list[str] = []
        hosts_ingested: set[str] = set()

        for item in har_entries:
            dec = validate_url_with_guardian(
                guardian,
                f"{item.origin}{item.endpoint.sample_path}",
                execution_mode="passive_recon",
                human_approved=False,
                check_dns=False,
            )
            if not dec.allowed:
                out_of_scope += 1
                if len(warnings) < 10:
                    warnings.append(f"Skipped out-of-scope host '{item.host}' ({dec.reason_code})")
                continue
            by_origin.setdefault(item.origin, []).append(item.endpoint)
            hosts_ingested.add(item.host)

        total_created = 0
        total_deduped = 0
        for origin, eps in by_origin.items():
            asset = upsert_http_asset(sync_db, program=sync_prog, origin=origin)
            new_keys, existing_cnt = upsert_endpoints(sync_db, asset=asset, discovered=eps)
            total_created += len(new_keys)
            total_deduped += existing_cnt

        sync_db.commit()
    finally:
        sync_db.close()

    await write_audit_log(
        db,
        action="traffic.har_ingested",
        resource_type="program",
        resource_id=str(program_id),
        user_id=user.id,
        source_ip=_client_ip(request),
        details={
            "endpoints_created": total_created,
            "endpoints_deduplicated": total_deduped,
            "out_of_scope_skipped": out_of_scope,
            "hosts_ingested": sorted(hosts_ingested),
        },
    )
    await db.commit()

    return HarIngestResponse(
        program_id=program_id,
        endpoints_created=total_created,
        endpoints_deduplicated=total_deduped,
        out_of_scope_skipped=out_of_scope,
        hosts_ingested=sorted(hosts_ingested),
        warnings=warnings,
    )
