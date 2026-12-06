from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

import redis.asyncio as aioredis
from fastapi import APIRouter, Response, status
from sqlalchemy import text

from app.api.schemas import DependencyStatus, LivenessResponse, ReadinessResponse, SystemInfoResponse
from app.core.config import settings
from app.db.session import AsyncSessionLocal

logger = logging.getLogger("bbb.health")

router = APIRouter(tags=["System & Health"])


async def _check_postgres() -> DependencyStatus:
    start = time.perf_counter()
    try:
        async with AsyncSessionLocal() as session:
            table_count = (
                await session.execute(
                    text(
                        "SELECT count(*) FROM information_schema.tables "
                        "WHERE table_schema = 'public'"
                    )
                )
            ).scalar_one()
        latency = round((time.perf_counter() - start) * 1000, 2)
        return DependencyStatus(
            status="ok",
            latency_ms=latency,
            detail=f"public_tables={table_count}",
        )
    except Exception:
        logger.exception("PostgreSQL readiness check failed")
        latency = round((time.perf_counter() - start) * 1000, 2)
        return DependencyStatus(
            status="error",
            latency_ms=latency,
            detail="database_unreachable",
        )


async def _check_redis() -> DependencyStatus:
    start = time.perf_counter()
    client = aioredis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        password=settings.redis_password,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    try:
        pong = await client.ping()
        latency = round((time.perf_counter() - start) * 1000, 2)
        if pong:
            return DependencyStatus(status="ok", latency_ms=latency, detail="pong")
        return DependencyStatus(status="error", latency_ms=latency, detail="unexpected_reply")
    except Exception:
        logger.exception("Redis readiness check failed")
        latency = round((time.perf_counter() - start) * 1000, 2)
        return DependencyStatus(status="error", latency_ms=latency, detail="redis_unreachable")
    finally:
        await client.aclose()


@router.get("/health", response_model=LivenessResponse, summary="Service liveness probe")
async def liveness() -> LivenessResponse:
    return LivenessResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        timestamp_utc=datetime.now(timezone.utc),
    )


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    summary="Deep readiness probe (PostgreSQL + Redis)",
)
async def readiness(response: Response) -> ReadinessResponse:
    pg_status = await _check_postgres()
    redis_status = await _check_redis()

    all_ok = pg_status.status == "ok" and redis_status.status == "ok"
    if not all_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return ReadinessResponse(
        status="ready" if all_ok else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        timestamp_utc=datetime.now(timezone.utc),
        dependencies={
            "postgres": pg_status,
            "redis": redis_status,
        },
    )


@router.get(
    "/api/v1/system/info",
    response_model=SystemInfoResponse,
    summary="Safe runtime metadata and scope policy defaults",
)
async def system_info() -> SystemInfoResponse:
    return SystemInfoResponse(
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        scope_defaults={
            "allow_private_ips": settings.scope_allow_private_ips,
            "default_max_rps": settings.scope_default_max_rps,
            "require_human_approval_active": settings.scope_require_human_approval_active,
        },
        implemented_phases=[
            "phase-0-architecture",
            "phase-1-kali-infrastructure",
            "phase-2-repo-and-policies",
            "phase-3-postgres-redis-alembic",
            "phase-4-fastapi-core",
            "phase-5-auth-rbac-audit",
            "phase-6-target-intake-scope-engine",
            "phase-7-celery-orchestrator",
            "phase-8-program-intel-passive-recon",
            "phase-9-sandboxed-tools-sarif",
            "phase-10-ai-triage-ollama",
            "phase-11-report-generator-wf08",
            "phase-12-operator-dashboard",
            "phase-13-safe-active-validation-lab",
            "phase-13-safe-active-checks-lab",
            "phase-14-unified-knowledge-coverage",
            "phase-15-live-static-scanners-wf04",
            "phase-16-surface-discovery-and-idor-diff",
        ],
    )
