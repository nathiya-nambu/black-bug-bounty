from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.auth import router as auth_router
from app.api.health import router as health_router
from app.api.jobs import router as jobs_router
from app.api.programs import router as programs_router
from app.api.knowledge import router as knowledge_router
from app.api.static_scan import router as static_scan_router
from app.api.surface import router as surface_router
from app.api.reports import router as reports_router
from app.api.tools import router as tools_router
from app.api.triage import router as triage_router
from app.api.users import router as users_router
from app.core.config import settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import RequestContextMiddleware
from app.db.session import async_engine

logger = logging.getLogger("bbb.app")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    configure_logging(settings.log_level)
    logger.info(
        "Starting %s v%s (env=%s)",
        settings.app_name,
        settings.app_version,
        settings.app_env,
    )
    yield
    logger.info("Shutting down %s; disposing database pools", settings.app_name)
    await async_engine.dispose()


def create_app() -> FastAPI:
    docs_enabled = settings.app_env != "production"

    app = FastAPI(
        title="Black Bug Bounty AI API",
        version=settings.app_version,
        description=(
            "Fail-closed, AI-assisted bug bounty automation and vulnerability triage API "
            "with auditable workflows and human-controlled testing boundaries."
        ),
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
    )
    app.add_middleware(RequestContextMiddleware)

    register_exception_handlers(app)
    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(users_router)
    app.include_router(programs_router)
    app.include_router(jobs_router)
    app.include_router(tools_router)
    app.include_router(triage_router)
    app.include_router(reports_router)
    app.include_router(knowledge_router)
    app.include_router(static_scan_router)
    app.include_router(surface_router)

    return app


app = create_app()
