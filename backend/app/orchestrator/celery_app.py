from __future__ import annotations

from celery import Celery

from app.core.config import settings

celery_app = Celery(
    "black_bug_bounty_orchestrator",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["app.orchestrator.tasks"],
)

celery_app.conf.update(
    # Security: strictly JSON serialization (never pickle)
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    # Reliability & time controls
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=300,
    task_time_limit=360,
    result_expires=3600,
    broker_connection_retry_on_startup=True,
)
