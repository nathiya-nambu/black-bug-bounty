from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditLog


async def write_audit_log(
    db: AsyncSession,
    *,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    user_id: uuid.UUID | None = None,
    actor_type: str = "user",
    source_ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Appends a governance audit entry into PostgreSQL."""
    entry = AuditLog(
        user_id=user_id,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        source_ip=source_ip,
        details=details or {},
    )
    db.add(entry)
    await db.flush()
    return entry
