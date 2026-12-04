from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth_schemas import (
    AuditLogResponse,
    CreateUserRequest,
    UpdateUserStatusRequest,
    UserResponse,
)
from app.core.audit import write_audit_log
from app.core.deps import require_roles
from app.core.exceptions import AppError
from app.core.security import hash_password
from app.db.models import AuditLog, User
from app.db.session import get_async_db

router = APIRouter(prefix="/api/v1", tags=["Users & Governance"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get(
    "/users",
    response_model=list[UserResponse],
    summary="List all user accounts (admin only)",
)
async def list_users(
    _admin: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_async_db),
) -> list[UserResponse]:
    result = await db.execute(select(User).order_by(desc(User.created_at)))
    return [UserResponse.model_validate(u) for u in result.scalars().all()]


@router.post(
    "/users",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new user account with a specified role (admin only)",
)
async def create_user(
    payload: CreateUserRequest,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_async_db),
) -> UserResponse:
    new_user = User(
        email=payload.email.lower(),
        username=payload.username.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(new_user)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(
            message="A user with that email or username already exists.",
            code="user_already_exists",
            status_code=status.HTTP_409_CONFLICT,
        ) from exc

    await write_audit_log(
        db,
        action="user.created",
        resource_type="user",
        resource_id=str(new_user.id),
        user_id=admin.id,
        source_ip=_client_ip(request),
        details={"created_username": new_user.username, "role": new_user.role},
    )
    await db.commit()
    await db.refresh(new_user)
    return UserResponse.model_validate(new_user)


@router.patch(
    "/users/{user_id}/status",
    response_model=UserResponse,
    summary="Activate or deactivate a user account (admin only)",
)
async def update_user_status(
    user_id: uuid.UUID,
    payload: UpdateUserStatusRequest,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_async_db),
) -> UserResponse:
    if user_id == admin.id and not payload.is_active:
        raise AppError(
            message="Administrators cannot deactivate their own account.",
            code="self_deactivation_denied",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    target_user = await db.get(User, user_id)
    if target_user is None:
        raise AppError(
            message="User not found.",
            code="user_not_found",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    target_user.is_active = payload.is_active
    await write_audit_log(
        db,
        action="user.status_updated",
        resource_type="user",
        resource_id=str(target_user.id),
        user_id=admin.id,
        source_ip=_client_ip(request),
        details={"target_username": target_user.username, "is_active": payload.is_active},
    )
    await db.commit()
    await db.refresh(target_user)
    return UserResponse.model_validate(target_user)


@router.get(
    "/audit-logs",
    response_model=list[AuditLogResponse],
    summary="Inspect append-only security audit logs (admin only)",
)
async def list_audit_logs(
    action: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=100),
    _admin: User = Depends(require_roles("admin")),
    db: AsyncSession = Depends(get_async_db),
) -> list[AuditLogResponse]:
    stmt = select(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    result = await db.execute(stmt)
    return [AuditLogResponse.model_validate(row) for row in result.scalars().all()]
