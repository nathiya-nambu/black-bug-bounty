from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth_schemas import (
    BootstrapAdminRequest,
    LoginRequest,
    LogoutRequest,
    MessageResponse,
    RefreshTokenRequest,
    TokenPairResponse,
    UserResponse,
)
from app.core.audit import write_audit_log
from app.core.deps import AuthContext, get_auth_context, get_current_user
from app.core.exceptions import AppError
from app.core.rate_limit import (
    clear_failed_logins,
    enforce_login_rate_limit,
    record_failed_login,
)
from app.core.security import (
    consume_refresh_jti,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    password_needs_rehash,
    revoke_access_jti,
    run_dummy_password_check,
    store_refresh_jti,
    verify_password,
)
from app.db.models import User
from app.db.session import get_async_db

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post(
    "/bootstrap",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create initial admin account (works only when database has zero users)",
)
async def bootstrap_admin(
    payload: BootstrapAdminRequest,
    request: Request,
    db: AsyncSession = Depends(get_async_db),
) -> UserResponse:
    # Serialize first-admin bootstrap attempts within PostgreSQL. Without a
    # transaction-scoped advisory lock, two simultaneous requests can both see
    # an empty users table and create separate privileged accounts.
    await db.execute(text("SELECT pg_advisory_xact_lock(741923810246)"))
    existing_count = (await db.execute(select(func.count(User.id)))).scalar_one()
    if existing_count > 0:
        raise AppError(
            message="Bootstrap is disabled because an account already exists.",
            code="bootstrap_disabled",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    admin = User(
        email=payload.email.lower(),
        username=payload.username.strip(),
        password_hash=hash_password(payload.password),
        role="admin",
        is_active=True,
    )
    db.add(admin)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(
            message="Unable to bootstrap admin account due to a conflict.",
            code="bootstrap_conflict",
            status_code=status.HTTP_409_CONFLICT,
        ) from exc

    await write_audit_log(
        db,
        action="auth.bootstrap_admin",
        resource_type="user",
        resource_id=str(admin.id),
        user_id=admin.id,
        source_ip=_client_ip(request),
        details={"username": admin.username, "role": admin.role},
    )
    await db.commit()
    await db.refresh(admin)
    return UserResponse.model_validate(admin)


@router.post(
    "/login",
    response_model=TokenPairResponse,
    summary="Authenticate with username or email and issue JWT access + refresh tokens",
)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_async_db),
) -> TokenPairResponse:
    client_ip = _client_ip(request)
    identifier = payload.identifier.strip()

    await enforce_login_rate_limit(client_ip, identifier)

    stmt = select(User).where(
        or_(
            func.lower(User.email) == identifier.lower(),
            func.lower(User.username) == identifier.lower(),
        )
    )
    user = (await db.execute(stmt)).scalar_one_or_none()

    if user is None:
        run_dummy_password_check(payload.password)
        await record_failed_login(client_ip, identifier)
        await write_audit_log(
            db,
            action="auth.login_failed",
            resource_type="auth",
            actor_type="anonymous",
            source_ip=client_ip,
            details={"identifier": identifier.lower(), "reason": "invalid_credentials"},
        )
        await db.commit()
        raise AppError(
            message="Invalid credentials.",
            code="invalid_credentials",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    if not user.is_active:
        run_dummy_password_check(payload.password)
        await record_failed_login(client_ip, identifier)
        await write_audit_log(
            db,
            action="auth.login_failed",
            resource_type="user",
            resource_id=str(user.id),
            user_id=user.id,
            source_ip=client_ip,
            details={"reason": "account_inactive"},
        )
        await db.commit()
        raise AppError(
            message="User account is inactive.",
            code="inactive_user",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    if not verify_password(payload.password, user.password_hash):
        await record_failed_login(client_ip, identifier)
        await write_audit_log(
            db,
            action="auth.login_failed",
            resource_type="user",
            resource_id=str(user.id),
            user_id=user.id,
            source_ip=client_ip,
            details={"reason": "invalid_credentials"},
        )
        await db.commit()
        raise AppError(
            message="Invalid credentials.",
            code="invalid_credentials",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    # Upgrade password hash transparently if Argon2 parameters increase in future releases
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    user.last_login_at = datetime.now(timezone.utc)
    await clear_failed_logins(client_ip, identifier)

    access_token, _access_jti, access_ttl = create_access_token(user.id, user.role)
    refresh_token, refresh_jti, refresh_ttl = create_refresh_token(user.id)
    await store_refresh_jti(str(user.id), refresh_jti, refresh_ttl)

    await write_audit_log(
        db,
        action="auth.login_success",
        resource_type="user",
        resource_id=str(user.id),
        user_id=user.id,
        source_ip=client_ip,
        details={"role": user.role},
    )
    await db.commit()
    await db.refresh(user)

    return TokenPairResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in_seconds=access_ttl,
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/refresh",
    response_model=TokenPairResponse,
    summary="Rotate single-use refresh token and issue a fresh token pair",
)
async def refresh_tokens(
    payload: RefreshTokenRequest,
    request: Request,
    db: AsyncSession = Depends(get_async_db),
) -> TokenPairResponse:
    decoded = decode_token(payload.refresh_token, expected_type="refresh")
    user_id_str = str(decoded["sub"])
    old_jti = str(decoded["jti"])

    consumed = await consume_refresh_jti(user_id_str, old_jti)
    if not consumed:
        raise AppError(
            message="Refresh token has already been used or revoked.",
            code="refresh_token_revoked",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    try:
        user_id = uuid.UUID(user_id_str)
    except ValueError as exc:
        raise AppError(
            message="Invalid token subject.",
            code="invalid_token",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from exc

    user = await db.get(User, user_id)
    if user is None or not user.is_active:
        raise AppError(
            message="User account is inactive or no longer exists.",
            code="inactive_user",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    access_token, _access_jti, access_ttl = create_access_token(user.id, user.role)
    new_refresh_token, new_refresh_jti, refresh_ttl = create_refresh_token(user.id)
    await store_refresh_jti(str(user.id), new_refresh_jti, refresh_ttl)

    await write_audit_log(
        db,
        action="auth.token_refreshed",
        resource_type="user",
        resource_id=str(user.id),
        user_id=user.id,
        source_ip=_client_ip(request),
    )
    await db.commit()

    return TokenPairResponse(
        access_token=access_token,
        refresh_token=new_refresh_token,
        expires_in_seconds=access_ttl,
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Revoke active access token and optional refresh token",
)
async def logout(
    request: Request,
    payload: LogoutRequest | None = None,
    auth: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_async_db),
) -> MessageResponse:
    await revoke_access_jti(auth.token_jti, auth.token_exp)

    if payload and payload.refresh_token:
        try:
            decoded = decode_token(payload.refresh_token, expected_type="refresh")
            if str(decoded["sub"]) == str(auth.user.id):
                await consume_refresh_jti(str(auth.user.id), str(decoded["jti"]))
        except AppError:
            pass

    await write_audit_log(
        db,
        action="auth.logout",
        resource_type="user",
        resource_id=str(auth.user.id),
        user_id=auth.user.id,
        source_ip=_client_ip(request),
    )
    await db.commit()

    return MessageResponse(message="Logged out successfully.")


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Return the currently authenticated user's profile",
)
async def get_me(user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(user)
