from __future__ import annotations

import hmac
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import status

from app.core.config import settings
from app.core.exceptions import AppError
from app.core.redis_client import get_redis

_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=2,
)

# Precomputed dummy hash used to keep login response timing uniform for unknown users
_DUMMY_PASSWORD_HASH = _password_hasher.hash("Dummy-Timing-Guard-99!")

_PASSWORD_UPPER_RE = re.compile(r"[A-Z]")
_PASSWORD_LOWER_RE = re.compile(r"[a-z]")
_PASSWORD_DIGIT_RE = re.compile(r"[0-9]")


def validate_password_strength(password: str) -> str:
    """Enforces baseline password policy without echoing the password."""
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if len(password) > 128:
        raise ValueError("Password must not exceed 128 characters.")
    if not (
        _PASSWORD_UPPER_RE.search(password)
        and _PASSWORD_LOWER_RE.search(password)
        and _PASSWORD_DIGIT_RE.search(password)
    ):
        raise ValueError(
            "Password must include at least one uppercase letter, one lowercase letter, and one digit."
        )
    return password


def hash_password(plain_password: str) -> str:
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        return _password_hasher.verify(stored_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def run_dummy_password_check(plain_password: str) -> None:
    """Mitigates username enumeration via timing side channels."""
    verify_password(plain_password, _DUMMY_PASSWORD_HASH)


def password_needs_rehash(stored_hash: str) -> bool:
    return _password_hasher.check_needs_rehash(stored_hash)


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _create_jwt(
    *,
    subject: str,
    token_type: str,
    expires_delta: timedelta,
    extra_claims: dict[str, Any] | None = None,
) -> tuple[str, str, int]:
    now = datetime.now(timezone.utc)
    expire = now + expires_delta
    jti = uuid.uuid4().hex
    payload: dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "iss": settings.app_name,
    }
    if extra_claims:
        payload.update(extra_claims)

    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    ttl_seconds = max(1, int(expires_delta.total_seconds()))
    return encoded, jti, ttl_seconds


def create_access_token(user_id: uuid.UUID, role: str) -> tuple[str, str, int]:
    return _create_jwt(
        subject=str(user_id),
        token_type="access",
        expires_delta=timedelta(minutes=settings.jwt_access_token_expire_minutes),
        extra_claims={"role": role},
    )


def create_refresh_token(user_id: uuid.UUID) -> tuple[str, str, int]:
    return _create_jwt(
        subject=str(user_id),
        token_type="refresh",
        expires_delta=timedelta(days=settings.jwt_refresh_token_expire_days),
    )


def decode_token(token: str, expected_type: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.app_name,
            options={"require": ["sub", "type", "jti", "exp", "iat", "iss"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AppError(
            message="Token has expired.",
            code="token_expired",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from exc
    except jwt.PyJWTError as exc:
        raise AppError(
            message="Invalid authentication token.",
            code="invalid_token",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from exc

    if payload.get("type") != expected_type:
        raise AppError(
            message="Invalid token type for this operation.",
            code="invalid_token_type",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    return payload


async def store_refresh_jti(user_id: str, jti: str, ttl_seconds: int) -> None:
    async with get_redis() as r:
        await r.setex(f"bbb:refresh:{user_id}:{jti}", ttl_seconds, "active")


async def consume_refresh_jti(user_id: str, jti: str) -> bool:
    """Atomically consumes a refresh token JTI so each refresh token is single-use."""
    key = f"bbb:refresh:{user_id}:{jti}"
    async with get_redis() as r:
        deleted = await r.delete(key)
    return deleted == 1


async def revoke_access_jti(jti: str, exp_timestamp: int) -> None:
    remaining = exp_timestamp - int(datetime.now(timezone.utc).timestamp())
    if remaining <= 0:
        return
    async with get_redis() as r:
        await r.setex(f"bbb:revoked:access:{jti}", remaining, "1")


async def is_access_jti_revoked(jti: str) -> bool:
    async with get_redis() as r:
        return bool(await r.exists(f"bbb:revoked:access:{jti}"))
