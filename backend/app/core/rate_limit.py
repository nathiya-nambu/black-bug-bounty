from __future__ import annotations

import hashlib

from fastapi import status

from app.core.config import settings
from app.core.exceptions import AppError
from app.core.redis_client import get_redis


def _login_rate_key(client_ip: str, identifier: str) -> str:
    digest = hashlib.sha256(f"{client_ip}:{identifier.strip().lower()}".encode("utf-8")).hexdigest()[:32]
    return f"bbb:ratelimit:login:{digest}"


async def enforce_login_rate_limit(client_ip: str, identifier: str) -> None:
    key = _login_rate_key(client_ip, identifier)
    async with get_redis() as r:
        attempts_raw = await r.get(key)
        if attempts_raw is not None and int(attempts_raw) >= settings.auth_login_max_attempts:
            ttl = await r.ttl(key)
            raise AppError(
                message="Too many failed login attempts. Try again later.",
                code="rate_limit_exceeded",
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                details={"retry_after_seconds": max(1, ttl)},
            )


async def record_failed_login(client_ip: str, identifier: str) -> int:
    key = _login_rate_key(client_ip, identifier)
    async with get_redis() as r:
        count = await r.incr(key)
        if count == 1:
            await r.expire(key, settings.auth_login_window_seconds)
    return int(count)


async def clear_failed_logins(client_ip: str, identifier: str) -> None:
    key = _login_rate_key(client_ip, identifier)
    async with get_redis() as r:
        await r.delete(key)
