from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import redis.asyncio as aioredis

from app.core.config import settings


@asynccontextmanager
async def get_redis() -> AsyncIterator[aioredis.Redis]:
    """Yields an authenticated async Redis client and closes it cleanly on exit."""
    client = aioredis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        password=settings.redis_password,
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    try:
        yield client
    finally:
        await client.aclose()
