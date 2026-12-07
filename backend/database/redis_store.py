"""
backend/database/redis_store.py

Optional Redis coordination and caching layer for NetrIQ:
- Rate-limiting fixed-window counters (RateLimitMiddleware)
- Short-lived ingest replay & batch idempotency caches
- Ephemeral telemetry / KPI caching

SECURITY INVARIANT:
Redis is strictly optional and NEVER authoritative for ARC containment,
sensor trust scores, or sealed audit records. If Redis is offline or disabled,
all callers degrade gracefully to in-memory / PostgreSQL durability.
"""

import os
from typing import Any, Optional

import redis.asyncio as aioredis

from backend.config.database import get_database_settings
from backend.utils.logger import get_logger

logger = get_logger(__name__)


class RedisManager:
    """Async Redis connection manager with safe non-authoritative degradation."""

    client: Optional[Any] = None
    _enabled: bool = False

    @classmethod
    async def connect(cls, client_override: Optional[Any] = None) -> bool:
        if client_override is not None:
            cls.client = client_override
            cls._enabled = True
            return True

        settings = get_database_settings()
        enabled = os.getenv("REDIS_ENABLED", str(settings.redis_enabled)).lower() in ("true", "1", "yes")
        cls._enabled = enabled
        if not enabled:
            logger.info("[RedisManager] REDIS_ENABLED=false; ephemeral Redis cache inactive.")
            return False

        redis_url = os.getenv("REDIS_URL", settings.redis_url)
        try:
            client = aioredis.from_url(
                redis_url,
                decode_responses=True,
                socket_connect_timeout=5,
                socket_timeout=5,
            )
            await client.ping()
            cls.client = client
            logger.info("[RedisManager] Connected to Redis.")
            return True
        except Exception as exc:
            cls.client = None
            logger.warning(f"[RedisManager] Redis unavailable ({exc}); degrading to local in-memory state.")
            return False

    @classmethod
    async def close(cls) -> None:
        if cls.client is not None:
            try:
                await cls.client.aclose()
            except Exception:
                pass
            cls.client = None
        cls._enabled = False

    @classmethod
    def is_connected(cls) -> bool:
        return cls.client is not None

    @classmethod
    async def health_check(cls) -> bool:
        if cls.client is None:
            return False
        try:
            res = await cls.client.ping()
            return bool(res)
        except Exception as exc:
            logger.warning(f"[RedisManager] Health check failed: {exc}")
            return False

    @classmethod
    async def incr_window(cls, key: str, window_seconds: int) -> Optional[tuple[int, int]]:
        """
        Increments a fixed-window counter and sets TTL on first hit.
        Returns (count, ttl_remaining) or None if Redis is offline.
        """
        if cls.client is None:
            return None
        try:
            count = int(await cls.client.incr(key))
            if count == 1:
                await cls.client.expire(key, int(window_seconds))
                ttl = int(window_seconds)
            else:
                ttl = int(await cls.client.ttl(key))
                if ttl <= 0:
                    await cls.client.expire(key, int(window_seconds))
                    ttl = int(window_seconds)
            return count, max(1, ttl)
        except Exception as exc:
            logger.debug(f"[RedisManager] incr_window degraded: {exc}")
            return None

    @classmethod
    async def check_and_set_idempotency(cls, key: str, ttl_seconds: int = 86400) -> Optional[bool]:
        """
        Atomically claims an idempotency/replay key in Redis (SET NX EX).
        Returns True if newly claimed, False if already seen, or None if Redis is offline.
        """
        if cls.client is None:
            return None
        try:
            claimed = await cls.client.set(key, "1", nx=True, ex=int(ttl_seconds))
            return bool(claimed)
        except Exception as exc:
            logger.debug(f"[RedisManager] check_and_set_idempotency degraded: {exc}")
            return None
