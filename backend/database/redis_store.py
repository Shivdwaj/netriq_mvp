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

    _INCR_WINDOW_LUA = """
    local current = redis.call('INCR', KEYS[1])
    if current == 1 then
        redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
        return {current, tonumber(ARGV[1])}
    end
    local ttl = redis.call('TTL', KEYS[1])
    if ttl <= 0 then
        redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
        ttl = tonumber(ARGV[1])
    end
    return {current, ttl}
    """

    @classmethod
    async def incr_window(cls, key: str, window_seconds: int) -> Optional[tuple[int, int]]:
        """
        Atomically increments a fixed-window counter and sets TTL via Lua script.
        Returns (count, ttl_remaining) or None if Redis is offline.
        """
        if cls.client is None:
            return None
        try:
            win = max(1, int(window_seconds))
            if hasattr(cls.client, "eval"):
                res = await cls.client.eval(cls._INCR_WINDOW_LUA, 1, key, win)
                return int(res[0]), max(1, int(res[1]))
            count = int(await cls.client.incr(key))
            if count == 1:
                await cls.client.expire(key, win)
                ttl = win
            else:
                ttl = int(await cls.client.ttl(key))
                if ttl <= 0:
                    await cls.client.expire(key, win)
                    ttl = win
            return count, max(1, ttl)
        except Exception as exc:
            logger.debug(f"[RedisManager] incr_window degraded: {exc}")
            return None

    _RELEASE_IF_OWNER_LUA = """
    if redis.call('GET', KEYS[1]) == ARGV[1] then
        return redis.call('DEL', KEYS[1])
    end
    return 0
    """

    @classmethod
    async def check_and_set_idempotency(
        cls,
        key: str,
        ttl_seconds: int = 86400,
        value: str = "1",
        raise_on_error: bool = False,
    ) -> Optional[bool]:
        """
        Atomically claims an idempotency/replay key in Redis (SET NX EX) with an owner value.
        Returns True if newly claimed, False if already seen, or None if Redis is offline.
        """
        if cls.client is None:
            return None
        try:
            claimed = await cls.client.set(key, value, nx=True, ex=int(ttl_seconds))
            return bool(claimed)
        except Exception as exc:
            logger.debug(f"[RedisManager] check_and_set_idempotency degraded: {exc}")
            if raise_on_error:
                raise
            return None

    @classmethod
    async def release_if_owner(cls, key: str, owner_token: str) -> bool:
        """
        Atomically releases a Redis key via Lua ONLY if its stored value matches owner_token.
        Prevents an expired slow request from deleting another request's newer reservation.
        """
        if cls.client is None or not owner_token:
            return False
        if not hasattr(cls.client, "eval"):
            logger.error("[RedisManager] Refusing non-atomic replay release without Lua eval support.")
            return False
        try:
            res = await cls.client.eval(cls._RELEASE_IF_OWNER_LUA, 1, key, owner_token)
            return bool(int(res or 0) == 1)
        except Exception as exc:
            logger.warning(f"[RedisManager] release_if_owner failed for {key}: {exc}")
            return False
