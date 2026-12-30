import time
import asyncio
import os
from collections import OrderedDict
from fastapi import Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from backend.config.security import get_verified_client_ip, is_production_env
from backend.utils.logger import get_logger

logger = get_logger(__name__)

# Configurable limits
MAX_CACHE_ENTRIES = int(os.getenv("RATE_LIMIT_MAX_CACHE_ENTRIES", "10000"))
EVICTION_BATCH_SIZE = int(os.getenv("RATE_LIMIT_EVICTION_BATCH_SIZE", "1000"))

DEFAULT_GENERAL_LIMIT = int(os.getenv("RATE_LIMIT_GENERAL_MAX", "300"))
DEFAULT_AUTH_LIMIT = int(os.getenv("RATE_LIMIT_AUTH_MAX", "30"))
DEFAULT_INGEST_LIMIT = int(os.getenv("RATE_LIMIT_INGEST_MAX", "1200"))
DEFAULT_WINDOW_SECONDS = 60
MAX_PAYLOAD_BYTES_LIMIT = int(os.getenv("RATE_LIMIT_MAX_PAYLOAD_BYTES", str(5 * 1024 * 1024)))


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Hardened multi-store rate limiter.
    Features:
    1. Multi-tier bucket partitioning (Auth vs Ingest vs General) + per-sensor / per-tenant keys.
    2. Shared Redis + PostgreSQL counters with fail-closed controls for sensitive/production tiers.
    3. Payload Content-Length enforcement.
    4. Bounded LRU eviction on non-critical local fallback.
    """
    def __init__(
        self,
        app,
        max_requests: int = DEFAULT_GENERAL_LIMIT,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        auth_max: int = DEFAULT_AUTH_LIMIT,
        ingest_max: int = DEFAULT_INGEST_LIMIT,
    ):
        super().__init__(app)
        self.max_requests = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", str(max_requests)))
        self.window_seconds = window_seconds
        self.auth_max = auth_max
        self.ingest_max = ingest_max

        # Bounded LRU store: key -> {"count": int, "reset_time": float}
        self._cache: OrderedDict[str, dict] = OrderedDict()
        self._lock = asyncio.Lock()

    def _get_client_ip(self, request: Request) -> str:
        """Extracts verified client IP resistant to untrusted X-Forwarded-For spoofing."""
        ip = get_verified_client_ip(request)
        return "127.0.0.1" if ip == "unknown" else ip

    def _determine_bucket_and_limit(self, path: str) -> tuple[str, int, int]:
        """
        Categorizes path into (bucket_name, max_requests, window_seconds).
        """
        # Strict Auth endpoints
        if path.startswith("/api/v1/auth/") or path.startswith("/auth/"):
            return "auth", self.auth_max, self.window_seconds

        # Machine telemetry / sensor ingestion endpoints
        if path.startswith("/api/v1/sensor") or path.startswith("/api/v1/events") or "/sensors/heartbeat" in path or "/sensors/eve" in path:
            return "ingest", self.ingest_max, self.window_seconds

        # General application routes
        return "general", self.max_requests, self.window_seconds

    def _build_rate_limit_keys(self, request: Request, bucket: str, client_ip: str, path: str) -> list[str]:
        import hashlib
        keys = [f"auth:{client_ip}:{path}" if bucket == "auth" else f"{bucket}:{client_ip}"]
        if bucket == "ingest":
            # Never bucket pre-auth requests by unverified X-Tenant-ID headers (prevents cross-tenant 429 DoS).
            # Use verified user tenant when already attached, or sensor credential SHA-256 fingerprint.
            auth_user = getattr(request.state, "user", None)
            if isinstance(auth_user, dict) and auth_user.get("tenant_id"):
                keys.append(f"ingest:tenant:{auth_user['tenant_id']}")
            skey = request.headers.get("X-Sensor-Key")
            if skey:
                skey_fp = hashlib.sha256(skey.encode("utf-8")).hexdigest()[:16]
                keys.append(f"ingest:sensor:{skey_fp}")
        return keys

    def _evict_stale_or_oldest(self, now: float):
        """
        Prunes cache without clearing all entries.
        1. First removes expired windows.
        2. If still over capacity, pops oldest entries via FIFO/LRU order.
        """
        # 1. Remove expired
        expired = [k for k, v in self._cache.items() if now > v["reset_time"]]
        for k in expired:
            self._cache.pop(k, None)

        # 2. If still over limit, evict batch from oldest
        if len(self._cache) > MAX_CACHE_ENTRIES:
            num_to_pop = min(EVICTION_BATCH_SIZE, len(self._cache))
            for _ in range(num_to_pop):
                self._cache.popitem(last=False)

    @staticmethod
    def _is_tier_fail_closed(bucket: str) -> bool:
        if bucket == "auth":
            return os.getenv(
                "RATE_LIMIT_AUTH_FAIL_CLOSED",
                "true" if is_production_env() else "false",
            ).lower() in ("true", "1", "yes")
        if bucket == "ingest":
            return os.getenv(
                "RATE_LIMIT_INGEST_FAIL_CLOSED",
                "true" if is_production_env() else "false",
            ).lower() in ("true", "1", "yes")
        return False

    @staticmethod
    def _rate_limit_unavailable_response(path: str, bucket: str = "auth") -> JSONResponse:
        logger.critical(
            f"[RateLimit] FAIL-CLOSED: Shared rate-limit stores unavailable for {bucket} route {path}."
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "error": "RateLimitUnavailable",
                "message": f"Shared rate-limit verification unavailable for {bucket} tier; failing closed.",
            },
        )

    async def dispatch(self, request: Request, call_next):
        client_ip = self._get_client_ip(request)
        path = request.url.path

        # Whitelist internal health checks and documentation schemas
        if path in ("/api/v1/health", "/health", "/docs", "/openapi.json", "/redoc"):
            return await call_next(request)

        content_len = request.headers.get("content-length")
        if content_len:
            try:
                if int(content_len) > MAX_PAYLOAD_BYTES_LIMIT:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"error": "PayloadTooLarge", "message": "Request payload exceeds configured byte limit."},
                    )
            except ValueError:
                pass

        bucket, limit, window = self._determine_bucket_and_limit(path)
        limit_keys = self._build_rate_limit_keys(request, bucket, client_ip, path)
        now = time.time()

        try:
            try:
                from backend.database.redis_store import RedisManager
                if RedisManager.is_connected():
                    all_ok = True
                    for ckey in limit_keys:
                        redis_res = await RedisManager.incr_window(f"rl:{ckey}", window)
                        if redis_res is None:
                            all_ok = False
                            break
                        count, retry_after = redis_res
                        if count > limit:
                            logger.warning(
                                f"[RateLimit] Redis rate limit exceeded for {ckey} on [{bucket}] {path} "
                                f"({count}/{limit}). Retry-After: {retry_after}s"
                            )
                            return JSONResponse(
                                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                                content={
                                    "error": "TooManyRequests",
                                    "message": f"Rate limit exceeded for {bucket} tier. Try again in {retry_after} seconds.",
                                    "retry_after": retry_after
                                },
                                headers={"Retry-After": str(retry_after)}
                            )
                    if all_ok:
                        return await call_next(request)
            except Exception as redis_err:
                logger.warning(f"[RateLimit] Redis evaluation failed ({redis_err}); checking PostgreSQL shared fallback.")

            # Shared atomic fallback across backend instances via PostgreSQL
            from backend.database.postgres.connection import PostgresManager
            if PostgresManager.is_connected():
                from backend.database.postgres.repositories import PostgresRateLimitRepository
                pg_repo = PostgresRateLimitRepository()
                for ckey in limit_keys:
                    pg_res = await pg_repo.incr_window(f"rl:{ckey}", window)
                    count, retry_after = pg_res
                    if count > limit:
                        logger.warning(
                            f"[RateLimit] PostgreSQL shared fallback limit exceeded for {ckey} on [{bucket}] {path} "
                            f"({count}/{limit}). Retry-After: {retry_after}s"
                        )
                        return JSONResponse(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            content={
                                "error": "TooManyRequests",
                                "message": f"Rate limit exceeded for {bucket} tier. Try again in {retry_after} seconds.",
                                "retry_after": retry_after,
                            },
                            headers={"Retry-After": str(retry_after)},
                        )
                return await call_next(request)

            # Neither Redis nor PostgreSQL shared store is available.
            if self._is_tier_fail_closed(bucket):
                return self._rate_limit_unavailable_response(path, bucket)

            cache_key = limit_keys[0]
            async with self._lock:
                if len(self._cache) >= MAX_CACHE_ENTRIES:
                    self._evict_stale_or_oldest(now)

                record = self._cache.get(cache_key)

                if not record or now > record["reset_time"]:
                    # New window
                    record = {"count": 1, "reset_time": now + window}
                    self._cache[cache_key] = record
                else:
                    record["count"] += 1
                    # Move to end (LRU touch)
                    self._cache.move_to_end(cache_key)

                    if record["count"] > limit:
                        retry_after = max(1, int(record["reset_time"] - now))
                        logger.warning(
                            f"[RateLimit] Rate limit exceeded for {client_ip} on [{bucket}] {path} "
                            f"({record['count']}/{limit}). Retry-After: {retry_after}s"
                        )
                        return JSONResponse(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            content={
                                "error": "TooManyRequests",
                                "message": f"Rate limit exceeded for {bucket} tier. Try again in {retry_after} seconds.",
                                "retry_after": retry_after
                            },
                            headers={"Retry-After": str(retry_after)}
                        )

        except Exception as e:
            logger.error(f"[RateLimit] Error during rate limit evaluation: {e}")
            if self._is_tier_fail_closed(bucket):
                return self._rate_limit_unavailable_response(path, bucket)
            # Fail safely for non-critical local tiers: do not crash server
            return await call_next(request)

        return await call_next(request)
