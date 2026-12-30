"""
backend/config/security.py

Centralized security primitives shared across auth, transport, middleware, and ARC:
1. Canonical environment detection ('production' / 'prod').
2. Production secret strength & placeholder rejection.
3. Bounded distributed/local JWT JTI revocation store.
4. Trusted-proxy client IP extraction resistant to X-Forwarded-For spoofing.
"""

import ipaddress
import os
import secrets
import time
from collections import OrderedDict
from enum import Enum
from typing import Any, Optional

from backend.utils.logger import get_logger

logger = get_logger(__name__)

_KNOWN_INSECURE_SECRETS = {
    "netriq_super_secret_jwt_key_32_bytes_min!!",
    "netriq_production_demo_secret_key_32_chars_min!",
    "netriq_audit_isolated_signing_secret_key_2026!",
    "netriq_pipeline_isolated_master_secret_2026!",
    "secret",
    "secret_key",
    "changeme",
    "admin",
    "placeholder",
    "default",
}

_INSECURE_PREFIXES = ("change_this", "changeme", "placeholder", "example", "test_secret", "demo_")

_MAX_REVOKED_CACHE = 50000
_REVOKED_JTIS: "OrderedDict[str, float]" = OrderedDict()


def get_environment() -> str:
    """Returns normalized runtime environment string."""
    return os.getenv("ENVIRONMENT", os.getenv("ENV", "development")).strip().lower()


def is_production_env() -> bool:
    """Unified production check accepting both 'production' and 'prod'."""
    return get_environment() in ("production", "prod")


def is_placeholder_secret(value: Optional[str], min_length: int = 32) -> bool:
    """Returns True if secret is empty, shorter than min_length, or matches placeholder/demo values."""
    if not value:
        return True
    cleaned = value.strip()
    if len(cleaned) < min_length:
        return True
    lowered = cleaned.lower()
    if lowered in _KNOWN_INSECURE_SECRETS:
        return True
    return any(lowered.startswith(prefix) or "change_this" in lowered for prefix in _INSECURE_PREFIXES)


def validate_production_secret(
    name: str,
    raw_value: Optional[str],
    *,
    dev_fallback: Optional[str] = None,
    min_length: int = 32,
) -> str:
    """
    Validates a cryptographic signing secret cleanly across all security subsystems.
    In production/prod, aborts startup if missing, short, or set to a placeholder/demo secret.
    """
    if is_production_env():
        if is_placeholder_secret(raw_value, min_length=min_length):
            raise RuntimeError(
                f"FATAL SECURITY ERROR: {name} must be configured with a non-placeholder "
                f"secret of at least {min_length} characters in production."
            )
        return str(raw_value).strip()

    if raw_value and raw_value.strip():
        cleaned = raw_value.strip()
        if cleaned.lower() in _KNOWN_INSECURE_SECRETS or "change_this" in cleaned.lower():
            logger.warning(
                f"SECURITY WARNING: {name} is using a development/placeholder secret. "
                "Do not deploy this key in production."
            )
        return cleaned

    if dev_fallback:
        logger.warning(f"SECURITY WARNING: {name} not set. Using local development fallback secret.")
        return dev_fallback

    logger.warning(f"SECURITY WARNING: {name} not set. Generated ephemeral random secret for this session.")
    return secrets.token_hex(32)


async def revoke_jti(jti: Optional[str], ttl_seconds: int = 86400) -> bool:
    """
    Records a revoked JWT JTI across local cache, Redis, and PostgreSQL (if active).
    Returns True only when required durable/shared revocation persistence succeeds.
    Returns False if an active/configured durable revocation store fails to persist.
    """
    if not jti:
        return True
    now = time.time()
    expires_at = now + max(60, ttl_seconds)

    redis_enabled = os.getenv("REDIS_ENABLED", "false").strip().lower() in ("true", "1", "yes")
    redis_written = False
    redis_failed = False
    try:
        from backend.database.redis_store import RedisManager

        if RedisManager.is_connected() and RedisManager.client is not None:
            await RedisManager.client.set(f"revoked:jti:{jti}", "1", ex=max(60, ttl_seconds))
            redis_written = True
        elif redis_enabled and is_production_env():
            redis_failed = True
    except Exception as redis_err:
        redis_failed = True
        logger.error(f"[Security] Failed to persist JTI revocation to Redis: {redis_err}")

    pg_active = False
    pg_written = False
    pg_failed = False
    try:
        from backend.database.postgres.connection import PostgresManager

        if PostgresManager.is_connected():
            pg_active = True
            from backend.database.collections import idempotency_repo

            try:
                await idempotency_repo.create(
                    {"key": f"revoked:jti:{jti}", "tenant_id": "global", "timestamp": now}
                )
            except Exception as inner_pg_err:
                existing = await idempotency_repo.list(filter_query={"key": f"revoked:jti:{jti}"}, limit=1)
                if not existing:
                    raise inner_pg_err
            pg_written = True
    except Exception as pg_err:
        pg_failed = True
        logger.error(f"[Security] Failed to persist JTI revocation to PostgreSQL: {pg_err}")

    # Fail closed if an active authoritative PG store failed, or if required Redis failed without PG durable fallback
    if pg_active and pg_failed and not redis_written:
        return False
    if pg_failed or (redis_failed and not pg_written):
        return False

    _REVOKED_JTIS[jti] = expires_at
    _REVOKED_JTIS.move_to_end(jti)
    while len(_REVOKED_JTIS) > _MAX_REVOKED_CACHE:
        _REVOKED_JTIS.popitem(last=False)
    return True


class RevocationStatus(str, Enum):
    REVOKED = "revoked"
    NOT_REVOKED = "not_revoked"
    UNAVAILABLE = "unavailable"


class RevocationVerificationError(RuntimeError):
    """Raised when JTI revocation verification cannot be completed due to store unavailability."""
    pass


async def check_jti_revocation(jti: Optional[str]) -> RevocationStatus:
    """
    Verifies whether an access/refresh JWT JTI has been revoked across Redis and PostgreSQL.
    Distinguishes explicitly between REVOKED, NOT_REVOKED, and UNAVAILABLE so partial
    or total revocation-store outages never fail open as NOT_REVOKED.
    """
    if not jti:
        return RevocationStatus.NOT_REVOKED
    now = time.time()
    exp = _REVOKED_JTIS.get(jti)
    if exp is not None:
        if exp > now:
            return RevocationStatus.REVOKED
        _REVOKED_JTIS.pop(jti, None)

    redis_enabled = os.getenv("REDIS_ENABLED", "false").strip().lower() in ("true", "1", "yes")
    redis_checked = False
    redis_failed = False
    try:
        from backend.database.redis_store import RedisManager

        if RedisManager.is_connected() and RedisManager.client is not None:
            if await RedisManager.client.get(f"revoked:jti:{jti}"):
                _REVOKED_JTIS[jti] = now + 3600
                return RevocationStatus.REVOKED
            redis_checked = True
        elif redis_enabled and is_production_env():
            redis_failed = True
    except Exception as redis_err:
        redis_failed = True
        logger.error(f"[Security] Redis JTI revocation check failed: {redis_err}")

    pg_checked = False
    pg_failed = False
    try:
        from backend.database.postgres.connection import PostgresManager

        if PostgresManager.is_connected():
            from backend.database.collections import idempotency_repo

            rows = await idempotency_repo.list(filter_query={"key": f"revoked:jti:{jti}"}, limit=1)
            if rows:
                _REVOKED_JTIS[jti] = now + 3600
                return RevocationStatus.REVOKED
            pg_checked = True
        elif is_production_env() and bool(os.getenv("DATABASE_URL", "").strip()):
            pg_failed = True
    except Exception as pg_err:
        pg_failed = True
        logger.error(f"[Security] PostgreSQL JTI revocation check failed: {pg_err}")

    if pg_failed or redis_failed:
        logger.error(
            f"[Security] JTI revocation verification incomplete "
            f"(redis_checked={redis_checked}, redis_failed={redis_failed}, "
            f"pg_checked={pg_checked}, pg_failed={pg_failed}); failing closed."
        )
        return RevocationStatus.UNAVAILABLE

    if is_production_env() and not redis_checked and not pg_checked:
        if redis_enabled or bool(os.getenv("DATABASE_URL", "").strip()):
            logger.error("[Security] Neither Redis nor PostgreSQL verified JTI revocation in production; failing closed.")
            return RevocationStatus.UNAVAILABLE

    return RevocationStatus.NOT_REVOKED


async def is_jti_revoked(jti: Optional[str]) -> bool:
    """
    Boolean wrapper over check_jti_revocation().
    Raises RevocationVerificationError when revocation status cannot be reliably verified.
    """
    status_res = await check_jti_revocation(jti)
    if status_res == RevocationStatus.REVOKED:
        return True
    if status_res == RevocationStatus.UNAVAILABLE:
        raise RevocationVerificationError("Token revocation verification store is unavailable.")
    return False


def _is_trusted_proxy(ip_str: str) -> bool:
    raw = os.getenv("TRUSTED_PROXY_IPS", "127.0.0.1,::1").strip()
    if not raw:
        return False
    try:
        peer = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for entry in raw.split(","):
        candidate = entry.strip()
        if not candidate:
            continue
        try:
            if "/" in candidate:
                if peer in ipaddress.ip_network(candidate, strict=False):
                    return True
            elif peer == ipaddress.ip_address(candidate):
                return True
        except ValueError:
            continue
    return False


def get_verified_client_ip(conn: Any) -> str:
    """
    Returns client IP resilient against spoofed X-Forwarded-For headers.
    Only trusts forwarding headers when the immediate TCP peer is a configured trusted proxy,
    selecting the rightmost untrusted IP added by our proxy instead of client-supplied prefixes.
    """
    client = getattr(conn, "client", None)
    peer_ip = getattr(client, "host", None) or "unknown"
    if not _is_trusted_proxy(peer_ip):
        return peer_ip

    headers = getattr(conn, "headers", None) or {}
    real_ip = headers.get("x-real-ip") or headers.get("X-Real-IP")
    xff = headers.get("x-forwarded-for") or headers.get("X-Forwarded-For")

    if xff:
        hops = [h.strip() for h in xff.split(",") if h.strip()]
        for hop in reversed(hops):
            try:
                ipaddress.ip_address(hop)
            except ValueError:
                continue
            if not _is_trusted_proxy(hop):
                return hop

    if real_ip:
        try:
            ipaddress.ip_address(real_ip.strip())
            return real_ip.strip()
        except ValueError:
            pass

    return peer_ip


def is_csrf_origin_valid(conn: Any, *, require_header_when_cookie: bool = False) -> bool:
    """
    Validates Origin / Referer / Sec-Fetch-Site headers for cookie-authenticated
    HTTP mutations and WebSocket upgrades, enforcing exact scheme + host matching.
    """
    from urllib.parse import urlparse
    from backend.middleware.cors import get_allowed_origins

    headers = getattr(conn, "headers", None) or {}
    sec_fetch = str(headers.get("sec-fetch-site") or headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sec_fetch == "cross-site":
        return False

    origin = str(headers.get("origin") or headers.get("Origin") or "").strip()
    if not origin:
        referer = str(headers.get("referer") or headers.get("Referer") or "").strip()
        if referer:
            parsed_ref = urlparse(referer)
            if parsed_ref.scheme and parsed_ref.netloc:
                origin = f"{parsed_ref.scheme}://{parsed_ref.netloc}"

    if not origin:
        return not require_header_when_cookie

    parsed_orig = urlparse(origin)
    orig_scheme = (parsed_orig.scheme or "").lower()
    orig_netloc = (parsed_orig.netloc or "").lower()
    if not orig_scheme or not orig_netloc:
        return False

    allowed = {o.strip().lower() for o in get_allowed_origins() if o}
    if f"{orig_scheme}://{orig_netloc}" in allowed:
        return True

    host_hdr = str(headers.get("host") or headers.get("Host") or "").strip().lower()
    proto = str(headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if not proto:
        url_obj = getattr(conn, "url", None)
        proto = str(getattr(url_obj, "scheme", "https") or "https").lower()
        if proto == "wss":
            proto = "https"
        elif proto == "ws":
            proto = "http"

    return bool(host_hdr and orig_netloc == host_hdr and orig_scheme == proto)
