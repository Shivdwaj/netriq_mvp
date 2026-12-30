import asyncio
import json
import time
import os
import uuid
from collections import defaultdict
from typing import Dict, List, Optional
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status
from backend.auth.jwt_handler import verify_token
from backend.auth.exceptions import TokenExpiredError, InvalidTokenError
from backend.auth.roles import Role
from backend.config.security import (
    RevocationStatus,
    check_jti_revocation,
    get_verified_client_ip,
    is_production_env,
)
from backend.websocket.manager import manager
from backend.database.collections import users_repo
from backend.database.exceptions import DocumentNotFoundError
from backend.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(tags=["websocket"])

# Configurable limits
MAX_PREAUTH_PER_IP = int(os.getenv("WS_MAX_PREAUTH_PER_IP", "5"))
PREAUTH_LEASE_SECONDS = int(os.getenv("WS_PREAUTH_LEASE_SECONDS", "30"))
MAX_PAYLOAD_BYTES = int(os.getenv("WS_MAX_PAYLOAD_BYTES", "65536"))  # 64 KB
SESSION_CHECK_INTERVAL_SECONDS = 60

# Concurrency tracker for unauthenticated connections per client IP (individual leases)
_preauth_leases: Dict[str, Dict[str, float]] = defaultdict(dict)
_legacy_slot_leases: Dict[str, List[str]] = defaultdict(list)
_preauth_lock = asyncio.Lock()

_ACQUIRE_PREAUTH_LUA = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', tonumber(ARGV[1]))
local count = redis.call('ZCARD', KEYS[1])
if count >= tonumber(ARGV[2]) then
    return 0
end
redis.call('ZADD', KEYS[1], tonumber(ARGV[3]), ARGV[4])
redis.call('EXPIRE', KEYS[1], math.max(1, tonumber(ARGV[5])))
return 1
"""

_RELEASE_PREAUTH_LUA = """
local removed = redis.call('ZREM', KEYS[1], ARGV[1])
if redis.call('ZCARD', KEYS[1]) == 0 then
    redis.call('DEL', KEYS[1])
end
return removed
"""


async def _acquire_preauth_lease(client_ip: str) -> Optional[str]:
    """
    Acquires an individually expiring connection lease for client_ip via Redis ZSET Lua.
    Prevents expired stale connections from decrementing or invalidating newer connections.
    Returns the unique lease_id on success, or None if limit reached or Redis Lua is unavailable.
    """
    lease_id = uuid.uuid4().hex
    now = time.time()
    expires_at = now + max(1, PREAUTH_LEASE_SECONDS)

    from backend.database.redis_store import RedisManager

    if RedisManager.is_connected() and RedisManager.client is not None:
        rkey = f"ws:preauth:leases:{client_ip}"
        if not hasattr(RedisManager.client, "eval"):
            logger.error("[WebSocket] Refusing non-atomic Redis pre-auth limiter without Lua eval.")
            return None
        try:
            res = await RedisManager.client.eval(
                _ACQUIRE_PREAUTH_LUA,
                1,
                rkey,
                now,
                MAX_PREAUTH_PER_IP,
                expires_at,
                lease_id,
                max(5, PREAUTH_LEASE_SECONDS + 5),
            )
            return lease_id if int(res or 0) == 1 else None
        except Exception as err:
            logger.error(f"[WebSocket] Pre-auth Lua lease acquisition failed: {err}")
            return None

    require_shared = (
        os.getenv("WS_REQUIRE_SHARED_LIMIT", "false").strip().lower() in ("true", "1", "yes")
        or (is_production_env() and getattr(RedisManager, "_enabled", False))
    )
    if require_shared:
        logger.error("[WebSocket] Failing closed: Redis unavailable while shared pre-auth rate limiting is required.")
        return None

    async with _preauth_lock:
        leases = _preauth_leases[client_ip]
        expired = [cid for cid, exp in leases.items() if exp <= now]
        for cid in expired:
            del leases[cid]
        if len(leases) >= MAX_PREAUTH_PER_IP:
            return None
        leases[lease_id] = expires_at
        return lease_id


async def _release_preauth_lease(client_ip: str, lease_id: Optional[str]) -> None:
    """Releases only the specified individual pre-auth connection lease atomically."""
    if not lease_id:
        return
    from backend.database.redis_store import RedisManager

    if RedisManager.is_connected() and RedisManager.client is not None:
        rkey = f"ws:preauth:leases:{client_ip}"
        if hasattr(RedisManager.client, "eval"):
            try:
                await RedisManager.client.eval(_RELEASE_PREAUTH_LUA, 1, rkey, lease_id)
            except Exception as err:
                logger.warning(f"[WebSocket] Pre-auth Lua lease release failed for {lease_id}: {err}")
        return

    async with _preauth_lock:
        leases = _preauth_leases.get(client_ip)
        if leases is not None:
            leases.pop(lease_id, None)
            if not leases:
                _preauth_leases.pop(client_ip, None)


async def _acquire_preauth_slot(client_ip: str) -> bool:
    """Boolean compatibility wrapper backed by individual ZSET leases."""
    lease_id = await _acquire_preauth_lease(client_ip)
    if lease_id is None:
        return False
    _legacy_slot_leases[client_ip].append(lease_id)
    return True


async def _release_preauth_slot(client_ip: str, lease_id: Optional[str] = None) -> None:
    """Release compatibility wrapper backed by individual ZSET leases."""
    target_lease = lease_id
    if target_lease is None and _legacy_slot_leases.get(client_ip):
        target_lease = _legacy_slot_leases[client_ip].pop()
    await _release_preauth_lease(client_ip, target_lease)


@router.websocket("/ws")
@router.websocket("/api/v1/ws")
@router.websocket("/api/v1/stream")
async def websocket_endpoint(websocket: WebSocket):
    """
    Hardened Live Updates WebSocket endpoint (WS /api/v1/stream, WS /ws).
    Streams real-time incident notifications, threat detections, and telemetry.
    
    Security Controls:
    1. Pre-auth individual connection leases per IP (prevents file descriptor exhaustion & cross-connection release bugs).
    2. Strict 5-second authentication handshake timeout.
    3. Maximum frame size enforcement (64 KB) to prevent memory allocation attacks.
    4. Periodic session & role re-validation to revoke access for locked/deactivated accounts.
    """
    client_ip = get_verified_client_ip(websocket)

    lease_id = await _acquire_preauth_lease(client_ip)
    if not lease_id:
        logger.warning(f"[WebSocket] Connection rejected: Pre-auth concurrency limit reached for IP {client_ip}")
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    slot_released = False
    user_id = None
    role = None

    try:
        await websocket.accept()
        default_qtok = "false" if is_production_env() else "true"
        allow_query_token = os.getenv("NETRIQ_ALLOW_WS_QUERY_TOKEN", default_qtok).strip().lower() in ("true", "1", "yes")
        token = websocket.query_params.get("token") if allow_query_token else None
        if not allow_query_token and websocket.query_params.get("token"):
            logger.warning("[WebSocket] Query-string JWT rejected; send token in auth handshake frame.")
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

        if not token:
            # Wait for auth handshake message with a strict 5.0-second timeout
            try:
                raw_auth_msg = await asyncio.wait_for(websocket.receive_text(), timeout=5.0)
            except asyncio.TimeoutError:
                logger.warning("WebSocket auth failed: Handshake timed out after 5 seconds")
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return
            except Exception:
                logger.warning("WebSocket auth failed: Connection terminated during handshake")
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return

            if len(raw_auth_msg.encode("utf-8")) > MAX_PAYLOAD_BYTES:
                logger.warning("WebSocket auth failed: Handshake payload exceeded size limit")
                await websocket.close(code=1009)  # WS_1009_MESSAGE_TOO_BIG
                return

            try:
                auth_msg = json.loads(raw_auth_msg)
            except Exception:
                logger.warning("WebSocket auth failed: Invalid JSON in handshake")
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return

            if not auth_msg or auth_msg.get("type") != "auth":
                logger.warning("WebSocket: missing or malformed auth handshake")
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return

            body_tok = auth_msg.get("token")
            cookie_tok = websocket.cookies.get("netriq_access_token") if hasattr(websocket, "cookies") else None
            token = body_tok or cookie_tok
            if not body_tok and cookie_tok:
                from backend.config.security import is_csrf_origin_valid
                if not is_csrf_origin_valid(websocket):
                    logger.warning("WebSocket cookie handshake rejected due to invalid/cross-site Origin")
                    await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                    return
            if not token:
                logger.warning("WebSocket: auth handshake missing token and cookie")
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return

        try:
            payload = verify_token(token, expected_type="access")
        except (TokenExpiredError, InvalidTokenError) as e:
            logger.warning(f"WebSocket auth failed: Invalid or expired token ({e})")
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

        user_id = payload.get("sub")
        role_str = payload.get("role", "viewer")
        tenant_id = payload.get("tenant_id") or "default"
        token_jti = payload.get("jti")
        token_tv = int(payload.get("tv", 0))

        rev_status = await check_jti_revocation(token_jti)
        if rev_status == RevocationStatus.REVOKED:
            logger.warning(f"WebSocket auth failed: revoked token jti for {user_id}")
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        if rev_status == RevocationStatus.UNAVAILABLE:
            logger.error(f"WebSocket auth failed closed: revocation store unavailable for {user_id}")
            await websocket.close(code=status.WS_1011_INTERNAL_ERROR)
            return

        try:
            user_rec = await users_repo.get(user_id)
        except DocumentNotFoundError:
            user_rec = None
        except Exception as db_err:
            logger.error(f"[WebSocket] User lookup DB error for {user_id}: {db_err}")
            await websocket.close(code=status.WS_1011_INTERNAL_ERROR)
            return

        if user_rec is not None:
            if (
                user_rec.get("is_active") is False
                or str(user_rec.get("status", "active")).lower() in ("disabled", "inactive", "suspended", "revoked")
                or float(user_rec.get("locked_until", 0) or 0) > time.time()
                or token_tv != int(user_rec.get("token_version", 0))
                or (user_rec.get("role") and user_rec.get("role") != role_str)
            ):
                logger.warning(f"WebSocket auth failed: user {user_id} disabled/locked/revoked")
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return
            tenant_id = user_rec.get("tenant_id") or tenant_id
        elif is_production_env():
            logger.warning(f"WebSocket auth failed: user {user_id} not found in production")
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

        try:
            role = Role(role_str)
        except ValueError:
            logger.warning(f"WebSocket auth failed: unknown role '{role_str}'")
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

    finally:
        # Release pre-auth individual connection lease exactly once when handshake finishes or aborts
        if not slot_released:
            slot_released = True
            await _release_preauth_lease(client_ip, lease_id)

    # Register with the canonical role-aware and tenant-isolated ConnectionManager
    await manager.connect(user_id, role, websocket, tenant_id=tenant_id)
    logger.info(f"WebSocket connected: user={user_id} role={role.value} tenant={tenant_id} ip={client_ip}")

    # Confirm auth success to client
    await websocket.send_json({"type": "auth_ok", "user_id": user_id, "role": role.value, "tenant_id": tenant_id})

    last_session_check = time.time()

    try:
        while True:
            # Receive raw text frame with bounded timeout so passive connections still re-validate session state
            try:
                raw_text = await asyncio.wait_for(
                    websocket.receive_text(),
                    timeout=float(SESSION_CHECK_INTERVAL_SECONDS),
                )
            except asyncio.TimeoutError:
                raw_text = None

            if raw_text is not None:
                if len(raw_text.encode("utf-8")) > MAX_PAYLOAD_BYTES:
                    logger.warning(f"[WebSocket] Message payload too large ({len(raw_text)} bytes) from user {user_id}")
                    await websocket.close(code=1009)  # WS_1009_MESSAGE_TOO_BIG
                    break

                try:
                    data = json.loads(raw_text)
                except Exception:
                    data = None

                # Keep-alive: echo pings
                if isinstance(data, dict) and data.get("type") == "ping":
                    await websocket.send_json({"type": "pong"})

            # Periodic active session, expiry & role re-validation (runs even on passive sockets)
            now = time.time()
            exp_ts = float(payload.get("exp") or 0)
            if exp_ts and now >= exp_ts:
                logger.warning(f"[WebSocket] Access token expired mid-session for user {user_id}.")
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                break
            if now - last_session_check > SESSION_CHECK_INTERVAL_SECONDS:
                last_session_check = now
                rev_status = await check_jti_revocation(token_jti)
                if rev_status == RevocationStatus.REVOKED:
                    await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                    break
                if rev_status == RevocationStatus.UNAVAILABLE:
                    await websocket.close(code=status.WS_1011_INTERNAL_ERROR)
                    break
                try:
                    user = await users_repo.get(user_id)
                except DocumentNotFoundError:
                    user = None
                except Exception as db_err:
                    logger.error(f"[WebSocket] Periodic session check DB error for {user_id}: {db_err}")
                    await websocket.close(code=status.WS_1011_INTERNAL_ERROR)
                    break
                if (
                    (user is None and is_production_env())
                    or (
                        user is not None
                        and (
                            user.get("is_active") is False
                            or str(user.get("status", "active")).lower() in ("disabled", "inactive", "suspended", "revoked")
                            or float(user.get("locked_until", 0) or 0) > now
                            or token_tv != int(user.get("token_version", 0))
                            or (user.get("role") and user.get("role") != role_str)
                        )
                    )
                ):
                    logger.warning(f"[WebSocket] Account locked/inactive/revoked for user {user_id}. Terminating session.")
                    await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                    break

    except WebSocketDisconnect:
        await manager.disconnect(user_id, role, websocket, tenant_id=tenant_id)
        logger.info(f"WebSocket disconnected: user={user_id}")
    except Exception as e:
        logger.error(f"WebSocket error for user {user_id}: {e}")
        await manager.disconnect(user_id, role, websocket, tenant_id=tenant_id)
