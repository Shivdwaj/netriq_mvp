import hashlib
import time
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from backend.auth.jwt_handler import verify_token
from backend.auth.exceptions import TokenExpiredError, InvalidTokenError
from backend.config.security import RevocationStatus, check_jti_revocation, is_production_env
from backend.utils.logger import get_logger

logger = get_logger(__name__)

class AuthMiddleware(BaseHTTPMiddleware):
    """
    HTTP Interceptor for JWT and Sensor Token authentication.
    - No Authorization header → request.state.user = None (anonymous; protected routes
      reject it via the permissions dependency).
    - Valid Bearer token → decoded payload or authenticated sensor metadata.
    - X-Sensor-Key header → authenticated sensor metadata.
    - Malformed / expired / tampered token → immediate HTTP 401 with WWW-Authenticate
      header (RFC 6750 §3.1) so the client knows to re-authenticate, not retry.
    """
    # Paths that are public documentation or auth endpoints
    _PUBLIC_PREFIXES = (
        "/api/v1/auth/login",
        "/api/v1/auth/refresh",
        "/docs",
        "/openapi",
        "/redoc"
    )

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        auth_header = request.headers.get("Authorization")
        x_sensor_key = request.headers.get("X-Sensor-Key")

        # Enforce CSRF check on ANY cookie-authenticated unsafe request BEFORE public prefix fast-path
        # (protects /api/v1/auth/refresh and /api/v1/auth/logout cookie requests from cross-origin CSRF).
        if not auth_header and not x_sensor_key and request.method not in ("GET", "HEAD", "OPTIONS"):
            cookie_tok_pre = request.cookies.get("netriq_access_token") if hasattr(request, "cookies") else None
            refresh_cookie_pre = request.cookies.get("netriq_refresh_token") if hasattr(request, "cookies") else None
            if cookie_tok_pre or refresh_cookie_pre:
                from backend.config.security import is_csrf_origin_valid
                if not is_csrf_origin_valid(request):
                    return JSONResponse(
                        status_code=403,
                        content={"error": "Forbidden", "message": "Cross-site cookie request blocked (CSRF protection)."},
                    )

        # For public endpoints without auth headers, bypass auth extraction
        if (any(path.startswith(prefix) for prefix in self._PUBLIC_PREFIXES) or path in ("/health", "/api/v1/health")) and not auth_header and not x_sensor_key:
            request.state.user = None
            return await call_next(request)

        if not auth_header and x_sensor_key:
            # Check sensor authentication via X-Sensor-Key header
            try:
                from backend.database.collections import sensors_repo
                key_hash = hashlib.sha256(x_sensor_key.encode("utf-8")).hexdigest()
                sensors = await sensors_repo.list(filter_query={"api_key_hash": key_hash}, limit=1)
            except Exception as e:
                logger.error(f"[AuthMiddleware] Error checking X-Sensor-Key: {e}")
                return JSONResponse(
                    status_code=503,
                    content={"error": "ServiceUnavailable", "message": "Sensor authentication store temporarily unavailable."},
                )
            if not sensors:
                return JSONResponse(
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                    content={"error": "Unauthorized", "detail": "Invalid or unauthorized sensor API key."},
                )
            s = sensors[0]
            sensor_tenant = str(s.get("tenant_id") or "default").strip()
            header_tenant = request.headers.get("X-Tenant-ID")
            if header_tenant and header_tenant.strip() != sensor_tenant:
                return JSONResponse(
                    status_code=403,
                    content={"error": "Forbidden", "detail": "Forbidden: Sensor tenant identity mismatch."},
                )
            if not s.get("is_active", True) or s.get("status") in ("revoked", "deactivated", "disabled", "quarantined"):
                return JSONResponse(
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                    content={"error": "Unauthorized", "detail": "Sensor authentication failed: Sensor key has been revoked, deactivated, or quarantined."}
                )
            request.state.user = {
                "sub": s["sensor_id"],
                "sensor_id": s["sensor_id"],
                "username": s.get("name", "sensor"),
                "role": "sensor",
                "tenant_id": sensor_tenant,
                "software_type": s.get("software_type", "sensor")
            }
            return await call_next(request)

        if not auth_header:
            cookie_tok = request.cookies.get("netriq_access_token") if hasattr(request, "cookies") else None
            refresh_cookie_tok = request.cookies.get("netriq_refresh_token") if hasattr(request, "cookies") else None
            # Enforce CSRF check on ANY cookie-authenticated unsafe method (including /auth/refresh)
            if (cookie_tok or (refresh_cookie_tok and request.url.path.endswith("/auth/refresh"))) and request.method not in ("GET", "HEAD", "OPTIONS"):
                from backend.config.security import is_csrf_origin_valid

                if not is_csrf_origin_valid(request):
                    return JSONResponse(
                        status_code=403,
                        content={"error": "Forbidden", "message": "Cross-site cookie request blocked (CSRF protection)."},
                    )
            if not cookie_tok:
                # Anonymous request — let protected routes enforce auth via dependencies
                request.state.user = None
                return await call_next(request)
            token = cookie_tok
        elif not auth_header.startswith("Bearer "):
            # Malformed Authorization header
            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": "Bearer error=\"invalid_request\""},
                content={"error": "InvalidTokenError", "message": "Authorization header must use Bearer scheme."}
            )
        else:
            token = auth_header.split(" ", 1)[1].strip()
            if not token:
                return JSONResponse(
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer error=\"invalid_request\""},
                    content={"error": "InvalidTokenError", "message": "Bearer token is empty."}
                )

        try:
            payload = verify_token(token, expected_type="access")
            rev_status = await check_jti_revocation(payload.get("jti"))
            if rev_status == RevocationStatus.REVOKED:
                return JSONResponse(
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                    content={"error": "InvalidTokenError", "message": "Access token has been revoked."},
                )
            if rev_status == RevocationStatus.UNAVAILABLE:
                return JSONResponse(
                    status_code=503,
                    content={"error": "ServiceUnavailable", "message": "Token revocation verification store temporarily unavailable."},
                )

            sub = payload.get("sub")
            token_role = payload.get("role")
            if sub and token_role in ("sensor", "sensor_ingest"):
                from backend.database.collections import sensors_repo
                token_tenant = str(payload.get("tenant_id") or "").strip()
                try:
                    query = {"sensor_id": sub, "tenant_id": token_tenant} if token_tenant else {"sensor_id": sub}
                    s_recs = await sensors_repo.list(filter_query=query, limit=1)
                    if not s_recs and token_tenant:
                        cross_recs = await sensors_repo.list(filter_query={"sensor_id": sub}, limit=1)
                        if cross_recs:
                            return JSONResponse(
                                status_code=403,
                                content={"error": "Forbidden", "message": "Sensor token tenant identity mismatch."},
                            )
                except Exception as db_err:
                    logger.error(f"[AuthMiddleware] Sensor lookup DB error for {sub}: {db_err}")
                    return JSONResponse(
                        status_code=503,
                        content={"error": "ServiceUnavailable", "message": "Authentication store temporarily unavailable."},
                    )
                if not s_recs:
                    return JSONResponse(
                        status_code=401,
                        headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                        content={"error": "InvalidTokenError", "message": "Sensor account not found."},
                    )
                s_rec = s_recs[0]
                if not s_rec.get("is_active", True) or s_rec.get("status") in (
                    "revoked",
                    "deactivated",
                    "disabled",
                    "quarantined",
                ):
                    return JSONResponse(
                        status_code=401,
                        headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                        content={"error": "Unauthorized", "message": "Sensor is inactive, revoked, or quarantined."},
                    )
                token_tenant = str(payload.get("tenant_id") or "").strip()
                db_sensor_tenant = str(s_rec.get("tenant_id") or "default").strip()
                if token_tenant and token_tenant != db_sensor_tenant:
                    return JSONResponse(
                        status_code=403,
                        content={"error": "Forbidden", "message": "Sensor token tenant identity mismatch."},
                    )
                payload["tenant_id"] = db_sensor_tenant
            elif sub:
                from backend.database.collections import users_repo
                from backend.database.exceptions import DocumentNotFoundError
                try:
                    user_rec = await users_repo.get(sub)
                except DocumentNotFoundError:
                    user_rec = None
                except Exception as db_err:
                    logger.error(f"[AuthMiddleware] User lookup DB error for {sub}: {db_err}")
                    return JSONResponse(
                        status_code=503,
                        content={"error": "ServiceUnavailable", "message": "Authentication store temporarily unavailable."},
                    )

                if user_rec is not None:
                    if (
                        user_rec.get("is_active") is False
                        or str(user_rec.get("status", "active")).lower()
                        in ("disabled", "inactive", "suspended", "revoked")
                        or float(user_rec.get("locked_until", 0) or 0) > time.time()
                    ):
                        return JSONResponse(
                            status_code=401,
                            headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                            content={"error": "Unauthorized", "message": "Account is inactive, disabled, or locked."},
                        )
                    if int(payload.get("tv", 0)) != int(user_rec.get("token_version", 0)):
                        return JSONResponse(
                            status_code=401,
                            headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                            content={"error": "InvalidTokenError", "message": "Session revoked; please sign in again."},
                        )
                    db_role = user_rec.get("role")
                    if db_role and payload.get("role") != db_role:
                        return JSONResponse(
                            status_code=401,
                            headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                            content={"error": "InvalidTokenError", "message": "Account permissions changed; please sign in again."},
                        )
                    db_tenant = (user_rec.get("tenant_id") or "").strip()
                    if db_tenant:
                        payload["tenant_id"] = db_tenant
                elif is_production_env():
                    return JSONResponse(
                        status_code=401,
                        headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                        content={"error": "InvalidTokenError", "message": "User account not found."},
                    )

            request.state.user = payload
        except TokenExpiredError:
            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": "Bearer error=\"invalid_token\", error_description=\"Token has expired\""},
                content={"error": "TokenExpiredError", "message": "Access token has expired. Please refresh your token."}
            )
        except InvalidTokenError as e:
            # Check if this Bearer token is a software sensor API key
            try:
                from backend.database.collections import sensors_repo
                key_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                sensors = await sensors_repo.list(filter_query={"api_key_hash": key_hash}, limit=1)
            except Exception as se:
                logger.error(f"[AuthMiddleware] Error checking sensor bearer key: {se}")
                return JSONResponse(
                    status_code=503,
                    content={"error": "ServiceUnavailable", "message": "Sensor authentication store temporarily unavailable."},
                )
            if sensors:
                s = sensors[0]
                sensor_tenant = str(s.get("tenant_id") or "default").strip()
                header_tenant = request.headers.get("X-Tenant-ID")
                if header_tenant and header_tenant.strip() != sensor_tenant:
                    return JSONResponse(
                        status_code=403,
                        content={"error": "Forbidden", "detail": "Forbidden: Sensor tenant identity mismatch."},
                    )
                if not s.get("is_active", True) or s.get("status") in ("revoked", "deactivated", "disabled", "quarantined"):
                    return JSONResponse(
                        status_code=401,
                        headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                        content={"error": "Unauthorized", "detail": "Sensor authentication failed: Sensor key has been revoked, deactivated, or quarantined."}
                    )
                request.state.user = {
                    "sub": s["sensor_id"],
                    "sensor_id": s["sensor_id"],
                    "username": s.get("name", "sensor"),
                    "role": "sensor",
                    "tenant_id": sensor_tenant,
                    "software_type": s.get("software_type", "sensor")
                }
                return await call_next(request)

            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": "Bearer error=\"invalid_token\""},
                content={"error": "InvalidTokenError", "message": str(e)}
            )

        return await call_next(request)
