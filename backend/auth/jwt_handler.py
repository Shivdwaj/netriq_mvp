import os
import secrets
import jwt
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional
from backend.utils.logger import get_logger
from backend.auth.exceptions import TokenExpiredError, InvalidTokenError
from backend.config.security import get_environment, is_production_env, validate_production_secret

logger = get_logger(__name__)

_ALLOWED_JWT_ALGORITHMS = {"HS256", "HS384", "HS512"}

def validate_jwt_algorithm(alg: Optional[str]) -> str:
    cleaned = (alg or "HS256").strip()
    if cleaned not in _ALLOWED_JWT_ALGORITHMS:
        raise RuntimeError(
            f"FATAL SECURITY ERROR: Unsupported or unsafe JWT_ALGORITHM={cleaned!r}. "
            f"Allowed algorithms: {sorted(_ALLOWED_JWT_ALGORITHMS)}"
        )
    return cleaned

ENVIRONMENT = get_environment()
JWT_SECRET_KEY = validate_production_secret("JWT_SECRET_KEY", os.getenv("JWT_SECRET_KEY"))

JWT_ALGORITHM = validate_jwt_algorithm(os.getenv("JWT_ALGORITHM", "HS256"))
JWT_ACCESS_EXPIRY_MINUTES = int(os.getenv("JWT_ACCESS_EXPIRY_MINUTES", "60"))
if JWT_ACCESS_EXPIRY_MINUTES > 120 and is_production_env():
    logger.warning(
        f"SECURITY WARNING: JWT_ACCESS_EXPIRY_MINUTES={JWT_ACCESS_EXPIRY_MINUTES} exceeds recommended 60-minute limit in production."
    )
JWT_REFRESH_EXPIRY_DAYS = int(os.getenv("JWT_REFRESH_EXPIRY_DAYS", "7"))

# RFC 7519 issuer and audience claims for strict token scoping
JWT_ISSUER = os.getenv("JWT_ISSUER", "netriq-api")
JWT_AUDIENCE = os.getenv("JWT_AUDIENCE", "netriq-client")

def create_access_token(
    user_id: str,
    role: str,
    tenant_id: Optional[str] = None,
    token_version: int = 0,
) -> str:
    """
    Creates a short-lived access token.
    Claims: sub, role, iat, exp, nbf, jti, iss, aud, type, tenant_id, tv.
    """
    resolved_tenant = (tenant_id or "").strip()
    if not resolved_tenant:
        if is_production_env():
            raise InvalidTokenError("Cannot issue production access token without an explicit tenant_id.")
        resolved_tenant = "default"

    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=JWT_ACCESS_EXPIRY_MINUTES)
    to_encode = {
        "sub": user_id,
        "role": role,
        "tenant_id": resolved_tenant,
        "tv": int(token_version),
        "iat": now,
        "nbf": now,
        "exp": expire,
        "jti": secrets.token_hex(16),  # Unique token ID
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "type": "access"
    }
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return encoded_jwt

def create_refresh_token(user_id: str, token_version: int = 0) -> str:
    """
    Creates a long-lived refresh token.
    Claims: sub, iat, exp, nbf, jti, tv, iss, aud, type.
    - jti: unique ID stored for revocation.
    - tv: token_version bound to user session state.
    """
    now = datetime.now(timezone.utc)
    expire = now + timedelta(days=JWT_REFRESH_EXPIRY_DAYS)
    to_encode = {
        "sub": user_id,
        "iat": now,
        "nbf": now,
        "exp": expire,
        "jti": secrets.token_hex(16),
        "tv": int(token_version),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "type": "refresh"
    }
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return encoded_jwt

def decode_token(token: str) -> Dict[str, Any]:
    """
    Decodes a JWT token, verifying signature, expiry, nbf, iss, and aud claims.
    Does NOT verify the 'type' claim — use verify_token() for typed verification.
    """
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            options={"require": ["exp", "iat", "sub", "nbf", "jti"]}
        )
        return payload
    except jwt.ExpiredSignatureError as e:
        raise TokenExpiredError("Token has expired") from e
    except jwt.ImmatureSignatureError as e:
        raise InvalidTokenError("Token is not yet valid (nbf)") from e
    except jwt.InvalidIssuerError as e:
        raise InvalidTokenError("Token issuer mismatch") from e
    except jwt.InvalidAudienceError as e:
        raise InvalidTokenError("Token audience mismatch") from e
    except jwt.MissingRequiredClaimError as e:
        raise InvalidTokenError(f"Token missing required claim: {e}") from e
    except jwt.InvalidTokenError as e:
        raise InvalidTokenError("Token is invalid or tampered") from e

def verify_token(token: str, expected_type: str = "access") -> Dict[str, Any]:
    """
    Decodes and verifies that the token matches the expected type.
    Raises exceptions on expiry or invalidation.
    """
    payload = decode_token(token)
    if payload.get("type") != expected_type:
        logger.warning(f"Token type mismatch. Expected {expected_type}, got {payload.get('type')}")
        raise InvalidTokenError(f"Invalid token type. Expected {expected_type}")
    return payload
