"""
backend/services/neon_service.py

Integrates NetrIQ with the Neon cloud primitives configured in neon.ts:
- Lakebase Postgres (operational status via PostgresManager)
- Neon Auth (JWKS discovery & EdDSA JWT verification alongside NetrIQ RBAC)
- Neon AI Gateway (OpenAI-compatible /v1/models & /v1/chat/completions)
- Neon Functions (server-side branch-scoped invocation URL builder & proxy)
- Neon Realtime (public WebSocket endpoint config + live readiness probe)
"""

import os
from typing import Any, Dict, List, Optional

import httpx
import jwt

from backend.config.database import get_database_settings
from backend.database.postgres.connection import PostgresManager
from backend.utils.logger import get_logger

logger = get_logger(__name__)


class NeonService:
    """Service layer for Neon branch primitives (Auth, AI Gateway, Functions, Realtime)."""

    def _cfg(self) -> Dict[str, Optional[str]]:
        settings = get_database_settings()
        return {
            "branch": os.getenv("NEON_BRANCH") or settings.neon_branch,
            "branch_id": os.getenv("NEON_BRANCH_ID") or settings.neon_branch_id,
            "function_host_suffix": os.getenv("NEON_FUNCTION_HOST_SUFFIX") or settings.neon_function_host_suffix,
            "auth_base_url": (os.getenv("NEON_AUTH_BASE_URL") or settings.neon_auth_base_url or "").rstrip("/") or None,
            "auth_jwks_url": os.getenv("NEON_AUTH_JWKS_URL") or settings.neon_auth_jwks_url,
            "realtime_url": os.getenv("NEON_REALTIME_URL") or settings.neon_realtime_url,
            "realtime_secret": os.getenv("NEON_REALTIME_SECRET") or settings.neon_realtime_secret,
            "ai_gateway_base_url": (
                os.getenv("NEON_AI_GATEWAY_BASE_URL") or settings.neon_ai_gateway_base_url or ""
            ).rstrip("/") or None,
            "ai_gateway_token": os.getenv("NEON_AI_GATEWAY_TOKEN") or settings.neon_ai_gateway_token,
        }

    def get_function_url(self, slug: str = "hello", path: str = "/") -> Optional[str]:
        """Builds a branch-scoped Neon Function URL from NEON_BRANCH_ID and NEON_FUNCTION_HOST_SUFFIX."""
        cfg = self._cfg()
        branch_id = cfg["branch_id"]
        suffix = cfg["function_host_suffix"]
        if not branch_id or not suffix:
            return None
        clean_path = "/" + path.lstrip("/") if path else "/"
        return f"https://{branch_id}-{slug}{suffix}{clean_path}"

    def get_public_config(self) -> Dict[str, Any]:
        """Returns non-secret Neon configuration metadata safe for authenticated clients."""
        cfg = self._cfg()
        return {
            "branch": cfg["branch"],
            "branch_id": cfg["branch_id"],
            "postgres_configured": bool(os.getenv("DATABASE_URL") or get_database_settings().database_url),
            "auth": {
                "configured": bool(cfg["auth_base_url"] and cfg["auth_jwks_url"]),
                "base_url": cfg["auth_base_url"],
                "jwks_url": cfg["auth_jwks_url"],
            },
            "ai_gateway": {
                "configured": bool(cfg["ai_gateway_base_url"] and cfg["ai_gateway_token"]),
                "base_url": cfg["ai_gateway_base_url"],
            },
            "functions": {
                "configured": bool(cfg["branch_id"] and cfg["function_host_suffix"]),
                "hello_url": self.get_function_url("hello", "/"),
            },
            "realtime": {
                "configured": bool(cfg["realtime_url"] and cfg["realtime_secret"]),
                "url": cfg["realtime_url"],
            },
        }

    async def probe_auth(self) -> Dict[str, Any]:
        """Verifies Neon Auth JWKS endpoint reachability."""
        cfg = self._cfg()
        jwks_url = cfg["auth_jwks_url"]
        if not jwks_url:
            return {"status": "unconfigured"}
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(jwks_url)
                resp.raise_for_status()
                keys = resp.json().get("keys", [])
                return {
                    "status": "online",
                    "base_url": cfg["auth_base_url"],
                    "jwks_keys_count": len(keys),
                }
        except Exception as exc:
            logger.warning(f"[NeonService] Auth JWKS probe failed: {exc}")
            return {"status": "error", "detail": str(exc)}

    def verify_neon_auth_jwt(self, token: str) -> Dict[str, Any]:
        """Validates a Neon Auth JWT against NEON_AUTH_JWKS_URL (EdDSA/RS256)."""
        cfg = self._cfg()
        jwks_url = cfg["auth_jwks_url"]
        if not jwks_url:
            raise ValueError("NEON_AUTH_JWKS_URL is not configured.")
        jwk_client = jwt.PyJWKClient(jwks_url)
        signing_key = jwk_client.get_signing_key_from_jwt(token)
        expected_aud = (os.getenv("NEON_AUTH_AUDIENCE") or "").strip() or None
        expected_iss = (os.getenv("NEON_AUTH_ISSUER") or cfg.get("auth_base_url") or "").strip() or None
        decode_kwargs: Dict[str, Any] = {
            "algorithms": ["EdDSA", "RS256", "ES256"],
            "options": {"verify_aud": bool(expected_aud)},
            "leeway": 10,
        }
        if expected_aud:
            decode_kwargs["audience"] = expected_aud
        if expected_iss:
            decode_kwargs["issuer"] = expected_iss
        return jwt.decode(token, signing_key.key, **decode_kwargs)

    async def invoke_function(self, slug: str = "hello", path: str = "/") -> Dict[str, Any]:
        """Invokes a deployed Neon Function on the active branch."""
        url = self.get_function_url(slug=slug, path=path)
        if not url:
            return {"status": "unconfigured"}
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(url)
                content_type = resp.headers.get("content-type", "")
                payload: Any = resp.json() if "application/json" in content_type else resp.text
                return {
                    "status": "online" if resp.is_success else "error",
                    "http_status": resp.status_code,
                    "url": url,
                    "response": payload,
                }
        except Exception as exc:
            logger.warning(f"[NeonService] Function invocation failed ({slug}): {exc}")
            return {"status": "error", "url": url, "detail": str(exc)}

    async def list_ai_models(self) -> Dict[str, Any]:
        """Queries Neon AI Gateway /v1/models using NEON_AI_GATEWAY_BASE_URL + NEON_AI_GATEWAY_TOKEN."""
        cfg = self._cfg()
        base_url = cfg["ai_gateway_base_url"]
        token = cfg["ai_gateway_token"]
        if not base_url or not token:
            return {"status": "unconfigured", "models": []}
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(
                    f"{base_url}/v1/models",
                    headers={"Authorization": f"Bearer {token}"},
                )
                data = resp.json()
                models = data.get("data", []) if isinstance(data, dict) else []
                enabled_count = sum(1 for m in models if m.get("enabled") is True)
                unavailable_reasons = sorted(
                    {m.get("unavailable_reason") for m in models if m.get("unavailable_reason")}
                )
                return {
                    "status": "online" if resp.is_success else "error",
                    "http_status": resp.status_code,
                    "total_models": len(models),
                    "enabled_models": enabled_count,
                    "unavailable_reasons": unavailable_reasons,
                    "sample_models": [
                        {
                            "id": m.get("id"),
                            "enabled": m.get("enabled"),
                            "unavailable_reason": m.get("unavailable_reason"),
                        }
                        for m in models[:10]
                    ],
                }
        except Exception as exc:
            logger.warning(f"[NeonService] AI Gateway /v1/models probe failed: {exc}")
            return {"status": "error", "detail": str(exc), "models": []}

    async def chat_completion(
        self,
        prompt: str,
        model: str = "gpt-5-mini",
        system_prompt: str = "You are NetrIQ SOC Triage Assistant. Provide concise defensive security analysis.",
    ) -> Dict[str, Any]:
        """Sends an OpenAI-compatible chat completion request to Neon AI Gateway (/v1/chat/completions)."""
        cfg = self._cfg()
        base_url = cfg["ai_gateway_base_url"]
        token = cfg["ai_gateway_token"]
        if not base_url or not token:
            return {"status": "unconfigured"}

        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "max_tokens": 300,
        }
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(
                    f"{base_url}/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                    },
                    json=body,
                )
                data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {"raw": resp.text}
                if resp.is_success:
                    choice = (data.get("choices") or [{}])[0]
                    return {
                        "status": "ok",
                        "model": data.get("model", model),
                        "content": (choice.get("message") or {}).get("content", ""),
                    }
                return {
                    "status": "blocked_or_error",
                    "http_status": resp.status_code,
                    "detail": data,
                }
        except Exception as exc:
            logger.warning(f"[NeonService] AI Gateway chat completion failed: {exc}")
            return {"status": "error", "detail": str(exc)}

    async def get_full_status(self) -> Dict[str, Any]:
        """Aggregates live probes across all wired Neon services."""
        pg_ok = await PostgresManager.health_check()
        auth_probe = await self.probe_auth()
        fn_probe = await self.invoke_function("hello", "/")
        ai_probe = await self.list_ai_models()
        cfg = self.get_public_config()
        return {
            "branch": cfg["branch"],
            "branch_id": cfg["branch_id"],
            "services": {
                "postgres": {"status": "online" if pg_ok else "offline"},
                "auth": auth_probe,
                "functions": fn_probe,
                "ai_gateway": ai_probe,
                "realtime": cfg["realtime"],
            },
        }


neon_service = NeonService()
