"""
backend/api/neon.py

Authenticated FastAPI endpoints exposing Neon cloud primitives
(Postgres, Auth JWKS, AI Gateway, Functions, Realtime config).
"""

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.auth.permissions import require_permission
from backend.auth.roles import Capabilities
from backend.services.neon_service import neon_service

router = APIRouter(prefix="/neon", tags=["neon"])


class NeonAITriageRequest(BaseModel):
    prompt: str = Field(..., min_length=3, max_length=4000)
    model: str = Field(default="gpt-5-mini", min_length=2, max_length=128)


class NeonAuthVerifyRequest(BaseModel):
    token: str = Field(..., min_length=10, max_length=8192)


@router.get("/config", dependencies=[Depends(require_permission(Capabilities.VIEW_SYSTEM_METRICS))])
async def get_neon_config() -> Dict[str, Any]:
    """Returns non-secret Neon configuration metadata for the active branch."""
    return neon_service.get_public_config()


@router.get("/status", dependencies=[Depends(require_permission(Capabilities.VIEW_SYSTEM_METRICS))])
async def get_neon_status() -> Dict[str, Any]:
    """Runs live connectivity checks across Neon Postgres, Auth, Functions, AI Gateway, and Realtime."""
    return await neon_service.get_full_status()


@router.get("/ai/models", dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))])
async def list_neon_ai_models() -> Dict[str, Any]:
    """Discovers available models from Neon AI Gateway /v1/models."""
    return await neon_service.list_ai_models()


@router.post("/ai/triage", dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))])
async def triage_with_neon_ai(req: NeonAITriageRequest) -> Dict[str, Any]:
    """Runs an analyst-triggered AI triage prompt through Neon AI Gateway."""
    return await neon_service.chat_completion(prompt=req.prompt, model=req.model)


@router.get("/functions/hello", dependencies=[Depends(require_permission(Capabilities.VIEW_SYSTEM_METRICS))])
async def invoke_hello_function() -> Dict[str, Any]:
    """Invokes the branch-scoped Neon Function ('hello')."""
    return await neon_service.invoke_function(slug="hello", path="/")


@router.post("/auth/verify", dependencies=[Depends(require_permission(Capabilities.VIEW_SYSTEM_METRICS))])
async def verify_neon_auth_token(req: NeonAuthVerifyRequest) -> Dict[str, Any]:
    """Verifies a Neon Auth JWT against NEON_AUTH_JWKS_URL."""
    try:
        claims = neon_service.verify_neon_auth_jwt(req.token)
        return {"valid": True, "claims": claims}
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Neon Auth token verification failed: {exc}",
        )
