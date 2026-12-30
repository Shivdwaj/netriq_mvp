from fastapi import APIRouter, Depends, HTTPException, Request, status
from backend.schemas.response import ReverseActionReq, QuarantineActionReq, MessageResponse
from backend.auth.roles import Capabilities
from backend.auth.permissions import require_permission
from backend.services.response_service import response_service
from backend.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/response", tags=["response"])


def _extract_caller_context(request: Request) -> tuple[str, str]:
    user = getattr(request.state, "user", None)
    if isinstance(user, dict):
        return str(user.get("tenant_id") or "default"), str(user.get("sub") or "operator")
    return "default", "operator"


@router.post("/quarantine", response_model=MessageResponse, dependencies=[Depends(require_permission(Capabilities.TRIGGER_QUARANTINE))])
async def trigger_quarantine(req: QuarantineActionReq, request: Request):
    tenant_id, actor_id = _extract_caller_context(request)
    try:
        success = await response_service.quarantine_action(
            target_ip=req.target_ip,
            target_mac=req.target_mac,
            reason=req.reason,
            tenant_id=tenant_id,
            actor_id=actor_id,
        )
        if success:
            return MessageResponse(message=f"Quarantine enforced for {req.target_ip}.", success=True)
        else:
            return MessageResponse(message=f"Quarantine suppressed or failed for {req.target_ip}.", success=False)
    except PermissionError as pe:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except Exception as e:
        logger.error(f"Failed to trigger quarantine: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to trigger quarantine")

@router.post("/reverse", response_model=MessageResponse, dependencies=[Depends(require_permission(Capabilities.REVERSE_RESPONSE_ACTION))])
async def reverse_action(req: ReverseActionReq, request: Request):
    tenant_id, actor_id = _extract_caller_context(request)
    try:
        success = await response_service.reverse_action(
            action=req.action,
            target_ip=req.target_ip,
            target_mac=req.target_mac,
            tenant_id=tenant_id,
            actor_id=actor_id,
        )
        if success:
            return MessageResponse(message="Action reversed successfully.", success=True)
        else:
            return MessageResponse(message="Failed to reverse action.", success=False)
    except PermissionError as pe:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except Exception as e:
        logger.error(f"Failed to reverse action: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to reverse action")

