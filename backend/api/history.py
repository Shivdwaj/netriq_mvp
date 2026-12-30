from fastapi import APIRouter, Depends, HTTPException, Request, status
from typing import List, Optional
from backend.schemas.threat import RawLog, LogQuery
from backend.auth.roles import Capabilities, Role, get_request_role
from backend.auth.permissions import require_permission
from backend.config.security import is_production_env
from backend.self_defense.management_monitor import (
    FailClosedAuditError,
    ManagementSecurityError,
    management_monitor,
)
from backend.services.history_service import history_service
from backend.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/history", tags=["history"])

def _get_history_tenant(req: Request) -> Optional[str]:
    auth_user = getattr(req.state, "user", None)
    if isinstance(auth_user, dict):
        tok_tenant = str(auth_user.get("tenant_id") or "").strip()
        if tok_tenant and tok_tenant != "global":
            return tok_tenant
        if tok_tenant == "global" and str(auth_user.get("role") or "").lower() == Role.ADMIN.value:
            return (req.headers.get("X-Tenant-ID") or "global").strip()
    if is_production_env():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing tenant assignment.")
    return (req.headers.get("X-Tenant-ID") or "default").strip() or "default"

@router.get("/logs", response_model=List[RawLog], dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))])
@router.get("/threats", response_model=List[RawLog], dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))])
async def get_raw_logs(req: Request, query: LogQuery = Depends()):
    try:
        role = get_request_role(req)
        tenant_id = _get_history_tenant(req)
        results = await history_service.search_raw_logs(
            role=role,
            severity=query.severity,
            search=query.search,
            ip=query.ip,
            src_ip=query.src_ip,
            dst_ip=query.dst_ip,
            start_time=query.start_time,
            end_time=query.end_time,
            limit=query.limit,
            skip=query.offset,
            tenant_id=tenant_id,
        )
        return [RawLog(**item) for item in results]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to retrieve logs: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to retrieve logs")


@router.delete("/clear-all", dependencies=[Depends(require_permission(Capabilities.MANAGE_ORGANIZATIONS))])
async def clear_all_threat_logs(req: Request):
    """Clears non-production threat logs strictly for caller's tenant. Admin only."""
    if is_production_env():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bulk threat log wipe is disabled in production environments.",
        )
    try:
        tenant_id = _get_history_tenant(req)
        actor = getattr(req.state, "user", {}) or {}
        actor_id = str(actor.get("sub") or actor.get("email") or "admin")
        management_monitor.check_admin_rate_limits(actor_id=actor_id, action="CLEAR_THREAT_LOGS", tenant_id=tenant_id or "default")
        await management_monitor.enforce_mutation_audit(
            action="CLEAR_THREAT_LOGS",
            actor=actor,
            resource_type="threat_log",
            resource_id="*",
            details={"tenant_id": tenant_id},
            tenant_id=tenant_id or "default",
        )
        from backend.database.collections import threats_repo
        deleted_count = (
            await threats_repo.clear_by_tenant(tenant_id)
            if tenant_id and tenant_id != "global"
            else await threats_repo.clear_all()
        )
        logger.info(f"Cleared {deleted_count} threat logs for tenant={tenant_id}.")
        return {"status": "success", "deleted_count": deleted_count, "tenant_id": tenant_id}
    except HTTPException:
        raise
    except (ManagementSecurityError, FailClosedAuditError) as mse:
        raise HTTPException(status_code=mse.status_code, detail=str(mse))
    except Exception as e:
        logger.error(f"Failed to clear threat logs: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Failed to clear threat logs: {str(e)}")
