from fastapi import APIRouter, Depends, HTTPException, Request, status
from typing import List
from backend.schemas.user import UserPublic, UserUpdateReq
from backend.schemas.response import MessageResponse
from backend.auth.roles import Capabilities
from backend.auth.permissions import require_permission
from backend.config.security import is_production_env
from backend.self_defense.management_monitor import (
    FailClosedAuditError,
    ManagementSecurityError,
    management_monitor,
)
from backend.services.user_service import user_service
from backend.utils.exceptions import DocumentNotFoundError
from backend.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/users", tags=["users"])


def _extract_actor_and_tenant(req: Request) -> tuple[dict, str, str]:
    user = getattr(req.state, "user", None)
    if not isinstance(user, dict) or not user.get("sub"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    actor_id = str(user.get("sub") or user.get("email") or "admin")
    tenant_id = str(user.get("tenant_id") or ("" if is_production_env() else "default")).strip()
    if not tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator missing tenant_id claim.")
    return user, actor_id, tenant_id


@router.get("", response_model=List[UserPublic], dependencies=[Depends(require_permission(Capabilities.MANAGE_USERS))])
async def list_users(req: Request):
    """Returns user records belonging to the caller's tenant. Admin only."""
    try:
        _, _, tenant_id = _extract_actor_and_tenant(req)
        results = await user_service.list_users(limit=100, tenant_id=tenant_id)
        return [UserPublic(**user) for user in results]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to list users: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to retrieve users")


@router.patch("/{user_id}", response_model=UserPublic, dependencies=[Depends(require_permission(Capabilities.MANAGE_USERS))])
async def update_user(user_id: str, body: UserUpdateReq, req: Request):
    """Partially updates a user's profile fields within the administrator's tenant. Admin only."""
    try:
        actor_dict, actor_id, tenant_id = _extract_actor_and_tenant(req)
        management_monitor.check_admin_rate_limits(actor_id=actor_id, action="UPDATE_USER", tenant_id=tenant_id)
        await management_monitor.enforce_mutation_audit(
            action="UPDATE_USER",
            actor=actor_dict,
            resource_type="user",
            resource_id=user_id,
            details=body.model_dump(exclude_unset=True),
            tenant_id=tenant_id,
        )
        updated = await user_service.update_user(
            user_id,
            body.model_dump(exclude_unset=True),
            actor=actor_id,
            tenant_id=tenant_id,
        )
        return UserPublic(**updated)
    except HTTPException:
        raise
    except (ManagementSecurityError, FailClosedAuditError) as mse:
        raise HTTPException(status_code=mse.status_code, detail=str(mse))
    except DocumentNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to update user {user_id}: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to update user")


@router.patch("/{user_id}/deactivate", response_model=MessageResponse, dependencies=[Depends(require_permission(Capabilities.MANAGE_USERS))])
async def deactivate_user(user_id: str, req: Request):
    """
    Soft-deactivates a user account within caller's tenant, revoking all active sessions.
    Preferred over hard-delete to preserve the audit trail. Admin only.
    """
    try:
        actor_dict, actor_id, tenant_id = _extract_actor_and_tenant(req)
        if actor_id == str(user_id):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Administrators cannot deactivate their own account.")
        management_monitor.check_admin_rate_limits(actor_id=actor_id, action="DEACTIVATE_USER", tenant_id=tenant_id)
        await management_monitor.enforce_mutation_audit(
            action="DEACTIVATE_USER",
            actor=actor_dict,
            resource_type="user",
            resource_id=user_id,
            details={"target_user_id": user_id},
            tenant_id=tenant_id,
        )
        success = await user_service.deactivate_user(user_id, actor=actor_id, tenant_id=tenant_id)
        return MessageResponse(message=f"User {user_id} deactivated and sessions revoked.", success=success)
    except HTTPException:
        raise
    except (ManagementSecurityError, FailClosedAuditError) as mse:
        raise HTTPException(status_code=mse.status_code, detail=str(mse))
    except DocumentNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to deactivate user {user_id}: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to deactivate user")


@router.delete("/{user_id}", response_model=MessageResponse, dependencies=[Depends(require_permission(Capabilities.MANAGE_USERS))])
async def delete_user(user_id: str, req: Request):
    """Hard-deletes a user record within caller's tenant. Irreversible — prefer /deactivate for offboarding. Admin only."""
    try:
        actor_dict, actor_id, tenant_id = _extract_actor_and_tenant(req)
        if actor_id == str(user_id):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Administrators cannot delete their own account.")
        management_monitor.check_admin_rate_limits(actor_id=actor_id, action="DELETE_USER", tenant_id=tenant_id)
        await management_monitor.enforce_mutation_audit(
            action="DELETE_USER",
            actor=actor_dict,
            resource_type="user",
            resource_id=user_id,
            details={"target_user_id": user_id},
            tenant_id=tenant_id,
        )
        success = await user_service.delete_user(user_id, actor=actor_id, tenant_id=tenant_id)
        return MessageResponse(message=f"User {user_id} permanently deleted.", success=success)
    except HTTPException:
        raise
    except (ManagementSecurityError, FailClosedAuditError) as mse:
        raise HTTPException(status_code=mse.status_code, detail=str(mse))
    except DocumentNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to delete user {user_id}: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to delete user")

