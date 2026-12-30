"""
user_service.py
Service layer for user management operations.
api/users.py must call this service instead of accessing the database directly.
"""

import time
from typing import List, Dict, Any, Optional
from backend.utils.logger import get_logger
from backend.database.collections import users_repo
from backend.database.exceptions import DocumentNotFoundError

logger = get_logger(__name__)


def _get_auth_service():
    from backend.auth.auth_service import AuthService

    return AuthService()


def _get_audit_ledger():
    from backend.self_defense.audit_ledger import audit_ledger

    return audit_ledger


class UserService:
    async def _record_audit(
        self,
        *,
        action: str,
        user_id: str,
        actor: str,
        tenant_id: str = "global",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Records a sealed audit ledger entry for user lifecycle mutations."""
        try:
            await _get_audit_ledger().append_entry(
                action=action,
                resource_type="user",
                resource_id=user_id,
                actor={"user_id": actor, "username": actor},
                tenant_id=tenant_id or "global",
                details=details or {},
                status="SUCCESS",
            )
        except Exception as exc:
            logger.error(f"[UserService] Failed to record sealed audit entry {action} for {user_id}: {exc}")

    async def list_users(self, limit: int = 100, tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Returns user records scoped to the caller's tenant (sensitive fields stripped by schema layer)."""
        if tenant_id and tenant_id != "global":
            return await users_repo.list_by_tenant(tenant_id=tenant_id, limit=limit)
        if tenant_id == "global":
            return await users_repo.list(limit=limit)
        raise ValueError("tenant_id is required to list users.")

    async def get_user(self, user_id: str, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Returns a single user record by ID with tenant verification."""
        if tenant_id and tenant_id != "global":
            return await users_repo.get_by_tenant(user_id, tenant_id=tenant_id)
        return await users_repo.get(user_id)

    @staticmethod
    def _enforce_tenant_owner(existing: Dict[str, Any], user_id: str, tenant_id: Optional[str]) -> str:
        eff_tenant = str(existing.get("tenant_id") or "default").strip()
        if tenant_id is not None:
            clean_tid = str(tenant_id).strip()
            if not clean_tid:
                raise ValueError("tenant_id cannot be empty for user mutations.")
            if clean_tid != "global" and eff_tenant != clean_tid:
                raise DocumentNotFoundError(f"User {user_id} not found")
        return eff_tenant

    async def update_user(
        self,
        user_id: str,
        updates: Dict[str, Any],
        actor: str = "admin",
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Applies partial updates to a user document within caller's tenant and revokes sessions on active-state changes."""
        # Safety: never allow role, hashed_password, or tenant_id to be updated via this generic path
        clean_updates = dict(updates)
        clean_updates.pop("hashed_password", None)
        clean_updates.pop("role", None)
        clean_updates.pop("tenant_id", None)
        clean_updates.pop("_id", None)
        clean_updates["updated_at"] = time.time()

        has_is_active = "is_active" in clean_updates and clean_updates["is_active"] is not None
        existing = await users_repo.get(user_id)
        if not existing:
            raise DocumentNotFoundError(f"User {user_id} not found")
        eff_tenant = self._enforce_tenant_owner(existing, user_id, tenant_id)

        null_fields: List[str] = []
        if has_is_active:
            is_active = bool(clean_updates["is_active"])
            clean_updates["is_active"] = is_active
            clean_updates["status"] = "active" if is_active else "disabled"
            if not is_active:
                null_fields.append("active_refresh_token_hash")
                clean_updates["deactivated_at"] = time.time()

        await users_repo.update(user_id, clean_updates, null_fields=null_fields)

        if has_is_active:
            # Always bump token_version on both deactivation AND reactivation so pre-deactivation tokens stay dead
            await _get_auth_service().revoke_user_sessions(user_id)
            action = "USER_ACTIVATED" if clean_updates["is_active"] else "USER_DEACTIVATED"
            await self._record_audit(
                action=action,
                user_id=user_id,
                actor=actor,
                tenant_id=eff_tenant,
                details={
                    "previous_is_active": existing.get("is_active"),
                    "new_is_active": clean_updates["is_active"],
                },
            )

        return await users_repo.get(user_id)

    async def change_role(
        self,
        user_id: str,
        new_role: str,
        actor: str = "admin",
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Admin-only: changes a user's role and immediately revokes active sessions."""
        existing = await users_repo.get(user_id)
        if not existing:
            raise DocumentNotFoundError(f"User {user_id} not found")
        eff_tenant = self._enforce_tenant_owner(existing, user_id, tenant_id)
        await users_repo.update(user_id, {"role": new_role, "updated_at": time.time()})
        await _get_auth_service().revoke_user_sessions(user_id)
        await self._record_audit(
            action="USER_ROLE_CHANGED",
            user_id=user_id,
            actor=actor,
            tenant_id=eff_tenant,
            details={
                "previous_role": existing.get("role"),
                "new_role": new_role,
            },
        )
        logger.info(f"Role changed for user {user_id} -> {new_role} and sessions revoked.")
        return await users_repo.get(user_id)

    async def deactivate_user(
        self,
        user_id: str,
        actor: str = "system",
        tenant_id: Optional[str] = None,
    ) -> bool:
        """
        Soft-deletes a user by revoking sessions, setting is_active=False, and disabling status.
        This is preferred over hard-delete to preserve audit trail.
        """
        existing = await users_repo.get(user_id)
        if not existing:
            raise DocumentNotFoundError(f"User {user_id} not found")
        eff_tenant = self._enforce_tenant_owner(existing, user_id, tenant_id)
        await _get_auth_service().revoke_user_sessions(user_id)
        now = time.time()
        await users_repo.update(
            user_id,
            {
                "is_active": False,
                "status": "disabled",
                "deactivated_at": now,
                "updated_at": now,
            },
            null_fields=["active_refresh_token_hash"],
        )
        await self._record_audit(
            action="USER_DEACTIVATED",
            user_id=user_id,
            actor=actor,
            tenant_id=eff_tenant,
            details={"previous_is_active": existing.get("is_active")},
        )
        logger.warning(f"User {user_id} deactivated and sessions revoked.")
        return True

    async def delete_user(
        self,
        user_id: str,
        actor: str = "admin",
        tenant_id: Optional[str] = None,
    ) -> bool:
        """Hard-deletes a user record. Use deactivate_user for safer offboarding."""
        existing = await users_repo.get(user_id)
        if not existing:
            raise DocumentNotFoundError(f"User {user_id} not found")
        eff_tenant = self._enforce_tenant_owner(existing, user_id, tenant_id)
        try:
            from backend.websocket.manager import manager as ws_manager
            await ws_manager.force_disconnect_user(user_id=user_id, tenant_id=eff_tenant, reason="Account deleted")
        except Exception:
            pass
        await users_repo.delete(user_id)
        await self._record_audit(
            action="USER_DELETED",
            user_id=user_id,
            actor=actor,
            tenant_id=eff_tenant,
            details={"email": existing.get("email")},
        )
        logger.warning(f"User {user_id} permanently deleted.")
        return True


user_service = UserService()
