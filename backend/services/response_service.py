from typing import Optional
from backend.response.response_engine import ResponseEngine
from backend.ai.contracts import Action
from backend.utils.logger import get_logger

logger = get_logger(__name__)

class ResponseService:
    def __init__(self):
        self.engine = ResponseEngine()

    async def reverse_action(
        self,
        action: Action,
        target_ip: str,
        target_mac: Optional[str] = None,
        tenant_id: str = "default",
        actor_id: str = "operator",
    ) -> bool:
        """Invokes the ResponseEngine to reverse an enforcement action within caller tenant scope."""
        if not self.engine._is_valid_ip(target_ip):
            raise ValueError(f"Invalid target IP address '{target_ip}'.")
        logger.info(f"Reversing response action {action.name} for target IP {target_ip} (tenant={tenant_id}, actor={actor_id})")
        return await self.engine.reverse_action(action=action, target_ip=target_ip, target_mac=target_mac, tenant_id=tenant_id)

    async def quarantine_action(
        self,
        target_ip: str,
        target_mac: Optional[str] = None,
        reason: str = "Manual Quarantine",
        tenant_id: str = "default",
        actor_id: str = "operator",
    ) -> bool:
        """Invokes Layer 2 quarantine only after enforcing ResponseEngine safety, whitelist, and quota checks."""
        if not self.engine._is_valid_ip(target_ip):
            raise ValueError(f"Invalid target IP address '{target_ip}'.")

        context = {"manual": True, "tenant_id": tenant_id, "actor_id": actor_id}
        is_protected, protect_reason = self.engine._is_protected_infrastructure(target_ip, context)
        if is_protected:
            await self.engine.logger.log_action(Action.QUARANTINE, target_ip, f"Blocked (Protected Infrastructure: {protect_reason})", False, context)
            raise PermissionError(f"Target {target_ip} is protected infrastructure ({protect_reason}).")

        if await self.engine.whitelist.is_whitelisted(target_ip, target_mac, tenant_id=tenant_id):
            await self.engine.logger.log_action(Action.QUARANTINE, target_ip, "Blocked (Whitelisted)", False, context)
            raise PermissionError(f"Target {target_ip} is whitelisted and cannot be quarantined.")

        if target_mac and not self.engine._is_valid_mac(target_mac):
            raise ValueError(f"Invalid MAC address '{target_mac}'.")

        if not self.engine._check_quarantine_quota(target_ip, tenant_id=tenant_id):
            await self.engine.logger.log_action(Action.QUARANTINE, target_ip, "Blocked (Quarantine Quota Exceeded)", False, context)
            return False

        logger.warning(f"Manual quarantine enforcement triggered for {target_ip} (tenant={tenant_id}, actor={actor_id})")
        success = await self.engine.quarantine.quarantine_device(target_ip, target_mac, reason)
        if success:
            self.engine._record_quarantine_success(target_ip, tenant_id=tenant_id)
        await self.engine.logger.log_action(Action.QUARANTINE, target_ip, "Manual Quarantine", success, context)
        return success

response_service = ResponseService()

