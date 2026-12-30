"""
Sandbox Routing Integration
Scope: A routing destination where suspicious traffic is mirrored or redirected 
for deep packet inspection. It does not enforce blocks, but allows for safe 
detonation/analysis of payloads.
"""

import os
from backend.utils.logger import get_logger
from backend.response.exceptions import SandboxRoutingError

logger = get_logger(__name__)

SANDBOX_MODE = os.getenv("SANDBOX_MODE", "noop").lower()

class SandboxManager:
    async def route_to_sandbox(self, ip_address: str, traffic_type: str, reason: str) -> bool:
        """
        Instructs the network to mirror/redirect specific traffic to the sandbox environment.
        """
        mode = os.getenv("SANDBOX_MODE", SANDBOX_MODE).strip().lower()
        if mode == "noop":
            logger.info(f"[NoOp Sandbox] MOCK REDIRECT issued for IP {ip_address} (Type: {traffic_type})")
            return True

        sandbox_url = (os.getenv("SANDBOX_API_URL") or "").strip()
        if not sandbox_url:
            raise SandboxRoutingError(
                f"Sandbox mode '{mode}' requested for {ip_address} but SANDBOX_API_URL is not configured."
            )
        raise SandboxRoutingError(
            f"Sandbox mode '{mode}' transport is not enabled in this build for {ip_address}."
        )
