import asyncio
import ipaddress
import os
import platform
import subprocess
from abc import ABC, abstractmethod
import httpx
from httpx import HTTPStatusError, RequestError
from typing import Dict, Any, Optional

from backend.utils.logger import get_logger
from backend.response.exceptions import FirewallUnreachableError, FirewallApiError

logger = get_logger(__name__)

# Config
FIREWALL_ADAPTER_TYPE = os.getenv("FIREWALL_ADAPTER_TYPE", "noop").lower()
FIREWALL_API_URL = os.getenv("FIREWALL_API_URL", "https://firewall.local/api/v1")
FIREWALL_API_KEY = os.getenv("FIREWALL_API_KEY", "")
FIREWALL_FAIL_MODE = os.getenv("FIREWALL_FAIL_MODE", "fail_open").lower()  # Options: fail_open, fail_closed


def get_firewall_adapter_type() -> str:
    """Reads the active firewall adapter type dynamically from environment or module default."""
    return os.getenv("FIREWALL_ADAPTER_TYPE", FIREWALL_ADAPTER_TYPE).strip().lower()


def parse_strict_bool(value: Any) -> Optional[bool]:
    """
    Strictly parses boolean status values without conflating non-empty strings
    like 'false' or '0' with True. Returns None for malformed or ambiguous inputs.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        if value == 1:
            return True
        if value == 0:
            return False
        return None
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("true", "1", "yes"):
            return True
        if norm in ("false", "0", "no"):
            return False
    return None

class FirewallAdapter(ABC):
    @abstractmethod
    async def block_ip(self, ip_address: str, reason: str, idempotency_key: Optional[str] = None) -> bool:
        """Issues a block command to the external firewall."""
        pass
    
    @abstractmethod
    async def unblock_ip(self, ip_address: str) -> bool:
        """Issues an unblock command to the external firewall."""
        pass
    
    @abstractmethod
    async def get_status(self) -> Dict[str, Any]:
        """Checks the health and status of the external firewall."""
        pass

    async def is_ip_blocked(self, ip_address: str) -> Optional[bool]:
        """Verifies whether `ip_address` is currently blocked on the target firewall."""
        return None

    async def close(self):
        """Cleanup resources."""
        pass

class GenericRESTFirewallAdapter(FirewallAdapter):
    """
    Adapter for a generic REST-based firewall (e.g., pfSense API, Cloudflare WAF).
    Implements retry and timeout logic so the live pipeline isn't blocked.
    """
    def __init__(self, base_url: Optional[str] = None, api_key: Optional[str] = None):
        self.base_url = base_url or os.getenv("FIREWALL_API_URL", FIREWALL_API_URL)
        resolved_key = api_key if api_key is not None else os.getenv("FIREWALL_API_KEY", FIREWALL_API_KEY)
        self.headers = {"Content-Type": "application/json"}
        if resolved_key:
            self.headers["Authorization"] = f"Bearer {resolved_key}"
        # Short timeout to avoid blocking the pipeline
        self.timeout = httpx.Timeout(2.0, connect=1.0)
        
        # httpx AsyncClient handles connection pooling for us (disallow redirects to prevent SSRF)
        self.client = httpx.AsyncClient(headers=self.headers, timeout=self.timeout, follow_redirects=False)

    async def block_ip(self, ip_address: str, reason: str, idempotency_key: Optional[str] = None) -> bool:
        url = f"{self.base_url}/block"
        payload: Dict[str, Any] = {"ip": ip_address, "reason": reason}
        headers = dict(self.headers)
        if idempotency_key:
            clean_idem = str(idempotency_key)
            if "\r" in clean_idem or "\n" in clean_idem:
                raise FirewallApiError("Invalid characters in idempotency_key.")
            payload["idempotency_key"] = clean_idem
            headers["Idempotency-Key"] = clean_idem
        
        try:
            response = await self.client.post(url, json=payload, headers=headers)
            response.raise_for_status()
            logger.info(f"Firewall block command successful for IP: {ip_address}")
            return True
        except HTTPStatusError as e:
            logger.error(f"Firewall returned an error status: {e.response.status_code}")
            raise FirewallApiError(f"API Error {e.response.status_code}") from e
        except RequestError as e:
            logger.error(f"Failed to connect to Firewall API: {e}")
            raise FirewallUnreachableError("Firewall API is unreachable.") from e

    async def unblock_ip(self, ip_address: str) -> bool:
        url = f"{self.base_url}/unblock"
        payload = {"ip": ip_address}
        
        try:
            response = await self.client.post(url, json=payload)
            response.raise_for_status()
            logger.info(f"Firewall unblock command successful for IP: {ip_address}")
            return True
        except HTTPStatusError as e:
            logger.error(f"Firewall returned an error status on unblock: {e.response.status_code}")
            raise FirewallApiError(f"API Error {e.response.status_code}") from e
        except RequestError as e:
            logger.error(f"Failed to connect to Firewall API on unblock: {e}")
            raise FirewallUnreachableError("Firewall API is unreachable.") from e

    async def get_status(self) -> Dict[str, Any]:
        url = f"{self.base_url}/status"
        try:
            response = await self.client.get(url)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.warning(f"Firewall status check failed: {e}")
            return {"status": "unreachable"}

    async def is_ip_blocked(self, ip_address: str) -> Optional[bool]:
        try:
            status_data = await self.get_status()
            if not isinstance(status_data, dict) or status_data.get("status") == "unreachable":
                return None
            if "blocked" in status_data:
                return parse_strict_bool(status_data["blocked"])
            blocked = status_data.get("blocked_ips")
            if isinstance(blocked, list):
                return ip_address in [item for item in blocked if isinstance(item, str)]
            return None
        except Exception:
            return None

    async def close(self):
        await self.client.aclose()


class NoOpFirewallAdapter(FirewallAdapter):
    """
    Mock adapter for local development and testing. 
    Does not make actual network requests.
    """
    def __init__(self):
        self._blocked_ips: set[str] = set()
        self._seen_keys: set[str] = set()

    async def block_ip(self, ip_address: str, reason: str, idempotency_key: Optional[str] = None) -> bool:
        if idempotency_key and idempotency_key in self._seen_keys:
            logger.info(f"[NoOp Firewall] Idempotent skip for key={idempotency_key} IP={ip_address}")
            return True
        if idempotency_key:
            self._seen_keys.add(idempotency_key)
        self._blocked_ips.add(ip_address)
        logger.info(f"[NoOp Firewall] MOCK BLOCK issued for IP {ip_address} (Reason: {reason})")
        return True
        
    async def unblock_ip(self, ip_address: str) -> bool:
        self._blocked_ips.discard(ip_address)
        logger.info(f"[NoOp Firewall] MOCK UNBLOCK issued for IP {ip_address}")
        return True
        
    async def get_status(self) -> Dict[str, Any]:
        return {"status": "online", "mode": "noop", "blocked_ips": sorted(self._blocked_ips)}

    async def is_ip_blocked(self, ip_address: str) -> Optional[bool]:
        return ip_address in self._blocked_ips

class LocalHostFirewallAdapter(FirewallAdapter):
    """
    Host-OS firewall adapter using non-interactive system rules (`netsh advfirewall` on Windows,
    `iptables` on Linux) gated by NETRIQ_ENABLE_HOST_FIREWALL=true and strict IP validation.
    """

    def __init__(self):
        self._blocked_ips: set[str] = set()

    @staticmethod
    def _validate_target_ip(ip_address: str) -> str:
        ip_obj = ipaddress.ip_address(str(ip_address).strip())
        if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast:
            raise FirewallApiError(f"Refusing to block protected/non-unicast IP: {ip_address}")
        return str(ip_obj)

    @staticmethod
    def _is_enabled() -> bool:
        return os.getenv("NETRIQ_ENABLE_HOST_FIREWALL", "false").strip().lower() in ("true", "1", "yes")

    async def block_ip(self, ip_address: str, reason: str, idempotency_key: Optional[str] = None) -> bool:
        clean_ip = self._validate_target_ip(ip_address)
        if not self._is_enabled():
            raise FirewallApiError("LocalHostFirewallAdapter requires NETRIQ_ENABLE_HOST_FIREWALL=true.")
        rule_name = f"NetrIQ_Block_{clean_ip.replace(':', '_')}"
        if platform.system().lower().startswith("win"):
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=in", "action=block", f"remoteip={clean_ip}",
            ]
        else:
            cmd = ["iptables", "-I", "INPUT", "-s", clean_ip, "-j", "DROP"]
        res = await asyncio.to_thread(subprocess.run, cmd, capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            raise FirewallApiError(f"Host firewall rule failed ({res.returncode}): {res.stderr.strip()}")
        self._blocked_ips.add(clean_ip)
        logger.warning(f"[HostFirewall] Blocked {clean_ip} locally (reason={reason}, idem={idempotency_key})")
        return True

    async def unblock_ip(self, ip_address: str) -> bool:
        clean_ip = self._validate_target_ip(ip_address)
        if not self._is_enabled():
            raise FirewallApiError("LocalHostFirewallAdapter requires NETRIQ_ENABLE_HOST_FIREWALL=true.")
        rule_name = f"NetrIQ_Block_{clean_ip.replace(':', '_')}"
        if platform.system().lower().startswith("win"):
            cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
        else:
            cmd = ["iptables", "-D", "INPUT", "-s", clean_ip, "-j", "DROP"]
        res = await asyncio.to_thread(subprocess.run, cmd, capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            raise FirewallApiError(f"Host firewall unblock failed ({res.returncode}): {res.stderr.strip()}")
        self._blocked_ips.discard(clean_ip)
        return True

    async def get_status(self) -> Dict[str, Any]:
        return {
            "status": "online" if self._is_enabled() else "disabled",
            "mode": "host_firewall",
            "blocked_ips": sorted(self._blocked_ips),
        }

    async def is_ip_blocked(self, ip_address: str) -> Optional[bool]:
        try:
            clean_ip = self._validate_target_ip(ip_address)
        except Exception:
            return None
        return True if clean_ip in self._blocked_ips else None


def get_firewall_adapter() -> FirewallAdapter:
    """Factory function to instantiate the correct adapter based on config."""
    atype = get_firewall_adapter_type()
    if atype == "generic_rest":
        return GenericRESTFirewallAdapter()
    if atype == "host_firewall":
        return LocalHostFirewallAdapter()
    return NoOpFirewallAdapter()
