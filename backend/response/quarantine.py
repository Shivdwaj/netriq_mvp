"""
Quarantine Mechanism Integration
Assumption: Quarantine is implemented via an SDN (Software Defined Networking) API 
that moves the target MAC/IP into an isolated VLAN. This ensures unaffected systems 
keep running normally while the threat is isolated on the switch level.
"""

import os
from typing import Any, Dict, Optional
import httpx
from httpx import HTTPStatusError, RequestError
from backend.utils.logger import get_logger
from backend.response.exceptions import QuarantineFailedError
from backend.response.firewall import parse_strict_bool

logger = get_logger(__name__)

QUARANTINE_API_URL = os.getenv("QUARANTINE_API_URL", "https://sdn-controller.local/api/isolate")
QUARANTINE_API_KEY = os.getenv("QUARANTINE_API_KEY", "")
QUARANTINE_MODE = os.getenv("QUARANTINE_MODE", "noop").lower()


def get_quarantine_mode() -> str:
    """Reads active SDN quarantine mode dynamically from environment or module default."""
    return os.getenv("QUARANTINE_MODE", QUARANTINE_MODE).strip().lower()


class QuarantineService:
    def __init__(self):
        self.base_url = os.getenv("QUARANTINE_API_URL", QUARANTINE_API_URL)
        resolved_key = os.getenv("QUARANTINE_API_KEY", QUARANTINE_API_KEY)
        self.headers = {"Content-Type": "application/json"}
        if resolved_key:
            self.headers["Authorization"] = f"Bearer {resolved_key}"
        self.timeout = httpx.Timeout(3.0, connect=1.0)
        self.client = httpx.AsyncClient(headers=self.headers, timeout=self.timeout, follow_redirects=False)
        self._isolated_devices: set[str] = set()
        self._seen_keys: set[str] = set()

    @staticmethod
    def _device_key(ip_address: str, mac_address: Optional[str]) -> str:
        return f"{ip_address or ''}|{(mac_address or '').upper()}"

    async def quarantine_device(
        self,
        ip_address: str,
        mac_address: str,
        reason: str,
        idempotency_key: Optional[str] = None,
    ) -> bool:
        """
        Calls the SDN API to move the device to an isolation VLAN.
        """
        clean_idem: Optional[str] = None
        if idempotency_key:
            clean_idem = str(idempotency_key)
            if "\r" in clean_idem or "\n" in clean_idem:
                raise ValueError("Invalid characters in idempotency_key.")

        if get_quarantine_mode() == "noop":
            if clean_idem and clean_idem in self._seen_keys:
                return True
            if clean_idem:
                self._seen_keys.add(clean_idem)
            self._isolated_devices.add(self._device_key(ip_address, mac_address))
            logger.info(f"[NoOp Quarantine] MOCK ISOLATE issued for IP {ip_address} / MAC {mac_address} (Reason: {reason})")
            return True

        url = f"{self.base_url}/isolate"
        payload: Dict[str, Any] = {
            "ip_address": ip_address,
            "mac_address": mac_address,
            "reason": reason,
            "vlan": "ISOLATION_VLAN"
        }
        headers = dict(self.headers)
        if clean_idem:
            payload["idempotency_key"] = clean_idem
            headers["Idempotency-Key"] = clean_idem
        
        try:
            response = await self.client.post(url, json=payload, headers=headers)
            response.raise_for_status()
            logger.critical(f"SUCCESS: Device {ip_address} ({mac_address}) quarantined to isolation VLAN.")
            return True
        except (HTTPStatusError, RequestError) as e:
            logger.error(f"SDN API failed during quarantine for {ip_address}: {e}")
            raise QuarantineFailedError(f"Failed to quarantine device {ip_address}") from e

    async def is_device_quarantined(self, ip_address: str, mac_address: Optional[str] = None) -> Optional[bool]:
        """Checks SDN controller / local state to verify whether device isolation is active."""
        if get_quarantine_mode() == "noop":
            return self._device_key(ip_address, mac_address) in self._isolated_devices
        try:
            resp = await self.client.get(
                f"{self.base_url}/status",
                params={"ip_address": ip_address, "mac_address": mac_address or ""},
            )
            if not resp.is_success:
                return None
            data = resp.json()
            if not isinstance(data, dict) or "isolated" not in data:
                return None
            return parse_strict_bool(data["isolated"])
        except Exception:
            return None

    async def release_device(self, ip_address: str, mac_address: str) -> bool:
        """
        Calls the SDN API to restore the device to its original VLAN.
        """
        if get_quarantine_mode() == "noop":
            self._isolated_devices.discard(self._device_key(ip_address, mac_address))
            logger.info(f"[NoOp Quarantine] MOCK RELEASE issued for IP {ip_address} / MAC {mac_address}")
            return True

        url = f"{self.base_url}/release"
        payload = {
            "ip_address": ip_address,
            "mac_address": mac_address
        }
        
        try:
            response = await self.client.post(url, json=payload)
            response.raise_for_status()
            logger.info(f"SUCCESS: Device {ip_address} ({mac_address}) released from quarantine.")
            return True
        except (HTTPStatusError, RequestError) as e:
            logger.error(f"SDN API failed during quarantine release for {ip_address}: {e}")
            raise QuarantineFailedError(f"Failed to release device {ip_address}") from e
            
    async def close(self):
        await self.client.aclose()
