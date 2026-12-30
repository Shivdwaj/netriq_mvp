import time
import asyncio
from typing import Dict, Optional
from backend.utils.logger import get_logger
from backend.database.collections import settings_repo

logger = get_logger(__name__)


class WhitelistManager:
    """
    Caches trusted IPs/MACs to bypass response actions with strict tenant isolation.
    Uses an internal TTL cache to avoid hitting the database on every packet verdict.
    """
    def __init__(self, ttl_seconds: int = 300):
        self.ttl = ttl_seconds
        # Stores (tenant_id, ip_or_mac) -> expiration timestamp
        self._cache: Dict[str, float] = {}
        self._last_refresh = 0.0
        self._lock = asyncio.Lock()

    @staticmethod
    def _entry_key(tenant_id: str, identifier: str) -> str:
        return f"{tenant_id}:{identifier.strip()}"

    async def is_whitelisted(
        self,
        ip_address: str,
        mac_address: Optional[str] = None,
        tenant_id: str = "default",
    ) -> bool:
        """
        Checks if an IP or MAC is whitelisted for the given tenant (or global fallback).
        Refreshes cache asynchronously if it's stale.
        """
        now = time.time()
        clean_tid = (tenant_id or "default").strip() or "default"

        # Trigger background refresh if TTL expired
        if now - self._last_refresh > self.ttl:
            asyncio.create_task(self.refresh_cache())
            if not self._cache and self._last_refresh == 0.0:
                await self.refresh_cache()

        for scope in (clean_tid, "global"):
            if ip_address:
                k_ip = self._entry_key(scope, ip_address)
                if k_ip in self._cache and self._cache[k_ip] > now:
                    return True
            if mac_address:
                k_mac = self._entry_key(scope, mac_address)
                if k_mac in self._cache and self._cache[k_mac] > now:
                    return True

        return False

    async def refresh_cache(self):
        """Pulls global and tenant-scoped whitelists from the settings repository."""
        async with self._lock:
            now = time.time()
            if now - self._last_refresh < 5.0:
                return

            try:
                new_cache: Dict[str, float] = {}
                expiration = time.time() + self.ttl

                docs = await settings_repo.list({}, limit=500)
                for doc in docs or []:
                    key_name = str(doc.get("key") or "")
                    if key_name == "whitelist":
                        scope = str(doc.get("tenant_id") or "global")
                    elif key_name.startswith("whitelist:"):
                        scope = key_name.split(":", 1)[1] or "default"
                    else:
                        continue
                    vals = doc.get("value")
                    if isinstance(vals, list):
                        for item in vals:
                            if item:
                                new_cache[self._entry_key(scope, str(item))] = expiration

                self._cache = new_cache
                self._last_refresh = time.time()
                logger.debug("Whitelist cache refreshed from database.")
            except Exception as e:
                logger.error(f"Failed to refresh whitelist cache: {e}")
