"""
backend/self_defense/deception.py

Network Deception & Decoy Canary Detection Manager for NetrIQ.
Registers tenant-scoped decoy/canary hosts and service ports that legitimate
traffic should never touch; any interaction with a decoy triggers an immediate
high-confidence CRITICAL deception incident and sealed audit record.
"""

import os
import time
from typing import Any, Dict, List, Optional

from backend.database.collections import settings_repo
from backend.self_defense.audit_ledger import audit_ledger
from backend.utils.logger import get_logger

logger = get_logger(__name__)


class DecoyManager:
    """Manages tenant-scoped deception canary assets and evaluates traffic hits."""

    def __init__(self) -> None:
        self._cache: Dict[str, Dict[str, Dict[str, Any]]] = {}

    @staticmethod
    def _setting_key(tenant_id: str, decoy_ip: str) -> str:
        clean_tenant = str(tenant_id or "default").strip() or "default"
        return f"decoy_asset:{clean_tenant}:{str(decoy_ip).strip()}"

    @staticmethod
    def _env_decoys() -> Dict[str, Dict[str, Any]]:
        raw = os.getenv("NETRIQ_DECOY_ASSETS", "")
        out: Dict[str, Dict[str, Any]] = {}
        for item in raw.split(","):
            ip = item.strip()
            if ip:
                out[ip] = {
                    "tenant_id": "default",
                    "decoy_ip": ip,
                    "decoy_type": "canary_host",
                    "description": "Configured environment decoy canary asset",
                    "decoy_ports": [],
                    "source": "env",
                }
        return out

    async def register_decoy(
        self,
        tenant_id: str,
        decoy_ip: str,
        decoy_type: str = "canary_host",
        description: str = "",
        decoy_ports: Optional[List[int]] = None,
        updated_by: str = "admin",
    ) -> Dict[str, Any]:
        clean_tenant = str(tenant_id or "default").strip() or "default"
        clean_ip = str(decoy_ip).strip()
        ports = sorted({int(p) for p in (decoy_ports or []) if 1 <= int(p) <= 65535})
        now = time.time()
        payload: Dict[str, Any] = {
            "tenant_id": clean_tenant,
            "decoy_ip": clean_ip,
            "decoy_type": str(decoy_type or "canary_host").strip(),
            "description": description or f"Deception canary {clean_ip}",
            "decoy_ports": ports,
            "updated_by": updated_by,
            "updated_at": now,
            "active": True,
        }
        key = self._setting_key(clean_tenant, clean_ip)
        existing = await settings_repo.list({"key": key}, limit=1)
        if existing:
            doc_id = str(existing[0].get("id") or existing[0].get("_id") or key)
            await settings_repo.update(doc_id, {"value": payload, "updated_at": now})
        else:
            await settings_repo.create({"key": key, "value": payload, "updated_at": now})

        self._cache.setdefault(clean_tenant, {})[clean_ip] = payload

        try:
            await audit_ledger.append_entry(
                action="DECOY_ASSET_REGISTERED",
                resource_type="deception",
                resource_id=clean_ip,
                tenant_id=clean_tenant,
                details={"decoy_type": payload["decoy_type"], "decoy_ports": ports, "updated_by": updated_by},
                status="SUCCESS",
            )
        except Exception as ae:
            logger.debug(f"[DecoyManager] Audit note: {ae}")

        return payload

    async def remove_decoy(self, tenant_id: str, decoy_ip: str) -> bool:
        clean_tenant = str(tenant_id or "default").strip() or "default"
        clean_ip = str(decoy_ip).strip()
        key = self._setting_key(clean_tenant, clean_ip)
        existing = await settings_repo.list({"key": key}, limit=1)
        if not existing:
            return False
        doc_id = str(existing[0].get("id") or existing[0].get("_id") or key)
        await settings_repo.delete(doc_id)
        if clean_tenant in self._cache:
            self._cache[clean_tenant].pop(clean_ip, None)
        return True

    async def list_decoys(self, tenant_id: str) -> List[Dict[str, Any]]:
        clean_tenant = str(tenant_id or "default").strip() or "default"
        prefix = f"decoy_asset:{clean_tenant}:"
        rows = await settings_repo.list({}, limit=5000)
        by_ip: Dict[str, Dict[str, Any]] = {}
        if clean_tenant == "default":
            by_ip.update(self._env_decoys())

        for row in rows or []:
            key = str(row.get("key") or "")
            if not key.startswith(prefix):
                continue
            val = row.get("value")
            if isinstance(val, dict) and val.get("decoy_ip"):
                by_ip[str(val["decoy_ip"])] = dict(val)

        self._cache[clean_tenant] = by_ip
        return list(by_ip.values())

    async def is_decoy_hit(
        self,
        tenant_id: str,
        dst_ip: Optional[str],
        dst_port: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        if not dst_ip:
            return None
        clean_tenant = str(tenant_id or "default").strip() or "default"
        clean_ip = str(dst_ip).strip()

        if clean_tenant not in self._cache:
            try:
                await self.list_decoys(clean_tenant)
            except Exception:
                self._cache.setdefault(clean_tenant, self._env_decoys() if clean_tenant == "default" else {})

        decoy = self._cache.get(clean_tenant, {}).get(clean_ip)
        if not decoy:
            return None

        decoy_ports = decoy.get("decoy_ports") or []
        if decoy_ports and dst_port and int(dst_port) not in {int(p) for p in decoy_ports}:
            return None

        return dict(decoy)


decoy_manager = DecoyManager()
