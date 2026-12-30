import time
from collections import OrderedDict
from typing import Optional, Dict
from backend.utils.logger import get_logger
from backend.pipeline.schemas import DeviceIdentity

logger = get_logger(__name__)


class IdentityResolver:
    """
    Maintains a mapping of (tenant_id, IP/MAC) <-> Hostname <-> User.
    Enriches raw network packets and endpoint events with authoritative device identities.
    """
    _MAX_ENTRIES = 10000

    def __init__(self, cache_ttl_seconds: float = 300.0):
        self._ip_to_identity: OrderedDict[str, Dict] = OrderedDict()
        self._mac_to_identity: OrderedDict[str, Dict] = OrderedDict()
        self._cache_ttl = cache_ttl_seconds

    @staticmethod
    def _scoped_key(tenant_id: str, value: str) -> str:
        return f"{tenant_id or 'default'}:{value}"

    def _put(self, store: OrderedDict[str, Dict], key: str, record: Dict) -> None:
        store[key] = record
        store.move_to_end(key)
        while len(store) > self._MAX_ENTRIES:
            store.popitem(last=False)

    def register_device(
        self,
        ip: str,
        mac: Optional[str] = None,
        hostname: Optional[str] = None,
        os_name: Optional[str] = None,
        logged_in_user: Optional[str] = None,
        is_managed: bool = True,
        tenant_id: str = "default",
    ) -> DeviceIdentity:
        """Registers or updates a device identity in the resolver cache scoped by tenant_id."""
        now = time.time()
        clean_tid = (tenant_id or "default").strip() or "default"
        record = {
            "ip": ip,
            "mac": mac.upper() if mac else None,
            "hostname": hostname or "unknown",
            "os_name": os_name,
            "logged_in_user": logged_in_user,
            "is_managed": is_managed,
            "updated_at": now,
        }
        if ip:
            self._put(self._ip_to_identity, self._scoped_key(clean_tid, ip), record)
        if mac:
            self._put(self._mac_to_identity, self._scoped_key(clean_tid, mac.upper()), record)

        return DeviceIdentity(
            hostname=record["hostname"],
            mac=record["mac"],
            ip=record["ip"],
            os_name=record["os_name"],
            logged_in_user=record["logged_in_user"],
            is_managed=record["is_managed"]
        )

    def resolve(
        self,
        ip: Optional[str] = None,
        mac: Optional[str] = None,
        tenant_id: str = "default",
    ) -> DeviceIdentity:
        """
        Attempts to resolve DeviceIdentity from IP or MAC address within the tenant scope.
        Falls back to a default unmanaged identity if not registered.
        """
        now = time.time()
        clean_tid = (tenant_id or "default").strip() or "default"
        if mac:
            k_mac = self._scoped_key(clean_tid, mac.upper())
            if k_mac in self._mac_to_identity:
                rec = self._mac_to_identity[k_mac]
                if now - rec.get("updated_at", 0) <= self._cache_ttl:
                    return DeviceIdentity(**{k: v for k, v in rec.items() if k != "updated_at"})

        if ip:
            k_ip = self._scoped_key(clean_tid, ip)
            if k_ip in self._ip_to_identity:
                rec = self._ip_to_identity[k_ip]
                if now - rec.get("updated_at", 0) <= self._cache_ttl:
                    return DeviceIdentity(**{k: v for k, v in rec.items() if k != "updated_at"})

        # Unknown / unmanaged endpoint
        return DeviceIdentity(
            hostname="unmanaged-endpoint",
            mac=mac.upper() if mac else None,
            ip=ip,
            os_name=None,
            logged_in_user=None,
            is_managed=False
        )

identity_resolver = IdentityResolver()

