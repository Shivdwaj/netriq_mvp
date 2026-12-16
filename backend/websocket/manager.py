import asyncio
from typing import Dict, Set, Optional, Tuple
from fastapi import WebSocket
from backend.utils.logger import get_logger
from backend.auth.roles import Role
from backend.websocket.events import Event

logger = get_logger(__name__)

class ConnectionManager:
    def __init__(self):
        # Canonical tenant-scoped connection map: (tenant_id, user_id) -> set of active WebSockets
        self.scoped_connections: Dict[Tuple[str, str], Set[WebSocket]] = {}
        # Aggregate user_id -> set of active WebSockets across tenants (retained for backward compatibility)
        self.active_connections: Dict[str, Set[WebSocket]] = {}
        # Maps user_id -> latest tenant_id for legacy helpers
        self.user_tenants: Dict[str, str] = {}
        # Tenant-scoped role registry: Role -> set of (tenant_id, user_id)
        self.scoped_role_registry: Dict[Role, Set[Tuple[str, str]]] = {
            Role.VIEWER: set(),
            Role.ANALYST: set(),
            Role.ADMIN: set(),
        }
        # Legacy Role -> set of user_ids
        self.role_registry: Dict[Role, Set[str]] = {
            Role.VIEWER: set(),
            Role.ANALYST: set(),
            Role.ADMIN: set()
        }
        self._lock = asyncio.Lock()

    def _has_other_tenant_sockets(self, user_id: str) -> bool:
        return any(uid == user_id and bool(socks) for (_, uid), socks in self.scoped_connections.items())

    async def connect(self, user_id: str, role: Role, websocket: WebSocket, tenant_id: str = "default"):
        clean_tenant = str(tenant_id or "default").strip()
        scope = (clean_tenant, user_id)
        async with self._lock:
            self.scoped_connections.setdefault(scope, set()).add(websocket)
            self.active_connections.setdefault(user_id, set()).add(websocket)
            self.user_tenants[user_id] = clean_tenant

            self.scoped_role_registry.setdefault(role, set()).add(scope)
            if role in self.role_registry:
                self.role_registry[role].add(user_id)

        logger.debug(f"WS Connect: User {user_id} (Role: {role.value}, Tenant: {clean_tenant})")

    async def disconnect(self, user_id: str, role: Role, websocket: WebSocket, tenant_id: str = "default"):
        clean_tenant = str(tenant_id or "default").strip()
        scope = (clean_tenant, user_id)
        async with self._lock:
            if scope in self.scoped_connections:
                self.scoped_connections[scope].discard(websocket)
                if not self.scoped_connections[scope]:
                    del self.scoped_connections[scope]
                    if role in self.scoped_role_registry:
                        self.scoped_role_registry[role].discard(scope)

            if user_id in self.active_connections:
                self.active_connections[user_id].discard(websocket)
                if not self.active_connections[user_id]:
                    del self.active_connections[user_id]
                    self.user_tenants.pop(user_id, None)
                    if role in self.role_registry:
                        self.role_registry[role].discard(user_id)

        logger.debug(f"WS Disconnect: User {user_id} (Role: {role.value}, Tenant: {clean_tenant})")

    async def force_disconnect_user(
        self,
        user_id: str,
        tenant_id: Optional[str] = None,
        code: int = 1008,
        reason: str = "Administrative containment",
    ) -> int:
        """
        Forcibly closes and evicts active WebSocket connections scoped by (tenant_id, user_id).
        When tenant_id is supplied, connections belonging to the same user_id/sensor_id in
        other tenants remain untouched.
        """
        websockets: Set[WebSocket] = set()
        clean_tenant = str(tenant_id).strip() if tenant_id is not None else None

        async with self._lock:
            if clean_tenant is not None:
                scope = (clean_tenant, user_id)
                websockets = self.scoped_connections.pop(scope, set()).copy()
                for r_set in self.scoped_role_registry.values():
                    r_set.discard(scope)
                if user_id in self.active_connections and websockets:
                    self.active_connections[user_id] -= websockets

                # Legacy test compatibility: evict unscoped sockets directly inserted into
                # active_connections[user_id] ONLY when they are not owned by another tenant.
                claimed_by_other = set()
                for (other_t, other_u), other_socks in self.scoped_connections.items():
                    if other_u == user_id and other_t != clean_tenant:
                        claimed_by_other.update(other_socks)
                legacy_tenant = self.user_tenants.get(user_id)
                if legacy_tenant in (None, clean_tenant):
                    remaining_active = self.active_connections.get(user_id, set())
                    unscoped = {ws for ws in remaining_active if ws not in claimed_by_other}
                    if unscoped:
                        websockets.update(unscoped)
                        self.active_connections[user_id] -= unscoped

                if user_id in self.active_connections and not self.active_connections[user_id]:
                    del self.active_connections[user_id]
                if not self._has_other_tenant_sockets(user_id):
                    if user_id not in self.active_connections:
                        self.user_tenants.pop(user_id, None)
                    for role_set in self.role_registry.values():
                        role_set.discard(user_id)
                else:
                    for (rem_t, rem_u), rem_socks in self.scoped_connections.items():
                        if rem_u == user_id and rem_socks:
                            self.user_tenants[user_id] = rem_t
                            break
            else:
                matching_scopes = [
                    sc for sc in list(self.scoped_connections.keys()) if sc[1] == user_id
                ]
                for sc in matching_scopes:
                    websockets.update(self.scoped_connections.pop(sc, set()))
                    for r_set in self.scoped_role_registry.values():
                        r_set.discard(sc)
                websockets.update(self.active_connections.pop(user_id, set()))
                self.user_tenants.pop(user_id, None)
                for role_set in self.role_registry.values():
                    role_set.discard(user_id)

        logger.info(
            f"WS Force Disconnect: User/Sensor {user_id} (tenant={clean_tenant or 'all'}) "
            f"terminated ({len(websockets)} sockets closed). Reason: {reason}"
        )
        for ws in websockets:
            try:
                await ws.close(code=code, reason=reason)
            except Exception as e:
                logger.debug(f"Error closing socket for {user_id}: {e}")
        return len(websockets)

    async def send_to_user(self, user_id: str, event: Event, tenant_id: Optional[str] = None):
        """Sends an event to active connections for a specific user (optionally scoped by tenant)."""
        async with self._lock:
            if tenant_id is not None:
                websockets = self.scoped_connections.get((str(tenant_id).strip(), user_id), set()).copy()
            else:
                websockets = self.active_connections.get(user_id, set()).copy()

        for ws in websockets:
            try:
                await ws.send_json(event.model_dump(mode="json"))
            except Exception as e:
                logger.error(f"Error sending to user {user_id}: {e}")

    async def broadcast_to_role(self, role: Role, event: Event, tenant_id: Optional[str] = None):
        """
        Fans out an event to all users holding the specified role.
        Enforces tenant isolation: if event specifies a tenant (and is not 'global'),
        only users belonging to that tenant (or global administrators) receive the message.
        """
        effective_tenant = tenant_id or getattr(event, "tenant_id", None)
        async with self._lock:
            target_scopes = self.scoped_role_registry.get(role, set()).copy()

        tasks = []
        for uid_tenant, uid in target_scopes:
            if effective_tenant and effective_tenant != "global":
                if uid_tenant not in (effective_tenant, "global"):
                    continue

            tasks.append(self.send_to_user(uid, event, tenant_id=uid_tenant))

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

manager = ConnectionManager()
