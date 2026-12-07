"""
backend/self_defense/outbox_worker.py

Stage 6 Production ARC Outbox Worker & Runtime Integration:
- Wires OutboxDispatcher to NetrIQ's ResponseEngine (FirewallAdapter & QuarantineService),
  sensors repository, WebSocket session eviction, and responses ledger.
- Implements real external enforcement execution with idempotency-key propagation
  and independent external state verification (`verify_external_state`).
- Runs inside FastAPI lifespan (`backend/main.py`) AND as a standalone worker
  entrypoint (`python -m backend.self_defense.outbox_worker` in docker-compose.yml).
"""

import asyncio
import os
import signal
import time
import uuid
from typing import Any, Dict, Optional

from backend.database.collections import responses_repo, sensors_repo
from backend.database.postgres.connection import PostgresManager
from backend.self_defense.outbox_dispatcher import OutboxDispatcher
from backend.utils.logger import get_logger

logger = get_logger(__name__)


class ARCOutboxWorker:
    """Production runtime worker draining durable PostgreSQL ARC/response outbox commands."""

    def __init__(
        self,
        worker_id: Optional[str] = None,
        poll_interval_seconds: Optional[float] = None,
    ):
        self.worker_id = worker_id or f"arc-worker-{uuid.uuid4().hex[:8]}"
        self.poll_interval = float(
            poll_interval_seconds
            if poll_interval_seconds is not None
            else os.getenv("ARC_OUTBOX_POLL_INTERVAL_SEC", "2.0")
        )
        self.stale_claim_seconds = float(os.getenv("ARC_OUTBOX_STALE_CLAIM_SEC", "60.0"))
        self.dispatcher = OutboxDispatcher(
            worker_id=self.worker_id,
            state_verifier=self.verify_external_state,
        )
        self._response_engine: Optional[Any] = None
        self._owns_engine: bool = False
        self._task: Optional[asyncio.Task] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._cycles: int = 0
        self._dispatched_total: int = 0
        self._deduplicated_total: int = 0

    def _get_engine(self) -> Any:
        if self._response_engine is None:
            from backend.response.response_engine import ResponseEngine
            self._response_engine = ResponseEngine()
            self._owns_engine = True
        return self._response_engine

    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def get_status(self) -> Dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "running": self.is_running(),
            "cycles": self._cycles,
            "dispatched_total": self._dispatched_total,
            "deduplicated_total": self._deduplicated_total,
        }

    async def verify_external_state(self, event: Dict[str, Any], exec_key: str) -> Optional[Dict[str, Any]]:
        """
        Independently inspects target adapters (FirewallAdapter, QuarantineService,
        and recorded response history) to verify whether an action was already enforced
        before crashing prior to PostgreSQL commit.
        """
        engine = self._get_engine()
        tenant_id = str(event.get("tenant_id") or "default")
        event_type = str(event.get("event_type") or "")
        payload = dict(event.get("payload") or {})
        attempts = int(event.get("attempts") or 1)
        target_ip = payload.get("target_ip") or payload.get("ip")
        target_mac = payload.get("target_mac") or payload.get("mac")

        # 1. Check recorded execution proof in responses table matching exec_idempotency_key
        try:
            recent = await responses_repo.list(filter_query={"tenant_id": tenant_id}, limit=100)
            for rec in recent:
                details = rec.get("details") or {}
                if details.get("exec_idempotency_key") == exec_key and rec.get("success", True):
                    return {"source": "responses_ledger", "response_id": rec.get("id")}
        except Exception as err:
            logger.debug(f"[ARCOutboxWorker] Response lookup note: {err}")

        # 2. Check external firewall adapter state for IP blocks
        if target_ip and event_type in ("BLOCK_IP", "STAGE_1_QUARANTINE"):
            blocked = await engine.firewall.is_ip_blocked(str(target_ip))
            if blocked is True and (event_type == "BLOCK_IP" or attempts > 1):
                return {"source": "firewall_adapter", "ip": target_ip, "blocked": True}

        # 3. Check external SDN quarantine state for MAC/IP isolation
        if (target_ip or target_mac) and event_type in ("QUARANTINE_DEVICE", "STAGE_2_REVOKE"):
            isolated = await engine.quarantine.is_device_quarantined(str(target_ip or ""), target_mac)
            if isolated is True and (event_type == "QUARANTINE_DEVICE" or attempts > 1):
                return {"source": "quarantine_service", "ip": target_ip, "mac": target_mac, "isolated": True}

        # 4. On crash recovery (attempts > 1) for pure sensor containment without host IP/MAC,
        # verify sensor status & active state directly in sensors_repo.
        if attempts > 1 and event_type in ("STAGE_1_QUARANTINE", "STAGE_2_REVOKE"):
            sensor_id = str(payload.get("sensor_id") or event.get("aggregate_id") or "")
            expected_status = "revoked" if event_type == "STAGE_2_REVOKE" else ("quarantined", "revoked")
            rows = await sensors_repo.list(
                filter_query={"sensor_id": sensor_id, "tenant_id": tenant_id},
                limit=1,
            )
            if rows:
                s = rows[0]
                if event_type == "STAGE_2_REVOKE" and s.get("status") == "revoked" and s.get("is_active") is False:
                    return {"source": "sensors_repo", "sensor_id": sensor_id, "status": "revoked"}
                if event_type == "STAGE_1_QUARANTINE" and s.get("status") in expected_status and s.get("is_active") is False:
                    return {"source": "sensors_repo", "sensor_id": sensor_id, "status": s.get("status")}

        return None

    async def execute_command(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Executes a claimed outbox command against NetrIQ's real enforcement subsystems."""
        engine = self._get_engine()
        tenant_id = str(event.get("tenant_id") or "default")
        event_type = str(event.get("event_type") or "")
        payload = dict(event.get("payload") or {})
        exec_key = str(event.get("exec_idempotency_key") or event.get("id"))
        sensor_id = str(payload.get("sensor_id") or event.get("aggregate_id") or "")
        reason = str(payload.get("reason") or payload.get("confirmation_reason") or f"ARC {event_type}")
        target_ip = payload.get("target_ip") or payload.get("ip")
        target_mac = payload.get("target_mac") or payload.get("mac")

        actions_taken: Dict[str, Any] = {"event_type": event_type, "sensor_id": sensor_id}

        if event_type in ("STAGE_1_QUARANTINE", "STAGE_2_REVOKE"):
            try:
                from backend.websocket.manager import manager as ws_manager
                evicted = await ws_manager.force_disconnect_user(user_id=sensor_id, reason=reason)
                actions_taken["ws_evicted"] = evicted
            except Exception as ws_err:
                logger.debug(f"[ARCOutboxWorker] WS eviction note for {sensor_id}: {ws_err}")

            if target_ip and event_type == "STAGE_1_QUARANTINE":
                actions_taken["firewall_blocked"] = await engine.firewall.block_ip(
                    str(target_ip), reason, idempotency_key=exec_key
                )
            elif (target_ip or target_mac) and event_type == "STAGE_2_REVOKE":
                actions_taken["device_quarantined"] = await engine.quarantine.quarantine_device(
                    str(target_ip or ""), str(target_mac or ""), reason, idempotency_key=exec_key
                )

        elif event_type == "BLOCK_IP":
            if not target_ip:
                raise ValueError("BLOCK_IP outbox command missing target_ip/ip")
            actions_taken["firewall_blocked"] = await engine.firewall.block_ip(
                str(target_ip), reason, idempotency_key=exec_key
            )

        elif event_type == "QUARANTINE_DEVICE":
            if not (target_ip or target_mac):
                raise ValueError("QUARANTINE_DEVICE outbox command missing target_ip/target_mac")
            actions_taken["device_quarantined"] = await engine.quarantine.quarantine_device(
                str(target_ip or ""), str(target_mac or ""), reason, idempotency_key=exec_key
            )

        else:
            logger.info(f"[ARCOutboxWorker] Recorded unhandled outbox event_type={event_type} ({event['id']})")

        await responses_repo.create(
            {
                "id": uuid.uuid4().hex,
                "tenant_id": tenant_id,
                "action": event_type,
                "target_ip": str(target_ip) if target_ip else None,
                "target_mac": str(target_mac) if target_mac else None,
                "reason": reason,
                "success": True,
                "details": {
                    "exec_idempotency_key": exec_key,
                    "outbox_id": event.get("id"),
                    **actions_taken,
                },
                "timestamp": time.time(),
            }
        )
        return actions_taken

    async def run_once(self) -> Dict[str, Any]:
        """Executes a single poll-and-dispatch cycle when PostgreSQL is connected."""
        if not PostgresManager.is_connected():
            return {"skipped": True, "reason": "postgres_disconnected"}
        self._cycles += 1
        res = await self.dispatcher.dispatch_once(
            self.execute_command,
            reclaim_stale_seconds=self.stale_claim_seconds,
            state_verifier=self.verify_external_state,
        )
        self._dispatched_total += len(res.get("dispatched", []))
        self._deduplicated_total += len(res.get("deduplicated", []))
        return res

    async def _loop(self) -> None:
        logger.info(f"[ARCOutboxWorker] Background outbox loop started (worker_id={self.worker_id}, poll={self.poll_interval}s).")
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            try:
                await self.run_once()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning(f"[ARCOutboxWorker] Poll cycle error: {exc}")
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.poll_interval)
            except asyncio.TimeoutError:
                continue
        logger.info(f"[ARCOutboxWorker] Background outbox loop stopped (worker_id={self.worker_id}).")

    def start(self, response_engine: Optional[Any] = None) -> None:
        """Starts the non-blocking background outbox consumer task."""
        if response_engine is not None:
            self._response_engine = response_engine
            self._owns_engine = False
        if self.is_running():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._loop(), name=f"arc-outbox-{self.worker_id}")

    async def stop(self) -> None:
        """Gracefully stops the background outbox consumer task."""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=5.0)
            except asyncio.TimeoutError:
                self._task.cancel()
            except Exception:
                pass
            self._task = None
        if self._owns_engine and self._response_engine is not None:
            await self._response_engine.close()
            self._response_engine = None
            self._owns_engine = False


arc_outbox_worker = ARCOutboxWorker()


async def _run_standalone() -> None:
    from dotenv import load_dotenv
    load_dotenv("backend/.env", override=False)
    load_dotenv(".env.local", override=False)

    await PostgresManager.connect()
    if not PostgresManager.is_connected():
        raise RuntimeError("Standalone ARC Outbox Worker requires PostgreSQL DATABASE_URL.")

    worker = ARCOutboxWorker()
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    worker.start()
    try:
        await stop_event.wait()
    finally:
        await worker.stop()
        await PostgresManager.close()


if __name__ == "__main__":
    asyncio.run(_run_standalone())
