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
from typing import Any, Dict, List, Optional

from backend.database.collections import responses_repo
from backend.database.postgres.connection import PostgresManager
from backend.response.firewall import get_firewall_adapter_type
from backend.response.quarantine import get_quarantine_mode
from backend.self_defense.outbox_dispatcher import OutboxDispatcher
from backend.utils.logger import get_logger

logger = get_logger(__name__)

_PLACEHOLDER_SECRETS = {"", "secret", "secret_key", "changeme", "default", "placeholder"}
_PLACEHOLDER_HOSTS = ("firewall.local", "sdn-controller.local", "localhost", "127.0.0.1")


def _validate_adapter_endpoint(
    name: str,
    url: str,
    key: str,
    allow_insecure_http: bool,
) -> Optional[str]:
    """Validates non-placeholder credentials, host, and HTTPS requirement for an active production adapter."""
    if key.strip().lower() in _PLACEHOLDER_SECRETS:
        return f"{name}_API_KEY uses empty or placeholder production value"
    url_norm = url.strip().lower()
    if not url_norm or any(h in url_norm for h in _PLACEHOLDER_HOSTS):
        return f"{name}_API_URL uses empty or placeholder host value"
    if not allow_insecure_http and not url_norm.startswith("https://"):
        return (
            f"{name}_API_URL must use https:// in production "
            "(set NETRIQ_ALLOW_HTTP_ENFORCEMENT_IN_PROD=true for approved exceptions)"
        )
    return None


def validate_production_enforcement_config() -> Dict[str, Any]:
    """
    Validates production enforcement configuration with separated concerns:
    - NoOp adapters are rejected in production unless NETRIQ_ALLOW_NOOP_IN_PROD=true.
    - Active adapters are ALWAYS validated for non-placeholder credentials, hosts, and HTTPS
      (unless NETRIQ_ALLOW_HTTP_ENFORCEMENT_IN_PROD=true), even if NETRIQ_ALLOW_NOOP_IN_PROD=true.
    """
    env = os.getenv("ENVIRONMENT", "development").strip().lower()
    is_prod = env in ("production", "prod")
    allow_noop = os.getenv("NETRIQ_ALLOW_NOOP_IN_PROD", "false").strip().lower() in ("true", "1", "yes")
    allow_insecure_http = os.getenv("NETRIQ_ALLOW_HTTP_ENFORCEMENT_IN_PROD", "false").strip().lower() in (
        "true",
        "1",
        "yes",
    )

    fw_type = get_firewall_adapter_type()
    fw_key = os.getenv("FIREWALL_API_KEY", "")
    fw_url = os.getenv("FIREWALL_API_URL", "")
    q_mode = get_quarantine_mode()
    q_key = os.getenv("QUARANTINE_API_KEY", "")
    q_url = os.getenv("QUARANTINE_API_URL", "")

    issues: List[str] = []
    if is_prod:
        if fw_type == "noop":
            if not allow_noop:
                issues.append("FIREWALL_ADAPTER_TYPE='noop' (expected 'generic_rest' or 'host_firewall')")
        elif fw_type == "host_firewall":
            if os.getenv("NETRIQ_ENABLE_HOST_FIREWALL", "false").strip().lower() not in ("true", "1", "yes"):
                issues.append("FIREWALL_ADAPTER_TYPE='host_firewall' requires NETRIQ_ENABLE_HOST_FIREWALL=true")
        elif fw_type != "generic_rest":
            issues.append(f"FIREWALL_ADAPTER_TYPE={fw_type!r} (expected 'generic_rest' or 'host_firewall')")
        else:
            fw_issue = _validate_adapter_endpoint("FIREWALL", fw_url, fw_key, allow_insecure_http)
            if fw_issue:
                issues.append(fw_issue)

        if q_mode == "noop":
            if not allow_noop:
                issues.append("QUARANTINE_MODE='noop' (expected 'active')")
        elif q_mode != "active":
            issues.append(f"QUARANTINE_MODE={q_mode!r} (expected 'active')")
        else:
            q_issue = _validate_adapter_endpoint("QUARANTINE", q_url, q_key, allow_insecure_http)
            if q_issue:
                issues.append(q_issue)

    is_simulated = fw_type == "noop" or q_mode == "noop"
    return {
        "environment": env,
        "is_production": is_prod,
        "allow_noop_override": allow_noop,
        "allow_insecure_http": allow_insecure_http,
        "simulated": is_simulated,
        "firewall_adapter_type": fw_type,
        "quarantine_mode": q_mode,
        "valid": len(issues) == 0,
        "issues": issues,
    }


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
            "enforcement": validate_production_enforcement_config(),
        }

    async def verify_external_state(self, event: Dict[str, Any], exec_key: str) -> Optional[Dict[str, Any]]:
        """
        Independently verifies whether an external enforcement action already completed
        prior to a worker crash before PostgreSQL commit:
        1. Explicit execution proof in the responses ledger (`exec_idempotency_key`), OR
        2. Authoritative live external firewall / SDN status query.
        Never trusts pre-outbox sensor DB states (`quarantined`/`revoked`) as proof of execution.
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
        response_action = event_type
        response_success = True
        response_reason = reason

        if event_type in ("STAGE_1_QUARANTINE", "STAGE_2_REVOKE"):
            try:
                from backend.websocket.manager import manager as ws_manager
                evicted = await ws_manager.force_disconnect_user(
                    user_id=sensor_id,
                    tenant_id=tenant_id,
                    reason=reason,
                )
                actions_taken["ws_evicted"] = evicted
            except Exception as ws_err:
                logger.debug(f"[ARCOutboxWorker] WS eviction note for {sensor_id}: {ws_err}")

            if event_type == "STAGE_1_QUARANTINE":
                if target_ip:
                    blocked_ok = await engine.firewall.block_ip(
                        str(target_ip), reason, idempotency_key=exec_key
                    )
                    if blocked_ok is not True:
                        raise RuntimeError(
                            f"Firewall adapter did not confirm block for IP {target_ip} (returned {blocked_ok!r})"
                        )
                    actions_taken["firewall_blocked"] = True
                    actions_taken["network_enforced"] = True
                    actions_taken["enforcement_scope"] = "full_network_and_session"
                else:
                    actions_taken["network_enforced"] = False
                    actions_taken["enforcement_scope"] = "partial_software_only"
                    actions_taken["missing_target"] = "target_ip"
                    response_action = "STAGE_1_QUARANTINE_PARTIAL"
                    response_success = False
                    response_reason = f"{reason} [PARTIAL: missing target_ip; physical firewall block skipped]"
            elif event_type == "STAGE_2_REVOKE":
                if target_ip or target_mac:
                    quarantined_ok = await engine.quarantine.quarantine_device(
                        str(target_ip or ""), str(target_mac or ""), reason, idempotency_key=exec_key
                    )
                    if quarantined_ok is not True:
                        raise RuntimeError(
                            f"Quarantine service did not confirm isolation for {target_ip or target_mac} "
                            f"(returned {quarantined_ok!r})"
                        )
                    actions_taken["device_quarantined"] = True
                    actions_taken["network_enforced"] = True
                    actions_taken["enforcement_scope"] = "full_network_and_session"
                else:
                    actions_taken["network_enforced"] = False
                    actions_taken["enforcement_scope"] = "partial_software_only"
                    actions_taken["missing_target"] = "target_ip/target_mac"
                    response_action = "STAGE_2_REVOKE_PARTIAL"
                    response_success = False
                    response_reason = f"{reason} [PARTIAL: missing target_ip/target_mac; physical SDN isolation skipped]"

        elif event_type == "BLOCK_IP":
            if not target_ip:
                raise ValueError("BLOCK_IP outbox command missing target_ip/ip")
            blocked_ok = await engine.firewall.block_ip(
                str(target_ip), reason, idempotency_key=exec_key
            )
            if blocked_ok is not True:
                raise RuntimeError(
                    f"Firewall adapter did not confirm block for IP {target_ip} (returned {blocked_ok!r})"
                )
            actions_taken["firewall_blocked"] = True
            actions_taken["network_enforced"] = True

        elif event_type == "QUARANTINE_DEVICE":
            if not (target_ip or target_mac):
                raise ValueError("QUARANTINE_DEVICE outbox command missing target_ip/target_mac")
            quarantined_ok = await engine.quarantine.quarantine_device(
                str(target_ip or ""), str(target_mac or ""), reason, idempotency_key=exec_key
            )
            if quarantined_ok is not True:
                raise RuntimeError(
                    f"Quarantine service did not confirm isolation for {target_ip or target_mac} "
                    f"(returned {quarantined_ok!r})"
                )
            actions_taken["device_quarantined"] = True
            actions_taken["network_enforced"] = True

        elif event_type == "VERIFY_CONTAINMENT_OUTCOME":
            from backend.self_defense.outbox_dispatcher import DeferredOutboxEvent
            from backend.self_defense.outcome_verifier import outcome_verifier

            verify_after = float(payload.get("verify_after") or 0.0)
            remaining = verify_after - time.time()
            if remaining > 0.35:
                raise DeferredOutboxEvent(f"Verification window opens in {remaining:.2f}s")
            if remaining > 0:
                await asyncio.sleep(remaining)

            return await outcome_verifier.verify_outcome(
                tenant_id=tenant_id,
                source_action=str(payload.get("source_action") or "BLOCK_IP"),
                enforced_at=float(payload.get("enforced_at") or time.time()),
                target_ip=payload.get("target_ip"),
                target_mac=payload.get("target_mac"),
                sensor_id=sensor_id or payload.get("sensor_id"),
                response_record_id=payload.get("response_record_id"),
                response_engine=engine,
                attempt=int(payload.get("attempt") or 1),
            )

        elif event_type == "REVERSE_CONTAINMENT_TTL":
            from backend.self_defense.outbox_dispatcher import DeferredOutboxEvent
            from backend.self_defense.outcome_verifier import outcome_verifier
            from backend.self_defense.audit_ledger import audit_ledger

            reverse_after = float(payload.get("reverse_after") or 0.0)
            remaining = reverse_after - time.time()
            if remaining > 0.35:
                raise DeferredOutboxEvent(f"Containment TTL expires in {remaining:.2f}s")
            if remaining > 0:
                await asyncio.sleep(remaining)

            source_action = str(payload.get("source_action") or "BLOCK_IP").upper()
            outcome_res = await outcome_verifier.verify_outcome(
                tenant_id=tenant_id,
                source_action=source_action,
                enforced_at=float(payload.get("enforced_at") or (time.time() - 5.0)),
                target_ip=target_ip,
                target_mac=target_mac,
                sensor_id=sensor_id or payload.get("sensor_id"),
                escalate_on_failure=False,
                attempt=1,
            )
            if not outcome_res.get("verified_stopped"):
                try:
                    await audit_ledger.append_entry(
                        action="CONTROLLED_ROLLBACK_ABORTED",
                        resource_type="containment",
                        resource_id=str(target_ip or target_mac or sensor_id or "target"),
                        tenant_id=tenant_id,
                        details={"source_action": source_action, "outcome": outcome_res.get("outcome")},
                        status="WARNING",
                    )
                except Exception:
                    pass
                return {
                    "rolled_back": False,
                    "aborted_reason": "threat_activity_persisting",
                    "outcome": outcome_res.get("outcome"),
                }

            released = False
            if source_action in ("QUARANTINE_DEVICE", "QUARANTINE", "STAGE_2_REVOKE") and (target_ip or target_mac):
                released = bool(await engine.quarantine.release_device(str(target_ip or ""), target_mac))
            elif target_ip:
                released = bool(await engine.firewall.unblock_ip(str(target_ip)))

            if not released:
                raise RuntimeError(f"Controlled rollback failed to reverse {source_action} for {target_ip or target_mac}")

            try:
                await audit_ledger.append_entry(
                    action="CONTROLLED_ROLLBACK_EXECUTED",
                    resource_type="containment",
                    resource_id=str(target_ip or target_mac or sensor_id or "target"),
                    tenant_id=tenant_id,
                    details={"source_action": source_action, "reason": reason},
                    status="SUCCESS",
                )
            except Exception:
                pass
            actions_taken["rolled_back"] = True
            actions_taken["source_action"] = source_action
            response_action = "CONTROLLED_ROLLBACK"
            response_reason = f"Controlled TTL rollback after verified stop ({reason})"

        elif event_type == "EVENT_BUS_PUBLISH":
            from backend.pipeline import event_bus
            from backend.pipeline.schemas import NormalizedSecurityEvent
            raw_events = payload.get("events") or []
            published = 0
            for raw_ev in raw_events:
                if isinstance(raw_ev, NormalizedSecurityEvent):
                    ev_obj = raw_ev
                else:
                    ev_dict = dict(raw_ev or {})
                    ev_dict.setdefault("source_ip", "0.0.0.0")
                    ev_dict.setdefault("destination_ip", "0.0.0.0")
                    ev_obj = NormalizedSecurityEvent(**ev_dict)
                ok = await event_bus.publish_and_wait(ev_obj)
                if not ok:
                    raise RuntimeError(
                        f"EventBus subscriber failure or timeout for outbox event {ev_obj.event_id}"
                    )
                published += 1
            actions_taken["published"] = published
            return actions_taken

        else:
            raise ValueError(f"Unsupported outbox event_type={event_type!r} for event {event.get('id')}")

        resp_id = uuid.uuid4().hex
        now_ts = time.time()
        await responses_repo.create(
            {
                "id": resp_id,
                "tenant_id": tenant_id,
                "action": response_action,
                "target_ip": str(target_ip) if target_ip else None,
                "target_mac": str(target_mac) if target_mac else None,
                "reason": response_reason,
                "success": response_success,
                "details": {
                    "exec_idempotency_key": exec_key,
                    "outbox_id": event.get("id"),
                    **actions_taken,
                },
                "timestamp": now_ts,
            }
        )

        # Schedule durable post-containment outcome verification after grace/observation delay
        verify_enabled = os.getenv("ARC_OUTCOME_VERIFY_ENABLED", "true").strip().lower() in ("true", "1", "yes")
        if verify_enabled and response_success and PostgresManager.is_connected() and (target_ip or target_mac or sensor_id):
            verify_delay = max(0.01, float(os.getenv("ARC_OUTCOME_VERIFY_DELAY_SECONDS", "15.0")))
            try:
                from backend.database.collections import outbox_repo
                pg_outbox = outbox_repo._active_pg_delegate()
                if pg_outbox is not None:
                    await pg_outbox.enqueue(
                        tenant_id=tenant_id,
                        aggregate_type="outcome_verification",
                        aggregate_id=str(target_ip or sensor_id or target_mac),
                        event_type="VERIFY_CONTAINMENT_OUTCOME",
                        payload={
                            "source_action": response_action,
                            "response_record_id": resp_id,
                            "sensor_id": sensor_id or None,
                            "target_ip": str(target_ip) if target_ip else None,
                            "target_mac": str(target_mac) if target_mac else None,
                            "enforced_at": now_ts,
                            "verify_after": now_ts + verify_delay,
                            "attempt": 1,
                        },
                        idempotency_key=f"verify:{exec_key}",
                    )
            except Exception as v_err:
                logger.debug(f"[ARCOutboxWorker] Could not schedule outcome verification for {exec_key}: {v_err}")

        return actions_taken

    async def _publish_heartbeat(self) -> None:
        now = time.time()
        try:
            from backend.database.redis_store import RedisManager
            if RedisManager.is_connected() and RedisManager.client is not None:
                ttl = max(15, int(self.poll_interval * 5))
                await RedisManager.client.set(
                    "arc:outbox_worker:heartbeat",
                    f"{self.worker_id}:{now}",
                    ex=ttl,
                )
        except Exception:
            pass
        try:
            if PostgresManager.is_connected():
                from backend.database.postgres.models import SettingModel
                hb_val = {"worker_id": self.worker_id, "last_seen": now, "cycles": self._cycles}
                async with PostgresManager.session() as sess:
                    row = await sess.get(SettingModel, "arc_outbox_worker_heartbeat")
                    if row is not None:
                        row.value = hb_val
                        row.updated_at = now
                    else:
                        sess.add(
                            SettingModel(
                                id="arc_outbox_worker_heartbeat",
                                key="arc_outbox_worker_heartbeat",
                                value=hb_val,
                                updated_at=now,
                            )
                        )
                    await sess.commit()
        except Exception:
            pass

    async def run_once(self) -> Dict[str, Any]:
        """Executes a single poll-and-dispatch cycle when PostgreSQL is connected."""
        if not PostgresManager.is_connected():
            return {"skipped": True, "reason": "postgres_disconnected"}
        self._cycles += 1
        await self._publish_heartbeat()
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
        """Starts the non-blocking background outbox consumer task after checking enforcement config."""
        cfg = validate_production_enforcement_config()
        if not cfg["valid"]:
            msg = (
                "Refusing to start ARCOutboxWorker in production with NoOp or placeholder "
                f"enforcement config: {'; '.join(cfg['issues'])}"
            )
            logger.critical(f"[ARCOutboxWorker] {msg}")
            raise RuntimeError(msg)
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
    from backend.config.database import get_database_settings
    from backend.database.redis_store import RedisManager
    get_database_settings.cache_clear()

    await PostgresManager.connect()
    await RedisManager.connect()
    if not PostgresManager.is_connected():
        raise RuntimeError("Standalone ARC Outbox Worker requires PostgreSQL DATABASE_URL.")

    cfg = validate_production_enforcement_config()
    if not cfg["valid"]:
        raise RuntimeError(
            "Standalone ARC Outbox Worker refused production start with NoOp/placeholder "
            f"enforcement config: {'; '.join(cfg['issues'])}"
        )

    worker = ARCOutboxWorker()
    # Initialize ResponseEngine strictly after load_dotenv and config validation
    worker._get_engine()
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
        await RedisManager.close()
        await PostgresManager.close()


if __name__ == "__main__":
    asyncio.run(_run_standalone())
