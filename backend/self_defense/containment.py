"""
backend/self_defense/containment.py

Sensor Containment Manager for the Autonomous Response Controller (ARC).
Implements:
1. Staged autonomous sensor quarantine (Stage 1) and conditional credential revocation (Stage 2).
2. Explicit confirmation gate between Stage 1 and Stage 2 (verifies trust collapse persists before permanent revocation).
3. Active WebSocket and session eviction on containment.
4. Fail-closed persistence and fail-closed audit enforcement (never swallows DB or audit failures).
5. Idempotent containment (repeated triggers do not cause repeated state corruption).
6. Multi-tenant isolation ensuring Tenant A sensors never affect Tenant B.
7. Database persistence surviving backend restarts.
"""

import os
import time
import asyncio
from typing import Dict, Any, Optional, Set, Tuple
from collections import defaultdict

from backend.utils.logger import get_logger
from backend.self_defense.schemas import (
    ContainmentStatus,
    ContainmentStage,
    ContainmentRecord,
    SecurityAlert,
    AlertSeverity,
    AlertCategory,
    get_utc_now_timestamp,
)
from backend.self_defense.audit_ledger import (
    CryptographicallySealedAuditLedger,
    AuditStorageError,
    audit_ledger as global_audit_ledger,
)

logger = get_logger(__name__)


class ContainmentError(Exception):
    """Base exception for containment failures."""
    def __init__(self, message: str, status_code: int = 500):
        super().__init__(message)
        self.status_code = status_code


class ContainmentStorageError(ContainmentError):
    """Raised when persistent containment state cannot be written to database."""
    def __init__(self, message: str = "Database failure during sensor containment: Persistent state could not be committed."):
        super().__init__(message, status_code=500)


class ContainmentAuditError(ContainmentError):
    """Raised when sealed audit ledger cannot commit containment record (fail-closed mandate)."""
    def __init__(self, message: str = "Audit ledger failure during sensor containment: Fail-closed mandate enforced."):
        super().__init__(message, status_code=503)


class SensorContainmentManager:
    """
    Manages active sensor containment states (quarantines and revocations).
    Enforces fail-closed semantics: containment NEVER reports success if the
    database update or sealed audit append fails.
    """

    def __init__(
        self,
        sensors_repository=None,
        sensor_trust_engine=None,
        audit_ledger_instance: Optional[CryptographicallySealedAuditLedger] = None,
    ):
        self._repo = sensors_repository
        self._ste = sensor_trust_engine
        self._audit = audit_ledger_instance or global_audit_ledger
        self._locks: Dict[Tuple[str, str], asyncio.Lock] = defaultdict(asyncio.Lock)
        
        # In-memory containment records: (tenant_id, sensor_id) -> ContainmentRecord
        self._containment_store: Dict[Tuple[str, str], ContainmentRecord] = {}
        # Deduplicated delayed Stage 2 tasks: (tenant_id, sensor_id) -> (epoch_id, Task)
        self._pending_stage2_tasks: Dict[Tuple[str, str], Tuple[str, asyncio.Task]] = {}
        self._cancelled_epochs: Dict[Tuple[str, str], Set[str]] = defaultdict(set)

    def _get_repo(self):
        if self._repo is not None:
            return self._repo
        from backend.database.collections import sensors_repo
        return sensors_repo

    def _get_ste(self):
        if self._ste is not None:
            return self._ste
        from backend.self_defense.sensor_trust import sensor_trust_engine
        return sensor_trust_engine

    async def is_sensor_contained(self, sensor_id: str, tenant_id: str) -> bool:
        """
        Returns True if the sensor is currently in QUARANTINED or REVOKED state.
        Checks in-memory cache first, then database persistence strictly scoped by (tenant_id, sensor_id).
        Fails closed (raises ContainmentStorageError) if database verification fails.
        """
        key = (tenant_id, sensor_id)
        if key in self._containment_store:
            record = self._containment_store[key]
            if record.status in (ContainmentStatus.QUARANTINED, ContainmentStatus.REVOKED):
                return True

        # Check database persistence (strict tenant isolation; fail-closed on outage)
        repo = self._get_repo()
        try:
            filter_q = {"sensor_id": sensor_id, "tenant_id": tenant_id}
            docs = await repo.list(filter_query=filter_q, limit=1)
        except Exception as e:
            logger.critical(f"[SensorContainment] FAIL-CLOSED: Failed to verify DB containment for {sensor_id} (tenant={tenant_id}): {e}")
            raise ContainmentStorageError(
                f"Containment verification store unavailable for sensor {sensor_id} (tenant={tenant_id}): {e}"
            ) from e

        if docs:
            s = docs[0]
            is_active = s.get("is_active", True)
            status = s.get("status", "active")
            if not is_active or status in ("quarantined", "revoked", "deactivated", "disabled"):
                rec = ContainmentRecord(
                    tenant_id=tenant_id,
                    sensor_id=sensor_id,
                    status=ContainmentStatus.REVOKED if status == "revoked" else ContainmentStatus.QUARANTINED,
                    stage=ContainmentStage.STAGE_2_REVOKE if status == "revoked" else ContainmentStage.STAGE_1_QUARANTINE,
                    triggered_by="PERSISTED_DATABASE_STATE",
                    trigger_reason=f"Persisted status: {status}, is_active: {is_active}",
                )
                self._containment_store[key] = rec
                return True

        return False

    async def get_containment_record(self, sensor_id: str, tenant_id: str) -> Optional[ContainmentRecord]:
        """Returns the active containment record for a sensor, if any."""
        key = (tenant_id, sensor_id)
        if key in self._containment_store:
            return self._containment_store[key]
        if await self.is_sensor_contained(sensor_id, tenant_id):
            return self._containment_store.get(key)
        return None

    async def _rollback_sensor_repo(
        self,
        repo: Any,
        sensor_id: str,
        tenant_id: str,
        updates: Dict[str, Any],
    ) -> Tuple[bool, str]:
        """Restores prior persisted sensor state and verifies read-back before returning."""
        try:
            updated: Optional[bool] = None
            if hasattr(repo, "update_sensor_fields"):
                updated = bool(await repo.update_sensor_fields(sensor_id, updates, tenant_id=tenant_id))
            elif hasattr(repo, "collection") and hasattr(repo.collection, "update_one"):
                res = await repo.collection.update_one(
                    {"sensor_id": sensor_id, "tenant_id": tenant_id},
                    {"$set": updates},
                )
                matched = getattr(res, "matched_count", None)
                modified = getattr(res, "modified_count", None)
                if isinstance(matched, int) or isinstance(modified, int):
                    updated = bool((matched or 0) > 0 or (modified or 0) > 0)
                else:
                    updated = None
            elif hasattr(repo, "update"):
                res = await repo.update(
                    {"sensor_id": sensor_id, "tenant_id": tenant_id},
                    updates,
                )
                updated = bool(res) if res is not None else None
            else:
                return False, "no_supported_update_method"

            if updated is False:
                return False, "sensor_record_not_found_or_not_updated"

            if hasattr(repo, "list"):
                rows = await repo.list({"sensor_id": sensor_id, "tenant_id": tenant_id}, limit=1)
                if not isinstance(rows, list) or not rows:
                    return False, "post_rollback_record_missing"
                row = rows[0]
                for field, expected in updates.items():
                    if row.get(field) != expected:
                        return False, f"post_rollback_mismatch:{field}={row.get(field)!r}!={expected!r}"

            return True, "verified"
        except Exception as err:
            logger.critical(f"[SensorContainment] Compensation rollback error for {sensor_id}: {err}")
            return False, f"rollback_exception:{err}"

    def _write_compensation_fallback(self, entry: Dict[str, Any]) -> bool:
        """
        Writes a cryptographically signed, fsync-durable NDJSON emergency fallback record
        when the primary sealed audit ledger cannot be appended.
        """
        try:
            import hashlib as _hashlib
            import json
            from pathlib import Path

            signed_entry = dict(entry)
            canonical = json.dumps(signed_entry, sort_keys=True, separators=(",", ":"), default=str)
            entry_digest = _hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            signed_entry["hmac_signature"] = self._audit.compute_signature(entry_digest)

            fallback_path = Path(
                os.getenv("ARC_COMPENSATION_FALLBACK_LOG", "storage/arc_compensation_fallback.jsonl")
            )
            fallback_path.parent.mkdir(parents=True, exist_ok=True)
            with open(fallback_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(signed_entry, default=str) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.chmod(fallback_path, 0o600)
            except OSError:
                pass
            return True
        except Exception as fb_err:
            logger.critical(f"[SensorContainment] Emergency compensation fallback log failed: {fb_err}")
            return False

    async def _record_compensation_audit(
        self,
        action: str,
        sensor_id: str,
        tenant_id: str,
        stage: str,
        details: Dict[str, Any],
        status: str = "COMPENSATED",
    ) -> Tuple[bool, Optional[str]]:
        """Emits a sealed audit entry reporting verified rollback or writes a durable signed fallback on failure."""
        try:
            await self._audit.append_entry(
                action=action,
                resource_type="sensor",
                resource_id=sensor_id,
                actor={"component": "AutonomousResponseController", "stage": stage},
                tenant_id=tenant_id,
                details=details,
                status=status,
            )
            return True, None
        except Exception as err:
            logger.critical(
                f"[SensorContainment] ALERT COMPENSATION_AUDIT_FAILED for {sensor_id} ({stage}): {err}"
            )
            fallback_ok = self._write_compensation_fallback(
                {
                    "condition": "COMPENSATION_AUDIT_FAILED",
                    "action": action,
                    "status": status,
                    "sensor_id": sensor_id,
                    "tenant_id": tenant_id,
                    "stage": stage,
                    "details": details,
                    "audit_error": str(err),
                    "timestamp": get_utc_now_timestamp(),
                }
            )
            if not fallback_ok:
                import sys
                sys.stderr.write(
                    f"FATAL COMPENSATION_AUDIT_FAILED (fallback_write_failed): sensor={sensor_id} tenant={tenant_id} err={err}\n"
                )
                sys.stderr.flush()
                return False, f"{err}; emergency_fallback_write_failed"
            return False, str(err)

    async def _abort_with_compensated_rollback(
        self,
        *,
        repo: Any,
        sensor_id: str,
        tenant_id: str,
        stage_label: str,
        success_action: str,
        failure_action: str,
        rollback_updates: Dict[str, Any],
        cause_error: Exception,
        raise_error_cls: type = ContainmentStorageError,
        failure_label: str = "Outbox enqueue failed",
    ) -> None:
        """
        Rolls back persisted sensor state on fail-closed abort, verifies the restored state,
        audits COMPENSATED or COMPENSATION_FAILED accurately, and propagates any compensation
        or compensation-audit failure cleanly.
        """
        rollback_ok, verify_detail = await self._rollback_sensor_repo(
            repo, sensor_id, tenant_id, rollback_updates
        )
        audit_status = "COMPENSATED" if rollback_ok else "COMPENSATION_FAILED"
        audit_action = success_action if rollback_ok else failure_action
        if not rollback_ok:
            logger.critical(
                f"[SensorContainment] ALERT COMPENSATION_FAILED during {stage_label} rollback "
                f"for {sensor_id}: {verify_detail} (cause: {cause_error})"
            )
        audit_ok, audit_err = await self._record_compensation_audit(
            action=audit_action,
            sensor_id=sensor_id,
            tenant_id=tenant_id,
            stage=stage_label,
            status=audit_status,
            details={
                "reason": f"{failure_label}: {cause_error}",
                "expected_restored_status": rollback_updates.get("status"),
                "verification": verify_detail,
            },
        )
        if not audit_ok:
            raise ContainmentAuditError(
                f"{failure_label} for {stage_label} on {sensor_id}: {cause_error}; "
                f"COMPENSATION_AUDIT_FAILED ({audit_err}) [rollback={verify_detail}]"
            )
        if not rollback_ok:
            raise ContainmentStorageError(
                f"{failure_label} for {stage_label} on {sensor_id}: {cause_error}; "
                f"COMPENSATION_FAILED ({verify_detail})"
            )
        raise raise_error_cls(f"{failure_label} for {stage_label} on {sensor_id}: {cause_error}")

    # --------------------------------------------------------------------------
    # Stage 1: Immediate Telemetry Quarantine & Session Disconnection
    # --------------------------------------------------------------------------

    async def quarantine_sensor(
        self,
        sensor_id: str,
        tenant_id: str,
        trust_score: Optional[float] = None,
        triggered_by: str = "STE_TRUST_COLLAPSE",
        trigger_reason: str = "Trust score collapsed below 0.50",
        details: Optional[Dict[str, Any]] = None,
    ) -> ContainmentRecord:
        """
        Executes Stage 1 of Staged Autonomous Containment:
        1. Checks idempotency: returns existing record if already quarantined or revoked.
        2. Forcefully terminates any active WebSocket or streaming session for the sensor.
        3. Updates database record to status="quarantined", is_active=False (Fail-Closed).
        4. Appends sealed audit entry (Fail-Closed).
        5. Updates in-memory containment cache to STAGE_1_QUARANTINE.
        """
        key = (tenant_id, sensor_id)
        details = details or {}

        async with self._locks[key]:
            # Idempotency check
            if key in self._containment_store:
                existing = self._containment_store[key]
                if existing.status in (ContainmentStatus.QUARANTINED, ContainmentStatus.REVOKED):
                    logger.info(
                        f"[SensorContainment] Sensor {sensor_id} in tenant {tenant_id} is already "
                        f"in state '{existing.status.value}'. Skipping redundant quarantine."
                    )
                    return existing

            now = get_utc_now_timestamp()

            # 1. Force disconnect active WebSocket sessions scoped by (tenant_id, sensor_id)
            try:
                from backend.websocket.manager import manager as ws_manager
                await ws_manager.force_disconnect_user(
                    user_id=sensor_id,
                    tenant_id=tenant_id,
                    reason=f"Sensor quarantined: {trigger_reason}"
                )
            except Exception as ws_err:
                logger.debug(f"[SensorContainment] WS disconnection note: {ws_err}")

            # 2. Database Update (Fail-Closed: NEVER swallow DB failure)
            repo = self._get_repo()
            update_success = False
            stage1_updates = {
                "status": "quarantined",
                "is_active": False,
                "quarantined_at": now,
                "quarantine_reason": trigger_reason,
                "trust_score": trust_score,
            }
            try:
                if hasattr(repo, "update_sensor_fields"):
                    update_success = await repo.update_sensor_fields(
                        sensor_id=sensor_id,
                        updates=stage1_updates,
                        tenant_id=tenant_id,
                    )
                elif hasattr(repo, "collection") and hasattr(repo.collection, "update_one"):
                    res = await repo.collection.update_one(
                        {"sensor_id": sensor_id, "tenant_id": tenant_id},
                        {"$set": stage1_updates}
                    )
                    update_success = res.modified_count > 0 or getattr(res, "matched_count", 0) > 0
                elif hasattr(repo, "update"):
                    update_success = await repo.update(
                        {"sensor_id": sensor_id, "tenant_id": tenant_id},
                        stage1_updates,
                    )
                else:
                    update_success = True
            except Exception as dbe:
                logger.critical(f"[SensorContainment] FAIL-CLOSED: DB update failed for sensor {sensor_id}: {dbe}")
                raise ContainmentStorageError(f"Database update failed during quarantine of sensor {sensor_id}: {dbe}")

            if not update_success:
                logger.critical(f"[SensorContainment] FAIL-CLOSED: Sensor {sensor_id} not modified in DB.")
                raise ContainmentStorageError(f"Sensor {sensor_id} record not found or could not be updated in DB.")

            # 3. Sealed Audit Append (Fail-Closed: NEVER swallow audit failure)
            try:
                await self._audit.append_entry(
                    action="CONTAINMENT_QUARANTINE_TELEMETRY",
                    resource_type="sensor",
                    resource_id=sensor_id,
                    actor={"component": "AutonomousResponseController", "stage": "STAGE_1"},
                    tenant_id=tenant_id,
                    details={
                        "trust_score": trust_score,
                        "triggered_by": triggered_by,
                        "trigger_reason": trigger_reason,
                        **details,
                    },
                    status="SUCCESS",
                )
            except Exception as ae:
                logger.critical(f"[SensorContainment] FAIL-CLOSED: Audit append failed for Stage 1 on {sensor_id}: {ae}. Enforcing rollback.")
                await self._abort_with_compensated_rollback(
                    repo=repo,
                    sensor_id=sensor_id,
                    tenant_id=tenant_id,
                    stage_label="STAGE_1_AUDIT_COMPENSATION",
                    success_action="CONTAINMENT_QUARANTINE_ROLLED_BACK",
                    failure_action="CONTAINMENT_QUARANTINE_ROLLBACK_FAILED",
                    rollback_updates={"status": "active", "is_active": True},
                    cause_error=ae,
                    raise_error_cls=ContainmentAuditError,
                    failure_label="Audit append failed",
                )

            # 4. Transactional Outbox record when PostgreSQL is active (fail-closed by default)
            import uuid
            transition_id = str(details.get("transition_id") or uuid.uuid4().hex[:16])
            details = {**details, "transition_id": transition_id}
            from backend.database.postgres.connection import PostgresManager
            if PostgresManager.is_connected():
                require_outbox = os.getenv("ARC_REQUIRE_OUTBOX", "true").lower() in ("true", "1", "yes")
                outbox_payload = {
                    "sensor_id": sensor_id,
                    "trust_score": trust_score,
                    "reason": trigger_reason,
                    "transition_id": transition_id,
                }
                for key_name in ("target_ip", "target_mac", "ip", "mac"):
                    if key_name in details:
                        outbox_payload[key_name] = details[key_name]
                try:
                    from backend.database.collections import outbox_repo
                    await outbox_repo._active_pg_delegate().enqueue(
                        tenant_id=tenant_id,
                        aggregate_type="arc_containment",
                        aggregate_id=sensor_id,
                        event_type="STAGE_1_QUARANTINE",
                        payload=outbox_payload,
                        idempotency_key=f"arc:{tenant_id}:{sensor_id}:{transition_id}:stage1",
                    )
                except Exception as ob_err:
                    if require_outbox:
                        await self._abort_with_compensated_rollback(
                            repo=repo,
                            sensor_id=sensor_id,
                            tenant_id=tenant_id,
                            stage_label="STAGE_1_COMPENSATION",
                            success_action="CONTAINMENT_QUARANTINE_ROLLED_BACK",
                            failure_action="CONTAINMENT_QUARANTINE_ROLLBACK_FAILED",
                            rollback_updates={"status": "active", "is_active": True},
                            cause_error=ob_err,
                        )
                    logger.warning(f"[SensorContainment] Non-fatal outbox enqueue note: {ob_err}")

            # 5. Commit into in-memory store
            record = ContainmentRecord(
                tenant_id=tenant_id,
                sensor_id=sensor_id,
                status=ContainmentStatus.QUARANTINED,
                stage=ContainmentStage.STAGE_1_QUARANTINE,
                triggered_by=triggered_by,
                trigger_reason=trigger_reason,
                trust_score=trust_score,
                quarantined_at=now,
                details=details,
            )
            self._containment_store[key] = record

            logger.warning(
                f"[SensorContainment] STAGE 1 COMPLETE: Sensor {sensor_id} successfully quarantined "
                f"(Tenant: {tenant_id}, Trust: {trust_score})."
            )
            return record

    # --------------------------------------------------------------------------
    # Stage 2: Conditional Credential Revocation (Confirmation Gate)
    # --------------------------------------------------------------------------

    async def confirm_and_escalate_revocation(
        self,
        sensor_id: str,
        tenant_id: str,
        confirmation_reason: str = "Trust collapse confirmed upon post-quarantine re-evaluation",
        details: Optional[Dict[str, Any]] = None,
        bypass_trust_recheck: bool = False,
        expected_epoch: Optional[str] = None,
    ) -> ContainmentRecord:
        """
        Executes Stage 2 (Credential Revocation) guarded by an explicit Confirmation Gate:

        Confirmation Conditions:
        1. Sensor must currently be in STAGE_1_QUARANTINE (and match expected_epoch if scheduled).
        2. Fresh trust evaluation must remain below 0.50 (if trust recovered >= 0.50, revocation is aborted).
        3. Database status update to "revoked", is_active=False must match and modify the tenant-scoped record.
        4. Sealed audit record is written (Fail-Closed).
        """
        key = (tenant_id, sensor_id)
        details = details or {}

        async with self._locks[key]:
            if expected_epoch and expected_epoch in self._cancelled_epochs.get(key, set()):
                logger.info(f"[SensorContainment] Scheduled Stage 2 aborted: epoch '{expected_epoch}' invalidated by recovery for {sensor_id}.")
                return ContainmentRecord(
                    tenant_id=tenant_id,
                    sensor_id=sensor_id,
                    status=ContainmentStatus.ACTIVE,
                    stage=ContainmentStage.STAGE_1_QUARANTINE,
                )

            # 1. State check
            current = self._containment_store.get(key)
            if not current and not await self.is_sensor_contained(sensor_id, tenant_id):
                raise ContainmentError(
                    f"Sensor {sensor_id} in tenant {tenant_id} is not currently quarantined. "
                    "Cannot escalate to Stage 2 revocation without Stage 1 quarantine.",
                    status_code=400
                )
            current = self._containment_store.get(key)
            if expected_epoch:
                current_epoch = (current.details or {}).get("transition_id") if (current and isinstance(current.details, dict)) else None
                if not current or current.status != ContainmentStatus.QUARANTINED or current_epoch != expected_epoch:
                    logger.info(
                        f"[SensorContainment] Stale scheduled Stage 2 ignored for {sensor_id} "
                        f"(expected_epoch={expected_epoch}, current_epoch={current_epoch})."
                    )
                    return current or ContainmentRecord(
                        tenant_id=tenant_id,
                        sensor_id=sensor_id,
                        status=ContainmentStatus.ACTIVE,
                        stage=ContainmentStage.STAGE_1_QUARANTINE,
                    )
            if current and current.status == ContainmentStatus.REVOKED:
                logger.info(f"[SensorContainment] Sensor {sensor_id} is already in REVOKED state. Idempotent return.")
                return current

            repo = self._get_repo()

            # Verify persisted DB state hasn't been recovered externally before escalating
            if expected_epoch:
                try:
                    db_check = await repo.list(filter_query={"sensor_id": sensor_id, "tenant_id": tenant_id}, limit=1)
                except Exception as db_err:
                    raise ContainmentStorageError(f"Database state verification failed before Stage 2 for {sensor_id}: {db_err}") from db_err
                if not db_check or (db_check[0].get("is_active", True) and db_check[0].get("status", "active") == "active"):
                    logger.info(f"[SensorContainment] Scheduled Stage 2 aborted: sensor {sensor_id} is active in DB.")
                    self._containment_store.pop(key, None)
                    return ContainmentRecord(
                        tenant_id=tenant_id,
                        sensor_id=sensor_id,
                        status=ContainmentStatus.ACTIVE,
                        stage=ContainmentStage.STAGE_1_QUARANTINE,
                    )

            # 2. Confirmation Gate: Fresh trust evaluation against authoritative store/cache
            if not bypass_trust_recheck:
                ste = self._get_ste()
                current_score = None
                if ste:
                    try:
                        s_docs = await repo.list(filter_query={"sensor_id": sensor_id, "tenant_id": tenant_id}, limit=1)
                    except Exception as err:
                        raise ContainmentStorageError(f"Trust re-evaluation DB check failed for {sensor_id}: {err}") from err
                    cached_obj = getattr(ste, "_trust_cache", {}).get(key)
                    db_raw_state = s_docs[0].get("trust_state") if (s_docs and isinstance(s_docs[0].get("trust_state"), dict)) else None
                    if db_raw_state is not None:
                        db_ver = int(db_raw_state.get("state_version", 0) or 0)
                        cached_ver = int(getattr(cached_obj, "state_version", -1) or 0) if cached_obj is not None else -1
                        if cached_obj is None or db_ver > cached_ver:
                            current_score = float(db_raw_state.get("trust_score", 1.0))
                        else:
                            current_score = cached_obj.trust_score
                    elif cached_obj is not None:
                        current_score = cached_obj.trust_score
                    elif s_docs and "trust_score" in s_docs[0] and s_docs[0]["trust_score"] is not None:
                        current_score = float(s_docs[0]["trust_score"])
                    elif current and current.trust_score is not None:
                        current_score = current.trust_score
                    else:
                        score_obj = await ste.get_or_create_trust_score(sensor_id, tenant_id)
                        current_score = score_obj.trust_score
                elif current and current.trust_score is not None:
                    current_score = current.trust_score

                if current_score is not None and current_score >= 0.50:
                    logger.warning(
                        f"[SensorContainment] Confirmation Gate ABORTED: Sensor {sensor_id} trust score "
                        f"recovered to {current_score:.2f} (>= 0.50). Revocation aborted."
                    )
                    return current or ContainmentRecord(
                        tenant_id=tenant_id,
                        sensor_id=sensor_id,
                        status=ContainmentStatus.QUARANTINED,
                        stage=ContainmentStage.STAGE_1_QUARANTINE,
                        trust_score=current_score,
                    )

            now_stage2 = get_utc_now_timestamp()

            # Ensure any lingering WebSocket session for this tenant/sensor is terminated
            try:
                from backend.websocket.manager import manager as ws_manager
                await ws_manager.force_disconnect_user(
                    user_id=sensor_id,
                    tenant_id=tenant_id,
                    reason=f"Sensor credentials revoked: {confirmation_reason}"
                )
            except Exception as ws_err:
                logger.debug(f"[SensorContainment] WS eviction note: {ws_err}")

            # 3. Database Update for Revocation (Fail-Closed + verified update count)
            stage2_updates = {
                "status": "revoked",
                "is_active": False,
                "revoked_at": now_stage2,
                "revocation_reason": confirmation_reason,
            }
            update_success = False
            try:
                if hasattr(repo, "update_sensor_fields"):
                    update_success = bool(
                        await repo.update_sensor_fields(sensor_id, stage2_updates, tenant_id=tenant_id)
                    )
                elif hasattr(repo, "collection") and hasattr(repo.collection, "update_one"):
                    res = await repo.collection.update_one(
                        {"sensor_id": sensor_id, "tenant_id": tenant_id},
                        {"$set": stage2_updates}
                    )
                    update_success = (
                        getattr(res, "matched_count", 0) > 0
                        or getattr(res, "modified_count", 0) > 0
                    )
                elif hasattr(repo, "update"):
                    update_success = bool(
                        await repo.update(
                            {"sensor_id": sensor_id, "tenant_id": tenant_id},
                            stage2_updates,
                        )
                    )
                else:
                    update_success = False
            except Exception as dbe:
                logger.critical(f"[SensorContainment] FAIL-CLOSED: DB revocation update failed for {sensor_id}: {dbe}")
                raise ContainmentStorageError(f"Database revocation update failed for sensor {sensor_id}: {dbe}")

            if not update_success:
                logger.critical(
                    f"[SensorContainment] FAIL-CLOSED: Stage 2 revocation did not match/update sensor {sensor_id} (tenant={tenant_id}) in DB."
                )
                raise ContainmentStorageError(
                    f"Database revocation update did not match sensor {sensor_id} (tenant={tenant_id})."
                )

            # 4. Sealed Audit Append (Fail-Closed)
            try:
                await self._audit.append_entry(
                    action="CONTAINMENT_REVOKE_CREDENTIALS",
                    resource_type="sensor",
                    resource_id=sensor_id,
                    actor={"component": "AutonomousResponseController", "stage": "STAGE_2"},
                    tenant_id=tenant_id,
                    details={
                        "revoked_at": now_stage2,
                        "confirmation_reason": confirmation_reason,
                        **details,
                    },
                    status="SUCCESS",
                )
            except Exception as ae:
                logger.critical(f"[SensorContainment] FAIL-CLOSED: Audit append failed for Stage 2 on {sensor_id}: {ae}. Enforcing rollback.")
                await self._abort_with_compensated_rollback(
                    repo=repo,
                    sensor_id=sensor_id,
                    tenant_id=tenant_id,
                    stage_label="STAGE_2_AUDIT_COMPENSATION",
                    success_action="CONTAINMENT_REVOKE_ROLLED_BACK",
                    failure_action="CONTAINMENT_REVOKE_ROLLBACK_FAILED",
                    rollback_updates={
                        "status": "quarantined",
                        "is_active": False,
                        "revoked_at": None,
                        "revocation_reason": None,
                    },
                    cause_error=ae,
                    raise_error_cls=ContainmentAuditError,
                    failure_label="Audit append failed",
                )

            # 5. Transactional Outbox record when PostgreSQL is active (fail-closed by default)
            import uuid
            prior_details = current.details if (current and isinstance(current.details, dict)) else {}
            transition_id = str(details.get("transition_id") or prior_details.get("transition_id") or uuid.uuid4().hex[:16])
            details = {**details, "transition_id": transition_id}
            from backend.database.postgres.connection import PostgresManager
            if PostgresManager.is_connected():
                require_outbox = os.getenv("ARC_REQUIRE_OUTBOX", "true").lower() in ("true", "1", "yes")
                outbox_payload = {
                    "sensor_id": sensor_id,
                    "confirmation_reason": confirmation_reason,
                    "transition_id": transition_id,
                }
                for key_name in ("target_ip", "target_mac", "ip", "mac"):
                    if key_name in details:
                        outbox_payload[key_name] = details[key_name]
                try:
                    from backend.database.collections import outbox_repo
                    await outbox_repo._active_pg_delegate().enqueue(
                        tenant_id=tenant_id,
                        aggregate_type="arc_containment",
                        aggregate_id=sensor_id,
                        event_type="STAGE_2_REVOKE",
                        payload=outbox_payload,
                        idempotency_key=f"arc:{tenant_id}:{sensor_id}:{transition_id}:stage2",
                    )
                except Exception as ob_err:
                    if require_outbox:
                        await self._abort_with_compensated_rollback(
                            repo=repo,
                            sensor_id=sensor_id,
                            tenant_id=tenant_id,
                            stage_label="STAGE_2_COMPENSATION",
                            success_action="CONTAINMENT_REVOKE_ROLLED_BACK",
                            failure_action="CONTAINMENT_REVOKE_ROLLBACK_FAILED",
                            rollback_updates={
                                "status": "quarantined",
                                "is_active": False,
                                "revoked_at": None,
                                "revocation_reason": None,
                            },
                            cause_error=ob_err,
                        )
                    logger.warning(f"[SensorContainment] Non-fatal outbox enqueue note: {ob_err}")

            # 6. Transition in-memory record to REVOKED
            record = current or ContainmentRecord(
                tenant_id=tenant_id,
                sensor_id=sensor_id,
                status=ContainmentStatus.QUARANTINED,
                stage=ContainmentStage.STAGE_1_QUARANTINE,
            )
            record.status = ContainmentStatus.REVOKED
            record.stage = ContainmentStage.STAGE_2_REVOKE
            record.revoked_at = now_stage2
            self._containment_store[key] = record

            logger.critical(
                f"[SensorContainment] STAGE 2 COMPLETE: Sensor {sensor_id} credentials revoked "
                f"(Tenant: {tenant_id})."
            )
            return record

    # --------------------------------------------------------------------------
    # Staged Autonomous Containment Pipeline (Option B: Delayed Stage 2)
    # --------------------------------------------------------------------------

    @staticmethod
    def get_observation_period_seconds(override: Optional[float] = None) -> float:
        raw = override if override is not None else float(os.getenv("ARC_STAGE2_OBSERVATION_SECONDS", "30.0"))
        return max(0.01, float(raw))

    def cancel_scheduled_revocation(self, sensor_id: str, tenant_id: str) -> bool:
        """Cancels any pending delayed Stage 2 escalation and invalidates its epoch."""
        key = (tenant_id, sensor_id)
        rec = self._containment_store.get(key)
        if rec and isinstance(rec.details, dict) and rec.details.get("transition_id"):
            self._cancelled_epochs[key].add(str(rec.details["transition_id"]))
        entry = self._pending_stage2_tasks.pop(key, None)
        if entry:
            epoch_id, task = entry
            self._cancelled_epochs[key].add(epoch_id)
            if not task.done():
                task.cancel()
            return True
        return False

    def cancel_all_scheduled_revocations(self) -> None:
        for key in list(self._pending_stage2_tasks.keys()):
            epoch_id, task = self._pending_stage2_tasks.pop(key)
            self._cancelled_epochs[key].add(epoch_id)
            if not task.done():
                task.cancel()

    def schedule_delayed_revocation(
        self,
        *,
        sensor_id: str,
        tenant_id: str,
        epoch_id: str,
        confirmation_reason: str,
        details: Optional[Dict[str, Any]] = None,
        observation_period_seconds: Optional[float] = None,
        on_stage2_escalated: Optional[Any] = None,
    ) -> bool:
        """
        Schedules a single deduplicated delayed Stage 2 evaluation task for (tenant_id, sensor_id).
        Returns True if a new task was scheduled, or False if one is already pending.
        """
        key = (tenant_id, sensor_id)
        existing = self._pending_stage2_tasks.get(key)
        if existing and not existing[1].done():
            return False

        delay = self.get_observation_period_seconds(observation_period_seconds)

        async def _delayed_eval():
            try:
                await asyncio.sleep(delay)
                rec = await self.confirm_and_escalate_revocation(
                    sensor_id=sensor_id,
                    tenant_id=tenant_id,
                    confirmation_reason=confirmation_reason,
                    details=details,
                    bypass_trust_recheck=False,
                    expected_epoch=epoch_id,
                )
                if rec.status == ContainmentStatus.REVOKED and on_stage2_escalated is not None:
                    res = on_stage2_escalated(rec)
                    if asyncio.iscoroutine(res):
                        await res
            except asyncio.CancelledError:
                logger.debug(f"[SensorContainment] Delayed Stage 2 task cancelled for {sensor_id} (tenant={tenant_id}).")
            except Exception as err:
                logger.error(f"[SensorContainment] Delayed Stage 2 confirmation error for {sensor_id}: {err}")
            finally:
                cur = self._pending_stage2_tasks.get(key)
                if cur and cur[0] == epoch_id:
                    self._pending_stage2_tasks.pop(key, None)

        task = asyncio.create_task(_delayed_eval())
        self._pending_stage2_tasks[key] = (epoch_id, task)
        return True

    async def execute_staged_containment(
        self,
        sensor_id: str,
        tenant_id: str,
        trust_score: Optional[float] = None,
        triggered_by: str = "STE_TRUST_COLLAPSE",
        trigger_reason: str = "Trust score collapsed below 0.50",
        details: Optional[Dict[str, Any]] = None,
        observation_period_seconds: Optional[float] = None,
        on_stage2_escalated: Optional[Any] = None,
    ) -> ContainmentRecord:
        """
        Executes Staged Containment (Option B):
        1. Immediately executes Stage 1 ONLY (Quarantine Telemetry & Evict Active Sessions).
        2. Schedules a single deduplicated delayed Stage 2 confirmation evaluation after the
           configured observation window using a fresh trust assessment.
        """
        record = await self.quarantine_sensor(
            sensor_id=sensor_id,
            tenant_id=tenant_id,
            trust_score=trust_score,
            triggered_by=triggered_by,
            trigger_reason=trigger_reason,
            details=details,
        )

        if record.status == ContainmentStatus.QUARANTINED:
            epoch_id = str((record.details or {}).get("transition_id") or record.record_id)
            if (tenant_id, sensor_id) not in self._cancelled_epochs or epoch_id not in self._cancelled_epochs[(tenant_id, sensor_id)]:
                self.schedule_delayed_revocation(
                    sensor_id=sensor_id,
                    tenant_id=tenant_id,
                    epoch_id=epoch_id,
                    confirmation_reason=f"Confirmation gate passed after observation: {trigger_reason}",
                    details=record.details,
                    observation_period_seconds=observation_period_seconds,
                    on_stage2_escalated=on_stage2_escalated,
                )

        return record

    def clear_containment_cache(self, sensor_id: str, tenant_id: str) -> None:
        """Removes sensor from local containment cache upon verified recovery and invalidates scheduled Stage 2."""
        self.cancel_scheduled_revocation(sensor_id, tenant_id)
        key = (tenant_id, sensor_id)
        if key in self._containment_store:
            del self._containment_store[key]
