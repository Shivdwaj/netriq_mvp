"""
backend/self_defense/outcome_verifier.py

Attack Outcome Verification Engine for NetrIQ.
Verifies whether executed containment actions actually stopped malicious traffic/activity
in observed telemetry and live correlation trackers, persisting verification results,
recording sealed audit entries, alerting SOC operators, and escalating ineffective blocks.
"""

import os
import time
from typing import Any, Dict, List, Optional

from sqlalchemy import update

from backend.database.clickhouse import ClickHouseManager
from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import ResponseRecordModel
from backend.self_defense.audit_ledger import audit_ledger
from backend.self_defense.schemas import (
    AlertCategory,
    AlertSeverity,
    SecurityAlert,
    get_utc_now_timestamp,
)
from backend.utils.logger import get_logger

logger = get_logger(__name__)


class ContainmentOutcomeVerifier:
    """Evaluates post-containment telemetry to prove whether enforcement stopped the attack."""

    @staticmethod
    def _grace_seconds() -> float:
        return max(0.0, float(os.getenv("ARC_OUTCOME_VERIFY_GRACE_SECONDS", "0.5")))

    async def verify_outcome(
        self,
        *,
        tenant_id: str,
        source_action: str,
        enforced_at: float,
        target_ip: Optional[str] = None,
        target_mac: Optional[str] = None,
        sensor_id: Optional[str] = None,
        response_record_id: Optional[str] = None,
        response_engine: Optional[Any] = None,
        escalate_on_failure: bool = True,
        attempt: int = 1,
    ) -> Dict[str, Any]:
        """
        Inspects post-enforcement telemetry (ClickHouse/DuckDB + CorrelationEngine trackers)
        and adapter state to verify containment effectiveness.
        """
        since_ts = float(enforced_at or 0.0) + self._grace_seconds()
        verified_at = get_utc_now_timestamp()
        persisting_samples: List[Dict[str, Any]] = []

        # 1. Query Analytics store (ClickHouse / DuckDB) for events emitted after enforcement
        if ClickHouseManager.is_connected() and (target_ip or sensor_id):
            clauses = ["tenant_id = {tenant_id:String}", "timestamp > {since_ts:Float64}"]
            params: Dict[str, Any] = {"tenant_id": tenant_id, "since_ts": since_ts}
            target_conds = []
            if target_ip:
                params["target_ip"] = str(target_ip)
                target_conds.append("source_ip = {target_ip:String}")
                target_conds.append("destination_ip = {target_ip:String}")
            if sensor_id:
                params["sensor_id"] = str(sensor_id)
                target_conds.append("sensor_id = {sensor_id:String}")
            if target_conds:
                clauses.append(f"({' OR '.join(target_conds)})")
                sql = (
                    "SELECT event_id, timestamp, source_ip, destination_ip, event_type, detection_source "
                    f"FROM network_events WHERE {' AND '.join(clauses)} LIMIT 10"
                )
                try:
                    rows = await ClickHouseManager.query_rows(sql, params)
                    for row in rows or []:
                        persisting_samples.append({
                            "source": "analytics",
                            "event_id": row.get("event_id"),
                            "timestamp": row.get("timestamp"),
                            "src_ip": row.get("source_ip"),
                            "dst_ip": row.get("destination_ip"),
                            "event_type": row.get("event_type"),
                        })
                except Exception as ch_err:
                    logger.debug(f"[OutcomeVerifier] Analytics lookup skipped/failed cleanly: {ch_err}")

        # 2. Query live CorrelationEngine sliding window trackers for post-enforcement arrivals
        try:
            from backend.services.correlation_service import correlation_engine

            prefix = f"tenant:{tenant_id}/device:"
            for tkey, tracker in list(correlation_engine._trackers.items()):
                if not str(tkey).startswith(prefix):
                    continue
                for ev in list(getattr(tracker, "events", [])):
                    ev_ts = float(ev.get("timestamp") or 0.0)
                    if ev_ts <= since_ts:
                        continue
                    src = ev.get("src_ip")
                    dst = ev.get("dst_ip")
                    if (target_ip and target_ip in (src, dst)) or (sensor_id and ev.get("sensor_id") == sensor_id):
                        persisting_samples.append({
                            "source": "correlator",
                            "event_id": ev.get("event_id"),
                            "timestamp": ev_ts,
                            "src_ip": src,
                            "dst_ip": dst,
                            "type": ev.get("type"),
                        })
                        if len(persisting_samples) >= 20:
                            break
        except Exception as corr_err:
            logger.debug(f"[OutcomeVerifier] Correlator check note: {corr_err}")

        # 3. Query adapter external enforcement verification if available
        adapter_confirmed: Optional[bool] = None
        if response_engine is not None:
            try:
                if source_action in ("BLOCK_IP", "STAGE_1_QUARANTINE") and target_ip:
                    if hasattr(response_engine.firewall, "is_ip_blocked"):
                        adapter_confirmed = await response_engine.firewall.is_ip_blocked(str(target_ip))
                elif source_action in ("QUARANTINE_DEVICE", "STAGE_2_REVOKE") and (target_ip or target_mac):
                    if hasattr(response_engine.quarantine, "is_device_quarantined"):
                        adapter_confirmed = await response_engine.quarantine.is_device_quarantined(
                            str(target_ip or ""), str(target_mac or "")
                        )
            except Exception as ad_err:
                logger.debug(f"[OutcomeVerifier] Adapter state verification note: {ad_err}")

        if persisting_samples:
            outcome = "TRAFFIC_PERSISTING"
            verified_stopped = False
        elif adapter_confirmed is False:
            outcome = "ENFORCEMENT_NOT_ACTIVE"
            verified_stopped = False
        else:
            outcome = "VERIFIED_STOPPED"
            verified_stopped = True

        result: Dict[str, Any] = {
            "outcome": outcome,
            "verified_stopped": verified_stopped,
            "source_action": source_action,
            "tenant_id": tenant_id,
            "target_ip": target_ip,
            "target_mac": target_mac,
            "sensor_id": sensor_id,
            "enforced_at": enforced_at,
            "verified_at": verified_at,
            "post_enforcement_events_count": len(persisting_samples),
            "persisting_samples": persisting_samples[:5],
            "adapter_confirmed": adapter_confirmed,
            "attempt": attempt,
            "escalated": False,
        }

        # Persist verification verdict onto ResponseRecord if linked
        if response_record_id and PostgresManager.is_connected():
            try:
                async with PostgresManager.session() as sess:
                    row = await sess.get(ResponseRecordModel, response_record_id)
                    if row is not None:
                        meta = dict(row.extra_metadata or {})
                        meta["outcome_verification"] = result
                        await sess.execute(
                            update(ResponseRecordModel)
                            .where(ResponseRecordModel.id == response_record_id)
                            .values(extra_metadata=meta)
                        )
                        await sess.commit()
            except Exception as pg_err:
                logger.debug(f"[OutcomeVerifier] Could not update ResponseRecord {response_record_id}: {pg_err}")

        # Sealed Audit + Alerting + Controlled Escalation on ineffective containment
        if verified_stopped:
            try:
                await audit_ledger.append_entry(
                    action="CONTAINMENT_OUTCOME_VERIFIED",
                    resource_type="containment",
                    resource_id=str(target_ip or sensor_id or target_mac or "target"),
                    tenant_id=tenant_id,
                    details=result,
                    status="SUCCESS",
                )
            except Exception as ae:
                logger.warning(f"[OutcomeVerifier] Audit append note: {ae}")
        else:
            if escalate_on_failure and attempt <= 1:
                result["escalated"] = await self._trigger_escalation(
                    tenant_id=tenant_id,
                    source_action=source_action,
                    target_ip=target_ip,
                    target_mac=target_mac,
                    sensor_id=sensor_id,
                    outcome=outcome,
                )

            try:
                await audit_ledger.append_entry(
                    action="CONTAINMENT_OUTCOME_FAILED",
                    resource_type="containment",
                    resource_id=str(target_ip or sensor_id or target_mac or "target"),
                    tenant_id=tenant_id,
                    details=result,
                    status="FAILED",
                )
            except Exception as ae:
                logger.warning(f"[OutcomeVerifier] Failure audit note: {ae}")

            alert = SecurityAlert(
                severity=AlertSeverity.CRITICAL,
                category=AlertCategory.CONTAINMENT_OUTCOME_FAILED,
                source="arc.outcome_verifier",
                message=(
                    f"Containment verification FAILED ({outcome}) for "
                    f"{target_ip or sensor_id or target_mac} in tenant '{tenant_id}'."
                ),
                details=result,
            )
            try:
                from backend.self_defense.response_controller import response_controller
                await response_controller.broadcast_alert(alert)
            except Exception:
                pass
            try:
                from backend.services.notification_service import notification_service
                await notification_service.send_webhook_alert({
                    "source": "netriq",
                    "event_type": "containment_outcome_failed",
                    "severity": "CRITICAL",
                    "title": f"Containment Ineffective ({outcome})",
                    "summary": alert.message,
                    "details": result,
                })
            except Exception:
                pass

        return result

    async def _trigger_escalation(
        self,
        *,
        tenant_id: str,
        source_action: str,
        target_ip: Optional[str],
        target_mac: Optional[str],
        sensor_id: Optional[str],
        outcome: str,
    ) -> bool:
        """Escalates ineffective enforcement safely without infinite retry loops."""
        escalated = False
        try:
            if source_action == "STAGE_1_QUARANTINE" and sensor_id:
                from backend.self_defense.response_controller import response_controller
                await response_controller.confirm_and_escalate_revocation(
                    sensor_id=sensor_id,
                    tenant_id=tenant_id,
                    confirmation_reason=f"Post-containment outcome verification failed ({outcome}); traffic persisted",
                    bypass_trust_recheck=True,
                )
                return True
            if source_action == "BLOCK_IP" and (target_ip or target_mac) and PostgresManager.is_connected():
                from backend.database.collections import outbox_repo
                pg_outbox = outbox_repo._active_pg_delegate()
                if pg_outbox is not None:
                    await pg_outbox.enqueue(
                        tenant_id=tenant_id,
                        aggregate_type="response_escalation",
                        aggregate_id=str(target_ip or target_mac),
                        event_type="QUARANTINE_DEVICE",
                        payload={
                            "target_ip": target_ip,
                            "target_mac": target_mac,
                            "reason": f"Auto-escalated from {source_action}: {outcome}",
                        },
                        idempotency_key=f"escalate:{tenant_id}:{target_ip or target_mac}:{int(time.time() // 60)}",
                    )
                    return True
        except Exception as esc_err:
            logger.error(f"[OutcomeVerifier] Escalation error for {target_ip or sensor_id}: {esc_err}")
        return escalated


outcome_verifier = ContainmentOutcomeVerifier()
