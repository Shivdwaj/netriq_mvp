"""
backend/self_defense/validation_runner.py

Continuous Adversarial Validation Engine for NetrIQ (Phase 2.3).
Safely simulates multi-stage attack behaviors through NetrIQ's detection,
cross-sensor correlation, risk-based adaptive containment, and post-containment
outcome verification layers using isolated RFC 5737 test targets and NoOp
sandbox adapters so production infrastructure is never altered.
"""

import asyncio
import os
import time
import uuid
from typing import Any, Dict, List, Optional

from backend.ai.contracts import Action, PredictionResult, RiskCategory
from backend.database.collections import settings_repo
from backend.pipeline.schemas import NormalizedSecurityEvent, get_utc_iso_now
from backend.response.firewall import NoOpFirewallAdapter
from backend.response.quarantine import QuarantineService
from backend.response.response_engine import ResponseEngine
from backend.self_defense.audit_ledger import audit_ledger
from backend.self_defense.outcome_verifier import ContainmentOutcomeVerifier
from backend.self_defense.response_policies import (
    AdaptivePosture,
    AssetCriticality,
    ResponsePolicyEngine,
)
from backend.utils.logger import get_logger

logger = get_logger(__name__)

VALIDATION_TARGET_WORKSTATION = "198.51.100.250"  # RFC 5737 TEST-NET-2
VALIDATION_TARGET_CROWN_JEWEL = "198.51.100.251"
VALIDATION_ASSET_DST = "198.51.100.10"


class AdversarialValidationRunner:
    """
    Executes continuous, non-destructive adversary validation checks across NetrIQ's
    correlation, adaptive response, and post-containment verification pipeline.
    """

    def __init__(self) -> None:
        self._task: Optional[asyncio.Task] = None
        self._running: bool = False
        self._interval_seconds: float = max(
            30.0, float(os.getenv("NETRIQ_BAS_INTERVAL_SECONDS", "3600"))
        )

    def start_background(self, tenant_id: str = "default") -> None:
        """Starts the periodic continuous adversarial validation background loop."""
        if self._task is not None and not self._task.done():
            return
        self._running = True
        self._task = asyncio.create_task(self._run_loop(tenant_id=tenant_id))
        logger.info(
            f"[ValidationRunner] Scheduled Continuous Adversarial Validation started "
            f"(interval={self._interval_seconds}s)."
        )

    async def stop_async(self) -> None:
        """Stops the periodic continuous adversarial validation background loop cleanly."""
        self._running = False
        if self._task is not None and not self._task.done():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        self._task = None

    async def _run_loop(self, tenant_id: str = "default") -> None:
        initial_delay = max(1.0, float(os.getenv("NETRIQ_BAS_INITIAL_DELAY_SECONDS", "30")))
        try:
            await asyncio.sleep(initial_delay)
            while self._running:
                try:
                    await self.run_validation_suite(
                        tenant_id=tenant_id,
                        triggered_by="scheduler:continuous_bas",
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as loop_err:
                    logger.warning(f"[ValidationRunner] Scheduled probe error: {loop_err}")
                await asyncio.sleep(self._interval_seconds)
        except asyncio.CancelledError:
            return

    @staticmethod
    def _latest_setting_key(tenant_id: str) -> str:
        return f"validation_run:{str(tenant_id or 'default').strip()}:latest"

    async def get_latest_report(self, tenant_id: str) -> Optional[Dict[str, Any]]:
        key = self._latest_setting_key(tenant_id)
        rows = await settings_repo.list({"key": key}, limit=1)
        if not rows:
            return None
        val = rows[0].get("value")
        return dict(val) if isinstance(val, dict) else None

    async def run_validation_suite(
        self,
        tenant_id: str = "default",
        triggered_by: str = "admin",
        sla_threshold_ms: float = 5000.0,
    ) -> Dict[str, Any]:
        run_id = uuid.uuid4().hex[:12]
        started_at = time.time()
        clean_tenant = str(tenant_id or "default").strip() or "default"
        isolated_tenant = f"__bas_val__{clean_tenant}__{run_id}"
        checks: List[Dict[str, Any]] = []

        try:
            # 1. Cross-Sensor Attack Correlation Probe (Identity/UEBA + Network Lateral Probe)
            checks.append(await self._probe_cross_sensor_correlation(isolated_tenant, run_id))

            # 2. Risk-Based Adaptive Containment Policy Probe (Workstation vs Crown Jewel)
            checks.append(await self._probe_adaptive_containment(isolated_tenant))

            # 3. Sandboxed Response Execution Probe (Isolated NoOp Firewall / SDN)
            checks.append(await self._probe_sandboxed_response(isolated_tenant))

            # 4. Post-Containment Outcome Verification Probe
            checks.append(await self._probe_outcome_verification(isolated_tenant))
        finally:
            await self._cleanup_isolated_tenant_artifacts(isolated_tenant)

        total_latency_ms = round((time.time() - started_at) * 1000.0, 2)
        passed_count = sum(1 for c in checks if c.get("passed"))
        all_passed = passed_count == len(checks) and total_latency_ms <= sla_threshold_ms

        scorecard: Dict[str, Any] = {
            "run_id": run_id,
            "tenant_id": clean_tenant,
            "triggered_by": triggered_by,
            "executed_at": get_utc_iso_now(),
            "overall_status": "PASS" if all_passed else "FAIL",
            "passed_checks": passed_count,
            "total_checks": len(checks),
            "total_latency_ms": total_latency_ms,
            "sla_threshold_ms": sla_threshold_ms,
            "sla_met": total_latency_ms <= sla_threshold_ms,
            "sandbox_isolated": True,
            "checks": checks,
        }

        key = self._latest_setting_key(clean_tenant)
        existing = await settings_repo.list({"key": key}, limit=1)
        if existing:
            doc_id = str(existing[0].get("id") or existing[0].get("_id") or key)
            await settings_repo.update(doc_id, {"value": scorecard, "updated_at": time.time()})
        else:
            await settings_repo.create({"key": key, "value": scorecard, "updated_at": time.time()})

        try:
            await audit_ledger.append_entry(
                action="ADVERSARIAL_VALIDATION_EXECUTED",
                resource_type="validation",
                resource_id=run_id,
                tenant_id=clean_tenant,
                details={
                    "overall_status": scorecard["overall_status"],
                    "passed_checks": passed_count,
                    "total_checks": len(checks),
                    "total_latency_ms": total_latency_ms,
                    "triggered_by": triggered_by,
                },
                status="SUCCESS" if all_passed else "WARNING",
            )
        except Exception as ae:
            logger.warning(f"[ValidationRunner] Audit append note: {ae}")

        return scorecard

    async def _probe_cross_sensor_correlation(self, isolated_tenant: str, run_id: str) -> Dict[str, Any]:
        t0 = time.time()
        try:
            from backend.services.correlation_service import CorrelationEngine

            val_engine = CorrelationEngine()
            identity_ev = NormalizedSecurityEvent(
                event_id=f"val-id-{run_id}",
                tenant_id=isolated_tenant,
                sensor_id="external:entra_id",
                source_ip=VALIDATION_TARGET_WORKSTATION,
                destination_ip=VALIDATION_ASSET_DST,
                event_type="user_authentication",
                detection_source="entra_id",
                severity="HIGH",
                evidence={
                    "external_alert": True,
                    "vendor": "Microsoft Entra ID",
                    "title": "Impossible Travel BAS Probe",
                    "mitre": "T1078 Valid Accounts",
                },
            )
            lateral_ev = NormalizedSecurityEvent(
                event_id=f"val-lat-{run_id}",
                tenant_id=isolated_tenant,
                sensor_id="sensor-suricata-val",
                source_ip=VALIDATION_TARGET_WORKSTATION,
                destination_ip=VALIDATION_ASSET_DST,
                source_port=51234,
                destination_port=445,
                protocol="TCP",
                event_type="connection",
                detection_source="suricata",
                severity="CRITICAL",
                evidence={
                    "signature": "BAS Lateral SMB Probe",
                    "validation_probe": True,
                },
            )

            await val_engine.process_event(identity_ev)
            await val_engine.process_event(lateral_ev)

            tracker = await val_engine._get_tracker(VALIDATION_TARGET_WORKSTATION, isolated_tenant)
            unique_sources = sorted({str(ev.get("source")) for ev in tracker.events if ev.get("source")})
            stages = sorted({str(ev.get("stage")) for ev in tracker.events if ev.get("stage")})
            confirmed = len(unique_sources) >= 2 and "identity_anomaly" in stages
            latency_ms = round((time.time() - t0) * 1000.0, 2)
            return {
                "name": "cross_sensor_correlation",
                "passed": confirmed,
                "latency_ms": latency_ms,
                "details": {
                    "sources_correlated": unique_sources,
                    "stages_detected": stages,
                    "cross_sensor_confirmed": confirmed,
                },
            }
        except Exception as e:
            return {
                "name": "cross_sensor_correlation",
                "passed": False,
                "latency_ms": round((time.time() - t0) * 1000.0, 2),
                "error": str(e),
            }

    async def _probe_adaptive_containment(self, isolated_tenant: str) -> Dict[str, Any]:
        t0 = time.time()
        try:
            ws_decision = ResponsePolicyEngine.select_adaptive_action(
                target_ip=VALIDATION_TARGET_WORKSTATION,
                criticality=AssetCriticality.WORKSTATION,
                severity="CRITICAL",
                confidence=96.0,
                requested_action="quarantine",
            )
            cj_decision = ResponsePolicyEngine.select_adaptive_action(
                target_ip=VALIDATION_TARGET_CROWN_JEWEL,
                criticality=AssetCriticality.CROWN_JEWEL,
                severity="CRITICAL",
                confidence=96.0,
                requested_action="quarantine",
            )
            srv_decision = ResponsePolicyEngine.select_adaptive_action(
                target_ip="198.51.100.252",
                criticality=AssetCriticality.SERVER,
                severity="HIGH",
                confidence=86.0,
                requested_action="quarantine",
            )

            passed = (
                ws_decision.recommended_posture == AdaptivePosture.ISOLATE
                and ws_decision.enforce_automatically is True
                and cj_decision.recommended_posture == AdaptivePosture.REQUIRE_DUAL_APPROVAL
                and cj_decision.enforce_automatically is False
                and cj_decision.requires_approval is True
                and srv_decision.recommended_posture == AdaptivePosture.BLOCK_IP
            )
            return {
                "name": "risk_based_adaptive_containment",
                "passed": passed,
                "latency_ms": round((time.time() - t0) * 1000.0, 2),
                "details": {
                    "workstation_posture": ws_decision.recommended_posture.value,
                    "server_posture": srv_decision.recommended_posture.value,
                    "crown_jewel_posture": cj_decision.recommended_posture.value,
                    "crown_jewel_auto_enforced": cj_decision.enforce_automatically,
                },
            }
        except Exception as e:
            return {
                "name": "risk_based_adaptive_containment",
                "passed": False,
                "latency_ms": round((time.time() - t0) * 1000.0, 2),
                "error": str(e),
            }

    async def _probe_sandboxed_response(self, isolated_tenant: str) -> Dict[str, Any]:
        t0 = time.time()
        engine = ResponseEngine()
        # Explicitly override adapters to isolated NoOp sandboxes so production FW/SDN is never touched
        engine.firewall = NoOpFirewallAdapter()
        engine.quarantine = QuarantineService()
        quarantine_calls = 0

        async def _sandbox_quarantine(*args, **kwargs):
            nonlocal quarantine_calls
            quarantine_calls += 1
            return True

        engine.quarantine.quarantine_device = _sandbox_quarantine  # type: ignore[method-assign]
        try:
            pred = PredictionResult(
                verdict=True,
                confidence=96.0,
                model_used="BASValidationProbe",
                risk_category=RiskCategory.CRITICAL,
                latency_ms=1.0,
            )

            # Crown jewel must NEVER be blocked or isolated automatically
            ok_cj = await engine.handle_verdict(
                prediction=pred,
                action=Action.QUARANTINE,
                context={
                    "src_ip": VALIDATION_TARGET_CROWN_JEWEL,
                    "src_mac": "02:00:00:00:00:99",
                    "tenant_id": isolated_tenant,
                    "asset_criticality": "crown_jewel",
                },
            )
            passed = bool(ok_cj) and quarantine_calls == 0
            return {
                "name": "sandboxed_response_guard",
                "passed": passed,
                "latency_ms": round((time.time() - t0) * 1000.0, 2),
                "details": {
                    "adapter_mode": "noop_sandbox",
                    "crown_jewel_handled_safely": bool(ok_cj),
                    "destructive_calls_blocked": quarantine_calls == 0,
                },
            }
        except Exception as e:
            return {
                "name": "sandboxed_response_guard",
                "passed": False,
                "latency_ms": round((time.time() - t0) * 1000.0, 2),
                "error": str(e),
            }
        finally:
            await engine.close()

    async def _probe_outcome_verification(self, isolated_tenant: str) -> Dict[str, Any]:
        t0 = time.time()
        try:
            verifier = ContainmentOutcomeVerifier()
            res = await verifier.verify_outcome(
                tenant_id=isolated_tenant,
                source_action="BLOCK_IP",
                enforced_at=time.time() - 5.0,
                target_ip=VALIDATION_TARGET_WORKSTATION,
                escalate_on_failure=False,
                attempt=1,
            )
            passed = bool(
                res.get("verified_stopped") is True
                and str(res.get("outcome") or "").upper() == "VERIFIED_STOPPED"
            )
            return {
                "name": "post_containment_outcome_verifier",
                "passed": passed,
                "latency_ms": round((time.time() - t0) * 1000.0, 2),
                "details": {
                    "outcome": res.get("outcome"),
                    "verified_stopped": res.get("verified_stopped"),
                },
            }
        except Exception as e:
            return {
                "name": "post_containment_outcome_verifier",
                "passed": False,
                "latency_ms": round((time.time() - t0) * 1000.0, 2),
                "error": str(e),
            }

    @staticmethod
    async def _cleanup_isolated_tenant_artifacts(isolated_tenant: str) -> None:
        """Removes synthetic validation records across operational & analytics stores so BAS runs never pollute SOC queues."""
        try:
            from backend.database.collections import (
                events_repo,
                incident_events_repo,
                incidents_repo,
                responses_repo,
                threats_repo,
            )

            for repo in (incidents_repo, incident_events_repo, responses_repo, events_repo, threats_repo):
                if hasattr(repo, "clear_by_tenant"):
                    try:
                        await repo.clear_by_tenant(isolated_tenant)
                    except Exception:
                        pass
        except Exception as ce:
            logger.debug(f"[ValidationRunner] Repository cleanup note for {isolated_tenant}: {ce}")

        try:
            from backend.database.postgres.connection import PostgresManager

            if not PostgresManager.is_connected():
                return
            from sqlalchemy import delete
            from backend.database.postgres.models import (
                IdempotencyRecordModel,
                IncidentEventModel,
                IncidentModel,
                ResponseRecordModel,
            )

            async with PostgresManager.session() as sess:
                # Never delete AuditLogModel rows so the monotonic cryptographic hash chain stays intact.
                for model_cls in (
                    IncidentEventModel,
                    IncidentModel,
                    IdempotencyRecordModel,
                    ResponseRecordModel,
                ):
                    if hasattr(model_cls, "tenant_id"):
                        await sess.execute(delete(model_cls).where(model_cls.tenant_id == isolated_tenant))
                await sess.commit()
        except Exception as ce:
            logger.debug(f"[ValidationRunner] Cleanup note for {isolated_tenant}: {ce}")


adversarial_validation_runner = AdversarialValidationRunner()
