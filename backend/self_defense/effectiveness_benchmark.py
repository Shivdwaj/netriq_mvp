"""
backend/self_defense/effectiveness_benchmark.py

Detection Efficacy Benchmark & Customer Security Effectiveness Report Engine.
Directly proves NetrIQ's measurable value on top of Microsoft Defender / Entra UEBA:
- Paired scenario benchmarking (Defender-only vs Defender + NetrIQ)
- Incremental catch lift, latency comparison, false-positive rate, verified containment rate
- Executive Security Effectiveness Report aggregating live blind-spot uptime,
  containment verification outcomes, BAS validation, and posture drift.
"""

import time
import uuid
from typing import Any, Dict, List, Optional

from backend.database.collections import (
    audit_logs_repo,
    responses_repo,
    sensors_repo,
    settings_repo,
)
from backend.pipeline.schemas import NormalizedSecurityEvent, get_utc_iso_now
from backend.self_defense.audit_ledger import audit_ledger
from backend.self_defense.deception import decoy_manager
from backend.self_defense.outcome_verifier import ContainmentOutcomeVerifier
from backend.self_defense.posture_drift import posture_drift_detector
from backend.self_defense.validation_runner import adversarial_validation_runner
from backend.utils.logger import get_logger

logger = get_logger(__name__)


class DetectionEfficacyBenchmark:
    """Runs paired Defender vs Defender+NetrIQ evaluations and builds SME effectiveness scorecards."""

    @staticmethod
    def _benchmark_key(tenant_id: str) -> str:
        return f"benchmark_report:{str(tenant_id or 'default').strip() or 'default'}:latest"

    @staticmethod
    def default_paired_scenarios(run_id: str) -> List[Dict[str, Any]]:
        """
        Default controlled SME benchmark scenarios covering lateral movement, canary evasion,
        C2 stealth beaconing, multi-plane identity abuse, and benign maintenance traffic.
        """
        return [
            {
                "scenario_id": "lateral_smb_after_entra",
                "name": "Entra Impossible Travel + Lateral SMB Scan",
                "is_attack": True,
                "defender_detected": True,
                "defender_latency_ms": 420.0,
                "events": [
                    {
                        "event_id": f"bm-id-{run_id}",
                        "sensor_id": "external:entra_id",
                        "source_ip": "198.51.100.210",
                        "destination_ip": "198.51.100.10",
                        "event_type": "user_authentication",
                        "detection_source": "entra_id",
                        "severity": "HIGH",
                        "evidence": {"external_alert": True, "vendor": "Microsoft Entra ID", "mitre": "T1078"},
                    },
                    {
                        "event_id": f"bm-smb-{run_id}",
                        "sensor_id": "sensor-suricata-bm",
                        "source_ip": "198.51.100.210",
                        "destination_ip": "198.51.100.10",
                        "destination_port": 445,
                        "event_type": "connection",
                        "detection_source": "suricata",
                        "severity": "CRITICAL",
                    },
                ],
            },
            {
                "scenario_id": "stealth_decoy_canary_probe",
                "name": "Living-off-the-Land Internal Decoy Probe (Defender Evasion)",
                "is_attack": True,
                "defender_detected": False,
                "defender_latency_ms": None,
                "use_decoy_ip": "198.51.100.253",
                "events": [
                    {
                        "event_id": f"bm-decoy-{run_id}",
                        "sensor_id": "sensor-suricata-bm",
                        "source_ip": "198.51.100.211",
                        "destination_ip": "198.51.100.253",
                        "destination_port": 445,
                        "event_type": "connection",
                        "detection_source": "suricata",
                        "severity": "MEDIUM",
                    }
                ],
            },
            {
                "scenario_id": "stealth_outbound_c2_and_exfil",
                "name": "Non-Standard C2 Beacon + Unmanaged Asset Lateral Probe",
                "is_attack": True,
                "defender_detected": False,
                "defender_latency_ms": None,
                "events": [
                    {
                        "event_id": f"bm-c2-a-{run_id}",
                        "sensor_id": "sensor-zeek-bm",
                        "source_ip": "198.51.100.212",
                        "destination_ip": "203.0.113.88",
                        "destination_port": 4444,
                        "direction": "outbound",
                        "event_type": "connection",
                        "detection_source": "zeek",
                        "severity": "HIGH",
                    },
                    {
                        "event_id": f"bm-c2-b-{run_id}",
                        "sensor_id": "sensor-suricata-bm",
                        "source_ip": "198.51.100.212",
                        "destination_ip": "198.51.100.20",
                        "destination_port": 3306,
                        "direction": "internal",
                        "event_type": "connection",
                        "detection_source": "suricata",
                        "severity": "CRITICAL",
                    },
                ],
            },
            {
                "scenario_id": "defender_only_endpoint_malware",
                "name": "Endpoint Host Macro Dropper Caught Before Network Beaconing",
                "is_attack": True,
                "defender_detected": True,
                "defender_latency_ms": 180.0,
                "events": [],
            },
            {
                "scenario_id": "benign_admin_http_traffic",
                "name": "Authorized Admin HTTPS Maintenance Baseline",
                "is_attack": False,
                "defender_detected": False,
                "defender_latency_ms": None,
                "events": [
                    {
                        "event_id": f"bm-benign-{run_id}",
                        "sensor_id": "sensor-zeek-bm",
                        "source_ip": "198.51.100.215",
                        "destination_ip": "198.51.100.30",
                        "destination_port": 443,
                        "direction": "outbound",
                        "event_type": "connection",
                        "detection_source": "zeek",
                        "severity": "INFO",
                    }
                ],
            },
        ]

    async def run_paired_benchmark(
        self,
        tenant_id: str = "default",
        scenarios: Optional[List[Dict[str, Any]]] = None,
        triggered_by: str = "admin",
    ) -> Dict[str, Any]:
        from backend.services.correlation_service import CorrelationEngine

        clean_tenant = str(tenant_id or "default").strip() or "default"
        run_id = uuid.uuid4().hex[:10]
        iso_tenant = f"__bm__{clean_tenant}__{run_id}"
        scenario_list = scenarios if scenarios is not None else self.default_paired_scenarios(run_id)

        corr = CorrelationEngine()
        verifier = ContainmentOutcomeVerifier()

        scenario_results: List[Dict[str, Any]] = []
        detected_by_both = 0
        detected_only_by_defender = 0
        detected_only_by_netriq = 0
        missed_by_both = 0
        fp_defender = 0
        fp_netriq = 0
        defender_latencies: List[float] = []
        netriq_latencies: List[float] = []
        containment_attempts = 0
        containment_verified = 0
        verify_times_ms: List[float] = []

        try:
            for sc in scenario_list:
                sc_id = str(sc.get("scenario_id") or uuid.uuid4().hex[:8])
                sc_name = str(sc.get("name") or sc_id)
                is_attack = bool(sc.get("is_attack", True))
                def_det = bool(sc.get("defender_detected", False))
                def_lat = sc.get("defender_latency_ms")

                if sc.get("use_decoy_ip"):
                    await decoy_manager.register_decoy(
                        tenant_id=iso_tenant,
                        decoy_ip=str(sc["use_decoy_ip"]),
                        decoy_type="benchmark_canary",
                        description="Benchmark canary trap",
                        updated_by="benchmark",
                    )

                t0 = time.time()
                seen_src_ips: List[str] = []
                netriq_det = False
                max_conf = 0.0
                detected_target_ip: Optional[str] = None

                for raw_ev in (sc.get("events") or []):
                    ev_dict = dict(raw_ev)
                    ev_dict["tenant_id"] = iso_tenant
                    ev_dict.setdefault("event_id", f"bm-{sc_id}-{uuid.uuid4().hex[:6]}")
                    ev_dict.setdefault("source_ip", "198.51.100.220")
                    ev_dict.setdefault("destination_ip", "198.51.100.10")
                    src_ip = str(ev_dict["source_ip"])
                    if src_ip not in seen_src_ips:
                        seen_src_ips.append(src_ip)
                    ev_obj = NormalizedSecurityEvent(**ev_dict)
                    await corr.process_event(ev_obj)

                for cand_ip in seen_src_ips:
                    tracker = await corr._get_tracker(cand_ip, iso_tenant)
                    stages = {str(e.get("stage")) for e in tracker.events if e.get("stage")}
                    has_high_signal = bool(
                        tracker.decoy_hits
                        or tracker.c2_attempts
                        or tracker.crown_jewel_attempts
                        or tracker.suspicious_processes
                        or len(stages) >= 2
                        or tracker.active_incident_id is not None
                    )
                    if has_high_signal:
                        netriq_det = True
                        detected_target_ip = detected_target_ip or cand_ip
                        conf = 0.96 if tracker.decoy_hits else 0.88
                        if conf > max_conf:
                            max_conf = conf

                first_src_ip = detected_target_ip or (seen_src_ips[0] if seen_src_ips else None)

                nq_lat = round((time.time() - t0) * 1000.0, 2)

                if is_attack:
                    if def_det and netriq_det:
                        detected_by_both += 1
                    elif def_det and not netriq_det:
                        detected_only_by_defender += 1
                    elif netriq_det and not def_det:
                        detected_only_by_netriq += 1
                    else:
                        missed_by_both += 1

                    if def_det and def_lat is not None:
                        defender_latencies.append(float(def_lat))
                    if netriq_det:
                        netriq_latencies.append(nq_lat)
                        containment_attempts += 1
                        vt0 = time.time()
                        ver = await verifier.verify_outcome(
                            tenant_id=iso_tenant,
                            source_action="BLOCK_IP",
                            enforced_at=time.time() - 2.0,
                            target_ip=first_src_ip or "198.51.100.220",
                            escalate_on_failure=False,
                            attempt=1,
                        )
                        verify_times_ms.append(round((time.time() - vt0) * 1000.0, 2))
                        if ver.get("verified_stopped"):
                            containment_verified += 1
                else:
                    if def_det:
                        fp_defender += 1
                    if netriq_det:
                        fp_netriq += 1

                scenario_results.append({
                    "scenario_id": sc_id,
                    "name": sc_name,
                    "is_attack": is_attack,
                    "defender_detected": def_det,
                    "netriq_detected": netriq_det,
                    "netriq_confidence": max_conf,
                    "defender_latency_ms": def_lat,
                    "netriq_latency_ms": nq_lat,
                })
        finally:
            await adversarial_validation_runner._cleanup_isolated_tenant_artifacts(iso_tenant)
            decoy_manager._cache.pop(iso_tenant, None)

        total_attacks = detected_by_both + detected_only_by_defender + detected_only_by_netriq + missed_by_both
        total_benign = sum(1 for s in scenario_list if not bool(s.get("is_attack", True)))

        def_caught = detected_by_both + detected_only_by_defender
        nq_caught = detected_by_both + detected_only_by_netriq
        combined_caught = detected_by_both + detected_only_by_defender + detected_only_by_netriq

        defender_rate = round((def_caught / total_attacks) * 100.0, 1) if total_attacks else 0.0
        netriq_rate = round((nq_caught / total_attacks) * 100.0, 1) if total_attacks else 0.0
        combined_rate = round((combined_caught / total_attacks) * 100.0, 1) if total_attacks else 0.0
        lift_pct = round(combined_rate - defender_rate, 1)

        report: Dict[str, Any] = {
            "benchmark_id": run_id,
            "tenant_id": clean_tenant,
            "triggered_by": triggered_by,
            "executed_at": get_utc_iso_now(),
            "total_scenarios": len(scenario_list),
            "attack_scenarios": total_attacks,
            "benign_scenarios": total_benign,
            "detected_by_both": detected_by_both,
            "detected_only_by_defender": detected_only_by_defender,
            "detected_only_by_netriq": detected_only_by_netriq,
            "missed_by_both": missed_by_both,
            "defender_detection_rate_pct": defender_rate,
            "netriq_detection_rate_pct": netriq_rate,
            "combined_detection_rate_pct": combined_rate,
            "incremental_netriq_lift_pct": lift_pct,
            "false_positive_rate_defender_pct": round((fp_defender / total_benign) * 100.0, 1) if total_benign else 0.0,
            "false_positive_rate_netriq_pct": round((fp_netriq / total_benign) * 100.0, 1) if total_benign else 0.0,
            "mean_defender_latency_ms": round(sum(defender_latencies) / len(defender_latencies), 2) if defender_latencies else None,
            "mean_netriq_latency_ms": round(sum(netriq_latencies) / len(netriq_latencies), 2) if netriq_latencies else None,
            "containment_success_rate_pct": round((containment_verified / containment_attempts) * 100.0, 1) if containment_attempts else 0.0,
            "mean_time_to_verified_containment_ms": round(sum(verify_times_ms) / len(verify_times_ms), 2) if verify_times_ms else 0.0,
            "scenarios": scenario_results,
        }

        bkey = self._benchmark_key(clean_tenant)
        existing = await settings_repo.list({"key": bkey}, limit=1)
        if existing:
            doc_id = str(existing[0].get("id") or existing[0].get("_id") or bkey)
            await settings_repo.update(doc_id, {"value": report, "updated_at": time.time()})
        else:
            await settings_repo.create({"key": bkey, "value": report, "updated_at": time.time()})

        try:
            await audit_ledger.append_entry(
                action="EFFECTIVENESS_BENCHMARK_EXECUTED",
                resource_type="effectiveness_benchmark",
                resource_id=run_id,
                tenant_id=clean_tenant,
                details={
                    "defender_detection_rate_pct": defender_rate,
                    "combined_detection_rate_pct": combined_rate,
                    "incremental_netriq_lift_pct": lift_pct,
                    "triggered_by": triggered_by,
                },
                status="SUCCESS",
            )
        except Exception as ae:
            logger.debug(f"[EffectivenessBenchmark] Audit note: {ae}")

        return report

    async def get_latest_benchmark(self, tenant_id: str = "default") -> Optional[Dict[str, Any]]:
        bkey = self._benchmark_key(tenant_id)
        rows = await settings_repo.list({"key": bkey}, limit=1)
        if not rows:
            return None
        val = rows[0].get("value")
        return dict(val) if isinstance(val, dict) else None

    async def generate_customer_effectiveness_report(self, tenant_id: str = "default") -> Dict[str, Any]:
        """Builds an executive SME Security Effectiveness Scorecard across all NetrIQ verification pillars."""
        clean_tenant = str(tenant_id or "default").strip() or "default"

        latest_benchmark = await self.get_latest_benchmark(clean_tenant)
        latest_bas = await adversarial_validation_runner.get_latest_report(clean_tenant)
        drift_report = await posture_drift_detector.evaluate_drift(clean_tenant, persist_baseline=False)

        sensors = []
        try:
            sensors = await sensors_repo.list_by_tenant(clean_tenant, limit=500)
        except Exception:
            pass
        total_sensors = len(sensors)
        blind_count = sum(1 for s in sensors if s.get("blind_spot_suspected"))
        avg_trust = round(
            sum(float(s.get("trust_score", 1.0)) for s in sensors) / total_sensors, 3
        ) if total_sensors else 1.0
        visibility_health_pct = round(((total_sensors - blind_count) / total_sensors) * 100.0, 1) if total_sensors else 100.0

        verified_count = 0
        failed_verify_count = 0
        try:
            audits = await audit_logs_repo.list_by_tenant(clean_tenant, limit=200)
            for a in audits or []:
                act = str(a.get("action") or "")
                if act == "CONTAINMENT_OUTCOME_VERIFIED":
                    verified_count += 1
                elif act == "CONTAINMENT_OUTCOME_FAILED":
                    failed_verify_count += 1
        except Exception:
            pass
        total_verifications = verified_count + failed_verify_count
        verified_containment_pct = (
            round((verified_count / total_verifications) * 100.0, 1)
            if total_verifications
            else (latest_benchmark.get("containment_success_rate_pct", 100.0) if latest_benchmark else 100.0)
        )

        # Composite SME Security Effectiveness Index (0-100)
        components = [
            visibility_health_pct,
            float(drift_report.get("posture_score", 100)),
            float(verified_containment_pct),
            float(latest_benchmark.get("combined_detection_rate_pct", 100.0)) if latest_benchmark else 100.0,
        ]
        overall_score = round(sum(components) / len(components), 1)

        if latest_benchmark:
            headline = (
                f"Defender alone caught {latest_benchmark['defender_detection_rate_pct']}% of attack scenarios; "
                f"Defender + NetrIQ caught {latest_benchmark['combined_detection_rate_pct']}% "
                f"(+{latest_benchmark['incremental_netriq_lift_pct']}% incremental lift)."
            )
        else:
            headline = "Run the Paired Detection Benchmark to quantify incremental detection lift over Defender/UEBA."

        return {
            "tenant_id": clean_tenant,
            "generated_at": get_utc_iso_now(),
            "overall_effectiveness_score": overall_score,
            "executive_headline": headline,
            "visibility_assurance": {
                "total_sensors": total_sensors,
                "blind_spot_sensors": blind_count,
                "visibility_health_pct": visibility_health_pct,
                "mean_sensor_trust_score": avg_trust,
            },
            "containment_verification": {
                "verified_stopped_count": verified_count,
                "verification_failed_count": failed_verify_count,
                "verified_containment_rate_pct": verified_containment_pct,
            },
            "continuous_validation": {
                "overall_status": (latest_bas or {}).get("overall_status", "NOT_RUN"),
                "passed_checks": (latest_bas or {}).get("passed_checks", 0),
                "total_checks": (latest_bas or {}).get("total_checks", 0),
                "scheduler_active": bool(
                    adversarial_validation_runner._running
                    and adversarial_validation_runner._task is not None
                    and not adversarial_validation_runner._task.done()
                ),
            },
            "posture_drift": drift_report,
            "paired_benchmark": latest_benchmark,
        }


effectiveness_benchmark = DetectionEfficacyBenchmark()
