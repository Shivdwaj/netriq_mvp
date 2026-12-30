"""
backend/self_defense/posture_drift.py

Security Posture Drift Detector for NetrIQ.
Detects configuration regressions and coverage shrinkage that create blind spots:
- Sensors entering blind-spot or inactive/revoked states
- Enforcement adapters running in simulated/NoOp mode when active enforcement is expected
- Safe Mode / suspended automated blocks remaining enabled
- Removal or shrinkage of crown-jewel tiers or deception canary coverage vs high-water baseline
"""

import os
import time
from typing import Any, Dict, List, Optional

from backend.config.security import is_production_env
from backend.database.collections import sensors_repo, settings_repo
from backend.pipeline.schemas import get_utc_iso_now
from backend.response.firewall import get_firewall_adapter_type
from backend.response.quarantine import get_quarantine_mode
from backend.self_defense.deception import decoy_manager
from backend.self_defense.response_policies import list_tenant_asset_criticalities
from backend.utils.logger import get_logger

logger = get_logger(__name__)


class SecurityPostureDriftDetector:
    """Evaluates live telemetry, adapter mode, and defensive coverage against safe baselines."""

    @staticmethod
    def _baseline_key(tenant_id: str) -> str:
        return f"posture_baseline:{str(tenant_id or 'default').strip() or 'default'}"

    async def evaluate_drift(
        self,
        tenant_id: str = "default",
        persist_baseline: bool = True,
    ) -> Dict[str, Any]:
        clean_tenant = str(tenant_id or "default").strip() or "default"
        findings: List[Dict[str, Any]] = []

        # 1. Check enforcement posture
        fw_mode = get_firewall_adapter_type()
        sdn_mode = get_quarantine_mode()
        is_prod = is_production_env()
        if fw_mode == "noop" or sdn_mode == "noop":
            findings.append({
                "code": "ENFORCEMENT_SIMULATED",
                "severity": "HIGH" if is_prod else "INFO",
                "category": "enforcement_posture",
                "message": (
                    f"Enforcement running in simulated/NoOp mode (firewall={fw_mode}, quarantine={sdn_mode}). "
                    "Configure real firewall/SDN adapters before pilot cutover."
                ),
            })

        # 2. Check ARC Safe Mode block suspension
        try:
            from backend.self_defense.response_controller import response_controller

            if response_controller.are_automated_blocks_suspended():
                findings.append({
                    "code": "SAFE_MODE_ACTIVE",
                    "severity": "HIGH",
                    "category": "response_posture",
                    "message": "ARC Safe Detection Mode is active; automated network blocks are currently suspended.",
                })
        except Exception:
            pass

        # 3. Inspect tenant sensors for blind spots or deactivated visibility
        sensors = []
        try:
            sensors = await sensors_repo.list_by_tenant(clean_tenant, limit=5000)
        except Exception as se:
            logger.warning(f"[PostureDrift] Sensor verification failed for {clean_tenant}: {se}")
            findings.append({
                "code": "SENSOR_INVENTORY_UNAVAILABLE",
                "severity": "HIGH",
                "category": "telemetry_visibility",
                "message": "Unable to query sensor inventory to verify blind-spot posture.",
            })

        blind_sensors = [
            s.get("sensor_id") for s in sensors
            if s.get("blind_spot_suspected") or str(s.get("health_status") or "").upper() == "BLIND_SPOT"
        ]
        inactive_sensors = [
            s.get("sensor_id") for s in sensors
            if s.get("is_active") is False or str(s.get("status") or "").lower() in ("quarantined", "revoked", "offline")
        ]
        if blind_sensors:
            findings.append({
                "code": "SENSOR_BLIND_SPOTS",
                "severity": "HIGH",
                "category": "telemetry_visibility",
                "message": f"{len(blind_sensors)} sensor(s) reporting telemetry blind spots: {', '.join(map(str, blind_sensors[:5]))}",
                "affected_ids": blind_sensors,
            })
        if inactive_sensors:
            findings.append({
                "code": "INACTIVE_SENSORS",
                "severity": "MEDIUM",
                "category": "telemetry_visibility",
                "message": f"{len(inactive_sensors)} sensor(s) inactive/contained: {', '.join(map(str, inactive_sensors[:5]))}",
                "affected_ids": inactive_sensors,
            })

        # 4. Compare current crown-jewel tiers & decoy coverage vs stored high-water baseline
        criticalities = []
        decoys = []
        try:
            criticalities = await list_tenant_asset_criticalities(clean_tenant)
        except Exception:
            pass
        try:
            decoys = await decoy_manager.list_decoys(clean_tenant)
        except Exception:
            pass

        crown_count = sum(1 for c in criticalities if str(c.get("criticality") or "").lower() == "crown_jewel")
        decoy_count = len(decoys)

        bkey = self._baseline_key(clean_tenant)
        existing_rows = await settings_repo.list({"key": bkey}, limit=1)
        prev_baseline = dict(existing_rows[0].get("value") or {}) if existing_rows else {}

        prev_crown = int(prev_baseline.get("crown_jewel_count", 0))
        prev_decoy = int(prev_baseline.get("decoy_count", 0))

        if prev_crown > 0 and crown_count < prev_crown:
            findings.append({
                "code": "CROWN_JEWEL_COVERAGE_REDUCED",
                "severity": "HIGH",
                "category": "asset_policy_drift",
                "message": f"Crown-jewel protected assets dropped from {prev_crown} to {crown_count}.",
            })
        if prev_decoy > 0 and decoy_count < prev_decoy:
            findings.append({
                "code": "DECOY_COVERAGE_REDUCED",
                "severity": "MEDIUM",
                "category": "deception_drift",
                "message": f"Deception canary hosts dropped from {prev_decoy} to {decoy_count}.",
            })

        if persist_baseline:
            new_baseline = {
                "tenant_id": clean_tenant,
                "crown_jewel_count": max(prev_crown, crown_count),
                "decoy_count": max(prev_decoy, decoy_count),
                "updated_at": time.time(),
            }
            if existing_rows:
                doc_id = str(existing_rows[0].get("id") or existing_rows[0].get("_id") or bkey)
                await settings_repo.update(doc_id, {"value": new_baseline, "updated_at": time.time()})
            else:
                await settings_repo.create({"key": bkey, "value": new_baseline, "updated_at": time.time()})

        high_or_med = [f for f in findings if f.get("severity") in ("HIGH", "CRITICAL", "MEDIUM")]
        max_sev = "NONE"
        for rank in ("CRITICAL", "HIGH", "MEDIUM", "INFO"):
            if any(f.get("severity") == rank for f in findings):
                max_sev = rank
                break

        penalty = sum(25 if f["severity"] in ("CRITICAL", "HIGH") else (12 if f["severity"] == "MEDIUM" else 5) for f in findings)
        posture_score = max(0, 100 - penalty)

        return {
            "tenant_id": clean_tenant,
            "checked_at": get_utc_iso_now(),
            "drift_detected": len(high_or_med) > 0,
            "drift_count": len(high_or_med),
            "total_notices": len(findings),
            "max_severity": max_sev,
            "posture_score": posture_score,
            "enforcement_mode": f"{fw_mode}/{sdn_mode}",
            "sensor_count": len(sensors),
            "crown_jewel_count": crown_count,
            "decoy_count": decoy_count,
            "findings": findings,
        }


posture_drift_detector = SecurityPostureDriftDetector()
