"""
backend/self_defense/response_policies.py

Response policies, action permissions, and thresholds for the
Autonomous Response Controller (ARC) (Stage 2 Step 6).
"""

import os
import time
from enum import Enum
from typing import Dict, Any, Optional, List
from pydantic import BaseModel, Field


# Configurable thresholds
TRUST_COLLAPSE_THRESHOLD = float(os.getenv("NETRIQ_TRUST_COLLAPSE_THRESHOLD", "0.50"))
TRUST_WARNING_THRESHOLD = float(os.getenv("NETRIQ_TRUST_WARNING_THRESHOLD", "0.80"))


class ContainmentMode(str, Enum):
    """Execution policy for sensor containment."""
    IMMEDIATE_FULL = "IMMEDIATE_FULL"               # Option A: Immediately revoke and quarantine
    STAGED_AUTONOMOUS = "STAGED_AUTONOMOUS"         # Option B: Quarantine first, then revoke upon check confirmation
    HUMAN_APPROVED = "HUMAN_APPROVED"               # Option C: Alert only, wait for manual admin approval


DEFAULT_CONTAINMENT_MODE = ContainmentMode(
    os.getenv("NETRIQ_CONTAINMENT_MODE", ContainmentMode.STAGED_AUTONOMOUS.value)
)


class ResponseTriggerType(str, Enum):
    TRUST_COLLAPSE = "TRUST_COLLAPSE"
    INTELLIGENCE_TAMPERING = "INTELLIGENCE_TAMPERING"
    PIPELINE_TAMPERING = "PIPELINE_TAMPERING"
    CANARY_PROBE = "CANARY_PROBE"
    ADMIN_ANOMALY = "ADMIN_ANOMALY"
    MANUAL_ADMIN = "MANUAL_ADMIN"


class ResponseActionType(str, Enum):
    QUARANTINE_TELEMETRY = "QUARANTINE_TELEMETRY"
    REVOKE_CREDENTIALS = "REVOKE_CREDENTIALS"
    DISCONNECT_SENSOR = "DISCONNECT_SENSOR"
    ACTIVATE_SAFE_MODE = "ACTIVATE_SAFE_MODE"
    DEACTIVATE_SAFE_MODE = "DEACTIVATE_SAFE_MODE"
    SUSPEND_AUTOMATED_BLOCKS = "SUSPEND_AUTOMATED_BLOCKS"
    RESUME_AUTOMATED_BLOCKS = "RESUME_AUTOMATED_BLOCKS"
    RESTORE_SENSOR = "RESTORE_SENSOR"


class ResponsePolicyEngine:
    """
    Evaluates incoming security events and determines authorized automated actions.
    Guarantees:
    - Bounded autonomous actions.
    - Tenant-scoped mitigation.
    - Strict recovery rules (cannot auto-restore without authorization).
    """

    def __init__(self, mode: ContainmentMode = DEFAULT_CONTAINMENT_MODE):
        self.mode = mode

    def should_contain_sensor(self, trust_score: float) -> bool:
        """Determines if a sensor's trust score has collapsed below the threshold."""
        return trust_score < TRUST_COLLAPSE_THRESHOLD

    def get_staged_actions(self, trigger: ResponseTriggerType) -> List[ResponseActionType]:
        """Returns the ordered response sequence for a given trigger under current policy."""
        if trigger == ResponseTriggerType.TRUST_COLLAPSE:
            if self.mode == ContainmentMode.STAGED_AUTONOMOUS:
                return [
                    ResponseActionType.QUARANTINE_TELEMETRY,
                    ResponseActionType.REVOKE_CREDENTIALS,
                    ResponseActionType.DISCONNECT_SENSOR,
                ]
            elif self.mode == ContainmentMode.IMMEDIATE_FULL:
                return [
                    ResponseActionType.REVOKE_CREDENTIALS,
                    ResponseActionType.DISCONNECT_SENSOR,
                    ResponseActionType.QUARANTINE_TELEMETRY,
                ]
            else:
                return []

        elif trigger == ResponseTriggerType.INTELLIGENCE_TAMPERING:
            return [
                ResponseActionType.ACTIVATE_SAFE_MODE,
                ResponseActionType.SUSPEND_AUTOMATED_BLOCKS,
            ]

        elif trigger == ResponseTriggerType.PIPELINE_TAMPERING:
            return [
                ResponseActionType.QUARANTINE_TELEMETRY,
            ]

        return []

    @staticmethod
    def select_adaptive_action(
        target_ip: str,
        criticality: "AssetCriticality",
        severity: str,
        confidence: float,
        requested_action: str = "recommend_block",
        is_protected_infra: bool = False,
        protect_reason: str = "",
    ) -> "AdaptiveContainmentDecision":
        """
        Selects a proportional containment posture based on asset criticality,
        threat severity, and prediction confidence.
        """
        sev = str(severity or "MEDIUM").strip().upper()
        conf = float(confidence or 0.0)
        if 0.0 <= conf <= 1.0:
            conf *= 100.0
        conf = max(0.0, min(100.0, conf))
        req_act = str(requested_action or "recommend_block").strip().lower()

        if is_protected_infra:
            return AdaptiveContainmentDecision(
                target_ip=target_ip,
                asset_criticality=AssetCriticality.INFRASTRUCTURE,
                threat_severity=sev,
                confidence=round(conf, 2),
                requested_action=req_act,
                recommended_posture=AdaptivePosture.BYPASS_PROTECTED,
                effective_action="notify",
                enforce_automatically=False,
                requires_approval=False,
                business_impact="critical",
                rationale=(
                    f"Protected infrastructure ({protect_reason or 'core network asset'}): "
                    "bypassing automated enforcement to preserve network availability."
                ),
            )

        if criticality == AssetCriticality.INFRASTRUCTURE:
            return AdaptiveContainmentDecision(
                target_ip=target_ip,
                asset_criticality=criticality,
                threat_severity=sev,
                confidence=round(conf, 2),
                requested_action=req_act,
                recommended_posture=AdaptivePosture.REQUIRE_DUAL_APPROVAL,
                effective_action="notify",
                enforce_automatically=False,
                requires_approval=req_act in ("quarantine", "recommend_block"),
                business_impact="critical",
                rationale=(
                    "Core infrastructure asset: holding automated isolation/blocking and "
                    "requiring dual administrator approval with heightened telemetry monitoring."
                ),
            )

        if criticality == AssetCriticality.CROWN_JEWEL:
            needs_approval = req_act in ("quarantine", "recommend_block")
            posture = (
                AdaptivePosture.REQUIRE_DUAL_APPROVAL
                if needs_approval
                else AdaptivePosture.MONITOR_AND_ESCALATE
            )
            return AdaptiveContainmentDecision(
                target_ip=target_ip,
                asset_criticality=criticality,
                threat_severity=sev,
                confidence=round(conf, 2),
                requested_action=req_act,
                recommended_posture=posture,
                effective_action="notify",
                enforce_automatically=False,
                requires_approval=needs_approval,
                business_impact="critical",
                rationale=(
                    f"Crown-jewel business asset ({sev} @ {conf:.1f}% confidence): "
                    "preventing unapproved disruptive isolation; placing under intensive monitoring "
                    "and queuing two-person containment approval."
                ),
            )

        if criticality == AssetCriticality.SERVER:
            if req_act == "quarantine" and sev == "CRITICAL" and conf >= 92.0:
                return AdaptiveContainmentDecision(
                    target_ip=target_ip,
                    asset_criticality=criticality,
                    threat_severity=sev,
                    confidence=round(conf, 2),
                    requested_action=req_act,
                    recommended_posture=AdaptivePosture.ISOLATE,
                    effective_action="quarantine",
                    enforce_automatically=True,
                    requires_approval=False,
                    business_impact="high",
                    rationale=(
                        f"Production server facing CRITICAL threat ({conf:.1f}% confidence >= 92%): "
                        "authorizing full containment isolation."
                    ),
                )
            if req_act in ("quarantine", "recommend_block") and conf >= 80.0:
                return AdaptiveContainmentDecision(
                    target_ip=target_ip,
                    asset_criticality=criticality,
                    threat_severity=sev,
                    confidence=round(conf, 2),
                    requested_action=req_act,
                    recommended_posture=AdaptivePosture.BLOCK_IP,
                    effective_action="recommend_block",
                    enforce_automatically=True,
                    requires_approval=False,
                    business_impact="moderate",
                    rationale=(
                        f"Production server ({sev} @ {conf:.1f}% confidence): applying surgical L3 "
                        "IP block while avoiding full switch-port quarantine to preserve server uptime."
                    ),
                )
            return AdaptiveContainmentDecision(
                target_ip=target_ip,
                asset_criticality=criticality,
                threat_severity=sev,
                confidence=round(conf, 2),
                requested_action=req_act,
                recommended_posture=AdaptivePosture.MONITOR_AND_ESCALATE,
                effective_action="notify",
                enforce_automatically=False,
                requires_approval=req_act in ("quarantine", "recommend_block"),
                business_impact="moderate",
                rationale=(
                    f"Production server ({sev} @ {conf:.1f}% confidence below 80% threshold): "
                    "downgrading to enhanced monitoring and analyst approval."
                ),
            )

        # WORKSTATION (default endpoint tier)
        if req_act == "quarantine" and (sev in ("HIGH", "CRITICAL") or conf >= 75.0):
            return AdaptiveContainmentDecision(
                target_ip=target_ip,
                asset_criticality=criticality,
                threat_severity=sev,
                confidence=round(conf, 2),
                requested_action=req_act,
                recommended_posture=AdaptivePosture.ISOLATE,
                effective_action="quarantine",
                enforce_automatically=True,
                requires_approval=False,
                business_impact="low",
                rationale=(
                    f"Endpoint workstation ({sev} @ {conf:.1f}% confidence): authorizing immediate "
                    "Layer 2 host quarantine to contain lateral spread."
                ),
            )
        if req_act in ("quarantine", "recommend_block") and conf >= 50.0:
            return AdaptiveContainmentDecision(
                target_ip=target_ip,
                asset_criticality=criticality,
                threat_severity=sev,
                confidence=round(conf, 2),
                requested_action=req_act,
                recommended_posture=AdaptivePosture.BLOCK_IP,
                effective_action="recommend_block",
                enforce_automatically=True,
                requires_approval=False,
                business_impact="low",
                rationale=(
                    f"Endpoint workstation ({sev} @ {conf:.1f}% confidence): executing Layer 1 firewall IP block."
                ),
            )
        return AdaptiveContainmentDecision(
            target_ip=target_ip,
            asset_criticality=criticality,
            threat_severity=sev,
            confidence=round(conf, 2),
            requested_action=req_act,
            recommended_posture=AdaptivePosture.MONITOR_AND_ESCALATE,
            effective_action="notify",
            enforce_automatically=False,
            requires_approval=False,
            business_impact="low",
            rationale=(
                f"Endpoint workstation ({sev} @ {conf:.1f}% confidence): below enforcement floor; "
                "notifying and escalating telemetry observation."
            ),
        )


class AssetCriticality(str, Enum):
    """Business criticality tier of a protected host or network asset."""
    WORKSTATION = "workstation"
    SERVER = "server"
    CROWN_JEWEL = "crown_jewel"
    INFRASTRUCTURE = "infrastructure"


class AdaptivePosture(str, Enum):
    """Adaptive enforcement posture selected for a detected threat."""
    ISOLATE = "ISOLATE"
    BLOCK_IP = "BLOCK_IP"
    MONITOR_AND_ESCALATE = "MONITOR_AND_ESCALATE"
    REQUIRE_DUAL_APPROVAL = "REQUIRE_DUAL_APPROVAL"
    BYPASS_PROTECTED = "BYPASS_PROTECTED"


class AdaptiveContainmentDecision(BaseModel):
    """Structured adaptive response rationale recorded with every containment decision."""
    target_ip: str
    asset_criticality: AssetCriticality
    threat_severity: str
    confidence: float
    requested_action: str
    recommended_posture: AdaptivePosture
    effective_action: str
    enforce_automatically: bool
    requires_approval: bool
    business_impact: str
    rationale: str


def _asset_criticality_key(tenant_id: str, asset_ip: str) -> str:
    return f"asset_criticality:{str(tenant_id or 'default').strip()}:{str(asset_ip).strip()}"


async def set_asset_criticality(
    tenant_id: str,
    asset_ip: str,
    criticality: AssetCriticality,
    asset_name: Optional[str] = None,
    updated_by: str = "system",
) -> Dict[str, Any]:
    """Persists tenant-scoped asset criticality tier in settings_repo."""
    from backend.database.collections import settings_repo

    clean_tenant = str(tenant_id or "default").strip() or "default"
    clean_ip = str(asset_ip).strip()
    key = _asset_criticality_key(clean_tenant, clean_ip)
    now = time.time()
    payload = {
        "tenant_id": clean_tenant,
        "asset_ip": clean_ip,
        "criticality": criticality.value,
        "asset_name": asset_name or clean_ip,
        "updated_by": updated_by,
        "updated_at": now,
    }
    existing = await settings_repo.list({"key": key}, limit=1)
    if existing:
        doc_id = str(existing[0].get("id") or existing[0].get("_id") or key)
        await settings_repo.update(doc_id, {"value": payload, "updated_at": now})
    else:
        await settings_repo.create({"key": key, "value": payload, "updated_at": now})
    return payload


async def list_tenant_asset_criticalities(tenant_id: str) -> List[Dict[str, Any]]:
    """Lists all asset criticality classifications belonging to the specified tenant."""
    from backend.database.collections import settings_repo

    clean_tenant = str(tenant_id or "default").strip() or "default"
    prefix = f"asset_criticality:{clean_tenant}:"
    rows = await settings_repo.list({}, limit=5000)
    results: List[Dict[str, Any]] = []
    for row in rows or []:
        key = str(row.get("key") or "")
        if not key.startswith(prefix):
            continue
        val = row.get("value") if isinstance(row.get("value"), dict) else {}
        if val.get("tenant_id", clean_tenant) == clean_tenant:
            results.append(dict(val))
    return results


async def resolve_asset_criticality(
    tenant_id: str,
    target_ip: str,
    context: Optional[Dict[str, Any]] = None,
) -> AssetCriticality:
    """Resolves asset criticality from explicit context, crown-jewel config, or tenant settings."""
    ctx = context or {}
    explicit = ctx.get("asset_criticality")
    if explicit:
        try:
            return AssetCriticality(str(explicit).strip().lower())
        except ValueError:
            pass

    if ctx.get("is_crown_jewel"):
        return AssetCriticality.CROWN_JEWEL

    env_jewels = {ip.strip() for ip in os.getenv("CROWN_JEWEL_ASSETS", "").split(",") if ip.strip()}
    ctx_jewels = {str(ip).strip() for ip in (ctx.get("crown_jewel_assets") or []) if ip}
    if str(target_ip).strip() in (env_jewels | ctx_jewels):
        return AssetCriticality.CROWN_JEWEL

    try:
        from backend.database.collections import settings_repo

        key = _asset_criticality_key(tenant_id or "default", target_ip)
        found = await settings_repo.list({"key": key}, limit=1)
        if found:
            val = found[0].get("value") if isinstance(found[0].get("value"), dict) else {}
            crit_str = val.get("criticality")
            if crit_str:
                return AssetCriticality(str(crit_str).strip().lower())
    except Exception:
        pass

    return AssetCriticality.WORKSTATION

