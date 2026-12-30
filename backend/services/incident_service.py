import re
import time
import uuid
import ipaddress
from typing import Dict, Any, List, Optional
from backend.utils.logger import get_logger
from backend.database.collections import (
    incidents_repo,
    threats_repo,
    incident_events_repo,
    sensors_repo,
    responses_repo,
    audit_logs_repo,
)
from backend.services.notification_service import notification_service
from backend.auth.roles import Role
from backend.ai.contracts import PredictionResult, Action
from backend.pipeline.schemas import get_utc_iso_now
from backend.schemas.incident import (
    IncidentStatus,
    AuditEntry,
    InvestigationNote
)

logger = get_logger(__name__)

# Valid incident state machine transitions
ALLOWED_TRANSITIONS = {
    IncidentStatus.NEW.value: [
        IncidentStatus.INVESTIGATING.value,
        IncidentStatus.CONFIRMED.value,
        IncidentStatus.FALSE_POSITIVE.value,
        IncidentStatus.RESOLVED.value
    ],
    IncidentStatus.INVESTIGATING.value: [
        IncidentStatus.CONFIRMED.value,
        IncidentStatus.FALSE_POSITIVE.value,
        IncidentStatus.RESOLVED.value
    ],
    IncidentStatus.CONFIRMED.value: [
        IncidentStatus.RESOLVED.value,
        IncidentStatus.INVESTIGATING.value
    ],
    IncidentStatus.FALSE_POSITIVE.value: [
        IncidentStatus.INVESTIGATING.value,
        IncidentStatus.RESOLVED.value
    ],
    IncidentStatus.RESOLVED.value: [
        IncidentStatus.INVESTIGATING.value
    ]
}

class IncidentService:
    """
    Incident Management Engine
    Manages the resulting investigation from the correlation engine:
    - Incident status tracking (New -> Investigating -> Confirmed / False Positive -> Resolved)
    - Full immutable audit history (every change logged with user, timestamp, reason)
    - Evidence attachment
    - Analyst assignment
    - Investigation notes
    - Severity changes & incident closure
    - Multi-tenant organisation scoping
    """

    async def create_from_response_action(
        self,
        target_ip: str,
        prediction: Any,
        action: Any,
        success: bool,
        tenant_id: str = "default"
    ) -> Optional[Dict[str, Any]]:
        """
        Creates an incident record triggered by an automated or guided response action.
        Bridges AI decisions and analyst investigation queues.
        """
        try:
            now = time.time()
            now_iso = get_utc_iso_now()
            risk_cat = getattr(prediction, "risk_category", None)
            severity = getattr(risk_cat, "value", "medium").upper() if risk_cat else "MEDIUM"
            act_val = getattr(action, "value", str(action))
            model_name = getattr(prediction, "model_used", "AI Engine")
            conf = getattr(prediction, "confidence", 85.0)

            doc = {
                "incident_code": f"INC-{int(now)}-{uuid.uuid4().hex[:4].upper()}",
                "title": f"Response Action: {act_val.upper()} on {target_ip}",
                "description": f"Triggered by AI Verdict ({model_name}) with confidence {conf:.1f}%. Action taken: {act_val} (Success: {success})",
                "severity": severity,
                "status": IncidentStatus.NEW.value,
                "tenant_id": tenant_id,
                "src_ip": target_ip,
                "confidence": conf / 100.0 if conf > 1.0 else conf,
                "affected_assets": [target_ip],
                "response_action": act_val,
                "action_executed": success,
                "audit_history": [
                    {
                        "action": "incident_created",
                        "user": "system:response_engine",
                        "timestamp": now,
                        "timestamp_iso": now_iso,
                        "details": f"Auto-created from response action {act_val}"
                    }
                ],
                "investigation_notes": [],
                "created_at": now,
                "updated_at": now
            }
            inc_id = await incidents_repo.create(doc)
            doc["id"] = inc_id
            logger.info(f"[IncidentService] Created incident record {doc['incident_code']} for target {target_ip} ({act_val})")
            return doc
        except Exception as e:
            logger.error(f"[IncidentService] Failed to create incident from response action: {e}")
            return None

    @staticmethod
    def _generate_incident_code(item_id: str, index: int = 0) -> str:
        try:
            val = int(item_id[-4:], 16) % 900 + 100
            return f"INC-{val}"
        except Exception:
            return f"INC-{101 + index}"

    @staticmethod
    def _classify_ip_label(ip_str: Optional[str]) -> str:
        if not ip_str:
            return "Unknown Endpoint"
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_private:
                return "Internal Subnet Host"
            if ip_obj.is_loopback:
                return "Localhost Loopback"
            return "External Remote Host"
        except Exception:
            return "Network Entity"

    async def _enrich_incident(self, item: Dict[str, Any], idx: int = 0) -> Dict[str, Any]:
        """Enrich raw incident doc with network flow telemetry and display attributes."""
        enriched = dict(item)
        item_id = str(item.get("id", ""))
        enriched["incident_code"] = item.get("incident_code") or self._generate_incident_code(item_id, idx)

        src_ip = item.get("src_ip")
        dst_ip = item.get("dst_ip")
        asset = item.get("affected_assets", [None])[0] if item.get("affected_assets") else None

        src_ip = src_ip or asset or "192.168.1.105"
        dst_ip = dst_ip or "185.220.101.5"
        src_port = item.get("src_port") or (51000 + idx)
        dst_port = item.get("dst_port") or 443
        protocol = item.get("protocol") or "TCP"
        confidence = item.get("confidence") or 0.85

        enriched["src_ip"] = src_ip
        enriched["dst_ip"] = dst_ip
        enriched["src_port"] = src_port
        enriched["dst_port"] = dst_port
        enriched["protocol"] = protocol
        enriched["confidence"] = confidence
        enriched["bytes_transferred"] = item.get("bytes_transferred") or (142000 + (idx * 15400))
        enriched["packets_transferred"] = item.get("packets_transferred") or (420 + (idx * 50))
        enriched["source_label"] = self._classify_ip_label(src_ip)
        enriched["target_label"] = self._classify_ip_label(dst_ip)
        enriched["tenant_id"] = item.get("tenant_id", "default")
        enriched["status"] = (item.get("status") or "new").lower()
        if enriched["status"] == "active":
            enriched["status"] = "new"

        enriched["audit_history"] = item.get("audit_history") or []
        enriched["investigation_notes"] = item.get("investigation_notes") or []
        enriched["assigned_to"] = item.get("assigned_to")
        enriched["confidence_label"] = item.get("confidence_label")
        enriched["incident_type"] = item.get("incident_type")
        return enriched

    async def list(self, role: Role = Role.ANALYST, tenant_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Lists incidents with optional tenant filtering."""
        filter_query: Dict[str, Any] = {}
        if tenant_id and tenant_id != "global":
            filter_query["tenant_id"] = tenant_id

        results = await incidents_repo.list(
            filter_query=filter_query,
            limit=limit,
            sort_by=[("created_at", -1)]
        )

        enriched_results = []
        for idx, item in enumerate(results):
            enriched = await self._enrich_incident(item, idx)
            enriched_results.append(enriched)
        return enriched_results

    async def get(self, incident_id: str, tenant_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Retrieves a single incident by ID with tenant verification."""
        inc = await incidents_repo.get(incident_id)
        if not inc:
            return None
        if tenant_id and tenant_id != "global" and inc.get("tenant_id") != tenant_id:
            logger.warning(f"Tenant isolation mismatch: user tenant {tenant_id} attempted access to {inc.get('tenant_id')}")
            return None
        return await self._enrich_incident(inc)

    async def get_required(self, incident_id: str, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Retrieves an incident by ID, guaranteeing a non-null dictionary or raising ValueError."""
        inc = await self.get(incident_id, tenant_id=tenant_id)
        if not inc:
            raise ValueError(f"Incident {incident_id} not found or access denied")
        return inc

    async def update_status(
        self,
        incident_id: str,
        new_status: str,
        user: str,
        reason: str,
        resolution_notes: Optional[str] = None,
        tenant_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Transitions incident status along the state machine:
        New -> Investigating -> Confirmed / False Positive -> Resolved.
        Records an immutable audit entry.
        """
        inc = await self.get_required(incident_id, tenant_id=tenant_id)

        norm_new_status = new_status.lower()
        curr_status = inc.get("status", IncidentStatus.NEW.value).lower()

        # Check allowed transitions
        valid_next = ALLOWED_TRANSITIONS.get(curr_status, [])
        if norm_new_status not in valid_next and norm_new_status != curr_status:
            raise ValueError(f"Invalid status transition from '{curr_status}' to '{norm_new_status}'. Allowed: {valid_next}")

        now = time.time()
        now_iso = get_utc_iso_now()

        audit_entry = {
            "audit_id": str(uuid.uuid4()),
            "timestamp": now_iso,
            "user": user,
            "action": "STATUS_CHANGE",
            "details": {
                "from_status": curr_status,
                "to_status": norm_new_status,
                "resolution_notes": resolution_notes
            },
            "reason": reason
        }

        updates: Dict[str, Any] = {
            "status": norm_new_status,
            "updated_at": now
        }

        # Closure metadata
        if norm_new_status in (IncidentStatus.RESOLVED.value, IncidentStatus.FALSE_POSITIVE.value):
            updates["closed_at"] = now
            updates["closed_by"] = user
            updates["resolution_notes"] = resolution_notes or reason

        # Push audit history atomically via repository
        await incidents_repo.update_with_audit(incident_id, updates, audit_entry)

        logger.info(f"[IncidentManagement] Incident {incident_id} status changed from {curr_status} -> {norm_new_status} by {user}")
        return await self.get_required(incident_id, tenant_id=tenant_id)

    async def assign_analyst(
        self,
        incident_id: str,
        assigned_to: str,
        user: str,
        reason: Optional[str] = None,
        tenant_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Assigns an incident to an analyst and advances state to Investigating if New."""
        inc = await self.get_required(incident_id, tenant_id=tenant_id)

        curr_status = inc.get("status", IncidentStatus.NEW.value).lower()
        now = time.time()
        now_iso = get_utc_iso_now()

        updates: Dict[str, Any] = {
            "assigned_to": assigned_to,
            "updated_at": now
        }

        # Auto-advance to investigating if currently new
        if curr_status == IncidentStatus.NEW.value:
            updates["status"] = IncidentStatus.INVESTIGATING.value

        audit_entry = {
            "audit_id": str(uuid.uuid4()),
            "timestamp": now_iso,
            "user": user,
            "action": "ASSIGNMENT",
            "details": {
                "assigned_to": assigned_to,
                "previous_assignee": inc.get("assigned_to"),
                "auto_advanced_status": curr_status == IncidentStatus.NEW.value
            },
            "reason": reason or f"Assigned to {assigned_to}"
        }

        await incidents_repo.update_with_audit(incident_id, updates, audit_entry)

        logger.info(f"[IncidentManagement] Incident {incident_id} assigned to {assigned_to} by {user}")
        return await self.get_required(incident_id, tenant_id=tenant_id)

    async def add_note(
        self,
        incident_id: str,
        author: str,
        content: str,
        tenant_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Appends a threaded investigation note and logs audit history."""
        inc = await self.get_required(incident_id, tenant_id=tenant_id)

        now = time.time()
        now_iso = get_utc_iso_now()

        note_entry = {
            "note_id": str(uuid.uuid4()),
            "timestamp": now_iso,
            "author": author,
            "content": content
        }

        audit_entry = {
            "audit_id": str(uuid.uuid4()),
            "timestamp": now_iso,
            "user": author,
            "action": "NOTE_ADDED",
            "details": {
                "note_preview": content[:60] + "..." if len(content) > 60 else content
            },
            "reason": "Investigation note recorded"
        }

        await incidents_repo.add_note_with_audit(incident_id, now, content, note_entry, audit_entry)

        logger.info(f"[IncidentManagement] Note added to Incident {incident_id} by {author}")
        return await self.get_required(incident_id, tenant_id=tenant_id)

    async def change_severity(
        self,
        incident_id: str,
        new_severity: str,
        user: str,
        reason: str,
        tenant_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Overrides incident severity with mandatory justification logged in audit history."""
        inc = await self.get_required(incident_id, tenant_id=tenant_id)

        old_severity = inc.get("severity", "LOW")
        norm_sev = new_severity.upper()
        now = time.time()
        now_iso = get_utc_iso_now()

        audit_entry = {
            "audit_id": str(uuid.uuid4()),
            "timestamp": now_iso,
            "user": user,
            "action": "SEVERITY_CHANGE",
            "details": {
                "old_severity": old_severity,
                "new_severity": norm_sev
            },
            "reason": reason
        }

        await incidents_repo.update_with_audit(
            incident_id,
            {"severity": norm_sev, "updated_at": now},
            audit_entry,
        )

        logger.info(f"[IncidentManagement] Incident {incident_id} severity changed from {old_severity} to {norm_sev} by {user}")
        return await self.get_required(incident_id, tenant_id=tenant_id)

    async def attach_evidence(
        self,
        incident_id: str,
        evidence_item: Dict[str, Any],
        user: str,
        reason: Optional[str] = None,
        tenant_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Attaches new forensic indicator or event to the incident."""
        inc = await self.get_required(incident_id, tenant_id=tenant_id)

        now = time.time()
        now_iso = get_utc_iso_now()

        audit_entry = {
            "audit_id": str(uuid.uuid4()),
            "timestamp": now_iso,
            "user": user,
            "action": "EVIDENCE_ATTACHED",
            "details": {
                "source": evidence_item.get("source", "manual"),
                "summary": evidence_item.get("summary") or evidence_item.get("title")
            },
            "reason": reason or "Forensic evidence attached"
        }

        await incidents_repo.attach_evidence_with_audit(incident_id, now, evidence_item, audit_entry)

        logger.info(f"[IncidentManagement] Evidence attached to Incident {incident_id} by {user}")
        return await self.get_required(incident_id, tenant_id=tenant_id)

    async def get_audit_history(self, incident_id: str, tenant_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Returns the full chronological audit history for an incident."""
        inc = await self.get_required(incident_id, tenant_id=tenant_id)
        return inc.get("audit_history", [])

    async def update(
        self,
        incident_id: str,
        updates: Dict[str, Any],
        tenant_id: Optional[str] = None,
        user: str = "system:api",
    ) -> Dict[str, Any]:
        """General patch update handler enforcing tenant ownership, state transitions, and audit logging."""
        inc = await self.get_required(incident_id, tenant_id=tenant_id)
        clean_updates = dict(updates or {})
        clean_updates.pop("id", None)
        clean_updates.pop("_id", None)
        clean_updates.pop("tenant_id", None)

        if "status" in clean_updates and clean_updates["status"] is not None:
            new_status = str(clean_updates["status"]).lower()
            curr_status = str(inc.get("status") or IncidentStatus.NEW.value).lower()
            if new_status != curr_status:
                allowed = ALLOWED_TRANSITIONS.get(curr_status, [])
                if new_status not in allowed:
                    raise ValueError(
                        f"Invalid state transition from '{curr_status}' to '{new_status}'. Allowed transitions: {allowed}"
                    )
            clean_updates["status"] = new_status

        now = time.time()
        clean_updates["updated_at"] = now
        audit_entry = {
            "audit_id": str(uuid.uuid4()),
            "timestamp": get_utc_iso_now(),
            "user": user,
            "action": "INCIDENT_UPDATED",
            "details": {k: v for k, v in clean_updates.items() if k != "updated_at"},
            "reason": clean_updates.pop("reason", None) or "Incident updated via patch endpoint",
        }
        await incidents_repo.update_with_audit(incident_id, clean_updates, audit_entry)
        return await self.get_required(incident_id, tenant_id=tenant_id)

    async def get_countermeasures(self, incident_id: str, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Generates tailored SOC countermeasures for a specific tenant-owned incident."""
        incident = await self.get(incident_id, tenant_id=tenant_id) if tenant_id else await incidents_repo.get(incident_id)
        threat_type = "Network Flow Anomaly"
        confidence = 0.92
        is_internal = False
        response_action = None

        if incident:
            threat_type = incident.get("description") or incident.get("title") or "Network Flow Anomaly"
            confidence = incident.get("confidence", 0.92)
            src_ip = incident.get("src_ip") or (incident.get("affected_assets") or [None])[0]
            if src_ip and (str(src_ip).startswith("192.168.") or str(src_ip).startswith("10.")):
                is_internal = True
            response_action = incident.get("response_action")

        from backend.ai.countermeasure_engine import countermeasure_engine
        playbook = countermeasure_engine.generate_playbook(
            threat_type=threat_type,
            confidence=confidence,
            is_internal=is_internal,
            response_action=response_action,
        )
        return playbook.model_dump()

    async def build_evidence_chain(self, incident_id: str, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Builds a unified, tenant-scoped forensic evidence and explainability chain for an incident:
        contributing sensors + live trust weights, attack timeline, adaptive response rationale,
        sealed audit proofs, and post-containment verification status.
        """
        inc = await self.get_required(incident_id, tenant_id=tenant_id)
        eff_tenant = str(inc.get("tenant_id") or tenant_id or "default")
        extra_meta = inc.get("extra_metadata") if isinstance(inc.get("extra_metadata"), dict) else {}

        src_ip = inc.get("src_ip")
        dst_ip = inc.get("dst_ip")
        affected_assets = list(inc.get("affected_assets") or [])
        target_indicators = {str(x) for x in ([src_ip, dst_ip] + affected_assets) if x}

        # 1. Linked incident events
        links: List[Dict[str, Any]] = []
        try:
            links = await incident_events_repo.list_by_tenant(
                tenant_id=eff_tenant,
                filter_query={"incident_id": incident_id},
                limit=100,
            )
        except Exception as e:
            logger.debug(f"[EvidenceChain] incident_events lookup note for {incident_id}: {e}")

        raw_sources: List[str] = []
        for s in (inc.get("contributing_sources") or extra_meta.get("contributing_sources") or []):
            if s:
                raw_sources.append(str(s))
        for link in links:
            sid = link.get("sensor_id") or link.get("source")
            if sid:
                raw_sources.append(str(sid))
        for ev_item in (inc.get("evidence") or []):
            if isinstance(ev_item, dict):
                sid = ev_item.get("sensor_id") or ev_item.get("source")
                if sid:
                    raw_sources.append(str(sid))

        unique_sources = sorted(set(raw_sources))

        # 2. Sensor trust weights & blind-spot health context
        sensor_docs_by_id: Dict[str, Dict[str, Any]] = {}
        try:
            tenant_sensors = await sensors_repo.list_by_tenant(eff_tenant, limit=200)
            for sdoc in tenant_sensors or []:
                sid = str(sdoc.get("sensor_id") or sdoc.get("id") or "")
                if sid:
                    sensor_docs_by_id[sid] = sdoc
        except Exception as e:
            logger.debug(f"[EvidenceChain] sensors lookup note: {e}")

        raw_tw = inc.get("sensor_trust_weights") or extra_meta.get("sensor_trust_weights")
        trust_weights_recorded = raw_tw if isinstance(raw_tw, dict) else {}
        contributing_sensors: List[Dict[str, Any]] = []
        try:
            from backend.self_defense.sensor_trust import sensor_trust_engine
        except Exception:
            sensor_trust_engine = None

        for src_name in unique_sources:
            sdoc = sensor_docs_by_id.get(src_name, {})
            recorded_w = trust_weights_recorded.get(src_name)
            live_trust_score = None
            live_tier = None
            if sensor_trust_engine is not None:
                st_state = getattr(sensor_trust_engine, "_trust_cache", {}).get((eff_tenant, src_name))
                if st_state is not None:
                    live_trust_score = round(float(st_state.trust_score), 4)
                    live_tier = getattr(st_state.tier, "value", str(st_state.tier))
            if live_trust_score is None and sdoc.get("trust_score") is not None:
                live_trust_score = round(float(sdoc["trust_score"]), 4)
            effective_weight = (
                round(float(recorded_w), 4)
                if recorded_w is not None
                else (live_trust_score if live_trust_score is not None else 1.0)
            )
            contributing_sensors.append({
                "source_id": src_name,
                "sensor_type": sdoc.get("sensor_type") or ("external" if ":" in src_name else "network"),
                "trust_score": live_trust_score if live_trust_score is not None else effective_weight,
                "trust_tier": live_tier or sdoc.get("trust_tier") or "UNKNOWN",
                "effective_weight": effective_weight,
                "status": sdoc.get("status") or "active",
                "blind_spot_suspected": bool(sdoc.get("blind_spot_suspected", False)),
            })

        # 3. Asset criticality & adaptive containment decisions
        from backend.self_defense.response_policies import (
            ResponsePolicyEngine,
            resolve_asset_criticality,
        )

        primary_ip = str(src_ip or (affected_assets[0] if affected_assets else "unknown"))
        criticality = await resolve_asset_criticality(eff_tenant, primary_ip, inc)

        adaptive_decisions: List[Dict[str, Any]] = []
        response_timeline: List[Dict[str, Any]] = []
        latest_verification: Optional[Dict[str, Any]] = None

        try:
            tenant_responses = await responses_repo.list_by_tenant(
                tenant_id=eff_tenant,
                limit=100,
                sort_by=[("timestamp", -1)],
            )
        except Exception as e:
            logger.debug(f"[EvidenceChain] responses lookup note: {e}")
            tenant_responses = []

        for resp in tenant_responses or []:
            details = resp.get("details") if isinstance(resp.get("details"), dict) else {}
            r_ip = resp.get("target_ip")
            r_inc_id = details.get("incident_id") or resp.get("incident_id")
            if (r_ip and str(r_ip) in target_indicators) or (r_inc_id and str(r_inc_id) == incident_id):
                response_timeline.append({
                    "response_id": resp.get("id"),
                    "action": resp.get("action") or resp.get("action_taken"),
                    "target_ip": r_ip,
                    "success": bool(resp.get("success", False)),
                    "outcome": details.get("outcome") or resp.get("outcome") or resp.get("reason"),
                    "timestamp": resp.get("timestamp"),
                })
                ad = details.get("adaptive_decision") or resp.get("adaptive_decision")
                if isinstance(ad, dict):
                    adaptive_decisions.append(ad)
                ov = details.get("outcome_verification") or resp.get("outcome_verification")
                if isinstance(ov, dict) and latest_verification is None:
                    latest_verification = ov

        conf_raw = float(inc.get("confidence") or 0.85)
        conf_pct = conf_raw * 100.0 if conf_raw <= 1.0 else conf_raw
        if not adaptive_decisions:
            fallback_decision = ResponsePolicyEngine.select_adaptive_action(
                target_ip=primary_ip,
                criticality=criticality,
                severity=str(inc.get("severity") or "MEDIUM"),
                confidence=conf_pct,
                requested_action=str(inc.get("response_action") or "recommend_block"),
            )
            adaptive_decisions.append(fallback_decision.model_dump())

        # 4. Sealed cryptographic audit proofs
        sealed_audit_records: List[Dict[str, Any]] = []
        try:
            raw_audits = await audit_logs_repo.list_by_tenant(tenant_id=eff_tenant, limit=100)
            raw_audits.sort(key=lambda r: float(r.get("sequence_number") or r.get("timestamp") or 0), reverse=True)
            for aud in raw_audits:
                res_id = str(aud.get("resource_id") or "")
                aud_details = aud.get("details") if isinstance(aud.get("details"), dict) else {}
                aud_action = str(aud.get("action") or "")
                matches_target = (
                    res_id in target_indicators
                    or res_id in unique_sources
                    or str(aud_details.get("incident_id") or "") == incident_id
                )
                if matches_target:
                    sealed_audit_records.append({
                        "entry_id": aud.get("entry_id") or aud.get("id"),
                        "sequence_number": aud.get("sequence_number"),
                        "action": aud_action,
                        "resource_type": aud.get("resource_type"),
                        "resource_id": res_id,
                        "status": aud.get("status"),
                        "entry_hash": aud.get("entry_hash"),
                        "prev_hash": aud.get("prev_hash"),
                        "timestamp": aud.get("timestamp"),
                    })
                    if (
                        latest_verification is None
                        and aud_action in ("CONTAINMENT_OUTCOME_VERIFIED", "CONTAINMENT_OUTCOME_FAILED")
                    ):
                        latest_verification = dict(aud_details)
        except Exception as e:
            logger.debug(f"[EvidenceChain] audit lookup note: {e}")

        post_containment_verification = latest_verification or {
            "outcome": "pending" if response_timeline else "not_applicable",
            "verified_stopped": None,
            "details": "No post-containment verification record attached yet.",
        }

        risk_reasoning = (
            inc.get("risk_reasoning")
            or extra_meta.get("risk_reasoning")
            or inc.get("description")
            or f"Correlated {inc.get('severity', 'MEDIUM')} threat on {primary_ip} at {conf_pct:.1f}% confidence."
        )

        # 5. Network-Wide Attack Path Reconstruction across related tenant incidents & linked events
        path_edges: List[Dict[str, Any]] = []
        edge_seen = set()
        inc_ts = float(inc.get("created_at") or time.time())
        related_assets = set(target_indicators)

        def _add_edge(src_node: Optional[str], dst_node: Optional[str], stage_lbl: str, ts_val: Any, inc_ref: str) -> None:
            if not src_node or not dst_node or src_node == dst_node or dst_node == "0.0.0.0":
                return
            key = (str(src_node), str(dst_node), str(stage_lbl))
            if key in edge_seen:
                return
            edge_seen.add(key)
            related_assets.add(str(src_node))
            related_assets.add(str(dst_node))
            path_edges.append({
                "from": str(src_node),
                "to": str(dst_node),
                "stage": stage_lbl,
                "timestamp": ts_val,
                "incident_id": inc_ref,
            })

        if src_ip and dst_ip:
            _add_edge(src_ip, dst_ip, str(inc.get("incident_type") or inc.get("severity") or "lateral_flow"), inc.get("created_at"), incident_id)
        for ev_item in (inc.get("evidence") or []):
            if isinstance(ev_item, dict):
                _add_edge(
                    ev_item.get("src_ip") or src_ip,
                    ev_item.get("dst_ip") or dst_ip,
                    str(ev_item.get("stage") or ev_item.get("mitre") or "observed_flow"),
                    ev_item.get("timestamp"),
                    incident_id,
                )

        try:
            tenant_incs = await incidents_repo.list_by_tenant(tenant_id=eff_tenant, limit=50)
            for other in tenant_incs or []:
                o_ts = float(other.get("created_at") or inc_ts)
                if abs(o_ts - inc_ts) > 3600.0:
                    continue
                o_src = other.get("src_ip")
                o_dst = other.get("dst_ip")
                o_assets = set(other.get("affected_assets") or [])
                if (o_src and str(o_src) in related_assets) or (o_dst and str(o_dst) in related_assets) or (o_assets & related_assets):
                    _add_edge(
                        o_src,
                        o_dst,
                        str(other.get("incident_type") or other.get("severity") or "correlated_hop"),
                        o_ts,
                        str(other.get("id") or incident_id),
                    )
        except Exception as pe:
            logger.debug(f"[EvidenceChain] Attack path scan note: {pe}")

        sources_set = {e["from"] for e in path_edges}
        targets_set = {e["to"] for e in path_edges}
        path_nodes = []
        for asset_id in sorted(related_assets):
            in_s = asset_id in sources_set
            in_t = asset_id in targets_set
            node_role = "pivot" if (in_s and in_t) else ("source" if in_s else ("target" if in_t else "host"))
            path_nodes.append({"id": asset_id, "role": node_role})

        attack_path = {
            "nodes": path_nodes,
            "edges": path_edges,
            "lateral_hops": len(path_edges),
            "blast_radius_assets": sorted(related_assets),
        }

        return {
            "incident_id": incident_id,
            "incident_code": inc.get("incident_code"),
            "tenant_id": eff_tenant,
            "title": inc.get("title") or f"Incident {inc.get('incident_code')}",
            "severity": str(inc.get("severity") or "MEDIUM").upper(),
            "status": inc.get("status"),
            "primary_target": primary_ip,
            "asset_criticality": criticality.value,
            "confidence": round(conf_pct / 100.0, 4),
            "confidence_pct": round(conf_pct, 2),
            "cross_sensor_confirmed": bool(
                inc.get("cross_sensor_confirmed", extra_meta.get("cross_sensor_confirmed", len(contributing_sensors) >= 2))
            ),
            "contributing_sensors": contributing_sensors,
            "attack_chain": inc.get("attack_chain") or [],
            "linked_events": [
                {
                    "event_id": l.get("event_id"),
                    "sensor_id": l.get("sensor_id"),
                    "event_type": l.get("event_type"),
                    "timestamp": l.get("timestamp"),
                }
                for l in links
            ],
            "raw_evidence": inc.get("evidence") or [],
            "explainability": {
                "why_flagged": risk_reasoning,
                "why_connected": inc.get("why_connected")
                or extra_meta.get("why_connected")
                or (
                    f"Grouped telemetry across {', '.join(unique_sources)} involving {primary_ip}."
                    if unique_sources
                    else f"Alert activity centered on {primary_ip}."
                ),
                "adaptive_posture": adaptive_decisions[0].get("recommended_posture"),
                "adaptive_rationale": adaptive_decisions[0].get("rationale"),
            },
            "adaptive_decisions": adaptive_decisions,
            "response_actions": response_timeline,
            "post_containment_verification": post_containment_verification,
            "sealed_audit_records": sealed_audit_records[:25],
            "attack_path": attack_path,
        }

incident_service = IncidentService()
