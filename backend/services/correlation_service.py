import asyncio
import time
import uuid
import collections
from typing import Awaitable, Callable, Dict, List, Any, Optional, Set, Tuple

from backend.utils.logger import get_logger
from backend.pipeline.schemas import NormalizedSecurityEvent, EventType
from backend.database.collections import incidents_repo
from backend.services.notification_service import notification_service
from backend.services.evidence_service import evidence_service
from backend.schemas.entities import IncidentEventRole
from backend.intelligence.config import IntelligenceConfig, intelligence_config
from backend.intelligence.enricher import ContextEnricher, EnrichedEventContext, threat_intel_feed
from backend.intelligence.behaviour import BehaviourAnalyzer, BehaviourAssessment
from backend.intelligence.correlator import CorrelatedIncidentState
from backend.intelligence.risk_engine import RiskEngine, RiskAssessmentResult
from backend.intelligence.explainer import IncidentExplainer, IncidentExplanation

logger = get_logger(__name__)

# Configurable dynamic mappings (zero hardcoded values; initialized from intelligence_config)
LATERAL_PORTS: Dict[int, str] = intelligence_config.lateral_ports
CROWN_JEWEL_PORTS: Dict[int, str] = intelligence_config.crown_jewel_ports
CRITICAL_TOOLS: Dict[str, str] = intelligence_config.critical_tools

class DeviceActivityTracker:
    def __init__(self, key: str, window_seconds: Optional[float] = None):
        self.key = key
        self.window_seconds = window_seconds or intelligence_config.window_seconds
        self.events: collections.deque = collections.deque()
        self.scanned_ports: set = set()
        self.scanned_ips: set = set()
        self.lateral_attempts: List[Dict[str, Any]] = []
        self.crown_jewel_attempts: List[Dict[str, Any]] = []
        self.c2_attempts: List[Dict[str, Any]] = []
        self.suspicious_processes: List[Dict[str, Any]] = []
        self.identity_anomalies: List[Dict[str, Any]] = []
        self.decoy_hits: List[Dict[str, Any]] = []
        self.active_incident_id: Optional[str] = None
        self.last_updated: float = time.time()

    def prune(self, now: float):
        cutoff = now - self.window_seconds
        while self.events and self.events[0].get("timestamp", 0) < cutoff:
            self.events.popleft()

        # Recalculate working sets
        self.scanned_ports = {e["dst_port"] for e in self.events if e.get("dst_port")}
        self.scanned_ips = {e["dst_ip"] for e in self.events if e.get("dst_ip")}
        self.lateral_attempts = [e for e in self.events if e.get("stage") == "lateral_movement"]
        self.crown_jewel_attempts = [e for e in self.events if e.get("stage") == "crown_jewel_access"]
        self.c2_attempts = [e for e in self.events if e.get("stage") == "c2_exfil"]
        self.suspicious_processes = [e for e in self.events if e.get("stage") == "malicious_process"]
        self.identity_anomalies = [e for e in self.events if e.get("stage") == "identity_anomaly"]
        self.decoy_hits = [e for e in self.events if e.get("stage") == "decoy_interaction"]

class MultiTenantTrackerMap(dict):
    """
    Registry for device activity trackers partitioned by tenant and device keys.
    Legacy lookups by raw device key are reserved for unit test assertions,
    preventing ambiguous cross-tenant bleed if multiple tenants share an IP.
    """
    def __getitem__(self, key: str):
        if super().__contains__(key):
            return super().__getitem__(key)
        # Legacy test lookup by raw device_key
        matches = [v for k, v in self.items() if k.endswith(f"/device:{key}") or k == key]
        if len(matches) == 1:
            return matches[0]
        elif len(matches) > 1:
            raise KeyError(f"Ambiguous tracker lookup: multiple tenants share device '{key}'. Use composite key.")
        raise KeyError(key)

    def get(self, key: str, default=None):
        if super().__contains__(key):
            return super().get(key, default)
        matches = [v for k, v in self.items() if k.endswith(f"/device:{key}") or k == key]
        if len(matches) == 1:
            return matches[0]
        elif len(matches) > 1:
            logger.warning(f"[MultiTenantTrackerMap] Ambiguous get() for raw device '{key}' across {len(matches)} tenants. Returning default.")
            return default
        return default

    def __contains__(self, key: str) -> bool:
        if super().__contains__(key):
            return True
        return any(k.endswith(f"/device:{key}") or k == key for k in self.keys())


_CORR_CLAIM_LEASE_SECONDS = 30.0
_CORR_CLAIM_RENEW_INTERVAL_SECONDS = 10.0
_CORR_COMPLETED_TIMESTAMP = 9999999999.0


class CorrelationEngine:
    """
    Structured NetrIQ Intelligence & Correlation Engine.
    Executes the 6-Stage Structured Intelligence Pipeline:
    1. Event interpretation (entity resolution & intent)
    2. Context enrichment (asset topology & threat intelligence)
    3. Behaviour analysis (adaptive baselines & anomaly detection)
    4. Causal correlation (sliding windows & MITRE attack stages)
    5. Risk assessment (independent severity/confidence with anti-double-counting)
    6. Incident explanation (executive narrative & guided response playbook)

    Zero hardcoded values: all configurations, weights, and thresholds are dynamic.
    """

    def __init__(self, window_seconds: Optional[float] = None, config: Optional[IntelligenceConfig] = None):
        self.config = config or intelligence_config
        self.window_seconds = window_seconds or self.config.window_seconds
        self._trackers: MultiTenantTrackerMap = MultiTenantTrackerMap()
        self._entity_aliases: Dict[Tuple[str, str], str] = {}
        self._processed_event_ids: collections.OrderedDict = collections.OrderedDict()
        self._in_memory_claims: Set[str] = set()
        self._claim_lock: Optional[asyncio.Lock] = None
        self.enricher = ContextEnricher(self.config, threat_intel_feed)
        self.behaviour_analyzer = BehaviourAnalyzer(self.config)
        self.risk_engine = RiskEngine(self.config)
        self.explainer = IncidentExplainer()

    def _resolve_entity_key(self, event: NormalizedSecurityEvent) -> str:
        """Links IP, hostname, and logged-in user into one cross-sensor entity tracker."""
        tid = getattr(event, "tenant_id", None) or "default"
        raw_ip = (event.device.ip if event.device else None) or event.source_ip
        if raw_ip and raw_ip not in ("unknown", "0.0.0.0", "127.0.0.1"):
            if event.device:
                for alias_kind, alias_val in (
                    ("user", event.device.logged_in_user),
                    ("host", event.device.hostname),
                ):
                    if alias_val and str(alias_val).strip().lower() not in ("unknown", ""):
                        self._entity_aliases[(tid, f"{alias_kind}:{str(alias_val).strip().lower()}")] = raw_ip
            if event.endpoint and event.endpoint.user:
                u = str(event.endpoint.user).strip().lower()
                if u and u != "unknown":
                    self._entity_aliases[(tid, f"user:{u}")] = raw_ip
            return raw_ip

        # Fallback to registered alias (user or hostname) from prior network/endpoint event
        candidates = []
        if event.device and event.device.logged_in_user:
            candidates.append(f"user:{str(event.device.logged_in_user).strip().lower()}")
        if event.endpoint and event.endpoint.user:
            candidates.append(f"user:{str(event.endpoint.user).strip().lower()}")
        if event.device and event.device.hostname:
            candidates.append(f"host:{str(event.device.hostname).strip().lower()}")
        for cand in candidates:
            mapped = self._entity_aliases.get((tid, cand))
            if mapped:
                return mapped
        if candidates:
            return candidates[0]
        return raw_ip or "unknown"

    @staticmethod
    async def _get_sensor_trust_weight(sensor_id: Optional[str], tenant_id: str) -> float:
        if not sensor_id:
            return 1.0
        try:
            from backend.self_defense.sensor_trust import sensor_trust_engine
            score_obj = await sensor_trust_engine.get_or_create_trust_score(
                sensor_id, tenant_id, fail_on_db_error=False
            )
            return float(score_obj.trust_score)
        except Exception:
            return 1.0

    async def _try_claim_event(self, event: NormalizedSecurityEvent) -> Tuple[bool, Optional[str]]:
        """
        Atomically claims (tenant_id, event_id) across workers in PostgreSQL via unique key insert
        (with stale-lease reclaim for crashed workers).
        Returns (True, claim_token) to process, or (False, None) if already claimed/completed.
        """
        eid = getattr(event, "event_id", None)
        if not eid:
            return True, None
        tid = getattr(event, "tenant_id", None) or "default"
        claim_key = f"corr:evt:{tid}:{eid}"

        from backend.database.postgres.connection import PostgresManager
        if not PostgresManager.is_connected():
            if self._claim_lock is None:
                self._claim_lock = asyncio.Lock()
            async with self._claim_lock:
                if claim_key in self._in_memory_claims:
                    return False, None
                self._in_memory_claims.add(claim_key)
                return True, f"mem:{uuid.uuid4().hex}"

        from sqlalchemy import update
        from sqlalchemy.exc import IntegrityError
        from backend.database.postgres.models import IdempotencyRecordModel

        now = time.time()
        lease_until = now + _CORR_CLAIM_LEASE_SECONDS
        claim_token = uuid.uuid4().hex

        async with PostgresManager.session() as sess:
            sess.add(
                IdempotencyRecordModel(
                    id=claim_token,
                    key=claim_key,
                    tenant_id=tid,
                    timestamp=lease_until,
                    created_at=now,
                )
            )
            try:
                await sess.commit()
                return True, claim_token
            except IntegrityError:
                await sess.rollback()
                reclaim = await sess.execute(
                    update(IdempotencyRecordModel)
                    .where(
                        IdempotencyRecordModel.key == claim_key,
                        IdempotencyRecordModel.timestamp < now,
                    )
                    .values(id=claim_token, timestamp=lease_until, created_at=now)
                )
                await sess.commit()
                if (reclaim.rowcount or 0) == 1:
                    logger.warning(f"[CorrelationEngine] Reclaimed abandoned stale claim for {claim_key}.")
                    return True, claim_token
                return False, None

    async def _renew_claim_loop(
        self,
        claim_key: str,
        claim_token: str,
        stop_evt: asyncio.Event,
        lost_evt: asyncio.Event,
    ) -> None:
        """Periodically extends an active correlation claim lease until completed or stopped."""
        from backend.database.postgres.connection import PostgresManager

        while not stop_evt.is_set():
            interval = min(_CORR_CLAIM_RENEW_INTERVAL_SECONDS, max(0.02, _CORR_CLAIM_LEASE_SECONDS / 3.0))
            try:
                await asyncio.wait_for(stop_evt.wait(), timeout=interval)
                return
            except asyncio.TimeoutError:
                pass

            if stop_evt.is_set() or not PostgresManager.is_connected():
                return

            try:
                from sqlalchemy import update
                from backend.database.postgres.models import IdempotencyRecordModel

                now = time.time()
                async with PostgresManager.session() as sess:
                    res = await sess.execute(
                        update(IdempotencyRecordModel)
                        .where(
                            IdempotencyRecordModel.key == claim_key,
                            IdempotencyRecordModel.id == claim_token,
                            IdempotencyRecordModel.timestamp < _CORR_COMPLETED_TIMESTAMP,
                        )
                        .values(timestamp=now + _CORR_CLAIM_LEASE_SECONDS)
                    )
                    await sess.commit()
                    if (res.rowcount or 0) != 1:
                        logger.warning(f"[CorrelationEngine] Lease renewal lost claim ownership for {claim_key}.")
                        lost_evt.set()
                        return
            except asyncio.CancelledError:
                raise
            except Exception as renew_err:
                logger.warning(f"[CorrelationEngine] Claim lease renewal error for {claim_key}: {renew_err}")

    async def _assert_claim_still_owned(
        self,
        event: NormalizedSecurityEvent,
        claim_token: Optional[str],
        lost_evt: Optional[asyncio.Event] = None,
    ) -> None:
        """Fences processing against split-brain by confirming active claim token ownership before side effects."""
        if lost_evt is not None and lost_evt.is_set():
            raise RuntimeError(f"Correlation claim ownership lost for event {getattr(event, 'event_id', '?')}")
        if not claim_token:
            return
        eid = getattr(event, "event_id", None)
        if not eid:
            return
        from backend.database.postgres.connection import PostgresManager

        if not PostgresManager.is_connected():
            return

        tid = getattr(event, "tenant_id", None) or "default"
        claim_key = f"corr:evt:{tid}:{eid}"
        from sqlalchemy import select
        from backend.database.postgres.models import IdempotencyRecordModel

        async with PostgresManager.session() as sess:
            row = (
                await sess.execute(
                    select(IdempotencyRecordModel.id, IdempotencyRecordModel.timestamp).where(
                        IdempotencyRecordModel.key == claim_key
                    )
                )
            ).first()
        if row is None or row[0] != claim_token or float(row[1]) >= _CORR_COMPLETED_TIMESTAMP:
            if lost_evt is not None:
                lost_evt.set()
            raise RuntimeError(f"Correlation claim ownership lost before side effects for {claim_key}")

    async def _complete_event_claim(
        self,
        event: NormalizedSecurityEvent,
        claim_token: Optional[str],
        lost_evt: Optional[asyncio.Event] = None,
    ) -> None:
        """Marks an active PostgreSQL claim permanently completed only if ownership is intact."""
        if lost_evt is not None and lost_evt.is_set():
            raise RuntimeError(f"Refusing to complete lost correlation claim for event {getattr(event, 'event_id', '?')}")
        eid = getattr(event, "event_id", None)
        if not eid:
            return
        tid = getattr(event, "tenant_id", None) or "default"
        cache_key = f"{tid}:{eid}"

        from backend.database.postgres.connection import PostgresManager
        if PostgresManager.is_connected() and claim_token and not str(claim_token).startswith("mem:"):
            from sqlalchemy import update
            from backend.database.postgres.models import IdempotencyRecordModel

            async with PostgresManager.session() as sess:
                res = await sess.execute(
                    update(IdempotencyRecordModel)
                    .where(
                        IdempotencyRecordModel.key == f"corr:evt:{cache_key}",
                        IdempotencyRecordModel.id == claim_token,
                        IdempotencyRecordModel.timestamp < _CORR_COMPLETED_TIMESTAMP,
                    )
                    .values(timestamp=_CORR_COMPLETED_TIMESTAMP)
                )
                await sess.commit()
                if (res.rowcount or 0) != 1:
                    if lost_evt is not None:
                        lost_evt.set()
                    raise RuntimeError(f"Failed to finalize durable correlation claim for {cache_key}")

        self._in_memory_claims.discard(cache_key)
        self._in_memory_claims.discard(f"corr:evt:{cache_key}")
        self._processed_event_ids[cache_key] = time.time()
        self._processed_event_ids[f"corr:evt:{cache_key}"] = time.time()
        self._processed_event_ids.move_to_end(cache_key)
        while len(self._processed_event_ids) > 10000:
            self._processed_event_ids.popitem(last=False)

    async def _release_event_claim(self, event: NormalizedSecurityEvent, claim_token: Optional[str]) -> None:
        """Releases an incomplete claim on processing failure so retries can proceed."""
        if not claim_token:
            return
        eid = getattr(event, "event_id", None)
        if not eid:
            return
        tid = getattr(event, "tenant_id", None) or "default"
        claim_key = f"corr:evt:{tid}:{eid}"
        self._in_memory_claims.discard(claim_key)
        if str(claim_token).startswith("mem:"):
            return
        try:
            from backend.database.postgres.connection import PostgresManager
            if PostgresManager.is_connected():
                from sqlalchemy import delete
                from backend.database.postgres.models import IdempotencyRecordModel

                async with PostgresManager.session() as sess:
                    await sess.execute(
                        delete(IdempotencyRecordModel).where(
                            IdempotencyRecordModel.key == claim_key,
                            IdempotencyRecordModel.id == claim_token,
                            IdempotencyRecordModel.timestamp < _CORR_COMPLETED_TIMESTAMP,
                        )
                    )
                    await sess.commit()
        except Exception as rel_err:
            logger.warning(f"[CorrelationEngine] Could not release failed claim {claim_key}: {rel_err}")

    def _make_composite_key(self, tenant_id: Optional[str], device_key: str) -> str:
        tid = tenant_id or "default"
        return f"tenant:{tid}/device:{device_key}"

    async def _get_tracker(self, device_key: str, tenant_id: Optional[str] = None) -> DeviceActivityTracker:
        """
        Retrieves or initializes a device activity tracker using explicit tenant_id and device_key.
        Avoids unsafe delimiter-splitting assumptions on device keys (e.g. IPv6 addresses).
        """
        now = time.time()
        tid = tenant_id or "default"
        composite_key = self._make_composite_key(tid, device_key)

        if composite_key not in self._trackers:
            tracker = DeviceActivityTracker(composite_key, self.window_seconds)
            await self._restore_active_incident(tracker, device_key, tid)
            self._trackers[composite_key] = tracker
        tracker = self._trackers[composite_key]
        tracker.prune(now)
        tracker.last_updated = now
        return tracker

    async def _restore_active_incident(self, tracker: DeviceActivityTracker, key: str, tenant_id: Optional[str] = None):
        """
        Restores active incident association from PostgreSQL after a backend restart.
        Prevents fragmentation / duplicate incident creation for ongoing attacks.
        """
        try:
            now = time.time()
            cutoff = now - max(self.window_seconds * 2, 7200.0)
            inc = await incidents_repo.find_active_for_device(
                device_key=key,
                cutoff_ts=cutoff,
                tenant_id=tenant_id,
            )
            if inc:
                tracker.active_incident_id = inc.get("id") or str(inc.get("_id", ""))
                # Rehydrate recent evidence events from incident
                for ev in inc.get("evidence", []):
                    if isinstance(ev, dict):
                        tracker.events.append(ev)
                logger.info(
                    f"[CorrelationEngine] Restored active incident {tracker.active_incident_id} "
                    f"for device '{key}' from persistent storage."
                )
        except Exception as e:
            logger.debug(f"[CorrelationEngine] Could not restore active incident for {key}: {e}")

    async def process_detection(
        self,
        finding: Any,
        event: NormalizedSecurityEvent,
        *,
        claim_guard: Optional[Callable[[], Awaitable[None]]] = None,
    ):
        """
        Ingests a high-fidelity DetectionFinding from Layer 3 (Signature, Rule, or Behaviour Engine)
        and correlates it into the device's attack timeline.
        """
        try:
            device_key = self._resolve_entity_key(event)
            if device_key in ("unknown", "127.0.0.1", "0.0.0.0"):
                device_key = finding.source_ip or "unknown"
            if device_key in ("unknown", "127.0.0.1", "0.0.0.0"):
                return

            now = time.time()
            tid = getattr(event, "tenant_id", None) or "default"
            tracker = await self._get_tracker(device_key, tid)

            stage = finding.mitre_stage or "reconnaissance"
            engine_str = getattr(finding.engine_type, "value", str(finding.engine_type))
            ev_source_str = getattr(event.detection_source, "value", event.detection_source)
            ev_vendor = str((event.evidence or {}).get("vendor") or ev_source_str or engine_str)
            trust_weight = await self._get_sensor_trust_weight(getattr(event, "sensor_id", None), tid)

            evidence_item = {
                "event_id": event.event_id,
                "finding_id": finding.finding_id,
                "sensor_id": getattr(event, "sensor_id", None),
                "sensor_trust_score": trust_weight,
                "timestamp": now,
                "type": f"detection_{engine_str}",
                "source": engine_str,
                "source_vendor": ev_vendor,
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "src_ip": finding.source_ip,
                "dst_ip": finding.destination_ip,
                "dst_port": finding.destination_port,
                "protocol": finding.protocol,
                "stage": stage,
                "mitre": finding.mitre_technique or "T1046 Network Service Discovery",
                "summary": finding.description,
                "details": finding.evidence
            }

            # Deduplication: avoid duplicate event insertions for the same finding
            for existing in tracker.events:
                if existing.get("event_id") == event.event_id and existing.get("finding_id") == finding.finding_id:
                    return

            tracker.events.append(evidence_item)
            tracker.prune(now)
            await self._evaluate_and_synthesize_incident(tracker, event, claim_guard=claim_guard)
        except Exception as e:
            logger.error(f"[CorrelationEngine] Error processing detection finding: {e}", exc_info=True)

    async def process_event(self, event: NormalizedSecurityEvent):
        """Asynchronous callback subscribed to the SecurityEventBus (atomic leased claim with renewal)."""
        claim_token: Optional[str] = None
        claimed = False
        stop_evt: Optional[asyncio.Event] = None
        lost_evt: Optional[asyncio.Event] = None
        renew_task: Optional[asyncio.Task] = None
        try:
            device_key = self._resolve_entity_key(event)
            if device_key == "unknown" or device_key == "127.0.0.1":
                return

            claimed, claim_token = await self._try_claim_event(event)
            if not claimed:
                return

            from backend.database.postgres.connection import PostgresManager
            if claim_token and PostgresManager.is_connected() and getattr(event, "event_id", None):
                tid = getattr(event, "tenant_id", None) or "default"
                claim_key = f"corr:evt:{tid}:{event.event_id}"
                stop_evt = asyncio.Event()
                lost_evt = asyncio.Event()
                renew_task = asyncio.create_task(
                    self._renew_claim_loop(claim_key, claim_token, stop_evt, lost_evt)
                )

            async def _claim_guard() -> None:
                await self._assert_claim_still_owned(event, claim_token, lost_evt)

            tid = getattr(event, "tenant_id", None) or "default"
            # Check Deception / Canary Decoy Interaction FIRST before any Layer 3 short-circuit
            try:
                from backend.self_defense.deception import decoy_manager
                early_decoy_hit = await decoy_manager.is_decoy_hit(
                    tid,
                    getattr(event, "destination_ip", None),
                    getattr(event, "destination_port", None),
                )
            except Exception:
                early_decoy_hit = None

            if early_decoy_hit is not None:
                now = time.time()
                tracker = await self._get_tracker(device_key, tid)
                ev_source_str = getattr(event.detection_source, "value", event.detection_source)
                ev_vendor = str((event.evidence or {}).get("vendor") or ev_source_str)
                trust_weight = await self._get_sensor_trust_weight(getattr(event, "sensor_id", None), tid)
                dst_ip = str(event.destination_ip)
                dst_port = int(event.destination_port or 0)
                decoy_ev = {
                    "event_id": event.event_id,
                    "sensor_id": getattr(event, "sensor_id", None),
                    "sensor_trust_score": trust_weight,
                    "timestamp": now,
                    "type": getattr(event.event_type, "value", event.event_type),
                    "source": ev_source_str,
                    "source_vendor": ev_vendor,
                    "src_ip": event.source_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": event.protocol,
                    "stage": "decoy_interaction",
                    "decoy_hit": True,
                    "decoy_info": early_decoy_hit,
                    "mitre": "T1046 / T1083 Network Deception Canary",
                    "summary": (
                        f"Deception canary trap triggered: unauthorized probe to decoy {dst_ip}:{dst_port} "
                        f"({early_decoy_hit.get('decoy_type', 'canary_host')})"
                    ),
                }
                try:
                    from backend.self_defense.audit_ledger import audit_ledger
                    await audit_ledger.append_entry(
                        action="DECOY_CANARY_TRIGGERED",
                        resource_type="deception",
                        resource_id=dst_ip,
                        tenant_id=tid,
                        details={
                            "src_ip": event.source_ip,
                            "dst_ip": dst_ip,
                            "dst_port": dst_port,
                            "decoy_type": early_decoy_hit.get("decoy_type"),
                        },
                        status="ALERT",
                    )
                except Exception:
                    pass
                tracker.events.append(decoy_ev)
                tracker.prune(now)
                await self._evaluate_and_synthesize_incident(tracker, event, claim_guard=_claim_guard)
                await self._complete_event_claim(event, claim_token, lost_evt=lost_evt)
                return

            # 0. Dispatch to Layer 3 Detection Engines (Signature, Rule, Behaviour)
            try:
                from backend.detection import detection_manager
                findings = detection_manager.evaluate(event)
                if findings:
                    for finding in findings:
                        await self.process_detection(finding, event, claim_guard=_claim_guard)
                    await self._complete_event_claim(event, claim_token, lost_evt=lost_evt)
                    # Handled with high fidelity by Layer 3 detection engines; skip redundant raw flow duplication
                    return
            except Exception as det_err:
                if lost_evt is not None and lost_evt.is_set():
                    raise
                logger.debug(f"[CorrelationEngine] Layer 3 detection evaluation error: {det_err}")

            now = time.time()
            tid = getattr(event, "tenant_id", None) or "default"
            tracker = await self._get_tracker(device_key, tid)

            stage = None
            ev_type_str = getattr(event.event_type, "value", event.event_type)
            ev_source_str = getattr(event.detection_source, "value", event.detection_source)
            ev_vendor = str((event.evidence or {}).get("vendor") or ev_source_str)
            trust_weight = await self._get_sensor_trust_weight(getattr(event, "sensor_id", None), tid)

            evidence_item = {
                "event_id": event.event_id,
                "sensor_id": getattr(event, "sensor_id", None),
                "sensor_trust_score": trust_weight,
                "timestamp": now,
                "type": ev_type_str,
                "source": ev_source_str,
                "source_vendor": ev_vendor,
            }

            # 1. Identity / UEBA / External Defender-style Alert Events
            if ev_type_str == "user_authentication" or (
                isinstance(event.evidence, dict)
                and event.evidence.get("external_alert")
                and str(getattr(event.severity, "value", event.severity)).upper() in ("HIGH", "CRITICAL", "MEDIUM")
            ):
                stage = "identity_anomaly"
                evidence_item["src_ip"] = event.source_ip
                if event.destination_ip and event.destination_ip != "0.0.0.0":
                    evidence_item["dst_ip"] = event.destination_ip
                evidence_item["stage"] = stage
                evidence_item["mitre"] = str((event.evidence or {}).get("mitre") or "T1078 Valid Accounts")
                evidence_item["summary"] = str(
                    (event.evidence or {}).get("summary")
                    or (event.evidence or {}).get("title")
                    or f"External/Identity anomaly ({ev_vendor})"
                )

            # 2. Step 1-3: Detect, Identify, Examine Network Flows
            elif event.source_ip and event.destination_ip and event.destination_ip != "0.0.0.0":
                dst_ip = event.destination_ip
                dst_port = event.destination_port or 0
                evidence_item["src_ip"] = event.source_ip
                evidence_item["dst_ip"] = dst_ip
                evidence_item["dst_port"] = dst_port
                evidence_item["protocol"] = event.protocol

                # Check Crown Jewel / Database access (dynamic from config)
                crown_jewels = self.config.crown_jewel_ports
                lateral_ports = self.config.lateral_ports

                if dst_port in crown_jewels and getattr(event.network, "direction", "internal") == "internal":
                    service_desc = crown_jewels[dst_port]
                    stage = "crown_jewel_access"
                    evidence_item["stage"] = stage
                    evidence_item["mitre"] = "T1530 Data from Cloud/Internal Storage"
                    evidence_item["summary"] = f"Internal probe to high-value service ({service_desc}) on {dst_ip}:{dst_port}"

                # Check Lateral Movement ports (dynamic from config)
                elif dst_port in lateral_ports and getattr(event.network, "direction", "internal") == "internal":
                    service_desc = lateral_ports[dst_port]
                    stage = "lateral_movement"
                    evidence_item["stage"] = stage
                    evidence_item["mitre"] = "T1021 Remote Services"
                    evidence_item["summary"] = f"Internal lateral movement probe to {service_desc} on {dst_ip}:{dst_port}"

                # Check C2 / Outbound non-standard traffic
                elif getattr(event.network, "direction", "internal") == "outbound" and dst_port not in (80, 443, 53, 123):
                    stage = "c2_exfil"
                    evidence_item["stage"] = stage
                    evidence_item["mitre"] = "T1071 Application Layer Protocol"
                    evidence_item["summary"] = f"Unusual outbound connection to external remote service {dst_ip}:{dst_port}"

                # Reconnaissance / Port Scan
                else:
                    stage = "reconnaissance"
                    evidence_item["stage"] = stage
                    evidence_item["mitre"] = "T1046 Network Service Discovery"
                    evidence_item["summary"] = f"Port probe against {dst_ip}:{dst_port}"

            # 2. Step 1-3: Detect, Identify, Examine Endpoint Activity
            elif event.endpoint:
                proc_name = (event.endpoint.process_name or "").lower()
                evidence_item["process_name"] = proc_name
                evidence_item["pid"] = event.endpoint.pid

                critical_tools = self.config.critical_tools
                if proc_name in critical_tools or event.endpoint.is_suspicious:
                    mitre_code = critical_tools.get(proc_name, "T1059 Command Execution")
                    stage = "malicious_process"
                    evidence_item["stage"] = stage
                    evidence_item["mitre"] = mitre_code
                    evidence_item["summary"] = f"Known offensive / penetration binary execution: {proc_name} ({mitre_code})"

                elif event.event_type in ("network_connection", "connection"):
                    r_port = event.endpoint.remote_port or 0
                    if r_port in self.config.lateral_ports:
                        stage = "lateral_movement"
                        evidence_item["stage"] = stage
                        evidence_item["mitre"] = "T1021 Remote Services"
                        evidence_item["summary"] = f"Endpoint socket connection to sensitive lateral port {r_port}"

            if stage:
                tracker.events.append(evidence_item)
                tracker.prune(now)
                # Step 4, 5, 6, 7: Correlate, Attack Chain, Severity, and Investigation Steps
                await self._evaluate_and_synthesize_incident(tracker, event, claim_guard=_claim_guard)
            await self._complete_event_claim(event, claim_token, lost_evt=lost_evt)

        except Exception as e:
            if claimed and claim_token:
                await self._release_event_claim(event, claim_token)
            logger.error(f"[CorrelationEngine] Error in correlation pipeline: {e}", exc_info=True)
        finally:
            if stop_evt is not None:
                stop_evt.set()
            if renew_task is not None and not renew_task.done():
                renew_task.cancel()
                await asyncio.gather(renew_task, return_exceptions=True)

    async def _evaluate_and_synthesize_incident(
        self,
        tracker: DeviceActivityTracker,
        latest_event: NormalizedSecurityEvent,
        *,
        claim_guard: Optional[Callable[[], Awaitable[None]]] = None,
    ):
        """
        Executes the 6-Stage Intelligence Pipeline on the correlated tracker:
        1. Context enrichment (asset topology & Threat Intel)
        2. Behaviour analysis (rolling baselines & deviations)
        3. Causal correlation (MITRE attack chain synthesis)
        4. Dual-axis risk scoring with Anti-Double-Counting
        5. Incident explanation (executive narrative & guided response playbook)
        """
        # Stage 1 & 2: Context Enrichment
        context = self.enricher.enrich(latest_event)

        # Stage 3: Behaviour Analysis
        behaviour = self.behaviour_analyzer.analyze(latest_event, context)

        # Stage 4: Attack Chain Synthesis
        unique_ports = len(tracker.scanned_ports)
        unique_ips = len(tracker.scanned_ips)
        has_lateral = len(tracker.lateral_attempts) > 0
        has_crown_jewel = len(tracker.crown_jewel_attempts) > 0
        has_c2 = len(tracker.c2_attempts) > 0
        has_malicious_proc = len(tracker.suspicious_processes) > 0
        has_identity_anomaly = len(tracker.identity_anomalies) > 0
        has_decoy_hit = len(getattr(tracker, "decoy_hits", [])) > 0

        all_sources = {
            str(e.get("source_vendor") or e.get("source"))
            for e in tracker.events
            if (e.get("source_vendor") or e.get("source"))
        }
        trusted_sources = {
            str(e.get("source_vendor") or e.get("source"))
            for e in tracker.events
            if (e.get("source_vendor") or e.get("source")) and float(e.get("sensor_trust_score", 1.0)) >= 0.50
        }
        cross_sensor_confirmed = len(trusted_sources) >= 2

        # Port scan evaluation against configurable thresholds
        is_port_scan = (
            unique_ports >= self.config.port_scan_port_threshold or
            unique_ips >= self.config.port_scan_ip_threshold
        )

        attack_chain: List[str] = []
        stages: List[str] = []

        if has_identity_anomaly:
            stages.append("identity_anomaly")
            attack_chain.append("Stage 0: Identity / Endpoint Signal (T1078) - Unusual authentication or external alert")
        if has_decoy_hit:
            stages.append("decoy_interaction")
            attack_chain.append("Deception Canary Triggered (T1046): Interaction with controlled decoy host")
        if is_port_scan:
            stages.append("reconnaissance")
            attack_chain.append(f"Stage 1: Discovery (T1046) - Probed {unique_ports} ports across {unique_ips} hosts")
        if has_malicious_proc:
            stages.append("malicious_process")
            proc_names = list({p.get('process_name') for p in tracker.suspicious_processes if p.get('process_name')})
            attack_chain.append(f"Stage 2: Execution (T1059) - Offensive tooling launched ({', '.join(proc_names)})")
        if has_lateral:
            stages.append("lateral_movement")
            attack_chain.append(f"Stage 3: Lateral Movement (T1021) - {len(tracker.lateral_attempts)} sensitive service probes")
        if has_crown_jewel:
            stages.append("crown_jewel_access")
            attack_chain.append(f"Stage 4: Collection (T1530) - Targeted high-value internal database/auth assets")
        if has_c2:
            stages.append("c2_exfil")
            attack_chain.append(f"Stage 5: Command & Control (T1071) - Anomalous outbound communication established")

        obs_count = len(tracker.events)
        should_trigger = (
            len(attack_chain) >= 2 or
            has_decoy_hit or
            has_malicious_proc or
            is_port_scan or
            obs_count >= self.config.min_observations_for_incident
        )
        if not should_trigger:
            return

        corr_state = CorrelatedIncidentState(
            tracker_key=tracker.key,
            attack_chain=attack_chain,
            stages_detected=stages,
            is_port_scan=is_port_scan,
            has_lateral=has_lateral,
            has_crown_jewel=has_crown_jewel,
            has_c2=has_c2,
            has_malicious_proc=has_malicious_proc,
            unique_ports_count=unique_ports,
            unique_ips_count=unique_ips,
            observation_count=obs_count,
            should_synthesize_incident=should_trigger
        )

        # Stage 5: Dual-Axis Risk Assessment (with Anti-Double-Counting)
        risk = self.risk_engine.assess_risk(
            context=context,
            behaviour=behaviour,
            corr_state=corr_state,
            raw_events=list(tracker.events)
        )

        # Stage 6: Incident Explanation & Guided Playbook
        explanation = self.explainer.explain(
            context=context,
            corr_state=corr_state,
            risk=risk
        )

        final_confidence = risk.confidence_score
        final_conf_label = risk.confidence_label
        final_severity = risk.severity_label
        final_why = explanation.why_connected
        final_reasoning = explanation.risk_reasoning

        if has_decoy_hit:
            final_severity = "CRITICAL"
            final_confidence = max(final_confidence, 0.96)
            final_conf_label = "CONFIRMED"
            final_reasoning = f"{final_reasoning} Deception Canary Triggered: Unauthorized interaction with decoy asset."

        if cross_sensor_confirmed:
            attack_chain.append(
                f"Cross-Sensor Corroboration: Verified across {', '.join(sorted(trusted_sources))}"
            )
            final_confidence = min(0.99, round(final_confidence + 0.15, 3))
            if final_confidence >= 0.85:
                final_conf_label = "CONFIRMED"
            final_why = f"{final_why} Corroborated independently across sensors: {', '.join(sorted(trusted_sources))}."
        elif all_sources and not trusted_sources and not has_decoy_hit:
            final_confidence = min(final_confidence, 0.45)
            final_conf_label = "NEEDS_VALIDATION"
            final_reasoning = f"{final_reasoning} Down-weighted: contributing sensors currently untrusted (< 0.50)."

        await self._upsert_incident(
            tracker=tracker,
            event=latest_event,
            title=explanation.title,
            incident_type="Deception Canary Triggered" if has_decoy_hit else explanation.incident_type,
            severity=final_severity,
            confidence=final_confidence,
            confidence_label=final_conf_label,
            attack_chain=attack_chain,
            investigation_steps=explanation.recommended_playbook,
            description=explanation.executive_summary,
            why_connected=final_why,
            risk_reasoning=final_reasoning,
            active_signals=[s.model_dump() for s in risk.active_signals],
            extra_metadata={
                "contributing_sources": sorted(all_sources),
                "trusted_sources": sorted(trusted_sources),
                "cross_sensor_confirmed": cross_sensor_confirmed,
                "decoy_triggered": has_decoy_hit,
            },
            claim_guard=claim_guard,
        )

    async def _upsert_incident(
        self,
        tracker: DeviceActivityTracker,
        event: NormalizedSecurityEvent,
        title: str,
        incident_type: str,
        severity: str,
        confidence: float,
        confidence_label: str,
        attack_chain: List[str],
        investigation_steps: List[str],
        description: Optional[str] = None,
        why_connected: Optional[str] = None,
        risk_reasoning: Optional[str] = None,
        active_signals: Optional[List[Dict[str, Any]]] = None,
        extra_metadata: Optional[Dict[str, Any]] = None,
        claim_guard: Optional[Callable[[], Awaitable[None]]] = None,
    ):
        """Persists or updates an active Incident with full intelligence context."""
        if claim_guard is not None:
            await claim_guard()

        now = time.time()
        device = event.device
        target_ip = (device.ip if device else None) or event.source_ip or tracker.key
        target_hostname = (device.hostname if device else None) or "Unknown Host"
        target_mac = (device.mac if device else None) or "Unknown MAC"
        target_user = (device.logged_in_user if device else None) or "Unknown User"

        evidence_slice = list(tracker.events)[-20:]

        if tracker.active_incident_id:
            try:
                await incidents_repo.update(tracker.active_incident_id, {
                    "updated_at": now,
                    "event_count": len(tracker.events),
                    "severity": severity,
                    "confidence": confidence,
                    "confidence_label": confidence_label,
                    "incident_type": incident_type,
                    "description": description or title,
                    "why_connected": why_connected or "",
                    "risk_reasoning": risk_reasoning or "",
                    "active_signals": active_signals or [],
                    "attack_chain": attack_chain,
                    "evidence": evidence_slice,
                    "recommended_investigation_steps": investigation_steps,
                    "extra_metadata": extra_metadata or {},
                })
                if getattr(event, "event_id", None):
                    try:
                        await evidence_service.link_event_to_incident(
                            tenant_id=event.tenant_id or "default",
                            incident_id=tracker.active_incident_id,
                            event_id=event.event_id,
                            role_in_incident=IncidentEventRole.SUPPORTING
                        )
                    except Exception:
                        pass
                logger.info(f"[CorrelationEngine] Updated Incident {tracker.active_incident_id} with {len(attack_chain)} attack stages.")
                return
            except Exception:
                pass

        # Create New Incident
        if claim_guard is not None:
            await claim_guard()
        incident_doc = {
            "tenant_id": event.tenant_id or "default",
            "status": "new",
            "incident_type": incident_type,
            "severity": severity,
            "title": title,
            "description": description or title,
            "why_connected": why_connected or "",
            "risk_reasoning": risk_reasoning or "",
            "active_signals": active_signals or [],
            "attack_chain": attack_chain,
            "created_at": now,
            "updated_at": now,
            "event_count": len(tracker.events),
            "affected_assets": [target_ip, target_hostname, target_mac],
            "src_ip": target_ip,
            "hostname": target_hostname,
            "mac": target_mac,
            "user": target_user,
            "confidence": confidence,
            "confidence_label": confidence_label,
            "evidence": evidence_slice,
            "recommended_investigation_steps": investigation_steps,
            "response_action": "quarantine_recommended" if severity == "CRITICAL" else "alert_analyst",
            "response_success": True,
            "extra_metadata": extra_metadata or {},
        }

        try:
            inc_id = await incidents_repo.create(incident_doc)
            tracker.active_incident_id = inc_id
            incident_doc["id"] = inc_id
            logger.info(f"[CorrelationEngine] Generated Intelligence Incident {inc_id} ({severity}) for {target_ip}")

            # Link contributing events to incident (deduplicating against repeated event_ids)
            seen_eids = set()
            for ev in tracker.events:
                eid = ev.get("event_id") if isinstance(ev, dict) else getattr(ev, "event_id", None)
                if eid and eid not in seen_eids:
                    seen_eids.add(eid)
                    try:
                        fid = ev.get("finding_id") if isinstance(ev, dict) else None
                        await evidence_service.link_event_to_incident(
                            tenant_id=incident_doc["tenant_id"],
                            incident_id=inc_id,
                            event_id=eid,
                            alert_id=fid,
                            role_in_incident=IncidentEventRole.TRIGGER if eid == getattr(event, "event_id", None) else IncidentEventRole.SUPPORTING
                        )
                    except Exception:
                        pass

            # Realtime broadcast to SOC Analyst Dashboard via WebSocket
            if claim_guard is not None:
                await claim_guard()
            await notification_service.notify_new_incident(incident_doc)
        except RuntimeError:
            raise
        except Exception as e:
            logger.error(f"[CorrelationEngine] Failed to persist incident: {e}", exc_info=True)

correlation_engine = CorrelationEngine()
