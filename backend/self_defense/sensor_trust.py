"""
backend/self_defense/sensor_trust.py

Sensor Trust Engine (STE) for NetrIQ Stage 2 Self-Defense.
Maintains continuous mathematical trust scoring across edge sensors:
1. Dynamic trust score T_s in [0.0, 1.0] partitioned by tenant.
2. Anomaly detection: heartbeat jitter, missed intervals, clock drift, volume spikes/drops.
3. Bounded penalties avoiding single-incident condemnation.
4. Gradual trust recovery for consecutive healthy behavior.
5. Persistent database storage surviving backend restarts.
6. Multi-tenant isolation ensuring Tenant A cannot impact Tenant B.
"""

import os
import time
import asyncio
import statistics
from typing import Dict, Any, Optional, List, Tuple
from collections import defaultdict

from backend.utils.logger import get_logger
from backend.config.security import is_production_env
from backend.self_defense.schemas import (
    TrustTier,
    SensorAnomalyType,
    SensorAnomalyEvent,
    SensorTrustScore,
    get_utc_now_timestamp,
    get_utc_now_iso,
)

logger = get_logger(__name__)


class TrustPersistenceError(RuntimeError):
    """Raised when authoritative sensor trust state cannot be read or persisted safely."""
    pass

# Penalties and thresholds
PENALTY_CLOCK_DRIFT = 0.10
PENALTY_MISSED_HEARTBEAT = 0.10
PENALTY_JITTER = 0.05
PENALTY_VOLUME_ANOMALY = 0.08
PENALTY_INVALID_REPORT = 0.05
MAX_SINGLE_HEARTBEAT_PENALTY = 0.25  # Safeguard: never dock more than 0.25 in one heartbeat
RECOVERY_INCREMENT = 0.02            # Gradual recovery per consecutive healthy heartbeat

CLOCK_DRIFT_THRESHOLD_SECONDS = 5.0
DEFAULT_EXPECTED_INTERVAL_SECONDS = 30.0
MISSED_INTERVAL_MULTIPLIER = 2.5
JITTER_STDEV_THRESHOLD = 15.0


class SensorTrustEngine:
    """
    Sensor Trust Engine (STE).
    Evaluates sensor health, consistency, and telemetry frequency.
    Produces a continuous trust score without directly revoking credentials
    (revocation is managed by the Autonomous Response Controller in Step 6).
    """

    def __init__(self, sensors_repository=None, audit_ledger_instance=None):
        self._repo = sensors_repository
        self._audit = audit_ledger_instance
        self._locks: Dict[Tuple[str, str], asyncio.Lock] = defaultdict(asyncio.Lock)
        self._trust_cache: Dict[Tuple[str, str], SensorTrustScore] = {}
        self._volume_history: Dict[Tuple[str, str], List[int]] = defaultdict(list)

    def _get_repo(self):
        if self._repo is not None:
            return self._repo
        from backend.database.collections import sensors_repo
        return sensors_repo

    def _get_audit(self):
        if self._audit is not None:
            return self._audit
        from backend.self_defense.audit_ledger import audit_ledger
        return audit_ledger

    async def _resolve_network_targets(
        self,
        sensor_id: str,
        tenant_id: str,
        hint_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Resolves verified control-plane IP/MAC targets for physical firewall/SDN enforcement on trust collapse."""
        import ipaddress as _ipaddr

        # hint_data from untrusted heartbeat telemetry is intentionally ignored
        _ = hint_data
        targets: Dict[str, Any] = {}

        try:
            repo = self._get_repo()
            docs = await repo.list(filter_query={"sensor_id": sensor_id, "tenant_id": tenant_id}, limit=1)
            if not docs and tenant_id == "global":
                docs = await repo.list(filter_query={"sensor_id": sensor_id}, limit=1)
            if docs:
                doc = docs[0]
                trusted_ip = doc.get("trusted_ip_address") or doc.get("ip_address")
                if trusted_ip:
                    targets["target_ip"] = str(trusted_ip)
                elif doc.get("hostname"):
                    try:
                        _ipaddr.ip_address(str(doc["hostname"]).strip())
                        targets["target_ip"] = str(doc["hostname"]).strip()
                    except ValueError:
                        pass
                trusted_mac = doc.get("trusted_mac_address") or doc.get("mac_address")
                if trusted_mac:
                    targets["target_mac"] = str(trusted_mac)
        except Exception as err:
            logger.debug(f"[SensorTrustEngine] Network target resolution note for {sensor_id}: {err}")
        return targets

    def _compute_tier(self, score: float) -> TrustTier:
        if score >= 0.80:
            return TrustTier.TRUSTED
        elif score >= 0.50:
            return TrustTier.SUSPICIOUS
        else:
            return TrustTier.UNTRUSTED

    async def get_or_create_trust_score(
        self, sensor_id: str, tenant_id: str, *, fail_on_db_error: Optional[bool] = None
    ) -> SensorTrustScore:
        """
        Retrieves the authoritative trust score for a sensor directly from shared persistence
        before updating the read-through local cache so multiple API workers stay consistent.
        Fails closed (TrustPersistenceError) on database outages when production mode or
        authoritative verification is required.
        """
        cache_key = (tenant_id, sensor_id)
        repo = self._get_repo()
        should_fail_closed = is_production_env() if fail_on_db_error is None else bool(fail_on_db_error)
        try:
            docs = await repo.list(filter_query={"sensor_id": sensor_id, "tenant_id": tenant_id}, limit=1)
            if not docs and tenant_id == "global":
                docs = await repo.list(filter_query={"sensor_id": sensor_id}, limit=1)

            if docs and docs[0].get("trust_state"):
                raw_state = docs[0]["trust_state"]
                db_score = SensorTrustScore(**raw_state)
                cached = self._trust_cache.get(cache_key)
                if cached is not None and int(getattr(db_score, "state_version", 0) or 0) <= int(getattr(cached, "state_version", 0) or 0):
                    return cached
                self._trust_cache[cache_key] = db_score
                self._volume_history[cache_key] = list(db_score.volume_history or [])[-20:]
                return db_score
            elif docs and "trust_score" in docs[0]:
                raw_score = float(docs[0]["trust_score"])
                cached = self._trust_cache.get(cache_key)
                if cached is not None and abs(cached.trust_score - raw_score) < 1e-6:
                    score_obj = cached
                else:
                    score_obj = SensorTrustScore(
                        sensor_id=sensor_id,
                        tenant_id=tenant_id,
                        trust_score=raw_score,
                        trust_tier=self._compute_tier(raw_score),
                        observation_count=int(docs[0].get("packets_processed", 0)),
                    )
                self._trust_cache[cache_key] = score_obj
                return score_obj
        except Exception as e:
            logger.error(f"[SensorTrustEngine] Could not read persisted trust state for {sensor_id}: {e}")
            if should_fail_closed:
                self._trust_cache.pop(cache_key, None)
                raise TrustPersistenceError(
                    f"Authoritative trust state read failed for {sensor_id} (tenant={tenant_id}): {e}"
                ) from e
            if cache_key in self._trust_cache:
                return self._trust_cache[cache_key]

        if cache_key in self._trust_cache:
            return self._trust_cache[cache_key]

        # Brand new sensor defaults to 1.0 (Trusted)
        score_obj = SensorTrustScore(
            sensor_id=sensor_id,
            tenant_id=tenant_id,
            trust_score=1.0,
            trust_tier=TrustTier.TRUSTED,
            observation_count=0,
            consecutive_healthy=0,
        )
        self._trust_cache[cache_key] = score_obj
        return score_obj

    async def _persist_state(
        self,
        state: SensorTrustScore,
        expected_version: Optional[int] = None,
        *,
        preserve_volume_history: bool = True,
    ) -> bool:
        """Persists trust score, state version (CAS-checked), and volume history into shared storage."""
        prior_version = int(getattr(state, "state_version", 0) or 0) if expected_version is None else expected_version
        state.state_version = prior_version + 1
        cache_key = (state.tenant_id, state.sensor_id)
        if preserve_volume_history and cache_key in self._volume_history and not state.volume_history:
            state.volume_history = list(self._volume_history[cache_key])[-20:]

        repo = self._get_repo()
        try:
            payload = {
                "trust_score": state.trust_score,
                "trust_tier": state.trust_tier.value,
                "trust_state_version": state.state_version,
                "trust_state": state.model_dump(),
                "last_telemetry_at": state.last_telemetry_timestamp,
                "observed_event_types": list(state.observed_event_types or []),
                "updated_at": state.updated_at,
            }
            if hasattr(repo, "upsert_trust_state"):
                try:
                    res = await repo.upsert_trust_state(
                        state.sensor_id, state.tenant_id, payload, expected_version=expected_version
                    )
                except TypeError:
                    res = await repo.upsert_trust_state(state.sensor_id, state.tenant_id, payload)
                if res is False:
                    self._trust_cache.pop(cache_key, None)
                    return False
            elif hasattr(repo, "collection") and hasattr(repo.collection, "update_one"):
                await repo.collection.update_one(
                    {"sensor_id": state.sensor_id, "tenant_id": state.tenant_id},
                    {"$set": payload},
                    upsert=True
                )
            self._trust_cache[cache_key] = state
            return True
        except Exception as e:
            logger.error(f"[SensorTrustEngine] Failed to persist trust state for {state.sensor_id}: {e}")
            self._trust_cache.pop(cache_key, None)
            return False

    async def evaluate_heartbeat(
        self,
        sensor_id: str,
        tenant_id: str,
        heartbeat_data: Dict[str, Any],
        reported_timestamp: Optional[float] = None,
    ) -> SensorTrustScore:
        """
        Evaluates a heartbeat submission:
        - Checks clock drift against reported_timestamp.
        - Checks interval jitter and missed heartbeats.
        - Validates metric consistency.
        - Applies bounded penalties or gradual recovery.
        - Strictly partitioned by tenant_id.
        """
        cache_key = (tenant_id, sensor_id)
        async with self._locks[cache_key]:
            state = None
            persisted = False
            anomalies: List[SensorAnomalyEvent] = []
            previous_tier = TrustTier.TRUSTED
            now = get_utc_now_timestamp()
            now_iso = get_utc_now_iso()

            for attempt in range(5):
                if attempt > 0:
                    self._trust_cache.pop(cache_key, None)
                base_state = await self.get_or_create_trust_score(sensor_id, tenant_id, fail_on_db_error=True)
                expected_ver = int(getattr(base_state, "state_version", 0) or 0)
                state = base_state.model_copy(deep=True)
                now = get_utc_now_timestamp()
                now_iso = get_utc_now_iso()
                anomalies = []
                previous_tier = state.trust_tier

                state.observation_count += 1

                if reported_timestamp is not None:
                    drift = abs(now - float(reported_timestamp))
                    if drift > CLOCK_DRIFT_THRESHOLD_SECONDS:
                        anomalies.append(
                            SensorAnomalyEvent(
                                anomaly_type=SensorAnomalyType.CLOCK_DRIFT,
                                penalty=PENALTY_CLOCK_DRIFT,
                                description=f"Clock drift detected: {drift:.2f}s exceeds threshold ({CLOCK_DRIFT_THRESHOLD_SECONDS}s)",
                                details={"drift_seconds": drift, "reported": reported_timestamp, "backend": now},
                            )
                        )

                if state.last_heartbeat_timestamp is not None:
                    interval = now - state.last_heartbeat_timestamp
                    state.heartbeat_intervals.append(interval)
                    if len(state.heartbeat_intervals) > 10:
                        state.heartbeat_intervals = state.heartbeat_intervals[-10:]

                    expected_interval = (
                        max(statistics.mean(state.heartbeat_intervals[:-1]), 1.0)
                        if len(state.heartbeat_intervals) > 2
                        else DEFAULT_EXPECTED_INTERVAL_SECONDS
                    )
                    if interval > (expected_interval * MISSED_INTERVAL_MULTIPLIER) or interval > 75.0:
                        anomalies.append(
                            SensorAnomalyEvent(
                                anomaly_type=SensorAnomalyType.MISSED_HEARTBEAT,
                                penalty=PENALTY_MISSED_HEARTBEAT,
                                description=f"Missed heartbeat detected: interval {interval:.2f}s exceeds expected ({expected_interval:.2f}s)",
                                details={"interval_seconds": interval, "expected_interval": expected_interval},
                            )
                        )

                    if len(state.heartbeat_intervals) >= 4:
                        stdev = statistics.stdev(state.heartbeat_intervals)
                        if stdev > JITTER_STDEV_THRESHOLD:
                            anomalies.append(
                                SensorAnomalyEvent(
                                    anomaly_type=SensorAnomalyType.HEARTBEAT_JITTER,
                                    penalty=PENALTY_JITTER,
                                    description=f"Excessive heartbeat jitter: standard deviation {stdev:.2f}s exceeds threshold ({JITTER_STDEV_THRESHOLD}s)",
                                    details={"stdev": stdev, "intervals": state.heartbeat_intervals},
                                )
                            )

                cpu = float(heartbeat_data.get("cpu_usage_pct", 0.0) or 0.0)
                mem = float(heartbeat_data.get("memory_usage_mb", 0.0) or 0.0)
                drops = int(heartbeat_data.get("kernel_drops_count", 0) or 0)
                packets = int(heartbeat_data.get("packets_processed", 0) or 0)

                if cpu < 0.0 or cpu > 100.0 or mem < 0.0 or drops < 0 or packets < 0:
                    anomalies.append(
                        SensorAnomalyEvent(
                            anomaly_type=SensorAnomalyType.INVALID_REPORT,
                            penalty=PENALTY_INVALID_REPORT,
                            description="Inconsistent or impossible telemetry metric values reported",
                            details={"cpu": cpu, "mem": mem, "drops": drops, "packets": packets},
                        )
                    )

                if anomalies:
                    total_penalty = sum(a.penalty for a in anomalies)
                    capped_penalty = min(total_penalty, MAX_SINGLE_HEARTBEAT_PENALTY)
                    new_score = max(0.0, round(state.trust_score - capped_penalty, 4))
                    state.trust_score = new_score
                    state.consecutive_healthy = 0
                    state.recent_anomalies.extend(anomalies)
                    if len(state.recent_anomalies) > 20:
                        state.recent_anomalies = state.recent_anomalies[-20:]
                else:
                    state.consecutive_healthy += 1
                    new_score = min(1.0, round(state.trust_score + RECOVERY_INCREMENT, 4))
                    state.trust_score = new_score

                state.trust_tier = self._compute_tier(state.trust_score)
                state.last_heartbeat_timestamp = now
                state.updated_at = now
                state.updated_at_iso = now_iso

                if await self._persist_state(state, expected_version=expected_ver):
                    persisted = True
                    break
                logger.debug(f"[SensorTrustEngine] CAS version retry {attempt + 1} for {sensor_id}")
                await asyncio.sleep(0.01 * (attempt + 1))

            if not persisted or state is None:
                self._trust_cache.pop(cache_key, None)
                raise TrustPersistenceError(
                    f"Failed to persist sensor trust heartbeat update for {sensor_id} (tenant={tenant_id}) after 5 CAS attempts."
                )
            # 6. Audit Logging on Tier Demotion
            if previous_tier == TrustTier.TRUSTED and state.trust_tier in (TrustTier.SUSPICIOUS, TrustTier.UNTRUSTED):
                try:
                    audit = self._get_audit()
                    await audit.append_entry(
                        action="SENSOR_TRUST_DEGRADED",
                        resource_type="sensor",
                        resource_id=sensor_id,
                        tenant_id=tenant_id,
                        details={
                            "previous_tier": previous_tier.value,
                            "new_tier": state.trust_tier.value,
                            "trust_score": state.trust_score,
                            "anomaly_count": len(anomalies),
                            "reasons": [a.description for a in anomalies],
                        },
                    )
                except Exception as audit_err:
                    logger.warning(f"[SensorTrustEngine] Could not record trust degradation to audit log: {audit_err}")

            # 7. Autonomous Response Trigger on Trust Collapse (< 0.50)
            if state.trust_score < 0.50:
                try:
                    from backend.self_defense.response_controller import response_controller
                    targets = await self._resolve_network_targets(sensor_id, tenant_id)
                    await response_controller.handle_trust_collapse(
                        sensor_id=sensor_id,
                        tenant_id=tenant_id,
                        trust_score=state.trust_score,
                        reason=f"Heartbeat anomalies caused trust score collapse ({state.trust_score:.2f} < 0.50)",
                        details=targets,
                    )
                except Exception as arc_err:
                    logger.warning(f"[SensorTrustEngine] Could not notify ARC on trust collapse: {arc_err}")

            return state

    async def record_telemetry_batch(
        self,
        sensor_id: str,
        tenant_id: str,
        batch_size: int,
        event_types: Optional[List[str]] = None,
    ) -> SensorTrustScore:
        """
        Tracks flow telemetry batch volumes and observed event coverage.
        Detects sudden volume spikes/drops after establishing a baseline.
        """
        cache_key = (tenant_id, sensor_id)
        async with self._locks[cache_key]:
            state = None
            persisted = False
            for attempt in range(5):
                if attempt > 0:
                    self._trust_cache.pop(cache_key, None)
                base_state = await self.get_or_create_trust_score(sensor_id, tenant_id, fail_on_db_error=True)
                expected_ver = int(getattr(base_state, "state_version", 0) or 0)
                state = base_state.model_copy(deep=True)
                history = list(state.volume_history or self._volume_history.get(cache_key) or [])
                now = get_utc_now_timestamp()
                if batch_size > 0:
                    state.last_telemetry_timestamp = now
                if event_types:
                    merged_types = list(dict.fromkeys([*(state.observed_event_types or []), *(str(t) for t in event_types if t)]))
                    state.observed_event_types = merged_types[-25:]

                if len(history) >= 5:
                    mean_vol = statistics.mean(history)
                    if batch_size > (mean_vol * 4.5) and batch_size > 100:
                        penalty = PENALTY_VOLUME_ANOMALY
                        state.trust_score = max(0.0, round(state.trust_score - penalty, 4))
                        state.trust_tier = self._compute_tier(state.trust_score)
                        state.recent_anomalies.append(
                            SensorAnomalyEvent(
                                anomaly_type=SensorAnomalyType.VOLUME_SPIKE,
                                penalty=penalty,
                                description=f"Sudden telemetry volume surge: batch_size={batch_size} vs rolling mean={mean_vol:.1f}",
                                details={"batch_size": batch_size, "mean_volume": mean_vol},
                            )
                        )
                    elif batch_size == 0 and mean_vol > 50:
                        penalty = PENALTY_VOLUME_ANOMALY
                        state.trust_score = max(0.0, round(state.trust_score - penalty, 4))
                        state.trust_tier = self._compute_tier(state.trust_score)
                        state.recent_anomalies.append(
                            SensorAnomalyEvent(
                                anomaly_type=SensorAnomalyType.VOLUME_DROP,
                                penalty=penalty,
                                description=f"Sudden telemetry collapse: batch_size=0 vs expected {mean_vol:.1f}",
                                details={"batch_size": batch_size, "mean_volume": mean_vol},
                            )
                        )

                history.append(batch_size)
                if len(history) > 20:
                    history = history[-20:]
                state.volume_history = history
                state.updated_at = now
                state.updated_at_iso = get_utc_now_iso()
                if await self._persist_state(state, expected_version=expected_ver):
                    self._volume_history[cache_key] = list(history)
                    persisted = True
                    break
                await asyncio.sleep(0.01 * (attempt + 1))

            if not persisted or state is None:
                self._trust_cache.pop(cache_key, None)
                raise TrustPersistenceError(
                    f"Failed to persist sensor telemetry trust update for {sensor_id} (tenant={tenant_id}) after 5 CAS attempts."
                )

            if state.trust_score < 0.50:
                try:
                    from backend.self_defense.response_controller import response_controller
                    targets = await self._resolve_network_targets(sensor_id, tenant_id)
                    await response_controller.handle_trust_collapse(
                        sensor_id=sensor_id,
                        tenant_id=tenant_id,
                        trust_score=state.trust_score,
                        reason=f"Telemetry anomalies caused trust score collapse ({state.trust_score:.2f} < 0.50)",
                        details=targets,
                    )
                except Exception as arc_err:
                    logger.warning(f"[SensorTrustEngine] Could not notify ARC on trust collapse: {arc_err}")

            return state

    def reset_sensor_trust(self, sensor_id: str, tenant_id: str, new_score: float = 1.0) -> None:
        """Resets the sensor trust score and clears penalty/volume history in local state."""
        cache_key = (tenant_id, sensor_id)
        self._trust_cache[cache_key] = SensorTrustScore(
            sensor_id=sensor_id,
            tenant_id=tenant_id,
            trust_score=new_score,
            trust_tier=self._compute_tier(new_score),
            observation_count=0,
            consecutive_healthy=0,
            volume_history=[],
            recent_anomalies=[],
            updated_at=get_utc_now_timestamp(),
            updated_at_iso=get_utc_now_iso(),
        )
        self._volume_history[cache_key] = []

    async def persist_reset_sensor_trust(self, sensor_id: str, tenant_id: str, new_score: float = 1.0) -> SensorTrustScore:
        """
        Resets both local cached and persisted database trust state upon authorized recovery.
        Enforces version-checked CAS persistence and raises TrustPersistenceError if committing fails.
        """
        cache_key = (tenant_id, sensor_id)
        async with self._locks[cache_key]:
            persisted = False
            reset_state: Optional[SensorTrustScore] = None
            for attempt in range(5):
                if attempt > 0:
                    self._trust_cache.pop(cache_key, None)
                prior = await self.get_or_create_trust_score(sensor_id, tenant_id, fail_on_db_error=True)
                prior_ver = int(getattr(prior, "state_version", 0) or 0)
                reset_state = SensorTrustScore(
                    sensor_id=sensor_id,
                    tenant_id=tenant_id,
                    trust_score=new_score,
                    trust_tier=self._compute_tier(new_score),
                    observation_count=0,
                    consecutive_healthy=0,
                    volume_history=[],
                    recent_anomalies=[],
                    state_version=prior_ver,
                    updated_at=get_utc_now_timestamp(),
                    updated_at_iso=get_utc_now_iso(),
                )
                if await self._persist_state(
                    reset_state,
                    expected_version=prior_ver,
                    preserve_volume_history=False,
                ):
                    self._trust_cache[cache_key] = reset_state
                    self._volume_history[cache_key] = []
                    persisted = True
                    break
                await asyncio.sleep(0.01 * (attempt + 1))

            if not persisted or reset_state is None:
                self._trust_cache.pop(cache_key, None)
                raise TrustPersistenceError(
                    f"Failed to persist sensor trust reset for {sensor_id} (tenant={tenant_id}) after 5 CAS attempts."
                )
            return reset_state


    async def record_invalid_report(
        self, sensor_id: str, tenant_id: str, reason: str, details: Optional[Dict[str, Any]] = None
    ) -> SensorTrustScore:
        """
        Records an invalid submission (e.g. malformed payload, signature error, bad headers).
        Applies a bounded penalty.
        """
        cache_key = (tenant_id, sensor_id)
        async with self._locks[cache_key]:
            state = None
            persisted = False
            for attempt in range(5):
                if attempt > 0:
                    self._trust_cache.pop(cache_key, None)
                base_state = await self.get_or_create_trust_score(sensor_id, tenant_id, fail_on_db_error=True)
                expected_ver = int(getattr(base_state, "state_version", 0) or 0)
                state = base_state.model_copy(deep=True)
                state.trust_score = max(0.0, round(state.trust_score - PENALTY_INVALID_REPORT, 4))
                state.trust_tier = self._compute_tier(state.trust_score)
                state.consecutive_healthy = 0
                state.recent_anomalies.append(
                    SensorAnomalyEvent(
                        anomaly_type=SensorAnomalyType.INVALID_REPORT,
                        penalty=PENALTY_INVALID_REPORT,
                        description=reason,
                        details=details or {},
                    )
                )
                state.updated_at = get_utc_now_timestamp()
                state.updated_at_iso = get_utc_now_iso()
                if await self._persist_state(state, expected_version=expected_ver):
                    persisted = True
                    break
                await asyncio.sleep(0.01 * (attempt + 1))

            if not persisted or state is None:
                self._trust_cache.pop(cache_key, None)
                raise TrustPersistenceError(
                    f"Failed to persist invalid-report trust penalty for {sensor_id} (tenant={tenant_id}) after 5 CAS attempts."
                )
            return state


# Global singleton instance
sensor_trust_engine = SensorTrustEngine()
