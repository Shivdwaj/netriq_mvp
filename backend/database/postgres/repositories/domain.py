"""
backend/database/postgres/repositories/domain.py

Domain-specific PostgreSQL async repositories preserving:
- Atomic CAS sequence advancement (PipelineIntegrityGuard)
- Transactional serialized hash-chain writes (CryptographicallySealedAuditLedger)
- Fail-closed sensor trust & ARC containment updates + transactional outbox
- Incident lifecycle & behavioral baseline persistence
"""

import asyncio
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import case, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from backend.database.exceptions import DocumentNotFoundError
from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import (
    AuditLogModel,
    DeviceBehaviorModel,
    IncidentModel,
    OrganizationModel,
    OutboxEventModel,
    PipelineSequenceModel,
    RateLimitCounterModel,
    SensorModel,
)
from backend.database.postgres.repositories.base import PostgresBaseRepository


logger = None
_SQLITE_TRUST_LOCK = asyncio.Lock()


class PostgresOrganizationsRepository(PostgresBaseRepository):
    def __init__(self):
        super().__init__(OrganizationModel, "organizations")

    async def increment_sensor_count(self, tenant_id: str, delta: int = 1) -> None:
        async with PostgresManager.session() as sess:
            await sess.execute(
                update(OrganizationModel)
                .where(OrganizationModel.tenant_id == tenant_id)
                .values(sensor_count=OrganizationModel.sensor_count + delta, updated_at=time.time())
            )
            await sess.commit()


class PostgresSensorsRepository(PostgresBaseRepository):
    def __init__(self):
        super().__init__(SensorModel, "sensors")

    async def get_by_sensor_id(self, sensor_id: str, tenant_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        async with PostgresManager.session() as sess:
            stmt = select(SensorModel).where(SensorModel.sensor_id == sensor_id)
            if tenant_id and tenant_id != "global":
                stmt = stmt.where(SensorModel.tenant_id == tenant_id)
            row = (await sess.execute(stmt.limit(1))).scalar_one_or_none()
            return self._to_dict(row) if row else None

    async def upsert_trust_state(
        self,
        sensor_id: str,
        tenant_id: str,
        payload: Dict[str, Any],
        expected_version: Optional[int] = None,
    ) -> bool:
        async def _execute_locked_cas() -> bool:
            async with PostgresManager.session() as sess:
                stmt = select(SensorModel).where(
                    SensorModel.sensor_id == sensor_id,
                    SensorModel.tenant_id == tenant_id,
                ).with_for_update()
                obj = (await sess.execute(stmt)).scalar_one_or_none()
                if obj is None:
                    if expected_version is not None and expected_version != 0:
                        await sess.rollback()
                        return False
                    split = self._split_payload({"sensor_id": sensor_id, "tenant_id": tenant_id, **payload})
                    split.setdefault("id", uuid.uuid4().hex)
                    sess.add(SensorModel(**split))
                else:
                    if expected_version is not None:
                        cur_ver = int(((obj.trust_state or {}).get("state_version")) or 0)
                        if cur_ver != expected_version:
                            await sess.rollback()
                            return False
                    for k, v in payload.items():
                        if k in self._column_names:
                            setattr(obj, k, v)
                        else:
                            extra = dict(obj.extra_metadata or {})
                            extra[k] = v
                            obj.extra_metadata = extra
                await sess.commit()
                return True

        # PostgreSQL enforces SELECT ... FOR UPDATE at the server; SQLite strips FOR UPDATE on deferred TXs
        if PostgresManager._dialect_name == "sqlite":
            async with _SQLITE_TRUST_LOCK:
                return await _execute_locked_cas()
        return await _execute_locked_cas()

    async def update_sensor_fields(
        self,
        sensor_id: str,
        updates: Dict[str, Any],
        tenant_id: Optional[str] = None,
    ) -> bool:
        async with PostgresManager.session() as sess:
            stmt = select(SensorModel).where(SensorModel.sensor_id == sensor_id)
            if tenant_id and tenant_id != "global":
                stmt = stmt.where(SensorModel.tenant_id == tenant_id)
            obj = (await sess.execute(stmt)).scalar_one_or_none()
            if obj is None:
                return False
            extra = dict(obj.extra_metadata or {})
            for k, v in updates.items():
                if k in self._column_names:
                    setattr(obj, k, v)
                else:
                    extra[k] = v
            obj.extra_metadata = extra
            obj.updated_at = updates.get("updated_at", time.time())
            await sess.commit()
            return True


class PostgresIncidentsRepository(PostgresBaseRepository):
    def __init__(self):
        super().__init__(IncidentModel, "incidents")

    async def find_active_for_device(
        self,
        device_key: str,
        cutoff_ts: float,
        tenant_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        async with PostgresManager.session() as sess:
            stmt = select(IncidentModel).where(
                IncidentModel.status.in_(["new", "investigating", "open", "in_progress"]),
                IncidentModel.updated_at >= cutoff_ts,
            )
            if tenant_id and tenant_id != "global":
                stmt = stmt.where(IncidentModel.tenant_id == tenant_id)
            stmt = stmt.order_by(IncidentModel.updated_at.desc())
            rows = (await sess.execute(stmt)).scalars().all()
            for row in rows:
                d = self._to_dict(row)
                if d.get("src_ip") == device_key or device_key in (d.get("affected_assets") or []):
                    return d
            return None

    async def update_with_audit(
        self,
        incident_id: str,
        updates: Dict[str, Any],
        audit_entry: Dict[str, Any],
    ) -> None:
        async with PostgresManager.session() as sess:
            obj = (
                await sess.execute(
                    select(IncidentModel).where(IncidentModel.id == str(incident_id)).with_for_update()
                )
            ).scalar_one_or_none()
            if obj is None:
                raise DocumentNotFoundError(f"Incident {incident_id} not found")
            for k, v in updates.items():
                if k in self._column_names:
                    setattr(obj, k, v)
            history = list(obj.audit_history or [])
            history.append(audit_entry)
            obj.audit_history = history
            await sess.commit()

    async def add_note_with_audit(
        self,
        incident_id: str,
        updated_at: float,
        content: str,
        note_entry: Dict[str, Any],
        audit_entry: Dict[str, Any],
    ) -> None:
        async with PostgresManager.session() as sess:
            obj = (
                await sess.execute(
                    select(IncidentModel).where(IncidentModel.id == str(incident_id)).with_for_update()
                )
            ).scalar_one_or_none()
            if obj is None:
                raise DocumentNotFoundError(f"Incident {incident_id} not found")
            obj.updated_at = updated_at
            obj.notes = content
            notes = list(obj.investigation_notes or [])
            notes.append(note_entry)
            obj.investigation_notes = notes
            history = list(obj.audit_history or [])
            history.append(audit_entry)
            obj.audit_history = history
            await sess.commit()

    async def attach_evidence_with_audit(
        self,
        incident_id: str,
        updated_at: float,
        evidence_item: Dict[str, Any],
        audit_entry: Dict[str, Any],
    ) -> None:
        async with PostgresManager.session() as sess:
            obj = (
                await sess.execute(
                    select(IncidentModel).where(IncidentModel.id == str(incident_id)).with_for_update()
                )
            ).scalar_one_or_none()
            if obj is None:
                raise DocumentNotFoundError(f"Incident {incident_id} not found")
            obj.updated_at = updated_at
            ev = list(obj.evidence or [])
            ev.append(evidence_item)
            obj.evidence = ev
            history = list(obj.audit_history or [])
            history.append(audit_entry)
            obj.audit_history = history
            await sess.commit()


class PostgresDeviceBehaviorRepository(PostgresBaseRepository):
    def __init__(self):
        super().__init__(DeviceBehaviorModel, "device_behaviors")

    async def ensure_indexes(self) -> None:
        return None

    async def get_by_mac(self, mac: str, tenant_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if not mac:
            return None
        async with PostgresManager.session() as sess:
            stmt = select(DeviceBehaviorModel).where(DeviceBehaviorModel.mac == mac.upper())
            if tenant_id and tenant_id != "global":
                stmt = stmt.where(DeviceBehaviorModel.tenant_id == str(tenant_id))
            row = (await sess.execute(stmt)).scalar_one_or_none()
            return self._to_dict(row) if row else None

    async def get_by_ip(self, ip: str, tenant_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if not ip:
            return None
        async with PostgresManager.session() as sess:
            stmt = select(DeviceBehaviorModel).where(DeviceBehaviorModel.current_ip == ip)
            if tenant_id and tenant_id != "global":
                stmt = stmt.where(DeviceBehaviorModel.tenant_id == str(tenant_id))
            row = (await sess.execute(stmt)).scalar_one_or_none()
            return self._to_dict(row) if row else None

    async def upsert_device(self, mac: str, profile_data: Dict[str, Any]) -> Dict[str, Any]:
        mac_clean = mac.upper()
        now = time.time()
        async with PostgresManager.session() as sess:
            obj = (
                await sess.execute(select(DeviceBehaviorModel).where(DeviceBehaviorModel.mac == mac_clean))
            ).scalar_one_or_none()
            if obj is None:
                net_pol = dict(
                    profile_data.get(
                        "network_policy",
                        {
                            "allowed_destinations": [],
                            "restricted_internal_subnets": [],
                            "allowed_outbound_ports": [80, 443, 53, 123],
                            "forbidden_ports": [22, 445, 3389, 1433, 135],
                        },
                    )
                )
                if profile_data.get("allowed_destinations"):
                    net_pol["allowed_destinations"] = list(
                        set(net_pol.get("allowed_destinations", []) + profile_data["allowed_destinations"])
                    )
                obj = DeviceBehaviorModel(
                    id=uuid.uuid4().hex,
                    tenant_id=profile_data.get("tenant_id", "default"),
                    mac=mac_clean,
                    current_ip=profile_data.get("current_ip"),
                    hostname=profile_data.get("hostname") or f"Device-{mac_clean[-5:].replace(':', '')}",
                    role=profile_data.get("role", "workstation"),
                    status=profile_data.get("status", "NORMAL"),
                    anomaly_score=float(profile_data.get("anomaly_score", 0.0)),
                    time_profile=profile_data.get(
                        "time_profile",
                        {
                            "active_start_hour": 8,
                            "active_end_hour": 20,
                            "active_days": [1, 2, 3, 4, 5],
                            "total_sessions_tracked": 0,
                        },
                    ),
                    network_policy=net_pol,
                    traffic_baseline={"avg_hourly_bytes": 0, "max_burst_bytes": 0, "observed_flows": 0},
                    recent_violations=[],
                    last_seen=now,
                    created_at=now,
                    updated_at=now,
                )
                sess.add(obj)
            else:
                obj.last_seen = now
                obj.updated_at = now
                if "current_ip" in profile_data:
                    obj.current_ip = profile_data["current_ip"]
                if profile_data.get("hostname"):
                    obj.hostname = profile_data["hostname"]
                if "status" in profile_data:
                    obj.status = profile_data["status"]
                if "anomaly_score" in profile_data:
                    obj.anomaly_score = float(profile_data["anomaly_score"])
                if profile_data.get("allowed_destinations"):
                    net_pol = dict(obj.network_policy or {})
                    existing_dests = list(net_pol.get("allowed_destinations", []))
                    net_pol["allowed_destinations"] = list(set(existing_dests + profile_data["allowed_destinations"]))
                    obj.network_policy = net_pol
            await sess.commit()
            return self._to_dict(obj)

    async def log_violation(
        self,
        mac: str,
        violation: Dict[str, Any],
        new_status: str = "COMPROMISED",
        anomaly_score: float = 0.85,
    ) -> None:
        mac_clean = mac.upper()
        now = time.time()
        entry = dict(violation)
        entry["timestamp"] = now
        async with PostgresManager.session() as sess:
            obj = (
                await sess.execute(select(DeviceBehaviorModel).where(DeviceBehaviorModel.mac == mac_clean))
            ).scalar_one_or_none()
            if obj is None:
                return
            obj.status = new_status
            obj.anomaly_score = anomaly_score
            obj.updated_at = now
            violations = list(obj.recent_violations or [])
            violations.append(entry)
            obj.recent_violations = violations[-20:]
            await sess.commit()

    async def set_quarantine_status(self, mac: str, is_quarantined: bool, reason: str = "") -> None:
        mac_clean = mac.upper()
        now = time.time()
        async with PostgresManager.session() as sess:
            obj = (
                await sess.execute(select(DeviceBehaviorModel).where(DeviceBehaviorModel.mac == mac_clean))
            ).scalar_one_or_none()
            if obj is None:
                return
            obj.status = "QUARANTINED" if is_quarantined else "NORMAL"
            obj.anomaly_score = 1.0 if is_quarantined else 0.0
            obj.quarantine_reason = reason if is_quarantined else None
            obj.updated_at = now
            extra = dict(obj.extra_metadata or {})
            extra["quarantined_at"] = now if is_quarantined else None
            obj.extra_metadata = extra
            await sess.commit()

    async def update_by_mac(self, mac: str, updates: Dict[str, Any]) -> None:
        mac_clean = mac.upper()
        async with PostgresManager.session() as sess:
            obj = (
                await sess.execute(select(DeviceBehaviorModel).where(DeviceBehaviorModel.mac == mac_clean))
            ).scalar_one_or_none()
            if obj is None:
                return
            extra = dict(obj.extra_metadata or {})
            for k, v in updates.items():
                if k in self._column_names:
                    setattr(obj, k, v)
                else:
                    extra[k] = v
            obj.extra_metadata = extra
            obj.updated_at = updates.get("updated_at", time.time())
            await sess.commit()

    async def add_allowed_destination(self, mac: str, destination_ip: str) -> None:
        mac_clean = mac.upper()
        async with PostgresManager.session() as sess:
            obj = (
                await sess.execute(select(DeviceBehaviorModel).where(DeviceBehaviorModel.mac == mac_clean))
            ).scalar_one_or_none()
            if obj is None:
                return
            net_pol = dict(obj.network_policy or {})
            allowed = list(net_pol.get("allowed_destinations", []))
            if destination_ip not in allowed:
                allowed.append(destination_ip)
                net_pol["allowed_destinations"] = allowed
                obj.network_policy = net_pol
                obj.updated_at = time.time()
                await sess.commit()


class PostgresPipelineSequenceRepository(PostgresBaseRepository):
    """Atomic compare-and-swap sequence tracker backed by PostgreSQL row updates."""

    def __init__(self):
        super().__init__(PipelineSequenceModel, "pipeline_sequences")

    async def advance_sequence(
        self,
        tenant_id: str,
        sensor_id: str,
        sequence: int,
        timestamp: float,
        now_ts: float,
    ) -> Tuple[str, int]:
        composite_key = f"{tenant_id}:{sensor_id}"
        async with PostgresManager.session() as sess:
            existing = await sess.get(PipelineSequenceModel, composite_key)
            if existing is None:
                sess.add(
                    PipelineSequenceModel(
                        id=composite_key,
                        tenant_id=tenant_id,
                        sensor_id=sensor_id,
                        last_sequence=sequence,
                        last_timestamp=timestamp,
                        updated_at=now_ts,
                    )
                )
                try:
                    await sess.commit()
                    return "ok", 0
                except IntegrityError:
                    await sess.rollback()
                    existing = await sess.get(PipelineSequenceModel, composite_key)
                    if existing is None:
                        return "race_conflict", 0

            current_last = int(existing.last_sequence)
            if sequence == current_last:
                return "duplicate", current_last
            if sequence < current_last:
                return "out_of_order", current_last

            res = await sess.execute(
                update(PipelineSequenceModel)
                .where(
                    PipelineSequenceModel.id == composite_key,
                    PipelineSequenceModel.last_sequence < sequence,
                )
                .values(
                    last_sequence=sequence,
                    last_timestamp=timestamp,
                    updated_at=now_ts,
                )
            )
            await sess.commit()
            if (res.rowcount or 0) == 0:
                return "race_conflict", current_last
            return "ok", current_last


class PostgresAuditLogsRepository(PostgresBaseRepository):
    """
    Audit log repository with serialized tail-read/insert to prevent hash-chain forks
    across concurrent FastAPI workers.
    """

    def __init__(self):
        super().__init__(AuditLogModel, "audit_logs")

    async def get_chain_tail(self) -> Tuple[int, Optional[str]]:
        async with PostgresManager.session() as sess:
            stmt = select(AuditLogModel).order_by(AuditLogModel.sequence_number.desc()).limit(1)
            row = (await sess.execute(stmt)).scalar_one_or_none()
            if row is None or row.sequence_number is None:
                return 0, None
            return int(row.sequence_number), row.entry_hash

    async def append_sealed_entry_atomic(self, genesis_hash: str, build_entry_fn: Any) -> Dict[str, Any]:
        """
        Atomically acquires a cross-worker lock, reads the chain tail, builds the
        next hash-chained entry via build_entry_fn(last_seq, last_hash), and commits.
        Prevents SHA-256 hash-chain forks across multi-worker PostgreSQL deployments.
        """
        async with PostgresManager.session() as sess:
            if not PostgresManager.is_sqlite():
                # Transaction-scoped PostgreSQL advisory lock serializes chain-tail appends across workers
                await sess.execute(text("SELECT pg_advisory_xact_lock(7741001)"))
            stmt = select(AuditLogModel).order_by(AuditLogModel.sequence_number.desc()).limit(1)
            row = (await sess.execute(stmt)).scalar_one_or_none()
            last_seq = int(row.sequence_number) if (row and row.sequence_number is not None) else 0
            last_hash = str(row.entry_hash) if (row and row.entry_hash) else genesis_hash

            record_dict = build_entry_fn(last_seq, last_hash)
            payload = self._split_payload(record_dict)
            payload.setdefault("id", str(record_dict.get("entry_id") or uuid.uuid4().hex))
            sess.add(AuditLogModel(**payload))
            await sess.commit()
            return record_dict


class PostgresOutboxRepository(PostgresBaseRepository):
    """Transactional outbox repository for durable ARC containment & enforcement dispatch."""

    def __init__(self):
        super().__init__(OutboxEventModel, "outbox_events")

    async def enqueue(
        self,
        tenant_id: str,
        aggregate_type: str,
        aggregate_id: str,
        event_type: str,
        payload: Dict[str, Any],
        idempotency_key: Optional[str] = None,
    ) -> str:
        async with PostgresManager.session() as sess:
            if idempotency_key:
                existing = (
                    await sess.execute(
                        select(OutboxEventModel.id).where(OutboxEventModel.idempotency_key == idempotency_key)
                    )
                ).scalar_one_or_none()
                if existing is not None:
                    return str(existing)

            oid = uuid.uuid4().hex
            obj = OutboxEventModel(
                id=oid,
                tenant_id=tenant_id,
                aggregate_type=aggregate_type,
                aggregate_id=aggregate_id,
                event_type=event_type,
                idempotency_key=idempotency_key,
                payload=payload,
                status="pending",
                attempts=0,
                created_at=time.time(),
            )
            sess.add(obj)
            try:
                await sess.commit()
                return oid
            except IntegrityError:
                await sess.rollback()
                if idempotency_key:
                    existing = (
                        await sess.execute(
                            select(OutboxEventModel.id).where(OutboxEventModel.idempotency_key == idempotency_key)
                        )
                    ).scalar_one_or_none()
                    if existing is not None:
                        return str(existing)
                raise

    async def fetch_pending(self, limit: int = 50) -> List[Dict[str, Any]]:
        return await self.list(
            filter_query={"status": "pending"},
            limit=limit,
            sort_by=[("created_at", 1)],
        )

    async def claim_pending_batch(self, worker_id: str, limit: int = 20) -> List[Dict[str, Any]]:
        """
        Atomically claims pending outbox records for one worker.
        Uses SELECT ... FOR UPDATE SKIP LOCKED on PostgreSQL so two concurrent
        backend instances never claim or double-dispatch the same command.
        """
        now = time.time()
        claimed: List[Dict[str, Any]] = []
        async with PostgresManager.session() as sess:
            if not PostgresManager.is_sqlite():
                rows = (
                    await sess.execute(
                        select(OutboxEventModel.id)
                        .where(OutboxEventModel.status == "pending")
                        .order_by(OutboxEventModel.created_at.asc())
                        .limit(int(limit))
                        .with_for_update(skip_locked=True)
                    )
                ).fetchall()
                ids = [r[0] for r in rows]
                if not ids:
                    return []
                await sess.execute(
                    update(OutboxEventModel)
                    .where(OutboxEventModel.id.in_(ids), OutboxEventModel.status == "pending")
                    .values(
                        status="processing",
                        worker_id=worker_id,
                        claimed_at=now,
                        attempts=OutboxEventModel.attempts + 1,
                    )
                )
                await sess.commit()
                objs = (
                    await sess.execute(
                        select(OutboxEventModel)
                        .where(OutboxEventModel.id.in_(ids))
                        .order_by(OutboxEventModel.created_at.asc())
                    )
                ).scalars().all()
                return [self._to_dict(o) for o in objs]

            # SQLite CAS fallback for unit/local tests
            candidates = (
                await sess.execute(
                    select(OutboxEventModel)
                    .where(OutboxEventModel.status == "pending")
                    .order_by(OutboxEventModel.created_at.asc())
                    .limit(int(limit))
                )
            ).scalars().all()
            for obj in candidates:
                res = await sess.execute(
                    update(OutboxEventModel)
                    .where(OutboxEventModel.id == obj.id, OutboxEventModel.status == "pending")
                    .values(
                        status="processing",
                        worker_id=worker_id,
                        claimed_at=now,
                        attempts=OutboxEventModel.attempts + 1,
                    )
                )
                if (res.rowcount or 0) == 1:
                    await sess.refresh(obj)
                    claimed.append(self._to_dict(obj))
            await sess.commit()
            return claimed

    async def mark_dispatched(self, outbox_id: str, execution_result: Optional[Dict[str, Any]] = None) -> None:
        now = time.time()
        updates: Dict[str, Any] = {
            "status": "dispatched",
            "dispatched_at": now,
            "completed_at": now,
        }
        if execution_result is not None:
            updates["execution_result"] = execution_result
        await self.update(outbox_id, updates)

    async def mark_failed(self, outbox_id: str, error: str, attempts: int) -> None:
        await self.update(outbox_id, {"status": "failed", "last_error": error, "attempts": attempts})

    async def reclaim_stale_processing(self, stale_seconds: float = 60.0) -> int:
        """Re-queues processing rows abandoned by a crashed worker after stale_seconds."""
        cutoff = time.time() - stale_seconds
        async with PostgresManager.session() as sess:
            res = await sess.execute(
                update(OutboxEventModel)
                .where(
                    OutboxEventModel.status == "processing",
                    OutboxEventModel.claimed_at.is_not(None),
                    OutboxEventModel.claimed_at < cutoff,
                )
                .values(status="pending", worker_id=None, claimed_at=None)
            )
            await sess.commit()
            return int(res.rowcount or 0)

    async def get_oldest_pending_age_seconds(self) -> float:
        """Returns age in seconds of the oldest unclaimed pending outbox event, or 0.0 if none."""
        async with PostgresManager.session() as sess:
            res = await sess.execute(
                select(OutboxEventModel.created_at)
                .where(OutboxEventModel.status == "pending")
                .order_by(OutboxEventModel.created_at.asc())
                .limit(1)
            )
            oldest = res.scalar_one_or_none()
            if oldest is None:
                return 0.0
            return max(0.0, time.time() - float(oldest))

    async def get_oldest_stale_processing_age_seconds(self) -> float:
        """Returns age in seconds since claimed_at of the oldest in-flight 'processing' outbox row."""
        async with PostgresManager.session() as sess:
            res = await sess.execute(
                select(OutboxEventModel.claimed_at)
                .where(
                    OutboxEventModel.status == "processing",
                    OutboxEventModel.claimed_at.is_not(None),
                )
                .order_by(OutboxEventModel.claimed_at.asc())
                .limit(1)
            )
            oldest = res.scalar_one_or_none()
            if oldest is None:
                return 0.0
            return max(0.0, time.time() - float(oldest))


class PostgresRateLimitRepository(PostgresBaseRepository):
    """Atomic shared fixed-window rate-limit counter store across backend instances."""

    def __init__(self):
        super().__init__(RateLimitCounterModel, "rate_limit_counters")

    async def incr_window(self, bucket_key: str, window_seconds: int) -> Tuple[int, int]:
        now = time.time()
        new_reset = now + float(window_seconds)
        async with PostgresManager.session() as sess:
            if not PostgresManager.is_sqlite():
                tbl = RateLimitCounterModel.__table__
                ins = pg_insert(tbl).values(
                    id=uuid.uuid4().hex,
                    bucket_key=bucket_key,
                    count=1,
                    reset_at=new_reset,
                )
                upsert = ins.on_conflict_do_update(
                    index_elements=[tbl.c.bucket_key],
                    set_={
                        "count": case((tbl.c.reset_at <= now, 1), else_=tbl.c.count + 1),
                        "reset_at": case((tbl.c.reset_at <= now, new_reset), else_=tbl.c.reset_at),
                    },
                ).returning(tbl.c.count, tbl.c.reset_at)
                row = (await sess.execute(upsert)).fetchone()
                await sess.commit()
                cnt = int(row[0])
                retry_after = max(1, int(float(row[1]) - now))
                return cnt, retry_after

            obj = (
                await sess.execute(
                    select(RateLimitCounterModel).where(RateLimitCounterModel.bucket_key == bucket_key)
                )
            ).scalar_one_or_none()
            if obj is None:
                obj = RateLimitCounterModel(
                    id=uuid.uuid4().hex,
                    bucket_key=bucket_key,
                    count=1,
                    reset_at=new_reset,
                )
                sess.add(obj)
                await sess.commit()
                return 1, max(1, int(window_seconds))
            if float(obj.reset_at) <= now:
                obj.count = 1
                obj.reset_at = new_reset
            else:
                obj.count = int(obj.count) + 1
            await sess.commit()
            return int(obj.count), max(1, int(float(obj.reset_at) - now))
