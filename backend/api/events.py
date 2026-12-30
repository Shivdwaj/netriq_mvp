from collections import OrderedDict
import hashlib
import json
import time
import uuid
from typing import List, Dict, Any, Optional, Set, Union
from fastapi import APIRouter, Depends, HTTPException, Request, Header, status
from pydantic import BaseModel, Field, field_validator

from backend.utils.logger import get_logger
from backend.auth.roles import Capabilities, Role, get_request_role
from backend.auth.permissions import require_permission
from backend.pipeline import event_bus
from backend.pipeline.schemas import (
    NormalizedSecurityEvent,
    get_utc_iso_now,
    format_utc_timestamp
)
from backend.database.collections import events_repo, threats_repo, idempotency_repo, sensors_repo
from backend.self_defense.pipeline_guard import (
    pipeline_guard,
    PipelineIntegrityError,
)

logger = get_logger(__name__)

router = APIRouter(prefix="/events", tags=["events"])


class _BoundedIdempotencyCache:
    """Bounded LRU + TTL local deduplication cache to prevent unbounded memory growth."""

    def __init__(self, maxsize: int = 50000, ttl_seconds: float = 3600.0):
        self.maxsize = maxsize
        self.ttl_seconds = ttl_seconds
        self._store: "OrderedDict[str, float]" = OrderedDict()

    def __contains__(self, key: str) -> bool:
        exp = self._store.get(key)
        if exp is None:
            return False
        if exp < time.time():
            self._store.pop(key, None)
            return False
        self._store.move_to_end(key)
        return True

    def add(self, key: str) -> None:
        self._store[key] = time.time() + self.ttl_seconds
        self._store.move_to_end(key)
        while len(self._store) > self.maxsize:
            self._store.popitem(last=False)

    def clear(self) -> None:
        self._store.clear()

    def __len__(self) -> int:
        return len(self._store)


_IDEMPOTENCY_CACHE = _BoundedIdempotencyCache()

# --- Schemas ---

class IngestEventItem(BaseModel):
    event_id: Optional[str] = None
    timestamp: Optional[Union[str, float, int]] = None
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = 0
    destination_port: Optional[int] = 0
    protocol: Optional[str] = "TCP"
    event_type: Optional[str] = "connection"
    detection_source: Optional[str] = "sensor"
    severity: Optional[str] = "INFO"
    evidence: Optional[Dict[str, Any]] = Field(default_factory=dict)

    # Permit extra attributes from Suricata/Zeek logs without rejecting payloads
    model_config = {"extra": "allow"}

class EventBatchIngestReq(BaseModel):
    sensor_id: str
    batch_id: str
    events: List[IngestEventItem]

    @field_validator("events")
    @classmethod
    def validate_events_size(cls, v):
        if not v:
            raise ValueError("Events list cannot be empty.")
        if len(v) > 1000:
            raise ValueError("Exceeded maximum batch ingestion limit (1,000 events per batch).")
        return v

class BatchIngestResponse(BaseModel):
    status: str
    batch_id: str
    sensor_id: str
    accepted_count: int
    duplicate_count: int
    accepted_event_ids: List[str]
    duplicate_event_ids: List[str]
    timestamp: str
    message: Optional[str] = None


def _extract_authenticated_tenant(req: Request) -> str:
    """
    OWASP Rule: Never trust a tenant_id supplied by an untrusted client.
    Extracts the securely verified tenant_id from the authenticated user or sensor context.
    """
    user = getattr(req.state, "user", None)
    if isinstance(user, dict) and user.get("tenant_id"):
        return user.get("tenant_id")
    return "default"


async def _get_existing_event_ids(repo: Any, tenant_id: str, event_ids: List[str]) -> Set[str]:
    """Queries the analytical repository for event_ids that already exist to prevent cross-store retry duplicates."""
    clean_ids = [str(eid) for eid in event_ids if eid]
    if not clean_ids:
        return set()
    if hasattr(repo, "_active_ch_delegate"):
        ch = repo._active_ch_delegate()
        if ch is not None and hasattr(ch, "filter_existing_event_ids"):
            return await ch.filter_existing_event_ids(tenant_id, clean_ids)
    if hasattr(repo, "list_by_field_in"):
        rows = await repo.list_by_field_in(
            tenant_id, "event_id", clean_ids, limit=max(100, len(clean_ids))
        )
        return {str(r.get("event_id")) for r in rows if r.get("event_id")}
    existing: Set[str] = set()
    for eid in clean_ids:
        rows = await repo.list(filter_query={"tenant_id": tenant_id, "event_id": eid}, limit=1)
        if rows:
            existing.add(eid)
    return existing


async def ingest_normalized_events_durable(
    *,
    tenant_id: str,
    sensor_id: str,
    batch_id: str,
    effective_idem_key: str,
    verdict: Any,
    events: List[NormalizedSecurityEvent],
    aggregate_type: str = "telemetry_batch",
) -> Dict[str, Any]:
    """
    Shared durable ingestion pipeline used by both /events/batch and raw sensor routes:
    1. Read-only batch & per-event idempotency check.
    2. Analytical persistence (events_repo + threats_repo) with cross-store event_id deduplication.
    3. Atomic PostgreSQL commit (PipelineSequenceModel CAS + IdempotencyRecordModel + OutboxEventModel)
       or non-PG fallback.
    4. Post-commit EventBus publish via publish_and_wait(), marking outbox dispatched only when all
       subscribers complete cleanly.
    """
    now_iso = get_utc_iso_now()
    now_ts = time.time()
    cached_batch_key = f"batch:{sensor_id}:{effective_idem_key}"
    all_input_ids = [e.event_id for e in events]

    def _dup_result() -> Dict[str, Any]:
        return {
            "is_duplicate_batch": True,
            "accepted_count": 0,
            "duplicate_count": len(events),
            "accepted_event_ids": [],
            "duplicate_event_ids": all_input_ids,
            "published_count": 0,
            "all_published": True,
            "outbox_id": None,
            "timestamp": now_iso,
        }

    if cached_batch_key in _IDEMPOTENCY_CACHE:
        return _dup_result()

    existing_batch = await idempotency_repo.list(filter_query={"key": cached_batch_key}, limit=1)
    if existing_batch:
        _IDEMPOTENCY_CACHE.add(cached_batch_key)
        return _dup_result()

    from backend.database.redis_store import RedisManager
    try:
        if RedisManager.is_connected() and RedisManager.client is not None:
            if await RedisManager.client.get(f"idem:{cached_batch_key}"):
                _IDEMPOTENCY_CACHE.add(cached_batch_key)
                return _dup_result()
    except Exception:
        pass

    seq_num = int(getattr(verdict, "sequence_number", 0) or 0)
    if not events and seq_num <= 0:
        return {
            "is_duplicate_batch": False,
            "accepted_count": 0,
            "duplicate_count": 0,
            "accepted_event_ids": [],
            "duplicate_event_ids": [],
            "published_count": 0,
            "all_published": True,
            "outbox_id": None,
            "timestamp": now_iso,
        }

    accepted_event_ids: List[str] = []
    duplicate_event_ids: List[str] = []
    new_event_docs: List[Dict[str, Any]] = []
    accepted_events: List[NormalizedSecurityEvent] = []
    staged_event_keys: List[str] = []
    seen_in_batch: Set[str] = set()

    for normalized in events:
        evt_id = normalized.event_id
        if evt_id in seen_in_batch:
            duplicate_event_ids.append(evt_id)
            continue
        seen_in_batch.add(evt_id)

        evt_cache_key = f"evt:{tenant_id}:{evt_id}"
        if evt_cache_key in _IDEMPOTENCY_CACHE:
            duplicate_event_ids.append(evt_id)
            continue

        existing_evt = await idempotency_repo.list(filter_query={"key": evt_cache_key}, limit=1)
        if existing_evt:
            _IDEMPOTENCY_CACHE.add(evt_cache_key)
            duplicate_event_ids.append(evt_id)
            continue

        accepted_event_ids.append(evt_id)
        staged_event_keys.append(evt_cache_key)
        accepted_events.append(normalized)
        evt_doc = normalized.model_dump()
        evt_doc["created_at"] = now_ts
        new_event_docs.append(evt_doc)

    # 1. Durably persist analytical events & threats FIRST (fail-closed: never acknowledge unsaved data)
    try:
        if new_event_docs:
            candidate_ids = [doc["event_id"] for doc in new_event_docs]
            existing_ch_events = await _get_existing_event_ids(events_repo, tenant_id, candidate_ids)

            threat_docs = [
                doc for doc in new_event_docs
                if doc.get("severity") in ["MEDIUM", "HIGH", "CRITICAL"]
                or doc.get("event_type") in ["alert", "anomaly"]
            ]
            existing_ch_threats = await _get_existing_event_ids(
                threats_repo, tenant_id, [doc["event_id"] for doc in threat_docs]
            )

            for doc in new_event_docs:
                eid = doc["event_id"]
                if eid not in existing_ch_events:
                    await events_repo.create(doc)
                is_threat = (
                    doc.get("severity") in ["MEDIUM", "HIGH", "CRITICAL"]
                    or doc.get("event_type") in ["alert", "anomaly"]
                )
                if is_threat and eid not in existing_ch_threats:
                    evidence = doc.get("evidence") or {}
                    prediction_label = (
                        evidence.get("alert_name")
                        or evidence.get("signature")
                        or f"{doc['detection_source'].upper()} {doc['event_type'].upper()}"
                    )
                    await threats_repo.create({
                        "event_id": eid,
                        "tenant_id": doc["tenant_id"],
                        "sensor_id": doc.get("sensor_id", sensor_id),
                        "timestamp": now_ts,
                        "timestamp_iso": doc["timestamp"],
                        "src_ip": doc["source_ip"],
                        "dst_ip": doc["destination_ip"],
                        "src_port": doc["source_port"],
                        "dst_port": doc["destination_port"],
                        "protocol": doc["protocol"],
                        "prediction": prediction_label,
                        "severity": doc["severity"].lower(),
                        "confidence": float(evidence.get("confidence", 0.85)),
                        "detection_source": doc["detection_source"],
                    })
    except Exception as db_err:
        logger.error(f"[EventsAPI] Durable event persistence failed for batch '{batch_id}': {db_err}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Durable event storage failed; batch not acknowledged. Safe to retry.",
        )

    # 2. Commit idempotency + sequence CAS + downstream outbox atomically in PostgreSQL
    outbox_id: Optional[str] = None
    from backend.database.postgres.connection import PostgresManager

    if PostgresManager.is_connected():
        from sqlalchemy import select, update
        from sqlalchemy.exc import IntegrityError
        from backend.database.postgres.models import (
            IdempotencyRecordModel,
            OutboxEventModel,
            PipelineSequenceModel,
        )

        try:
            async with PostgresManager.session() as sess:
                existing_in_tx = (
                    await sess.execute(
                        select(IdempotencyRecordModel.id)
                        .where(IdempotencyRecordModel.key == cached_batch_key)
                        .limit(1)
                    )
                ).scalar_one_or_none()
                if existing_in_tx is not None:
                    await sess.rollback()
                    _IDEMPOTENCY_CACHE.add(cached_batch_key)
                    return _dup_result()

                if seq_num > 0:
                    composite_key = f"{tenant_id}:{sensor_id}"
                    seq_row = await sess.get(PipelineSequenceModel, composite_key)
                    if seq_row is None:
                        sess.add(
                            PipelineSequenceModel(
                                id=composite_key,
                                tenant_id=tenant_id,
                                sensor_id=sensor_id,
                                last_sequence=seq_num,
                                last_timestamp=verdict.timestamp,
                                updated_at=now_ts,
                            )
                        )
                    else:
                        if seq_num <= seq_row.last_sequence:
                            await sess.rollback()
                            raise HTTPException(
                                status_code=status.HTTP_409_CONFLICT,
                                detail=f"Sequence {seq_num} rejected (anti-replay).",
                            )
                        cas_res = await sess.execute(
                            update(PipelineSequenceModel)
                            .where(
                                PipelineSequenceModel.id == composite_key,
                                PipelineSequenceModel.last_sequence < seq_num,
                            )
                            .values(
                                last_sequence=seq_num,
                                last_timestamp=verdict.timestamp,
                                updated_at=now_ts,
                            )
                        )
                        if (cas_res.rowcount or 0) == 0:
                            await sess.rollback()
                            raise HTTPException(
                                status_code=status.HTTP_409_CONFLICT,
                                detail=f"Concurrent sequence race rejected for seq={seq_num}.",
                            )

                sess.add(
                    IdempotencyRecordModel(
                        key=cached_batch_key,
                        tenant_id=tenant_id,
                        timestamp=now_ts,
                        created_at=now_ts,
                    )
                )
                for e_key in staged_event_keys:
                    sess.add(
                        IdempotencyRecordModel(
                            key=e_key,
                            tenant_id=tenant_id,
                            timestamp=now_ts,
                            created_at=now_ts,
                        )
                    )

                if accepted_events:
                    outbox_id = uuid.uuid4().hex
                    sess.add(
                        OutboxEventModel(
                            id=outbox_id,
                            tenant_id=tenant_id,
                            aggregate_type=aggregate_type,
                            aggregate_id=batch_id,
                            event_type="EVENT_BUS_PUBLISH",
                            idempotency_key=f"bus:{cached_batch_key}",
                            payload={
                                "sensor_id": sensor_id,
                                "events": [ev.model_dump() for ev in accepted_events],
                            },
                            status="pending",
                            created_at=now_ts,
                        )
                    )

                await sess.commit()
        except HTTPException:
            raise
        except IntegrityError:
            _IDEMPOTENCY_CACHE.add(cached_batch_key)
            return _dup_result()
        except Exception as tx_err:
            logger.error(f"[EventsAPI] Atomic ingest commit failed for batch '{batch_id}': {tx_err}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Atomic batch commit failed; retry safely.",
            )
    else:
        created_idem_keys: List[str] = []
        try:
            await idempotency_repo.create({"key": cached_batch_key, "tenant_id": tenant_id, "timestamp": now_ts})
            created_idem_keys.append(cached_batch_key)
            for e_key in staged_event_keys:
                await idempotency_repo.create({"key": e_key, "tenant_id": tenant_id, "timestamp": now_ts})
                created_idem_keys.append(e_key)
        except Exception as idem_err:
            for k in created_idem_keys:
                try:
                    rows = await idempotency_repo.list(filter_query={"key": k}, limit=1)
                    if rows and rows[0].get("id"):
                        await idempotency_repo.delete(str(rows[0]["id"]))
                except Exception:
                    pass
            logger.error(f"[EventsAPI] Fallback idempotency commit failed for batch '{batch_id}': {idem_err}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Fallback batch commit failed; retry safely.",
            )

        if seq_num > 0:
            try:
                await pipeline_guard.verify_and_advance_sequence_atomic(
                    tenant_id=tenant_id,
                    sensor_id=sensor_id,
                    sequence=seq_num,
                    timestamp=verdict.timestamp,
                )
            except PipelineIntegrityError as pie:
                for k in created_idem_keys:
                    try:
                        rows = await idempotency_repo.list(filter_query={"key": k}, limit=1)
                        if rows and rows[0].get("id"):
                            await idempotency_repo.delete(str(rows[0]["id"]))
                    except Exception:
                        pass
                raise HTTPException(status_code=pie.status_code, detail=str(pie))

    # Populate ephemeral caches only AFTER durable commit succeeded
    _IDEMPOTENCY_CACHE.add(cached_batch_key)
    for e_key in staged_event_keys:
        _IDEMPOTENCY_CACHE.add(e_key)
    await RedisManager.check_and_set_idempotency(f"idem:{cached_batch_key}", ttl_seconds=86400)

    # 3. Publish committed events downstream AFTER commit, awaiting subscriber completion
    all_published = True
    published_count = 0
    for normalized in accepted_events:
        try:
            pub_ok = await event_bus.publish_and_wait(normalized)
            if pub_ok:
                published_count += 1
            else:
                all_published = False
        except Exception as bus_err:
            all_published = False
            logger.warning(f"[EventsAPI] Error publishing committed event {normalized.event_id}: {bus_err}")

    if outbox_id and all_published and PostgresManager.is_connected():
        try:
            from backend.database.collections import outbox_repo
            await outbox_repo._active_pg_delegate().mark_dispatched(
                outbox_id, {"published": len(accepted_events), "mode": "immediate_post_commit"}
            )
        except Exception:
            pass

    logger.info(
        f"[EventsAPI] Ingested batch '{batch_id}' from sensor '{sensor_id}' "
        f"(Accepted: {len(accepted_event_ids)}, Duplicates: {len(duplicate_event_ids)}, bus_ok={all_published})"
    )

    return {
        "is_duplicate_batch": False,
        "accepted_count": len(accepted_event_ids),
        "duplicate_count": len(duplicate_event_ids),
        "accepted_event_ids": accepted_event_ids,
        "duplicate_event_ids": duplicate_event_ids,
        "published_count": published_count,
        "all_published": all_published,
        "outbox_id": outbox_id,
        "timestamp": now_iso,
    }


# --- Batch Ingestion Endpoint (A. Local sensor -> Central platform) ---

@router.post(
    "/batch",
    response_model=BatchIngestResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_permission(Capabilities.INGEST_EVENTS))],
)
async def ingest_event_batch(
    payload: EventBatchIngestReq,
    req: Request,
    idempotency_key: Optional[str] = Header(None, alias="X-Idempotency-Key")
):
    """
    Submits a batch of collected events from a registered software sensor daemon.
    Guarantees strict sensor binding, bounded idempotency, deferred sequence advancement,
    fail-closed durable persistence before acknowledgment, and post-commit downstream publish.
    """
    auth_user = getattr(req.state, "user", None)
    if not auth_user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide valid sensor credentials."
        )

    tenant_id = _extract_authenticated_tenant(req)
    role = get_request_role(req)
    sensor_id = payload.sensor_id

    # Bind submitted payload.sensor_id strictly to authenticated sensor identity and live DB state
    if role == Role.SENSOR:
        auth_sensor_id = auth_user.get("sensor_id") or auth_user.get("sub")
        if not auth_sensor_id or sensor_id != auth_sensor_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Sensor identity mismatch: authenticated '{auth_sensor_id}' cannot submit events as '{sensor_id}'.",
            )
        try:
            s_recs = await sensors_repo.list(filter_query={"sensor_id": sensor_id, "tenant_id": tenant_id}, limit=1)
        except Exception as db_err:
            logger.error(f"[EventsAPI] Sensor verification lookup failed for {sensor_id}: {db_err}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Sensor verification store temporarily unavailable.",
            ) from db_err
        if not s_recs:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sensor authentication failed: Registered sensor record not found.",
            )
        s_doc = s_recs[0]
        if not s_doc.get("is_active", True) or s_doc.get("status") in (
            "revoked",
            "deactivated",
            "disabled",
            "quarantined",
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sensor authentication failed: Sensor has been revoked, deactivated, or quarantined.",
            )
    elif role != Role.ADMIN:
        sensors = await sensors_repo.list(filter_query={"sensor_id": sensor_id, "tenant_id": tenant_id}, limit=1)
        if not sensors:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Sensor '{sensor_id}' is not owned by tenant '{tenant_id}'.",
            )

    # Pipeline Integrity Guard Check (deferred sequence commit so failed persistence allows retry)
    raw_body = await req.body()
    try:
        verdict = await pipeline_guard.verify_request(
            raw_body=raw_body,
            headers=dict(req.headers),
            authenticated_sensor_id=sensor_id,
            authenticated_tenant_id=tenant_id,
            defer_sequence_commit=True,
        )
    except PipelineIntegrityError as pie:
        raise HTTPException(status_code=pie.status_code, detail=str(pie))

    batch_id = payload.batch_id
    effective_idem_key = idempotency_key or batch_id
    now_iso = get_utc_iso_now()

    normalized_events = [
        NormalizedSecurityEvent(
            event_id=raw_evt.event_id or f"{batch_id}-{idx}",
            tenant_id=tenant_id,
            sensor_id=sensor_id,
            timestamp=format_utc_timestamp(raw_evt.timestamp),
            source_ip=raw_evt.source_ip,
            destination_ip=raw_evt.destination_ip,
            source_port=raw_evt.source_port or 0,
            destination_port=raw_evt.destination_port or 0,
            protocol=raw_evt.protocol or "TCP",
            event_type=raw_evt.event_type or "connection",
            detection_source=raw_evt.detection_source or "sensor",
            severity=raw_evt.severity or "INFO",
            evidence=raw_evt.evidence or {},
            ingestion_time=now_iso,
        )
        for idx, raw_evt in enumerate(payload.events)
    ]

    result = await ingest_normalized_events_durable(
        tenant_id=tenant_id,
        sensor_id=sensor_id,
        batch_id=batch_id,
        effective_idem_key=effective_idem_key,
        verdict=verdict,
        events=normalized_events,
        aggregate_type="telemetry_batch",
    )

    if result["is_duplicate_batch"]:
        return BatchIngestResponse(
            status="acknowledged",
            batch_id=batch_id,
            sensor_id=sensor_id,
            accepted_count=0,
            duplicate_count=result["duplicate_count"],
            accepted_event_ids=[],
            duplicate_event_ids=result["duplicate_event_ids"],
            timestamp=result["timestamp"],
            message="Batch previously processed; duplicate batch safely acknowledged.",
        )

    return BatchIngestResponse(
        status="acknowledged",
        batch_id=batch_id,
        sensor_id=sensor_id,
        accepted_count=result["accepted_count"],
        duplicate_count=result["duplicate_count"],
        accepted_event_ids=result["accepted_event_ids"],
        duplicate_event_ids=result["duplicate_event_ids"],
        timestamp=result["timestamp"],
        message=(
            f"Batch processed. {result['accepted_count']} accepted, "
            f"{result['duplicate_count']} duplicates ignored."
        ),
    )


# --- Event Retrieval Endpoints (B. Dashboard -> Backend) ---

@router.get("", dependencies=[Depends(require_permission(Capabilities.VIEW_RAW_LOGS))])
async def list_events(
    req: Request,
    limit: int = 50,
    offset: int = 0,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    sensor_id: Optional[str] = None
):
    """
    Retrieves events for the SOC dashboard and analysts.
    Strictly scoped to the caller's organization.
    """
    try:
        tenant_id = _extract_authenticated_tenant(req)
        role = get_request_role(req)

        filter_q: Dict[str, Any] = {}
        if role != Role.ADMIN or tenant_id != "global":
            filter_q["tenant_id"] = tenant_id

        if source_ip:
            filter_q["source_ip"] = source_ip.strip()
        if destination_ip:
            filter_q["destination_ip"] = destination_ip.strip()
        if protocol:
            filter_q["protocol"] = protocol.strip().upper()
        if event_type:
            filter_q["event_type"] = event_type.strip().lower()
        if severity:
            filter_q["severity"] = severity.strip().upper()
        if sensor_id:
            filter_q["sensor_id"] = sensor_id.strip()

        bounded_limit = min(max(1, limit), 200)
        bounded_offset = min(max(0, offset), 10000)
        docs = await events_repo.list(
            filter_query=filter_q,
            limit=bounded_limit,
            skip=bounded_offset,
            sort_by=[("timestamp", -1)]
        )

        return docs
    except Exception as e:
        logger.error(f"[EventsAPI] Failed to retrieve events: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to retrieve events")


@router.get("/{event_id}", dependencies=[Depends(require_permission(Capabilities.VIEW_RAW_LOGS))])
async def get_event_detail(event_id: str, req: Request):
    """Retrieves single event details with tenant verification."""
    try:
        tenant_id = _extract_authenticated_tenant(req)
        role = get_request_role(req)

        filter_q = {"event_id": event_id}
        if role != Role.ADMIN or tenant_id != "global":
            filter_q["tenant_id"] = tenant_id

        docs = await events_repo.list(filter_query=filter_q, limit=1)
        if not docs:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Event '{event_id}' not found")

        return docs[0]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[EventsAPI] Failed to get event {event_id}: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to retrieve event detail")


# --- Cross-Sensor External Alert / UEBA / Defender Ingestion (Phase 1.3) ---

class ExternalAlertItem(BaseModel):
    external_id: Optional[str] = None
    vendor: str = Field(default="defender", description="defender, entra_id, ueba, firewall, sysmon, generic")
    title: str
    severity: str = Field(default="HIGH")
    category: Optional[str] = Field(default="identity_anomaly")
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = 0
    hostname: Optional[str] = None
    user: Optional[str] = None
    process_name: Optional[str] = None
    mitre_technique: Optional[str] = None
    timestamp: Optional[float] = None
    raw: Dict[str, Any] = Field(default_factory=dict)


class ExternalAlertBatchReq(BaseModel):
    sensor_id: str = Field(default="external-connector")
    alerts: List[ExternalAlertItem] = Field(..., min_length=1, max_length=500)


@router.post(
    "/external-alerts",
    response_model=BatchIngestResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_permission(Capabilities.INGEST_EVENTS))],
)
async def ingest_external_alerts(
    payload: ExternalAlertBatchReq,
    req: Request,
    x_idempotency_key: Optional[str] = Header(None, alias="X-Idempotency-Key"),
):
    """
    Normalizes external Defender / Entra ID / UEBA / Sysmon / Firewall alerts into NCEF
    and routes them through durable ingestion + trust-weighted cross-sensor correlation.
    """
    from backend.pipeline.schemas import (
        DetectionSource,
        DeviceIdentity,
        EndpointDetails,
        EventType,
        NetworkDetails,
        SeverityLevel,
    )

    auth_user = getattr(req.state, "user", None)
    if not auth_user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")

    tenant_id = _extract_authenticated_tenant(req)
    auth_sensor_id = str(auth_user.get("sensor_id") or "").strip()
    if auth_sensor_id and payload.sensor_id != "external-connector" and payload.sensor_id != auth_sensor_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sensor identity cannot impersonate another sensor_id.",
        )
    sensor_id = auth_sensor_id or payload.sensor_id or "external-connector"
    if sensor_id != "external-connector":
        try:
            existing_sensors = await sensors_repo.list({"sensor_id": sensor_id}, limit=1)
            if existing_sensors and existing_sensors[0].get("tenant_id") and existing_sensors[0].get("tenant_id") != tenant_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cross-tenant sensor reference prohibited.",
                )
        except HTTPException:
            raise
        except Exception as s_err:
            logger.error(f"[EventsAPI] Failed sensor tenant verification for external alerts: {s_err}")
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Sensor verification store unavailable.")

    sev_map = {
        "CRITICAL": SeverityLevel.CRITICAL,
        "HIGH": SeverityLevel.HIGH,
        "MEDIUM": SeverityLevel.MEDIUM,
        "LOW": SeverityLevel.LOW,
        "INFO": SeverityLevel.INFO,
    }

    normalized_batch: List[NormalizedSecurityEvent] = []
    for item in payload.alerts:
        vendor_l = item.vendor.strip().lower()
        cat_l = (item.category or "").strip().lower()
        if "auth" in cat_l or vendor_l in ("entra_id", "ueba"):
            ev_type = EventType.USER_AUTHENTICATION
        elif item.process_name:
            ev_type = EventType.PROCESS_EXECUTION
        else:
            ev_type = EventType.ALERT

        sev = sev_map.get(item.severity.strip().upper(), SeverityLevel.HIGH)
        src_ip = item.source_ip or "0.0.0.0"
        dst_ip = item.destination_ip or "0.0.0.0"

        normalized_batch.append(
            NormalizedSecurityEvent(
                event_id=(
                    item.external_id
                    or f"ext-{hashlib.sha256(f'{tenant_id}:{sensor_id}:{vendor_l}:{item.title}:{item.timestamp}:{src_ip}:{dst_ip}:{item.process_name}'.encode('utf-8')).hexdigest()[:16]}"
                ),
                timestamp=format_utc_timestamp(item.timestamp),
                event_type=ev_type,
                detection_source=DetectionSource.ENDPOINT_AGENT if vendor_l != "firewall" else DetectionSource.NETRIQ,
                severity=sev,
                tenant_id=tenant_id,
                sensor_id=sensor_id,
                source_ip=src_ip,
                destination_ip=dst_ip,
                destination_port=int(item.destination_port or 0),
                device=DeviceIdentity(
                    ip=item.source_ip,
                    hostname=item.hostname or "unknown",
                    logged_in_user=item.user,
                    is_managed=True,
                ),
                network=NetworkDetails(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=int(item.destination_port or 0),
                    direction="internal",
                ),
                endpoint=EndpointDetails(
                    process_name=item.process_name,
                    user=item.user,
                    is_suspicious=True,
                    suspicious_reason=item.title,
                ),
                evidence={
                    "external_alert": True,
                    "vendor": vendor_l,
                    "title": item.title,
                    "summary": item.title,
                    "mitre": item.mitre_technique or "T1078 Valid Accounts",
                    "raw": item.raw,
                },
            )
        )

    batch_key = x_idempotency_key or (
        f"ext:{tenant_id}:{hashlib.sha256(json.dumps([a.model_dump(mode='json') for a in payload.alerts], sort_keys=True, default=str).encode('utf-8')).hexdigest()[:20]}"
    )
    result = await ingest_normalized_events_durable(
        tenant_id=tenant_id,
        sensor_id=sensor_id,
        batch_id=batch_key,
        effective_idem_key=batch_key,
        verdict=None,
        events=normalized_batch,
        aggregate_type="external_alerts",
    )
    return BatchIngestResponse(
        status="duplicate_ignored" if result["is_duplicate_batch"] else "success",
        batch_id=batch_key,
        sensor_id=sensor_id,
        is_duplicate_batch=result["is_duplicate_batch"],
        accepted_count=result["accepted_count"],
        duplicate_count=result["duplicate_count"],
        accepted_event_ids=result["accepted_event_ids"],
        duplicate_event_ids=result["duplicate_event_ids"],
        timestamp=result["timestamp"],
        message=f"External alerts processed: {result['accepted_count']} accepted, {result['duplicate_count']} duplicates ignored.",
    )

