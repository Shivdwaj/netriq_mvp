from typing import List, Dict, Any, Union, Optional, Tuple
import os
import hashlib
import time
import json
import uuid
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Request, Header, status
from pydantic import BaseModel

from backend.auth.roles import Capabilities, Role, get_request_role
from backend.auth.permissions import require_permission
from backend.config.security import is_production_env
from backend.utils.logger import get_logger
from backend.adapters import suricata_adapter, zeek_adapter
from backend.api.events import _BoundedIdempotencyCache, ingest_normalized_events_durable
from backend.pipeline.deduplicator import deduplicator
from backend.services.central_management_service import central_management_service
from backend.schemas.management import (
    SensorRegistrationReq,
    SensorRegistrationResponse,
    SensorHeartbeatReq,
    SensorItem
)
from backend.database.collections import sensors_repo
from backend.self_defense.pipeline_guard import (
    pipeline_guard,
    PipelineIntegrityError,
)

logger = get_logger(__name__)
router = APIRouter(prefix="/sensors", tags=["sensors"])

class IngestResponse(BaseModel):
    status: str
    events_ingested: int
    events_published: int
    events_transformed: int = 0
    events_rejected: int = 0
    partial_failure: bool = False

# Bounded LRU + TTL replay protection (never wipes entire cache on capacity)
_MAX_REPLAY_CACHE = 100000
_INGEST_REPLAY_CACHE = _BoundedIdempotencyCache(maxsize=_MAX_REPLAY_CACHE, ttl_seconds=3600.0)

async def require_sensor_identity(req: Request) -> Dict[str, Any]:
    """
    Dedicated sensor-ingestion permission dependency.
    Strictly restricts raw sensor telemetry routes to registered, active sensor
    identities ('sensor' or 'sensor_ingest') bound to their tenant.
    Human accounts (Admin, Analyst, Viewer) are explicitly rejected.
    """
    auth_user = getattr(req.state, "user", None)
    x_sensor_key = req.headers.get("X-Sensor-Key")

    if not auth_user and x_sensor_key:
        try:
            key_hash = hashlib.sha256(x_sensor_key.encode("utf-8")).hexdigest()
            sensors = await sensors_repo.list(filter_query={"api_key_hash": key_hash}, limit=1)
        except Exception as e:
            logger.error(f"Error verifying sensor API key: {e}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Sensor authentication store temporarily unavailable.",
            ) from e
        if sensors:
            s = sensors[0]
            sensor_tenant = str(s.get("tenant_id") or "default").strip()
            header_tenant = req.headers.get("X-Tenant-ID")
            if header_tenant and header_tenant.strip() != sensor_tenant:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: Sensor tenant identity mismatch.",
                )
            if not s.get("is_active", True) or s.get("status") in (
                "revoked",
                "deactivated",
                "disabled",
                "quarantined",
            ):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Sensor authentication failed: Sensor key has been revoked, deactivated, or quarantined.",
                )
            auth_user = {
                "sub": s["sensor_id"],
                "sensor_id": s["sensor_id"],
                "username": s.get("name", "sensor"),
                "role": "sensor",
                "tenant_id": sensor_tenant,
                "software_type": s.get("software_type", "sensor"),
            }
            req.state.user = auth_user

    if not auth_user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sensor authentication required: Provide a valid 'X-Sensor-Key' header or sensor Bearer token.",
        )

    user_role = auth_user.get("role")
    if user_role not in ("sensor", "sensor_ingest"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Raw sensor telemetry ingestion is restricted to registered sensor identities.",
        )

    sensor_id = auth_user.get("sensor_id") or auth_user.get("sub")
    if not sensor_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sensor authentication failed: Missing sensor identity.",
        )

    auth_tenant = str(auth_user.get("tenant_id") or "default").strip()
    try:
        s_recs = await sensors_repo.list(
            filter_query={"sensor_id": sensor_id, "tenant_id": auth_tenant},
            limit=1,
        )
        if not s_recs:
            cross_recs = await sensors_repo.list(filter_query={"sensor_id": sensor_id}, limit=1)
            if cross_recs:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: Sensor tenant identity mismatch.",
                )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error checking sensor record for {sensor_id} (tenant={auth_tenant}): {e}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Sensor verification store temporarily unavailable.",
        ) from e

    if not s_recs:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sensor authentication failed: Registered sensor record not found.",
        )

    sensor_doc = s_recs[0]
    if not sensor_doc.get("is_active", True) or sensor_doc.get("status") in (
        "revoked",
        "deactivated",
        "disabled",
        "quarantined",
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sensor authentication failed: Sensor has been revoked, deactivated, or quarantined.",
        )

    auth_tenant = str(auth_user.get("tenant_id") or "default").strip()
    db_tenant = str(sensor_doc.get("tenant_id") or "default").strip()
    if auth_tenant != db_tenant:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Sensor tenant identity mismatch.",
        )

    return auth_user

def _get_request_tenant(req: Request) -> str:
    """
    Extracts and strictly isolates tenant_id.
    Prevents cross-tenant parameter tampering:
    - Normal users/analysts are strictly confined to their assigned token tenant_id.
    - Only Role.ADMIN can specify an arbitrary X-Tenant-ID header.
    """
    auth_user = getattr(req.state, "user", None)
    role = get_request_role(req)

    # 1. Authenticated user identity on request state
    if isinstance(auth_user, dict):
        user_tenant = auth_user.get("tenant_id") or "default"
        if role == Role.ADMIN:
            return req.headers.get("X-Tenant-ID") or user_tenant
        header_tenant = req.headers.get("X-Tenant-ID")
        if header_tenant and header_tenant != user_tenant:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Cross-tenant access prohibited: User belongs to '{user_tenant}'."
            )
        return user_tenant

    # 2. Authenticated sensor identity on request state
    auth_sensor = getattr(req.state, "sensor", None)
    if isinstance(auth_sensor, dict) and auth_sensor.get("tenant_id"):
        return auth_sensor["tenant_id"]

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required to access organization resources."
    )

def _get_request_user(req: Request) -> str:
    """Extracts username or identity from request auth state."""
    auth_user = getattr(req.state, "user", None)
    if isinstance(auth_user, dict):
        return auth_user.get("username") or auth_user.get("sub") or "analyst@netriq.local"
    if isinstance(auth_user, str):
        return auth_user
    return "analyst@netriq.local"


# --- Sensor Registration & Health (A. Local sensor -> Central platform) ---

@router.post("/register", response_model=SensorRegistrationResponse)
async def register_sensor(
    body: SensorRegistrationReq,
    req: Request,
    x_registration_token: Optional[str] = Header(None, alias="X-Registration-Token")
):
    """
    Registers a software sensor daemon (Suricata, Zeek, or NetrIQ Collector).
    Requires either a valid X-Registration-Token OR an authenticated caller with
    Capabilities.MANAGE_SENSORS (and matching tenant for non-admins).
    """
    import secrets as _secrets

    auth_user = getattr(req.state, "user", None)
    role = get_request_role(req)
    configured_reg_token = (os.getenv("SENSOR_REGISTRATION_TOKEN") or "").strip()

    has_valid_reg_token = bool(
        configured_reg_token
        and x_registration_token
        and _secrets.compare_digest(x_registration_token.strip(), configured_reg_token)
    )

    if not has_valid_reg_token:
        auth_user = require_permission(Capabilities.MANAGE_SENSORS)(req)
        role = get_request_role(req)
        if role != Role.ADMIN:
            user_tenant = auth_user.get("tenant_id")
            if user_tenant and user_tenant != body.tenant_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot register software sensor for a foreign organisation."
                )

    try:
        # If caller is an authenticated user, inherit their tenant_id if not explicitly specified
        if isinstance(auth_user, dict) and auth_user.get("tenant_id") and auth_user.get("tenant_id") != "global":
            if role != Role.ADMIN or not body.tenant_id or body.tenant_id == "default":
                body.tenant_id = auth_user.get("tenant_id")

        resp = await central_management_service.register_software_sensor(body)
        return resp
    except Exception as e:
        logger.error(f"[SensorIngest API] Failed to register sensor: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to register sensor")


@router.post("/heartbeat")
async def report_sensor_heartbeat(
    body: SensorHeartbeatReq,
    req: Request,
    x_sensor_key: Optional[str] = Header(None, alias="X-Sensor-Key")
):
    """
    Reports periodic heartbeat telemetry from a running software daemon.
    Monitors CPU %, RAM usage, software packet drops (kernel_drops), and uptime.
    Requires valid sensor authentication via X-Sensor-Key or Bearer token,
    and enforces strict identity binding between key and sensor_id.
    """
    auth_user = getattr(req.state, "user", None)
    auth_sensor = None

    # 1. Authenticate via X-Sensor-Key header if provided
    if x_sensor_key:
        auth_sensor = await central_management_service.authenticate_sensor(body.sensor_id, x_sensor_key)
        if not auth_sensor:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or unauthorized sensor API key."
            )
        # Bind authenticated sensor ID to the submitted sensor ID
        if auth_sensor.get("sensor_id") != body.sensor_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Sensor identity mismatch: Authenticated sensor key does not match submitted sensor_id '{body.sensor_id}'."
            )

    # 2. Or authenticate via Bearer sensor token (role must be sensor/sensor_ingest)
    elif auth_user:
        role = auth_user.get("role")
        if role not in ("sensor", "sensor_ingest"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Sensor heartbeat endpoint requires sensor credentials (use /management/sensors/{id}/heartbeat for admin overrides).",
            )
        auth_sensor_id = auth_user.get("sensor_id") or auth_user.get("sub")
        if not auth_sensor_id or auth_sensor_id != body.sensor_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Sensor identity mismatch: Authenticated sensor '{auth_sensor_id}' cannot report heartbeat for '{body.sensor_id}'."
            )
        sensors = await sensors_repo.list(filter_query={"sensor_id": auth_sensor_id}, limit=1)
        if not sensors or not sensors[0].get("is_active", True) or sensors[0].get("status") in ("revoked", "deactivated", "disabled", "quarantined"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sensor authentication failed: Sensor key is unknown, inactive, or revoked."
            )
        auth_sensor = sensors[0]

    # 3. Neither X-Sensor-Key nor Bearer authentication present
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing required sensor authentication key (X-Sensor-Key or Bearer token)."
        )

    # 4. Enforce tenant isolation if user/sensor is not an administrator
    sensor_tenant = (auth_sensor.get("tenant_id") if auth_sensor else None) or (auth_user.get("tenant_id") if isinstance(auth_user, dict) else None)
    header_tenant = req.headers.get("X-Tenant-ID")
    caller_role = get_request_role(req)
    if caller_role != Role.ADMIN and header_tenant and sensor_tenant and header_tenant != sensor_tenant:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cross-tenant access prohibited: Sensor belongs to tenant '{sensor_tenant}'."
        )

    from backend.self_defense.sensor_trust import TrustPersistenceError

    try:
        return await central_management_service.record_sensor_heartbeat(body)
    except PermissionError as perm_err:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(perm_err))
    except TrustPersistenceError as trust_err:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(trust_err))
    except HTTPException:
        raise
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(val_err))
    except Exception as e:
        logger.error(f"[SensorIngest API] Failed to record heartbeat: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to record sensor heartbeat")


@router.get("/config", dependencies=[Depends(require_permission(Capabilities.VIEW_DETECTION_RULES))])
async def get_sensor_configuration(
    req: Request,
    sensor_id: Optional[str] = None
):
    """
    Retrieves sensor configuration (listening interface, buffer sizes, logging levels).
    Sensors may only retrieve their own configuration; non-admins are scoped to their tenant.
    """
    try:
        auth_user = getattr(req.state, "user", None)
        if not auth_user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

        role = get_request_role(req)
        auth_sensor_id = auth_user.get("sensor_id") or auth_user.get("sub")
        if role == Role.SENSOR and sensor_id and sensor_id != auth_sensor_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Sensors may only retrieve their own configuration."
            )

        # Resolve sensor_id
        target_sensor_id = sensor_id or auth_sensor_id
        if not target_sensor_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="sensor_id must be provided")

        tenant_id = _get_request_tenant(req)
        filter_q = {"sensor_id": target_sensor_id}
        if role != Role.ADMIN and tenant_id != "global":
            filter_q["tenant_id"] = tenant_id

        sensors = await sensors_repo.list(filter_query=filter_q, limit=1)
        if not sensors:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Sensor '{target_sensor_id}' not found")

        sensor = sensors[0]
        return {
            "sensor_id": sensor.get("sensor_id"),
            "tenant_id": sensor.get("tenant_id"),
            "name": sensor.get("name"),
            "software_type": sensor.get("software_type"),
            "software_version": sensor.get("software_version"),
            "listening_interface": sensor.get("listening_interface", "eth0"),
            "config": sensor.get("config", {
                "capture_interface": sensor.get("listening_interface", "eth0"),
                "buffer_size_mb": 256,
                "log_level": "INFO"
            })
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[SensorIngest API] Failed to retrieve sensor config: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to retrieve sensor configuration")


# --- Sensor List (B. Dashboard -> Backend) ---

@router.get("", response_model=List[SensorItem], dependencies=[Depends(require_permission(Capabilities.VIEW_SYSTEM_METRICS))])
async def list_sensors(req: Request):
    """
    View registered software sensors and their health status.
    Scoped strictly to the caller's organization.
    """
    try:
        tenant_id = _get_request_tenant(req)
        sensors = await central_management_service.list_software_sensors(tenant_id)
        return [SensorItem(**s) for s in sensors]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[SensorIngest API] Failed to list sensors: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to list sensors")


@router.get("/{sensor_id}/pcap", dependencies=[Depends(require_permission(Capabilities.VIEW_RAW_LOGS))])
async def get_selective_pcap(
    sensor_id: str,
    req: Request,
    incident_id: Optional[str] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    flow_id: Optional[str] = None,
    start_time: Optional[float] = None,
    end_time: Optional[float] = None,
    max_packets: int = 50
):
    """
    On-Demand Selective PCAP Retrieval for SOC Analyst Investigations.
    
    Architectural Mandate:
    Raw packet payloads stay local on the sensor PCAP ring buffer.
    Only when an incident requires forensic packet drill-down does an authorized analyst
    request the targeted slice for the specific flow and timeframe.
    When incident_id is provided, the retrieved slice is stored as external evidence and audited.
    """
    try:
        tenant_id = _get_request_tenant(req)
        user = _get_request_user(req)
        bounded_packets = min(max(1, max_packets), 500)
        pcap_data = await central_management_service.retrieve_selective_pcap(
            sensor_id=sensor_id,
            tenant_id=tenant_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            flow_id=flow_id,
            start_time=start_time,
            end_time=end_time,
            max_packets=bounded_packets
        )

        # If incident_id is provided, save evidence and audit
        if incident_id and pcap_data.get("packets"):
            from backend.services.evidence_service import evidence_service
            from backend.schemas.entities import AuditAction

            stored_evidence = await evidence_service.store_selective_pcap(
                tenant_id=tenant_id,
                incident_id=incident_id,
                sensor_id=sensor_id,
                packets=pcap_data.get("packets", []),
                filter_criteria={"src_ip": src_ip, "dst_ip": dst_ip, "flow_id": flow_id}
            )
            pcap_data["evidence_id"] = stored_evidence.evidence_id
            pcap_data["file_hash_sha256"] = stored_evidence.file_hash_sha256
            pcap_data["file_path"] = stored_evidence.file_path

            await evidence_service.log_audit_action(
                tenant_id=tenant_id,
                user_id=user,
                username=user,
                action=AuditAction.PCAP_EXTRACT,
                resource_type="evidence",
                resource_id=stored_evidence.evidence_id,
                details={
                    "sensor_id": sensor_id,
                    "incident_id": incident_id,
                    "packet_count": len(pcap_data.get("packets", [])),
                    "file_path": stored_evidence.file_path,
                    "file_hash": stored_evidence.file_hash_sha256
                }
            )

        return pcap_data
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(ve))
    except PermissionError as pe:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(pe))
    except Exception as e:
        logger.error(f"[SensorIngest API] Failed to retrieve selective PCAP: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to retrieve selective PCAP")


# --- Secure Raw Ingestion Adapters (Suricata EVE & Zeek logs) ---

def _compute_record_hash(rec: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode("utf-8")).hexdigest()


async def _record_replay_hashes(records: List[Dict[str, Any]]) -> None:
    from backend.database.redis_store import RedisManager
    for rec in records:
        if not isinstance(rec, dict):
            continue
        rec_hash = _compute_record_hash(rec)
        _INGEST_REPLAY_CACHE.add(rec_hash)
        try:
            await RedisManager.check_and_set_idempotency(f"replay:raw:{rec_hash}", ttl_seconds=3600)
        except Exception:
            pass


async def _release_replay_hashes(reserved_items: List[Tuple[str, str]]) -> None:
    if not reserved_items:
        return
    from backend.database.redis_store import RedisManager
    try:
        if RedisManager.is_connected() and RedisManager.client is not None:
            for rec_hash, owner_token in reserved_items:
                await RedisManager.release_if_owner(f"replay:raw:{rec_hash}", owner_token)
    except Exception:
        pass


async def _validate_and_filter_records(
    records: List[Dict[str, Any]],
    now: float,
    commit_cache: bool = True,
    reserve_shared: bool = False,
    reserved_out: Optional[List[Tuple[str, str]]] = None,
) -> List[Dict[str, Any]]:
    """Enforces bounded + atomic Redis SET NX EX replay reservation with owner tokens and strict production fail-closed behavior."""
    from backend.database.redis_store import RedisManager

    require_shared_replay = reserve_shared and (
        os.getenv("NETRIQ_REQUIRE_SHARED_REPLAY", "false").strip().lower() in ("true", "1", "yes")
    )
    if require_shared_replay and (not RedisManager.is_connected() or RedisManager.client is None):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Shared replay protection store is unavailable.",
        )

    valid = []
    for rec in records:
        if not isinstance(rec, dict):
            continue

        rec_hash = _compute_record_hash(rec)
        if rec_hash in _INGEST_REPLAY_CACHE:
            logger.warning("[SensorIngest] Duplicate event hash detected; dropping potential replay.")
            continue

        # Strict timestamp freshness check (allow window: past 24 hours to future 5 minutes)
        ts = rec.get("timestamp") if "timestamp" in rec else rec.get("ts")
        if ts is not None and ts != "":
            try:
                if isinstance(ts, (int, float)):
                    event_time = float(ts)
                elif isinstance(ts, str):
                    clean_ts = ts.strip().replace("Z", "+00:00")
                    event_time = datetime.fromisoformat(clean_ts).timestamp()
                else:
                    raise ValueError("Unsupported timestamp type")
                if (now - event_time) > 86400 or (event_time - now) > 300:
                    logger.warning(f"[SensorIngest] Stale or future event timestamp detected ({ts}); dropping.")
                    continue
            except Exception as ts_err:
                logger.warning(f"[SensorIngest] Malformed event timestamp rejected ({ts}): {ts_err}")
                continue

        # Atomic Redis SET NX EX claim across workers with unique per-request owner token
        if (reserve_shared or commit_cache) and RedisManager.is_connected() and RedisManager.client is not None:
            owner_token = uuid.uuid4().hex
            try:
                claimed = await RedisManager.check_and_set_idempotency(
                    f"replay:raw:{rec_hash}",
                    ttl_seconds=3600,
                    value=owner_token,
                    raise_on_error=True,
                )
            except Exception as redis_err:
                if reserved_out:
                    await _release_replay_hashes(reserved_out)
                    reserved_out.clear()
                logger.error(f"[SensorIngest] Shared Redis replay reservation failed: {redis_err}")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Shared replay protection store temporarily unavailable.",
                ) from redis_err

            if claimed is False:
                _INGEST_REPLAY_CACHE.add(rec_hash)
                logger.warning("[SensorIngest] Shared Redis atomic replay lock rejected duplicate event.")
                continue
            if claimed is True and reserved_out is not None:
                reserved_out.append((rec_hash, owner_token))

        if commit_cache:
            _INGEST_REPLAY_CACHE.add(rec_hash)
        valid.append(rec)
    return valid

async def _evaluate_sensor_trust_telemetry(
    req: Request,
    tenant_id: str,
    count: int,
    event_types: Optional[List[str]] = None,
) -> Optional[str]:
    """Evaluates telemetry volume and event coverage in SensorTrustEngine."""
    from backend.self_defense.sensor_trust import TrustPersistenceError

    try:
        auth_user = getattr(req.state, "user", None)
        if isinstance(auth_user, dict):
            sensor_id = auth_user.get("sensor_id") or auth_user.get("sub")
            if sensor_id and tenant_id:
                from backend.self_defense.sensor_trust import sensor_trust_engine
                t_score = await sensor_trust_engine.record_telemetry_batch(
                    sensor_id,
                    tenant_id,
                    count,
                    event_types=event_types,
                )
                if t_score.trust_tier.value in ("suspicious", "untrusted"):
                    return t_score.trust_tier.value
    except TrustPersistenceError:
        raise
    except Exception as e:
        logger.warning(f"[SensorIngest] Could not track telemetry in SensorTrustEngine: {e}")
    return None


async def _handle_raw_sensor_ingest(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]],
    req: Request,
    adapter: Any,
    source_tag: str,
    error_label: str,
) -> IngestResponse:
    """Shared durable ingestion handler for raw Suricata and Zeek telemetry endpoints."""
    try:
        records = [payload] if isinstance(payload, dict) else payload
        if not records:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Payload cannot be empty.")
        if len(records) > 1000:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Batch limit exceeded: Maximum 1,000 events per ingestion request.",
            )

        tenant_id = _get_request_tenant(req)
        auth_user = getattr(req.state, "user", {}) or {}
        sensor_id = auth_user.get("sensor_id") or auth_user.get("sub", "sensor")

        # Strict sensor identity binding before PIG check
        for rec in records:
            if isinstance(rec, dict):
                rec_sensor_id = rec.get("sensor_id")
                if rec_sensor_id and str(rec_sensor_id) != str(sensor_id):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=(
                            f"Sensor identity mismatch: authenticated '{sensor_id}' "
                            f"cannot submit events as '{rec_sensor_id}'."
                        ),
                    )

        # Pipeline Integrity Guard Check with deferred sequence commit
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

        now = time.time()
        reserved_replay_hashes: List[Tuple[str, str]] = []
        filtered_records = await _validate_and_filter_records(
            records,
            now,
            commit_cache=False,
            reserve_shared=True,
            reserved_out=reserved_replay_hashes,
        )
        from backend.self_defense.sensor_trust import TrustPersistenceError

        durable_committed = False
        try:
            try:
                observed_types = [
                    str(r.get("event_type") or source_tag)
                    for r in filtered_records
                    if isinstance(r, dict)
                ]
                trust_tag = await _evaluate_sensor_trust_telemetry(
                    req, tenant_id, len(filtered_records), event_types=observed_types
                )
            except TrustPersistenceError as tpe:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=str(tpe),
                ) from tpe

            # Autonomous Response Controller (ARC) Telemetry Quarantine Check (fail closed on store error)
            try:
                from backend.self_defense.response_controller import response_controller
                if await response_controller.is_sensor_quarantined(sensor_id, tenant_id):
                    logger.warning(
                        f"[SensorIngest] Sensor {sensor_id} in tenant {tenant_id} is quarantined by ARC. "
                        f"Holding {len(filtered_records)} records in quarantine without publishing to primary EventBus."
                    )
                    return IngestResponse(
                        status="quarantined",
                        events_ingested=len(filtered_records),
                        events_published=0,
                    )
            except Exception as q_err:
                logger.error(f"[SensorIngest] FAIL-CLOSED: Quarantine check failed for {sensor_id}: {q_err}")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Sensor containment verification temporarily unavailable.",
                ) from q_err

            effective_idem_key = req.headers.get("X-Idempotency-Key") or (
                f"raw:{source_tag}:seq:{verdict.sequence_number}"
                if verdict.sequence_number > 0
                else f"raw:{source_tag}:{hashlib.sha256(raw_body).hexdigest()[:24]}"
            )

            # Track only deduplicator signatures added by THIS coroutine so concurrent batches are untouched on rollback
            before_keys = set(deduplicator._seen_signatures.keys())
            newly_added_keys: List[Any] = []
            normalized_events = []
            try:
                for idx, rec in enumerate(filtered_records):
                    event = adapter.transform(rec)
                    if event is not None:
                        event.tenant_id = tenant_id
                        event.sensor_id = sensor_id
                        if rec.get("event_id"):
                            event.event_id = str(rec["event_id"])
                        else:
                            rec_canonical = json.dumps(rec, sort_keys=True, default=str)
                            det_hash = hashlib.sha256(
                                f"{tenant_id}:{sensor_id}:{effective_idem_key}:{idx}:{rec_canonical}".encode("utf-8")
                            ).hexdigest()[:24]
                            event.event_id = f"{source_tag}-{det_hash}"
                        if trust_tag and hasattr(event, "evidence") and isinstance(event.evidence, dict):
                            event.evidence["sensor_trust_tier"] = trust_tag
                        normalized_events.append(event)

                newly_added_keys = [k for k in deduplicator._seen_signatures.keys() if k not in before_keys]

                ingest_res = await ingest_normalized_events_durable(
                    tenant_id=tenant_id,
                    sensor_id=sensor_id,
                    batch_id=effective_idem_key,
                    effective_idem_key=effective_idem_key,
                    verdict=verdict,
                    events=normalized_events,
                    aggregate_type=f"raw_{source_tag}",
                )
                durable_committed = True
            except Exception:
                # Roll back only ephemeral deduplicator entries added during this attempt
                for k in newly_added_keys:
                    deduplicator._seen_signatures.pop(k, None)
                raise
        finally:
            if not durable_committed:
                await _release_replay_hashes(reserved_replay_hashes)

        await _record_replay_hashes(filtered_records)

        if ingest_res.get("is_duplicate_batch"):
            return IngestResponse(
                status="success",
                events_ingested=0,
                events_published=0,
            )

        events_ingested = (
            len(filtered_records)
            if not normalized_events
            else ingest_res["accepted_count"]
        )
        transformed_cnt = len(normalized_events)
        published_cnt = int(ingest_res["published_count"])
        rejected_cnt = max(0, transformed_cnt - published_cnt) if not ingest_res.get("is_duplicate_batch") else 0
        is_partial = rejected_cnt > 0 or (transformed_cnt > 0 and not ingest_res.get("all_published", True))
        if is_partial and transformed_cnt > 0:
            drop_rate = rejected_cnt / max(1, transformed_cnt)
            if drop_rate >= 0.1:
                logger.critical(
                    f"[SensorIngest] ALERT: High EventBus drop rate ({rejected_cnt}/{transformed_cnt}, "
                    f"{drop_rate:.0%}) for sensor {sensor_id} in tenant {tenant_id}; pending retry via outbox."
                )
        return IngestResponse(
            status="partial_success" if is_partial else "success",
            events_ingested=events_ingested,
            events_published=published_cnt,
            events_transformed=transformed_cnt,
            events_rejected=rejected_cnt,
            partial_failure=is_partial,
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[SensorIngest API] Error ingesting {error_label}: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to ingest {error_label}",
        )


@router.post(
    "/suricata/eve",
    response_model=IngestResponse,
    dependencies=[
        Depends(require_sensor_identity),
        Depends(require_permission(Capabilities.INGEST_EVENTS)),
    ],
)
async def ingest_suricata_eve(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]],
    req: Request,
):
    """
    Ingests Suricata EVE JSON alerts, anomalies, or protocol events.
    Requires authenticated sensor machine identity (X-Sensor-Key or Bearer token)
    with INGEST_EVENTS capability and durable deferred-sequence ingestion.
    """
    return await _handle_raw_sensor_ingest(
        payload,
        req,
        adapter=suricata_adapter,
        source_tag="suricata_eve",
        error_label="Suricata EVE",
    )


@router.post(
    "/zeek/conn",
    response_model=IngestResponse,
    dependencies=[
        Depends(require_sensor_identity),
        Depends(require_permission(Capabilities.INGEST_EVENTS)),
    ],
)
async def ingest_zeek_conn(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]],
    req: Request,
):
    """
    Ingests Zeek conn.log records describing connection state, duration, and session metrics.
    Requires authenticated sensor machine identity (X-Sensor-Key or Bearer token)
    with INGEST_EVENTS capability and durable deferred-sequence ingestion.
    """
    return await _handle_raw_sensor_ingest(
        payload,
        req,
        adapter=zeek_adapter,
        source_tag="zeek_conn",
        error_label="Zeek conn logs",
    )


@router.post(
    "/zeek/dns",
    response_model=IngestResponse,
    dependencies=[
        Depends(require_sensor_identity),
        Depends(require_permission(Capabilities.INGEST_EVENTS)),
    ],
)
async def ingest_zeek_dns(
    payload: Union[Dict[str, Any], List[Dict[str, Any]]],
    req: Request,
):
    """
    Ingests Zeek dns.log records describing domain queries and IP resolutions.
    Requires authenticated sensor machine identity (X-Sensor-Key or Bearer token)
    with INGEST_EVENTS capability and durable deferred-sequence ingestion.
    """
    return await _handle_raw_sensor_ingest(
        payload,
        req,
        adapter=zeek_adapter,
        source_tag="zeek_dns",
        error_label="Zeek DNS logs",
    )
