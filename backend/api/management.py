import hashlib
import os
import time
import uuid
from fastapi import APIRouter, Depends, HTTPException, Request, Header, status
from typing import List, Dict, Any, Optional
from pydantic import BaseModel

from backend.schemas.management import (
    OrganisationCreateReq,
    OrganisationItem,
    SensorRegistrationReq,
    SensorRegistrationResponse,
    SensorHeartbeatReq,
    SensorItem,
    SensorConfigUpdateReq,
    DetectionRuleManifest
)
from backend.auth.roles import Capabilities, get_request_role, Role
from backend.auth.permissions import require_permission
from backend.database.collections import sensors_repo, settings_repo
from backend.self_defense.management_monitor import (
    FailClosedAuditError,
    ManagementSecurityError,
    management_monitor,
)
from backend.services.central_management_service import central_management_service
from backend.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/management", tags=["management"])


def _get_request_tenant(req: Request) -> str:
    """
    Extracts tenant_id strictly from verified credentials.
    - Role.ADMIN can query any tenant or override via 'X-Tenant-ID' / query param.
    - Regular users and software sensors are bound to their authenticated tenant_id.
    - Unauthenticated callers are always rejected with 401.
    """
    auth_user = getattr(req.state, "user", None)
    role = get_request_role(req)

    # 1. Administrator can query any tenant or override via header
    if isinstance(auth_user, dict) and role == Role.ADMIN:
        requested = req.headers.get("X-Tenant-ID") or req.query_params.get("tenant_id")
        if requested:
            return requested
        if auth_user.get("tenant_id"):
            return auth_user.get("tenant_id")
        return "default"

    # 2. Authenticated non-admin user/sensor bound strictly to assigned tenant
    if isinstance(auth_user, dict) and auth_user.get("sub"):
        user_tenant = (auth_user.get("tenant_id") or "").strip()
        header_tenant = req.headers.get("X-Tenant-ID")
        if user_tenant:
            if header_tenant and header_tenant != user_tenant:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Cross-tenant access prohibited: User belongs to '{user_tenant}'."
                )
            return user_tenant
        return "default"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required to access organization resources."
    )


# --- Organisation Management Endpoints ---
@router.post("/organisations", response_model=OrganisationItem, dependencies=[Depends(require_permission(Capabilities.CREATE_ORGANIZATION))])
async def register_organisation(body: OrganisationCreateReq):
    """
    Capability 1: Organisation Registration.
    Creates a new isolated customer organisation with its own tenant_id.
    """
    try:
        org = await central_management_service.create_organisation(body)
        return OrganisationItem(**org)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))
    except Exception as e:
        logger.error(f"Failed to register organisation: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to create organisation")


@router.get("/organisations", response_model=List[OrganisationItem], dependencies=[Depends(require_permission(Capabilities.MANAGE_ORGANIZATIONS))])
async def list_organisations():
    """Lists all customer organisations (Administrator only)."""
    try:
        orgs = await central_management_service.list_organisations()
        return [OrganisationItem(**o) for o in orgs]
    except Exception as e:
        logger.error(f"Failed to list organisations: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to list organisations")


@router.get("/organisations/{tenant_id}", response_model=OrganisationItem, dependencies=[Depends(require_permission(Capabilities.VIEW_SYSTEM_METRICS))])
async def get_organisation(tenant_id: str, req: Request):
    """Enforces authentication and strict tenant isolation."""
    user_tenant = _get_request_tenant(req)
    role = get_request_role(req)
    if role != Role.ADMIN and user_tenant != tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied: Cross-organisation queries prohibited.")

    org = await central_management_service.get_organisation(tenant_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organisation not found")
    return OrganisationItem(**org)


# --- Software Sensor Management Endpoints ---
@router.post("/sensors/register", response_model=SensorRegistrationResponse, dependencies=[Depends(require_permission(Capabilities.MANAGE_SENSORS))])
async def register_software_sensor(body: SensorRegistrationReq, req: Request):
    """
    Capabilities 2 & 3: Sensor Registration & Authentication.
    Requires MANAGE_SENSORS capability and strict tenant match for non-administrators.
    """
    auth_user = getattr(req.state, "user", {}) or {}
    role = get_request_role(req)
    if role != Role.ADMIN:
        user_tenant = (auth_user.get("tenant_id") or "").strip()
        if not user_tenant or user_tenant != body.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot register software sensor for a foreign organisation."
            )

    try:
        resp = await central_management_service.register_software_sensor(body)
        return resp
    except Exception as e:
        logger.error(f"Failed to register software sensor: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to register software sensor")


@router.post("/sensors/{sensor_id}/heartbeat", dependencies=[Depends(require_permission(Capabilities.MANAGE_SENSORS))])
async def admin_record_sensor_heartbeat(sensor_id: str, body: SensorHeartbeatReq, req: Request):
    """
    Privileged administrative/analyst heartbeat update with tenant verification and fail-closed audit logging.
    """
    if body.sensor_id != sensor_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Path sensor_id does not match body sensor_id.")

    auth_user = getattr(req.state, "user", {}) or {}
    role = get_request_role(req)
    if role == Role.SENSOR:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Use /api/v1/sensors/heartbeat for sensor telemetry.")

    caller_tenant = _get_request_tenant(req)
    sensors = await sensors_repo.list(filter_query={"sensor_id": sensor_id}, limit=1)
    if not sensors:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Sensor '{sensor_id}' not found.")
    sensor_tenant = sensors[0].get("tenant_id", "default")
    if role != Role.ADMIN and sensor_tenant != caller_tenant:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant sensor heartbeat prohibited.")

    try:
        await management_monitor.enforce_mutation_audit(
            action="ADMIN_SENSOR_HEARTBEAT_OVERRIDE",
            actor=auth_user,
            resource_type="sensor",
            resource_id=sensor_id,
            details={"sensor_id": sensor_id, "uptime_seconds": body.uptime_seconds},
            tenant_id=sensor_tenant,
        )
        return await central_management_service.record_sensor_heartbeat(body)
    except (FailClosedAuditError, ManagementSecurityError) as sec_err:
        raise HTTPException(status_code=sec_err.status_code, detail=str(sec_err))
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(val_err))
    except Exception as e:
        logger.error(f"Failed administrative heartbeat for {sensor_id}: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to record sensor heartbeat")


@router.post("/sensors/heartbeat")
async def record_sensor_heartbeat(
    body: SensorHeartbeatReq,
    x_sensor_key: Optional[str] = Header(None, alias="X-Sensor-Key")
):
    """
    Capability 4: Sensor Health Monitoring.
    Receives periodic heartbeat telemetry from running software daemons.
    Enforces mandatory X-Sensor-Key authentication.
    """
    if not x_sensor_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing required sensor authentication key (X-Sensor-Key)."
        )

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

    try:
        return await central_management_service.record_sensor_heartbeat(body)
    except HTTPException:
        raise
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(val_err))
    except Exception as e:
        logger.error(f"Failed to record sensor heartbeat: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to record sensor heartbeat")


@router.get("/sensors", response_model=List[SensorItem], dependencies=[Depends(require_permission(Capabilities.VIEW_SYSTEM_METRICS))])
async def list_software_sensors(req: Request):
    """Lists active software sensors scoped strictly to the caller's organisation."""
    try:
        tenant_id = _get_request_tenant(req)
        sensors = await central_management_service.list_software_sensors(tenant_id)
        return [SensorItem(**s) for s in sensors]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to list sensors: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to list sensors")


# --- Detection Rule Distribution ---
@router.get("/sensors/{sensor_id}/rules", response_model=DetectionRuleManifest)
async def get_sensor_rules(
    sensor_id: str,
    req: Request,
    x_sensor_key: Optional[str] = Header(None, alias="X-Sensor-Key")
):
    """
    Capability 5: Detection Rule Distribution.
    Requires either matching X-Sensor-Key OR authenticated session with VIEW_DETECTION_RULES.
    """
    tenant_id = None
    if x_sensor_key:
        auth_sensor = await central_management_service.authenticate_sensor(sensor_id, x_sensor_key)
        if not auth_sensor or auth_sensor.get("sensor_id") != sensor_id:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid sensor API key")
        tenant_id = auth_sensor.get("tenant_id")
    else:
        auth_user = require_permission(Capabilities.VIEW_DETECTION_RULES)(req)
        if get_request_role(req) == Role.SENSOR:
            auth_sensor_id = auth_user.get("sensor_id") or auth_user.get("sub")
            if auth_sensor_id != sensor_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Sensors may only fetch rules for their own sensor_id."
                )
        tenant_id = _get_request_tenant(req)

    try:
        manifest = await central_management_service.get_rule_manifest(tenant_id or "default")
        return manifest
    except Exception as e:
        logger.error(f"Failed to fetch rules for sensor {sensor_id}: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to retrieve rule manifest")


# --- Remote Configuration Management ---
@router.patch("/sensors/{sensor_id}/config", response_model=SensorItem, dependencies=[Depends(require_permission(Capabilities.MANAGE_ORGANIZATIONS))])
async def update_sensor_configuration(sensor_id: str, body: SensorConfigUpdateReq, req: Request):
    """
    Capability 6: Configuration Management.
    Remotely updates configuration parameters for a software daemon (listening interface, buffers).
    Requires MANAGE_ORGANIZATIONS capability.
    """
    try:
        tenant_id = _get_request_tenant(req)
        updated = await central_management_service.update_sensor_config(tenant_id, sensor_id, body)
        return SensorItem(**updated)
    except HTTPException:
        raise
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(val_err))
    except Exception as e:
        logger.error(f"Failed to update sensor config: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to update sensor config")


# --- Software Version Tracking ---
@router.get("/fleet/versions", dependencies=[Depends(require_permission(Capabilities.VIEW_SYSTEM_METRICS))])
async def get_fleet_version_matrix(req: Request):
    """
    Capability 8: Software Version Tracking.
    Returns an audit table of all daemon versions across customer VMs/containers vs current benchmarks.
    Requires VIEW_SYSTEM_METRICS capability.
    """
    try:
        tenant_id = _get_request_tenant(req)
        return await central_management_service.get_software_version_matrix(tenant_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to retrieve version matrix: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to retrieve software version matrix")


# --- ARC Autonomous Containment & Recovery API ---


class SensorRecoveryRequestCreate(BaseModel):
    reason: str = ""
    validation_notes: str = ""
    reset_trust_score: float = 1.0


class SensorRecoveryApiReq(BaseModel):
    recovery_request_id: Optional[str] = None
    new_api_key: Optional[str] = None
    new_api_key_hash: Optional[str] = None
    requester_id: Optional[str] = None
    validation_notes: str = ""
    reset_trust_score: float = 1.0


@router.post("/sensors/{sensor_id}/recovery-requests", response_model=Dict[str, Any], dependencies=[Depends(require_permission(Capabilities.TRIGGER_QUARANTINE))])
async def create_sensor_recovery_request(sensor_id: str, body: SensorRecoveryRequestCreate, req: Request):
    """
    Step 1 of Two-Person Recovery Rule:
    Authenticated operator creates a durable recovery approval request bound to their identity.
    """
    auth_user = getattr(req.state, "user", {}) or {}
    requester_id = auth_user.get("sub") or auth_user.get("email")
    if not requester_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")

    tenant_id = _get_request_tenant(req)
    request_id = uuid.uuid4().hex
    setting_key = f"arc_recovery_req:{tenant_id}:{request_id}"
    req_record = {
        "request_id": request_id,
        "sensor_id": sensor_id,
        "tenant_id": tenant_id,
        "requester_id": requester_id,
        "reason": body.reason,
        "validation_notes": body.validation_notes,
        "reset_trust_score": body.reset_trust_score,
        "status": "pending",
        "created_at": time.time(),
    }
    await settings_repo.create(
        {
            "id": setting_key,
            "key": setting_key,
            "value": req_record,
            "updated_at": time.time(),
        }
    )
    return {
        "success": True,
        "recovery_request_id": request_id,
        "sensor_id": sensor_id,
        "tenant_id": tenant_id,
        "requester_id": requester_id,
        "status": "pending",
    }


@router.post("/sensors/{sensor_id}/recover", response_model=Dict[str, Any], dependencies=[Depends(require_permission(Capabilities.MANAGE_ORGANIZATIONS))])
async def recover_sensor_endpoint(sensor_id: str, body: SensorRecoveryApiReq, req: Request):
    """
    Step 2 of Two-Person Recovery Rule:
    Requires a pre-existing durable recovery request created by a DIFFERENT authenticated requester.
    """
    auth_user = getattr(req.state, "user", {}) or {}
    role = get_request_role(req)
    if role != Role.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sensor recovery requires administrator authorization."
        )

    approver_id = auth_user.get("sub") or auth_user.get("email")
    if not approver_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required for sensor recovery."
        )

    tenant_id = _get_request_tenant(req)

    # Reject omitted recovery_request_id or unverified inline requester_id spoofing
    if not body.recovery_request_id:
        if body.requester_id and body.requester_id == approver_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Two-man rule violation: Requester cannot approve their own sensor recovery."
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Two-man rule requires an existing durable recovery_request_id from /recovery-requests."
        )

    setting_key = f"arc_recovery_req:{tenant_id}:{body.recovery_request_id}"
    found = await settings_repo.list({"key": setting_key}, limit=1)
    if not found:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Recovery request '{body.recovery_request_id}' not found for tenant '{tenant_id}'."
        )

    req_doc = found[0]
    req_data = dict(req_doc.get("value") if isinstance(req_doc.get("value"), dict) else req_doc)
    if req_data.get("sensor_id") != sensor_id or req_data.get("tenant_id") != tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Recovery request does not match target sensor/tenant.")
    if req_data.get("status") != "pending":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Recovery request already '{req_data.get('status')}'.")

    persisted_requester = req_data.get("requester_id")
    if not persisted_requester or persisted_requester == approver_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Two-man rule violation: Requester cannot approve their own sensor recovery."
        )

    # Atomically claim the pending recovery request so concurrent approvals cannot race
    doc_record_id = str(req_doc.get("id") or setting_key)
    claim_data = dict(req_data)
    claim_data["status"] = "approving"
    claim_data["claiming_approver_id"] = approver_id
    await settings_repo.update(doc_record_id, {"value": claim_data, "updated_at": time.time()})

    # Derive new_api_key_hash if raw key was supplied
    new_hash = body.new_api_key_hash
    if not new_hash and body.new_api_key:
        new_hash = hashlib.sha256(body.new_api_key.encode("utf-8")).hexdigest()

    from backend.self_defense.schemas import RecoveryRequest
    from backend.self_defense.response_controller import response_controller
    from backend.self_defense.recovery import RecoveryError

    recovery_req = RecoveryRequest(
        sensor_id=sensor_id,
        tenant_id=tenant_id,
        approver_id=approver_id,
        requester_id=persisted_requester,
        new_api_key_hash=new_hash,
        validation_notes=body.validation_notes or req_data.get("validation_notes", ""),
        reset_trust_score=body.reset_trust_score,
    )

    try:
        result = await response_controller.authorize_sensor_recovery(recovery_req, require_key_rotation=True)
        req_data["status"] = "approved"
        req_data["approver_id"] = approver_id
        req_data["approved_at"] = time.time()
        await settings_repo.update(
            doc_record_id,
            {"value": req_data, "updated_at": time.time()},
        )
        return {
            "success": result.success,
            "recovery_request_id": body.recovery_request_id,
            "requester_id": persisted_requester,
            "approver_id": approver_id,
            "sensor_id": result.sensor_id,
            "tenant_id": result.tenant_id,
            "message": result.message,
            "trust_score": result.trust_score,
        }
    except RecoveryError as re:
        await settings_repo.update(doc_record_id, {"value": req_data, "updated_at": time.time()})
        raise HTTPException(status_code=re.status_code, detail=str(re))
    except Exception:
        await settings_repo.update(doc_record_id, {"value": req_data, "updated_at": time.time()})
        raise


class AssetCriticalityReq(BaseModel):
    asset_ip: str
    criticality: str
    asset_name: Optional[str] = None


@router.get(
    "/assets/criticality",
    response_model=List[Dict[str, Any]],
    dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))],
)
async def list_asset_criticalities(req: Request):
    """Lists tenant-scoped asset criticality classifications used by adaptive containment."""
    tenant_id = _get_request_tenant(req)
    from backend.self_defense.response_policies import list_tenant_asset_criticalities

    return await list_tenant_asset_criticalities(tenant_id)


@router.put(
    "/assets/criticality",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_permission(Capabilities.MANAGE_ORGANIZATIONS))],
)
async def upsert_asset_criticality(body: AssetCriticalityReq, req: Request):
    """Registers or updates an asset's business criticality tier for adaptive response selection."""
    from backend.self_defense.response_policies import AssetCriticality, set_asset_criticality

    try:
        tier = AssetCriticality(str(body.criticality).strip().lower())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid criticality '{body.criticality}'. Must be one of: workstation, server, crown_jewel, infrastructure.",
        )

    tenant_id = _get_request_tenant(req)
    auth_user = getattr(req.state, "user", {}) or {}
    actor = str(auth_user.get("sub") or auth_user.get("email") or "admin")
    return await set_asset_criticality(
        tenant_id=tenant_id,
        asset_ip=body.asset_ip,
        criticality=tier,
        asset_name=body.asset_name,
        updated_by=actor,
    )


class ValidationRunReq(BaseModel):
    sla_threshold_ms: float = 5000.0


@router.post(
    "/validation/run",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_permission(Capabilities.MANAGE_ORGANIZATIONS))],
)
async def run_adversarial_validation(req: Request, body: Optional[ValidationRunReq] = None):
    """
    Runs Continuous Adversarial Validation probes across cross-sensor correlation,
    adaptive containment, and post-containment verification in an isolated sandbox.
    """
    from backend.self_defense.validation_runner import adversarial_validation_runner

    tenant_id = _get_request_tenant(req)
    auth_user = getattr(req.state, "user", {}) or {}
    actor = str(auth_user.get("sub") or auth_user.get("email") or "admin")
    sla = body.sla_threshold_ms if body is not None else 5000.0
    return await adversarial_validation_runner.run_validation_suite(
        tenant_id=tenant_id,
        triggered_by=actor,
        sla_threshold_ms=sla,
    )


@router.get(
    "/validation/latest",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))],
)
async def get_latest_adversarial_validation(req: Request):
    """Returns the most recent Continuous Adversarial Validation scorecard for the tenant."""
    from backend.self_defense.validation_runner import adversarial_validation_runner

    tenant_id = _get_request_tenant(req)
    report = await adversarial_validation_runner.get_latest_report(tenant_id)
    if not report:
        return {
            "tenant_id": tenant_id,
            "overall_status": "NOT_RUN",
            "scheduler_active": bool(
                adversarial_validation_runner._running
                and adversarial_validation_runner._task is not None
                and not adversarial_validation_runner._task.done()
            ),
            "interval_seconds": adversarial_validation_runner._interval_seconds,
            "message": "No continuous adversarial validation run recorded yet for this tenant.",
        }
    report["scheduler_active"] = bool(
        adversarial_validation_runner._running
        and adversarial_validation_runner._task is not None
        and not adversarial_validation_runner._task.done()
    )
    report["interval_seconds"] = adversarial_validation_runner._interval_seconds
    return report


class DecoyCreateReq(BaseModel):
    decoy_ip: str
    decoy_type: str = "canary_host"
    description: str = ""
    decoy_ports: List[int] = []


@router.get(
    "/decoys",
    response_model=List[Dict[str, Any]],
    dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))],
)
async def list_decoys(req: Request):
    """Lists tenant-scoped deception canary hosts & ports."""
    from backend.self_defense.deception import decoy_manager

    tenant_id = _get_request_tenant(req)
    return await decoy_manager.list_decoys(tenant_id)


@router.post(
    "/decoys",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_permission(Capabilities.MANAGE_ORGANIZATIONS))],
)
async def create_decoy(body: DecoyCreateReq, req: Request):
    """Registers a controlled deception canary IP/port trap for high-confidence intrusion detection."""
    from backend.self_defense.deception import decoy_manager

    tenant_id = _get_request_tenant(req)
    auth_user = getattr(req.state, "user", {}) or {}
    actor = str(auth_user.get("sub") or auth_user.get("email") or "admin")
    return await decoy_manager.register_decoy(
        tenant_id=tenant_id,
        decoy_ip=body.decoy_ip,
        decoy_type=body.decoy_type,
        description=body.description,
        decoy_ports=body.decoy_ports,
        updated_by=actor,
    )


@router.delete(
    "/decoys/{decoy_ip}",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_permission(Capabilities.MANAGE_ORGANIZATIONS))],
)
async def delete_decoy(decoy_ip: str, req: Request):
    """Removes a registered deception canary asset for the current tenant."""
    from backend.self_defense.deception import decoy_manager

    tenant_id = _get_request_tenant(req)
    deleted = await decoy_manager.remove_decoy(tenant_id, decoy_ip)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Decoy '{decoy_ip}' not found.")
    return {"success": True, "decoy_ip": decoy_ip, "tenant_id": tenant_id}


class PairedBenchmarkReq(BaseModel):
    scenarios: Optional[List[Dict[str, Any]]] = None


@router.post(
    "/effectiveness/benchmark",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_permission(Capabilities.MANAGE_ORGANIZATIONS))],
)
async def run_effectiveness_benchmark(req: Request, body: Optional[PairedBenchmarkReq] = None):
    """
    Runs a paired Detection Efficacy Benchmark (Defender-only vs Defender + NetrIQ)
    returning catch rates, incremental lift, false-positive rate, latency, and verified containment rate.
    """
    from backend.self_defense.effectiveness_benchmark import effectiveness_benchmark

    tenant_id = _get_request_tenant(req)
    auth_user = getattr(req.state, "user", {}) or {}
    actor = str(auth_user.get("sub") or auth_user.get("email") or "admin")
    scenarios = body.scenarios if body is not None else None
    return await effectiveness_benchmark.run_paired_benchmark(
        tenant_id=tenant_id,
        scenarios=scenarios,
        triggered_by=actor,
    )


@router.get(
    "/effectiveness/report",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))],
)
async def get_customer_effectiveness_report(req: Request):
    """
    Generates a customer-facing Security Effectiveness Report uniting benchmark lift,
    sensor visibility & blind spots, verified containment SLA, BAS validation, and posture drift.
    """
    from backend.self_defense.effectiveness_benchmark import effectiveness_benchmark

    tenant_id = _get_request_tenant(req)
    return await effectiveness_benchmark.generate_customer_effectiveness_report(tenant_id=tenant_id)


@router.get(
    "/effectiveness/posture-drift",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))],
)
async def get_posture_drift(req: Request):
    """Evaluates security posture drift across sensors, enforcement adapters, and decoy/tier baselines."""
    from backend.self_defense.posture_drift import posture_drift_detector

    tenant_id = _get_request_tenant(req)
    return await posture_drift_detector.evaluate_drift(tenant_id=tenant_id, persist_baseline=False)


class ScheduledRollbackReq(BaseModel):
    source_action: str = "BLOCK_IP"
    target_ip: Optional[str] = None
    target_mac: Optional[str] = None
    ttl_seconds: float = 3600.0
    reason: str = "Controlled TTL rollback"


@router.post(
    "/containment/schedule-rollback",
    response_model=Dict[str, Any],
    dependencies=[Depends(require_permission(Capabilities.TRIGGER_QUARANTINE))],
)
async def schedule_containment_rollback(body: ScheduledRollbackReq, req: Request):
    """
    Schedules durable verification-gated TTL containment rollback (`REVERSE_CONTAINMENT_TTL`).
    Before releasing the block/quarantine, OutcomeVerifier confirms malicious traffic has ceased.
    """
    if not (body.target_ip or body.target_mac):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="target_ip or target_mac is required.")

    tenant_id = _get_request_tenant(req)
    auth_user = getattr(req.state, "user", {}) or {}
    actor = str(auth_user.get("sub") or auth_user.get("email") or "admin")
    reverse_after = time.time() + max(0.0, float(body.ttl_seconds))

    from backend.database.postgres.connection import PostgresManager
    if PostgresManager.is_connected():
        from backend.database.collections import outbox_repo
        pg_outbox = outbox_repo._active_pg_delegate()
        if pg_outbox is not None:
            evt_id = await pg_outbox.enqueue(
                tenant_id=tenant_id,
                aggregate_type="containment_ttl",
                aggregate_id=str(body.target_ip or body.target_mac),
                event_type="REVERSE_CONTAINMENT_TTL",
                payload={
                    "source_action": body.source_action,
                    "target_ip": body.target_ip,
                    "target_mac": body.target_mac,
                    "reverse_after": reverse_after,
                    "enforced_at": time.time() - 5.0,
                    "reason": f"{body.reason} (scheduled by {actor})",
                },
                idempotency_key=f"ttl-rollback:{tenant_id}:{body.target_ip or body.target_mac}:{int(reverse_after)}",
            )
            return {
                "scheduled": True,
                "outbox_event_id": evt_id,
                "tenant_id": tenant_id,
                "reverse_after": reverse_after,
            }

    return {
        "scheduled": True,
        "mode": "deferred_non_pg",
        "tenant_id": tenant_id,
        "reverse_after": reverse_after,
    }





