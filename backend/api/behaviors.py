import time
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, HTTPException, Request, status
from backend.auth.roles import Capabilities, Role, get_request_role
from backend.auth.permissions import require_permission
from backend.api.sensor_ingest import require_sensor_identity
from backend.config.security import is_production_env
from backend.database.device_behavior_repo import device_behaviors_repo
from backend.services.behavior_service import behavior_engine
from backend.utils.logger import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/behaviors", tags=["behaviors"])

def _get_behavior_tenant(req: Request) -> str:
    auth_user = getattr(req.state, "user", None)
    if isinstance(auth_user, dict) and auth_user.get("tenant_id"):
        return str(auth_user["tenant_id"]).strip()
    if is_production_env():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing tenant assignment.")
    return "default"

class UpdateProfilePolicyReq(BaseModel):
    role: Optional[str] = None
    active_start_hour: Optional[int] = None
    active_end_hour: Optional[int] = None
    active_days: Optional[List[int]] = None
    allowed_destinations: Optional[List[str]] = None
    restricted_internal_subnets: Optional[List[str]] = None
    forbidden_ports: Optional[List[int]] = None

@router.get("", dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))])
async def list_device_behaviors(req: Request):
    """Returns tracked device profiles belonging to the caller's tenant."""
    try:
        tenant_id = _get_behavior_tenant(req)
        await device_behaviors_repo.ensure_indexes()
        if tenant_id != "global":
            return await device_behaviors_repo.list_by_tenant(tenant_id=tenant_id, limit=200, sort_by=[("last_seen", -1)])
        return await device_behaviors_repo.list(limit=200, sort_by=[("last_seen", -1)])
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to list device behaviors: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to retrieve device profiles")

@router.get("/{identifier}", dependencies=[Depends(require_permission(Capabilities.VIEW_SMART_SUMMARY))])
async def get_device_behavior(identifier: str, req: Request):
    """Retrieves profile by MAC address or IP within caller's tenant."""
    try:
        tenant_id = _get_behavior_tenant(req)
        # Check by MAC first, then by IP
        profile = await device_behaviors_repo.get_by_mac(identifier)
        if not profile:
            profile = await device_behaviors_repo.get_by_ip(identifier)
        if not profile:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device profile not found")
        if tenant_id != "global" and str(profile.get("tenant_id") or "default") != tenant_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device profile not found")
        return profile
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to retrieve profile for {identifier}: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to fetch profile")

@router.patch("/{mac}", dependencies=[Depends(require_permission(Capabilities.MANAGE_SETTINGS))])
async def update_device_policy(mac: str, body: UpdateProfilePolicyReq, req: Request):
    """Allows Admin to tune a device's baseline operating hours and allowed/forbidden destinations within their tenant."""
    try:
        tenant_id = _get_behavior_tenant(req)
        doc = await device_behaviors_repo.get_by_mac(mac)
        if not doc or (tenant_id != "global" and str(doc.get("tenant_id") or "default") != tenant_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

        updates: Dict[str, Any] = {}
        if body.role:
            updates["role"] = body.role

        # Update time profile
        time_prof = doc.get("time_profile", {})
        if body.active_start_hour is not None:
            time_prof["active_start_hour"] = body.active_start_hour
        if body.active_end_hour is not None:
            time_prof["active_end_hour"] = body.active_end_hour
        if body.active_days is not None:
            time_prof["active_days"] = body.active_days
        updates["time_profile"] = time_prof

        # Update network policy
        net_pol = doc.get("network_policy", {})
        if body.allowed_destinations is not None:
            net_pol["allowed_destinations"] = body.allowed_destinations
        if body.restricted_internal_subnets is not None:
            net_pol["restricted_internal_subnets"] = body.restricted_internal_subnets
        if body.forbidden_ports is not None:
            net_pol["forbidden_ports"] = body.forbidden_ports
        updates["network_policy"] = net_pol

        await device_behaviors_repo.update_by_mac(mac, updates)
        # Invalidate in-memory engine cache so new policy takes effect immediately
        behavior_engine._profile_cache.pop(mac.upper(), None)
        if "current_ip" in doc:
            behavior_engine._profile_cache.pop(doc["current_ip"], None)

        updated = await device_behaviors_repo.get_by_mac(mac)
        return updated
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update device policy: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to update device policy")

class SimulateBehaviorReq(BaseModel):
    ip: str = "192.168.10.15"
    mac: str = "88:B1:11:A4:2F:90"
    hostname: str = "Workstation-Demo"
    type: str = "LATERAL_SMB"

@router.post("/simulate-anomaly", dependencies=[Depends(require_permission(Capabilities.MANAGE_SETTINGS))])
async def simulate_behavioral_anomaly(payload: SimulateBehaviorReq, req: Request):
    """
    Admin-only test endpoint for live SOC demonstration.
    Simulates a device violating its operating hours or attempting lateral SMB/SSH scanning.
    """
    try:
        tenant_id = _get_behavior_tenant(req)
        target_ip = payload.ip
        target_mac = payload.mac
        target_hostname = payload.hostname
        anomaly_type = payload.type

        # Ensure base profile exists
        profile = await behavior_engine.get_or_create_profile(target_ip, target_mac, target_hostname)
        await device_behaviors_repo.update_by_mac(target_mac.upper(), {"tenant_id": tenant_id})

        # Formulate violation based on simulated type
        if anomaly_type == "OUT_OF_HOURS":
            violations = ["Out-of-hours activity: Transmitting at 03:15 AM (Operating schedule: 08:00-20:00)"]
            dst_ip = "192.168.10.1"
            dst_port = 443
        elif anomaly_type == "RESTRICTED_ACCESS":
            violations = ["Attempted access to restricted confidential internal asset: 192.168.10.50 (Crown Jewel DB)"]
            dst_ip = "192.168.10.50"
            dst_port = 1433
        else: # LATERAL_SMB
            violations = ["Unauthorized lateral movement attempt targeting 192.168.10.22 on forbidden port 445 (SMB/Lateral)"]
            dst_ip = "192.168.10.22"
            dst_port = 445

        alert = await behavior_engine._handle_anomaly(
            profile=profile,
            src_ip=target_ip,
            mac=target_mac,
            hostname=target_hostname,
            dst_ip=dst_ip,
            dst_port=dst_port,
            violations=violations
        )
        return {"status": "success", "alert": alert}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to simulate behavioral anomaly: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to trigger simulation")

class AgentHeartbeatReq(BaseModel):
    mac: str = Field(..., min_length=1, max_length=64)
    ip: str = Field(..., min_length=1, max_length=64)
    hostname: str = Field(..., min_length=1, max_length=255)
    os: Optional[str] = Field(default=None, max_length=128)
    logged_in_user: Optional[str] = Field(default=None, max_length=128)
    active_processes_count: Optional[int] = Field(default=None, ge=0, le=100000)
    sample_processes: Optional[List[str]] = Field(default=None, max_length=200)
    suspicious_processes: Optional[List[str]] = Field(default=None, max_length=200)
    timestamp: Optional[float] = None


@router.post("/agent-heartbeat", dependencies=[Depends(require_permission(Capabilities.INGEST_EVENTS))])
async def receive_agent_heartbeat(
    payload: AgentHeartbeatReq,
    req: Request,
    sensor_auth: Dict[str, Any] = Depends(require_sensor_identity),
):
    """
    Ingests live telemetry from an authenticated NetrIQ Endpoint Agent/Sensor.
    Records active logged-in user, running processes, and checks if quarantine is active.
    """
    try:
        tenant_id = str(sensor_auth.get("tenant_id") or "default").strip()
        mac = payload.mac.upper()
        # 1. Update/Ensure base profile exists in PostgreSQL with live agent data
        profile = await behavior_engine.get_or_create_profile(
            ip=payload.ip,
            mac=mac,
            hostname=payload.hostname
        )
        prof_tenant = str(profile.get("tenant_id") or "").strip()
        if prof_tenant and prof_tenant != tenant_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Device profile belongs to another tenant.")

        now_ts = payload.timestamp or time.time()
        agent_fields = {
            "tenant_id": tenant_id,
            "last_seen": now_ts,
            "current_ip": payload.ip,
            "hostname": payload.hostname,
            "os_environment": payload.os,
            "logged_in_user": payload.logged_in_user,
            "active_processes_count": payload.active_processes_count,
            "sample_processes": payload.sample_processes or [],
            "suspicious_processes": payload.suspicious_processes or [],
            "agent_active": True,
            "last_agent_heartbeat": now_ts
        }

        # 2. If agent spotted suspicious hacking/recon tools (mimikatz, nmap, etc.) on the machine
        if payload.suspicious_processes:
            proc_list = ", ".join(payload.suspicious_processes)
            violations = [f"Blacklisted process running on host: {proc_list}"]
            await behavior_engine._handle_anomaly(
                profile=profile,
                src_ip=payload.ip,
                mac=mac,
                hostname=payload.hostname,
                dst_ip="localhost",
                dst_port=0,
                violations=violations
            )

        # Update behavior profile
        await device_behaviors_repo.update_by_mac(mac, agent_fields)

        # Check if SOC Admin has quarantined this device
        is_quar = (profile.get("status") == "QUARANTINED")
        quar_reason = profile.get("quarantine_reason", "Quarantined by SOC Admin")

        return {
            "status": "success",
            "is_quarantined": is_quar,
            "quarantine_reason": quar_reason if is_quar else None,
            "server_time": time.time()
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to ingest agent heartbeat from {payload.mac}: {e}", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Agent heartbeat processing failed")

