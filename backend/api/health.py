import time
import platform
from fastapi import APIRouter
from typing import Dict, Any
from backend.database.database import DatabaseManager
from backend.database.postgres.connection import PostgresManager
from backend.database.clickhouse import ClickHouseManager
from backend.database.minio_store import MinioManager
from backend.database.redis_store import RedisManager
from backend.services.monitoring_service import monitoring_service
from backend.ai.model_manager import ModelManager

try:
    import psutil
except ImportError:
    psutil = None

router = APIRouter(prefix="/health", tags=["health"])


@router.get("", response_model=Dict[str, Any])
async def health_check():
    """
    Public health check endpoint.
    Reports per-store health across Neon/PostgreSQL, ClickHouse, MinIO, Redis,
    and legacy MongoDB fallback without allowing ClickHouse or Redis outages
    to mark operational/ARC control planes offline.
    """
    pg_ok = await PostgresManager.health_check()
    ch_ok = await ClickHouseManager.health_check()
    minio_ok = await MinioManager.health_check()
    redis_ok = await RedisManager.health_check()
    mongo_ok = False if pg_ok else await DatabaseManager.health_check()
    is_in_memory = False if pg_ok else DatabaseManager.is_in_memory()

    db_persistent_ok = pg_ok or mongo_ok
    mon_status = monitoring_service.get_status()
    monitor_online = mon_status.get("is_running", False)

    mm = ModelManager()
    models_ready = bool(mm._models)

    if pg_ok:
        db_component_status = "online"
        storage_name = "postgresql"
    elif mongo_ok:
        db_component_status = "online"
        storage_name = "mongodb"
    elif is_in_memory:
        db_component_status = "degraded (in-memory fallback)"
        storage_name = "in-memory"
    else:
        db_component_status = "offline"
        storage_name = "none"

    overall = "healthy" if (db_persistent_ok and models_ready) else "degraded"

    host_info = {
        "os": f"{platform.system()} {platform.release()}",
        "architecture": platform.machine(),
        "active_interface": mon_status.get("interface", "Default (Auto-select)"),
        "packets_captured": mon_status.get("packets_captured", 0),
        "flows_processed": mon_status.get("flows_processed", 0),
        "uptime_seconds": mon_status.get("uptime_seconds", 0.0),
    }

    if psutil:
        try:
            vm = psutil.virtual_memory()
            net_io = psutil.net_io_counters()
            host_info.update({
                "cpu_percent": round(psutil.cpu_percent(interval=None), 1),
                "cpu_count": psutil.cpu_count(logical=True),
                "memory_used_gb": round(vm.used / (1024**3), 2),
                "memory_total_gb": round(vm.total / (1024**3), 2),
                "memory_percent": vm.percent,
                "net_sent_mb": round(net_io.bytes_sent / (1024**2), 2),
                "net_recv_mb": round(net_io.bytes_recv / (1024**2), 2),
            })
        except Exception:
            pass

    from backend.services.neon_service import neon_service
    from backend.self_defense.outbox_worker import arc_outbox_worker
    neon_cfg = neon_service.get_public_config()
    spool_status = ClickHouseManager.get_spool_status()
    outbox_status = arc_outbox_worker.get_status()
    enforcement_cfg = outbox_status.get("enforcement") or {}
    enforcement_valid = bool(enforcement_cfg.get("valid", True))
    enforcement_simulated = bool(enforcement_cfg.get("simulated", False))
    enforcement_is_prod = bool(enforcement_cfg.get("is_production", False))
    if not enforcement_valid:
        overall = "degraded"
        outbox_component = "degraded (noop_blocked_in_production)"
        enforcement_suffix = " (blocked_in_production)"
    elif enforcement_is_prod and enforcement_simulated:
        overall = "degraded"
        outbox_component = (
            "simulated (running_with_noop_override)"
            if outbox_status["running"]
            else "simulated (stopped)"
        )
        enforcement_suffix = " (simulated_in_production)"
    else:
        outbox_component = "running" if outbox_status["running"] else "stopped"
        enforcement_suffix = " (simulated)" if enforcement_simulated else ""

    return {
        "status": overall,
        "components": {
            "database": db_component_status,
            "database_persistent": db_persistent_ok,
            "database_storage": storage_name,
            "postgres": "online" if pg_ok else "offline",
            "clickhouse": "online" if ch_ok else "degraded/offline",
            "analytics_spool_pending": spool_status["pending_batches"],
            "analytics_spool_saturated": spool_status["saturated"],
            "outbox_worker": outbox_component,
            "enforcement_mode": (
                f"{enforcement_cfg.get('firewall_adapter_type', 'unknown')}/"
                f"{enforcement_cfg.get('quarantine_mode', 'unknown')}"
                f"{enforcement_suffix}"
            ),
            "minio": "online" if minio_ok else "offline",
            "redis": "online" if redis_ok else "inactive",
            "neon_branch": neon_cfg.get("branch") or "unconfigured",
            "neon_auth": "configured" if neon_cfg["auth"]["configured"] else "unconfigured",
            "neon_ai_gateway": "configured" if neon_cfg["ai_gateway"]["configured"] else "unconfigured",
            "neon_functions": "configured" if neon_cfg["functions"]["configured"] else "unconfigured",
            "neon_realtime": "configured" if neon_cfg["realtime"]["configured"] else "unconfigured",
            "model_manager": "online" if models_ready else "initializing",
            "live_monitor": "running" if monitor_online else "stopped",
        },
        "host": host_info,
        "timestamp": time.time(),
    }
