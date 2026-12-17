import os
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
    from backend.services.notification_service import notification_service
    from backend.self_defense.outbox_worker import arc_outbox_worker
    from backend.self_defense.pipeline_guard import pipeline_guard
    from backend.self_defense.watchdog import security_watchdog
    from backend.database.collections import outbox_repo, settings_repo

    neon_cfg = neon_service.get_public_config()
    spool_status = ClickHouseManager.get_spool_status()
    outbox_status = arc_outbox_worker.get_status()
    watchdog_status = security_watchdog.get_status()
    enforcement_cfg = outbox_status.get("enforcement") or {}
    enforcement_valid = bool(enforcement_cfg.get("valid", True))
    enforcement_simulated = bool(enforcement_cfg.get("simulated", False))
    enforcement_is_prod = bool(enforcement_cfg.get("is_production", False))
    pig_strict = pipeline_guard.is_strict_enabled()
    external_worker_mode = os.getenv("ARC_OUTBOX_EXTERNAL_WORKER", "false").strip().lower() in ("true", "1", "yes")
    external_watchdog_mode = os.getenv("ARC_WATCHDOG_EXTERNAL", "false").strip().lower() in ("true", "1", "yes")

    consumer_available = True
    outbox_component = "running" if outbox_status["running"] else ("external" if external_worker_mode else "stopped")

    if pg_ok:
        if outbox_status["running"]:
            consumer_available = True
            outbox_component = "running"
        elif external_worker_mode:
            external_ok = True
            stale_lag_sec = float(os.getenv("ARC_OUTBOX_STALE_LAG_SEC", "30.0"))
            hb_ttl_sec = float(os.getenv("ARC_OUTBOX_HEARTBEAT_TTL_SEC", "30.0"))
            now_ts = time.time()

            try:
                pg_outbox = outbox_repo._active_pg_delegate()
                if await pg_outbox.get_oldest_pending_age_seconds() > stale_lag_sec:
                    external_ok = False
                if await pg_outbox.get_oldest_stale_processing_age_seconds() > stale_lag_sec:
                    external_ok = False
            except Exception:
                external_ok = False

            if external_ok:
                hb_alive = False
                try:
                    hb_rows = await settings_repo.list({"key": "arc_outbox_worker_heartbeat"}, limit=1)
                    if hb_rows:
                        val = hb_rows[0].get("value") if isinstance(hb_rows[0].get("value"), dict) else hb_rows[0]
                        if (now_ts - float(val.get("last_seen", 0.0))) <= hb_ttl_sec:
                            hb_alive = True
                except Exception:
                    hb_alive = False
                if not hb_alive and redis_ok and RedisManager.client is not None:
                    try:
                        if await RedisManager.client.get("arc:outbox_worker:heartbeat"):
                            hb_alive = True
                    except Exception:
                        hb_alive = False
                if not hb_alive:
                    external_ok = False

            consumer_available = external_ok
            outbox_component = "external (active)" if external_ok else "degraded (external_worker_unavailable)"
        else:
            consumer_available = False
            outbox_component = "stopped (consumer_unavailable)"

    watchdog_component = "running" if watchdog_status["running"] else ("external" if external_watchdog_mode else "stopped")
    if pg_ok and external_watchdog_mode and not watchdog_status["running"]:
        try:
            wd_rows = await settings_repo.list({"key": "arc_watchdog_heartbeat"}, limit=1)
            if wd_rows:
                wd_val = wd_rows[0].get("value") if isinstance(wd_rows[0].get("value"), dict) else wd_rows[0]
                if (time.time() - float(wd_val.get("last_seen", 0.0))) <= float(os.getenv("NETRIQ_WATCHDOG_HEARTBEAT_TTL_SEC", "120.0")):
                    watchdog_component = "external (active)"
                else:
                    watchdog_component = "degraded (external_watchdog_stale)"
            else:
                watchdog_component = "degraded (external_watchdog_missing)"
        except Exception:
            watchdog_component = "degraded (external_watchdog_error)"

    if not enforcement_valid:
        overall = "degraded"
        outbox_component = "degraded (noop_blocked_in_production)"
        enforcement_suffix = " (blocked_in_production)"
    elif enforcement_is_prod and enforcement_simulated:
        overall = "degraded"
        enforcement_suffix = " (simulated_in_production)"
        if pg_ok and not consumer_available:
            outbox_component = "simulated (consumer_unavailable)"
        elif outbox_status["running"]:
            outbox_component = "simulated (running_with_noop_override)"
        elif external_worker_mode:
            outbox_component = "simulated (external)"
        else:
            outbox_component = "simulated (stopped)"
    else:
        if pg_ok and not consumer_available:
            overall = "degraded"
        enforcement_suffix = " (simulated)" if enforcement_simulated else ""

    if enforcement_is_prod and not pig_strict:
        overall = "degraded"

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
            "watchdog": watchdog_component,
            "watchdog_sweeps": watchdog_status["sweep_count"],
            "watchdog_sensors_scanned": watchdog_status["sensors_scanned"],
            "blind_spots_count": watchdog_status.get("blind_spots_count", 0),
            "audit_verified_records": watchdog_status["verified_records"],
            "pipeline_integrity": "strict" if pig_strict else "legacy_compatibility",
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
            "alerting": notification_service.get_alerting_status(),
        },
        "host": host_info,
        "timestamp": time.time(),
    }
