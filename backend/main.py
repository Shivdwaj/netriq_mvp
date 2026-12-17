import sys
from pathlib import Path

# Ensure project root is in sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dotenv import load_dotenv
load_dotenv(Path(__file__).parent / ".env")  # Always load backend/.env regardless of CWD
load_dotenv(ROOT_DIR / ".env.local", override=False)  # Fallback to Neon CLI .env.local

# NETRIQ Main Entrypoint (Real ML models & WebSockets active - Updated live pipeline)
import os
import uuid
import uvicorn
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.exceptions import RequestValidationError
from backend.utils.exceptions import NetriqException
from backend.utils.logger import get_logger
from backend.database.database import DatabaseManager
from backend.database.postgres.connection import PostgresManager
from backend.database.clickhouse import ClickHouseManager
from backend.database.minio_store import MinioManager
from backend.database.redis_store import RedisManager
from backend.response.response_engine import ResponseEngine

# Import Middlewares
from backend.middleware.logging import LoggingMiddleware
from backend.middleware.cors import add_cors_middleware
from backend.middleware.security import SecurityHeadersMiddleware
from backend.middleware.auth import AuthMiddleware
from backend.middleware.rate_limit import RateLimitMiddleware

# Import Routers
from backend.api.auth import router as auth_router
from backend.api.dashboard import router as dashboard_router
from backend.api.analytics import router as analytics_router
from backend.api.monitoring import router as monitoring_router
from backend.api.prediction import router as prediction_router
from backend.api.incidents import router as incidents_router
from backend.api.history import router as history_router
from backend.api.reports import router as reports_router
from backend.api.response import router as response_router
from backend.api.users import router as users_router
from backend.api.settings import router as settings_router
from backend.api.health import router as health_router
from backend.api.behaviors import router as behaviors_router
from backend.api.telemetry import router as telemetry_router
from backend.api.sensor_ingest import router as sensor_ingest_router
from backend.api.events import router as events_router
from backend.api.threats import router as threats_router
from backend.api.management import router as management_router
from backend.api.rules import router as rules_router
from backend.api.neon import router as neon_router
from backend.api.websocket import router as websocket_router, websocket_endpoint

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown lifecycle manager."""
    # --- STARTUP ---
    logger.info("Starting NETRIQ API...")
    await PostgresManager.connect()
    await ClickHouseManager.connect()
    await MinioManager.connect()
    await RedisManager.connect()
    if not PostgresManager.is_connected():
        await DatabaseManager.connect_db()
    else:
        logger.info("[Startup] Neon/PostgreSQL active as primary operational store; skipping legacy MongoDB connection.")
    logger.info("Database connected.")
    from backend.services.settings_service import settings_service
    await settings_service.load_persisted_settings()
    from backend.auth.auth_service import AuthService
    await AuthService().seed_initial_users()
    app.state.response_engine = ResponseEngine()  # init AFTER DB is ready

    # Pre-load verified ML models & manifest so readiness/health reflects true operational status immediately
    try:
        from backend.ai.model_manager import ModelManager
        ModelManager().load_models()
        logger.info("[Startup] ML models verified and loaded into ModelManager.")
    except Exception as model_err:
        env_mode = os.getenv("ENVIRONMENT", os.getenv("ENV", "development")).lower()
        logger.error(f"[Startup] Model initialization warning ({env_mode}): {model_err}")
        if env_mode in ("production", "prod"):
            raise

    # Start Stage 6 ARC Durable Outbox Worker when PostgreSQL is active (mutually exclusive with external worker)
    from backend.self_defense.outbox_worker import arc_outbox_worker
    if (
        PostgresManager.is_connected()
        and os.getenv("ARC_OUTBOX_WORKER_ENABLED", "true").lower() in ("true", "1", "yes")
        and os.getenv("ARC_OUTBOX_EXTERNAL_WORKER", "false").lower() not in ("true", "1", "yes")
    ):
        arc_outbox_worker.start(response_engine=app.state.response_engine)

    # Start Independent Security Watchdog if enabled in-process (when not run as external Compose service)
    from backend.self_defense.watchdog import security_watchdog
    if (
        os.getenv("ARC_WATCHDOG_ENABLED", "true").lower() in ("true", "1", "yes")
        and os.getenv("ARC_WATCHDOG_EXTERNAL", "false").lower() not in ("true", "1", "yes")
    ):
        security_watchdog.start_background()

    from backend.self_defense.validation_runner import adversarial_validation_runner
    if os.getenv("NETRIQ_BAS_SCHEDULE_ENABLED", "true").lower() in ("true", "1", "yes"):
        adversarial_validation_runner.start_background()

    # Engage Layer 4 Correlation Engine on EventBus
    try:
        from backend.pipeline import event_bus
        from backend.services.correlation_service import correlation_engine
        event_bus._is_closing = False
        event_bus.subscribe(correlation_engine.process_event)
        logger.info("[Startup] Layer 4 Security Intelligence Correlator subscribed to EventBus.")
    except Exception as corr_err:
        logger.warning(f"[Startup] Could not subscribe correlation engine: {corr_err}")

    # Packet capture processes untrusted binary network wire data and must NOT start automatically
    # during server boot (Finding 4 security requirement).
    # Sensor activation is an explicit, administrator-controlled operation (POST /api/v1/monitoring/start)
    # requiring Role.ADMIN authorization, interface validation, and immutable audit logging.
    logger.info("[Startup] Packet monitoring sensor initialized in dormant IDLE state. Explicit administrator activation required.")

    yield
    # --- SHUTDOWN ---
    logger.info("Shutting down NETRIQ API...")
    try:
        from backend.services.monitoring_service import monitoring_service
        from backend.auth.roles import Role
        await monitoring_service.stop(Role.ADMIN)
    except Exception:
        pass
    try:
        from backend.pipeline import event_bus
        await event_bus.shutdown()
    except Exception:
        pass
    try:
        from backend.self_defense.outbox_worker import arc_outbox_worker
        await arc_outbox_worker.stop()
    except Exception:
        pass
    try:
        from backend.self_defense.watchdog import security_watchdog
        await security_watchdog.stop_async()
    except Exception:
        pass
    try:
        from backend.self_defense.validation_runner import adversarial_validation_runner
        await adversarial_validation_runner.stop_async()
    except Exception:
        pass
    await DatabaseManager.close_db()
    await RedisManager.close()
    await MinioManager.close()
    await ClickHouseManager.close()
    await PostgresManager.close()
    await app.state.response_engine.close()
    logger.info("Cleanup complete.")


app = FastAPI(title="NETRIQ API", version="1.0.0", lifespan=lifespan)

# --- Middlewares ---
# Starlette executes middleware in reverse order of addition.
# Sequence below ensures execution order: RateLimit -> Auth -> SecurityHeaders -> CORS -> Logging
app.add_middleware(LoggingMiddleware)
add_cors_middleware(app)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AuthMiddleware)
app.add_middleware(RateLimitMiddleware)

# --- Exception Handlers ---
@app.exception_handler(NetriqException)
async def netriq_exception_handler(request: Request, exc: NetriqException):
    correlation_id = getattr(request.state, "correlation_id", None) or uuid.uuid4().hex[:12]
    logger.error(f"[Ref:{correlation_id}] Domain Error: {exc.__class__.__name__}: {str(exc)}")
    status_code = 400
    if exc.__class__.__name__ in ["InvalidCredentialsError", "TokenExpiredError", "InvalidTokenError"]:
        status_code = 401
    elif exc.__class__.__name__ in ["AccountLockedError", "InsufficientPermissionError"]:
        status_code = 403
    return JSONResponse(
        status_code=status_code,
        content={"error": exc.__class__.__name__, "message": str(exc), "correlation_id": correlation_id}
    )

@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    correlation_id = getattr(request.state, "correlation_id", None) or uuid.uuid4().hex[:12]
    # Detailed stack traces and internal exception messages are strictly logged on the server
    # and NEVER leaked in HTTP response payloads (Finding 5)
    logger.error(f"[Ref:{correlation_id}] Unhandled Server Error: {str(exc)}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": "InternalServerError", "message": "An unexpected server error occurred.", "correlation_id": correlation_id}
    )

# --- Routers ---
@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse(url="/docs")

app.include_router(auth_router, prefix="/api/v1")
app.include_router(dashboard_router, prefix="/api/v1")
app.include_router(analytics_router, prefix="/api/v1")
app.include_router(monitoring_router, prefix="/api/v1")
app.include_router(prediction_router, prefix="/api/v1")
app.include_router(incidents_router, prefix="/api/v1")
app.include_router(history_router, prefix="/api/v1")
app.include_router(reports_router, prefix="/api/v1")
app.include_router(response_router, prefix="/api/v1")
app.include_router(users_router, prefix="/api/v1")
app.include_router(settings_router, prefix="/api/v1")
app.include_router(health_router, prefix="/api/v1")
app.include_router(behaviors_router, prefix="/api/v1")
app.include_router(telemetry_router, prefix="/api/v1")
app.include_router(sensor_ingest_router, prefix="/api/v1")
app.include_router(events_router, prefix="/api/v1")
app.include_router(threats_router, prefix="/api/v1")
app.include_router(management_router, prefix="/api/v1")
app.include_router(rules_router, prefix="/api/v1")
app.include_router(neon_router, prefix="/api/v1")
app.include_router(health_router)  # Also expose root /health for docker/lb health checks
app.include_router(websocket_router)  # WebSockets sit at root /ws
app.websocket("/ws")(websocket_endpoint)
app.websocket("/api/v1/ws")(websocket_endpoint)
app.websocket("/api/v1/stream")(websocket_endpoint)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    reload_mode = os.environ.get("ENVIRONMENT", "production").lower() == "development"
    uvicorn.run("backend.main:app", host="0.0.0.0", port=port, reload=reload_mode)
