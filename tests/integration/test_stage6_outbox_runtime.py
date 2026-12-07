"""
tests/integration/test_stage6_outbox_runtime.py

Stage 6 End-to-End Validation:
1. ARC trust collapse -> fail-closed PostgreSQL outbox enqueue -> background ARCOutboxWorker
   -> real ResponseEngine FirewallAdapter + QuarantineService -> responses persistence.
2. GenericRESTFirewallAdapter crash-after-POST /block recovery verified via GET /status
   external state verifier (zero double-execution).
3. Fail-closed outbox default when PostgresManager is active (sensor rollback on enqueue error).
4. FastAPI lifespan startup/shutdown wires ARCOutboxWorker & exposes status on /api/v1/health.
"""

import asyncio
import json
import time
from pathlib import Path

import httpx
import pytest

from backend.database.collections import outbox_repo, responses_repo, sensors_repo
from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import OutboxEventModel
from backend.main import lifespan
from backend.response.firewall import GenericRESTFirewallAdapter, NoOpFirewallAdapter
from backend.response.quarantine import QuarantineService
from backend.response.response_engine import ResponseEngine
from backend.self_defense.containment import ContainmentStorageError
from backend.self_defense.outbox_worker import ARCOutboxWorker
from backend.self_defense.response_controller import AutonomousResponseController


@pytest.mark.asyncio
async def test_stage6_arc_to_background_outbox_worker_end_to_end(tmp_path: Path):
    db_file = tmp_path / "stage6_e2e.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    now = time.time()
    await sensors_repo.create(
        {
            "id": "sen-s6-1",
            "sensor_id": "sen-s6-1",
            "tenant_id": "t-s6",
            "name": "edge-sensor-01",
            "status": "online",
            "is_active": True,
            "trust_score": 1.0,
            "trust_tier": "trusted",
            "created_at": now,
            "updated_at": now,
        }
    )

    engine = ResponseEngine()
    engine.firewall = NoOpFirewallAdapter()
    engine.quarantine = QuarantineService()

    arc = AutonomousResponseController()
    worker = ARCOutboxWorker(worker_id="stage6-worker", poll_interval_seconds=0.05)

    try:
        worker.start(response_engine=engine)
        assert worker.is_running() is True

        rec = await arc.handle_trust_collapse(
            sensor_id="sen-s6-1",
            tenant_id="t-s6",
            trust_score=0.22,
            reason="Stage 6 E2E trust collapse",
            details={"target_ip": "10.20.30.40", "target_mac": "AA:BB:CC:DD:EE:01"},
        )
        assert rec.status.value == "revoked"

        # Wait for live background loop to claim & dispatch both Stage 1 and Stage 2 commands
        for _ in range(40):
            pending = await outbox_repo._active_pg_delegate().list({"tenant_id": "t-s6", "status": "pending"}, limit=10)
            if not pending and worker._dispatched_total >= 2:
                break
            await asyncio.sleep(0.05)

        dispatched = await outbox_repo._active_pg_delegate().list({"tenant_id": "t-s6", "status": "dispatched"}, limit=10)
        assert len(dispatched) == 2
        assert await engine.firewall.is_ip_blocked("10.20.30.40") is True
        assert await engine.quarantine.is_device_quarantined("10.20.30.40", "AA:BB:CC:DD:EE:01") is True

        resp_rows = await responses_repo.list({"tenant_id": "t-s6"}, limit=10)
        assert len(resp_rows) == 2
        assert all(r["details"].get("exec_idempotency_key") for r in resp_rows)
    finally:
        await worker.stop()
        assert worker.is_running() is False
        await engine.close()
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_rest_firewall_crash_recovery_via_external_state_verifier(tmp_path: Path):
    db_file = tmp_path / "stage6_crash.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    firewall_state = {"blocked_ips": [], "post_block_calls": 0, "seen_keys": []}

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/block"):
            firewall_state["post_block_calls"] += 1
            body = json.loads(request.content.decode())
            firewall_state["blocked_ips"].append(body["ip"])
            firewall_state["seen_keys"].append(request.headers.get("Idempotency-Key"))
            return httpx.Response(200, json={"status": "blocked", "ip": body["ip"]})
        if request.method == "GET" and request.url.path.endswith("/status"):
            return httpx.Response(200, json={"status": "online", "blocked_ips": firewall_state["blocked_ips"]})
        return httpx.Response(404)

    fw = GenericRESTFirewallAdapter()
    await fw.client.aclose()
    fw.client = httpx.AsyncClient(transport=httpx.MockTransport(_handler), headers=fw.headers)

    engine = ResponseEngine()
    engine.firewall = fw

    pg_outbox = outbox_repo._active_pg_delegate()
    worker = ARCOutboxWorker(worker_id="s6-crash-worker")
    worker._response_engine = engine

    try:
        oid = await pg_outbox.enqueue(
            tenant_id="t-fw",
            aggregate_type="firewall",
            aggregate_id="198.51.100.77",
            event_type="BLOCK_IP",
            payload={"target_ip": "198.51.100.77", "reason": "Automated Stage 6 block"},
            idempotency_key="fw:block:t-fw:198.51.100.77:1",
        )

        # Simulate crash strictly AFTER REST firewall POST /block succeeds and BEFORE DB commit
        async def _crash_commit(*args, **kwargs):
            raise RuntimeError("Simulated crash before PostgreSQL commit")

        orig_commit = worker.dispatcher._record_executed_and_complete
        worker.dispatcher._record_executed_and_complete = _crash_commit
        res1 = await worker.run_once()
        assert res1["failed"] == [oid]
        assert firewall_state["post_block_calls"] == 1
        assert "198.51.100.77" in firewall_state["blocked_ips"]
        assert firewall_state["seen_keys"] == ["outbox_exec:fw:block:t-fw:198.51.100.77:1"]

        # Simulate stale processing lease left by crashed worker
        async with PostgresManager.session() as sess:
            obj = await sess.get(OutboxEventModel, oid)
            obj.status = "processing"
            obj.claimed_at = time.time() - 120.0
            await sess.commit()

        # Recovery worker runs with restored DB commit: GenericRESTFirewallAdapter.is_ip_blocked()
        # verifies the block is already active -> deduplicates without firing POST /block again!
        worker.dispatcher._record_executed_and_complete = orig_commit
        res2 = await worker.run_once()
        assert res2["reclaimed"] == 1
        assert res2["deduplicated"] == [oid]
        assert firewall_state["post_block_calls"] == 1
    finally:
        await engine.close()
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_outbox_fail_closed_by_default_when_postgres_connected(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "stage6_failclosed.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.delenv("ARC_REQUIRE_OUTBOX", raising=False)

    now = time.time()
    await sensors_repo.create(
        {
            "id": "sen-fc-1",
            "sensor_id": "sen-fc-1",
            "tenant_id": "t-fc",
            "name": "fc-sensor",
            "status": "active",
            "is_active": True,
            "created_at": now,
            "updated_at": now,
        }
    )

    from backend.database.postgres.repositories import PostgresOutboxRepository

    async def _fail_enqueue(*args, **kwargs):
        raise RuntimeError("Outbox write error")

    monkeypatch.setattr(PostgresOutboxRepository, "enqueue", _fail_enqueue)
    arc = AutonomousResponseController()

    try:
        with pytest.raises(ContainmentStorageError):
            await arc.containment_manager.quarantine_sensor(
                sensor_id="sen-fc-1",
                tenant_id="t-fc",
                trust_score=0.2,
                trigger_reason="Test fail-closed outbox default",
            )
        # Sensor status must be rolled back to active on fail-closed abort
        sensor_row = await sensors_repo.list({"sensor_id": "sen-fc-1", "tenant_id": "t-fc"}, limit=1)
        assert sensor_row[0]["status"] == "active"
        assert sensor_row[0]["is_active"] is True
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_fastapi_lifespan_starts_and_stops_outbox_worker(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "stage6_lifespan.db"
    await PostgresManager.close()
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("CLICKHOUSE_ENABLED", "false")
    monkeypatch.setenv("MINIO_ENABLED", "false")
    monkeypatch.setenv("REDIS_ENABLED", "false")
    monkeypatch.setenv("NETRIQ_ALLOW_DEMO_SEED", "false")

    from backend.config.database import get_database_settings
    get_database_settings.cache_clear()

    from fastapi import FastAPI
    from backend.api.health import health_check
    from backend.self_defense.outbox_worker import arc_outbox_worker

    test_app = FastAPI()
    try:
        async with lifespan(test_app):
            await PostgresManager.create_all_tables()
            assert arc_outbox_worker.is_running() is True
            health = await health_check()
            assert health["components"]["outbox_worker"] == "running"
        assert arc_outbox_worker.is_running() is False
    finally:
        from backend.pipeline import event_bus
        event_bus._is_closing = False
        await PostgresManager.close()
        get_database_settings.cache_clear()
