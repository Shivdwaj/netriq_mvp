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
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from backend.database.collections import audit_logs_repo, outbox_repo, responses_repo, sensors_repo
from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import OutboxEventModel
from backend.main import lifespan
from backend.response.firewall import GenericRESTFirewallAdapter, NoOpFirewallAdapter
from backend.response.quarantine import QuarantineService
from backend.response.response_engine import ResponseEngine
from backend.self_defense.containment import ContainmentAuditError, ContainmentStorageError
from backend.self_defense.outbox_worker import ARCOutboxWorker, validate_production_enforcement_config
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
async def test_stage6_compensation_audit_failure_raises_and_writes_durable_fallback(tmp_path: Path, monkeypatch):
    """
    If DB rollback succeeds (or fails) AND writing the sealed compensation audit fails,
    ARC must NOT silently swallow the failure: it must write a durable local fallback
    record with COMPENSATION_AUDIT_FAILED and propagate ContainmentAuditError.
    """
    db_file = tmp_path / "stage6_comp_audit_fail.db"
    fallback_file = tmp_path / "comp_fallback.jsonl"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ARC_COMPENSATION_FALLBACK_LOG", str(fallback_file))
    monkeypatch.delenv("ARC_REQUIRE_OUTBOX", raising=False)

    now = time.time()
    await sensors_repo.create(
        {
            "id": "sen-caf-1",
            "sensor_id": "sen-caf-1",
            "tenant_id": "t-caf",
            "name": "comp-audit-fail",
            "status": "active",
            "is_active": True,
            "created_at": now,
            "updated_at": now,
        }
    )

    from backend.database.postgres.repositories import PostgresOutboxRepository

    async def _fail_enqueue(*args, **kwargs):
        raise RuntimeError("Outbox unreachable")

    arc = AutonomousResponseController()
    orig_append = arc.containment_manager._audit.append_entry

    async def _fail_comp_audit(*args, **kwargs):
        if kwargs.get("status") in ("COMPENSATED", "COMPENSATION_FAILED"):
            raise RuntimeError("Sealed audit ledger write outage")
        return await orig_append(*args, **kwargs)

    monkeypatch.setattr(PostgresOutboxRepository, "enqueue", _fail_enqueue)
    monkeypatch.setattr(arc.containment_manager._audit, "append_entry", _fail_comp_audit)

    try:
        with pytest.raises(ContainmentAuditError, match="COMPENSATION_AUDIT_FAILED"):
            await arc.containment_manager.quarantine_sensor(
                sensor_id="sen-caf-1",
                tenant_id="t-caf",
                trust_score=0.15,
                trigger_reason="Trigger outbox + audit outage",
            )

        # Sensor DB rollback still completed accurately
        restored = await sensors_repo.list({"sensor_id": "sen-caf-1", "tenant_id": "t-caf"}, limit=1)
        assert restored[0]["status"] == "active"
        assert restored[0]["is_active"] is True

        # Durable local fallback recorded COMPENSATION_AUDIT_FAILED
        assert fallback_file.exists()
        entries = [json.loads(line) for line in fallback_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(entries) == 1
        assert entries[0]["condition"] == "COMPENSATION_AUDIT_FAILED"
        assert entries[0]["action"] == "CONTAINMENT_QUARANTINE_ROLLED_BACK"
        assert entries[0]["status"] == "COMPENSATED"
        assert entries[0]["sensor_id"] == "sen-caf-1"
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_health_degrades_when_outbox_consumer_stopped_or_external_stalled(tmp_path: Path, monkeypatch):
    """
    When PostgreSQL is active:
    - Embedded worker stopped -> overall status='degraded', outbox_worker='stopped (consumer_unavailable)'.
    - External worker mode with no lag -> outbox_worker='external (active)', overall status='healthy'.
    - External worker mode with stale pending backlog -> overall status='degraded'.
    """
    db_file = tmp_path / "stage6_consumer_health.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.delenv("ARC_OUTBOX_EXTERNAL_WORKER", raising=False)

    from backend.ai.model_manager import ModelManager
    from backend.api.health import health_check

    mm = ModelManager()
    orig_models = dict(mm._models)
    mm._models["dummy"] = object()

    try:
        # 1. Embedded worker stopped while PG active -> degraded
        h_stopped = await health_check()
        assert h_stopped["status"] == "degraded"
        assert h_stopped["components"]["outbox_worker"] == "stopped (consumer_unavailable)"

        # 2. External standalone worker designated with clean queue -> healthy
        monkeypatch.setenv("ARC_OUTBOX_EXTERNAL_WORKER", "true")
        h_ext_ok = await health_check()
        assert h_ext_ok["status"] == "healthy"
        assert h_ext_ok["components"]["outbox_worker"] == "external (active)"

        # 3. External standalone worker with stale unclaimed outbox item -> degraded
        monkeypatch.setenv("ARC_OUTBOX_STALE_LAG_SEC", "1.0")
        oid = await outbox_repo._active_pg_delegate().enqueue(
            tenant_id="t-lag",
            aggregate_type="firewall",
            aggregate_id="192.0.2.5",
            event_type="BLOCK_IP",
            payload={"target_ip": "192.0.2.5"},
            idempotency_key="lag:1",
        )
        async with PostgresManager.session() as sess:
            row = await sess.get(OutboxEventModel, oid)
            row.created_at = time.time() - 30.0
            await sess.commit()

        h_ext_lag = await health_check()
        assert h_ext_lag["status"] == "degraded"
        assert h_ext_lag["components"]["outbox_worker"] == "degraded (external_worker_unavailable)"
    finally:
        mm._models = orig_models
        await PostgresManager.close()


def test_stage6_noop_override_still_validates_active_adapters_and_https(monkeypatch):
    """
    NETRIQ_ALLOW_NOOP_IN_PROD=true must NOT waive validation for any adapter set to an
    active mode (generic_rest/active), including non-HTTPS URLs and placeholder credentials.
    """
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("NETRIQ_ALLOW_NOOP_IN_PROD", "true")

    # Firewall configured as active generic_rest with placeholder key despite NoOp override -> INVALID
    monkeypatch.setenv("FIREWALL_ADAPTER_TYPE", "generic_rest")
    monkeypatch.setenv("FIREWALL_API_URL", "https://fw.corp.internal/api/v1")
    monkeypatch.setenv("FIREWALL_API_KEY", "secret_key")
    monkeypatch.setenv("QUARANTINE_MODE", "noop")
    monkeypatch.delenv("NETRIQ_ALLOW_HTTP_ENFORCEMENT_IN_PROD", raising=False)

    cfg_bad_key = validate_production_enforcement_config()
    assert cfg_bad_key["valid"] is False
    assert any("FIREWALL_API_KEY" in issue for issue in cfg_bad_key["issues"])

    # Active adapter with plaintext http:// URL in production -> INVALID unless approved
    monkeypatch.setenv("FIREWALL_API_KEY", "real-prod-key")
    monkeypatch.setenv("FIREWALL_API_URL", "http://fw.corp.internal/api/v1")
    cfg_http = validate_production_enforcement_config()
    assert cfg_http["valid"] is False
    assert any("https://" in issue for issue in cfg_http["issues"])

    # Explicit HTTP exception approves HTTP for active firewall while Quarantine stays intentionally noop
    monkeypatch.setenv("NETRIQ_ALLOW_HTTP_ENFORCEMENT_IN_PROD", "true")
    cfg_http_ok = validate_production_enforcement_config()
    assert cfg_http_ok["valid"] is True
    assert cfg_http_ok["simulated"] is True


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
        # Sensor status must be rolled back to active on fail-closed abort + compensating audit written
        sensor_row = await sensors_repo.list({"sensor_id": "sen-fc-1", "tenant_id": "t-fc"}, limit=1)
        assert sensor_row[0]["status"] == "active"
        assert sensor_row[0]["is_active"] is True
        audits = await audit_logs_repo.list({"tenant_id": "t-fc"}, limit=50)
        assert any(
            a.get("action") == "CONTAINMENT_QUARANTINE_ROLLED_BACK" and a.get("status") == "COMPENSATED"
            for a in audits
        )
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


@pytest.mark.asyncio
async def test_stage6_crash_before_firewall_call_does_not_skip_enforcement(tmp_path: Path):
    """
    Adversarial recovery test:
    If sensor DB status is already 'quarantined' BEFORE external execution, and the worker
    claims the outbox command but crashes BEFORE calling POST /block, recovery MUST still
    execute POST /block rather than trusting the pre-outbox sensor DB status.
    """
    db_file = tmp_path / "stage6_crash_before.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    now = time.time()
    await sensors_repo.create(
        {
            "id": "sen-crash-before",
            "sensor_id": "sen-crash-before",
            "tenant_id": "t-cb",
            "name": "sensor-cb",
            "status": "quarantined",
            "is_active": False,
            "created_at": now,
            "updated_at": now,
        }
    )

    firewall_state = {"blocked": set(), "post_block_calls": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/block"):
            firewall_state["post_block_calls"] += 1
            body = json.loads(request.content.decode())
            firewall_state["blocked"].add(body["ip"])
            return httpx.Response(200, json={"status": "blocked"})
        if request.method == "GET" and request.url.path.endswith("/status"):
            return httpx.Response(200, json={"status": "online", "blocked_ips": sorted(firewall_state["blocked"])})
        return httpx.Response(404)

    fw = GenericRESTFirewallAdapter()
    await fw.client.aclose()
    fw.client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))

    engine = ResponseEngine()
    engine.firewall = fw

    pg_outbox = outbox_repo._active_pg_delegate()
    oid = await pg_outbox.enqueue(
        tenant_id="t-cb",
        aggregate_type="arc_containment",
        aggregate_id="sen-crash-before",
        event_type="STAGE_1_QUARANTINE",
        payload={"sensor_id": "sen-crash-before", "target_ip": "10.99.99.9", "reason": "Crash before call"},
        idempotency_key="arc:stage1:t-cb:sen-crash-before:1",
    )

    # Simulate worker claiming event (attempts=1, status='processing') and crashing BEFORE calling POST /block
    claimed = await pg_outbox.claim_pending_batch("dead-worker-pre", limit=1)
    assert len(claimed) == 1
    assert claimed[0]["id"] == oid
    assert firewall_state["post_block_calls"] == 0

    async with PostgresManager.session() as sess:
        obj = await sess.get(OutboxEventModel, oid)
        obj.status = "processing"
        obj.claimed_at = time.time() - 120.0
        await sess.commit()

    worker = ARCOutboxWorker(worker_id="recovery-worker-pre", poll_interval_seconds=0.1)
    worker.stale_claim_seconds = 60.0
    worker._response_engine = engine

    try:
        res = await worker.run_once()
        assert res["reclaimed"] == 1
        assert res["dispatched"] == [oid]
        assert res["deduplicated"] == []
        assert firewall_state["post_block_calls"] == 1
        assert "10.99.99.9" in firewall_state["blocked"]
    finally:
        await engine.close()
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_compensation_audit_failure_raises_and_writes_durable_fallback(tmp_path: Path, monkeypatch):
    """
    If DB rollback succeeds (or fails) AND writing the sealed compensation audit fails,
    ARC must NOT silently swallow the failure: it must write a durable local fallback
    record with COMPENSATION_AUDIT_FAILED and propagate ContainmentAuditError.
    """
    db_file = tmp_path / "stage6_comp_audit_fail.db"
    fallback_file = tmp_path / "comp_fallback.jsonl"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ARC_COMPENSATION_FALLBACK_LOG", str(fallback_file))
    monkeypatch.delenv("ARC_REQUIRE_OUTBOX", raising=False)

    now = time.time()
    await sensors_repo.create(
        {
            "id": "sen-caf-1",
            "sensor_id": "sen-caf-1",
            "tenant_id": "t-caf",
            "name": "comp-audit-fail",
            "status": "active",
            "is_active": True,
            "created_at": now,
            "updated_at": now,
        }
    )

    from backend.database.postgres.repositories import PostgresOutboxRepository

    async def _fail_enqueue(*args, **kwargs):
        raise RuntimeError("Outbox unreachable")

    arc = AutonomousResponseController()
    orig_append = arc.containment_manager._audit.append_entry

    async def _fail_comp_audit(*args, **kwargs):
        if kwargs.get("status") in ("COMPENSATED", "COMPENSATION_FAILED"):
            raise RuntimeError("Sealed audit ledger write outage")
        return await orig_append(*args, **kwargs)

    monkeypatch.setattr(PostgresOutboxRepository, "enqueue", _fail_enqueue)
    monkeypatch.setattr(arc.containment_manager._audit, "append_entry", _fail_comp_audit)

    try:
        with pytest.raises(ContainmentAuditError, match="COMPENSATION_AUDIT_FAILED"):
            await arc.containment_manager.quarantine_sensor(
                sensor_id="sen-caf-1",
                tenant_id="t-caf",
                trust_score=0.15,
                trigger_reason="Trigger outbox + audit outage",
            )

        # Sensor DB rollback still completed accurately
        restored = await sensors_repo.list({"sensor_id": "sen-caf-1", "tenant_id": "t-caf"}, limit=1)
        assert restored[0]["status"] == "active"
        assert restored[0]["is_active"] is True

        # Durable local fallback recorded COMPENSATION_AUDIT_FAILED
        assert fallback_file.exists()
        entries = [json.loads(line) for line in fallback_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(entries) == 1
        assert entries[0]["condition"] == "COMPENSATION_AUDIT_FAILED"
        assert entries[0]["action"] == "CONTAINMENT_QUARANTINE_ROLLED_BACK"
        assert entries[0]["status"] == "COMPENSATED"
        assert entries[0]["sensor_id"] == "sen-caf-1"
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_health_degrades_when_outbox_consumer_stopped_or_external_stalled(tmp_path: Path, monkeypatch):
    """
    When PostgreSQL is active:
    - Embedded worker stopped -> overall status='degraded', outbox_worker='stopped (consumer_unavailable)'.
    - External worker mode with no lag -> outbox_worker='external (active)', overall status='healthy'.
    - External worker mode with stale pending backlog -> overall status='degraded'.
    """
    db_file = tmp_path / "stage6_consumer_health.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.delenv("ARC_OUTBOX_EXTERNAL_WORKER", raising=False)

    from backend.ai.model_manager import ModelManager
    from backend.api.health import health_check

    mm = ModelManager()
    orig_models = dict(mm._models)
    mm._models["dummy"] = object()

    try:
        # 1. Embedded worker stopped while PG active -> degraded
        h_stopped = await health_check()
        assert h_stopped["status"] == "degraded"
        assert h_stopped["components"]["outbox_worker"] == "stopped (consumer_unavailable)"

        # 2. External standalone worker designated with clean queue -> healthy
        monkeypatch.setenv("ARC_OUTBOX_EXTERNAL_WORKER", "true")
        h_ext_ok = await health_check()
        assert h_ext_ok["status"] == "healthy"
        assert h_ext_ok["components"]["outbox_worker"] == "external (active)"

        # 3. External standalone worker with stale unclaimed outbox item -> degraded
        monkeypatch.setenv("ARC_OUTBOX_STALE_LAG_SEC", "1.0")
        oid = await outbox_repo._active_pg_delegate().enqueue(
            tenant_id="t-lag",
            aggregate_type="firewall",
            aggregate_id="192.0.2.5",
            event_type="BLOCK_IP",
            payload={"target_ip": "192.0.2.5"},
            idempotency_key="lag:1",
        )
        async with PostgresManager.session() as sess:
            row = await sess.get(OutboxEventModel, oid)
            row.created_at = time.time() - 30.0
            await sess.commit()

        h_ext_lag = await health_check()
        assert h_ext_lag["status"] == "degraded"
        assert h_ext_lag["components"]["outbox_worker"] == "degraded (external_worker_unavailable)"
    finally:
        mm._models = orig_models
        await PostgresManager.close()


def test_stage6_noop_override_still_validates_active_adapters_and_https(monkeypatch):
    """
    NETRIQ_ALLOW_NOOP_IN_PROD=true must NOT waive validation for any adapter set to an
    active mode (generic_rest/active), including non-HTTPS URLs and placeholder credentials.
    """
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("NETRIQ_ALLOW_NOOP_IN_PROD", "true")

    # Firewall configured as active generic_rest with placeholder key despite NoOp override -> INVALID
    monkeypatch.setenv("FIREWALL_ADAPTER_TYPE", "generic_rest")
    monkeypatch.setenv("FIREWALL_API_URL", "https://fw.corp.internal/api/v1")
    monkeypatch.setenv("FIREWALL_API_KEY", "secret_key")
    monkeypatch.setenv("QUARANTINE_MODE", "noop")
    monkeypatch.delenv("NETRIQ_ALLOW_HTTP_ENFORCEMENT_IN_PROD", raising=False)

    cfg_bad_key = validate_production_enforcement_config()
    assert cfg_bad_key["valid"] is False
    assert any("FIREWALL_API_KEY" in issue for issue in cfg_bad_key["issues"])

    # Active adapter with plaintext http:// URL in production -> INVALID unless approved
    monkeypatch.setenv("FIREWALL_API_KEY", "real-prod-key")
    monkeypatch.setenv("FIREWALL_API_URL", "http://fw.corp.internal/api/v1")
    cfg_http = validate_production_enforcement_config()
    assert cfg_http["valid"] is False
    assert any("https://" in issue for issue in cfg_http["issues"])

    # Explicit HTTP exception approves HTTP for active firewall while Quarantine stays intentionally noop
    monkeypatch.setenv("NETRIQ_ALLOW_HTTP_ENFORCEMENT_IN_PROD", "true")
    cfg_http_ok = validate_production_enforcement_config()
    assert cfg_http_ok["valid"] is True
    assert cfg_http_ok["simulated"] is True


@pytest.mark.asyncio
async def test_stage6_stage2_outbox_failure_rolls_back_to_quarantined_with_audit(tmp_path: Path, monkeypatch):
    """Verify Stage 2 outbox enqueue failure restores sensor to Stage 1 'quarantined' and logs compensating audit."""
    db_file = tmp_path / "stage6_stage2_rollback.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.delenv("ARC_REQUIRE_OUTBOX", raising=False)

    now = time.time()
    await sensors_repo.create(
        {
            "id": "sen-s2-rb",
            "sensor_id": "sen-s2-rb",
            "tenant_id": "t-rb2",
            "name": "stage2-rollback-sensor",
            "status": "active",
            "is_active": True,
            "created_at": now,
            "updated_at": now,
        }
    )

    arc = AutonomousResponseController()
    try:
        await arc.containment_manager.quarantine_sensor(
            sensor_id="sen-s2-rb",
            tenant_id="t-rb2",
            trust_score=0.25,
            trigger_reason="Initial Stage 1 collapse",
        )
        after_s1 = await sensors_repo.list({"sensor_id": "sen-s2-rb", "tenant_id": "t-rb2"}, limit=1)
        assert after_s1[0]["status"] == "quarantined"

        from backend.database.postgres.repositories import PostgresOutboxRepository

        async def _fail_enqueue(*args, **kwargs):
            raise RuntimeError("Stage 2 outbox disk full")

        monkeypatch.setattr(PostgresOutboxRepository, "enqueue", _fail_enqueue)

        with pytest.raises(ContainmentStorageError):
            await arc.containment_manager.confirm_and_escalate_revocation(
                sensor_id="sen-s2-rb",
                tenant_id="t-rb2",
                confirmation_reason="Confirmed compromise",
                bypass_trust_recheck=True,
            )

        restored = await sensors_repo.list({"sensor_id": "sen-s2-rb", "tenant_id": "t-rb2"}, limit=1)
        assert restored[0]["status"] == "quarantined"
        assert restored[0]["is_active"] is False
        assert restored[0]["revoked_at"] is None
        assert restored[0]["revocation_reason"] is None

        audits = await audit_logs_repo.list({"tenant_id": "t-rb2"}, limit=50)
        assert any(
            a.get("action") == "CONTAINMENT_REVOKE_ROLLED_BACK" and a.get("status") == "COMPENSATED"
            for a in audits
        )
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_strict_status_parsing_for_sdn_and_firewall(monkeypatch):
    """
    Verify 'false' / ambiguous / malformed JSON / 500 responses never get coerced into
    truthy True enforcement confirmation via Python bool('false').
    """
    monkeypatch.setenv("QUARANTINE_MODE", "active")
    monkeypatch.setenv("QUARANTINE_API_URL", "https://sdn.internal/api")
    monkeypatch.setenv("QUARANTINE_API_KEY", "prod-token")
    monkeypatch.setenv("FIREWALL_ADAPTER_TYPE", "generic_rest")

    sdn_responses = iter(
        [
            httpx.Response(200, json={"isolated": "false"}),
            httpx.Response(200, json={"isolated": "maybe"}),
            httpx.Response(200, json={"isolated": 123}),
            httpx.Response(200, text="<html>502 Bad Gateway</html>"),
            httpx.Response(500, json={"error": "upstream down"}),
            httpx.Response(200, json={"isolated": "true"}),
        ]
    )
    q_svc = QuarantineService()
    await q_svc.client.aclose()
    q_svc.client = httpx.AsyncClient(transport=httpx.MockTransport(lambda _req: next(sdn_responses)))

    assert await q_svc.is_device_quarantined("10.0.0.5", "aa:bb") is False
    assert await q_svc.is_device_quarantined("10.0.0.5", "aa:bb") is None
    assert await q_svc.is_device_quarantined("10.0.0.5", "aa:bb") is None
    assert await q_svc.is_device_quarantined("10.0.0.5", "aa:bb") is None
    assert await q_svc.is_device_quarantined("10.0.0.5", "aa:bb") is None
    assert await q_svc.is_device_quarantined("10.0.0.5", "aa:bb") is True
    await q_svc.close()

    fw_responses = iter(
        [
            httpx.Response(200, json={"blocked": "false"}),
            httpx.Response(200, json={"blocked": "invalid"}),
            httpx.Response(200, text="not-json"),
            httpx.Response(500, json={"error": "fail"}),
            httpx.Response(200, json={"blocked_ips": ["10.0.0.5"]}),
        ]
    )
    fw = GenericRESTFirewallAdapter()
    await fw.client.aclose()
    fw.client = httpx.AsyncClient(transport=httpx.MockTransport(lambda _req: next(fw_responses)))

    assert await fw.is_ip_blocked("10.0.0.5") is False
    assert await fw.is_ip_blocked("10.0.0.5") is None
    assert await fw.is_ip_blocked("10.0.0.5") is None
    assert await fw.is_ip_blocked("10.0.0.5") is None
    assert await fw.is_ip_blocked("10.0.0.5") is True
    await fw.close()


@pytest.mark.asyncio
async def test_stage6_production_refuses_noop_and_reports_degraded_health(monkeypatch):
    """Verify ENVIRONMENT=production rejects NoOp/placeholder defaults and degrades health status."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("FIREWALL_ADAPTER_TYPE", "noop")
    monkeypatch.setenv("QUARANTINE_MODE", "noop")
    monkeypatch.delenv("NETRIQ_ALLOW_NOOP_IN_PROD", raising=False)

    cfg = validate_production_enforcement_config()
    assert cfg["valid"] is False
    assert any("FIREWALL_ADAPTER_TYPE" in item for item in cfg["issues"])
    assert any("QUARANTINE_MODE" in item for item in cfg["issues"])

    worker = ARCOutboxWorker(worker_id="prod-guard-worker")
    with pytest.raises(RuntimeError, match="Refusing to start ARCOutboxWorker"):
        worker.start()

    from backend.api.health import health_check
    health = await health_check()
    assert health["status"] == "degraded"
    assert health["components"]["outbox_worker"] == "degraded (noop_blocked_in_production)"

    # Explicit valid production endpoints and keys satisfy the guard
    monkeypatch.setenv("FIREWALL_ADAPTER_TYPE", "generic_rest")
    monkeypatch.setenv("FIREWALL_API_URL", "https://fw.corp.internal/api/v1")
    monkeypatch.setenv("FIREWALL_API_KEY", "prod-fw-secret-token")
    monkeypatch.setenv("QUARANTINE_MODE", "active")
    monkeypatch.setenv("QUARANTINE_API_URL", "https://sdn.corp.internal/api/isolate")
    monkeypatch.setenv("QUARANTINE_API_KEY", "prod-sdn-secret-token")

    valid_cfg = validate_production_enforcement_config()
    assert valid_cfg["valid"] is True
    assert valid_cfg["issues"] == []


@pytest.mark.asyncio
async def test_stage6_production_noop_override_reports_simulated_degraded_health(monkeypatch):
    """Even with NETRIQ_ALLOW_NOOP_IN_PROD=true, /api/v1/health must flag simulated production mode as degraded."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("NETRIQ_ALLOW_NOOP_IN_PROD", "true")
    monkeypatch.setenv("FIREWALL_ADAPTER_TYPE", "noop")
    monkeypatch.setenv("QUARANTINE_MODE", "noop")

    cfg = validate_production_enforcement_config()
    assert cfg["valid"] is True
    assert cfg["simulated"] is True

    from backend.api.health import health_check
    health = await health_check()
    assert health["status"] == "degraded"
    assert health["components"]["outbox_worker"].startswith("simulated")
    assert health["components"]["enforcement_mode"] == "noop/noop (simulated_in_production)"


def test_stage6_standalone_worker_loads_firewall_and_quarantine_from_dotenv_in_clean_env(tmp_path: Path):
    """
    Launches the standalone worker path in a clean subprocess with NO pre-set FIREWALL_*/QUARANTINE_*
    env vars, supplying config solely via backend/.env loaded after module import.
    Verifies both validation and GenericRESTFirewallAdapter / QuarantineService use backend/.env values.
    """
    repo_root = Path(__file__).resolve().parents[2]
    work_dir = tmp_path / "standalone_env"
    backend_env_dir = work_dir / "backend"
    backend_env_dir.mkdir(parents=True)
    db_file = work_dir / "standalone.db"
    (backend_env_dir / ".env").write_text(
        "\n".join(
            [
                "ENVIRONMENT=production",
                f"DATABASE_URL=sqlite+aiosqlite:///{db_file.as_posix()}",
                "FIREWALL_ADAPTER_TYPE=generic_rest",
                "FIREWALL_API_URL=https://fw.envfile.internal/api/v1",
                "FIREWALL_API_KEY=envfile-fw-secret",
                "QUARANTINE_MODE=active",
                "QUARANTINE_API_URL=https://sdn.envfile.internal/api/isolate",
                "QUARANTINE_API_KEY=envfile-sdn-secret",
                "ARC_OUTBOX_POLL_INTERVAL_SEC=0.05",
            ]
        ),
        encoding="utf-8",
    )

    repo_backend_env = str((repo_root / "backend" / ".env").resolve())
    script = (
        "import asyncio, json, os\n"
        "import dotenv\n"
        "_orig_load_dotenv = dotenv.load_dotenv\n"
        f"_skip_env = {repo_backend_env!r}\n"
        "def _isolated_load_dotenv(dotenv_path=None, *args, **kwargs):\n"
        "    if dotenv_path is not None and os.path.abspath(str(dotenv_path)) == _skip_env:\n"
        "        return False\n"
        "    return _orig_load_dotenv(dotenv_path, *args, **kwargs)\n"
        "dotenv.load_dotenv = _isolated_load_dotenv\n"
        "import backend.self_defense.outbox_worker as ow\n"
        "from backend.config import database as cfg_db\n"
        "cfg_db._ENV_FILES = ()\n"
        "cfg_db.get_database_settings.cache_clear()\n"
        "async def quick_stop(self):\n"
        "    await asyncio.sleep(0.05)\n"
        "    return True\n"
        "asyncio.Event.wait = quick_stop\n"
        "captured = {}\n"
        "orig_start = ow.ARCOutboxWorker.start\n"
        "def spy_start(self, response_engine=None):\n"
        "    eng = response_engine or self._get_engine()\n"
        "    captured['fw_type'] = type(eng.firewall).__name__\n"
        "    captured['fw_url'] = eng.firewall.base_url\n"
        "    captured['fw_auth'] = eng.firewall.headers.get('Authorization')\n"
        "    captured['qs_url'] = eng.quarantine.base_url\n"
        "    captured['qs_auth'] = eng.quarantine.headers.get('Authorization')\n"
        "    captured['valid'] = ow.validate_production_enforcement_config()['valid']\n"
        "    return orig_start(self, response_engine=response_engine)\n"
        "ow.ARCOutboxWorker.start = spy_start\n"
        "asyncio.run(ow._run_standalone())\n"
        "print(json.dumps(captured))\n"
    )

    clean_env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("FIREWALL_", "QUARANTINE_", "DATABASE_", "ARC_", "NETRIQ_"))
        and k != "ENVIRONMENT"
    }
    clean_env["PYTHONPATH"] = str(repo_root)

    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(work_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["valid"] is True
    assert payload["fw_type"] == "GenericRESTFirewallAdapter"
    assert payload["fw_url"] == "https://fw.envfile.internal/api/v1"
    assert payload["fw_auth"] == "Bearer envfile-fw-secret"
    assert payload["qs_url"] == "https://sdn.envfile.internal/api/isolate"
    assert payload["qs_auth"] == "Bearer envfile-sdn-secret"


@pytest.mark.asyncio
async def test_stage6_rollback_failure_records_compensation_failed_instead_of_compensated(tmp_path: Path, monkeypatch):
    """
    If DB rollback fails or updates zero rows, ARC must NEVER write COMPENSATED;
    it must audit COMPENSATION_FAILED for both Stage 1 and Stage 2.
    """
    db_file = tmp_path / "stage6_comp_failed.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.delenv("ARC_REQUIRE_OUTBOX", raising=False)

    now = time.time()
    await sensors_repo.create(
        {
            "id": "sen-cf-1",
            "sensor_id": "sen-cf-1",
            "tenant_id": "t-cf1",
            "name": "comp-fail-1",
            "status": "active",
            "is_active": True,
            "created_at": now,
            "updated_at": now,
        }
    )
    await sensors_repo.create(
        {
            "id": "sen-cf-2",
            "sensor_id": "sen-cf-2",
            "tenant_id": "t-cf2",
            "name": "comp-fail-2",
            "status": "active",
            "is_active": True,
            "created_at": now,
            "updated_at": now,
        }
    )

    from backend.database.collections import SensorsRepository
    from backend.database.postgres.repositories import PostgresOutboxRepository

    arc = AutonomousResponseController()
    try:
        # Stage 2 baseline succeeds before injecting enqueue & rollback failure
        await arc.containment_manager.quarantine_sensor(
            sensor_id="sen-cf-2",
            tenant_id="t-cf2",
            trust_score=0.20,
            trigger_reason="Stage 1 baseline",
        )

        async def _fail_enqueue(*args, **kwargs):
            raise RuntimeError("Injected outbox enqueue outage")

        orig_update_fields = SensorsRepository.update_sensor_fields

        async def _fail_rollback_only(self, sensor_id, updates, tenant_id=None):
            is_s1_rollback = updates.get("status") == "active" and updates.get("is_active") is True
            is_s2_rollback = (
                updates.get("status") == "quarantined"
                and "revoked_at" in updates
                and updates.get("revoked_at") is None
            )
            if is_s1_rollback or is_s2_rollback:
                return False  # Simulate sensor not found / rollback failure only on compensation
            return await orig_update_fields(self, sensor_id, updates, tenant_id=tenant_id)

        monkeypatch.setattr(PostgresOutboxRepository, "enqueue", _fail_enqueue)
        monkeypatch.setattr(SensorsRepository, "update_sensor_fields", _fail_rollback_only)

        # Stage 1 rollback returns False -> COMPENSATION_FAILED, zero COMPENSATED records
        with pytest.raises(ContainmentStorageError, match="COMPENSATION_FAILED"):
            await arc.containment_manager.quarantine_sensor(
                sensor_id="sen-cf-1",
                tenant_id="t-cf1",
                trust_score=0.15,
                trigger_reason="Stage 1 failure",
            )
        s1_audits = await audit_logs_repo.list({"tenant_id": "t-cf1"}, limit=50)
        assert not any(a.get("status") == "COMPENSATED" for a in s1_audits)
        assert any(
            a.get("action") == "CONTAINMENT_QUARANTINE_ROLLBACK_FAILED" and a.get("status") == "COMPENSATION_FAILED"
            for a in s1_audits
        )

        # Stage 2 rollback returns False -> COMPENSATION_FAILED, zero COMPENSATED records
        with pytest.raises(ContainmentStorageError, match="COMPENSATION_FAILED"):
            await arc.containment_manager.confirm_and_escalate_revocation(
                sensor_id="sen-cf-2",
                tenant_id="t-cf2",
                confirmation_reason="Stage 2 failure",
                bypass_trust_recheck=True,
            )
        s2_audits = await audit_logs_repo.list({"tenant_id": "t-cf2"}, limit=50)
        assert not any(a.get("status") == "COMPENSATED" for a in s2_audits)
        assert any(
            a.get("action") == "CONTAINMENT_REVOKE_ROLLBACK_FAILED" and a.get("status") == "COMPENSATION_FAILED"
            for a in s2_audits
        )
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_worker_rejects_unknown_event_types_and_false_adapter_results(tmp_path: Path):
    """
    Worker must fail closed (raise and never record responses.success=True) on:
    1. Unknown / unsupported outbox event types
    2. Firewall adapter returning False
    3. Quarantine service returning False
    """
    db_file = tmp_path / "stage6_exec_strict.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    class _FalseFirewall:
        async def block_ip(self, ip_address: str, reason: str, idempotency_key=None) -> bool:
            return False

        async def is_ip_blocked(self, ip_address: str):
            return False

        async def close(self):
            return None

    class _FalseQuarantine:
        async def quarantine_device(self, ip_address: str, mac_address: str, reason: str, idempotency_key=None) -> bool:
            return False

        async def is_device_quarantined(self, ip_address: str, mac_address=None):
            return False

        async def close(self):
            return None

    engine = ResponseEngine()
    engine.firewall = _FalseFirewall()
    engine.quarantine = _FalseQuarantine()

    pg_outbox = outbox_repo._active_pg_delegate()
    worker = ARCOutboxWorker(worker_id="strict-exec-worker", poll_interval_seconds=0.1)
    worker._response_engine = engine

    try:
        oid_unknown = await pg_outbox.enqueue(
            tenant_id="t-strict",
            aggregate_type="custom",
            aggregate_id="agg-1",
            event_type="UNSUPPORTED_EVENT",
            payload={"info": "bad"},
            idempotency_key="strict:unknown:1",
        )
        oid_fw = await pg_outbox.enqueue(
            tenant_id="t-strict",
            aggregate_type="firewall",
            aggregate_id="10.1.2.3",
            event_type="BLOCK_IP",
            payload={"target_ip": "10.1.2.3", "reason": "Firewall returns False"},
            idempotency_key="strict:fw:1",
        )
        oid_sdn = await pg_outbox.enqueue(
            tenant_id="t-strict",
            aggregate_type="sdn",
            aggregate_id="aa:bb:cc:dd:ee:ff",
            event_type="QUARANTINE_DEVICE",
            payload={"target_ip": "10.1.2.4", "target_mac": "aa:bb:cc:dd:ee:ff", "reason": "SDN returns False"},
            idempotency_key="strict:sdn:1",
        )

        res = await worker.run_once()
        assert set(res["failed"]) == {oid_unknown, oid_fw, oid_sdn}
        assert res["dispatched"] == []

        responses = await responses_repo.list({"tenant_id": "t-strict"}, limit=20)
        assert responses == []
    finally:
        await engine.close()
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_compensation_audit_failure_raises_and_writes_durable_fallback(tmp_path: Path, monkeypatch):
    """
    If DB rollback succeeds (or fails) AND writing the sealed compensation audit fails,
    ARC must NOT silently swallow the failure: it must write a durable local fallback
    record with COMPENSATION_AUDIT_FAILED and propagate ContainmentAuditError.
    """
    db_file = tmp_path / "stage6_comp_audit_fail.db"
    fallback_file = tmp_path / "comp_fallback.jsonl"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ARC_COMPENSATION_FALLBACK_LOG", str(fallback_file))
    monkeypatch.delenv("ARC_REQUIRE_OUTBOX", raising=False)

    now = time.time()
    await sensors_repo.create(
        {
            "id": "sen-caf-1",
            "sensor_id": "sen-caf-1",
            "tenant_id": "t-caf",
            "name": "comp-audit-fail",
            "status": "active",
            "is_active": True,
            "created_at": now,
            "updated_at": now,
        }
    )

    from backend.database.postgres.repositories import PostgresOutboxRepository

    async def _fail_enqueue(*args, **kwargs):
        raise RuntimeError("Outbox unreachable")

    arc = AutonomousResponseController()
    orig_append = arc.containment_manager._audit.append_entry

    async def _fail_comp_audit(*args, **kwargs):
        if kwargs.get("status") in ("COMPENSATED", "COMPENSATION_FAILED"):
            raise RuntimeError("Sealed audit ledger write outage")
        return await orig_append(*args, **kwargs)

    monkeypatch.setattr(PostgresOutboxRepository, "enqueue", _fail_enqueue)
    monkeypatch.setattr(arc.containment_manager._audit, "append_entry", _fail_comp_audit)

    try:
        with pytest.raises(ContainmentAuditError, match="COMPENSATION_AUDIT_FAILED"):
            await arc.containment_manager.quarantine_sensor(
                sensor_id="sen-caf-1",
                tenant_id="t-caf",
                trust_score=0.15,
                trigger_reason="Trigger outbox + audit outage",
            )

        # Sensor DB rollback still completed accurately
        restored = await sensors_repo.list({"sensor_id": "sen-caf-1", "tenant_id": "t-caf"}, limit=1)
        assert restored[0]["status"] == "active"
        assert restored[0]["is_active"] is True

        # Durable local fallback recorded COMPENSATION_AUDIT_FAILED
        assert fallback_file.exists()
        entries = [json.loads(line) for line in fallback_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(entries) == 1
        assert entries[0]["condition"] == "COMPENSATION_AUDIT_FAILED"
        assert entries[0]["action"] == "CONTAINMENT_QUARANTINE_ROLLED_BACK"
        assert entries[0]["status"] == "COMPENSATED"
        assert entries[0]["sensor_id"] == "sen-caf-1"
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_stage6_health_degrades_when_outbox_consumer_stopped_or_external_stalled(tmp_path: Path, monkeypatch):
    """
    When PostgreSQL is active:
    - Embedded worker stopped -> overall status='degraded', outbox_worker='stopped (consumer_unavailable)'.
    - External worker mode with no lag -> outbox_worker='external (active)', overall status='healthy'.
    - External worker mode with stale pending backlog -> overall status='degraded'.
    """
    db_file = tmp_path / "stage6_consumer_health.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.delenv("ARC_OUTBOX_EXTERNAL_WORKER", raising=False)

    from backend.ai.model_manager import ModelManager
    from backend.api.health import health_check

    mm = ModelManager()
    orig_models = dict(mm._models)
    mm._models["dummy"] = object()

    try:
        # 1. Embedded worker stopped while PG active -> degraded
        h_stopped = await health_check()
        assert h_stopped["status"] == "degraded"
        assert h_stopped["components"]["outbox_worker"] == "stopped (consumer_unavailable)"

        # 2. External standalone worker designated with clean queue -> healthy
        monkeypatch.setenv("ARC_OUTBOX_EXTERNAL_WORKER", "true")
        h_ext_ok = await health_check()
        assert h_ext_ok["status"] == "healthy"
        assert h_ext_ok["components"]["outbox_worker"] == "external (active)"

        # 3. External standalone worker with stale unclaimed outbox item -> degraded
        monkeypatch.setenv("ARC_OUTBOX_STALE_LAG_SEC", "1.0")
        oid = await outbox_repo._active_pg_delegate().enqueue(
            tenant_id="t-lag",
            aggregate_type="firewall",
            aggregate_id="192.0.2.5",
            event_type="BLOCK_IP",
            payload={"target_ip": "192.0.2.5"},
            idempotency_key="lag:1",
        )
        async with PostgresManager.session() as sess:
            row = await sess.get(OutboxEventModel, oid)
            row.created_at = time.time() - 30.0
            await sess.commit()

        h_ext_lag = await health_check()
        assert h_ext_lag["status"] == "degraded"
        assert h_ext_lag["components"]["outbox_worker"] == "degraded (external_worker_unavailable)"
    finally:
        mm._models = orig_models
        await PostgresManager.close()


def test_stage6_noop_override_still_validates_active_adapters_and_https(monkeypatch):
    """
    NETRIQ_ALLOW_NOOP_IN_PROD=true must NOT waive validation for any adapter set to an
    active mode (generic_rest/active), including non-HTTPS URLs and placeholder credentials.
    """
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("NETRIQ_ALLOW_NOOP_IN_PROD", "true")

    # Firewall configured as active generic_rest with placeholder key despite NoOp override -> INVALID
    monkeypatch.setenv("FIREWALL_ADAPTER_TYPE", "generic_rest")
    monkeypatch.setenv("FIREWALL_API_URL", "https://fw.corp.internal/api/v1")
    monkeypatch.setenv("FIREWALL_API_KEY", "secret_key")
    monkeypatch.setenv("QUARANTINE_MODE", "noop")
    monkeypatch.delenv("NETRIQ_ALLOW_HTTP_ENFORCEMENT_IN_PROD", raising=False)

    cfg_bad_key = validate_production_enforcement_config()
    assert cfg_bad_key["valid"] is False
    assert any("FIREWALL_API_KEY" in issue for issue in cfg_bad_key["issues"])

    # Active adapter with plaintext http:// URL in production -> INVALID unless approved
    monkeypatch.setenv("FIREWALL_API_KEY", "real-prod-key")
    monkeypatch.setenv("FIREWALL_API_URL", "http://fw.corp.internal/api/v1")
    cfg_http = validate_production_enforcement_config()
    assert cfg_http["valid"] is False
    assert any("https://" in issue for issue in cfg_http["issues"])

    # Explicit HTTP exception approves HTTP for active firewall while Quarantine stays intentionally noop
    monkeypatch.setenv("NETRIQ_ALLOW_HTTP_ENFORCEMENT_IN_PROD", "true")
    cfg_http_ok = validate_production_enforcement_config()
    assert cfg_http_ok["valid"] is True
    assert cfg_http_ok["simulated"] is True
