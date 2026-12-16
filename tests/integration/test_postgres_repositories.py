"""
tests/integration/test_postgres_repositories.py

Stage 2 integration verification:
Validates that NetrIQ's operational repositories, PipelineIntegrityGuard,
CryptographicallySealedAuditLedger, DeviceBehaviorRepository, and ARC
(containment + outbox + recovery) execute end-to-end against SQLAlchemy async
PostgreSQL repositories (exercised via SQLite aiosqlite in offline CI).
"""

import asyncio
import hashlib
import json
import time
from pathlib import Path

import pytest
import pytest_asyncio

from backend.database.collections import (
    audit_logs_repo,
    incidents_repo,
    organizations_repo,
    outbox_repo,
    pipeline_sequences_repo,
    sensors_repo,
    users_repo,
)
from backend.database.device_behavior_repo import device_behaviors_repo
from backend.database.exceptions import DocumentNotFoundError
from backend.database.postgres.connection import PostgresManager
from backend.self_defense.audit_ledger import (
    CryptographicallySealedAuditLedger,
    ExternalAnchorStore,
)
from backend.self_defense.pipeline_guard import (
    PipelineIntegrityGuard,
    ReplaySequenceError,
)
from backend.self_defense.response_controller import AutonomousResponseController
from backend.self_defense.schemas import ContainmentStatus, RecoveryRequest
from backend.self_defense.sensor_trust import SensorTrustEngine
from backend.self_defense.watchdog import MemoryAlertSink


@pytest_asyncio.fixture
async def pg_test_db(tmp_path: Path):
    db_file = tmp_path / "netriq_stage2_repos.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    yield tmp_path
    await PostgresManager.close()


@pytest.mark.asyncio
async def test_operational_repos_crud_and_tenant_isolation(pg_test_db: Path):
    await organizations_repo.create({
        "tenant_id": "tenant-a",
        "name": "Alpha Org",
        "slug": "alpha-org",
        "admin_email": "admin@alpha.local",
        "internal_subnets": ["10.1.0.0/16"],
    })
    await organizations_repo.increment_sensor_count("tenant-a", delta=2)
    orgs = await organizations_repo.list(filter_query={"tenant_id": "tenant-a"}, limit=1)
    assert len(orgs) == 1
    assert orgs[0]["sensor_count"] == 2

    uid = await users_repo.create({
        "tenant_id": "tenant-a",
        "username": "alice",
        "email": "alice@alpha.local",
        "role": "analyst",
    })
    user = await users_repo.get_by_tenant("tenant-a", uid)
    assert user["username"] == "alice"
    with pytest.raises(DocumentNotFoundError):
        await users_repo.get_by_tenant("tenant-b", uid)

    await sensors_repo.create({
        "sensor_id": "sen-pg-01",
        "tenant_id": "tenant-a",
        "name": "SQL Sensor",
        "api_key_hash": "hash123",
    })
    sensor = await sensors_repo.get_by_sensor_id("sen-pg-01", tenant_id="tenant-a")
    assert sensor is not None
    assert sensor["api_key_hash"] == "hash123"

    inc_id = await incidents_repo.create({
        "tenant_id": "tenant-a",
        "title": "Port Scan Detected",
        "status": "new",
        "severity": "HIGH",
        "src_ip": "10.1.2.3",
        "affected_assets": ["10.1.2.3"],
    })
    await incidents_repo.add_note_with_audit(
        inc_id,
        updated_at=time.time(),
        content="Confirmed scan",
        note_entry={"author": "alice", "content": "Confirmed scan"},
        audit_entry={"action": "NOTE_ADDED", "user": "alice"},
    )
    inc = await incidents_repo.get(inc_id)
    assert inc["notes"] == "Confirmed scan"
    assert len(inc["investigation_notes"]) == 1
    assert len(inc["audit_history"]) == 1

    await device_behaviors_repo.upsert_device("aa:bb:cc:dd:ee:01", {"current_ip": "10.1.2.3"})
    await device_behaviors_repo.add_allowed_destination("aa:bb:cc:dd:ee:01", "8.8.8.8")
    beh = await device_behaviors_repo.get_by_mac("aa:bb:cc:dd:ee:01")
    assert beh is not None
    assert "8.8.8.8" in beh["network_policy"]["allowed_destinations"]


@pytest.mark.asyncio
async def test_pipeline_guard_atomic_cas_against_postgres(pg_test_db: Path):
    pig = PipelineIntegrityGuard(
        master_secret="pg_test_master_secret_2026",
        sequences_repo=pipeline_sequences_repo,
        strict_mode=True,
    )
    body = json.dumps([{"src_ip": "10.0.0.5"}]).encode("utf-8")
    ts1 = str(time.time())
    sig1 = pig.sign_payload(body, sequence=1, timestamp_str=ts1, tenant_id="tenant-a", sensor_id="sen-cas-01")
    verdict1 = await pig.verify_request(
        raw_body=body,
        headers={"X-Sensor-Signature": sig1, "X-Sensor-Sequence": "1", "X-Sensor-Timestamp": ts1},
        authenticated_sensor_id="sen-cas-01",
        authenticated_tenant_id="tenant-a",
    )
    assert verdict1.is_valid is True

    with pytest.raises(ReplaySequenceError):
        await pig.verify_request(
            raw_body=body,
            headers={"X-Sensor-Signature": sig1, "X-Sensor-Sequence": "1", "X-Sensor-Timestamp": ts1},
            authenticated_sensor_id="sen-cas-01",
            authenticated_tenant_id="tenant-a",
        )


@pytest.mark.asyncio
async def test_audit_ledger_and_arc_outbox_with_postgres(pg_test_db: Path):
    anchor_store = ExternalAnchorStore(pg_test_db / "pg_anchors.jsonl")
    ledger = CryptographicallySealedAuditLedger(
        repository=audit_logs_repo,
        anchor_store=anchor_store,
        signing_key="pg_audit_signing_key_2026",
        anchor_frequency=2,
    )
    ste = SensorTrustEngine(sensors_repository=sensors_repo, audit_ledger_instance=ledger)
    sink = MemoryAlertSink()
    arc = AutonomousResponseController(
        audit_ledger_instance=ledger,
        alert_sinks=[sink],
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
    )

    old_hash = hashlib.sha256(b"old_key").hexdigest()
    await sensors_repo.create({
        "sensor_id": "sen-arc-01",
        "tenant_id": "tenant-arc",
        "name": "ARC Sensor",
        "status": "active",
        "is_active": True,
        "api_key_hash": old_hash,
    })

    rec = await arc.handle_trust_collapse(
        "sen-arc-01",
        "tenant-arc",
        0.35,
        reason="PG trust collapse test",
        observation_period_seconds=0.05,
    )
    assert rec.status == ContainmentStatus.QUARANTINED
    await asyncio.sleep(0.15)
    rec_after = await arc.containment_manager.get_containment_record("sen-arc-01", "tenant-arc")
    assert rec_after.status == ContainmentStatus.REVOKED

    # Outbox should capture both Stage 1 & Stage 2 ARC events
    pending_outbox = await outbox_repo.list_by_tenant("tenant-arc", limit=10)
    event_types = {row["event_type"] for row in pending_outbox}
    assert "STAGE_1_QUARANTINE" in event_types
    assert "STAGE_2_REVOKE" in event_types

    # Sealed audit chain verifies cleanly from PostgreSQL
    verification = await ledger.verify_integrity()
    assert verification.is_valid is True
    assert verification.total_records >= 2

    # Authorized recovery rotates credentials and clears containment
    new_hash = hashlib.sha256(b"new_key").hexdigest()
    res = await arc.authorize_sensor_recovery(
        RecoveryRequest(
            sensor_id="sen-arc-01",
            tenant_id="tenant-arc",
            requester_id="admin-1",
            approver_id="admin-2",
            new_api_key_hash=new_hash,
            validation_notes="Re-imaged",
        )
    )
    assert res.success is True
    sensor_after = await sensors_repo.get_by_sensor_id("sen-arc-01", "tenant-arc")
    assert sensor_after["status"] == "active"
    assert sensor_after["api_key_hash"] == new_hash
