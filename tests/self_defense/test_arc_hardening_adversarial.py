"""
tests/self_defense/test_arc_hardening_adversarial.py

Adversarial test suite verifying the 6 production ARC hardening requirements:
1. Delayed Stage 2: Stage 1 quarantines only; Stage 2 executes after configurable
   observation period + fresh trust evaluation; concurrent trigger deduplication;
   recovered sensors cancel/invalidate stale Stage 2 confirmations.
2. Fail-closed containment lookup: DB errors raise ContainmentStorageError and return HTTP 503.
3. Stage 2 persistence check: unmatched/unmodified DB updates raise ContainmentStorageError
   without auditing or mutating in-memory containment state.
4. Tenant-scoped WebSocket eviction: identical sensor IDs across two tenants isolate eviction.
5. Safe Mode audit: tampering activation keeps Safe Mode & block suspension active if audit fails;
   recovery NEVER deactivates Safe Mode or resumes blocks before audit succeeds.
6. Sensor authentication binding: lookup binds (tenant_id, sensor_id) across colliding IDs,
   preserving 503 on outage and 403 on cross-tenant mismatch.
"""

import asyncio
import hashlib
import inspect
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from backend.auth.jwt_handler import create_access_token
from backend.auth.roles import Role
from backend.database.collections import sensors_repo
from backend.database.database import DatabaseManager
from backend.database.in_memory_db import InMemoryDatabase
from backend.database.postgres.connection import PostgresManager
from backend.main import app
from backend.self_defense.audit_ledger import (
    AuditStorageError,
    CryptographicallySealedAuditLedger,
    ExternalAnchorStore,
)
from backend.self_defense.containment import (
    ContainmentAuditError,
    ContainmentStorageError,
    SensorContainmentManager,
)
from backend.self_defense.intelligence_guard import (
    IntelligenceIntegrityVerdict,
    intelligence_guard,
)
from backend.self_defense.recovery import RecoveryError
from backend.self_defense.response_controller import AutonomousResponseController
from backend.self_defense.schemas import ContainmentStage, ContainmentStatus, RecoveryRequest
from backend.self_defense.sensor_trust import SensorTrustEngine
from backend.websocket.events import Event, EventType
from backend.websocket.manager import manager as ws_manager


@pytest_asyncio.fixture
async def clean_arc_env(tmp_path):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    ledger = CryptographicallySealedAuditLedger(
        anchor_store=ExternalAnchorStore(tmp_path / "arc_adv_anchors.jsonl"),
        signing_key="test-arc-adversarial-signing-key-32b!",
    )
    ste = SensorTrustEngine(sensors_repository=sensors_repo, audit_ledger_instance=ledger)
    arc = AutonomousResponseController(
        audit_ledger_instance=ledger,
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
    )
    try:
        yield arc, ste, ledger
    finally:
        arc.reset_for_test()
        ws_manager.scoped_connections.clear()
        ws_manager.active_connections.clear()
        ws_manager.user_tenants.clear()
        for rset in ws_manager.scoped_role_registry.values():
            rset.clear()
        for rset in ws_manager.role_registry.values():
            rset.clear()


@pytest.mark.asyncio
async def test_delayed_stage2_observation_and_fresh_trust_reevaluation(clean_arc_env, monkeypatch):
    """
    1. Stage 1 quarantines ONLY; no confirm_revocation immediate bypass parameter exists.
    2. After ARC_STAGE2_OBSERVATION_SECONDS + fresh DB trust re-evaluation:
       - Sensor whose persisted trust recovers (>= 0.50) remains QUARANTINED (no revocation).
       - Sensor whose trust remains collapsed (< 0.50) escalates cleanly to REVOKED.
    """
    arc, ste, _ledger = clean_arc_env

    sig = inspect.signature(SensorContainmentManager.execute_staged_containment)
    assert "confirm_revocation" not in sig.parameters

    monkeypatch.setenv("ARC_STAGE2_OBSERVATION_SECONDS", "0.08")

    # Sensor A: will recover trust during observation window
    await sensors_repo.create({
        "sensor_id": "sen-delay-recover",
        "tenant_id": "t-delay",
        "status": "active",
        "is_active": True,
    })
    # Sensor B: trust stays collapsed in persisted DB
    await sensors_repo.create({
        "sensor_id": "sen-delay-persist",
        "tenant_id": "t-delay",
        "status": "active",
        "is_active": True,
    })
    for _ in range(11):
        await ste.record_invalid_report("sen-delay-recover", "t-delay", "transient fault")
        await ste.record_invalid_report("sen-delay-persist", "t-delay", "persistent compromise")

    rec_a = await arc.handle_trust_collapse("sen-delay-recover", "t-delay", 0.30, reason="Transient jitter")
    rec_b = await arc.handle_trust_collapse("sen-delay-persist", "t-delay", 0.30, reason="Persistent abuse")

    # Immediately after trigger: BOTH must be Stage 1 QUARANTINED ONLY (never REVOKED)
    assert rec_a.status == ContainmentStatus.QUARANTINED
    assert rec_a.stage == ContainmentStage.STAGE_1_QUARANTINE
    assert rec_a.revoked_at is None
    assert rec_b.status == ContainmentStatus.QUARANTINED
    assert rec_b.stage == ContainmentStage.STAGE_1_QUARANTINE
    assert rec_b.revoked_at is None

    # Simulate persisted trust recovery from another worker during observation window (bypassing local cache)
    ste._trust_cache.pop(("t-delay", "sen-delay-recover"), None)
    docs_a = await sensors_repo.list({"sensor_id": "sen-delay-recover", "tenant_id": "t-delay"}, limit=1)
    ver_a = int((docs_a[0].get("trust_state") or {}).get("state_version", 0))
    await sensors_repo.collection.update_one(
        {"sensor_id": "sen-delay-recover", "tenant_id": "t-delay"},
        {
            "$set": {
                "trust_score": 0.90,
                "trust_state": {
                    "sensor_id": "sen-delay-recover",
                    "tenant_id": "t-delay",
                    "trust_score": 0.90,
                    "trust_tier": "trusted",
                    "observation_count": 15,
                    "state_version": ver_a + 1,
                },
            }
        },
    )

    # Wait past observation window
    await asyncio.sleep(0.18)

    db_a = (await sensors_repo.list({"sensor_id": "sen-delay-recover", "tenant_id": "t-delay"}, limit=1))[0]
    db_b = (await sensors_repo.list({"sensor_id": "sen-delay-persist", "tenant_id": "t-delay"}, limit=1))[0]
    assert db_a["status"] == "quarantined"
    assert db_b["status"] == "revoked"
    assert db_b["is_active"] is False


@pytest.mark.asyncio
async def test_concurrent_trust_collapse_and_stale_recovery_cancellation(clean_arc_env):
    """
    1. Concurrent handle_trust_collapse calls deduplicate Stage 1 and Stage 2 scheduling.
    2. Authorized two-man recovery during observation cancels pending Stage 2 and
       prevents any stale timer from revoking the recovered sensor.
    3. Recovery rejects self-approval and empty approvers.
    """
    arc, _ste, _ledger = clean_arc_env
    await sensors_repo.create({
        "sensor_id": "sen-race-01",
        "tenant_id": "t-race",
        "status": "active",
        "is_active": True,
        "api_key_hash": "old_hash_race",
    })

    # Concurrent collapses
    results = await asyncio.gather(*[
        arc.handle_trust_collapse(
            "sen-race-01",
            "t-race",
            0.25,
            reason="Concurrent storm",
            observation_period_seconds=0.10,
        )
        for _ in range(5)
    ])
    assert all(r.status == ContainmentStatus.QUARANTINED for r in results)
    assert len({r.record_id for r in results}) == 1
    assert len(arc.containment_manager._pending_stage2_tasks) == 1

    # Self-approval rejected before recovery
    with pytest.raises(RecoveryError) as self_err:
        await arc.authorize_sensor_recovery(
            RecoveryRequest(
                sensor_id="sen-race-01",
                tenant_id="t-race",
                requester_id="admin-1",
                approver_id="admin-1",
                new_api_key_hash=hashlib.sha256(b"rotated_race_key").hexdigest(),
            )
        )
    assert self_err.value.status_code == 403

    # Distinct two-man recovery succeeds while observation timer is still pending
    rec_res = await arc.authorize_sensor_recovery(
        RecoveryRequest(
            sensor_id="sen-race-01",
            tenant_id="t-race",
            requester_id="analyst-1",
            approver_id="admin-2",
            new_api_key_hash=hashlib.sha256(b"rotated_race_key").hexdigest(),
            validation_notes="Re-imaged cleanly",
        )
    )
    assert rec_res.success is True
    assert ("t-race", "sen-race-01") not in arc.containment_manager._pending_stage2_tasks

    # Wait beyond original 0.10s observation period -> recovered sensor MUST remain active
    await asyncio.sleep(0.18)
    sensor_doc = (await sensors_repo.list({"sensor_id": "sen-race-01", "tenant_id": "t-race"}, limit=1))[0]
    assert sensor_doc["status"] == "active"
    assert sensor_doc["is_active"] is True


@pytest.mark.asyncio
async def test_containment_lookup_fails_closed_on_db_outage(clean_arc_env, monkeypatch):
    """
    is_sensor_contained() never returns False on DB error: raises ContainmentStorageError,
    recovery converts it to HTTP 503 RecoveryError, and telemetry ingest returns HTTP 503.
    """
    arc, _ste, _ledger = clean_arc_env
    raw_key = "fail_closed_sensor_key_001"
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    await sensors_repo.create({
        "sensor_id": "sen-outage-01",
        "tenant_id": "t-outage",
        "status": "active",
        "is_active": True,
        "api_key_hash": key_hash,
    })

    # 1. Direct containment lookup failure raises ContainmentStorageError
    with patch.object(sensors_repo, "list", side_effect=RuntimeError("Neon connection dropped")):
        with pytest.raises(ContainmentStorageError):
            await arc.containment_manager.is_sensor_contained("sen-outage-01", "t-outage")

        # 2. Recovery fails closed with status 503
        with pytest.raises(RecoveryError) as r_err:
            await arc.authorize_sensor_recovery(
                RecoveryRequest(
                    sensor_id="sen-outage-01",
                    tenant_id="t-outage",
                    requester_id="op-a",
                    approver_id="op-b",
                    new_api_key_hash=hashlib.sha256(b"new").hexdigest(),
                )
            )
        assert r_err.value.status_code == 503

    # 3. Sensor ingest quarantine check fails closed with HTTP 503 if containment store fails
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "false")
    from backend.api import sensor_ingest as sensor_ingest_api
    from backend.self_defense.response_controller import response_controller as global_rc

    sensor_ingest_api._INGEST_REPLAY_CACHE.clear()
    sensor_tok = create_access_token("sen-outage-01", "sensor", tenant_id="t-outage")
    with patch.object(
        global_rc,
        "is_sensor_quarantined",
        side_effect=ContainmentStorageError("Containment store offline"),
    ):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/sensors/suricata/eve",
                json={"event_type": "alert", "src_ip": "1.2.3.4", "dest_ip": "10.0.0.5"},
                headers={"Authorization": f"Bearer {sensor_tok}"},
            )
            assert resp.status_code == 503


@pytest.mark.asyncio
async def test_stage2_persistence_check_prevents_audit_and_cache_divergence(clean_arc_env):
    """
    If Stage 2 DB revocation matches 0 rows (or update_sensor_fields returns False),
    it fails closed with ContainmentStorageError without writing a Stage 2 audit record
    or transitioning cached status to REVOKED.
    """
    arc, _ste, ledger = clean_arc_env
    await sensors_repo.create({
        "sensor_id": "sen-stage2-miss",
        "tenant_id": "t-miss",
        "status": "active",
        "is_active": True,
    })

    rec1 = await arc.containment_manager.quarantine_sensor("sen-stage2-miss", "t-miss", trust_score=0.20)
    assert rec1.status == ContainmentStatus.QUARANTINED
    audit_before = (await ledger.verify_integrity()).total_records

    # Delete DB record so Stage 2 update matches 0 rows
    sensors_repo.collection._docs.clear()

    with pytest.raises(ContainmentStorageError):
        await arc.containment_manager.confirm_and_escalate_revocation(
            "sen-stage2-miss",
            "t-miss",
            bypass_trust_recheck=True,
        )

    # In-memory cache MUST NOT claim REVOKED and no Stage 2 audit entry was written
    cached = await arc.containment_manager.get_containment_record("sen-stage2-miss", "t-miss")
    assert cached is not None
    assert cached.status == ContainmentStatus.QUARANTINED
    assert (await ledger.verify_integrity()).total_records == audit_before


@pytest.mark.asyncio
async def test_websocket_eviction_scoped_by_tenant_with_colliding_sensor_ids(clean_arc_env):
    """
    Identical sensor IDs connected in two separate tenants must never evict each other
    when one tenant triggers containment.
    """
    arc, _ste, _ledger = clean_arc_env
    await sensors_repo.create({
        "sensor_id": "edge-gw-shared",
        "tenant_id": "tenant-one",
        "status": "active",
        "is_active": True,
    })
    await sensors_repo.create({
        "sensor_id": "edge-gw-shared",
        "tenant_id": "tenant-two",
        "status": "active",
        "is_active": True,
    })

    ws_t1 = AsyncMock()
    ws_t2 = AsyncMock()
    await ws_manager.connect("edge-gw-shared", Role.ADMIN, ws_t1, tenant_id="tenant-one")
    await ws_manager.connect("edge-gw-shared", Role.ADMIN, ws_t2, tenant_id="tenant-two")

    # Quarantine ONLY tenant-one's sensor
    await arc.containment_manager.quarantine_sensor(
        "edge-gw-shared",
        "tenant-one",
        trust_score=0.15,
        trigger_reason="Tenant one compromise",
    )

    ws_t1.close.assert_awaited_once()
    ws_t2.close.assert_not_awaited()
    assert ("tenant-one", "edge-gw-shared") not in ws_manager.scoped_connections
    assert ("tenant-two", "edge-gw-shared") in ws_manager.scoped_connections

    # Broadcast to tenant-two still delivers exclusively to ws_t2
    await ws_manager.broadcast_to_role(
        Role.ADMIN,
        Event(
            event_type=EventType.MONITOR_STATUS,
            target_audience=[Role.ADMIN],
            tenant_id="tenant-two",
            payload={"ok": True},
        ),
        tenant_id="tenant-two",
    )
    ws_t2.send_json.assert_awaited_once()
    ws_t1.send_json.assert_not_awaited()


@pytest.mark.asyncio
async def test_safe_mode_audit_failures_keep_safe_mode_and_suspended_blocks_active(clean_arc_env):
    """
    1. If audit fails during tampering activation, Safe Mode and block suspension STAY active
       while raising ContainmentAuditError loudly.
    2. If audit fails during recovery, Safe Mode MUST NEVER deactivate and blocks MUST NEVER resume.
    3. Recovery succeeds cleanly only after audit commit succeeds with two distinct principals.
    """
    arc, _ste, ledger = clean_arc_env
    orig_append = ledger.append_entry

    async def _boom(*_args, **_kwargs):
        raise AuditStorageError("Audit store unreachable")

    ledger.append_entry = _boom

    verdict = IntelligenceIntegrityVerdict(
        is_valid=False,
        safe_mode_active=True,
        error_message="Tampered XGBoost artifact",
        failed_assets=["firewall_XGBoost.joblib"],
    )
    with pytest.raises(ContainmentAuditError):
        await arc.handle_intelligence_tampering(verdict, source="watchdog.adv")

    # Safe posture IS still active despite audit failure
    assert arc.is_safe_mode_active() is True
    assert arc.are_automated_blocks_suspended() is True
    assert intelligence_guard.is_safe_mode_active() is True

    # Attempting Safe Mode recovery while audit still fails MUST remain blocked in Safe Mode
    with pytest.raises(ContainmentAuditError):
        await arc.handle_intelligence_recovery(
            approver_id="ciso-bob",
            requester_id="analyst-alice",
            notes="Verified checksums",
        )
    assert arc.is_safe_mode_active() is True
    assert arc.are_automated_blocks_suspended() is True
    assert intelligence_guard.is_safe_mode_active() is True

    # Restore audit store -> two-man recovery still blocks self-approval, then succeeds cleanly
    ledger.append_entry = orig_append
    with pytest.raises(PermissionError):
        await arc.handle_intelligence_recovery(approver_id="ciso-bob", requester_id="ciso-bob")
    assert arc.is_safe_mode_active() is True

    res = await arc.handle_intelligence_recovery(
        approver_id="ciso-bob",
        requester_id="analyst-alice",
        notes="Verified signatures restored",
    )
    assert res["safe_mode_active"] is False
    assert arc.is_safe_mode_active() is False
    assert arc.are_automated_blocks_suspended() is False


@pytest.mark.asyncio
async def test_sensor_auth_binds_sensor_id_and_tenant_id_on_collision(clean_arc_env, monkeypatch):
    """
    When identical sensor_id exists in two tenants, sensor authentication scopes DB
    resolution by (sensor_id, tenant_id), isolates quarantine per tenant, enforces
    403 on cross-tenant X-Tenant-ID mismatch, and returns 503 on store outages.
    """
    arc, _ste, _ledger = clean_arc_env
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "false")

    from backend.api import sensor_ingest as sensor_ingest_api
    sensor_ingest_api._INGEST_REPLAY_CACHE.clear()

    key_1 = "tenant_one_colliding_sensor_secret"
    key_2 = "tenant_two_colliding_sensor_secret"
    await sensors_repo.create({
        "sensor_id": "colliding-probe-01",
        "tenant_id": "tenant-alpha",
        "name": "probe-alpha",
        "status": "active",
        "is_active": True,
        "api_key_hash": hashlib.sha256(key_1.encode()).hexdigest(),
    })
    await sensors_repo.create({
        "sensor_id": "colliding-probe-01",
        "tenant_id": "tenant-beta",
        "name": "probe-beta",
        "status": "active",
        "is_active": True,
        "api_key_hash": hashlib.sha256(key_2.encode()).hexdigest(),
    })

    tok_alpha = create_access_token("colliding-probe-01", "sensor", tenant_id="tenant-alpha")
    tok_beta = create_access_token("colliding-probe-01", "sensor", tenant_id="tenant-beta")
    tok_gamma = create_access_token("colliding-probe-01", "sensor", tenant_id="tenant-gamma")

    payload = {"event_type": "alert", "src_ip": "203.0.113.10", "dest_ip": "10.0.0.50"}

    # Quarantine ONLY tenant-beta's probe via DB update
    await sensors_repo.collection.update_one(
        {"sensor_id": "colliding-probe-01", "tenant_id": "tenant-beta"},
        {"$set": {"status": "quarantined", "is_active": False}},
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Tenant-alpha resolves to alpha's active sensor even though same sensor_id is quarantined in beta
        r_alpha = await client.post(
            "/api/v1/sensors/suricata/eve",
            json=payload,
            headers={"Authorization": f"Bearer {tok_alpha}"},
        )
        assert r_alpha.status_code == 200

        # 2. Tenant-beta is rejected (401 quarantined)
        r_beta = await client.post(
            "/api/v1/sensors/suricata/eve",
            json=payload,
            headers={"Authorization": f"Bearer {tok_beta}"},
        )
        assert r_beta.status_code == 401

        # 3. Unrelated tenant-gamma attempting colliding sensor_id -> 403 tenant mismatch
        r_gamma = await client.post(
            "/api/v1/sensors/suricata/eve",
            json=payload,
            headers={"Authorization": f"Bearer {tok_gamma}"},
        )
        assert r_gamma.status_code == 403

        # 4. X-Sensor-Key with conflicting X-Tenant-ID -> 403
        r_hdr_mismatch = await client.post(
            "/api/v1/sensors/suricata/eve",
            json=payload,
            headers={"X-Sensor-Key": key_1, "X-Tenant-ID": "tenant-beta"},
        )
        assert r_hdr_mismatch.status_code == 403

        # 5. DB outage during sensor lookup -> 503 fail closed
        with patch.object(sensors_repo, "list", side_effect=RuntimeError("DB timeout")):
            r_503 = await client.post(
                "/api/v1/sensors/suricata/eve",
                json=payload,
                headers={"Authorization": f"Bearer {tok_alpha}"},
            )
            assert r_503.status_code == 503
