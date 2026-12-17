"""
tests/integration/test_phase1_differentiators.py

Verifies Phase 1 NetrIQ Differentiators:
1. Phase 1.1: Sensor Integrity & Watchdog Blind-Spot Detection (heartbeat silence,
   telemetry drop, missing expected event types, trust penalty, and auto-clear).
2. Phase 1.2: Durable Post-Containment Outcome Verification (VERIFIED_STOPPED vs
   TRAFFIC_PERSISTING detection + automatic escalation + sealed audit + ResponseRecord metadata).
3. Phase 1.3: Cross-Sensor Attack Correlation (Microsoft Defender/Entra UEBA webhook
   normalization + IP/user linking + multi-source corroboration + low-trust down-weighting).
"""

import asyncio
import time
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from backend.auth.jwt_handler import create_access_token
from backend.auth.roles import Role
from backend.database.collections import incidents_repo, outbox_repo, sensors_repo
from backend.database.database import DatabaseManager
from backend.database.in_memory_db import InMemoryDatabase
from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import ResponseRecordModel
from backend.main import app
from backend.pipeline.schemas import (
    DetectionSource,
    DeviceIdentity,
    EventType,
    NetworkDetails,
    NormalizedSecurityEvent,
    SeverityLevel,
)
from backend.response.firewall import NoOpFirewallAdapter
from backend.response.quarantine import QuarantineService
from backend.response.response_engine import ResponseEngine
from backend.self_defense.audit_ledger import CryptographicallySealedAuditLedger, ExternalAnchorStore
from backend.self_defense.outbox_worker import ARCOutboxWorker
from backend.self_defense.schemas import AlertCategory
from backend.self_defense.sensor_trust import SensorTrustEngine
from backend.self_defense.watchdog import IndependentSecurityWatchdog, MemoryAlertSink
from backend.services.correlation_service import CorrelationEngine


@pytest.mark.asyncio
async def test_phase1_1_watchdog_detects_and_clears_sensor_blind_spots(tmp_path: Path, monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    monkeypatch.setenv("NETRIQ_BLIND_SPOT_HEARTBEAT_SEC", "60")
    monkeypatch.setenv("NETRIQ_BLIND_SPOT_TELEMETRY_SEC", "60")
    monkeypatch.setenv("NETRIQ_BLIND_SPOT_EVENT_GRACE_SEC", "10")

    now = time.time()
    await sensors_repo.create({
        "sensor_id": "sen-blind-01",
        "tenant_id": "tenant-bs",
        "status": "healthy",
        "is_active": True,
        "last_heartbeat": now - 300.0,
        "last_telemetry_at": now - 400.0,
        "observed_event_types": ["alert"],
        "config": {"expected_event_types": ["alert", "dns"]},
        "created_at": now - 500.0,
    })

    sink = MemoryAlertSink()
    ledger = CryptographicallySealedAuditLedger(
        anchor_store=ExternalAnchorStore(tmp_path / "bs_anchors.jsonl"),
        signing_key="test-phase1-blind-spot-signing-key-32b",
    )
    watchdog = IndependentSecurityWatchdog(ledger=ledger, alert_sinks=[sink])

    await watchdog.run_sweep()

    blind_spots = watchdog.get_blind_spots()
    assert len(blind_spots) == 1
    assert set(blind_spots[0]["blind_spot_types"]) == {
        "heartbeat_silence",
        "telemetry_silence",
        "missing_event_types",
    }
    assert any(a.category == AlertCategory.SENSOR_BLIND_SPOT for a in sink.alerts)

    # Restore fresh heartbeat + telemetry covering all expected types -> blind spot clears
    fresh = time.time()
    await sensors_repo.collection.update_one(
        {"sensor_id": "sen-blind-01", "tenant_id": "tenant-bs"},
        {
            "$set": {
                "last_heartbeat": fresh,
                "last_telemetry_at": fresh,
                "observed_event_types": ["alert", "dns"],
            }
        },
    )
    from backend.self_defense.sensor_trust import sensor_trust_engine
    sensor_trust_engine._trust_cache.pop(("tenant-bs", "sen-blind-01"), None)

    await watchdog.run_sweep()
    assert watchdog.get_blind_spots() == []


@pytest.mark.asyncio
async def test_phase1_2_outcome_verification_stops_vs_persisting_traffic_escalates(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "phase1_outcome.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    monkeypatch.setenv("ARC_OUTCOME_VERIFY_ENABLED", "true")
    monkeypatch.setenv("ARC_OUTCOME_VERIFY_DELAY_SECONDS", "0.05")
    monkeypatch.setenv("ARC_OUTCOME_VERIFY_GRACE_SECONDS", "0.01")

    engine = ResponseEngine()
    engine.firewall = NoOpFirewallAdapter()
    engine.quarantine = QuarantineService()

    worker = ARCOutboxWorker(worker_id="p1-outcome-worker", poll_interval_seconds=0.04)
    pg_outbox = outbox_repo._active_pg_delegate()

    from backend.services.correlation_service import correlation_engine
    correlation_engine._trackers.clear()

    try:
        worker.start(response_engine=engine)

        # Case A: Traffic stops after BLOCK_IP -> VERIFIED_STOPPED
        await pg_outbox.enqueue(
            tenant_id="t-out",
            aggregate_type="firewall",
            aggregate_id="203.0.113.10",
            event_type="BLOCK_IP",
            payload={"target_ip": "203.0.113.10", "reason": "C2 egress block"},
            idempotency_key="p1-block-clean",
        )
        for _ in range(40):
            done_a = await pg_outbox.list({"tenant_id": "t-out", "status": "dispatched"}, limit=10)
            if len(done_a) >= 2:
                break
            await asyncio.sleep(0.05)

        done_a = await pg_outbox.list({"tenant_id": "t-out", "status": "dispatched"}, limit=10)
        verify_a = [r for r in done_a if r["event_type"] == "VERIFY_CONTAINMENT_OUTCOME"]
        assert len(verify_a) == 1
        assert verify_a[0]["execution_result"]["outcome"] == "VERIFIED_STOPPED"
        assert verify_a[0]["execution_result"]["verified_stopped"] is True

        # Check persisted ResponseRecord has outcome_verification metadata
        async with PostgresManager.session() as sess:
            from sqlalchemy import select
            resp_row = (
                await sess.execute(
                    select(ResponseRecordModel).where(ResponseRecordModel.target_ip == "203.0.113.10")
                )
            ).scalar_one()
            assert resp_row.extra_metadata["outcome_verification"]["outcome"] == "VERIFIED_STOPPED"

        # Case B: Blocked IP continues communicating after enforcement -> TRAFFIC_PERSISTING + Escalation
        tracker = await correlation_engine._get_tracker("203.0.113.99", "t-out")
        tracker.events.append({
            "event_id": "ev-bypass-1",
            "timestamp": time.time() + 1.0,
            "src_ip": "203.0.113.99",
            "dst_ip": "10.0.0.5",
            "type": "connection",
            "stage": "lateral_movement",
        })

        await pg_outbox.enqueue(
            tenant_id="t-out",
            aggregate_type="firewall",
            aggregate_id="203.0.113.99",
            event_type="BLOCK_IP",
            payload={"target_ip": "203.0.113.99", "target_mac": "AA:BB:CC:DD:EE:99", "reason": "Test persisting block"},
            idempotency_key="p1-block-bypassed",
        )

        for _ in range(50):
            all_b = await pg_outbox.list({"tenant_id": "t-out"}, limit=20)
            verify_b = [
                r for r in all_b
                if r["event_type"] == "VERIFY_CONTAINMENT_OUTCOME"
                and r.get("payload", {}).get("target_ip") == "203.0.113.99"
                and r["status"] == "dispatched"
            ]
            if verify_b:
                break
            await asyncio.sleep(0.05)

        assert len(verify_b) == 1
        assert verify_b[0]["execution_result"]["outcome"] == "TRAFFIC_PERSISTING"
        assert verify_b[0]["execution_result"]["verified_stopped"] is False
        assert verify_b[0]["execution_result"]["escalated"] is True

        # Escalated QUARANTINE_DEVICE command enqueued cleanly in outbox
        all_rows = await pg_outbox.list({"tenant_id": "t-out"}, limit=20)
        assert any(
            r["event_type"] == "QUARANTINE_DEVICE" and r["payload"].get("target_ip") == "203.0.113.99"
            for r in all_rows
        )
    finally:
        await worker.stop()
        correlation_engine._trackers.clear()
        await engine.close()
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_phase1_3_cross_sensor_external_alert_correlation_and_trust_weighting(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")

    from backend.api import events as events_api
    from backend.pipeline import event_bus
    from backend.services.correlation_service import correlation_engine

    events_api._IDEMPOTENCY_CACHE.clear()
    correlation_engine._trackers.clear()
    correlation_engine._entity_aliases.clear()
    event_bus._is_closing = False
    event_bus.subscribe(correlation_engine.process_event)

    # Seed sensors: one trusted Defender/Entra connector, one trusted Suricata, and one compromised sensor
    await sensors_repo.create({
        "sensor_id": "sen-defender-01",
        "tenant_id": "tenant-xcorr",
        "status": "active",
        "is_active": True,
        "trust_score": 0.95,
    })
    await sensors_repo.create({
        "sensor_id": "sen-suricata-01",
        "tenant_id": "tenant-xcorr",
        "status": "active",
        "is_active": True,
        "trust_score": 0.92,
    })
    await sensors_repo.create({
        "sensor_id": "sen-rogue-99",
        "tenant_id": "tenant-xcorr",
        "status": "active",
        "is_active": True,
        "trust_score": 0.25,
    })

    # 1. Ingest external Entra ID / Defender UEBA alert via HTTP endpoint
    op_tok = create_access_token("ext-ingestor", Role.ADMIN.value, tenant_id="tenant-xcorr")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        ext_resp = await client.post(
            "/api/v1/events/external-alerts",
            json={
                "sensor_id": "sen-defender-01",
                "alerts": [
                    {
                        "external_id": "entra-risky-login-1",
                        "vendor": "entra_id",
                        "title": "Impossible travel login from unfamiliar IP for alice@corp.local",
                        "severity": "HIGH",
                        "category": "auth_anomaly",
                        "source_ip": "10.40.1.25",
                        "hostname": "WS-ALICE",
                        "user": "alice@corp.local",
                    }
                ],
            },
            headers={"Authorization": f"Bearer {op_tok}"},
        )
        assert ext_resp.status_code == 200
        assert ext_resp.json()["accepted_count"] == 1

    # 2. Follow up with independent Suricata lateral SMB + crown-jewel probe from same workstation
    for idx, (dst, port) in enumerate([("10.40.1.10", 445), ("10.40.1.20", 3306)], start=1):
        net_ev = NormalizedSecurityEvent(
            event_id=f"net-lat-{idx}",
            event_type=EventType.CONNECTION,
            detection_source=DetectionSource.SURICATA,
            severity=SeverityLevel.HIGH,
            tenant_id="tenant-xcorr",
            sensor_id="sen-suricata-01",
            source_ip="10.40.1.25",
            destination_ip=dst,
            destination_port=port,
            device=DeviceIdentity(ip="10.40.1.25", hostname="WS-ALICE"),
            network=NetworkDetails(src_ip="10.40.1.25", dst_ip=dst, dst_port=port, direction="internal"),
        )
        await correlation_engine.process_event(net_ev)

    incidents = await incidents_repo.list({"tenant_id": "tenant-xcorr"}, limit=10)
    assert len(incidents) >= 1
    corroborated = [i for i in incidents if i.get("src_ip") == "10.40.1.25"]
    assert len(corroborated) == 1
    inc = corroborated[0]
    assert inc["extra_metadata"]["cross_sensor_confirmed"] is True
    assert set(inc["extra_metadata"]["trusted_sources"]) >= {"entra_id", "suricata"}
    assert any("Stage 0" in s for s in inc["attack_chain"])
    assert any("Cross-Sensor Corroboration" in s for s in inc["attack_chain"])

    # 3. Compromised / untrusted sensor (< 0.50) reporting alone gets down-weighted to NEEDS_VALIDATION
    ste = SensorTrustEngine(sensors_repository=sensors_repo)
    st_obj = await ste.get_or_create_trust_score("sen-rogue-99", "tenant-xcorr")
    assert st_obj.trust_score < 0.50
    for idx in range(3):
        rogue_ev = NormalizedSecurityEvent(
            event_id=f"rogue-ev-{idx}",
            event_type=EventType.CONNECTION,
            detection_source=DetectionSource.SURICATA,
            severity=SeverityLevel.CRITICAL,
            tenant_id="tenant-xcorr",
            sensor_id="sen-rogue-99",
            source_ip="10.90.9.9",
            destination_ip="10.90.9.50",
            destination_port=445 if idx == 0 else (3306 if idx == 1 else 22),
            device=DeviceIdentity(ip="10.90.9.9"),
            network=NetworkDetails(src_ip="10.90.9.9", dst_ip="10.90.9.50", dst_port=445, direction="internal"),
        )
        await correlation_engine.process_event(rogue_ev)

    rogue_incs = [
        i for i in await incidents_repo.list({"tenant_id": "tenant-xcorr"}, limit=20)
        if i.get("src_ip") == "10.90.9.9"
    ]
    assert len(rogue_incs) == 1
    assert rogue_incs[0]["confidence"] <= 0.45
    assert rogue_incs[0]["confidence_label"] == "NEEDS_VALIDATION"
