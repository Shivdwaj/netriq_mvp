"""
tests/integration/test_phase2_differentiators.py

Verifies Phase 2 NetrIQ Differentiators:
1. Phase 2.1: Risk-Based Adaptive Containment (workstation isolation vs server L3 surgical block
   vs crown-jewel dual-approval hold, backed by tenant-scoped asset criticality API).
2. Phase 2.2: Attack Evidence & Decision Explainability (`GET /api/v1/incidents/{id}/evidence-chain`
   returning sensor trust weights, attack timeline, adaptive decision rationale, post-containment
   verification outcome, sealed audit entries, and strict tenant isolation).
3. Phase 2.3: Continuous Adversarial Validation (`POST /api/v1/management/validation/run` and
   `GET /api/v1/management/validation/latest` running isolated sandbox probes and enforcing RBAC).
"""

import time
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from httpx import ASGITransport, AsyncClient

from backend.ai.contracts import Action, PredictionResult, RiskCategory
from backend.auth.jwt_handler import create_access_token
from backend.auth.roles import Role
from backend.database.collections import (
    audit_logs_repo,
    incidents_repo,
    responses_repo,
    sensors_repo,
)
from backend.database.database import DatabaseManager
from backend.database.in_memory_db import InMemoryDatabase
from backend.database.postgres.connection import PostgresManager
from backend.main import app
from backend.response.response_engine import ResponseEngine
from backend.services.settings_service import settings_service


@pytest.mark.asyncio
async def test_phase2_1_risk_based_adaptive_containment_tiers():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    admin_a = create_access_token("p2-admin-a", Role.ADMIN.value, tenant_id="tenant-p2a")
    admin_b = create_access_token("p2-admin-b", Role.ADMIN.value, tenant_id="tenant-p2b")

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r_cj = await client.put(
            "/api/v1/management/assets/criticality",
            json={"asset_ip": "10.20.1.10", "criticality": "crown_jewel", "asset_name": "ERP-Core-DB"},
            headers={"Authorization": f"Bearer {admin_a}"},
        )
        assert r_cj.status_code == 200
        assert r_cj.json()["criticality"] == "crown_jewel"

        r_srv = await client.put(
            "/api/v1/management/assets/criticality",
            json={"asset_ip": "10.20.1.20", "criticality": "server", "asset_name": "App-Server-01"},
            headers={"Authorization": f"Bearer {admin_a}"},
        )
        assert r_srv.status_code == 200

        # Invalid tier rejected with 400
        r_bad = await client.put(
            "/api/v1/management/assets/criticality",
            json={"asset_ip": "10.20.1.99", "criticality": "ultra_vip"},
            headers={"Authorization": f"Bearer {admin_a}"},
        )
        assert r_bad.status_code == 400

        # Tenant isolation check on asset inventory listing
        list_a = await client.get(
            "/api/v1/management/assets/criticality",
            headers={"Authorization": f"Bearer {admin_a}"},
        )
        assert list_a.status_code == 200
        assert {item["asset_ip"] for item in list_a.json()} == {"10.20.1.10", "10.20.1.20"}

        list_b = await client.get(
            "/api/v1/management/assets/criticality",
            headers={"Authorization": f"Bearer {admin_b}"},
        )
        assert list_b.status_code == 200
        assert list_b.json() == []

    # Exercise ResponseEngine with auto_quarantine=True
    await settings_service.update_settings(Role.ADMIN, {"auto_quarantine": True})
    engine = ResponseEngine()
    engine.quarantine.quarantine_device = AsyncMock(return_value=True)
    engine.firewall.block_ip = AsyncMock(return_value=True)

    try:
        # 1. Default workstation -> full Layer 2 ISOLATE
        ws_pred = PredictionResult(
            verdict=True,
            confidence=95.0,
            model_used="AdaptiveTestEnsemble",
            risk_category=RiskCategory.CRITICAL,
            latency_ms=1.1,
        )
        ok_ws = await engine.handle_verdict(
            ws_pred,
            Action.QUARANTINE,
            {"src_ip": "10.20.1.30", "src_mac": "00:11:22:33:44:30", "tenant_id": "tenant-p2a"},
        )
        assert ok_ws is True
        assert engine.quarantine.quarantine_device.call_count == 1
        assert engine.firewall.block_ip.call_count == 0

        # 2. Standard server (HIGH @ 86%) -> adapts QUARANTINE down to surgical L3 firewall block
        srv_pred = PredictionResult(
            verdict=True,
            confidence=86.0,
            model_used="AdaptiveTestEnsemble",
            risk_category=RiskCategory.HIGH,
            latency_ms=1.1,
        )
        ok_srv = await engine.handle_verdict(
            srv_pred,
            Action.QUARANTINE,
            {"src_ip": "10.20.1.20", "src_mac": "00:11:22:33:44:20", "tenant_id": "tenant-p2a"},
        )
        assert ok_srv is True
        assert engine.quarantine.quarantine_device.call_count == 1  # unchanged
        assert engine.firewall.block_ip.call_count == 1

        # 3. Crown Jewel (CRITICAL @ 96%) -> holds disruptive enforcement for dual approval
        cj_pred = PredictionResult(
            verdict=True,
            confidence=96.0,
            model_used="AdaptiveTestEnsemble",
            risk_category=RiskCategory.CRITICAL,
            latency_ms=1.1,
        )
        ok_cj = await engine.handle_verdict(
            cj_pred,
            Action.QUARANTINE,
            {"src_ip": "10.20.1.10", "src_mac": "00:11:22:33:44:10", "tenant_id": "tenant-p2a"},
        )
        assert ok_cj is True
        assert engine.quarantine.quarantine_device.call_count == 1  # unchanged
        assert engine.firewall.block_ip.call_count == 1  # unchanged

        # Verify recorded response rationale for Crown Jewel
        records = await responses_repo.list({"tenant_id": "tenant-p2a", "target_ip": "10.20.1.10"}, limit=5)
        assert len(records) >= 1
        ad = records[0]["details"]["adaptive_decision"]
        assert ad["asset_criticality"] == "crown_jewel"
        assert ad["recommended_posture"] == "REQUIRE_DUAL_APPROVAL"
        assert ad["requires_approval"] is True
        assert ad["enforce_automatically"] is False
    finally:
        await settings_service.update_settings(Role.ADMIN, {"auto_quarantine": False})


@pytest.mark.asyncio
async def test_phase2_2_incident_evidence_chain_explainability():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    now = time.time()
    await sensors_repo.create({
        "sensor_id": "sen-net-01",
        "tenant_id": "tenant-ev",
        "sensor_type": "suricata",
        "status": "active",
        "trust_score": 0.94,
    })
    await sensors_repo.create({
        "sensor_id": "external:entra_id",
        "tenant_id": "tenant-ev",
        "sensor_type": "external",
        "status": "active",
        "trust_score": 0.88,
    })

    inc_id = await incidents_repo.create({
        "incident_code": "INC-P2201",
        "tenant_id": "tenant-ev",
        "title": "Cross-Sensor Lateral Attack",
        "description": "Entra impossible travel corroborated by Suricata SMB lateral flow.",
        "severity": "CRITICAL",
        "status": "investigating",
        "src_ip": "10.30.1.50",
        "dst_ip": "10.30.1.10",
        "confidence": 0.93,
        "affected_assets": ["10.30.1.50", "10.30.1.10"],
        "response_action": "recommend_block",
        "attack_chain": ["Stage 0: Entra ID Anomaly", "Stage 2: Lateral SMB Probe"],
        "extra_metadata": {
            "contributing_sources": ["sen-net-01", "external:entra_id"],
            "sensor_trust_weights": {"sen-net-01": 0.94, "external:entra_id": 0.88},
            "cross_sensor_confirmed": True,
            "risk_reasoning": "Corroborated across identity and network planes at high trust.",
        },
        "created_at": now,
    })

    await responses_repo.create({
        "tenant_id": "tenant-ev",
        "action": "recommend_block",
        "target_ip": "10.30.1.50",
        "success": True,
        "timestamp": now + 1,
        "details": {
            "incident_id": inc_id,
            "outcome": "Firewall Blocked",
            "adaptive_decision": {
                "recommended_posture": "BLOCK_IP",
                "asset_criticality": "workstation",
                "rationale": "Workstation high confidence threat blocked via L3 firewall.",
            },
            "outcome_verification": {
                "outcome": "verified_stopped",
                "verified_stopped": True,
            },
        },
    })

    await audit_logs_repo.create({
        "entry_id": "aud-p2-1",
        "sequence_number": 1,
        "tenant_id": "tenant-ev",
        "action": "CONTAINMENT_OUTCOME_VERIFIED",
        "resource_type": "containment",
        "resource_id": "10.30.1.50",
        "status": "SUCCESS",
        "entry_hash": "hash-abc-123",
        "prev_hash": "genesis",
        "timestamp": now + 2,
    })

    analyst_ev = create_access_token("analyst-ev", Role.ANALYST.value, tenant_id="tenant-ev")
    other_tenant_tok = create_access_token("analyst-other", Role.ANALYST.value, tenant_id="tenant-other")

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get(
            f"/api/v1/incidents/{inc_id}/evidence-chain",
            headers={"Authorization": f"Bearer {analyst_ev}"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["incident_id"] == inc_id
        assert body["cross_sensor_confirmed"] is True
        assert {s["source_id"] for s in body["contributing_sensors"]} == {"sen-net-01", "external:entra_id"}
        assert body["explainability"]["adaptive_posture"] == "BLOCK_IP"
        assert "identity and network planes" in body["explainability"]["why_flagged"]
        assert body["post_containment_verification"]["verified_stopped"] is True
        assert len(body["sealed_audit_records"]) >= 1
        assert body["sealed_audit_records"][0]["entry_hash"] == "hash-abc-123"

        # Cross-tenant access must return 404
        resp_denied = await client.get(
            f"/api/v1/incidents/{inc_id}/evidence-chain",
            headers={"Authorization": f"Bearer {other_tenant_tok}"},
        )
        assert resp_denied.status_code == 404


@pytest.mark.asyncio
async def test_phase2_3_continuous_adversarial_validation_runner():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    analyst_tok = create_access_token("p2-analyst", Role.ANALYST.value, tenant_id="tenant-bas")
    admin_tok = create_access_token("p2-admin", Role.ADMIN.value, tenant_id="tenant-bas")

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Analysts cannot trigger validation suite
        denied = await client.post(
            "/api/v1/management/validation/run",
            headers={"Authorization": f"Bearer {analyst_tok}"},
        )
        assert denied.status_code == 403

        # Admin executes validation suite
        res = await client.post(
            "/api/v1/management/validation/run",
            json={"sla_threshold_ms": 10000.0},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert res.status_code == 200
        scorecard = res.json()
        assert scorecard["overall_status"] == "PASS"
        assert scorecard["sandbox_isolated"] is True
        assert scorecard["passed_checks"] == 4
        assert scorecard["total_checks"] == 4
        assert scorecard["sla_met"] is True
        check_names = {c["name"] for c in scorecard["checks"]}
        assert check_names == {
            "cross_sensor_correlation",
            "risk_based_adaptive_containment",
            "sandboxed_response_guard",
            "post_containment_outcome_verifier",
        }
        assert all(c["passed"] for c in scorecard["checks"])

        # Latest endpoint returns saved scorecard
        latest = await client.get(
            "/api/v1/management/validation/latest",
            headers={"Authorization": f"Bearer {analyst_tok}"},
        )
        assert latest.status_code == 200
        assert latest.json()["run_id"] == scorecard["run_id"]
        assert latest.json()["overall_status"] == "PASS"


@pytest.mark.asyncio
async def test_phase3_network_deception_canary_detection_and_isolation():
    from backend.pipeline.schemas import DetectionSource, EventType, NormalizedSecurityEvent, SeverityLevel
    from backend.self_defense.deception import decoy_manager
    from backend.services.correlation_service import CorrelationEngine

    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    decoy_manager._cache.clear()

    admin_a = create_access_token("decoy-admin-a", Role.ADMIN.value, tenant_id="tenant-decoy-a")
    admin_b = create_access_token("decoy-admin-b", Role.ADMIN.value, tenant_id="tenant-decoy-b")

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/v1/management/decoys",
            json={
                "decoy_ip": "10.99.99.250",
                "decoy_type": "canary_smb_trap",
                "description": "Honeypot Finance Share",
                "decoy_ports": [445],
            },
            headers={"Authorization": f"Bearer {admin_a}"},
        )
        assert res.status_code == 200
        assert res.json()["decoy_ip"] == "10.99.99.250"

        list_a = await client.get("/api/v1/management/decoys", headers={"Authorization": f"Bearer {admin_a}"})
        assert list_a.status_code == 200
        assert len(list_a.json()) == 1

        list_b = await client.get("/api/v1/management/decoys", headers={"Authorization": f"Bearer {admin_b}"})
        assert list_b.status_code == 200
        assert list_b.json() == []

    corr = CorrelationEngine()
    probe = NormalizedSecurityEvent(
        event_id="decoy-probe-001",
        tenant_id="tenant-decoy-a",
        sensor_id="sen-suricata-01",
        source_ip="10.99.1.44",
        destination_ip="10.99.99.250",
        destination_port=445,
        event_type=EventType.CONNECTION,
        detection_source=DetectionSource.SURICATA,
        severity=SeverityLevel.MEDIUM,
    )
    await corr.process_event(probe)

    created = await incidents_repo.list({"tenant_id": "tenant-decoy-a"}, limit=10)
    assert len(created) == 1
    assert created[0]["severity"] == "CRITICAL"
    assert created[0]["confidence"] >= 0.96
    assert created[0]["incident_type"] == "Deception Canary Triggered"

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        del_res = await client.delete(
            "/api/v1/management/decoys/10.99.99.250",
            headers={"Authorization": f"Bearer {admin_a}"},
        )
        assert del_res.status_code == 200


@pytest.mark.asyncio
async def test_phase3_scheduled_validation_lifecycle():
    from backend.self_defense.validation_runner import adversarial_validation_runner

    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    adversarial_validation_runner.start_background(tenant_id="tenant-sched")
    assert adversarial_validation_runner._running is True
    assert adversarial_validation_runner._task is not None

    analyst_tok = create_access_token("sched-analyst", Role.ANALYST.value, tenant_id="tenant-sched")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get(
            "/api/v1/management/validation/latest",
            headers={"Authorization": f"Bearer {analyst_tok}"},
        )
        assert res.status_code == 200
        assert res.json()["scheduler_active"] is True

    await adversarial_validation_runner.stop_async()
    assert adversarial_validation_runner._running is False
    assert adversarial_validation_runner._task is None

