"""
tests/integration/test_effectiveness_platform.py

Verifies NetrIQ Security Effectiveness Verification Platform capabilities:
1. Paired Detection Efficacy Benchmarking (Defender-only vs Defender + NetrIQ)
   and Customer Security Effectiveness Report.
2. Network-Wide Attack Path Reconstruction across multi-hop lateral incidents.
3. Security Posture Drift Detection (blind spots + decoy/coverage shrinkage).
4. Controlled Recovery & Verification-Gated TTL Containment Rollback (`REVERSE_CONTAINMENT_TTL`).
"""

import time
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from backend.auth.jwt_handler import create_access_token
from backend.auth.roles import Role
from backend.database.collections import incidents_repo, sensors_repo
from backend.database.database import DatabaseManager
from backend.database.in_memory_db import InMemoryDatabase
from backend.database.postgres.connection import PostgresManager
from backend.main import app
from backend.response.response_engine import ResponseEngine
from backend.self_defense.deception import decoy_manager
from backend.self_defense.outbox_worker import ARCOutboxWorker
from backend.self_defense.posture_drift import posture_drift_detector


@pytest.mark.asyncio
async def test_paired_detection_benchmark_and_effectiveness_report():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    decoy_manager._cache.clear()

    analyst_tok = create_access_token("eff-analyst", Role.ANALYST.value, tenant_id="tenant-eff")
    admin_tok = create_access_token("eff-admin", Role.ADMIN.value, tenant_id="tenant-eff")

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        denied = await client.post(
            "/api/v1/management/effectiveness/benchmark",
            headers={"Authorization": f"Bearer {analyst_tok}"},
        )
        assert denied.status_code == 403

        bm_res = await client.post(
            "/api/v1/management/effectiveness/benchmark",
            json={},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert bm_res.status_code == 200
        bm = bm_res.json()
        assert bm["attack_scenarios"] == 4
        assert bm["benign_scenarios"] == 1
        assert bm["detected_by_both"] >= 1
        assert bm["detected_only_by_netriq"] >= 2
        assert bm["detected_only_by_defender"] == 1
        assert bm["combined_detection_rate_pct"] > bm["defender_detection_rate_pct"]
        assert bm["incremental_netriq_lift_pct"] > 0.0
        assert bm["false_positive_rate_netriq_pct"] == 0.0
        assert bm["containment_success_rate_pct"] == 100.0

        rep_res = await client.get(
            "/api/v1/management/effectiveness/report",
            headers={"Authorization": f"Bearer {analyst_tok}"},
        )
        assert rep_res.status_code == 200
        rep = rep_res.json()
        assert rep["tenant_id"] == "tenant-eff"
        assert "incremental lift" in rep["executive_headline"]
        assert rep["paired_benchmark"]["benchmark_id"] == bm["benchmark_id"]
        assert 0.0 <= rep["overall_effectiveness_score"] <= 100.0


@pytest.mark.asyncio
async def test_network_wide_attack_path_reconstruction():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    now = time.time()
    inc1_id = await incidents_repo.create({
        "incident_code": "INC-PATH-1",
        "tenant_id": "tenant-path",
        "title": "Initial Workstation Foothold",
        "description": "Workstation probed internal bastion.",
        "severity": "HIGH",
        "incident_type": "Lateral Movement Probe",
        "src_ip": "10.80.1.10",
        "dst_ip": "10.80.1.25",
        "affected_assets": ["10.80.1.10", "10.80.1.25"],
        "created_at": now,
    })
    await incidents_repo.create({
        "incident_code": "INC-PATH-2",
        "tenant_id": "tenant-path",
        "title": "Pivot to ERP Database",
        "description": "Bastion pivoted toward ERP DB.",
        "severity": "CRITICAL",
        "incident_type": "Crown Jewel Access",
        "src_ip": "10.80.1.25",
        "dst_ip": "10.80.1.99",
        "affected_assets": ["10.80.1.25", "10.80.1.99"],
        "created_at": now + 120.0,
    })
    # Cross-tenant edge that must never appear
    await incidents_repo.create({
        "incident_code": "INC-OTHER",
        "tenant_id": "tenant-other",
        "title": "Unrelated Tenant Flow",
        "description": "Other org",
        "severity": "HIGH",
        "src_ip": "10.80.1.25",
        "dst_ip": "10.80.99.99",
        "affected_assets": ["10.80.1.25", "10.80.99.99"],
        "created_at": now + 30.0,
    })

    tok = create_access_token("path-analyst", Role.ANALYST.value, tenant_id="tenant-path")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get(
            f"/api/v1/incidents/{inc1_id}/evidence-chain",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert res.status_code == 200
        chain = res.json()
        path = chain["attack_path"]
        assert path["lateral_hops"] >= 2
        assert {"10.80.1.10", "10.80.1.25", "10.80.1.99"} <= set(path["blast_radius_assets"])
        assert "10.80.99.99" not in path["blast_radius_assets"]
        roles_by_node = {n["id"]: n["role"] for n in path["nodes"]}
        assert roles_by_node["10.80.1.25"] == "pivot"


@pytest.mark.asyncio
async def test_security_posture_drift_detection():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    decoy_manager._cache.clear()

    await sensors_repo.create({
        "sensor_id": "sen-drift-01",
        "tenant_id": "tenant-drift",
        "status": "healthy",
        "is_active": True,
        "blind_spot_suspected": False,
    })
    await decoy_manager.register_decoy("tenant-drift", "10.77.77.250", updated_by="admin")

    # Record initial clean high-water baseline
    base_res = await posture_drift_detector.evaluate_drift("tenant-drift", persist_baseline=True)
    assert base_res["decoy_count"] == 1

    # Simulate regression: remove decoy and trigger sensor blind spot
    await decoy_manager.remove_decoy("tenant-drift", "10.77.77.250")
    sdocs = await sensors_repo.list({"sensor_id": "sen-drift-01", "tenant_id": "tenant-drift"}, limit=1)
    await sensors_repo.update(sdocs[0]["id"], {"blind_spot_suspected": True})

    admin_tok = create_access_token("drift-admin", Role.ADMIN.value, tenant_id="tenant-drift")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        drift_res = await client.get(
            "/api/v1/management/effectiveness/posture-drift",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert drift_res.status_code == 200
        drift = drift_res.json()
        assert drift["drift_detected"] is True
        codes = {f["code"] for f in drift["findings"]}
        assert "DECOY_COVERAGE_REDUCED" in codes
        assert "SENSOR_BLIND_SPOTS" in codes
        assert drift["posture_score"] < 100


@pytest.mark.asyncio
async def test_controlled_ttl_rollback_aborts_if_active_else_releases():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    engine = ResponseEngine()
    engine.firewall.unblock_ip = AsyncMock(return_value=True)
    worker = ARCOutboxWorker()
    worker._response_engine = engine

    ttl_event = {
        "id": "outbox-ttl-1",
        "tenant_id": "tenant-ttl",
        "event_type": "REVERSE_CONTAINMENT_TTL",
        "exec_idempotency_key": "ttl-exec-1",
        "payload": {
            "source_action": "BLOCK_IP",
            "target_ip": "198.51.100.77",
            "reverse_after": time.time() - 1.0,
            "enforced_at": time.time() - 60.0,
            "reason": "1h containment TTL expired",
        },
    }

    # 1. If malicious traffic still persists, rollback MUST abort
    with patch(
        "backend.self_defense.outcome_verifier.outcome_verifier.verify_outcome",
        new=AsyncMock(return_value={"verified_stopped": False, "outcome": "TRAFFIC_PERSISTING"}),
    ):
        res_abort = await worker.execute_command(ttl_event)
        assert res_abort["rolled_back"] is False
        assert res_abort["aborted_reason"] == "threat_activity_persisting"
        assert engine.firewall.unblock_ip.call_count == 0

    # 2. Once traffic is verified stopped, controlled rollback releases block cleanly
    with patch(
        "backend.self_defense.outcome_verifier.outcome_verifier.verify_outcome",
        new=AsyncMock(return_value={"verified_stopped": True, "outcome": "VERIFIED_STOPPED"}),
    ):
        res_ok = await worker.execute_command(ttl_event)
        assert res_ok["rolled_back"] is True
        assert engine.firewall.unblock_ip.call_count == 1
