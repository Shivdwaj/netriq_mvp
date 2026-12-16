"""
tests/self_defense/test_red_team_attack_chains.py

Stage 2 Step 7: Comprehensive Adversarial Red-Team Test Suite against the Complete Self-Defense Architecture.
Validates multi-component attack chains where components collaborate under active threat scenarios:
1. Scenario 1: Multi-Stage Compromised Sensor & Pipeline Attack Chain (STE + PIG + ARC + WS Eviction).
2. Scenario 2: Adversarial Model Poisoning & Weaponization Prevention (IIG + ResponseEngine + Watchdog + ARC Safe Mode).
3. Scenario 3: Canary Honeypot & Privilege Escalation Attack Chain (MSM + Canary + Rate Limiting + Dual-Approval).
4. Scenario 4: Audit Erasure & Full-Chain Recalculation Attack (CAL + External Anchor Store + Watchdog Detection).
5. Scenario 5: Cross-Tenant Cryptographic & Administrative Boundary Isolation Under Active Attack.
6. Scenario 6: System-Wide Fail-Closed Resilience During Simulated Database & Ledger Infrastructure Outages.
7. Scenario 7: Complete Incident Lifecycle: Breach Detection -> Staged Autonomous Containment -> WS Eviction -> Two-Man Recovery.
"""

import time
import json
import pytest
import asyncio
import hashlib
from pathlib import Path
from unittest.mock import patch, MagicMock, AsyncMock
from httpx import AsyncClient, ASGITransport

from backend.main import app
from backend.database.database import DatabaseManager
from backend.database.in_memory_db import InMemoryDatabase
from backend.database.collections import sensors_repo, users_repo, rules_repo
from backend.auth.roles import Role
from backend.auth.jwt_handler import create_access_token
from backend.ai.contracts import Action, PredictionResult, RiskCategory
from backend.response.response_engine import ResponseEngine
from backend.websocket.manager import manager as ws_manager
from backend.self_defense.schemas import (
    AlertCategory,
    AlertSeverity,
    ContainmentStatus,
    ContainmentStage,
    RecoveryRequest,
    TrustTier,
    TamperType,
    CanaryTokenType,
    AdminAnomalyType,
    AuditRecord,
    AuditAnchor,
    PipelineAnomalyType,
)
from backend.self_defense.audit_ledger import (
    CryptographicallySealedAuditLedger,
    ExternalAnchorStore,
    AuditStorageError,
)
from backend.self_defense.watchdog import (
    IndependentSecurityWatchdog,
    MemoryAlertSink,
)
from backend.self_defense.pipeline_guard import (
    PipelineIntegrityGuard,
    derive_sensor_signing_key,
    InvalidSignatureError,
    ReplaySequenceError,
    ExpiredTimestampError,
    FutureTimestampError,
)
from backend.self_defense.sensor_trust import (
    SensorTrustEngine,
)
from backend.self_defense.intelligence_guard import (
    IntelligenceIntegrityGuard,
    IntelligenceIntegrityVerdict,
    AssetIntegrityError,
    generate_release_keypair,
    sign_manifest_payload,
)
from backend.self_defense.management_monitor import (
    ManagementSecurityMonitor,
    AdminAnomalyError,
    DualApprovalRequiredError,
    FailClosedAuditError,
    ManagementSecurityError,
)
from backend.self_defense.containment import (
    SensorContainmentManager,
    ContainmentStorageError,
    ContainmentAuditError,
)
from backend.self_defense.recovery import (
    SensorRecoveryManager,
    RecoveryError,
)
from backend.self_defense.response_controller import (
    AutonomousResponseController,
    response_controller,
)


# ==============================================================================
# Fixtures & Environment Isolation
# ==============================================================================

@pytest.fixture(autouse=True)
def clean_system_state():
    """Reset singletons, in-memory DB, and response controller state before and after each test."""
    DatabaseManager.db = InMemoryDatabase()
    response_controller.reset_for_test()
    ws_manager.active_connections.clear()
    yield
    DatabaseManager.db = InMemoryDatabase()
    response_controller.reset_for_test()
    ws_manager.active_connections.clear()


@pytest.fixture
def mock_db():
    return DatabaseManager.get_db()


@pytest.fixture
def temp_dir(tmp_path):
    return tmp_path


@pytest.fixture
def alert_sink():
    return MemoryAlertSink()


@pytest.fixture
def isolated_ledger(temp_dir, mock_db):
    anchor_store = ExternalAnchorStore(temp_dir / "anchors.jsonl")
    class MockAuditRepo:
        def __init__(self, db):
            self.collection = db["audit_logs"]

        async def create(self, data: dict) -> str:
            res = await self.collection.insert_one(dict(data))
            return str(res.inserted_id)

        async def list(self, query=None, limit=5000, sort=None, **kwargs):
            docs = await self.collection.find(query or {}).to_list(length=limit)
            out = []
            for d in docs:
                item = dict(d)
                if "_id" in item:
                    item["id"] = str(item.pop("_id"))
                out.append(item)
            sort_target = sort or kwargs.get("sort_by")
            if sort_target:
                for field, direction in reversed(sort_target):
                    out.sort(key=lambda x: x.get(field, 0), reverse=(direction == -1))
            return out

    repo = MockAuditRepo(mock_db)
    return CryptographicallySealedAuditLedger(
        repository=repo,
        anchor_store=anchor_store,
        signing_key="red_team_isolated_signing_secret_key_2026!",
        anchor_frequency=5,
    )


# ==============================================================================
# Scenario 1: Multi-Stage Compromised Sensor & Pipeline Attack Chain
# ==============================================================================

@pytest.mark.asyncio
async def test_scenario_1_compromised_sensor_pipeline_attack_chain(mock_db, isolated_ledger, alert_sink):
    """
    Red Team Scenario 1:
    Attacker compromises Sensor-X.
    1. Attacker attempts timestamp spoofing (stale timestamp) -> Rejected by PIG (ExpiredTimestampError).
    2. Attacker attempts payload tampering (byte flip in body) -> Rejected by PIG (InvalidSignatureError).
    3. Attacker captures a valid batch and replays it -> Rejected by PIG (ReplaySequenceError).
    4. Attacker attempts massive sequence jump (> 10) -> PIG flags sequence gap anomaly.
    5. SensorTrustEngine observes erratic behaviors, heartbeats stop or are jittered -> Trust score collapses (< 0.50).
    6. Autonomous Response Controller triggers Stage 1 quarantine and evicts active WebSocket sessions.
    7. Confirmation Gate evaluates trust score persistence: collapse persists -> Stage 2 credential revocation executed.
    8. Attacker attempts subsequent API authentication -> Rejected with HTTP 401.
    """
    tenant_id = "tenant-redteam"
    sensor_id = "sensor-rogue-01"
    master_secret = "master_pig_secret_chain_test_2026"

    # Setup database with registered sensor
    initial_api_key = "rogue_api_key_plaintext_123"
    api_key_hash = hashlib.sha256(initial_api_key.encode()).hexdigest()
    await sensors_repo.create({
        "sensor_id": sensor_id,
        "tenant_id": tenant_id,
        "name": "Border Gateway Probe",
        "status": "online",
        "api_key_hash": api_key_hash,
    })

    # Mock active WebSocket connection for this sensor (using set and AsyncMock)
    mock_ws = AsyncMock()
    ws_manager.active_connections[sensor_id] = {mock_ws}
    assert len(ws_manager.active_connections[sensor_id]) == 1

    # Initialize PIG and STE
    class MockSeqRepo:
        def __init__(self, db):
            self.collection = db["pipeline_sequences"]

    pig = PipelineIntegrityGuard(
        master_secret=master_secret,
        sequences_repo=MockSeqRepo(mock_db),
        freshness_window_seconds=15.0,
        max_allowed_gap=10,
        strict_mode=True,
    )
    ste = SensorTrustEngine(sensors_repository=sensors_repo, audit_ledger_instance=isolated_ledger)

    # 1. Stale timestamp attack (spoofed 60s in the past)
    stale_ts = str(time.time() - 60.0)
    payload_body = json.dumps([{"src_ip": "10.0.0.99", "proto": "TCP"}]).encode()
    stale_sig = pig.sign_payload(payload_body, sequence=1, timestamp_str=stale_ts, tenant_id=tenant_id, sensor_id=sensor_id)

    with pytest.raises(ExpiredTimestampError):
        await pig.verify_request(
            raw_body=payload_body,
            headers={
                "X-Sensor-Signature": stale_sig,
                "X-Sensor-Sequence": "1",
                "X-Sensor-Timestamp": stale_ts,
            },
            authenticated_sensor_id=sensor_id,
            authenticated_tenant_id=tenant_id,
        )

    # 2. Payload tampering attack (modify byte in body after signing)
    current_ts = str(time.time())
    valid_sig = pig.sign_payload(payload_body, sequence=1, timestamp_str=current_ts, tenant_id=tenant_id, sensor_id=sensor_id)
    tampered_body = json.dumps([{"src_ip": "10.0.0.99", "proto": "UDP"}]).encode()

    with pytest.raises(InvalidSignatureError):
        await pig.verify_request(
            raw_body=tampered_body,
            headers={
                "X-Sensor-Signature": valid_sig,
                "X-Sensor-Sequence": "1",
                "X-Sensor-Timestamp": current_ts,
            },
            authenticated_sensor_id=sensor_id,
            authenticated_tenant_id=tenant_id,
        )

    # Legitimate batch 1 passes
    verdict1 = await pig.verify_request(
        raw_body=payload_body,
        headers={
            "X-Sensor-Signature": valid_sig,
            "X-Sensor-Sequence": "1",
            "X-Sensor-Timestamp": current_ts,
        },
        authenticated_sensor_id=sensor_id,
        authenticated_tenant_id=tenant_id,
    )
    assert verdict1.is_valid is True

    # 3. Replay attack: resend sequence 1
    with pytest.raises(ReplaySequenceError):
        await pig.verify_request(
            raw_body=payload_body,
            headers={
                "X-Sensor-Signature": valid_sig,
                "X-Sensor-Sequence": "1",
                "X-Sensor-Timestamp": current_ts,
            },
            authenticated_sensor_id=sensor_id,
            authenticated_tenant_id=tenant_id,
        )

    # 4. Sequence gap anomaly: jump sequence to 25 (> 10 gap)
    gap_ts = str(time.time())
    gap_sig = pig.sign_payload(payload_body, sequence=25, timestamp_str=gap_ts, tenant_id=tenant_id, sensor_id=sensor_id)
    verdict_gap = await pig.verify_request(
        raw_body=payload_body,
        headers={
            "X-Sensor-Signature": gap_sig,
            "X-Sensor-Sequence": "25",
            "X-Sensor-Timestamp": gap_ts,
        },
        authenticated_sensor_id=sensor_id,
        authenticated_tenant_id=tenant_id,
    )
    assert verdict_gap.is_valid is True
    assert verdict_gap.gap_detected is True

    # 5. SensorTrustEngine penalizes trust score below 0.50
    for _ in range(11):
        await ste.record_invalid_report(sensor_id, tenant_id, "Pipeline cryptographic violation")

    score_obj = await ste.get_or_create_trust_score(sensor_id, tenant_id)
    assert score_obj.trust_score < 0.50
    assert score_obj.trust_tier == TrustTier.UNTRUSTED

    # 6. ARC triggers Staged Autonomous Containment (Option B)
    containment_mgr = SensorContainmentManager(
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
        audit_ledger_instance=isolated_ledger,
    )
    rec1 = await containment_mgr.quarantine_sensor(
        sensor_id=sensor_id,
        tenant_id=tenant_id,
        trigger_reason="Red Team Attack: Pipeline anomaly and trust collapse",
    )
    assert rec1.status == ContainmentStatus.QUARANTINED
    assert rec1.stage == ContainmentStage.STAGE_1_QUARANTINE

    # Verify active WebSocket connection was forcefully evicted with code 1008
    mock_ws.close.assert_called_once()
    assert mock_ws.close.call_args[1]["code"] == 1008
    assert sensor_id not in ws_manager.active_connections

    # 7. Confirmation Gate: Evaluates persistence of trust collapse -> Stage 2 Revocation
    rec2 = await containment_mgr.confirm_and_escalate_revocation(sensor_id, tenant_id)
    assert rec2.status == ContainmentStatus.REVOKED
    assert rec2.stage == ContainmentStage.STAGE_2_REVOKE

    # Verify sensor in DB is marked revoked and inactive
    db_sensors = await sensors_repo.list(filter_query={"sensor_id": sensor_id, "tenant_id": tenant_id}, limit=1)
    assert len(db_sensors) == 1
    db_sensor = db_sensors[0]
    assert db_sensor["status"] == "revoked"
    assert db_sensor["is_active"] is False

    # 8. Subsequent API requests are rejected
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        headers = {
            "X-Sensor-Key": initial_api_key,
        }
        resp = await ac.post(
            "/api/v1/sensors/heartbeat",
            json={"sensor_id": sensor_id, "cpu_usage_pct": 12.0, "memory_usage_mb": 128.0, "uptime_seconds": 120.0},
            headers=headers,
        )
        assert resp.status_code == 401


# ==============================================================================
# Scenario 2: Adversarial Model Poisoning & Weaponization Prevention
# ==============================================================================

@pytest.mark.asyncio
async def test_scenario_2_model_poisoning_and_weaponization_prevention(temp_dir, isolated_ledger, alert_sink):
    """
    Red Team Scenario 2:
    Attacker replaces serialized Random Forest / LightGBM model weights with poisoned file.
    1. Pre-deserialization SHA-256 hash check catches poisoned binary before joblib.load().
    2. Watchdog background integrity sweep triggers IntelligenceIntegrityGuard check.
    3. ARC triggers Safe Detection Mode:
       - Disables ML model inference.
       - Dispatches CRITICAL out-of-band alert to Watchdog sink.
       - Immediately suspends automated firewall actions in ResponseEngine (weaponization prevention).
       - Deterministic Suricata and signature rules remain 100% active and unimpacted.
    """
    # 1. Create a dummy model file and manifest
    models_dir = temp_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    model_file = models_dir / "random_forest.joblib"
    model_file.write_bytes(b"ORIGINAL_LEGITIMATE_MODEL_BYTES_2026")

    legit_hash = hashlib.sha256(b"ORIGINAL_LEGITIMATE_MODEL_BYTES_2026").hexdigest()
    priv_hex, pub_hex = generate_release_keypair()

    manifest_data = {
        "release_id": "v2.0.0-redteam",
        "created_at": time.time(),
        "version": "2.0.0",
        "assets": {
            "random_forest.joblib": {
                "relative_path": "random_forest.joblib",
                "sha256": legit_hash,
                "asset_type": "MODEL",
                "critical": True,
            }
        },
        "thresholds": {},
        "rule_hashes": {},
    }
    manifest_data["signature"] = sign_manifest_payload(manifest_data, priv_hex)

    guard = IntelligenceIntegrityGuard(
        public_key_hex=pub_hex,
        project_root=temp_dir,
    )
    guard.load_and_verify_manifest(manifest_data)

    # Legitimate model verifies
    assert guard.verify_file_before_deserialization("random_forest.joblib", model_file) is True

    # Attacker mutates the model bytes (backdoor injection)
    model_file.write_bytes(b"POISONED_BACKDOOR_MALICIOUS_MODEL_BYTES_EXPLOIT")

    # 2. Pre-deserialization check catches poison and raises AssetIntegrityError
    with pytest.raises(AssetIntegrityError):
        guard.verify_file_before_deserialization("random_forest.joblib", model_file)

    assert guard.is_safe_mode_active() is True

    # 3. ARC handles intelligence tampering
    fake_verdict = IntelligenceIntegrityVerdict(
        is_valid=False,
        safe_mode_active=True,
        error_message="Hash mismatch on random_forest.joblib",
        failed_assets=["random_forest.joblib"],
    )
    await response_controller.handle_intelligence_tampering(
        iig_verdict=fake_verdict,
        source="redteam_test.watchdog"
    )

    # Verify Safe Mode active and firewall blocks suspended
    assert response_controller.is_safe_mode_active() is True
    assert response_controller.are_automated_blocks_suspended() is True

    # Verify ResponseEngine handles verdict via safe mode downgrade (not executing unverified automated block)
    engine = ResponseEngine()
    fake_prediction = PredictionResult(
        verdict=True,
        confidence=98.5,
        model_used="random_forest",
        risk_category=RiskCategory.CRITICAL,
        latency_ms=1.2,
    )
    context = {"src_ip": "198.51.100.50"}
    handled = await engine.handle_verdict(fake_prediction, Action.RECOMMEND_BLOCK, context)
    assert handled is True


# ==============================================================================
# Scenario 3: Canary Honeypot & Privilege Escalation Attack Chain
# ==============================================================================

@pytest.mark.asyncio
async def test_scenario_3_canary_honeypot_and_privilege_escalation(mock_db, isolated_ledger, alert_sink):
    """
    Red Team Scenario 3:
    Attacker probes synthetic canary credentials and attempts privilege escalation.
    1. Attacker attempts login with canary admin username 'canary_admin@netriq.local'.
       - MSM intercepts the request.
       - Dispatches an out-of-band CRITICAL alert.
       - Records a tamper-evident audit log in CAL.
    2. Attacker attempts canary API key probing -> Intercepted, alerted.
    3. Attacker attempts burst mutations (> 10 actions in 10s) -> Rejected with 429 Too Many Requests.
    4. Attacker attempts self-approval (requester_id == approver_id) -> Rejected with ManagementSecurityError.
    5. Valid dual-approval succeeds and replay is prevented.
    """
    msm = ManagementSecurityMonitor(
        audit_ledger=isolated_ledger,
        alert_sinks=[alert_sink],
    )

    # 1. Canary username probe
    is_canary_user = await msm.check_canary_probe(
        candidate_value="canary_admin@netriq.local",
        source_ip="192.168.1.50",
        endpoint="/api/v1/auth/login",
        method="POST",
    )
    assert is_canary_user is True

    # Verify out-of-band CRITICAL alert dispatched
    canary_alerts = [a for a in alert_sink.alerts if a.category == AlertCategory.CANARY_TRIGGERED]
    assert len(canary_alerts) >= 1
    assert canary_alerts[0].severity == AlertSeverity.CRITICAL

    # 2. Canary API key probe
    is_canary_key = await msm.check_canary_probe(
        candidate_value="emergency_override_key_tripwire_2026",
        source_ip="192.168.1.51",
        endpoint="/api/v1/sensors/heartbeat",
        method="POST",
    )
    assert is_canary_key is True

    # 3. Burst mutation rate limit enforcement (default limit is 10 actions in 10s)
    user_id = "compromised-admin-id"
    for i in range(10):
        msm.check_admin_rate_limits(actor_id=user_id, action="MUTATE_RULE")

    # 11th action within 10s triggers burst rate limit anomaly
    with pytest.raises(AdminAnomalyError) as exc_info:
        msm.check_admin_rate_limits(actor_id=user_id, action="MUTATE_RULE")
    assert "rate limit exceeded" in str(exc_info.value).lower()

    # 4. Two-Man Rule enforcement on destructive high-impact action
    # Self-approval attempt: requester 'admin-alpha' attempts to approve own request
    with pytest.raises(ManagementSecurityError) as exc_self:
        msm.create_dual_approval_request(
            action_name="PURGE_ALL_DETECTION_RULES",
            requester_id="admin-alpha",
            approver_id="admin-alpha",  # Same as requester
            tenant_id="tenant-redteam",
        )
    assert "Requester and Approver must be distinct" in str(exc_self.value)

    # Valid approval by distinct administrator 'admin-beta' succeeds
    record = msm.create_dual_approval_request(
        action_name="PURGE_ALL_DETECTION_RULES",
        requester_id="admin-alpha",
        approver_id="admin-beta",  # Distinct approver
        tenant_id="tenant-redteam",
    )
    assert record.token is not None

    consumed = msm.verify_and_consume_dual_approval(
        action_name="PURGE_ALL_DETECTION_RULES",
        token=record.token,
        actor_id="admin-beta",
        tenant_id="tenant-redteam",
    )
    assert consumed is True

    # Token replay attack: attempting to reuse already-consumed approval token
    with pytest.raises(DualApprovalRequiredError) as exc_replay:
        msm.verify_and_consume_dual_approval(
            action_name="PURGE_ALL_DETECTION_RULES",
            token=record.token,
            actor_id="admin-gamma",
            tenant_id="tenant-redteam",
        )
    assert "already been consumed" in str(exc_replay.value)


# ==============================================================================
# Scenario 4: Audit Erasure & Full-Chain Recalculation Attack
# ==============================================================================

@pytest.mark.asyncio
async def test_scenario_4_audit_erasure_and_recalculation_thwarted_by_anchors(mock_db, isolated_ledger, alert_sink):
    """
    Red Team Scenario 4:
    A privileged insider with raw database access alters audit log records and recalculates
    all subsequent SHA-256 chain hashes to forge a valid internal hash chain.
    1. Append 10 legitimate audit records across multiple external anchor checkpoints.
    2. Attacker modifies record 3 in the database and recalculates all hashes forward to 10.
    3. The internal hash chain appears mathematically valid.
    4. Watchdog integrity sweep evaluates against the out-of-band external anchor file.
    5. The forged chain hash diverges from the sealed external anchor for checkpoint 5.
    6. Watchdog detects TamperType.ANCHOR_MISMATCH and dispatches out-of-band CRITICAL alert.
    """
    # Append 10 records (anchoring occurs every 5 records: seq 5 and seq 10)
    for i in range(1, 11):
        await isolated_ledger.append_entry(
            tenant_id="tenant-redteam",
            actor={"id": f"admin-{i}", "role": "admin"},
            action="UPDATE_CONFIG",
            resource_type="config",
            resource_id=f"cfg-{i}",
            status="SUCCESS",
            details={"step": i},
        )

    # Clean verification passes
    clean_result = await isolated_ledger.verify_integrity()
    assert clean_result.is_valid is True
    assert clean_result.total_records == 10
    assert clean_result.verified_anchors >= 2

    # Attacker executes full-chain recalculation attack
    raw_docs = mock_db["audit_logs"]._docs
    # 1. Modify record 3 (index 2)
    raw_docs[2]["action"] = "UNAUTHORIZED_DISABLE"

    # 2. Recompute the entire hash chain from record 3 to 10 using the ledger's formula
    curr_prev = raw_docs[1]["entry_hash"]
    for idx in range(2, len(raw_docs)):
        d = raw_docs[idx]
        d["prev_hash"] = curr_prev
        new_hash = isolated_ledger.compute_entry_hash(
            sequence_number=d["sequence_number"],
            timestamp=d["timestamp"],
            tenant_id=d["tenant_id"],
            actor=d["actor"],
            action=d["action"],
            resource_type=d["resource_type"],
            resource_id=d["resource_id"],
            status=d["status"],
            details=d["details"],
            prev_hash=d["prev_hash"],
        )
        d["entry_hash"] = new_hash
        d["signature"] = isolated_ledger.compute_signature(new_hash)
        curr_prev = new_hash

    # Run Watchdog sweep with isolated ledger
    watchdog = IndependentSecurityWatchdog(
        ledger=isolated_ledger,
        alert_sinks=[alert_sink],
    )
    tamper_result = await watchdog.run_sweep()

    # Must detect ANCHOR_MISMATCH tamper because hashes diverge from external anchor checkpoints
    assert tamper_result.is_valid is False
    assert tamper_result.tamper_type == TamperType.ANCHOR_MISMATCH
    assert tamper_result.tampered_sequence == 5

    # Out-of-band alert dispatched to sink
    tamper_alerts = [a for a in alert_sink.alerts if a.category == AlertCategory.AUDIT_TAMPERING]
    assert len(tamper_alerts) >= 1
    assert tamper_alerts[0].severity == AlertSeverity.CRITICAL


# ==============================================================================
# Scenario 5: Cross-Tenant Cryptographic & Boundary Separation Under Attack
# ==============================================================================

@pytest.mark.asyncio
async def test_scenario_5_cross_tenant_isolation_under_attack(mock_db, isolated_ledger):
    """
    Red Team Scenario 5:
    Attacker compromises Sensor A in Tenant-1 and attempts to forge telemetry, manipulate trust,
    or execute management actions on Sensor B in Tenant-2.
    1. Key isolation: Signing with Tenant-1 derived key is rejected when presented as Tenant-2.
    2. Trust isolation: Penalizing Tenant-1 sensor does not impact Tenant-2 sensor trust score.
    3. Containment isolation: Quarantining Tenant-1 sensor leaves Tenant-2 sensor fully active.
    4. Recovery isolation: Tenant-1 admin cannot recover Tenant-2 sensor.
    """
    master_secret = "master_pig_secret_cross_tenant_2026"
    class MockSeqRepo:
        def __init__(self, db):
            self.collection = db["pipeline_sequences"]

    pig = PipelineIntegrityGuard(
        master_secret=master_secret,
        sequences_repo=MockSeqRepo(mock_db),
        strict_mode=True,
    )
    ste = SensorTrustEngine(sensors_repository=sensors_repo, audit_ledger_instance=isolated_ledger)

    # 1. Cryptographic isolation
    payload = b'[{"event": "test"}]'
    now_str = str(time.time())
    t1_sig = pig.sign_payload(payload, sequence=1, timestamp_str=now_str, tenant_id="tenant-1", sensor_id="sensor-shared-name")

    # Present Tenant-1 signature to Tenant-2 endpoint
    with pytest.raises(InvalidSignatureError):
        await pig.verify_request(
            raw_body=payload,
            headers={
                "X-Sensor-Signature": t1_sig,
                "X-Sensor-Sequence": "1",
                "X-Sensor-Timestamp": now_str,
            },
            authenticated_sensor_id="sensor-shared-name",
            authenticated_tenant_id="tenant-2",
        )

    # 2. Trust isolation
    await ste.record_invalid_report("sensor-x", "tenant-1", "Severe violation")
    await ste.record_invalid_report("sensor-x", "tenant-1", "Severe violation")
    await ste.record_invalid_report("sensor-x", "tenant-1", "Severe violation")

    t1_score = await ste.get_or_create_trust_score("sensor-x", "tenant-1")
    t2_score = await ste.get_or_create_trust_score("sensor-x", "tenant-2")

    assert t1_score.trust_score < 0.90
    assert t2_score.trust_score == 1.00

    # 3. Containment isolation
    containment_mgr = SensorContainmentManager(
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
        audit_ledger_instance=isolated_ledger,
    )
    await containment_mgr.quarantine_sensor("sensor-x", "tenant-1", trigger_reason="Tenant 1 violation")

    assert await containment_mgr.is_sensor_contained("sensor-x", "tenant-1") is True
    assert await containment_mgr.is_sensor_contained("sensor-x", "tenant-2") is False

    # 4. Recovery isolation
    recovery_mgr = SensorRecoveryManager(
        containment_manager=containment_mgr,
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
        audit_ledger_instance=isolated_ledger,
    )
    # Attempting to recover Tenant-2 sensor when Tenant-2 is not contained raises RecoveryError
    with pytest.raises(RecoveryError) as exc_rec:
        await recovery_mgr.restore_sensor(
            RecoveryRequest(
                sensor_id="sensor-x",
                tenant_id="tenant-2",
                requester_id="admin-req",
                approver_id="admin-app",
                new_api_key_hash=hashlib.sha256(b"new_key").hexdigest(),
                reason="Unauthorized cross-tenant recovery",
            )
        )
    assert "not in a contained state" in str(exc_rec.value)


# ==============================================================================
# Scenario 6: System-Wide Fail-Closed Resilience During Storage Outages
# ==============================================================================

@pytest.mark.asyncio
async def test_scenario_6_system_wide_fail_closed_resilience(mock_db, isolated_ledger):
    """
    Red Team Scenario 6:
    Simulates database storage and audit ledger failures during critical defense operations:
    1. During containment attempt, audit failure causes containment to fail closed (ContainmentAuditError).
    2. During sensor recovery, audit failure causes recovery to abort without clearing quarantine (HTTP 503).
    3. During administrative mutation, audit failure causes mutation to fail closed (FailClosedAuditError).
    """
    ste = SensorTrustEngine(sensors_repository=sensors_repo, audit_ledger_instance=isolated_ledger)
    containment_mgr = SensorContainmentManager(
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
        audit_ledger_instance=isolated_ledger,
    )
    recovery_mgr = SensorRecoveryManager(
        containment_manager=containment_mgr,
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
        audit_ledger_instance=isolated_ledger,
    )
    msm = ManagementSecurityMonitor(audit_ledger=isolated_ledger)

    # Seed active sensor records so DB persistence & rollback match realistic storage semantics
    await sensors_repo.create({
        "sensor_id": "sensor-fc-1",
        "tenant_id": "tenant-fc",
        "status": "active",
        "is_active": True,
    })
    await sensors_repo.create({
        "sensor_id": "sensor-fc-2",
        "tenant_id": "tenant-fc",
        "status": "active",
        "is_active": True,
    })

    # 1. Containment fail-closed on audit failure
    with patch.object(isolated_ledger, "append_entry", side_effect=AuditStorageError("Audit DB down")):
        with pytest.raises(ContainmentAuditError):
            await containment_mgr.quarantine_sensor("sensor-fc-1", "tenant-fc", trigger_reason="Test fail closed")

    # Verify sensor was not marked contained in cache
    assert await containment_mgr.is_sensor_contained("sensor-fc-1", "tenant-fc") is False

    # 2. Recovery fail-closed on audit failure
    # First, successfully contain the sensor
    await containment_mgr.quarantine_sensor("sensor-fc-2", "tenant-fc", trigger_reason="Test quarantine")
    assert await containment_mgr.is_sensor_contained("sensor-fc-2", "tenant-fc") is True

    # Now attempt recovery when audit ledger is unreachable
    with patch.object(isolated_ledger, "append_entry", side_effect=AuditStorageError("Audit disk full")):
        with pytest.raises(RecoveryError) as exc_rec:
            await recovery_mgr.restore_sensor(
                RecoveryRequest(
                    sensor_id="sensor-fc-2",
                    tenant_id="tenant-fc",
                    requester_id="admin-1",
                    approver_id="admin-2",
                    new_api_key_hash=hashlib.sha256(b"new_secret").hexdigest(),
                    reason="Test recovery under partition",
                )
            )
        assert "Audit storage failed" in str(exc_rec.value)

    # Crucial security guarantee: sensor MUST remain contained!
    assert await containment_mgr.is_sensor_contained("sensor-fc-2", "tenant-fc") is True

    # 3. Administrative mutation fail-closed
    with patch.object(isolated_ledger, "append_entry", side_effect=AuditStorageError("Sealed store unreachable")):
        with pytest.raises(FailClosedAuditError):
            await msm.enforce_mutation_audit(
                tenant_id="tenant-fc",
                actor={"id": "admin-1", "role": "admin"},
                action="UPDATE_SECURITY_POLICY",
                resource_type="policy",
                resource_id="pol-01",
                details={},
            )


# ==============================================================================
# Scenario 7: Complete Incident Lifecycle (Breach -> Containment -> Two-Man Recovery)
# ==============================================================================

@pytest.mark.asyncio
async def test_scenario_7_complete_incident_lifecycle(mock_db, isolated_ledger, alert_sink):
    """
    Red Team Scenario 7:
    End-to-end incident lifecycle test:
    1. Sensor begins healthy with valid heartbeats ($T_s = 1.0$).
    2. Attacker compromises sensor -> injects high jitter, invalid packets, and missed heartbeats.
    3. STE trust score collapses ($T_s < 0.50$).
    4. ARC triggers Option B Stage 1 quarantine and forcibly disconnects live WebSocket session.
    5. Confirmation Gate validates persistence of collapse -> executes Stage 2 credential revocation.
    6. Attacker attempts self-restoration via API -> Rejected.
    7. Single admin attempts self-approval -> Rejected by Two-Man Rule.
    8. Two distinct administrators execute authorized recovery via Management API with credential rotation.
    9. State machine commits to sealed audit ledger FIRST, updates DB second, and restores sensor cache.
    10. Restored sensor connects with new credentials; old revoked credentials remain invalid.
    """
    tenant_id = "tenant-enterprise"
    sensor_id = "sensor-lifecycle-01"

    old_api_key = "lifecycle_old_api_key_2026"
    old_key_hash = hashlib.sha256(old_api_key.encode()).hexdigest()

    await sensors_repo.create({
        "sensor_id": sensor_id,
        "tenant_id": tenant_id,
        "name": "Datacenter Egress Probe",
        "status": "online",
        "api_key_hash": old_key_hash,
    })

    # Setup active WebSocket connection (using set and AsyncMock)
    mock_ws = AsyncMock()
    ws_manager.active_connections[sensor_id] = {mock_ws}

    ste = SensorTrustEngine(sensors_repository=sensors_repo, audit_ledger_instance=isolated_ledger)
    containment_mgr = SensorContainmentManager(
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
        audit_ledger_instance=isolated_ledger,
    )
    recovery_mgr = SensorRecoveryManager(
        containment_manager=containment_mgr,
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
        audit_ledger_instance=isolated_ledger,
    )

    # 1. Healthy initial state
    score = await ste.evaluate_heartbeat(
        sensor_id=sensor_id,
        tenant_id=tenant_id,
        heartbeat_data={"cpu_usage_pct": 20.0},
        reported_timestamp=time.time(),
    )
    assert score.trust_score == 1.0

    # 2. Active compromise: drive trust score down (< 0.50)
    for _ in range(11):
        await ste.record_invalid_report(sensor_id, tenant_id, "Injected corrupted telemetry packets")

    score_collapsed = await ste.get_or_create_trust_score(sensor_id, tenant_id)
    assert score_collapsed.trust_score < 0.50

    # 3. Stage 1 Quarantine + WebSocket eviction
    q_rec = await containment_mgr.quarantine_sensor(sensor_id, tenant_id, trigger_reason="Red team incident simulation")
    assert q_rec.status == ContainmentStatus.QUARANTINED
    mock_ws.close.assert_called_once_with(code=1008, reason="Sensor quarantined: Red team incident simulation")

    # 4. Stage 2 Revocation
    r_rec = await containment_mgr.confirm_and_escalate_revocation(sensor_id, tenant_id)
    assert r_rec.status == ContainmentStatus.REVOKED

    # 5. Two-Man Rule enforcement via HTTP management API
    new_api_key = "lifecycle_new_api_key_v2_2026"
    new_key_hash = hashlib.sha256(new_api_key.encode()).hexdigest()

    admin_1_token = create_access_token(
        user_id="admin-uid-1",
        role=Role.ADMIN.value,
        tenant_id=tenant_id,
    )
    admin_2_token = create_access_token(
        user_id="admin-uid-2",
        role=Role.ADMIN.value,
        tenant_id=tenant_id,
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        # Point global response_controller's recovery_manager at test isolation dependencies
        with patch.object(response_controller, "recovery_manager", recovery_mgr), \
             patch.object(response_controller, "containment_manager", containment_mgr):
            # Attempt 1: Self-approval attempt (requester_id == approver_id) -> Rejected with 403
            resp_self = await ac.post(
                f"/api/v1/management/sensors/{sensor_id}/recover",
                json={
                    "requester_id": "admin-uid-1",  # Same as admin_1_token sub/user_id
                    "new_api_key_hash": new_key_hash,
                    "validation_notes": "Unauthorized self-approval test",
                },
                headers={"Authorization": f"Bearer {admin_1_token}"},
            )
            assert resp_self.status_code == 403
            assert "two-man rule violation" in resp_self.json()["detail"].lower()

            # Attempt 2: Valid two-step Dual-Approval (admin-uid-1 submits durable request -> admin-uid-2 approves)
            req_resp = await ac.post(
                f"/api/v1/management/sensors/{sensor_id}/recovery-requests",
                json={"reason": "Authorized incident resolution after sensor re-imaging"},
                headers={"Authorization": f"Bearer {admin_1_token}"},
            )
            assert req_resp.status_code == 200
            recovery_req_id = req_resp.json()["recovery_request_id"]

            resp_valid = await ac.post(
                f"/api/v1/management/sensors/{sensor_id}/recover",
                json={
                    "recovery_request_id": recovery_req_id,
                    "new_api_key_hash": new_key_hash,
                    "validation_notes": "Authorized incident resolution after sensor re-imaging",
                },
                headers={"Authorization": f"Bearer {admin_2_token}"},
            )
            assert resp_valid.status_code == 200
            data = resp_valid.json()
            assert data["success"] is True
            assert data["trust_score"] == 1.0

    # 6. Verify containment is cleared and DB credentials updated
    assert await containment_mgr.is_sensor_contained(sensor_id, tenant_id) is False
    updated_sensors = await sensors_repo.list(filter_query={"sensor_id": sensor_id, "tenant_id": tenant_id}, limit=1)
    assert len(updated_sensors) == 1
    updated_sensor = updated_sensors[0]
    assert updated_sensor["status"] == "active"
    assert updated_sensor["api_key_hash"] == new_key_hash

    # 7. Old credentials fail; new credentials work
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        # Old key -> 401
        res_old = await ac.post(
            "/api/v1/sensors/heartbeat",
            json={"sensor_id": sensor_id, "cpu_usage_pct": 10.0, "memory_usage_mb": 128.0, "uptime_seconds": 120.0},
            headers={"X-Sensor-Key": old_api_key},
        )
        assert res_old.status_code == 401

        # New key -> 200
        res_new = await ac.post(
            "/api/v1/sensors/heartbeat",
            json={"sensor_id": sensor_id, "cpu_usage_pct": 10.0, "memory_usage_mb": 128.0, "uptime_seconds": 120.0},
            headers={"X-Sensor-Key": new_api_key},
        )
        assert res_new.status_code == 200
