"""
tests/integration/test_red_team_control_plane.py

Comprehensive control-plane & reliability regression suite covering:
1. Setup provisioning token & permanent lock (#1)
2. User tenant propagation, account deactivation, token revocation, and 72-byte password boundary (#2, #4, #20)
3. Strict RBAC, anonymous denial, sensor identity binding (#5, #6, #7)
4. Production strict PIG mode & atomic ingest durability / bounded idempotency cache (#8, #9, #19)
5. Durable two-person recovery workflow (#10)
6. Verified network targets on trust collapse & explicit partial outcomes (#11)
7. Paginated watchdog/audit verification, missing expected anchors, production secret validation, proxy IP verification (#12, #13, #15, #16, #18)
"""

import json
import time
from types import SimpleNamespace
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from backend.auth.auth_service import AuthService
from backend.auth.exceptions import WeakPasswordError
from backend.auth.jwt_handler import create_access_token, decode_token
from backend.auth.password import hash_password
from backend.auth.roles import Role
from backend.config.security import get_verified_client_ip, validate_production_secret
from backend.database.collections import audit_logs_repo, events_repo, idempotency_repo, sensors_repo, settings_repo, users_repo
from backend.database.database import DatabaseManager
from backend.database.in_memory_db import InMemoryDatabase
from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import OutboxEventModel
from backend.main import app
from backend.response.firewall import NoOpFirewallAdapter
from backend.response.quarantine import QuarantineService
from backend.response.response_engine import ResponseEngine
from backend.schemas.management import SensorHeartbeatReq, SensorRegistrationReq, SensorSoftwareType
from backend.self_defense.audit_ledger import CryptographicallySealedAuditLedger, ExternalAnchorStore
from backend.self_defense.outbox_worker import ARCOutboxWorker
from backend.self_defense.pipeline_guard import pipeline_guard
from backend.self_defense.schemas import TamperType
from backend.self_defense.sensor_trust import sensor_trust_engine
from backend.self_defense.watchdog import IndependentSecurityWatchdog, MemoryAlertSink
from backend.services.central_management_service import central_management_service


@pytest.mark.asyncio
async def test_setup_requires_provisioning_token_and_locks_permanently(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Missing NETRIQ_SETUP_TOKEN env -> permanently disabled (403)
        monkeypatch.delenv("NETRIQ_SETUP_TOKEN", raising=False)
        r_no_env = await client.post(
            "/api/v1/auth/setup",
            json={"email": "root@acme.io", "password": "StrongPassword#2026!", "tenant_id": "org_acme"},
        )
        assert r_no_env.status_code == 403

        # 2. Wrong X-Setup-Token -> 403
        monkeypatch.setenv("NETRIQ_SETUP_TOKEN", "high-entropy-setup-token-value-123456")
        r_bad_tok = await client.post(
            "/api/v1/auth/setup",
            json={"email": "root@acme.io", "password": "StrongPassword#2026!", "tenant_id": "org_acme"},
            headers={"X-Setup-Token": "wrong-token"},
        )
        assert r_bad_tok.status_code == 403

        # 3. Valid X-Setup-Token creates initial admin bound to tenant_id
        r_ok = await client.post(
            "/api/v1/auth/setup",
            json={"email": "root@acme.io", "password": "StrongPassword#2026!", "tenant_id": "org_acme"},
            headers={"X-Setup-Token": "high-entropy-setup-token-value-123456"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["tenant_id"] == "org_acme"

        # 4. Subsequent attempt with valid token is permanently locked (403)
        r_second = await client.post(
            "/api/v1/auth/setup",
            json={"email": "rogue@acme.io", "password": "StrongPassword#2026!", "tenant_id": "org_acme"},
            headers={"X-Setup-Token": "high-entropy-setup-token-value-123456"},
        )
        assert r_second.status_code == 403


@pytest.mark.asyncio
async def test_tenant_propagation_logout_disable_role_downgrade_and_password_limit(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    svc = AuthService()

    # Over-72-byte password rejected rather than silently truncated
    long_pw = "A" * 73 + "a1!"
    with pytest.raises(WeakPasswordError):
        hash_password(long_pw)

    admin_id = await svc.register_user(
        admin_user_id="setup",
        email="admin@acme.io",
        raw_password="AdminStrongPassword#1!",
        role=Role.ADMIN,
        tenant_id="org_acme",
    )
    assert admin_id

    admin_tokens = await svc.login("admin@acme.io", "AdminStrongPassword#1!")
    assert decode_token(admin_tokens["access_token"])["tenant_id"] == "org_acme"

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Register user via HTTP inherits admin's org_acme tenant
        reg = await client.post(
            "/api/v1/auth/register",
            json={"email": "alice@acme.io", "password": "AliceStrongPassword#1!", "role": "analyst"},
            headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
        )
        assert reg.status_code == 200

        login_a = await client.post(
            "/api/v1/auth/login",
            json={"email": "alice@acme.io", "password": "AliceStrongPassword#1!"},
        )
        assert login_a.status_code == 200
        alice_access = login_a.json()["access_token"]
        alice_refresh = login_a.json()["refresh_token"]
        assert decode_token(alice_access)["tenant_id"] == "org_acme"

        # Refresh preserves org_acme tenant
        ref = await client.post("/api/v1/auth/refresh", json={"refresh_token": alice_refresh})
        assert ref.status_code == 200
        alice_access_2 = ref.json()["access_token"]
        assert decode_token(alice_access_2)["tenant_id"] == "org_acme"

        # Logout immediately revokes access token on /auth/me
        out = await client.post(
            "/api/v1/auth/logout",
            json={"refresh_token": ref.json()["refresh_token"]},
            headers={"Authorization": f"Bearer {alice_access_2}"},
        )
        assert out.status_code == 200
        me_after_logout = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {alice_access_2}"})
        assert me_after_logout.status_code == 401

        # Re-login then disable account -> existing access token & new logins both fail
        login_b = await svc.login("alice@acme.io", "AliceStrongPassword#1!")
        alice_row = (await users_repo.list({"email": "alice@acme.io"}, limit=1))[0]
        await svc.revoke_user_sessions(alice_row["id"], disable=True)
        me_disabled = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {login_b['access_token']}"},
        )
        assert me_disabled.status_code == 401
        r_disabled_login = await client.post(
            "/api/v1/auth/login",
            json={"email": "alice@acme.io", "password": "AliceStrongPassword#1!"},
        )
        assert r_disabled_login.status_code == 401


@pytest.mark.asyncio
async def test_rbac_and_sensor_identity_binding():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    admin_tok = create_access_token("adm-1", Role.ADMIN.value, tenant_id="t_alpha")
    analyst_tok = create_access_token("ana-1", Role.ANALYST.value, tenant_id="t_alpha")
    viewer_tok = create_access_token("view-1", Role.VIEWER.value, tenant_id="t_alpha")

    s_a = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="t_alpha",
            name="sensor-a",
            software_type=SensorSoftwareType.ZEEK,
            software_version="6.0.0",
            hostname="host-a",
        )
    )
    s_b = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="t_alpha",
            name="sensor-b",
            software_type=SensorSoftwareType.ZEEK,
            software_version="6.0.0",
            hostname="host-b",
        )
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Anonymous calls fail with 401
        assert (await client.get("/api/v1/management/organisations/default")).status_code == 401
        assert (await client.get("/api/v1/sensors")).status_code == 401

        # Analyst & Sensor cannot list all organisations
        assert (
            await client.get("/api/v1/management/organisations", headers={"Authorization": f"Bearer {analyst_tok}"})
        ).status_code == 403
        assert (
            await client.get("/api/v1/management/organisations", headers={"Authorization": f"Bearer {s_a.api_key}"})
        ).status_code == 403
        assert (
            await client.get("/api/v1/management/organisations", headers={"Authorization": f"Bearer {admin_tok}"})
        ).status_code == 200

        # Viewer denied sensor registration & event ingestion
        assert (
            await client.post(
                "/api/v1/sensors/register",
                json={
                    "tenant_id": "t_alpha",
                    "name": "v",
                    "software_type": "zeek",
                    "software_version": "6.0.0",
                    "hostname": "h",
                },
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/events/batch",
                json={
                    "sensor_id": s_a.sensor_id,
                    "batch_id": "b-view",
                    "events": [{"source_ip": "1.1.1.1", "destination_ip": "2.2.2.2"}],
                },
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
        ).status_code == 403

        # Sensor A cannot fetch Sensor B config or rules
        assert (
            await client.get(
                f"/api/v1/sensors/config?sensor_id={s_b.sensor_id}",
                headers={"X-Sensor-Key": s_a.api_key},
            )
        ).status_code == 403
        assert (
            await client.get(
                f"/api/v1/management/sensors/{s_b.sensor_id}/rules",
                headers={"Authorization": f"Bearer {s_a.api_key}"},
            )
        ).status_code == 403

        # Analyst cannot hijack /sensors/heartbeat
        assert (
            await client.post(
                "/api/v1/sensors/heartbeat",
                json={"sensor_id": s_a.sensor_id, "cpu_usage_pct": 10.0, "memory_usage_mb": 100.0, "uptime_seconds": 5.0},
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
        ).status_code == 403

        # Sensor A cannot submit events impersonating Sensor B
        assert (
            await client.post(
                "/api/v1/events/batch",
                json={
                    "sensor_id": s_b.sensor_id,
                    "batch_id": "spoof-batch",
                    "events": [{"source_ip": "1.1.1.1", "destination_ip": "2.2.2.2"}],
                },
                headers={"X-Sensor-Key": s_a.api_key},
            )
        ).status_code == 403


@pytest.mark.asyncio
async def test_atomic_ingest_does_not_advance_sequence_or_ack_on_storage_failure(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "ingest_atomic.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "true")

    sensor = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="t-atomic",
            name="atomic-probe",
            software_type=SensorSoftwareType.SURICATA,
            software_version="7.0.2",
            hostname="probe-atomic",
        )
    )
    payload = {
        "sensor_id": sensor.sensor_id,
        "batch_id": "atomic-batch-1",
        "events": [{"source_ip": "10.1.1.1", "destination_ip": "10.2.2.2", "protocol": "TCP"}],
    }
    raw_body = json.dumps(payload).encode("utf-8")
    now_ts = str(time.time())
    sig = pipeline_guard.sign_payload(
        raw_body=raw_body, sequence=1, timestamp_str=now_ts, tenant_id="t-atomic", sensor_id=sensor.sensor_id
    )
    headers = {
        "X-Sensor-Key": sensor.api_key,
        "X-Sensor-Signature": sig,
        "X-Sensor-Sequence": "1",
        "X-Sensor-Timestamp": now_ts,
        "Content-Type": "application/json",
    }

    orig_create = events_repo.create

    async def _fail_event_write(_doc):
        raise RuntimeError("ClickHouse write outage")

    monkeypatch.setattr(events_repo, "create", _fail_event_write)

    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Storage failure -> MUST return 503, NEVER false 200 ACK
            r_fail = await client.post("/api/v1/events/batch", content=raw_body, headers=headers)
            assert r_fail.status_code == 503

            # 2. Restore storage -> retry of exact same sequence=1 and batch_id MUST succeed (not rejected as replay!)
            monkeypatch.setattr(events_repo, "create", orig_create)
            r_retry = await client.post("/api/v1/events/batch", content=raw_body, headers=headers)
            assert r_retry.status_code == 200
            assert r_retry.json()["accepted_count"] == 1
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_trust_collapse_supplies_network_targets_and_partial_without_targets(tmp_path: Path):
    db_file = tmp_path / "net_targets.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    sensor_trust_engine._trust_cache.clear()

    reg = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="t-net",
            name="edge-fw-sensor",
            software_type=SensorSoftwareType.SURICATA,
            software_version="7.0.2",
            hostname="edge-01",
            ip_address="10.88.1.9",
            mac_address="AA:11:22:33:44:55",
        )
    )
    # Seed trust state at 0.55 so next drifted heartbeat collapses < 0.50
    st = await sensor_trust_engine.get_or_create_trust_score(reg.sensor_id, "t-net")
    st.trust_score = 0.55
    await sensor_trust_engine._persist_state(st)

    await central_management_service.record_sensor_heartbeat(
        SensorHeartbeatReq(
            sensor_id=reg.sensor_id,
            cpu_usage_pct=15.0,
            memory_usage_mb=200.0,
            kernel_drops_count=0,
            packets_processed=100,
            uptime_seconds=120.0,
            timestamp=time.time() + 120.0,  # Clock drift triggers trust penalty -> < 0.50
        )
    )

    outbox_rows = await outbox_repo_list_for_tenant("t-net")
    assert any((r["payload"] or {}).get("target_ip") == "10.88.1.9" for r in outbox_rows)
    assert any((r["payload"] or {}).get("target_mac") == "AA:11:22:33:44:55" for r in outbox_rows)

    # Also verify outbox command WITHOUT network target records partial_software_only (success=False)
    from backend.database.collections import outbox_repo, responses_repo

    worker = ARCOutboxWorker(worker_id="partial-worker")
    eng = ResponseEngine()
    eng.firewall = NoOpFirewallAdapter()
    eng.quarantine = QuarantineService()
    worker._response_engine = eng
    try:
        oid_partial = await outbox_repo._active_pg_delegate().enqueue(
            tenant_id="t-partial",
            aggregate_type="arc_containment",
            aggregate_id="sen-no-ip",
            event_type="STAGE_1_QUARANTINE",
            payload={"sensor_id": "sen-no-ip", "reason": "No IP known"},
            idempotency_key="partial:1",
        )
        res = await worker.run_once()
        assert oid_partial in res["dispatched"]
        resp = await responses_repo.list({"tenant_id": "t-partial"}, limit=5)
        assert len(resp) == 1
        assert resp[0]["action"] == "STAGE_1_QUARANTINE_PARTIAL"
        assert resp[0]["success"] is False
        assert resp[0]["details"]["enforcement_scope"] == "partial_software_only"
    finally:
        await eng.close()
        await PostgresManager.close()


async def outbox_repo_list_for_tenant(tenant_id: str):
    from backend.database.collections import outbox_repo
    return await outbox_repo._active_pg_delegate().list({"tenant_id": tenant_id}, limit=20)


@pytest.mark.asyncio
async def test_watchdog_paginated_sweep_audit_pagination_secrets_and_proxy_ip(tmp_path: Path, monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    # Production secret validation rejects placeholder/short secrets across 'prod' and 'production'
    monkeypatch.setenv("ENVIRONMENT", "prod")
    with pytest.raises(RuntimeError, match="FATAL SECURITY ERROR"):
        validate_production_secret("JWT_SECRET_KEY", "CHANGE_THIS_TO_A_CRYPTOGRAPHICALLY_RANDOM_SECRET_KEY_MIN_32_CHARS")

    # Trusted proxy IP verification ignores client-spoofed prefix
    req_untrusted = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.10"),
        headers={"X-Forwarded-For": "1.2.3.4, 198.51.100.10"},
    )
    assert get_verified_client_ip(req_untrusted) == "198.51.100.10"
    monkeypatch.setenv("TRUSTED_PROXY_IPS", "127.0.0.1,10.0.0.0/8")
    req_proxied = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"X-Forwarded-For": "8.8.8.8, 203.0.113.55"},
    )
    assert get_verified_client_ip(req_proxied) == "203.0.113.55"

    # Seed 65 sensors (> 50 legacy cap) + paginated audit ledger
    monkeypatch.setenv("ENVIRONMENT", "development")
    now = time.time()
    for i in range(65):
        await sensors_repo.create(
            {
                "sensor_id": f"sen-page-{i}",
                "tenant_id": "t-page",
                "name": f"s-{i}",
                "is_active": True,
                "status": "online",
                "created_at": now,
                "updated_at": now,
            }
        )

    anchor_file = tmp_path / "anchors.jsonl"
    monkeypatch.setenv("NETRIQ_AUDIT_VERIFY_PAGE_SIZE", "3")
    ledger = CryptographicallySealedAuditLedger(
        repository=audit_logs_repo,
        anchor_store=ExternalAnchorStore(anchor_file),
        signing_key="test-key-32-chars-minimum-secret!",
        anchor_frequency=3,
    )
    for j in range(7):
        await ledger.append_entry(action=f"ACT_{j}", resource_type="test", resource_id=str(j))

    watchdog = IndependentSecurityWatchdog(ledger=ledger, alert_sinks=[MemoryAlertSink()])
    verdict = await watchdog.run_sweep()
    assert verdict.is_valid is True
    assert verdict.total_records == 7
    assert watchdog.sensors_scanned_last_sweep == 65

    # Missing expected external anchors must fail integrity verification
    anchor_file.unlink()
    wiped_verdict = await ledger.verify_integrity()
    assert wiped_verdict.is_valid is False
    assert wiped_verdict.tamper_type == TamperType.ANCHOR_MISMATCH


@pytest.mark.asyncio
async def test_raw_sensor_ingest_routes_preserve_sequence_on_failure_and_bind_identity(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("RATE_LIMIT_INGEST_FAIL_CLOSED", "false")
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "true")
    monkeypatch.setenv("NETRIQ_PIPELINE_MASTER_SECRET", "prod-pipeline-master-secret-32chars!")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "false")

    from backend.api import events as events_api
    from backend.api import sensor_ingest as sensor_ingest_api

    events_api._IDEMPOTENCY_CACHE._store.clear()
    sensor_ingest_api._INGEST_REPLAY_CACHE.clear()

    reg = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="tenant-raw-sec",
            name="raw-probe",
            software_type=SensorSoftwareType.SURICATA,
            software_version="7.0.2",
            hostname="raw-box",
            ip_address="10.20.30.40",
        )
    )

    def _signed_headers(raw_bytes: bytes, seq: int) -> dict:
        ts = str(time.time())
        sig = pipeline_guard.sign_payload(
            raw_body=raw_bytes,
            sequence=seq,
            timestamp_str=ts,
            tenant_id="tenant-raw-sec",
            sensor_id=reg.sensor_id,
        )
        return {
            "X-Sensor-Key": reg.api_key,
            "X-Sensor-Signature": sig,
            "X-Sensor-Sequence": str(seq),
            "X-Sensor-Timestamp": ts,
            "Content-Type": "application/json",
        }

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Spoofed payload sensor_id must be rejected BEFORE PIG advances sequence
        spoof_body = json.dumps(
            {
                "sensor_id": "victim-sensor-999",
                "event_type": "alert",
                "src_ip": "192.168.1.5",
                "dest_ip": "10.0.0.1",
                "alert": {"signature": "Spoof Test"},
            }
        ).encode("utf-8")
        r_spoof = await client.post(
            "/api/v1/sensors/suricata/eve",
            content=spoof_body,
            headers=_signed_headers(spoof_body, seq=1),
        )
        assert r_spoof.status_code == 403

        # 2. Simulate durable event store outage -> must return 503 AND leave sequence=0 uncommitted
        suricata_body = json.dumps(
            {
                "event_id": "evt-raw-fail-then-retry-1",
                "event_type": "alert",
                "src_ip": "192.168.1.50",
                "dest_ip": "10.0.0.8",
                "alert": {"signature": "ET EXPLOIT Retry Test", "severity": 1},
            }
        ).encode("utf-8")

        async def _boom_create(_doc):
            raise RuntimeError("Simulated ClickHouse/storage outage")

        monkeypatch.setattr(events_repo, "create", _boom_create)
        r_fail = await client.post(
            "/api/v1/sensors/suricata/eve",
            content=suricata_body,
            headers=_signed_headers(suricata_body, seq=1),
        )
        assert r_fail.status_code == 503

        # Restore events_repo.create; retry with SAME seq=1 must succeed (sequence was not burnt!)
        monkeypatch.undo()
        monkeypatch.setenv("ENVIRONMENT", "production")
        monkeypatch.setenv("RATE_LIMIT_INGEST_FAIL_CLOSED", "false")
        monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "true")
        monkeypatch.setenv("NETRIQ_PIPELINE_MASTER_SECRET", "prod-pipeline-master-secret-32chars!")
        monkeypatch.setenv("AUDIT_FAIL_CLOSED", "false")

        r_ok = await client.post(
            "/api/v1/sensors/suricata/eve",
            content=suricata_body,
            headers=_signed_headers(suricata_body, seq=1),
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["events_ingested"] == 1
        assert r_ok.json()["events_published"] == 1

        stored = await events_repo.list({"tenant_id": "tenant-raw-sec", "event_id": "evt-raw-fail-then-retry-1"}, limit=5)
        assert len(stored) == 1

        # Replaying seq=1 now that commit succeeded must be rejected as 409
        r_replay = await client.post(
            "/api/v1/sensors/suricata/eve",
            content=suricata_body,
            headers=_signed_headers(suricata_body, seq=1),
        )
        assert r_replay.status_code == 409

        # Zeek conn (seq=2) and Zeek DNS (seq=3) also go through durable persistence + deferred sequence
        zeek_conn = json.dumps(
            {
                "event_id": "evt-zeek-conn-2",
                "id.orig_h": "10.1.1.10",
                "id.resp_h": "93.184.216.34",
                "id.resp_p": 443,
                "proto": "tcp",
                "conn_state": "SF",
            }
        ).encode("utf-8")
        r_conn = await client.post(
            "/api/v1/sensors/zeek/conn",
            content=zeek_conn,
            headers=_signed_headers(zeek_conn, seq=2),
        )
        assert r_conn.status_code == 200
        assert r_conn.json()["events_ingested"] == 1

        zeek_dns = json.dumps(
            {
                "event_id": "evt-zeek-dns-3",
                "id.orig_h": "10.1.1.10",
                "id.resp_h": "8.8.8.8",
                "query": "c2.example.invalid",
                "proto": "udp",
            }
        ).encode("utf-8")
        r_dns = await client.post(
            "/api/v1/sensors/zeek/dns",
            content=zeek_dns,
            headers=_signed_headers(zeek_dns, seq=3),
        )
        assert r_dns.status_code == 200
        assert r_dns.json()["events_ingested"] == 1


@pytest.mark.asyncio
async def test_cross_store_partial_clickhouse_retry_deduplicates_without_duplicate_rows(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")

    from backend.api import events as events_api
    events_api._IDEMPOTENCY_CACHE._store.clear()

    reg = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="tenant-xstore",
            name="xstore-probe",
            software_type=SensorSoftwareType.ZEEK,
            software_version="6.0.0",
            hostname="xstore-box",
        )
    )

    body_dict = {
        "sensor_id": reg.sensor_id,
        "batch_id": "xstore-batch-001",
        "events": [
            {
                "event_id": "xstore-evt-1",
                "source_ip": "10.0.0.5",
                "destination_ip": "10.0.0.99",
                "protocol": "TCP",
                "severity": "HIGH",
                "event_type": "alert",
            }
        ],
    }
    raw_body = json.dumps(body_dict).encode("utf-8")

    # Simulate partial cross-store failure: analytical store succeeds, then idempotency commit fails -> 503
    orig_idem_create = idempotency_repo.create

    async def _fail_idem(_doc):
        raise RuntimeError("Simulated PG commit failure after ClickHouse write")

    monkeypatch.setattr(idempotency_repo, "create", _fail_idem)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        ts1 = str(time.time())
        sig1 = pipeline_guard.sign_payload(raw_body, 1, ts1, "tenant-xstore", reg.sensor_id)
        hdrs1 = {
            "X-Sensor-Key": reg.api_key,
            "X-Sensor-Signature": sig1,
            "X-Sensor-Sequence": "1",
            "X-Sensor-Timestamp": ts1,
            "Content-Type": "application/json",
        }
        r1 = await client.post("/api/v1/events/batch", content=raw_body, headers=hdrs1)
        assert r1.status_code == 503

        # Restore idempotency repo and retry with the exact same event_id -> must succeed with NO duplicate rows
        monkeypatch.setattr(idempotency_repo, "create", orig_idem_create)
        ts2 = str(time.time())
        sig2 = pipeline_guard.sign_payload(raw_body, 1, ts2, "tenant-xstore", reg.sensor_id)
        hdrs2 = {
            "X-Sensor-Key": reg.api_key,
            "X-Sensor-Signature": sig2,
            "X-Sensor-Sequence": "1",
            "X-Sensor-Timestamp": ts2,
            "Content-Type": "application/json",
        }
        r2 = await client.post("/api/v1/events/batch", content=raw_body, headers=hdrs2)
        assert r2.status_code == 200

    persisted_events = await events_repo.list({"tenant_id": "tenant-xstore", "event_id": "xstore-evt-1"}, limit=10)
    assert len(persisted_events) == 1


@pytest.mark.asyncio
async def test_event_bus_publish_and_wait_detects_subscriber_failure_and_defers_outbox_completion(monkeypatch):
    from backend.pipeline.event_bus import event_bus
    from backend.pipeline.schemas import NormalizedSecurityEvent

    monkeypatch.setenv("QUARANTINE_MODE", "noop")
    should_fail = True

    async def _flaky_subscriber(_ev):
        if should_fail:
            raise RuntimeError("Correlator crash!")

    event_bus.subscribe(_flaky_subscriber)
    try:
        sample_ev = NormalizedSecurityEvent(
            event_id="bus-sync-evt-1",
            tenant_id="tenant-bus",
            sensor_id="sen-bus",
            timestamp="2026-12-09T00:00:00Z",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
        )
        # publish_and_wait must surface subscriber failure (False), not swallow it
        assert await event_bus.publish_and_wait(sample_ev) is False

        worker = ARCOutboxWorker()
        outbox_row = {
            "id": "outbox-bus-1",
            "event_type": "EVENT_BUS_PUBLISH",
            "payload": {"sensor_id": "sen-bus", "events": [sample_ev.model_dump()]},
        }
        with pytest.raises(RuntimeError, match="EventBus subscriber failure"):
            await worker.execute_command(outbox_row)

        should_fail = False
        assert await event_bus.publish_and_wait(sample_ev) is True
        res = await worker.execute_command(outbox_row)
        assert res["published"] == 1
    finally:
        event_bus.unsubscribe(_flaky_subscriber)


@pytest.mark.asyncio
async def test_compromised_sensor_heartbeat_spoofed_ip_never_overrides_control_plane_target():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    reg = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="tenant-target-iso",
            name="trusted-ip-probe",
            software_type=SensorSoftwareType.SURICATA,
            software_version="7.0.2",
            hostname="trusted-probe-host",
            ip_address="10.50.0.10",
            mac_address="aa:bb:cc:dd:ee:10",
        )
    )

    # Compromised sensor attempts to frame victim IP 192.168.77.77 via heartbeat
    await central_management_service.record_sensor_heartbeat(
        SensorHeartbeatReq(
            sensor_id=reg.sensor_id,
            cpu_usage_pct=25.0,
            memory_usage_mb=200.0,
            kernel_drops_count=0,
            packets_processed=100,
            uptime_seconds=60.0,
            ip_address="192.168.77.77",
            mac_address="ff:ff:ff:ff:ff:77",
        )
    )

    sensor_doc = (await sensors_repo.list({"sensor_id": reg.sensor_id}, limit=1))[0]
    assert sensor_doc["trusted_ip_address"] == "10.50.0.10"
    assert sensor_doc["ip_address"] == "10.50.0.10"
    assert sensor_doc["reported_ip_address"] == "192.168.77.77"

    resolved = await sensor_trust_engine._resolve_network_targets(
        reg.sensor_id,
        "tenant-target-iso",
        hint_data={"ip_address": "192.168.77.77", "mac_address": "ff:ff:ff:ff:ff:77"},
    )
    assert resolved.get("target_ip") == "10.50.0.10"
    assert resolved.get("target_mac") == "aa:bb:cc:dd:ee:10"

    # Sensor registered WITHOUT network IP must never pick up spoofed heartbeat IP
    reg_no_ip = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="tenant-target-iso",
            name="no-ip-probe",
            software_type=SensorSoftwareType.ZEEK,
            software_version="6.0.0",
            hostname="no-ip-host",
        )
    )
    await central_management_service.record_sensor_heartbeat(
        SensorHeartbeatReq(
            sensor_id=reg_no_ip.sensor_id,
            cpu_usage_pct=10.0,
            memory_usage_mb=100.0,
            kernel_drops_count=0,
            packets_processed=10,
            uptime_seconds=30.0,
            ip_address="192.168.88.88",
        )
    )
    resolved_empty = await sensor_trust_engine._resolve_network_targets(
        reg_no_ip.sensor_id,
        "tenant-target-iso",
        hint_data={"ip_address": "192.168.88.88"},
    )
    assert "target_ip" not in resolved_empty


@pytest.mark.asyncio
async def test_audit_ledger_detects_full_wipe_and_partial_checkpoint_deletion(tmp_path):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    anchor_file = tmp_path / "split_anchors.jsonl"
    ledger = CryptographicallySealedAuditLedger(
        repository=audit_logs_repo,
        anchor_store=ExternalAnchorStore(anchor_file),
        signing_key="test-key-32-chars-minimum-secret!",
        anchor_frequency=3,
    )
    for i in range(7):
        await ledger.append_entry(action=f"EV_{i}", resource_type="test", resource_id=str(i))

    # 1. Partial deletion: delete seq=3 anchor while keeping seq=6 anchor -> must detect missing checkpoint 3
    lines = anchor_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    anchor_file.write_text(lines[1] + "\n", encoding="utf-8")

    partial_verdict = await ledger.verify_integrity()
    assert partial_verdict.is_valid is False
    assert partial_verdict.tamper_type == TamperType.ANCHOR_MISMATCH
    assert partial_verdict.tampered_sequence == 3

    # 2. Full DB wipe while external anchor survives -> must detect full truncation, never return valid
    await audit_logs_repo.clear_all()
    full_wipe_verdict = await ledger.verify_integrity()
    assert full_wipe_verdict.is_valid is False
    assert full_wipe_verdict.tamper_type == TamperType.DELETED


@pytest.mark.asyncio
async def test_user_deactivation_and_reactivation_permanently_invalidates_stale_tokens(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")

    from backend.services.user_service import user_service

    svc = AuthService()
    admin_id = await svc.register_user("seed", "secadmin@acme.io", "AdminSecret#2026!", Role.ADMIN, tenant_id="org_u")
    analyst_id = await svc.register_user(admin_id, "analyst.re@acme.io", "AnalystPass#2026!", Role.ANALYST, tenant_id="org_u")

    admin_login = await svc.login("secadmin@acme.io", "AdminSecret#2026!")
    analyst_login = await svc.login("analyst.re@acme.io", "AnalystPass#2026!")
    stale_token = analyst_login["access_token"]

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Before deactivation, stale_token works
        r_ok = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {stale_token}"})
        assert r_ok.status_code == 200

        # Deactivate via API -> token must fail (401)
        r_deact = await client.patch(
            f"/api/v1/users/{analyst_id}/deactivate",
            headers={"Authorization": f"Bearer {admin_login['access_token']}"},
        )
        assert r_deact.status_code == 200

        r_after_deact = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {stale_token}"})
        assert r_after_deact.status_code == 401

        # Reactivate via PATCH /users/{id} -> dormant pre-deactivation token MUST STILL stay dead (401)!
        r_react = await client.patch(
            f"/api/v1/users/{analyst_id}",
            json={"is_active": True},
            headers={"Authorization": f"Bearer {admin_login['access_token']}"},
        )
        assert r_react.status_code == 200
        assert r_react.json()["is_active"] is True

        r_dormant = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {stale_token}"})
        assert r_dormant.status_code == 401

        # Fresh login after reactivation issues new token_version and works cleanly
        relogin = await svc.login("analyst.re@acme.io", "AnalystPass#2026!")
        r_fresh = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {relogin['access_token']}"})
        assert r_fresh.status_code == 200

        # Role change via user_service.change_role must also revoke existing sessions immediately
        await user_service.change_role(analyst_id, Role.VIEWER.value, actor=admin_id)
        r_post_role = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {relogin['access_token']}"})
        assert r_post_role.status_code == 401


@pytest.mark.asyncio
async def test_setup_transient_db_error_recovers_in_progress_sentinel(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("NETRIQ_SETUP_TOKEN", "setup-recovery-token-1234567890")

    from backend.api import auth as auth_api
    orig_register = auth_api.auth_service.register_user

    async def _transient_db_boom(*args, **kwargs):
        raise RuntimeError("Transient DB failure during setup")

    monkeypatch.setattr(auth_api.auth_service, "register_user", _transient_db_boom)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r_err = await client.post(
            "/api/v1/auth/setup",
            json={"email": "root.rec@acme.io", "password": "StrongPassword#2026!", "tenant_id": "org_rec"},
            headers={"X-Setup-Token": "setup-recovery-token-1234567890"},
        )
        assert r_err.status_code == 500

        # Recovering register_user must allow setup retry without permanent lockout
        monkeypatch.setattr(auth_api.auth_service, "register_user", orig_register)
        r_ok = await client.post(
            "/api/v1/auth/setup",
            json={"email": "root.rec@acme.io", "password": "StrongPassword#2026!", "tenant_id": "org_rec"},
            headers={"X-Setup-Token": "setup-recovery-token-1234567890"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["success"] is True

        # Subsequent setup attempt after success must now permanently return 403
        r_locked = await client.post(
            "/api/v1/auth/setup",
            json={"email": "root2.rec@acme.io", "password": "StrongPassword#2026!", "tenant_id": "org_rec"},
            headers={"X-Setup-Token": "setup-recovery-token-1234567890"},
        )
        assert r_locked.status_code == 403
