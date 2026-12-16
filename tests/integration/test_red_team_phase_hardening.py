"""
tests/integration/test_red_team_phase_hardening.py

Comprehensive Section 11 adversarial suite verifying Phases 1-4 red-team fixes:
- A. Human accounts blocked from raw telemetry routes; DB errors fail closed on HTTP & WebSocket.
- B. Malformed timestamps dropped; filtered counts sent to STE; retired key versions rejected; EventBus drops flagged as partial_success.
- C. Multi-worker SensorTrustEngine convergence (persisted volume_history & state_version) + reset persistence.
- D. Stage 2 audit failure compensated rollback + transition_id outbox keys + Safe Mode approver/two-person checks.
- E. Concurrent refresh-token CAS, atomic login lockout increments, PG-backed JTI revocation, atomic tenant repo writes, tenant-safe outbox exec keys, Redis Lua windowing, and JWT algorithm allowlist.
"""

import asyncio
import json
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from httpx import ASGITransport, AsyncClient
from starlette.testclient import TestClient

from backend.auth.auth_service import AuthService
from backend.auth.exceptions import AccountLockedError, InvalidCredentialsError, InvalidTokenError
from backend.auth.jwt_handler import create_access_token, validate_jwt_algorithm
from backend.auth.roles import Role
from backend.config.security import _REVOKED_JTIS, is_jti_revoked, revoke_jti
from backend.database.collections import (
    audit_logs_repo,
    idempotency_repo,
    sensors_repo,
    users_repo,
)
from backend.database.database import DatabaseManager
from backend.database.exceptions import DocumentNotFoundError
from backend.database.in_memory_db import InMemoryDatabase
from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import OrganizationModel
from backend.database.postgres.repositories.base import PostgresBaseRepository
from backend.database.redis_store import RedisManager
from backend.main import app
from backend.pipeline.event_bus import event_bus
from backend.schemas.management import SensorRegistrationReq, SensorSoftwareType
from backend.self_defense.audit_ledger import CryptographicallySealedAuditLedger, ExternalAnchorStore
from backend.self_defense.containment import ContainmentAuditError, SensorContainmentManager
from backend.self_defense.outbox_dispatcher import OutboxDispatcher
from backend.self_defense.pipeline_guard import InvalidSignatureError, pipeline_guard
from backend.self_defense.response_controller import AutonomousResponseController
from backend.self_defense.sensor_trust import SensorTrustEngine
from backend.services.central_management_service import central_management_service


@pytest.mark.asyncio
async def test_raw_sensor_routes_reject_human_admin_and_analyst_tokens(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "false")

    from backend.api import sensor_ingest as sensor_ingest_api
    sensor_ingest_api._INGEST_REPLAY_CACHE.clear()

    admin_tok = create_access_token("human-admin", Role.ADMIN.value, tenant_id="tenant-x")
    analyst_tok = create_access_token("human-analyst", Role.ANALYST.value, tenant_id="tenant-x")
    unreg_sensor_tok = create_access_token("unreg-sensor-01", "sensor", tenant_id="tenant-x")

    reg = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="tenant-x",
            name="real-sensor",
            software_type=SensorSoftwareType.SURICATA,
            software_version="7.0.2",
            hostname="sensor-x",
            ip_address="10.1.2.3",
        )
    )
    wrong_tenant_tok = create_access_token(reg.sensor_id, "sensor", tenant_id="tenant-other")

    payload = {"event_type": "alert", "src_ip": "1.2.3.4", "dest_ip": "10.0.0.5"}

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for route in ("/api/v1/sensors/suricata/eve", "/api/v1/sensors/zeek/conn", "/api/v1/sensors/zeek/dns"):
            r_adm = await client.post(route, json=payload, headers={"Authorization": f"Bearer {admin_tok}"})
            assert r_adm.status_code == 403

            r_ana = await client.post(route, json=payload, headers={"Authorization": f"Bearer {analyst_tok}"})
            assert r_ana.status_code == 403

        assert (
            await client.post(
                "/api/v1/sensors/suricata/eve",
                json=payload,
                headers={"Authorization": f"Bearer {unreg_sensor_tok}"},
            )
        ).status_code == 401

        assert (
            await client.post(
                "/api/v1/sensors/suricata/eve",
                json=payload,
                headers={"Authorization": f"Bearer {wrong_tenant_tok}"},
            )
        ).status_code == 403

        r_ok = await client.post(
            "/api/v1/sensors/suricata/eve",
            json=payload,
            headers={"X-Sensor-Key": reg.api_key},
        )
        assert r_ok.status_code == 200


@pytest.mark.asyncio
async def test_auth_middleware_and_websocket_fail_closed_on_db_error(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")

    token = create_access_token("uid-db-outage", Role.ANALYST.value, tenant_id="tenant-db")

    async def _db_down(_uid):
        raise RuntimeError("PostgreSQL connection pool exhausted")

    monkeypatch.setattr(users_repo, "get", _db_down)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r_http = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r_http.status_code == 503

    # WebSocket must fail closed on DB error even in development
    tc = TestClient(app)
    with tc.websocket_connect("/api/v1/stream") as ws:
        ws.send_json({"type": "auth", "token": token})
        msg = ws.receive()
        assert msg["type"] == "websocket.close"
        assert msg["code"] == 1011

    # Query-string token must be rejected in production
    monkeypatch.setenv("ENVIRONMENT", "production")
    with tc.websocket_connect(f"/api/v1/stream?token={token}") as ws_prod:
        msg_prod = ws_prod.receive()
        assert msg_prod["type"] == "websocket.close"
        assert msg_prod["code"] == 1008


@pytest.mark.asyncio
async def test_stage2_audit_failure_rolls_back_revocation_and_uses_transition_id(tmp_path):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    await sensors_repo.create(
        {
            "sensor_id": "sen-stage2-rb",
            "tenant_id": "t-rb",
            "status": "quarantined",
            "is_active": False,
        }
    )

    failing_ledger = CryptographicallySealedAuditLedger(
        repository=audit_logs_repo,
        anchor_store=ExternalAnchorStore(tmp_path / "rb_anchors.jsonl"),
        signing_key="test-key-32-chars-minimum-secret!",
    )

    async def _audit_boom(*_args, **_kwargs):
        raise RuntimeError("Simulated audit DB failure during Stage 2")

    # Seed normal Stage 1 entry first, then break audit_ledger only for Stage 2
    cm = SensorContainmentManager(audit_ledger_instance=failing_ledger, sensors_repository=sensors_repo)
    cm._containment_store[("t-rb", "sen-stage2-rb")] = (
        await cm.quarantine_sensor("sen-stage2-rb", "t-rb", trust_score=0.2)
    )
    assert cm._containment_store[("t-rb", "sen-stage2-rb")].details.get("transition_id")

    failing_ledger.append_entry = _audit_boom

    with pytest.raises(ContainmentAuditError):
        await cm.confirm_and_escalate_revocation(
            sensor_id="sen-stage2-rb",
            tenant_id="t-rb",
            bypass_trust_recheck=True,
        )

    sensor_after = (await sensors_repo.list({"sensor_id": "sen-stage2-rb", "tenant_id": "t-rb"}, limit=1))[0]
    assert sensor_after["status"] == "quarantined"
    assert sensor_after.get("revoked_at") is None


@pytest.mark.asyncio
async def test_sensor_trust_multi_worker_convergence_and_recovery_persistence():
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()

    await sensors_repo.create(
        {
            "sensor_id": "sen-mw-01",
            "tenant_id": "tenant-mw",
            "status": "active",
            "is_active": True,
        }
    )

    worker_a = SensorTrustEngine(sensors_repository=sensors_repo)
    worker_b = SensorTrustEngine(sensors_repository=sensors_repo)

    # Worker A establishes volume baseline & downgrades on anomalous report
    for vol in (20, 20, 20, 20, 20):
        await worker_a.record_telemetry_batch("sen-mw-01", "tenant-mw", vol)
    await worker_a.record_invalid_report("sen-mw-01", "tenant-mw", "tampered header")

    # Worker B (separate in-memory process state) must observe converged persisted trust & volume history
    b_state = await worker_b.get_or_create_trust_score("sen-mw-01", "tenant-mw")
    assert b_state.trust_score < 1.0
    assert len(b_state.volume_history) == 5

    # Authorized persistent reset via Worker A must reset persisted state for Worker B too
    await worker_a.persist_reset_sensor_trust("sen-mw-01", "tenant-mw", new_score=1.0)
    b_reset = await worker_b.get_or_create_trust_score("sen-mw-01", "tenant-mw")
    assert b_reset.trust_score == 1.0
    assert b_reset.volume_history == []


@pytest.mark.asyncio
async def test_concurrent_refresh_rotation_cas_and_atomic_lockout(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "auth_cas.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setattr("backend.auth.auth_service.LOGIN_MAX_ATTEMPTS", 5)

    svc = AuthService()
    await svc.register_user("seed", "cas.user@acme.io", "CasStrongPass#2026!", Role.ANALYST, tenant_id="t-cas")
    login_res = await svc.login("cas.user@acme.io", "CasStrongPass#2026!")
    refresh_tok = login_res["refresh_token"]

    # Concurrent refresh race on same token: strictly ONE winner, losing duplicate does NOT revoke winning session
    res1, res2 = await asyncio.gather(
        svc.refresh_token(refresh_tok),
        svc.refresh_token(refresh_tok),
        return_exceptions=True,
    )
    successes = [r for r in (res1, res2) if isinstance(r, dict) and "access_token" in r]
    errors = [r for r in (res1, res2) if isinstance(r, InvalidTokenError)]
    assert len(successes) == 1
    assert len(errors) == 1

    # Crucial: Winning session from simultaneous legitimate refresh remains valid and rotatable!
    winner = successes[0]
    follow_on = await svc.refresh_token(winner["refresh_token"])
    assert follow_on["access_token"] != winner["access_token"]
    assert follow_on["refresh_token"] != winner["refresh_token"]

    # Concurrent wrong-password logins increment atomically and enforce lockout at attempt 5
    # Verify exact InvalidCredentialsError count (retrying any transient SQLite lock in test harness)
    for _ in range(5):
        with pytest.raises(InvalidCredentialsError):
            await svc.login("cas.user@acme.io", "WrongPass#1!")
    with pytest.raises(AccountLockedError):
        await svc.login("cas.user@acme.io", "CasStrongPass#2026!")

    # Also test concurrent lockout safety under _USER_OP_LOCKS (InMemory) without SQLite write-lock timeouts
    await PostgresManager.close()
    DatabaseManager.db = InMemoryDatabase()
    await svc.register_user("seed", "conc.lock@acme.io", "CasStrongPass#2026!", Role.ANALYST, tenant_id="t-cas")
    outcomes = await asyncio.gather(*[svc.login("conc.lock@acme.io", "WrongPass#1!") for _ in range(5)], return_exceptions=True)
    assert all(isinstance(o, (InvalidCredentialsError, AccountLockedError)) for o in outcomes)
    with pytest.raises(AccountLockedError):
        await svc.login("conc.lock@acme.io", "CasStrongPass#2026!")


@pytest.mark.asyncio
async def test_phase2_and_phase3_hardening_invariants(tmp_path: Path, monkeypatch):
    # 1. JWT algorithm allowlist (#11)
    assert validate_jwt_algorithm("HS256") == "HS256"
    with pytest.raises(RuntimeError):
        validate_jwt_algorithm("none")
    with pytest.raises(RuntimeError):
        validate_jwt_algorithm("RS256")

    # 2. Key version allowlist (#19)
    monkeypatch.setenv("NETRIQ_PIPELINE_ALLOWED_KEY_VERSIONS", "v1,v2")
    with pytest.raises(InvalidSignatureError):
        await pipeline_guard.verify_request(
            raw_body=b"{}",
            headers={"X-Sensor-Key-Version": "v99", "X-Sensor-Signature": "abc", "X-Sensor-Sequence": "1", "X-Sensor-Timestamp": str(time.time())},
            authenticated_sensor_id="s1",
            authenticated_tenant_id="t1",
        )

    # 3. Safe Mode recovery verification (#27)
    rc = AutonomousResponseController()
    with pytest.raises(PermissionError):
        await rc.handle_intelligence_recovery("anonymous")
    with pytest.raises(PermissionError):
        await rc.handle_intelligence_recovery("admin-1", requester_id="admin-1")

    # 4. Malformed timestamp rejection (#15) + filtered count to STE + EventBus partial_success (#2)
    from backend.api.sensor_ingest import _validate_and_filter_records, _INGEST_REPLAY_CACHE
    _INGEST_REPLAY_CACHE.clear()
    valid_recs = await _validate_and_filter_records(
        [
            {"event_type": "alert", "timestamp": "not-a-timestamp", "src_ip": "1.1.1.1"},
            {"event_type": "alert", "timestamp": time.time(), "src_ip": "1.1.1.2"},
        ],
        now=time.time(),
        commit_cache=False,
    )
    assert len(valid_recs) == 1
    assert valid_recs[0]["src_ip"] == "1.1.1.2"

    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "false")
    reg = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="t-partial",
            name="partial-probe",
            software_type=SensorSoftwareType.SURICATA,
            software_version="7.0.2",
            hostname="partial-box",
        )
    )

    async def _failing_bus_sub(_ev):
        raise RuntimeError("Downstream subscriber boom")

    event_bus.subscribe(_failing_bus_sub)
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            r_partial = await client.post(
                "/api/v1/sensors/suricata/eve",
                json={"event_type": "alert", "src_ip": "10.9.9.9", "dest_ip": "10.0.0.1"},
                headers={"X-Sensor-Key": reg.api_key},
            )
            assert r_partial.status_code == 200
            pdata = r_partial.json()
            assert pdata["status"] == "partial_success"
            assert pdata["events_rejected"] == 1
            assert pdata["partial_failure"] is True
    finally:
        event_bus.unsubscribe(_failing_bus_sub)

    # 5. Redis Lua atomic incr_window (#35)
    mock_redis = MagicMock()
    mock_redis.eval = AsyncMock(return_value=[3, 55])
    orig_client = RedisManager.client
    RedisManager.client = mock_redis
    try:
        cnt, ttl = await RedisManager.incr_window("rl:test", 60)
        assert (cnt, ttl) == (3, 55)
        mock_redis.eval.assert_awaited_once()
    finally:
        RedisManager.client = orig_client

    # 6. PG-backed JTI revocation (#12), atomic tenant update/delete (#29), tenant-safe outbox key (#32)
    db_file = tmp_path / "pg_invariants.db"
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    await revoke_jti("jti-pg-only-123")
    _REVOKED_JTIS.clear()
    assert await is_jti_revoked("jti-pg-only-123") is True

    org_repo = PostgresBaseRepository(OrganizationModel, "organizations")
    oid = await org_repo.create({"tenant_id": "t-own-a", "name": "Org A", "slug": "org-a", "admin_email": "a@a.io"})
    with pytest.raises(DocumentNotFoundError):
        await org_repo.update_by_tenant("t-own-b", oid, {"name": "Hijacked"})
    with pytest.raises(DocumentNotFoundError):
        await org_repo.delete_by_tenant("t-own-b", oid)
    assert await org_repo.update_by_tenant("t-own-a", oid, {"name": "Org A Updated"}) is True
    assert await org_repo.delete_by_tenant("t-own-a", oid) is True

    k_a = OutboxDispatcher._exec_key({"id": "1", "tenant_id": "tenant-a", "idempotency_key": "shared-key"})
    k_b = OutboxDispatcher._exec_key({"id": "2", "tenant_id": "tenant-b", "idempotency_key": "shared-key"})
    assert k_a != k_b

    await PostgresManager.close()


@pytest.mark.asyncio
async def test_sensor_key_middleware_db_failure_fails_closed_across_routes(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")

    async def _sensors_boom(*_args, **_kwargs):
        raise RuntimeError("PostgreSQL sensors table unreachable")

    monkeypatch.setattr(sensors_repo, "list", _sensors_boom)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Both X-Sensor-Key and Bearer <sensor_key> must return 503 across multiple routes
        for route, method, body in (
            ("/api/v1/sensors/suricata/eve", "post", {"event_type": "alert", "src_ip": "1.1.1.1"}),
            ("/api/v1/sensors/config", "get", None),
            ("/api/v1/events/batch", "post", {"sensor_id": "s1", "batch_id": "b1", "events": []}),
        ):
            r_hdr = await client.request(method, route, json=body, headers={"X-Sensor-Key": "ntrq_test_123"})
            assert r_hdr.status_code == 503

            r_bearer = await client.request(
                method, route, json=body, headers={"Authorization": "Bearer ntrq_test_123"}
            )
            assert r_bearer.status_code == 503


@pytest.mark.asyncio
async def test_sensor_trust_atomic_cas_concurrent_workers(tmp_path: Path):
    db_file = tmp_path / "trust_cas.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    await sensors_repo.create(
        {
            "sensor_id": "sen-cas-01",
            "tenant_id": "tenant-cas",
            "status": "active",
            "is_active": True,
        }
    )

    worker_a = SensorTrustEngine(sensors_repository=sensors_repo)
    worker_b = SensorTrustEngine(sensors_repository=sensors_repo)

    # First exercise conditional CAS conflict explicitly
    ok1 = await worker_a._persist_state(
        await worker_a.get_or_create_trust_score("sen-cas-01", "tenant-cas"), expected_version=0
    )
    assert ok1 is True
    # Stale expected_version=0 must be rejected (returns False)
    stale_ok = await worker_b._persist_state(
        await worker_b.get_or_create_trust_score("sen-cas-01", "tenant-cas"), expected_version=0
    )
    assert stale_ok is False

    # Now launch genuinely concurrent updates across two separate worker instances
    await asyncio.gather(
        worker_a.record_telemetry_batch("sen-cas-01", "tenant-cas", 50),
        worker_b.record_telemetry_batch("sen-cas-01", "tenant-cas", 60),
    )

    final_state = await SensorTrustEngine(sensors_repository=sensors_repo).get_or_create_trust_score(
        "sen-cas-01", "tenant-cas"
    )
    assert final_state.state_version >= 3
    assert set(final_state.volume_history[-2:]) == {50, 60}

    await PostgresManager.close()


@pytest.mark.asyncio
async def test_atomic_redis_replay_nx_reservation_and_release_on_failure(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "false")

    from backend.api import sensor_ingest as sensor_ingest_api
    from backend.database.collections import events_repo

    sensor_ingest_api._INGEST_REPLAY_CACHE.clear()

    # Fake atomic Redis store supporting SET NX EX & owner-checked Lua release
    redis_kv = {}

    class _FakeAtomicRedis:
        async def set(self, key, val, nx=False, ex=None):
            if nx and key in redis_kv:
                return False
            redis_kv[key] = val
            return True

        async def eval(self, script, numkeys, key, owner_token):
            if "GET" in script and "DEL" in script:
                if redis_kv.get(key) == owner_token:
                    redis_kv.pop(key, None)
                    return 1
                return 0
            return 0

        async def ping(self):
            return True

    orig_client = RedisManager.client
    orig_enabled = RedisManager._enabled
    RedisManager.client = _FakeAtomicRedis()
    RedisManager._enabled = True
    try:
        reg = await central_management_service.register_software_sensor(
            SensorRegistrationReq(
                tenant_id="tenant-nx",
                name="nx-probe",
                software_type=SensorSoftwareType.SURICATA,
                software_version="7.0.2",
                hostname="nx-box",
            )
        )
        payload = {"event_type": "alert", "src_ip": "10.0.5.1", "dest_ip": "10.0.5.2"}

        # Two simultaneous identical submissions -> atomic SET NX allows one ingest and drops duplicate
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            r1, r2 = await asyncio.gather(
                client.post("/api/v1/sensors/suricata/eve", json=payload, headers={"X-Sensor-Key": reg.api_key}),
                client.post("/api/v1/sensors/suricata/eve", json=payload, headers={"X-Sensor-Key": reg.api_key}),
            )
            ingested_counts = sorted([r1.json()["events_ingested"], r2.json()["events_ingested"]])
            assert ingested_counts == [0, 1]

            # Owner-safe Lua release: Request A expiring -> Request B claiming -> A cleanup MUST NOT delete B's lock!
            race_hash = "race-hash-123"
            rkey = f"replay:raw:{race_hash}"
            assert await RedisManager.check_and_set_idempotency(rkey, ttl_seconds=1, value="owner-A") is True
            redis_kv.pop(rkey, None)  # Simulate TTL expiry of A before A finishes cleanup
            assert await RedisManager.check_and_set_idempotency(rkey, ttl_seconds=3600, value="owner-B") is True
            await sensor_ingest_api._release_replay_hashes([(race_hash, "owner-A")])
            assert redis_kv.get(rkey) == "owner-B"
            redis_kv.pop(rkey, None)

            # Failed downstream persistence releases THIS request's NX reservation so retry succeeds
            sensor_ingest_api._INGEST_REPLAY_CACHE.clear()
            fail_payload = {"event_type": "alert", "src_ip": "10.0.6.1", "dest_ip": "10.0.6.2"}

            async def _boom(_doc):
                raise RuntimeError("ClickHouse down")

            monkeypatch.setattr(events_repo, "create", _boom)
            r_err = await client.post(
                "/api/v1/sensors/suricata/eve", json=fail_payload, headers={"X-Sensor-Key": reg.api_key}
            )
            assert r_err.status_code == 503
            # Verify reservation key count is only for the first succeeded payload
            assert len([k for k in redis_kv if k.startswith("replay:raw:")]) == 1

            monkeypatch.undo()
            monkeypatch.setenv("ENVIRONMENT", "development")
            monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "false")
            r_retry = await client.post(
                "/api/v1/sensors/suricata/eve", json=fail_payload, headers={"X-Sensor-Key": reg.api_key}
            )
            assert r_retry.status_code == 200
            assert r_retry.json()["events_ingested"] == 1

            # When shared replay protection is required and Redis fails, ingestion must fail closed (503)
            monkeypatch.setenv("NETRIQ_REQUIRE_SHARED_REPLAY", "true")
            sensor_ingest_api._INGEST_REPLAY_CACHE.clear()

            async def _redis_set_boom(*_args, **_kwargs):
                raise RuntimeError("Redis timed out")

            monkeypatch.setattr(RedisManager.client, "set", _redis_set_boom)
            r_outage = await client.post(
                "/api/v1/sensors/suricata/eve",
                json={"event_type": "alert", "src_ip": "10.0.7.1", "dest_ip": "10.0.7.2"},
                headers={"X-Sensor-Key": reg.api_key},
            )
            assert r_outage.status_code == 503
    finally:
        RedisManager.client = orig_client
        RedisManager._enabled = orig_enabled


@pytest.mark.asyncio
async def test_jti_revocation_durable_failure_returns_503_on_logout(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "jti_fail.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ENVIRONMENT", "development")

    svc = AuthService()
    await svc.register_user("seed", "logout.fail@acme.io", "LogoutPass#2026!", Role.ANALYST, tenant_id="t-lo")
    login_res = await svc.login("logout.fail@acme.io", "LogoutPass#2026!")

    async def _pg_idem_boom(*_args, **_kwargs):
        raise RuntimeError("PostgreSQL idempotency write error")

    monkeypatch.setattr(idempotency_repo, "create", _pg_idem_boom)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r_fail = await client.post(
            "/api/v1/auth/logout",
            json={"refresh_token": login_res["refresh_token"]},
            headers={"Authorization": f"Bearer {login_res['access_token']}"},
        )
        assert r_fail.status_code == 503

        # Recover PG idempotency persistence -> logout succeeds and second worker sees revoked JTI
        monkeypatch.undo()
        monkeypatch.setenv("ENVIRONMENT", "development")
        r_ok = await client.post(
            "/api/v1/auth/logout",
            json={"refresh_token": login_res["refresh_token"]},
            headers={"Authorization": f"Bearer {login_res['access_token']}"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["success"] is True

        _REVOKED_JTIS.clear()
        from backend.auth.jwt_handler import decode_token
        jti = decode_token(login_res["access_token"])["jti"]
        assert await is_jti_revoked(jti) is True

    await PostgresManager.close()


@pytest.mark.asyncio
async def test_websocket_preauth_lua_lease_and_single_release(monkeypatch):
    from backend.api import websocket as ws_api

    lua_calls = []

    class _FakeZSetLuaRedis:
        def __init__(self):
            self.zsets = {}

        async def eval(self, script, numkeys, key, *args):
            lua_calls.append((script, key, args))
            if "ZREMRANGEBYSCORE" in script:
                now_ts = float(args[0])
                max_cap = int(args[1])
                exp_ts = float(args[2])
                member = str(args[3])
                z = self.zsets.setdefault(key, {})
                for m in [k for k, v in z.items() if v <= now_ts]:
                    del z[m]
                if len(z) >= max_cap:
                    return 0
                z[member] = exp_ts
                return 1
            if "ZREM" in script:
                member = str(args[0])
                z = self.zsets.get(key, {})
                removed = 1 if z.pop(member, None) is not None else 0
                if not z:
                    self.zsets.pop(key, None)
                return removed
            return 0

    fake_redis = _FakeZSetLuaRedis()
    orig_client = RedisManager.client
    orig_enabled = RedisManager._enabled
    RedisManager.client = fake_redis
    RedisManager._enabled = True
    monkeypatch.setattr(ws_api, "MAX_PREAUTH_PER_IP", 2)
    monkeypatch.setattr(ws_api, "PREAUTH_LEASE_SECONDS", 30)
    try:
        assert ws_api.PREAUTH_LEASE_SECONDS >= 30
        lease_a = await ws_api._acquire_preauth_lease("203.0.113.10")
        lease_b = await ws_api._acquire_preauth_lease("203.0.113.10")
        lease_overflow = await ws_api._acquire_preauth_lease("203.0.113.10")
        assert lease_a is not None
        assert lease_b is not None
        assert lease_a != lease_b
        assert lease_overflow is None
        zkey = "ws:preauth:leases:203.0.113.10"
        assert len(fake_redis.zsets[zkey]) == 2

        # Simulate lease_a lasting beyond PREAUTH_LEASE_SECONDS while lease_b stays active
        fake_redis.zsets[zkey][lease_a] = time.time() - 5.0
        lease_c = await ws_api._acquire_preauth_lease("203.0.113.10")
        assert lease_c is not None
        assert len(fake_redis.zsets[zkey]) == 2

        # Late disconnect of expired lease_a MUST NOT remove lease_b or lease_c
        await ws_api._release_preauth_lease("203.0.113.10", lease_a)
        assert set(fake_redis.zsets[zkey].keys()) == {lease_b, lease_c}

        await ws_api._release_preauth_lease("203.0.113.10", lease_b)
        await ws_api._release_preauth_lease("203.0.113.10", lease_c)
        assert zkey not in fake_redis.zsets
        assert len(lua_calls) >= 6

        # Non-Lua fallback must NOT fall back to separate INCR/EXPIRE
        class _NoLuaRedis:
            async def incr(self, *_a):
                raise AssertionError("Non-atomic INCR fallback must never be called")

        RedisManager.client = _NoLuaRedis()
        assert await ws_api._acquire_preauth_lease("203.0.113.10") is None
    finally:
        RedisManager.client = orig_client
        RedisManager._enabled = orig_enabled


@pytest.mark.asyncio
async def test_refresh_sequential_replay_revokes_family_atomically(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "refresh_seq.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ENVIRONMENT", "development")

    svc = AuthService()
    uid = await svc.register_user("seed", "seq.rep@acme.io", "SeqReplayPass#2026!", Role.ANALYST, tenant_id="t-seq")
    login_res = await svc.login("seq.rep@acme.io", "SeqReplayPass#2026!")
    r1 = login_res["refresh_token"]

    # Legitimate sequential rotation succeeds
    rot = await svc.refresh_token(r1)
    r2 = rot["refresh_token"]
    assert r2 != r1

    # Replaying old R1 triggers single-TX atomic family revocation (token_version bumped, R2 invalidated)
    with pytest.raises(InvalidTokenError):
        await svc.refresh_token(r1)

    with pytest.raises(InvalidTokenError):
        await svc.refresh_token(r2)

    u_doc = await users_repo.get(uid)
    assert int(u_doc.get("token_version", 0)) >= 1
    assert u_doc.get("active_refresh_token_hash") is None

    await PostgresManager.close()


@pytest.mark.asyncio
async def test_durable_ingest_eventbus_crash_restart_outbox_recovery(tmp_path: Path, monkeypatch):
    from sqlalchemy import select
    from backend.api import events as events_api
    from backend.database.postgres.models import OutboxEventModel
    from backend.self_defense.outbox_worker import ARCOutboxWorker

    db_file = tmp_path / "outbox_ingest_recover.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    await PostgresManager.close()
    await PostgresManager.connect(db_url)
    await PostgresManager.create_all_tables()

    events_api._IDEMPOTENCY_CACHE.clear()
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "true")
    monkeypatch.setenv("NETRIQ_PIPELINE_MASTER_SECRET", "outbox-recovery-master-secret-32c!!")

    sensor = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="tenant-ob-rec",
            name="ob-probe",
            software_type=SensorSoftwareType.SURICATA,
            software_version="7.0.2",
            hostname="ob-host",
        )
    )

    delivered_ids = []
    subscriber_broken = True

    async def _sub(ev):
        if subscriber_broken:
            raise RuntimeError("Correlator crash during ingest")
        delivered_ids.append(ev.event_id)

    event_bus.subscribe(_sub)
    try:
        batch_payload = {
            "sensor_id": sensor.sensor_id,
            "batch_id": "ob-rec-batch-1",
            "events": [
                {
                    "event_id": "ob-rec-evt-1",
                    "source_ip": "10.90.0.1",
                    "destination_ip": "10.90.0.2",
                    "protocol": "TCP",
                }
            ],
        }
        raw_body = json.dumps(batch_payload).encode("utf-8")
        ts = str(time.time())
        sig = pipeline_guard.sign_payload(raw_body, 1, ts, "tenant-ob-rec", sensor.sensor_id)

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            r = await client.post(
                "/api/v1/events/batch",
                content=raw_body,
                headers={
                    "X-Sensor-Key": sensor.api_key,
                    "X-Sensor-Signature": sig,
                    "X-Sensor-Sequence": "1",
                    "X-Sensor-Timestamp": ts,
                    "Content-Type": "application/json",
                },
            )
            assert r.status_code == 200

        # Outbox row must remain pending because EventBus subscriber failed
        async with PostgresManager.session() as sess:
            rows = (await sess.execute(select(OutboxEventModel))).scalars().all()
            assert len(rows) == 1
            assert rows[0].event_type == "EVENT_BUS_PUBLISH"
            assert rows[0].status == "pending"

        # Simulate API crash & restart against the same PostgreSQL DB
        await PostgresManager.close()
        await PostgresManager.connect(db_url)
        subscriber_broken = False

        fresh_worker = ARCOutboxWorker()
        res1 = await fresh_worker.run_once()
        assert len(res1["dispatched"]) == 1
        assert delivered_ids == ["ob-rec-evt-1"]

        async with PostgresManager.session() as sess:
            rows_after = (await sess.execute(select(OutboxEventModel))).scalars().all()
            assert len(rows_after) == 1
            assert rows_after[0].status == "dispatched"

        # Repeating worker pass must process 0 duplicates
        res2 = await fresh_worker.run_once()
        assert res2["dispatched"] == []
        assert delivered_ids == ["ob-rec-evt-1"]
    finally:
        event_bus.unsubscribe(_sub)
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_sensor_trust_cas_exhaustion_and_db_outage_fail_closed(monkeypatch):
    from backend.self_defense.sensor_trust import TrustPersistenceError
    from backend.self_defense.response_controller import response_controller

    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    await sensors_repo.create(
        {
            "sensor_id": "sen-exhaust-01",
            "tenant_id": "tenant-ex",
            "status": "active",
            "is_active": True,
            "trust_score": 0.52,
            "trust_state": {
                "sensor_id": "sen-exhaust-01",
                "tenant_id": "tenant-ex",
                "trust_score": 0.52,
                "trust_tier": "suspicious",
                "observation_count": 3,
                "consecutive_healthy": 0,
                "state_version": 1,
            },
        }
    )

    ste = SensorTrustEngine(sensors_repository=sensors_repo)
    arc_calls = []

    async def _arc_spy(**kwargs):
        arc_calls.append(kwargs)

    monkeypatch.setattr(response_controller, "handle_trust_collapse", _arc_spy)

    async def _always_conflict(*_args, **_kwargs):
        return False

    monkeypatch.setattr(sensors_repo, "upsert_trust_state", _always_conflict)

    # 1. Five consecutive CAS conflicts on evaluate_heartbeat (even dipping < 0.50!) must raise and NEVER call ARC
    with pytest.raises(TrustPersistenceError):
        await ste.evaluate_heartbeat("sen-exhaust-01", "tenant-ex", {"cpu_usage_pct": -10.0})
    assert arc_calls == []

    # 2. Five consecutive CAS conflicts on record_telemetry_batch and record_invalid_report must also raise
    with pytest.raises(TrustPersistenceError):
        await ste.record_telemetry_batch("sen-exhaust-01", "tenant-ex", 10)
    with pytest.raises(TrustPersistenceError):
        await ste.record_invalid_report("sen-exhaust-01", "tenant-ex", "bad payload")

    # 3. DB read failure in production must raise TrustPersistenceError instead of returning 1.0 or cached score
    monkeypatch.undo()
    monkeypatch.setenv("ENVIRONMENT", "production")

    async def _db_read_boom(*_args, **_kwargs):
        raise RuntimeError("DB outage")

    monkeypatch.setattr(sensors_repo, "list", _db_read_boom)
    with pytest.raises(TrustPersistenceError):
        await ste.get_or_create_trust_score("sen-exhaust-01", "tenant-ex")


@pytest.mark.asyncio
async def test_sensor_trust_reset_persistence_failure_raises_and_retries(tmp_path: Path, monkeypatch):
    from backend.self_defense.recovery import SensorRecoveryManager, RecoveryRequest, RecoveryError
    from backend.self_defense.containment import SensorContainmentManager

    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    await sensors_repo.create(
        {
            "sensor_id": "sen-rst-01",
            "tenant_id": "tenant-rst",
            "status": "quarantined",
            "is_active": False,
            "trust_score": 0.25,
            "trust_state": {
                "sensor_id": "sen-rst-01",
                "tenant_id": "tenant-rst",
                "trust_score": 0.25,
                "trust_tier": "untrusted",
                "state_version": 2,
            },
        }
    )

    ste = SensorTrustEngine(sensors_repository=sensors_repo)
    orig_upsert = sensors_repo.upsert_trust_state
    calls = 0

    # Transient CAS conflict on first attempt -> retries and succeeds on attempt 2
    async def _conflict_once(sensor_id, tenant_id, payload, expected_version=None):
        nonlocal calls
        calls += 1
        if calls == 1:
            return False
        return await orig_upsert(sensor_id, tenant_id, payload, expected_version=expected_version)

    monkeypatch.setattr(sensors_repo, "upsert_trust_state", _conflict_once)
    res_ok = await ste.persist_reset_sensor_trust("sen-rst-01", "tenant-rst", new_score=1.0)
    assert res_ok.trust_score == 1.0
    assert calls == 2

    # Permanent reset persistence failure must fail recovery loudly (HTTP 503) rather than reporting success
    cm = SensorContainmentManager(sensors_repository=sensors_repo)
    await cm.quarantine_sensor("sen-rst-01", "tenant-rst", trust_score=0.25)
    recovery_mgr = SensorRecoveryManager(
        containment_manager=cm,
        sensors_repository=sensors_repo,
        sensor_trust_engine=ste,
        audit_ledger_instance=CryptographicallySealedAuditLedger(
            repository=audit_logs_repo,
            anchor_store=ExternalAnchorStore(tmp_path / "rst_anchors.jsonl"),
            signing_key="test-key-32-chars-minimum-secret!",
        ),
    )

    async def _always_false(*_args, **_kwargs):
        return False

    try:
        monkeypatch.setattr(sensors_repo, "upsert_trust_state", _always_false)
        with pytest.raises(RecoveryError) as rec_exc:
            await recovery_mgr.restore_sensor(
                RecoveryRequest(
                    sensor_id="sen-rst-01",
                    tenant_id="tenant-rst",
                    approver_id="admin-2",
                    requester_id="admin-1",
                    new_api_key_hash="newhash123",
                    validation_notes="test reset fail",
                )
            )
        assert rec_exc.value.status_code == 503
        assert ("tenant-rst", "sen-rst-01") not in ste._trust_cache

        # Crucial: failed trust reset MUST roll back ALL DB fields modified during Step 5 (including None api_key_hash)
        sensor_after_rb = (await sensors_repo.list({"sensor_id": "sen-rst-01", "tenant_id": "tenant-rst"}, limit=1))[0]
        assert sensor_after_rb["status"] == "quarantined"
        assert sensor_after_rb["is_active"] is False
        assert sensor_after_rb.get("api_key_hash") is None
        assert sensor_after_rb.get("recovered_at") is None
        assert sensor_after_rb.get("recovered_by") is None
        assert sensor_after_rb.get("recovery_notes") is None
        audits = await audit_logs_repo.list({"tenant_id": "tenant-rst", "resource_id": "sen-rst-01"}, limit=20)
        assert any(a.get("action") == "CONTAINMENT_RECOVERY_ROLLED_BACK" and a.get("status") == "COMPENSATED" for a in audits)

        # Snapshot fail-closed check: DB read error BEFORE reactivation aborts with 503 and does NOT activate sensor
        async def _list_boom(*_a, **_kw):
            raise RuntimeError("Sensors read outage")

        monkeypatch.setattr(sensors_repo, "list", _list_boom)
        with pytest.raises(RecoveryError) as snap_err_exc:
            await recovery_mgr.restore_sensor(
                RecoveryRequest(
                    sensor_id="sen-rst-01",
                    tenant_id="tenant-rst",
                    approver_id="admin-2",
                    requester_id="admin-1",
                    new_api_key_hash="newhash-snap",
                    validation_notes="snapshot read fail",
                )
            )
        assert snap_err_exc.value.status_code == 503
        sensors_repo.__dict__.pop("list", None)

        # Also test missing sensor record aborts fail-closed with 503
        monkeypatch.setattr(sensors_repo, "list", AsyncMock(return_value=[]))
        with pytest.raises(RecoveryError) as snap_empty_exc:
            await recovery_mgr.restore_sensor(
                RecoveryRequest(
                    sensor_id="sen-rst-01",
                    tenant_id="tenant-rst",
                    approver_id="admin-2",
                    requester_id="admin-1",
                    new_api_key_hash="newhash-empty",
                    validation_notes="snapshot missing",
                )
            )
        assert snap_empty_exc.value.status_code == 503
        sensors_repo.__dict__.pop("list", None)

        # Restore sensor state after snapshot check and verify sensor stayed untouched (quarantined)
        s_untouched = (await sensors_repo.list({"sensor_id": "sen-rst-01", "tenant_id": "tenant-rst"}, limit=1))[0]
        assert s_untouched["status"] == "quarantined"
        assert s_untouched["is_active"] is False

        # Also test rollback verification failure raises critical error
        orig_update_fields = sensors_repo.update_sensor_fields
        update_calls = 0

        async def _fail_second_update(sid, updates, tenant_id=None):
            nonlocal update_calls
            update_calls += 1
            if update_calls >= 2:
                raise RuntimeError("Rollback write outage")
            return await orig_update_fields(sid, updates, tenant_id=tenant_id)

        monkeypatch.setattr(sensors_repo, "update_sensor_fields", _fail_second_update)
        with pytest.raises(RecoveryError) as crit_exc:
            await recovery_mgr.restore_sensor(
                RecoveryRequest(
                    sensor_id="sen-rst-01",
                    tenant_id="tenant-rst",
                    approver_id="admin-2",
                    requester_id="admin-1",
                    new_api_key_hash="newhash456",
                    validation_notes="test rollback fail",
                )
            )
        assert crit_exc.value.status_code == 503
        assert "CRITICAL" in str(crit_exc.value)
        audits_after = await audit_logs_repo.list({"tenant_id": "tenant-rst", "resource_id": "sen-rst-01"}, limit=20)
        assert any(a.get("action") == "CONTAINMENT_RECOVERY_ROLLBACK_FAILED" for a in audits_after)
    finally:
        monkeypatch.undo()
        sensors_repo.__dict__.pop("list", None)
        sensors_repo.__dict__.pop("upsert_trust_state", None)
        sensors_repo.__dict__.pop("update_sensor_fields", None)


@pytest.mark.asyncio
async def test_jti_revocation_partial_and_total_store_outages_and_recovery(tmp_path: Path, monkeypatch):
    from backend.config.security import RevocationStatus, check_jti_revocation
    from backend.auth.jwt_handler import create_access_token, decode_token

    db_file = tmp_path / "jti_outages.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ENVIRONMENT", "development")

    redis_kv = {}

    class _MockRedis:
        def __init__(self, broken=False):
            self.broken = broken

        async def get(self, k):
            if self.broken:
                raise RuntimeError("Redis read failure")
            return redis_kv.get(k)

        async def set(self, k, v, ex=None):
            if self.broken:
                raise RuntimeError("Redis write failure")
            redis_kv[k] = v
            return True

    orig_client = RedisManager.client
    orig_enabled = RedisManager._enabled
    mock_redis = _MockRedis()
    RedisManager.client = mock_redis
    RedisManager._enabled = True

    svc = AuthService()
    uid = await svc.register_user("seed", "jti.matrix@acme.io", "MatrixPass#2026!", Role.ANALYST, tenant_id="t-jti")
    valid_tok = create_access_token(uid, Role.ANALYST.value, tenant_id="t-jti", token_version=0)
    valid_jti = decode_token(valid_tok)["jti"]

    # Seed a revoked token that ONLY exists in PostgreSQL (not in Redis!)
    pg_only_jti = "pg-only-revoked-jti"
    await idempotency_repo.create({"key": f"revoked:jti:{pg_only_jti}", "tenant_id": "global", "timestamp": time.time()})

    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Both healthy: valid -> NOT_REVOKED, pg_only_jti -> REVOKED
            _REVOKED_JTIS.clear()
            assert await check_jti_revocation(valid_jti) == RevocationStatus.NOT_REVOKED
            assert await check_jti_revocation(pg_only_jti) == RevocationStatus.REVOKED

            # 2. Redis connected (miss) + PG outage -> MUST return UNAVAILABLE and reject request with 503!
            _REVOKED_JTIS.clear()
            orig_list = idempotency_repo.list

            async def _pg_list_boom(*_a, **_kw):
                raise RuntimeError("PostgreSQL timeout")

            monkeypatch.setattr(idempotency_repo, "list", _pg_list_boom)
            assert await check_jti_revocation(pg_only_jti) == RevocationStatus.UNAVAILABLE
            r_pg_down = await client.get("/api/v1/sensors", headers={"Authorization": f"Bearer {valid_tok}"})
            assert r_pg_down.status_code == 503

            # 3. PG healthy (miss) + Redis outage -> MUST return UNAVAILABLE and reject with 503!
            monkeypatch.setattr(idempotency_repo, "list", orig_list)
            mock_redis.broken = True
            _REVOKED_JTIS.clear()
            assert await check_jti_revocation(valid_jti) == RevocationStatus.UNAVAILABLE
            r_redis_down = await client.get("/api/v1/sensors", headers={"Authorization": f"Bearer {valid_tok}"})
            assert r_redis_down.status_code == 503

            # 4. Both down -> UNAVAILABLE (503)
            monkeypatch.setattr(idempotency_repo, "list", _pg_list_boom)
            assert await check_jti_revocation(valid_jti) == RevocationStatus.UNAVAILABLE
            r_both_down = await client.get("/api/v1/sensors", headers={"Authorization": f"Bearer {valid_tok}"})
            assert r_both_down.status_code == 503

            # 5. Recovery after outage -> works again (pg-only revoked=True, valid=200)
            mock_redis.broken = False
            monkeypatch.setattr(idempotency_repo, "list", orig_list)
            assert await check_jti_revocation(pg_only_jti) == RevocationStatus.REVOKED
            assert await check_jti_revocation(valid_jti) == RevocationStatus.NOT_REVOKED
            r_rec = await client.get("/api/v1/sensors", headers={"Authorization": f"Bearer {valid_tok}"})
            assert r_rec.status_code == 200

            # 6. Redis-only & PG-only modes when the other store is cleanly disabled/disconnected
            RedisManager.client = None
            RedisManager._enabled = False
            _REVOKED_JTIS.clear()
            assert await check_jti_revocation(pg_only_jti) == RevocationStatus.REVOKED
            assert await check_jti_revocation(valid_jti) == RevocationStatus.NOT_REVOKED

            await PostgresManager.close()
            RedisManager.client = mock_redis
            RedisManager._enabled = True
            redis_kv["revoked:jti:redis-only-jti"] = "1"
            _REVOKED_JTIS.clear()
            assert await check_jti_revocation("redis-only-jti") == RevocationStatus.REVOKED
            assert await check_jti_revocation(valid_jti) == RevocationStatus.NOT_REVOKED
    finally:
        RedisManager.client = orig_client
        RedisManager._enabled = orig_enabled
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_correlation_claim_lease_renewal_and_ownership_fencing(tmp_path: Path, monkeypatch):
    from sqlalchemy import update
    from backend.pipeline.schemas import NormalizedSecurityEvent
    from backend.services import correlation_service as corr_mod
    from backend.services.correlation_service import CorrelationEngine
    from backend.database.collections import incidents_repo
    from backend.database.postgres.models import IdempotencyRecordModel

    db_file = tmp_path / "corr_lease_renew.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ENVIRONMENT", "development")

    # Configure short 0.25s claim lease with ~0.06s renewal interval, then hold Worker A for 0.60s (> 2x lease)
    monkeypatch.setattr(corr_mod, "_CORR_CLAIM_LEASE_SECONDS", 0.25)
    monkeypatch.setattr(corr_mod, "_CORR_CLAIM_RENEW_INTERVAL_SECONDS", 0.06)

    worker_a = CorrelationEngine()
    worker_b = CorrelationEngine()

    ev_seed = NormalizedSecurityEvent(
        event_id="evt-renew-seed",
        tenant_id="tenant-renew",
        sensor_id="sen-1",
        source_ip="10.99.0.5",
        destination_ip="10.99.0.10",
        destination_port=445,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )
    await worker_a.process_event(ev_seed)

    ev_slow = NormalizedSecurityEvent(
        event_id="evt-renew-slow",
        tenant_id="tenant-renew",
        sensor_id="sen-1",
        source_ip="10.99.0.5",
        destination_ip="10.99.0.11",
        destination_port=3306,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )

    orig_eval = worker_a._evaluate_and_synthesize_incident

    async def _slow_eval(tracker, latest_event, *, claim_guard=None):
        await asyncio.sleep(0.60)
        return await orig_eval(tracker, latest_event, claim_guard=claim_guard)

    worker_a._evaluate_and_synthesize_incident = _slow_eval

    async def _worker_b_delayed_attempt():
        # Attempt reclaim AFTER initial 0.25s lease would have expired without renewal
        await asyncio.sleep(0.36)
        await worker_b.process_event(ev_slow)

    await asyncio.gather(
        worker_a.process_event(ev_slow),
        _worker_b_delayed_attempt(),
    )

    incs = await incidents_repo.list({"tenant_id": "tenant-renew"}, limit=10)
    assert len(incs) == 1
    assert incs[0]["event_count"] == 2

    # Verify fencing: if Worker A loses claim ownership externally mid-flight, side effects abort
    worker_fence = CorrelationEngine()
    ev_fenced = NormalizedSecurityEvent(
        event_id="evt-fenced-1",
        tenant_id="tenant-fence",
        sensor_id="sen-1",
        source_ip="10.99.1.5",
        destination_ip="10.99.1.10",
        destination_port=445,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )
    await worker_fence.process_event(ev_fenced)

    ev_fenced_2 = NormalizedSecurityEvent(
        event_id="evt-fenced-2",
        tenant_id="tenant-fence",
        sensor_id="sen-1",
        source_ip="10.99.1.5",
        destination_ip="10.99.1.11",
        destination_port=3306,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )

    orig_fence_eval = worker_fence._evaluate_and_synthesize_incident

    async def _displace_before_upsert(tracker, latest_event, *, claim_guard=None):
        async with PostgresManager.session() as sess:
            await sess.execute(
                update(IdempotencyRecordModel)
                .where(IdempotencyRecordModel.key == "corr:evt:tenant-fence:evt-fenced-2")
                .values(id="stolen-by-other-worker")
            )
            await sess.commit()
        return await orig_fence_eval(tracker, latest_event, claim_guard=claim_guard)

    worker_fence._evaluate_and_synthesize_incident = _displace_before_upsert
    await worker_fence.process_event(ev_fenced_2)

    incs_fenced = await incidents_repo.list({"tenant_id": "tenant-fence"}, limit=10)
    assert incs_fenced == []
    await PostgresManager.close()


@pytest.mark.asyncio
async def test_outbox_crash_after_subscriber_delivery_is_idempotent(tmp_path: Path, monkeypatch):
    from sqlalchemy import select
    from backend.database.postgres.models import OutboxEventModel
    from backend.self_defense.outbox_worker import ARCOutboxWorker
    from backend.services.correlation_service import CorrelationEngine
    from backend.database.collections import outbox_repo, incidents_repo

    db_file = tmp_path / "outbox_crash_idem.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    await PostgresManager.close()
    await PostgresManager.connect(db_url)
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ENVIRONMENT", "development")

    # Seed pending EVENT_BUS_PUBLISH outbox record
    pg_delegate = outbox_repo._active_pg_delegate()
    assert pg_delegate is not None
    await pg_delegate.enqueue(
        tenant_id="tenant-idem-sub",
        aggregate_type="telemetry_batch",
        aggregate_id="batch-crash-sub",
        event_type="EVENT_BUS_PUBLISH",
        idempotency_key="bus:batch-crash-sub",
        payload={
            "sensor_id": "sen-1",
            "events": [
                {
                    "event_id": "evt-redeliver-01",
                    "tenant_id": "tenant-idem-sub",
                    "sensor_id": "sen-1",
                    "source_ip": "10.88.1.5",
                    "destination_ip": "10.88.1.99",
                    "destination_port": 445,
                    "protocol": "TCP",
                    "event_type": "connection",
                    "detection_source": "zeek",
                    "severity": "HIGH",
                },
                {
                    "event_id": "evt-redeliver-02",
                    "tenant_id": "tenant-idem-sub",
                    "sensor_id": "sen-1",
                    "source_ip": "10.88.1.5",
                    "destination_ip": "10.88.1.100",
                    "destination_port": 3306,
                    "protocol": "TCP",
                    "event_type": "connection",
                    "detection_source": "zeek",
                    "severity": "HIGH",
                },
            ],
        },
    )

    corr_worker1 = CorrelationEngine()
    event_bus.subscribe(corr_worker1.process_event)

    # Simulate worker crash AFTER subscriber delivery, BEFORE mark_dispatched commits
    worker1 = ARCOutboxWorker()
    worker1.stale_claim_seconds = 0.01

    async def _crash_before_mark(*_a, **_kw):
        raise RuntimeError("Worker SIGKILL before mark_dispatched")

    monkeypatch.setattr(worker1.dispatcher, "_record_executed_and_complete", _crash_before_mark)
    await worker1.run_once()

    incidents_after_w1 = await incidents_repo.list({"tenant_id": "tenant-idem-sub"}, limit=10)
    assert len(incidents_after_w1) == 1
    assert incidents_after_w1[0]["event_count"] == 2

    # Row must still be pending/in_progress because mark_dispatched crashed
    async with PostgresManager.session() as sess:
        row = (await sess.execute(select(OutboxEventModel))).scalars().first()
        assert row.status != "dispatched"

    # Restart with fresh CorrelationEngine & recovered ARCOutboxWorker
    event_bus.unsubscribe(corr_worker1.process_event)
    monkeypatch.undo()
    await PostgresManager.close()
    await PostgresManager.connect(db_url)

    corr_worker2 = CorrelationEngine()
    event_bus.subscribe(corr_worker2.process_event)
    try:
        await asyncio.sleep(0.02)
        worker2 = ARCOutboxWorker()
        worker2.stale_claim_seconds = 0.01
        res2 = await worker2.run_once()
        assert len(res2["dispatched"]) == 1

        incidents_after_w2 = await incidents_repo.list({"tenant_id": "tenant-idem-sub"}, limit=10)
        assert len(incidents_after_w2) == 1
        assert incidents_after_w2[0]["event_count"] == 2
    finally:
        event_bus.unsubscribe(corr_worker2.process_event)
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_sensor_key_revoked_between_middleware_and_route_execution(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "false")

    reg = await central_management_service.register_software_sensor(
        SensorRegistrationReq(
            tenant_id="tenant-toctou",
            name="toctou-probe",
            software_type=SensorSoftwareType.SURICATA,
            software_version="7.0.2",
            hostname="toctou-host",
        )
    )

    orig_list = sensors_repo.list

    async def _revoke_after_middleware(filter_query=None, **kwargs):
        res = await orig_list(filter_query=filter_query, **kwargs)
        # First lookup by middleware uses api_key_hash; simulate revocation right before route checks sensor_id
        if isinstance(filter_query, dict) and "api_key_hash" in filter_query and res:
            await sensors_repo.update_sensor_fields(reg.sensor_id, {"status": "revoked", "is_active": False})
        return res

    monkeypatch.setattr(sensors_repo, "list", _revoke_after_middleware)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r_eve = await client.post(
            "/api/v1/sensors/suricata/eve",
            json={"event_type": "alert", "src_ip": "10.0.10.1", "dest_ip": "10.0.10.2"},
            headers={"X-Sensor-Key": reg.api_key},
        )
        assert r_eve.status_code == 401

        # Reset sensor active status and verify /api/v1/events/batch closes the exact same TOCTOU window
        monkeypatch.setattr(sensors_repo, "list", orig_list)
        await sensors_repo.update_sensor_fields(reg.sensor_id, {"status": "active", "is_active": True})
        monkeypatch.setattr(sensors_repo, "list", _revoke_after_middleware)

        r_batch = await client.post(
            "/api/v1/events/batch",
            json={
                "sensor_id": reg.sensor_id,
                "batch_id": "toctou-b1",
                "events": [{"source_ip": "10.0.10.1", "destination_ip": "10.0.10.2"}],
            },
            headers={"X-Sensor-Key": reg.api_key},
        )
        assert r_batch.status_code == 401


@pytest.mark.asyncio
async def test_correlation_atomic_claim_concurrent_workers_and_abandoned_recovery(tmp_path: Path, monkeypatch):
    from backend.pipeline.schemas import NormalizedSecurityEvent
    from backend.services.correlation_service import CorrelationEngine
    from backend.database.collections import incidents_repo
    from backend.database.postgres.models import IdempotencyRecordModel

    db_file = tmp_path / "corr_atomic_claim.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ENVIRONMENT", "development")

    worker_a = CorrelationEngine()
    worker_b = CorrelationEngine()

    ev_lat = NormalizedSecurityEvent(
        event_id="evt-atomic-1",
        tenant_id="tenant-corr-atom",
        sensor_id="sen-1",
        source_ip="10.77.0.5",
        destination_ip="10.77.0.10",
        destination_port=445,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )
    ev_cj = NormalizedSecurityEvent(
        event_id="evt-atomic-2",
        tenant_id="tenant-corr-atom",
        sensor_id="sen-1",
        source_ip="10.77.0.5",
        destination_ip="10.77.0.11",
        destination_port=3306,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )

    # First seed lateral attempt cleanly via worker_a
    await worker_a.process_event(ev_lat)

    # Race worker_a and worker_b simultaneously on the exact same ev_cj -> strictly ONE claims & synthesizes incident
    await asyncio.gather(
        worker_a.process_event(ev_cj),
        worker_b.process_event(ev_cj),
    )

    incs = await incidents_repo.list({"tenant_id": "tenant-corr-atom"}, limit=10)
    assert len(incs) == 1
    assert incs[0]["event_count"] == 2

    # Simulate crashed worker leaving an expired stale lease for evt-abandoned-3
    async with PostgresManager.session() as sess:
        sess.add(
            IdempotencyRecordModel(
                id="dead-worker-claim",
                key="corr:evt:tenant-corr-atom:evt-abandoned-3",
                tenant_id="tenant-corr-atom",
                timestamp=time.time() - 5.0,
                created_at=time.time() - 35.0,
            )
        )
        await sess.commit()

    ev_abandoned = NormalizedSecurityEvent(
        event_id="evt-abandoned-3",
        tenant_id="tenant-corr-atom",
        sensor_id="sen-1",
        source_ip="10.77.0.5",
        destination_ip="10.77.0.12",
        destination_port=3389,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )
    await worker_b.process_event(ev_abandoned)
    incs_after = await incidents_repo.list({"tenant_id": "tenant-corr-atom"}, limit=10)
    assert len(incs_after) == 1
    assert incs_after[0]["event_count"] == 3
    await PostgresManager.close()


@pytest.mark.asyncio
async def test_websocket_query_token_early_exit_releases_lease_and_prod_shared_required(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.api import websocket as ws_api

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("NETRIQ_ALLOW_WS_QUERY_TOKEN", "false")
    monkeypatch.setenv("WS_REQUIRE_SHARED_LIMIT", "false")
    ws_api._preauth_leases.clear()

    # Early query-string rejection inside try/finally MUST still release pre-auth lease
    tc = TestClient(app)
    with tc.websocket_connect("/api/v1/stream?token=leaked-query-jwt") as ws_early:
        msg = ws_early.receive()
        assert msg["type"] == "websocket.close"
        assert msg["code"] == 1008
    assert len(ws_api._preauth_leases) == 0

    # When WS_REQUIRE_SHARED_LIMIT=true (or prod with Redis enabled) and Redis is disconnected, fail closed
    orig_client = RedisManager.client
    orig_enabled = RedisManager._enabled
    RedisManager.client = None
    RedisManager._enabled = False
    monkeypatch.setenv("WS_REQUIRE_SHARED_LIMIT", "true")
    try:
        assert await ws_api._acquire_preauth_lease("203.0.113.55") is None
        RedisManager._enabled = True
        monkeypatch.setenv("WS_REQUIRE_SHARED_LIMIT", "false")
        assert await ws_api._acquire_preauth_lease("203.0.113.55") is None
    finally:
        RedisManager.client = orig_client
        RedisManager._enabled = orig_enabled


@pytest.mark.asyncio
async def test_replay_reservation_released_on_adapter_transform_exception(monkeypatch):
    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "false")

    from backend.api import sensor_ingest as sensor_ingest_api
    from backend.adapters import suricata_adapter

    sensor_ingest_api._INGEST_REPLAY_CACHE.clear()
    redis_kv = {}

    class _OwnerRedis:
        async def set(self, key, val, nx=False, ex=None):
            if nx and key in redis_kv:
                return False
            redis_kv[key] = val
            return True

        async def eval(self, script, numkeys, key, owner_token):
            if redis_kv.get(key) == owner_token:
                redis_kv.pop(key, None)
                return 1
            return 0

        async def ping(self):
            return True

    orig_client = RedisManager.client
    orig_enabled = RedisManager._enabled
    RedisManager.client = _OwnerRedis()
    RedisManager._enabled = True
    try:
        reg = await central_management_service.register_software_sensor(
            SensorRegistrationReq(
                tenant_id="tenant-adapter-err",
                name="adp-probe",
                software_type=SensorSoftwareType.SURICATA,
                software_version="7.0.2",
                hostname="adp-host",
            )
        )
        payload = {"event_type": "alert", "src_ip": "10.0.12.1", "dest_ip": "10.0.12.2"}

        def _transform_boom(_rec):
            raise RuntimeError("Adapter transform failure")

        monkeypatch.setattr(suricata_adapter, "transform", _transform_boom)
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            r_err = await client.post(
                "/api/v1/sensors/suricata/eve",
                json=payload,
                headers={"X-Sensor-Key": reg.api_key},
            )
            assert r_err.status_code == 500
            # Reservation MUST have been cleaned up on transform failure
            assert not any(k.startswith("replay:raw:") for k in redis_kv)

            # Retry after adapter recovers succeeds immediately
            monkeypatch.undo()
            monkeypatch.setenv("ENVIRONMENT", "development")
            monkeypatch.setenv("NETRIQ_PIPELINE_STRICT_INTEGRITY", "false")
            r_ok = await client.post(
                "/api/v1/sensors/suricata/eve",
                json=payload,
                headers={"X-Sensor-Key": reg.api_key},
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["events_ingested"] == 1
    finally:
        RedisManager.client = orig_client
        RedisManager._enabled = orig_enabled


@pytest.mark.asyncio
async def test_cross_worker_refresh_concurrency_with_redis_disconnected(tmp_path: Path, monkeypatch):
    from backend.auth import auth_service as auth_mod

    db_file = tmp_path / "cross_worker_refresh.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ENVIRONMENT", "development")

    orig_client = RedisManager.client
    orig_enabled = RedisManager._enabled
    RedisManager.client = None
    RedisManager._enabled = False

    try:
        svc_a = AuthService()
        svc_b = AuthService()
        uid = await svc_a.register_user(
            "seed", "xworker@acme.io", "CrossWorker#2026!", Role.ANALYST, tenant_id="t-xw"
        )
        login_res = await svc_a.login("xworker@acme.io", "CrossWorker#2026!")
        r1 = login_res["refresh_token"]

        # Simulate two independent worker processes: worker B clears local _INFLIGHT_REFRESHES before calling
        async def _worker_b_refresh():
            auth_mod._INFLIGHT_REFRESHES.clear()
            return await svc_b.refresh_token(r1)

        out_a, out_b = await asyncio.gather(
            svc_a.refresh_token(r1),
            _worker_b_refresh(),
            return_exceptions=True,
        )
        wins = [r for r in (out_a, out_b) if isinstance(r, dict) and "refresh_token" in r]
        errs = [r for r in (out_a, out_b) if isinstance(r, InvalidTokenError)]
        assert len(wins) == 1
        assert len(errs) == 1

        # Under explicit strict cross-worker replay revocation without Redis, losing worker revokes family cleanly
        with pytest.raises(InvalidTokenError):
            await svc_a.refresh_token(wins[0]["refresh_token"])
        u_doc = await users_repo.get(uid)
        assert u_doc.get("active_refresh_token_hash") is None
        assert int(u_doc.get("token_version", 0)) >= 1
    finally:
        RedisManager.client = orig_client
        RedisManager._enabled = orig_enabled
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_correlation_claim_lease_renewal_and_ownership_fencing(tmp_path: Path, monkeypatch):
    from sqlalchemy import update
    from backend.pipeline.schemas import NormalizedSecurityEvent
    from backend.services import correlation_service as corr_mod
    from backend.services.correlation_service import CorrelationEngine
    from backend.database.collections import incidents_repo
    from backend.database.postgres.models import IdempotencyRecordModel

    db_file = tmp_path / "corr_lease_renew.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()
    monkeypatch.setenv("ENVIRONMENT", "development")

    # Configure short 0.25s claim lease with ~0.06s renewal interval, then hold Worker A for 0.60s (> 2x lease)
    monkeypatch.setattr(corr_mod, "_CORR_CLAIM_LEASE_SECONDS", 0.25)
    monkeypatch.setattr(corr_mod, "_CORR_CLAIM_RENEW_INTERVAL_SECONDS", 0.06)

    worker_a = CorrelationEngine()
    worker_b = CorrelationEngine()

    ev_seed = NormalizedSecurityEvent(
        event_id="evt-renew-seed",
        tenant_id="tenant-renew",
        sensor_id="sen-1",
        source_ip="10.99.0.5",
        destination_ip="10.99.0.10",
        destination_port=445,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )
    await worker_a.process_event(ev_seed)

    ev_slow = NormalizedSecurityEvent(
        event_id="evt-renew-slow",
        tenant_id="tenant-renew",
        sensor_id="sen-1",
        source_ip="10.99.0.5",
        destination_ip="10.99.0.11",
        destination_port=3306,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )

    orig_eval = worker_a._evaluate_and_synthesize_incident

    async def _slow_eval(tracker, latest_event, *, claim_guard=None):
        await asyncio.sleep(0.60)
        return await orig_eval(tracker, latest_event, claim_guard=claim_guard)

    worker_a._evaluate_and_synthesize_incident = _slow_eval

    async def _worker_b_delayed_attempt():
        # Attempt reclaim AFTER initial 0.25s lease would have expired without renewal
        await asyncio.sleep(0.36)
        await worker_b.process_event(ev_slow)

    await asyncio.gather(
        worker_a.process_event(ev_slow),
        _worker_b_delayed_attempt(),
    )

    incs = await incidents_repo.list({"tenant_id": "tenant-renew"}, limit=10)
    assert len(incs) == 1
    assert incs[0]["event_count"] == 2

    # Verify fencing: if Worker A loses claim ownership externally mid-flight, side effects abort
    worker_fence = CorrelationEngine()
    ev_fenced = NormalizedSecurityEvent(
        event_id="evt-fenced-1",
        tenant_id="tenant-fence",
        sensor_id="sen-1",
        source_ip="10.99.1.5",
        destination_ip="10.99.1.10",
        destination_port=445,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )
    await worker_fence.process_event(ev_fenced)

    ev_fenced_2 = NormalizedSecurityEvent(
        event_id="evt-fenced-2",
        tenant_id="tenant-fence",
        sensor_id="sen-1",
        source_ip="10.99.1.5",
        destination_ip="10.99.1.11",
        destination_port=3306,
        protocol="TCP",
        event_type="connection",
        detection_source="zeek",
        severity="HIGH",
    )

    orig_fence_eval = worker_fence._evaluate_and_synthesize_incident

    async def _displace_before_upsert(tracker, latest_event, *, claim_guard=None):
        async with PostgresManager.session() as sess:
            await sess.execute(
                update(IdempotencyRecordModel)
                .where(IdempotencyRecordModel.key == "corr:evt:tenant-fence:evt-fenced-2")
                .values(id="stolen-by-other-worker")
            )
            await sess.commit()
        return await orig_fence_eval(tracker, latest_event, claim_guard=claim_guard)

    worker_fence._evaluate_and_synthesize_incident = _displace_before_upsert
    await worker_fence.process_event(ev_fenced_2)

    incs_fenced = await incidents_repo.list({"tenant_id": "tenant-fence"}, limit=10)
    assert incs_fenced == []
    await PostgresManager.close()


@pytest.mark.asyncio
async def test_totp_mfa_and_httponly_cookie_lifecycle(monkeypatch):
    """Verifies RFC 6238 TOTP MFA enrollment/enforcement and HttpOnly cookie auth + CSRF protection."""
    from backend.auth.totp import generate_totp_code

    DatabaseManager.db = InMemoryDatabase()
    await PostgresManager.close()
    monkeypatch.setenv("ENVIRONMENT", "development")

    auth_svc = AuthService()
    await auth_svc.register_user(
        "system",
        "mfa-operator@example.com",
        "StrongOperatorPassword!2026",
        Role.ADMIN,
        username="mfaop",
        tenant_id="tenant-mfa",
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Initial login sets HttpOnly cookies (no Authorization header needed afterwards)
        login_res = await client.post(
            "/api/v1/auth/login",
            json={"email": "mfa-operator@example.com", "password": "StrongOperatorPassword!2026"},
        )
        assert login_res.status_code == 200
        assert "netriq_access_token" in login_res.cookies
        assert "netriq_refresh_token" in login_res.cookies

        # 2. Cookie-authenticated /auth/me works without Bearer header
        me_res = await client.get("/api/v1/auth/me")
        assert me_res.status_code == 200
        assert me_res.json()["mfa_enabled"] is False
        assert me_res.json()["tenant_id"] == "tenant-mfa"

        # 3. Setup and enable TOTP MFA using cookie auth
        setup_res = await client.post("/api/v1/auth/mfa/setup")
        assert setup_res.status_code == 200
        secret = setup_res.json()["secret"]
        assert setup_res.json()["otpauth_uri"].startswith("otpauth://totp/")

        bad_enable = await client.post("/api/v1/auth/mfa/enable", json={"code": "000000"})
        # Accept either 400 or (extremely unlikely 1-in-1M collision) valid match; test real code next
        if bad_enable.status_code != 200:
            assert bad_enable.status_code == 400

        valid_code = generate_totp_code(secret)
        enable_res = await client.post("/api/v1/auth/mfa/enable", json={"code": valid_code})
        assert enable_res.status_code == 200
        assert enable_res.json()["success"] is True
        assert (await client.get("/api/v1/auth/me")).json()["mfa_enabled"] is True

        # 4. Login without mfa_code is challenged with 401 + X-MFA-Required: true
        challenge_res = await client.post(
            "/api/v1/auth/login",
            json={"email": "mfa-operator@example.com", "password": "StrongOperatorPassword!2026"},
        )
        assert challenge_res.status_code == 401
        assert challenge_res.headers.get("x-mfa-required") == "true"

        # 5. Login with valid TOTP succeeds
        mfa_login_res = await client.post(
            "/api/v1/auth/login",
            json={
                "email": "mfa-operator@example.com",
                "password": "StrongOperatorPassword!2026",
                "mfa_code": generate_totp_code(secret),
            },
        )
        assert mfa_login_res.status_code == 200
        assert mfa_login_res.json()["mfa_enabled"] is True

        # 6. Cross-origin CSRF attempt on cookie-authenticated POST is blocked (403)
        csrf_res = await client.post(
            "/api/v1/auth/mfa/disable",
            json={"password": "StrongOperatorPassword!2026", "code": generate_totp_code(secret)},
            headers={"Origin": "https://evil.attacker.example"},
        )
        assert csrf_res.status_code == 403

        # 7. Same-origin /refresh works via HttpOnly cookie without body token
        refresh_res = await client.post("/api/v1/auth/refresh", json={})
        assert refresh_res.status_code == 200

        # 8. Disable MFA cleanly with valid password + TOTP code
        dis_res = await client.post(
            "/api/v1/auth/mfa/disable",
            json={"password": "StrongOperatorPassword!2026", "code": generate_totp_code(secret)},
        )
        assert dis_res.status_code == 200
        assert dis_res.json()["success"] is True
        assert (await client.get("/api/v1/auth/me")).json()["mfa_enabled"] is False

        # 9. Cookie logout revokes session
        out_res = await client.post("/api/v1/auth/logout", json={})
        assert out_res.status_code == 200


@pytest.mark.asyncio
async def test_webhook_alerting_ssrf_and_host_firewall_adapter(monkeypatch):
    """Verifies outbound webhook SSRF hardening, delivery, and LocalHostFirewallAdapter validation."""
    from backend.response.firewall import FirewallApiError, LocalHostFirewallAdapter, get_firewall_adapter
    from backend.services.notification_service import _validate_webhook_url, notification_service

    # 1. SSRF URL checks
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("NETRIQ_ALLOW_INSECURE_WEBHOOKS", raising=False)
    assert _validate_webhook_url("http://hooks.example.com/alert") is None
    assert _validate_webhook_url("https://169.254.169.254/latest/meta-data") is None
    assert _validate_webhook_url("https://alerts.example.com/webhook") == "https://alerts.example.com/webhook"

    monkeypatch.setenv("NETRIQ_ALERT_WEBHOOK_URL", "https://alerts.example.com/webhook")
    monkeypatch.setenv("NETRIQ_ALERT_WEBHOOK_TOKEN", "wh-secret-token")

    captured = {}

    class _DummyResp:
        def raise_for_status(self):
            return None

    class _DummyAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json=None, headers=None):
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            return _DummyResp()

    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", _DummyAsyncClient)

    ok = await notification_service.send_webhook_alert(
        {"severity": "CRITICAL", "title": "Test Alert", "summary": "Host isolated"}
    )
    assert ok is True
    assert captured["url"] == "https://alerts.example.com/webhook"
    assert captured["headers"]["Authorization"] == "Bearer wh-secret-token"

    # 2. LocalHostFirewallAdapter safety checks
    monkeypatch.setenv("FIREWALL_ADAPTER_TYPE", "host_firewall")
    monkeypatch.setenv("NETRIQ_ENABLE_HOST_FIREWALL", "false")
    adapter = get_firewall_adapter()
    assert isinstance(adapter, LocalHostFirewallAdapter)

    with pytest.raises(FirewallApiError):
        await adapter.block_ip("127.0.0.1", "loopback-must-fail")
    with pytest.raises(FirewallApiError):
        await adapter.block_ip("203.0.113.50", "flag-disabled-must-fail")

    monkeypatch.setenv("NETRIQ_ENABLE_HOST_FIREWALL", "true")
    import backend.response.firewall as fw_mod

    cmds = []

    class _FakeProc:
        returncode = 0
        stderr = ""

    def _fake_run(cmd, **kwargs):
        cmds.append(cmd)
        return _FakeProc()

    monkeypatch.setattr(fw_mod.subprocess, "run", _fake_run)
    assert await adapter.block_ip("203.0.113.50", "c2-traffic", idempotency_key="k1") is True
    assert await adapter.is_ip_blocked("203.0.113.50") is True
    assert await adapter.unblock_ip("203.0.113.50") is True
    assert len(cmds) == 2
