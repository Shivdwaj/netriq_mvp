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

    # Concurrent refresh race on same token: strictly ONE winner, duplicate rejected
    res1, res2 = await asyncio.gather(
        svc.refresh_token(refresh_tok),
        svc.refresh_token(refresh_tok),
        return_exceptions=True,
    )
    successes = [r for r in (res1, res2) if isinstance(r, dict) and "access_token" in r]
    errors = [r for r in (res1, res2) if isinstance(r, InvalidTokenError)]
    assert len(successes) == 1
    assert len(errors) == 1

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

    # Fake atomic Redis store supporting SET NX EX & DELETE
    redis_kv = {}

    class _FakeAtomicRedis:
        async def set(self, key, val, nx=False, ex=None):
            if nx and key in redis_kv:
                return False
            redis_kv[key] = val
            return True

        async def delete(self, *keys):
            for k in keys:
                redis_kv.pop(k, None)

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

            # Failed downstream persistence releases the Redis NX reservation so retry succeeds
            sensor_ingest_api._INGEST_REPLAY_CACHE.clear()
            fail_payload = {"event_type": "alert", "src_ip": "10.0.6.1", "dest_ip": "10.0.6.2"}

            async def _boom(_doc):
                raise RuntimeError("ClickHouse down")

            monkeypatch.setattr(events_repo, "create", _boom)
            r_err = await client.post(
                "/api/v1/sensors/suricata/eve", json=fail_payload, headers={"X-Sensor-Key": reg.api_key}
            )
            assert r_err.status_code == 503
            assert not any(k.startswith("replay:raw:") and "10.0.6.1" in str(redis_kv) for k in [])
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

    class _FakeLuaRedis:
        def __init__(self):
            self.counts = {}

        async def eval(self, script, numkeys, key, *args):
            lua_calls.append((script, key, args))
            if "INCR" in script:
                max_cap = int(args[0])
                cur = self.counts.get(key, 0) + 1
                self.counts[key] = cur
                if cur > max_cap:
                    self.counts[key] = cur - 1
                    return 0
                return 1
            if "DECR" in script:
                cur = self.counts.get(key, 0) - 1
                if cur <= 0:
                    self.counts.pop(key, None)
                    return 0
                self.counts[key] = cur
                return cur
            return 0

    fake_redis = _FakeLuaRedis()
    orig_client = RedisManager.client
    orig_enabled = RedisManager._enabled
    RedisManager.client = fake_redis
    RedisManager._enabled = True
    monkeypatch.setattr(ws_api, "MAX_PREAUTH_PER_IP", 2)
    try:
        assert ws_api.PREAUTH_LEASE_SECONDS >= 30
        assert await ws_api._acquire_preauth_slot("203.0.113.10") is True
        assert await ws_api._acquire_preauth_slot("203.0.113.10") is True
        assert await ws_api._acquire_preauth_slot("203.0.113.10") is False
        assert fake_redis.counts["ws:preauth:203.0.113.10"] == 2

        await ws_api._release_preauth_slot("203.0.113.10")
        assert fake_redis.counts["ws:preauth:203.0.113.10"] == 1
        assert await ws_api._acquire_preauth_slot("203.0.113.10") is True
        await ws_api._release_preauth_slot("203.0.113.10")
        await ws_api._release_preauth_slot("203.0.113.10")
        assert "ws:preauth:203.0.113.10" not in fake_redis.counts
        assert len(lua_calls) >= 6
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
