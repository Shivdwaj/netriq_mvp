"""
tests/integration/test_stage5_hardening.py

Stage 5 Red-Team Validation Suite covering Criticals 2–6:
- Critical 2: MongoDB -> PostgreSQL migration, referential integrity, hash-chain & rollback
- Critical 3: Durable disk-backed WAL event spool surviving restart, dedup & saturation alerts
- Critical 4: Multi-instance shared PostgreSQL rate-limit fallback when Redis goes offline + fail-closed auth
- Critical 5: ARC outbox atomic claim, concurrent workers, and crash-after-side-effect idempotency
- Critical 6: Post-upload SHA-256 read-back verification, retention/RBAC deletion guard & CrossStoreReconciler
"""

import asyncio
import hashlib
import time
from pathlib import Path

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from backend.database.clickhouse import ClickHouseManager, DurableEventSpool
from backend.database.clickhouse_repos import ClickHouseEventsRepository
from backend.database.minio_store import EvidenceStorageError, MinioManager
from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.repositories import PostgresOutboxRepository
from backend.database.redis_store import RedisManager
from backend.middleware.rate_limit import RateLimitMiddleware
from backend.self_defense.outbox_dispatcher import OutboxDispatcher
from backend.services.evidence_service import EvidenceService
from backend.services.reconciler import CrossStoreReconciler
from scripts.migrate_mongo_to_postgres import MongoToPostgresMigrator


class FakeMongoCollection:
    def __init__(self, docs=None):
        self._docs = list(docs or [])

    def find(self, query=None):
        return list(self._docs)


class FakeMongoDatabase:
    def __init__(self, collections):
        self._colls = {k: FakeMongoCollection(v) for k, v in collections.items()}

    def __getitem__(self, name):
        return self._colls.setdefault(name, FakeMongoCollection([]))


class CorruptingS3Client:
    """Simulates in-transit/storage corruption after put_object."""

    def __init__(self):
        self.objects = {}
        self.deleted = []

    def head_bucket(self, Bucket):
        return {}

    def create_bucket(self, Bucket):
        return {}

    def put_object(self, Bucket, Key, Body, ContentType="", Metadata=None):
        self.objects[(Bucket, Key)] = b"CORRUPTED_TRUNCATED_BYTES"
        return {}

    def get_object(self, Bucket, Key):
        data = self.objects[(Bucket, Key)]

        class _Body:
            def read(self):
                return data

            def close(self):
                return None

        return {"Body": _Body()}

    def delete_object(self, Bucket, Key):
        self.deleted.append((Bucket, Key))
        self.objects.pop((Bucket, Key), None)
        return {}


@pytest.mark.asyncio
async def test_critical2_mongo_to_postgres_migration_verify_and_rollback(tmp_path: Path):
    db_file = tmp_path / "mig_test.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    now = time.time()
    h1 = hashlib.sha256(b"entry-1").hexdigest()
    h2 = hashlib.sha256(f"{h1}:entry-2".encode()).hexdigest()

    fake_mongo = FakeMongoDatabase(
        {
            "organizations": [
                {"_id": "org-1", "tenant_id": "t-mig", "name": "Acme Sec", "slug": "acme-sec", "admin_email": "a@acme.io", "created_at": now, "updated_at": now}
            ],
            "users": [
                {"_id": "usr-1", "tenant_id": "t-mig", "username": "alice", "email": "alice@acme.io", "role": "admin", "status": "active", "created_at": now, "updated_at": now}
            ],
            "sensors": [
                {"_id": "sen-1", "sensor_id": "sen-1", "tenant_id": "t-mig", "name": "edge-01", "created_at": now, "updated_at": now}
            ],
            "incidents": [
                {"_id": "inc-1", "tenant_id": "t-mig", "title": "Port Scan", "severity": "HIGH", "status": "new", "created_at": now, "updated_at": now}
            ],
            "incident_events": [
                {"_id": "ie-1", "tenant_id": "t-mig", "incident_id": "inc-1", "event_id": "evt-1", "timestamp_epoch": now, "added_at": now}
            ],
            "evidence": [
                {
                    "_id": "evi-1",
                    "evidence_id": "evi-1",
                    "tenant_id": "t-mig",
                    "incident_id": "inc-1",
                    "sensor_id": "sen-1",
                    "file_path": "t-mig/inc-1/evi-1.pcap",
                    "file_hash_sha256": hashlib.sha256(b"pcap-bytes").hexdigest(),
                    "captured_at": now,
                    "expires_at": now + 3600,
                    "created_at": now,
                }
            ],
            "audit_logs": [
                {"entry_id": "aud-1", "sequence_number": 1, "tenant_id": "t-mig", "action": "ORG_CREATE", "prev_hash": "0" * 64, "entry_hash": h1, "timestamp": now},
                {"entry_id": "aud-2", "sequence_number": 2, "tenant_id": "t-mig", "action": "USER_CREATE", "prev_hash": h1, "entry_hash": h2, "timestamp": now + 1},
            ],
        }
    )

    try:
        migrator = MongoToPostgresMigrator(fake_mongo, batch_id="batch-stage5")
        dry = await migrator.migrate(dry_run=True)
        assert dry["collections"]["users"]["migrated"] == 1

        res1 = await migrator.migrate(dry_run=False)
        assert res1["collections"]["incidents"]["migrated"] == 1
        assert res1["collections"]["audit_logs"]["migrated"] == 2

        # Idempotent re-run must not duplicate
        res2 = await migrator.migrate(dry_run=False)
        assert res2["collections"]["incidents"]["migrated"] == 0
        assert res2["collections"]["incidents"]["already_present"] == 1

        ver = await migrator.verify()
        assert ver["verified"] is True
        assert ver["referential_integrity"]["ok"] is True
        assert ver["cryptographic_integrity"]["ok"] is True

        # Batch rollback removes migrated rows cleanly
        rolled_back = await migrator.rollback("batch-stage5")
        assert rolled_back.get("users") == 1
        assert rolled_back.get("audit_logs") == 2
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_critical3_durable_event_spool_survives_restart_dedups_and_alerts(tmp_path: Path, monkeypatch):
    spool_file = tmp_path / "spool.db"
    duck_file = tmp_path / "analytics.duckdb"
    monkeypatch.setenv("CLICKHOUSE_ENABLED", "true")
    monkeypatch.setenv("CLICKHOUSE_ENGINE", "duckdb")
    monkeypatch.setenv("CLICKHOUSE_DUCKDB_PATH", str(duck_file))
    monkeypatch.setenv("CLICKHOUSE_SPOOL_PATH", str(spool_file))

    await ClickHouseManager.close()
    ClickHouseManager.enable_durable_spool(str(spool_file), max_batches=5)

    repo = ClickHouseEventsRepository()
    # ClickHouse client is offline -> inserts spill durably to WAL spool
    await repo.create({"event_id": "evt-spool-1", "tenant_id": "t1", "sensor_id": "s1", "source_ip": "1.1.1.1", "destination_ip": "2.2.2.2"})
    # Duplicate event_id rejected by spool deduplication
    await repo.create({"event_id": "evt-spool-1", "tenant_id": "t1", "sensor_id": "s1", "source_ip": "1.1.1.1", "destination_ip": "2.2.2.2"})
    # Fill to >= 80% saturation (4 of 5 batches)
    for idx in (2, 3, 4):
        await repo.create({"event_id": f"evt-spool-{idx}", "tenant_id": "t1", "sensor_id": "s1", "source_ip": "1.1.1.1", "destination_ip": "2.2.2.2"})

    spool_stat = ClickHouseManager.get_spool_status()
    assert spool_stat["pending_batches"] == 4
    assert spool_stat["dedup_dropped"] == 1
    assert spool_stat["saturated"] is True

    # Simulate complete backend restart: wipe in-memory buffer and close spool
    ClickHouseManager._retry_buffer.clear()
    await ClickHouseManager.close()

    # Reconnect after restart -> durable WAL spool automatically replays into DuckDB
    assert await ClickHouseManager.connect(spool_path=str(spool_file)) is True
    assert ClickHouseManager.get_spool_status()["pending_batches"] == 0

    replayed = await repo.list_by_tenant("t1", limit=10)
    assert len(replayed) == 4
    await ClickHouseManager.close()


@pytest.mark.asyncio
async def test_critical4_multi_instance_shared_rate_limit_and_fail_closed_auth(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "rl_shared.db"
    await PostgresManager.close()
    await RedisManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    def _build_app():
        a = FastAPI()
        a.add_middleware(RateLimitMiddleware, max_requests=10, window_seconds=60, auth_max=3)

        @a.post("/api/v1/auth/login")
        async def _login():
            return {"ok": True}

        return a

    app_a = _build_app()
    app_b = _build_app()

    try:
        async with AsyncClient(transport=ASGITransport(app=app_a), base_url="http://inst-a") as ca, \
                AsyncClient(transport=ASGITransport(app=app_b), base_url="http://inst-b") as cb:
            # 3 requests split across two independent backend instances share Postgres counter
            assert (await ca.post("/api/v1/auth/login")).status_code == 200
            assert (await cb.post("/api/v1/auth/login")).status_code == 200
            assert (await ca.post("/api/v1/auth/login")).status_code == 200
            # 4th request hits Instance B and is STILL rate-limited globally (429)
            r4 = await cb.post("/api/v1/auth/login")
            assert r4.status_code == 429

        # When BOTH Redis and Postgres are offline + RATE_LIMIT_AUTH_FAIL_CLOSED=true -> 503 fail closed
        await PostgresManager.close()
        monkeypatch.setenv("RATE_LIMIT_AUTH_FAIL_CLOSED", "true")
        async with AsyncClient(transport=ASGITransport(app=app_a), base_url="http://inst-a") as ca:
            r5 = await ca.post("/api/v1/auth/login")
            assert r5.status_code == 503
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_critical5_arc_outbox_concurrency_and_crash_recovery(tmp_path: Path):
    db_file = tmp_path / "outbox_crash.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    outbox_repo = PostgresOutboxRepository()
    executed_actions = []

    async def firewall_executor(evt):
        executed_actions.append(evt["id"])
        return {"blocked": True}

    try:
        # 1. Idempotent enqueue deduplicates identical idempotency_key
        oid1 = await outbox_repo.enqueue(
            tenant_id="t1",
            aggregate_type="arc_containment",
            aggregate_id="sen-99",
            event_type="STAGE_1_QUARANTINE",
            payload={"sensor_id": "sen-99"},
            idempotency_key="arc:stage1:t1:sen-99:1",
        )
        oid_dup = await outbox_repo.enqueue(
            tenant_id="t1",
            aggregate_type="arc_containment",
            aggregate_id="sen-99",
            event_type="STAGE_1_QUARANTINE",
            payload={"sensor_id": "sen-99"},
            idempotency_key="arc:stage1:t1:sen-99:1",
        )
        assert oid1 == oid_dup

        # 2. Simulate two concurrent backend workers claiming & dispatching simultaneously
        d1 = OutboxDispatcher(worker_id="worker-a")
        d2 = OutboxDispatcher(worker_id="worker-b")
        r1, r2 = await asyncio.gather(
            d1.dispatch_once(firewall_executor, reclaim_stale_seconds=None),
            d2.dispatch_once(firewall_executor, reclaim_stale_seconds=None),
        )
        assert len(executed_actions) == 1
        assert len(r1["dispatched"]) + len(r2["dispatched"]) == 1

        # 3. Crash recovery test: crash AFTER side effect persisted in idempotency ledger BEFORE outbox marked dispatched
        oid2 = await outbox_repo.enqueue(
            tenant_id="t1",
            aggregate_type="arc_containment",
            aggregate_id="sen-100",
            event_type="STAGE_2_REVOKE",
            payload={"sensor_id": "sen-100"},
            idempotency_key="arc:stage2:t1:sen-100:1",
        )
        # Simulate worker claiming then recording external execution key, then crashing while status='processing'
        claimed = await outbox_repo.claim_pending_batch("crashed-worker", limit=5)
        assert len(claimed) == 1
        from backend.database.postgres.models import IdempotencyRecordModel, OutboxEventModel
        async with PostgresManager.session() as sess:
            sess.add(IdempotencyRecordModel(key="outbox_exec:arc:stage2:t1:sen-100:1", tenant_id="t1", timestamp=time.time(), created_at=time.time()))
            obj = await sess.get(OutboxEventModel, oid2)
            obj.claimed_at = time.time() - 120.0  # stale
            await sess.commit()

        executed_actions.clear()
        recovery = await OutboxDispatcher("worker-recovery").dispatch_once(firewall_executor, reclaim_stale_seconds=30.0)
        assert recovery["reclaimed"] == 1
        assert recovery["deduplicated"] == [oid2]
        assert executed_actions == []  # Firewall action MUST NOT run twice!
    finally:
        await PostgresManager.close()


@pytest.mark.asyncio
async def test_critical6_evidence_integrity_permissions_and_reconciler(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "evi_stage5.db"
    s3_dir = tmp_path / "s3_stage5"
    await PostgresManager.close()
    await MinioManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    try:
        # 1. Corrupting S3 upload -> post-upload SHA-256 check rejects and deletes object, leaving 0 DB records
        corrupt_client = CorruptingS3Client()
        await MinioManager.connect(client_override=corrupt_client, bucket_override="netriq-evidence")
        svc = EvidenceService(base_storage_dir=tmp_path / "fallback")
        with pytest.raises(EvidenceStorageError):
            await svc.store_selective_pcap(
                tenant_id="t-evi",
                incident_id="inc-corrupt",
                sensor_id="sen-1",
                packets=[{"timestamp": 1700000000.0, "payload_hex": "deadbeef", "length": 4}],
            )
        assert len(corrupt_client.deleted) == 1
        from backend.database.collections import evidence_repo
        assert await evidence_repo.list({"tenant_id": "t-evi"}) == []

        # 2. Switch to real LocalDiskS3Client -> verify upload, permission guard, orphan & tamper reconciliation
        await MinioManager.close()
        monkeypatch.setenv("MINIO_ENABLED", "true")
        monkeypatch.setenv("MINIO_ENGINE", "local")
        monkeypatch.setenv("MINIO_LOCAL_DIR", str(s3_dir))
        await MinioManager.connect()

        evi = await svc.store_selective_pcap(
            tenant_id="t-evi",
            incident_id="inc-ok",
            sensor_id="sen-1",
            packets=[{"timestamp": 1700000000.0, "payload_hex": "deadbeef", "length": 4}],
            retention_days=14,
        )

        # Non-admin deletion blocked
        with pytest.raises(PermissionError):
            await svc.delete_evidence(evi.evidence_id, "t-evi", actor_id="analyst1", actor_role="analyst")

        # Immutable active retention blocks admin deletion too
        with pytest.raises(PermissionError):
            await svc.delete_evidence(evi.evidence_id, "t-evi", actor_id="admin1", actor_role="admin")

        # Plant an orphaned object in S3 not tracked in Postgres -> reconciler detects it
        await MinioManager.put_object("t-evi/orphan/ghost.pcap", b"orphan")
        reconciler = CrossStoreReconciler()
        report = await reconciler.reconcile_evidence("t-evi")
        assert report["healthy"] is False
        assert "t-evi/orphan/ghost.pcap" in report["orphaned_objects"]
    finally:
        await MinioManager.close()
        await PostgresManager.close()
