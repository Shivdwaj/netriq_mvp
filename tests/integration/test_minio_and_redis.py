"""
tests/integration/test_minio_and_redis.py

Stage 4 integration verification:
1. MinIO S3-compatible PCAP upload + SHA-256 verification backed by Postgres metadata.
2. MinIO fail-safe error propagation when enabled & offline (never silently faking success).
3. Redis optional rate-limiting & idempotency + graceful degradation when Redis goes offline.
4. Multi-store /health endpoint reporting.
"""

import hashlib
from pathlib import Path
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

from backend.main import app
from backend.database.minio_store import MinioManager, EvidenceStorageError
from backend.database.postgres.connection import PostgresManager
from backend.database.redis_store import RedisManager
from backend.services.evidence_service import EvidenceService


class FakeS3Body:
    def __init__(self, data: bytes):
        self._data = data

    def read(self) -> bytes:
        return self._data

    def close(self) -> None:
        return None


class FakeMinioS3Client:
    def __init__(self, fail_puts: bool = False):
        self.buckets = {"netriq-evidence"}
        self.objects = {}
        self.fail_puts = fail_puts

    def head_bucket(self, Bucket: str):
        if Bucket not in self.buckets:
            raise RuntimeError("Missing bucket")
        return {}

    def create_bucket(self, Bucket: str):
        self.buckets.add(Bucket)

    def put_object(self, Bucket: str, Key: str, Body: bytes, ContentType: str = "", Metadata=None):
        if self.fail_puts:
            raise ConnectionError("MinIO unreachable")
        self.objects[(Bucket, Key)] = bytes(Body)
        return {"ETag": hashlib.md5(Body).hexdigest()}

    def get_object(self, Bucket: str, Key: str):
        if (Bucket, Key) not in self.objects:
            raise KeyError(Key)
        return {"Body": FakeS3Body(self.objects[(Bucket, Key)])}


class FakeAsyncRedis:
    def __init__(self, fail_ops: bool = False):
        self.kv = {}
        self.ttls = {}
        self.fail_ops = fail_ops

    async def ping(self):
        if self.fail_ops:
            raise ConnectionError("Redis down")
        return True

    async def incr(self, key: str):
        if self.fail_ops:
            raise ConnectionError("Redis down")
        val = int(self.kv.get(key, 0)) + 1
        self.kv[key] = val
        return val

    async def expire(self, key: str, ttl: int):
        self.ttls[key] = ttl
        return True

    async def ttl(self, key: str):
        return self.ttls.get(key, 60)

    async def set(self, key: str, value: str, nx: bool = False, ex: int = 60):
        if self.fail_ops:
            raise ConnectionError("Redis down")
        if nx and key in self.kv:
            return False
        self.kv[key] = value
        self.ttls[key] = ex
        return True

    async def aclose(self):
        return None


@pytest_asyncio.fixture
async def pg_minio_env(tmp_path: Path):
    db_file = tmp_path / "netriq_stage4.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    fake_s3 = FakeMinioS3Client()
    await MinioManager.connect(client_override=fake_s3, bucket_override="netriq-evidence")
    yield tmp_path, fake_s3
    await MinioManager.close()
    await PostgresManager.close()


@pytest.mark.asyncio
async def test_minio_pcap_upload_and_sha256_verification(pg_minio_env):
    tmp_path, fake_s3 = pg_minio_env
    svc = EvidenceService(base_storage_dir=tmp_path / "local_fallback")

    evi = await svc.store_selective_pcap(
        tenant_id="tenant-evi",
        incident_id="inc-900",
        sensor_id="sen-pcap-01",
        packets=[{"timestamp": 1700000000.0, "payload_hex": "deadbeef", "length": 4}],
    )
    assert evi.storage_backend == "minio"
    assert ("netriq-evidence", evi.file_path) in fake_s3.objects

    verification = await svc.verify_evidence_integrity(evi.evidence_id, "tenant-evi")
    assert verification["verified"] is True
    assert verification["is_tampered"] is False
    assert verification["storage_backend"] == "minio"

    # Simulate tampering in object store -> SHA-256 mismatch detected
    fake_s3.objects[("netriq-evidence", evi.file_path)] = b"tampered_bytes"
    tampered_res = await svc.verify_evidence_integrity(evi.evidence_id, "tenant-evi")
    assert tampered_res["verified"] is False
    assert tampered_res["is_tampered"] is True


@pytest.mark.asyncio
async def test_minio_enabled_outage_fails_safely(pg_minio_env):
    tmp_path, fake_s3 = pg_minio_env
    fake_s3.fail_puts = True
    svc = EvidenceService(base_storage_dir=tmp_path / "local_fallback")

    with pytest.raises(EvidenceStorageError):
        await svc.store_selective_pcap(
            tenant_id="tenant-evi",
            incident_id="inc-901",
            sensor_id="sen-pcap-01",
            packets=[{"timestamp": 1700000000.0, "payload_hex": "cafe", "length": 2}],
        )


@pytest.mark.asyncio
async def test_redis_idempotency_rate_limit_and_graceful_degradation():
    fake_redis = FakeAsyncRedis()
    await RedisManager.connect(client_override=fake_redis)
    try:
        assert await RedisManager.health_check() is True
        assert await RedisManager.check_and_set_idempotency("idem:batch-1", ttl_seconds=60) is True
        assert await RedisManager.check_and_set_idempotency("idem:batch-1", ttl_seconds=60) is False

        c1, ttl1 = await RedisManager.incr_window("rl:test:1.2.3.4", 60)
        c2, _ = await RedisManager.incr_window("rl:test:1.2.3.4", 60)
        assert (c1, c2) == (1, 2)
        assert ttl1 == 60

        # Redis failure degrades cleanly (returns None instead of crashing)
        fake_redis.fail_ops = True
        assert await RedisManager.check_and_set_idempotency("idem:batch-2") is None
        assert await RedisManager.incr_window("rl:test:1.2.3.4", 60) is None
    finally:
        await RedisManager.close()


@pytest.mark.asyncio
async def test_health_endpoint_reports_all_four_stores(pg_minio_env):
    fake_redis = FakeAsyncRedis()
    await RedisManager.connect(client_override=fake_redis)
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
            resp = await ac.get("/api/v1/health")
        assert resp.status_code == 200
        comps = resp.json()["components"]
        assert comps["postgres"] == "online"
        assert comps["minio"] == "online"
        assert comps["redis"] == "online"
        assert comps["database_storage"] == "postgresql"
    finally:
        await RedisManager.close()
