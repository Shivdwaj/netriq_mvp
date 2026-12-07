"""
tests/integration/test_stage5_live_neon.py

Stage 5 Live Multi-Store Integration Tests directly against:
- Live Neon PostgreSQL (`DATABASE_URL` -pooler)
- Live Upstash Redis (`REDIS_URL` TLS)
- Local DuckDB analytics + Local Persistent S3

All test records use isolated `stage5-live-*` identifiers and are cleaned up in `finally`.
"""

import asyncio
import hashlib
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from dotenv import load_dotenv
from sqlalchemy import delete, text

from backend.database.clickhouse import ClickHouseManager
from backend.database.minio_store import MinioManager
from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import (
    AuditLogModel,
    OutboxEventModel,
    PipelineSequenceModel,
    RateLimitCounterModel,
)
from backend.database.postgres.repositories import (
    PostgresAuditLogsRepository,
    PostgresOutboxRepository,
    PostgresPipelineSequenceRepository,
    PostgresRateLimitRepository,
)
from backend.database.redis_store import RedisManager

load_dotenv("backend/.env", override=False)
load_dotenv(".env.local", override=False)

_LIVE_PG_URL = os.getenv("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(
    not _LIVE_PG_URL.startswith(("postgres://", "postgresql://")),
    reason="Live Neon PostgreSQL DATABASE_URL not configured",
)


@pytest.mark.asyncio
async def test_live_neon_schemas_advisory_lock_cas_skip_locked_and_ratelimit():
    await PostgresManager.close()
    await PostgresManager.connect(_LIVE_PG_URL)
    assert PostgresManager.is_connected() is True
    assert PostgresManager.is_sqlite() is False

    prefix = f"stage5-live-{int(time.time())}"
    audit_repo = PostgresAuditLogsRepository()
    seq_repo = PostgresPipelineSequenceRepository()
    outbox_repo = PostgresOutboxRepository()
    rl_repo = PostgresRateLimitRepository()

    created_outbox_ids = []
    try:
        # 1. Verify all 8 logical PostgreSQL schemas exist on Neon
        async with PostgresManager.session() as sess:
            rows = (
                await sess.execute(
                    text("SELECT schema_name FROM information_schema.schemata")
                )
            ).fetchall()
        schemas = {r[0] for r in rows}
        for expected in ("tenancy", "identity", "sensors", "detection", "incidents", "evidence", "audit", "reliability"):
            assert expected in schemas

        # 2. Concurrent advisory-locked audit hash-chain appends over Neon -pooler
        async def _append_audit(i: int):
            def _build(last_seq: int, last_hash: str):
                next_seq = last_seq + 1
                entry_hash = hashlib.sha256(f"{last_hash}:{prefix}:{i}".encode()).hexdigest()
                return {
                    "entry_id": f"{prefix}-aud-{i}",
                    "sequence_number": next_seq,
                    "tenant_id": prefix,
                    "action": "STAGE5_CONCURRENT_TEST",
                    "prev_hash": last_hash,
                    "entry_hash": entry_hash,
                    "timestamp": time.time(),
                }

            return await audit_repo.append_sealed_entry_atomic("0" * 64, _build)

        results = await asyncio.gather(*[_append_audit(i) for i in range(6)])
        seqs = sorted(r["sequence_number"] for r in results)
        assert seqs == list(range(seqs[0], seqs[0] + 6))  # Zero gaps or forks under Neon pooler concurrency

        # 3. Concurrent CAS PipelineSequence advancement race
        cas_res = await asyncio.gather(
            *[seq_repo.advance_sequence(prefix, "sen-race", 10, time.time(), time.time()) for _ in range(5)]
        )
        statuses = [s for s, _ in cas_res]
        assert statuses.count("ok") == 1

        # 4. Concurrent PostgreSQL SKIP LOCKED outbox claims across two simulated workers
        for idx in range(4):
            oid = await outbox_repo.enqueue(
                tenant_id=prefix,
                aggregate_type="arc_containment",
                aggregate_id=f"sen-{idx}",
                event_type="STAGE_1_QUARANTINE",
                payload={"idx": idx},
                idempotency_key=f"{prefix}:ob:{idx}",
            )
            created_outbox_ids.append(oid)

        c1, c2 = await asyncio.gather(
            outbox_repo.claim_pending_batch(f"{prefix}-w1", limit=2),
            outbox_repo.claim_pending_batch(f"{prefix}-w2", limit=2),
        )
        ids1 = {r["id"] for r in c1}
        ids2 = {r["id"] for r in c2}
        assert ids1.isdisjoint(ids2)
        assert len(ids1) + len(ids2) >= 2

        # 5. Live Neon PostgreSQL shared rate-limit atomic UPSERT
        rl_key = f"{prefix}:rl:127.0.0.1"
        c_pg_1, _ = await rl_repo.incr_window(rl_key, 60)
        c_pg_2, _ = await rl_repo.incr_window(rl_key, 60)
        assert (c_pg_1, c_pg_2) == (1, 2)

        # 6. Live Upstash Redis TLS check if enabled
        if os.getenv("REDIS_ENABLED", "").lower() == "true":
            await RedisManager.close()
            assert await RedisManager.connect() is True
            assert await RedisManager.health_check() is True
            r_res = await RedisManager.incr_window(f"{prefix}:upstash", 60)
            assert r_res is not None and r_res[0] >= 1
            await RedisManager.close()
    finally:
        # Clean up isolated test rows from Neon PostgreSQL
        async with PostgresManager.session() as sess:
            await sess.execute(delete(AuditLogModel).where(AuditLogModel.tenant_id == prefix))
            await sess.execute(delete(PipelineSequenceModel).where(PipelineSequenceModel.tenant_id == prefix))
            await sess.execute(delete(OutboxEventModel).where(OutboxEventModel.tenant_id == prefix))
            await sess.execute(delete(RateLimitCounterModel).where(RateLimitCounterModel.bucket_key == f"{prefix}:rl:127.0.0.1"))
            await sess.commit()
        await PostgresManager.close()
