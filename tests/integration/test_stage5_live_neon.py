"""
tests/integration/test_stage5_live_neon.py

Stage 5 Live Multi-Store Integration Tests directly against:
- Live Neon PostgreSQL (`DATABASE_URL` -pooler) inside an isolated temporary
  PostgreSQL schema (`stage5_iso_<ts>`) dropped in `finally:`, so the live
  operational audit hash chain and production tables are NEVER mutated or deleted.
- Live Upstash Redis (`REDIS_URL` TLS)

Requires live Neon PostgreSQL `DATABASE_URL`.
"""

import asyncio
import hashlib
import os
import time

import pytest
from dotenv import load_dotenv
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.database.postgres.base import Base, NETRIQ_SCHEMAS
from backend.database.postgres.connection import PostgresManager, normalize_async_postgres_url
import backend.database.postgres.models  # noqa: F401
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
async def test_live_neon_isolated_schema_concurrency_and_upstash_redis():
    await PostgresManager.close()
    iso_schema = f"stage5_iso_{int(time.time() * 1000)}"
    schema_map = {schema: iso_schema for schema in NETRIQ_SCHEMAS}

    normalized_url, connect_args = normalize_async_postgres_url(_LIVE_PG_URL)
    engine = create_async_engine(
        normalized_url,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=10,
        connect_args=connect_args,
        execution_options={"schema_translate_map": schema_map},
    )

    PostgresManager.engine = engine
    PostgresManager.session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    PostgresManager._dialect_name = "postgresql"

    audit_repo = PostgresAuditLogsRepository()
    seq_repo = PostgresPipelineSequenceRepository()
    outbox_repo = PostgresOutboxRepository()
    rl_repo = PostgresRateLimitRepository()

    try:
        # 1. Verify operational Neon schemas exist + provision ephemeral isolated test schema
        async with engine.begin() as conn:
            rows = (
                await conn.execute(text("SELECT schema_name FROM information_schema.schemata"))
            ).fetchall()
            schemas = {r[0] for r in rows}
            for expected in ("tenancy", "identity", "sensors", "detection", "incidents", "evidence", "audit", "reliability"):
                assert expected in schemas

            await conn.execute(text(f"CREATE SCHEMA {iso_schema}"))
            await conn.run_sync(Base.metadata.create_all)

        # 2. Concurrent advisory-locked audit hash-chain appends inside isolated Neon schema
        async def _append_audit(i: int):
            def _build(last_seq: int, last_hash: str):
                next_seq = last_seq + 1
                entry_hash = hashlib.sha256(f"{last_hash}:{iso_schema}:{i}".encode()).hexdigest()
                return {
                    "entry_id": f"{iso_schema}-aud-{i}",
                    "sequence_number": next_seq,
                    "tenant_id": iso_schema,
                    "action": "STAGE5_ISOLATED_CONCURRENT_TEST",
                    "prev_hash": last_hash,
                    "entry_hash": entry_hash,
                    "timestamp": time.time(),
                }

            return await audit_repo.append_sealed_entry_atomic("0" * 64, _build)

        results = await asyncio.gather(*[_append_audit(i) for i in range(6)])
        seqs = sorted(r["sequence_number"] for r in results)
        assert seqs == [1, 2, 3, 4, 5, 6]  # Isolated clean chain with zero gaps or forks

        # 3. Concurrent CAS PipelineSequence advancement race
        cas_res = await asyncio.gather(
            *[seq_repo.advance_sequence(iso_schema, "sen-race", 10, time.time(), time.time()) for _ in range(5)]
        )
        statuses = [s for s, _ in cas_res]
        assert statuses.count("ok") == 1

        # 4. Concurrent PostgreSQL SKIP LOCKED outbox claims across two simulated workers
        for idx in range(4):
            await outbox_repo.enqueue(
                tenant_id=iso_schema,
                aggregate_type="arc_containment",
                aggregate_id=f"sen-{idx}",
                event_type="STAGE_1_QUARANTINE",
                payload={"idx": idx},
                idempotency_key=f"{iso_schema}:ob:{idx}",
            )

        c1, c2 = await asyncio.gather(
            outbox_repo.claim_pending_batch(f"{iso_schema}-w1", limit=2),
            outbox_repo.claim_pending_batch(f"{iso_schema}-w2", limit=2),
        )
        ids1 = {r["id"] for r in c1}
        ids2 = {r["id"] for r in c2}
        assert ids1.isdisjoint(ids2)
        assert len(ids1) + len(ids2) >= 2

        # 5. Live Neon PostgreSQL shared rate-limit atomic UPSERT in isolated schema
        rl_key = f"{iso_schema}:rl:127.0.0.1"
        c_pg_1, _ = await rl_repo.incr_window(rl_key, 60)
        c_pg_2, _ = await rl_repo.incr_window(rl_key, 60)
        assert (c_pg_1, c_pg_2) == (1, 2)

        # 6. Live Upstash Redis TLS check if enabled
        if os.getenv("REDIS_ENABLED", "").lower() == "true":
            await RedisManager.close()
            assert await RedisManager.connect() is True
            assert await RedisManager.health_check() is True
            r_res = await RedisManager.incr_window(f"{iso_schema}:upstash", 60)
            assert r_res is not None and r_res[0] >= 1
            await RedisManager.close()
    finally:
        try:
            async with engine.begin() as conn:
                await conn.execute(text(f"DROP SCHEMA IF EXISTS {iso_schema} CASCADE"))
        finally:
            await PostgresManager.close()
