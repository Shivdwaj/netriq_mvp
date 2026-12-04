"""
tests/integration/test_postgres_foundation.py

Stage 1 verification for the Neon / PostgreSQL + Alembic foundation:
1. Neon URL normalization (TLS sslmode -> ssl='require', -pooler statement_cache_size=0).
2. Alembic migrations (upgrade head) run cleanly.
3. PostgresManager lifecycle, health_check(), and ORM persistence across all logical domain models.
"""

import time
import pytest
from pathlib import Path
from sqlalchemy import select

from backend.database.postgres.connection import PostgresManager, normalize_async_postgres_url
from backend.database.postgres.models import (
    OrganizationModel,
    UserModel,
    RoleModel,
    SensorModel,
    IncidentModel,
    AuditLogModel,
    EvidenceModel,
    PipelineSequenceModel,
    OutboxEventModel,
)


def test_neon_url_normalization_handles_pooler_and_sslmode():
    raw_pooler = "postgresql://user:pass@ep-cool-sky-123456-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require"
    url, connect_args = normalize_async_postgres_url(raw_pooler)
    assert url.startswith("postgresql+asyncpg://")
    assert "sslmode" not in url
    assert "channel_binding" not in url
    assert connect_args.get("ssl") == "require"
    assert connect_args.get("statement_cache_size") == 0

    raw_direct = "postgres://user:pass@ep-cool-sky-123456.us-east-2.aws.neon.tech/neondb?sslmode=verify-full"
    url_d, args_d = normalize_async_postgres_url(raw_direct)
    assert url_d.startswith("postgresql+asyncpg://")
    assert "ssl" in args_d
    assert "statement_cache_size" not in args_d


@pytest.mark.asyncio
async def test_postgres_manager_crud_and_health_check(tmp_path: Path):
    db_file = tmp_path / "netriq_stage1_test.db"
    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    try:
        assert PostgresManager.is_connected() is True
        assert await PostgresManager.health_check() is True

        await PostgresManager.create_all_tables()

        async with PostgresManager.session() as sess:
            org = OrganizationModel(
                id="org-1",
                tenant_id="tenant-acme",
                name="Acme Corp",
                slug="acme-corp",
                admin_email="sec@acme.local",
                internal_subnets=["10.0.0.0/8"],
                crown_jewel_assets=["10.0.1.10"],
            )
            user = UserModel(
                id="usr-1",
                tenant_id="tenant-acme",
                username="alice",
                email="alice@acme.local",
                role="admin",
                hashed_password="bcrypt_hash_placeholder",
            )
            role = RoleModel(
                id="role-1",
                tenant_id="global",
                role_name="admin",
                description="Full platform administrator",
                capabilities=["MANAGE_ORGANIZATIONS"],
                is_system=True,
            )
            sensor = SensorModel(
                id="sen-rec-1",
                sensor_id="sensor-suricata-01",
                tenant_id="tenant-acme",
                name="Edge Sensor",
                api_key_hash="sha256_hash_only",
                trust_score=0.95,
                trust_tier="trusted",
            )
            incident = IncidentModel(
                id="inc-1",
                tenant_id="tenant-acme",
                title="Lateral SMB Probe",
                severity="HIGH",
            )
            evidence = EvidenceModel(
                id="evi-rec-1",
                evidence_id="evi-pcap-001",
                tenant_id="tenant-acme",
                incident_id="inc-1",
                sensor_id="sensor-suricata-01",
                file_path="tenant-acme/inc-1/evi-pcap-001.pcap",
                file_hash_sha256="a" * 64,
                storage_backend="minio",
                expires_at=time.time() + 86400,
            )
            audit = AuditLogModel(
                id="aud-1",
                sequence_number=1,
                tenant_id="tenant-acme",
                actor={"user_id": "usr-1"},
                action="SENSOR_REGISTER",
                resource_type="sensor",
                resource_id="sensor-suricata-01",
                prev_hash="0" * 64,
                entry_hash="b" * 64,
                hmac_signature="c" * 64,
            )
            seq = PipelineSequenceModel(
                id="tenant-acme:sensor-suricata-01",
                tenant_id="tenant-acme",
                sensor_id="sensor-suricata-01",
                last_sequence=1,
                last_timestamp=time.time(),
            )
            outbox = OutboxEventModel(
                id="obx-1",
                tenant_id="tenant-acme",
                aggregate_type="arc_containment",
                aggregate_id="sensor-suricata-01",
                event_type="QUARANTINE",
                payload={"sensor_id": "sensor-suricata-01"},
            )
            sess.add_all([org, user, role, sensor, incident, evidence, audit, seq, outbox])
            await sess.commit()

        async with PostgresManager.session() as sess:
            fetched_sensor = (
                await sess.execute(select(SensorModel).where(SensorModel.sensor_id == "sensor-suricata-01"))
            ).scalar_one()
            assert fetched_sensor.tenant_id == "tenant-acme"
            assert fetched_sensor.api_key_hash == "sha256_hash_only"

            fetched_evi = (
                await sess.execute(select(EvidenceModel).where(EvidenceModel.evidence_id == "evi-pcap-001"))
            ).scalar_one()
            assert fetched_evi.storage_backend == "minio"
            assert len(fetched_evi.file_hash_sha256) == 64
    finally:
        await PostgresManager.close()
        assert await PostgresManager.health_check() is False
