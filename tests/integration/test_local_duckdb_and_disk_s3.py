"""
tests/integration/test_local_duckdb_and_disk_s3.py

Verifies free persistent local modes on Windows without Docker/Cloud:
1. DuckDBClickHouseClient behind ClickHouseManager (DDL, inserts, searches, restart persistence)
2. LocalDiskS3Client behind MinioManager (PCAP upload, restart persistence, SHA-256 verification)
"""

import time
from pathlib import Path
import pytest

from backend.database.clickhouse import ClickHouseManager
from backend.database.clickhouse_repos import (
    ClickHouseAlertsRepository,
    ClickHouseEventsRepository,
    ClickHousePredictionsRepository,
    ClickHouseSensorHealthRepository,
)
from backend.database.minio_store import MinioManager
from backend.database.postgres.connection import PostgresManager
from backend.services.evidence_service import EvidenceService


@pytest.mark.asyncio
async def test_local_duckdb_analytics_persists_across_restart(tmp_path: Path, monkeypatch):
    duck_file = tmp_path / "analytics.duckdb"
    monkeypatch.setenv("CLICKHOUSE_ENABLED", "true")
    monkeypatch.setenv("CLICKHOUSE_ENGINE", "duckdb")
    monkeypatch.setenv("CLICKHOUSE_DUCKDB_PATH", str(duck_file))

    await ClickHouseManager.close()
    assert await ClickHouseManager.connect() is True
    assert await ClickHouseManager.health_check() is True

    events_repo = ClickHouseEventsRepository()
    alerts_repo = ClickHouseAlertsRepository()
    health_repo = ClickHouseSensorHealthRepository()
    pred_repo = ClickHousePredictionsRepository()

    await events_repo.create({
        "event_id": "evt-duck-1",
        "tenant_id": "tenant-local",
        "sensor_id": "sen-local-1",
        "source_ip": "192.168.1.10",
        "destination_ip": "10.0.0.50",
        "source_port": 55112,
        "destination_port": 22,
        "protocol": "TCP",
        "event_type": "alert",
        "severity": "HIGH",
    })

    now = time.time()
    await alerts_repo.create({
        "id": "alt-duck-1",
        "tenant_id": "tenant-local",
        "sensor_id": "sen-local-1",
        "timestamp": now,
        "src_ip": "192.168.1.10",
        "dst_ip": "10.0.0.50",
        "prediction": "SSH_BRUTE_FORCE",
        "severity": "high",
        "confidence": 0.94,
        "action": "RECOMMEND_BLOCK",
        "is_anomaly": True,
    })

    await health_repo.create({
        "tenant_id": "tenant-local",
        "sensor_id": "sen-local-1",
        "cpu_pct": 12.3,
        "ram_mb": 128.0,
        "status": "healthy",
    })

    pid = await pred_repo.store_prediction({
        "id": "pred-duck-1",
        "tenant_id": "tenant-local",
        "fusion_source": "supervised",
        "model_used": "RandomForest",
        "effective_confidence": 96.2,
        "anomaly_score": 82.5,
        "raw_features": {"Flow Duration": 500.0},
    })

    # Simulate process restart: close and reopen DuckDB from disk
    await ClickHouseManager.close()
    assert await ClickHouseManager.connect() is True

    ev_rows = await events_repo.list_by_field_in("tenant-local", "event_id", ["evt-duck-1"])
    assert len(ev_rows) == 1
    assert ev_rows[0]["destination_port"] == 22

    searched = await alerts_repo.search_logs(search="brute", tenant_id="tenant-local")
    assert len(searched) == 1
    assert searched[0]["id"] == "alt-duck-1"

    assert await alerts_repo.count_anomalies_in_window(now - 60, now + 60, inclusive_end=True, tenant_id="tenant-local") == 1
    assert len(await health_repo.list({"tenant_id": "tenant-local"})) == 1
    assert (await pred_repo.get_prediction(pid))["raw_features"]["Flow Duration"] == 500.0

    await ClickHouseManager.close()


@pytest.mark.asyncio
async def test_local_disk_s3_evidence_persists_across_restart(tmp_path: Path, monkeypatch):
    s3_dir = tmp_path / "evidence_s3"
    db_file = tmp_path / "pg_meta.db"

    monkeypatch.setenv("MINIO_ENABLED", "true")
    monkeypatch.setenv("MINIO_ENGINE", "local")
    monkeypatch.setenv("MINIO_LOCAL_DIR", str(s3_dir))
    monkeypatch.setenv("MINIO_BUCKET", "netriq-evidence")

    await PostgresManager.close()
    await PostgresManager.connect(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await PostgresManager.create_all_tables()

    await MinioManager.close()
    assert await MinioManager.connect() is True
    assert await MinioManager.health_check() is True

    svc = EvidenceService(base_storage_dir=tmp_path / "fallback")
    evi = await svc.store_selective_pcap(
        tenant_id="tenant-local",
        incident_id="inc-local-1",
        sensor_id="sen-local-1",
        packets=[{"timestamp": 1700000000.0, "payload_hex": "deadbeefcafe", "length": 6}],
    )
    assert evi.storage_backend == "minio"

    # Simulate process restart: close and reconnect LocalDiskS3Client
    await MinioManager.close()
    assert await MinioManager.connect() is True

    verification = await svc.verify_evidence_integrity(evi.evidence_id, "tenant-local")
    assert verification["verified"] is True
    assert verification["is_tampered"] is False
    assert verification["storage_backend"] == "minio"

    await MinioManager.close()
    await PostgresManager.close()
