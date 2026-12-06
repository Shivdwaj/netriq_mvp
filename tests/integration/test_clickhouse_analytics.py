"""
tests/integration/test_clickhouse_analytics.py

Stage 3 integration verification for ClickHouse analytical telemetry:
- MergeTree DDL creation
- Parameterized insert & query across network_events, alerts/threats, sensor_health, predictions
- Bounded retry buffering when ClickHouse is offline + recovery flush
- Routing via network_events_repo, alerts_repo, sensor_health_repo, predictions_repo
"""

import time
from types import SimpleNamespace
import pytest
import pytest_asyncio

from backend.database.clickhouse import ClickHouseManager
from backend.database.collections import (
    alerts_repo,
    network_events_repo,
    predictions_repo,
    sensor_health_repo,
)


class FakeClickHouseClient:
    def __init__(self, fail_inserts: bool = False):
        self.commands = []
        self.inserted = []
        self.tables = {"network_events": [], "alerts": [], "sensor_health": [], "predictions": []}
        self.fail_inserts = fail_inserts
        self.closed = False

    def command(self, sql: str, parameters=None):
        self.commands.append((sql, parameters))
        if sql.strip().upper().startswith("TRUNCATE TABLE"):
            for t in self.tables:
                if t in sql:
                    self.tables[t].clear()
        return 1

    def insert(self, table: str, rows, column_names=None):
        if self.fail_inserts:
            raise ConnectionError("ClickHouse temporary outage")
        self.inserted.append((table, list(column_names or []), list(rows)))
        for row in rows:
            self.tables[table].append(dict(zip(column_names, row)))

    def query(self, sql: str, parameters=None):
        params = parameters or {}
        table = next((t for t in self.tables if f"FROM {t}" in sql), "alerts")
        rows_dict = list(self.tables[table])
        if "tid" in params:
            rows_dict = [r for r in rows_dict if r.get("tenant_id") == params["tid"]]
        if "id" in params:
            rows_dict = [r for r in rows_dict if r.get("id") == params["id"]]
        if "start_ts" in params and "end_ts" in params:
            rows_dict = [
                r for r in rows_dict
                if params["start_ts"] <= float(r.get("timestamp", 0.0)) <= params["end_ts"]
            ]

        if "SELECT count() AS cnt" in sql:
            return SimpleNamespace(column_names=["cnt"], result_rows=[[len(rows_dict)]])

        if not rows_dict:
            return SimpleNamespace(column_names=[], result_rows=[])
        cols = list(rows_dict[0].keys())
        return SimpleNamespace(column_names=cols, result_rows=[[r[c] for c in cols] for r in rows_dict])

    def close(self):
        self.closed = True


@pytest_asyncio.fixture
async def ch_fake():
    ClickHouseManager._retry_buffer.clear()
    fake = FakeClickHouseClient()
    await ClickHouseManager.connect(client_override=fake)
    await ClickHouseManager.ensure_tables()
    yield fake
    await ClickHouseManager.close()
    ClickHouseManager._retry_buffer.clear()


@pytest.mark.asyncio
async def test_clickhouse_ddl_and_event_alert_prediction_routing(ch_fake: FakeClickHouseClient):
    assert ClickHouseManager.is_connected() is True
    assert await ClickHouseManager.health_check() is True
    assert any("CREATE TABLE IF NOT EXISTS network_events" in cmd[0] for cmd in ch_fake.commands)

    # 1. Events
    eid = await network_events_repo.create({
        "event_id": "evt-ch-1",
        "tenant_id": "tenant-a",
        "sensor_id": "sen-1",
        "source_ip": "10.0.0.5",
        "destination_ip": "10.0.0.9",
        "source_port": 51234,
        "destination_port": 445,
        "protocol": "TCP",
        "event_type": "alert",
        "severity": "HIGH",
    })
    assert eid == "evt-ch-1"
    events = await network_events_repo.list_by_tenant("tenant-a", limit=10)
    assert len(events) == 1
    assert events[0]["destination_port"] == 445

    # 2. Alerts / threats analytics
    now = time.time()
    await alerts_repo.create({
        "id": "alt-ch-1",
        "tenant_id": "tenant-a",
        "sensor_id": "sen-1",
        "timestamp": now,
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.9",
        "prediction": "ANOMALY",
        "severity": "high",
        "confidence": 0.91,
        "action": "QUARANTINE",
        "is_anomaly": True,
    })
    stats = await alerts_repo.get_dashboard_stats(now - 60, now + 60)
    assert len(stats) == 1
    assert stats[0]["prediction"] == "ANOMALY"
    anom_cnt = await alerts_repo.count_anomalies_in_window(now - 60, now + 60, inclusive_end=True, tenant_id="tenant-a")
    assert anom_cnt == 1

    # 3. Sensor health
    await sensor_health_repo.create({
        "tenant_id": "tenant-a",
        "sensor_id": "sen-1",
        "cpu_pct": 18.5,
        "ram_mb": 256.0,
        "status": "healthy",
    })
    health_rows = await sensor_health_repo.list({"tenant_id": "tenant-a"}, limit=10)
    assert len(health_rows) == 1

    # 4. Lazy SHAP Predictions
    pid = await predictions_repo.store_prediction({
        "id": "pred-ch-1",
        "tenant_id": "tenant-a",
        "fusion_source": "supervised",
        "model_used": "RandomForest",
        "effective_confidence": 94.5,
        "anomaly_score": 88.0,
        "raw_features": {"Flow Duration": 1200.0},
    })
    pred = await predictions_repo.get_prediction(pid)
    assert pred["raw_features"]["Flow Duration"] == 1200.0


@pytest.mark.asyncio
async def test_clickhouse_outage_buffers_and_flushes_on_recovery(ch_fake: FakeClickHouseClient):
    ch_fake.fail_inserts = True
    await network_events_repo.create({
        "event_id": "evt-buf-1",
        "tenant_id": "tenant-a",
        "sensor_id": "sen-1",
        "source_ip": "10.0.0.1",
        "destination_ip": "10.0.0.2",
    })
    assert len(ClickHouseManager._retry_buffer) == 1
    assert len(ch_fake.tables["network_events"]) == 0

    # Connectivity returns -> flush_retry_buffer drains queued batch
    ch_fake.fail_inserts = False
    flushed = await ClickHouseManager.flush_retry_buffer()
    assert flushed == 1
    assert len(ClickHouseManager._retry_buffer) == 0
    assert len(ch_fake.tables["network_events"]) == 1
