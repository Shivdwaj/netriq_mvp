"""
backend/database/clickhouse.py

Non-blocking ClickHouse connection manager for NetrIQ high-volume analytics:
- Supports local HTTP (8123) and ClickHouse Cloud TLS (8443 / CLICKHOUSE_SECURE=true).
- Runs synchronous clickhouse-connect calls off FastAPI's event loop via asyncio.to_thread().
- Provides bounded retry buffering so temporary ClickHouse outages do not crash
  ingestion or impact ARC containment decisions.
"""

import asyncio
import os
import re
import threading
from collections import deque
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Deque, Dict, List, Optional, Tuple

import clickhouse_connect

from backend.config.database import get_database_settings
from backend.utils.logger import get_logger

logger = get_logger(__name__)

_MAX_RETRY_BUFFER = int(os.getenv("CLICKHOUSE_RETRY_BUFFER_MAX", "10000"))
_CH_PARAM_RE = re.compile(r"\{(\w+):([^}]+)\}")


class DuckDBClickHouseClient:
    """
    Free local persistent columnar analytics client backed by DuckDB.
    Implements the subset of clickhouse-connect's client API used by
    ClickHouseManager (command, insert, query, close) so all NetrIQ
    analytical repositories run natively on Windows without Docker/Cloud.
    """

    def __init__(self, db_path: str):
        import duckdb

        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = duckdb.connect(str(self._db_path))

    @staticmethod
    def _translate_ddl(sql: str) -> str:
        cleaned = re.sub(r"\bENGINE\s*=.*$", "", sql.strip(), flags=re.IGNORECASE | re.DOTALL)
        replacements = (
            (r"DateTime64\([^)]+\)", "TIMESTAMPTZ"),
            (r"LowCardinality\(\s*String\s*\)", "VARCHAR"),
            (r"\bString\b", "VARCHAR"),
            (r"\bFloat64\b", "DOUBLE"),
            (r"\bUInt64\b", "BIGINT"),
            (r"\bUInt32\b", "INTEGER"),
            (r"\bUInt16\b", "INTEGER"),
            (r"\bUInt8\b", "SMALLINT"),
        )
        for pattern, target in replacements:
            cleaned = re.sub(pattern, target, cleaned)
        return cleaned.strip()

    @staticmethod
    def _translate_query(sql: str, parameters: Optional[Dict[str, Any]] = None) -> Tuple[str, List[Any]]:
        params = parameters or {}
        translated = re.sub(r"\bcount\(\)", "COUNT(*)", sql, flags=re.IGNORECASE)
        translated = re.sub(
            r"positionCaseInsensitive\(\s*([^,]+?)\s*,\s*(\{[^}]+\})\s*\)",
            r"STRPOS(LOWER(\1), LOWER(\2))",
            translated,
        )

        bound: List[Any] = []

        def _replace(match: re.Match) -> str:
            pname = match.group(1)
            ptype = match.group(2)
            val = params.get(pname)
            if ptype.startswith("Array("):
                items = list(val or [])
                if not items:
                    return "(SELECT NULL WHERE FALSE)"
                bound.extend(items)
                return "(" + ", ".join(["?"] * len(items)) + ")"
            bound.append(val)
            return "?"

        translated = _CH_PARAM_RE.sub(_replace, translated)
        return translated, bound

    def command(self, sql: str, parameters: Optional[Dict[str, Any]] = None) -> Any:
        stripped = sql.strip()
        upper = stripped.upper()
        with self._lock:
            if upper.startswith("CREATE TABLE"):
                self._conn.execute(self._translate_ddl(stripped))
                return 1
            if upper.startswith("TRUNCATE TABLE"):
                match = re.match(r"TRUNCATE\s+TABLE\s+(?:IF\s+EXISTS\s+)?(\w+)", stripped, flags=re.IGNORECASE)
                if match:
                    table = match.group(1)
                    self._conn.execute(f"DELETE FROM {table}")
                return 1
            translated, bound = self._translate_query(stripped, parameters)
            self._conn.execute(translated, bound)
            return 1

    def insert(self, table: str, rows: List[List[Any]], column_names: Optional[List[str]] = None) -> None:
        if not rows:
            return
        cols = list(column_names or [])
        col_sql = ", ".join(cols)
        placeholders = ", ".join(["?"] * len(cols))
        sql = f"INSERT INTO {table} ({col_sql}) VALUES ({placeholders})"
        with self._lock:
            self._conn.executemany(sql, rows)

    def query(self, sql: str, parameters: Optional[Dict[str, Any]] = None) -> SimpleNamespace:
        translated, bound = self._translate_query(sql, parameters)
        with self._lock:
            cur = self._conn.execute(translated, bound)
            col_names = [desc[0] for desc in (cur.description or [])]
            result_rows = cur.fetchall()
        return SimpleNamespace(column_names=col_names, result_rows=result_rows)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class ClickHouseManager:
    """Async wrapper around clickhouse-connect with safe degradation and retry buffering."""

    client: Optional[Any] = None
    _enabled: bool = False
    _retry_buffer: Deque[Tuple[str, List[str], List[List[Any]]]] = deque(maxlen=_MAX_RETRY_BUFFER)

    @classmethod
    async def connect(cls, client_override: Optional[Any] = None) -> bool:
        """Connects to ClickHouse if enabled, returning True if online or False on degraded skip."""
        if client_override is not None:
            cls.client = client_override
            cls._enabled = True
            return True

        settings = get_database_settings()
        enabled = os.getenv("CLICKHOUSE_ENABLED", str(settings.clickhouse_enabled)).lower() in ("true", "1", "yes")
        cls._enabled = enabled
        if not enabled:
            logger.info("[ClickHouseManager] CLICKHOUSE_ENABLED=false; analytics store inactive.")
            return False

        engine_mode = os.getenv("CLICKHOUSE_ENGINE", settings.clickhouse_engine).lower()
        duckdb_path = os.getenv("CLICKHOUSE_DUCKDB_PATH", settings.clickhouse_duckdb_path)

        if engine_mode == "duckdb":
            try:
                cls.client = await asyncio.to_thread(DuckDBClickHouseClient, duckdb_path)
                await cls.ensure_tables()
                logger.info(f"[ClickHouseManager] Connected local DuckDB analytics engine ({duckdb_path}).")
                return True
            except Exception as exc:
                cls.client = None
                logger.warning(f"[ClickHouseManager] Local DuckDB engine failed ({exc}); running in degraded mode.")
                return False

        host = os.getenv("CLICKHOUSE_HOST", settings.clickhouse_host)
        port = int(os.getenv("CLICKHOUSE_PORT", str(settings.clickhouse_port)))
        secure = os.getenv("CLICKHOUSE_SECURE", str(settings.clickhouse_secure)).lower() in ("true", "1", "yes")
        username = os.getenv("CLICKHOUSE_USER", settings.clickhouse_user)
        password = os.getenv("CLICKHOUSE_PASSWORD", settings.clickhouse_password)
        database = os.getenv("CLICKHOUSE_DATABASE", settings.clickhouse_database)

        try:
            def _open():
                c = clickhouse_connect.get_client(
                    host=host,
                    port=port,
                    username=username,
                    password=password,
                    database=database,
                    secure=secure,
                    connect_timeout=5,
                    send_receive_timeout=15,
                )
                c.command("SELECT 1")
                return c

            cls.client = await asyncio.to_thread(_open)
            await cls.ensure_tables()
            logger.info(f"[ClickHouseManager] Connected to ClickHouse ({host}:{port}/{database}, secure={secure}).")
            return True
        except Exception as exc:
            if engine_mode == "auto" and host in ("localhost", "127.0.0.1"):
                try:
                    cls.client = await asyncio.to_thread(DuckDBClickHouseClient, duckdb_path)
                    await cls.ensure_tables()
                    logger.info(
                        f"[ClickHouseManager] Local ClickHouse server unavailable ({exc}); "
                        f"using persistent DuckDB analytics engine ({duckdb_path})."
                    )
                    return True
                except Exception as duck_exc:
                    logger.warning(f"[ClickHouseManager] DuckDB fallback failed ({duck_exc}).")
            cls.client = None
            logger.warning(
                f"[ClickHouseManager] ClickHouse unavailable ({exc}); running in degraded mode "
                "(ARC and PostgreSQL operations remain unaffected)."
            )
            return False

    @classmethod
    async def close(cls) -> None:
        if cls.client is not None:
            client = cls.client
            cls.client = None
            try:
                await asyncio.to_thread(client.close)
            except Exception:
                pass
        cls._enabled = False

    @classmethod
    def is_connected(cls) -> bool:
        return cls.client is not None

    @classmethod
    async def health_check(cls) -> bool:
        if cls.client is None:
            return False
        try:
            await asyncio.to_thread(cls.client.command, "SELECT 1")
            return True
        except Exception as exc:
            logger.warning(f"[ClickHouseManager] Health check failed: {exc}")
            return False

    @classmethod
    async def ensure_tables(cls) -> None:
        """Creates analytical MergeTree tables with monthly partitioning and retention TTLs."""
        if cls.client is None:
            return

        event_days = int(os.getenv("EVENT_RETENTION_DAYS", "30"))
        alert_days = int(os.getenv("ALERT_RETENTION_DAYS", os.getenv("THREAT_RETENTION_DAYS", "90")))
        health_days = int(os.getenv("SENSOR_HEALTH_RETENTION_DAYS", "7"))
        pred_days = int(os.getenv("PREDICTION_RETENTION_DAYS", "30"))

        ddl_statements = [
            f"""
            CREATE TABLE IF NOT EXISTS network_events (
                event_id String,
                tenant_id String,
                sensor_id String,
                event_time DateTime64(3, 'UTC'),
                timestamp Float64,
                source_ip String,
                destination_ip String,
                source_port UInt16,
                destination_port UInt16,
                protocol LowCardinality(String),
                event_type LowCardinality(String),
                detection_source LowCardinality(String),
                severity LowCardinality(String),
                evidence_json String,
                ingestion_time String,
                created_at Float64
            )
            ENGINE = MergeTree
            PARTITION BY toYYYYMM(event_time)
            ORDER BY (tenant_id, sensor_id, event_time, event_id)
            TTL toDateTime(event_time) + INTERVAL {event_days} DAY
            """,
            f"""
            CREATE TABLE IF NOT EXISTS alerts (
                id String,
                event_id String,
                tenant_id String,
                sensor_id String,
                event_time DateTime64(3, 'UTC'),
                timestamp Float64,
                timestamp_iso String,
                src_ip String,
                dst_ip String,
                src_port UInt16,
                dst_port UInt16,
                protocol LowCardinality(String),
                prediction String,
                severity LowCardinality(String),
                confidence Float64,
                action LowCardinality(String),
                is_anomaly UInt8,
                is_internal UInt8,
                detection_source LowCardinality(String),
                raw_data_json String
            )
            ENGINE = MergeTree
            PARTITION BY toYYYYMM(event_time)
            ORDER BY (tenant_id, event_time, severity, id)
            TTL toDateTime(event_time) + INTERVAL {alert_days} DAY
            """,
            f"""
            CREATE TABLE IF NOT EXISTS sensor_health (
                id String,
                tenant_id String,
                sensor_id String,
                event_time DateTime64(3, 'UTC'),
                timestamp Float64,
                cpu_pct Float64,
                ram_mb Float64,
                kernel_drops UInt64,
                packets_processed UInt64,
                uptime_seconds Float64,
                status LowCardinality(String)
            )
            ENGINE = MergeTree
            PARTITION BY toYYYYMM(event_time)
            ORDER BY (tenant_id, sensor_id, event_time)
            TTL toDateTime(event_time) + INTERVAL {health_days} DAY
            """,
            f"""
            CREATE TABLE IF NOT EXISTS predictions (
                id String,
                tenant_id String,
                event_time DateTime64(3, 'UTC'),
                created_at Float64,
                fusion_source LowCardinality(String),
                model_used LowCardinality(String),
                effective_confidence Float64,
                anomaly_score Float64,
                raw_features_json String
            )
            ENGINE = MergeTree
            PARTITION BY toYYYYMM(event_time)
            ORDER BY (tenant_id, event_time, id)
            TTL toDateTime(event_time) + INTERVAL {pred_days} DAY
            """,
        ]

        def _exec_ddl():
            for ddl in ddl_statements:
                cls.client.command(ddl)

        await asyncio.to_thread(_exec_ddl)

    @classmethod
    async def insert_rows(cls, table: str, column_names: List[str], rows: List[List[Any]]) -> bool:
        """Inserts rows into ClickHouse off the event loop, buffering if temporarily offline."""
        if not rows:
            return True
        if cls.client is None:
            cls._retry_buffer.append((table, column_names, rows))
            return False

        try:
            await cls.flush_retry_buffer()
            await asyncio.to_thread(cls.client.insert, table, rows, column_names=column_names)
            return True
        except Exception as exc:
            logger.warning(f"[ClickHouseManager] Insert to '{table}' failed ({exc}); buffering {len(rows)} row(s) for retry.")
            cls._retry_buffer.append((table, column_names, rows))
            return False

    @classmethod
    async def flush_retry_buffer(cls) -> int:
        """Flushes previously buffered rows when ClickHouse connectivity recovers."""
        if cls.client is None or not cls._retry_buffer:
            return 0
        flushed = 0
        while cls._retry_buffer:
            table, cols, rows = cls._retry_buffer[0]
            try:
                await asyncio.to_thread(cls.client.insert, table, rows, column_names=cols)
                cls._retry_buffer.popleft()
                flushed += len(rows)
            except Exception:
                break
        return flushed

    @classmethod
    async def query_rows(cls, sql: str, parameters: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Executes a parameterized ClickHouse SELECT query off the event loop."""
        if cls.client is None:
            return []

        def _run():
            res = cls.client.query(sql, parameters=parameters or {})
            col_names = list(res.column_names)
            return [dict(zip(col_names, row)) for row in res.result_rows]

        return await asyncio.to_thread(_run)

    @classmethod
    async def command(cls, sql: str, parameters: Optional[Dict[str, Any]] = None) -> Any:
        if cls.client is None:
            return None
        return await asyncio.to_thread(cls.client.command, sql, parameters=parameters or {})
