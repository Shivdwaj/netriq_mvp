"""
backend/database/clickhouse_repos.py

Parameterized ClickHouse repositories for NetrIQ's high-volume analytical stores:
- network_events
- alerts / threats
- sensor_health
- predictions (71 flow features for lazy SHAP explainability)
"""

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.database.clickhouse import ClickHouseManager
from backend.database.exceptions import DocumentNotFoundError


def _to_dt(epoch_val: Optional[float]) -> datetime:
    ts = float(epoch_val if epoch_val is not None else time.time())
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def _parse_ts(val: Any) -> float:
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str) and val:
        try:
            return datetime.fromisoformat(val.replace("Z", "+00:00")).timestamp()
        except Exception:
            pass
    return time.time()


async def _filter_existing_event_ids(table: str, tenant_id: str, event_ids: List[str]) -> Set[str]:
    clean_ids = [str(eid) for eid in event_ids if eid]
    if not clean_ids:
        return set()
    clauses = ["event_id IN {eids:Array(String)}"]
    params: Dict[str, Any] = {"eids": clean_ids}
    if tenant_id and tenant_id != "global":
        clauses.append("tenant_id = {tid:String}")
        params["tid"] = str(tenant_id)
    sql = f"SELECT DISTINCT event_id FROM {table} WHERE {' AND '.join(clauses)}"
    rows = await ClickHouseManager.query_rows(sql, params)
    return {str(r["event_id"]) for r in rows if r.get("event_id")}


def _build_string_filters(
    filter_query: Optional[Dict[str, Any]],
    allowed_fields: Tuple[str, ...],
    limit: int,
    skip: int,
) -> Tuple[str, Dict[str, Any]]:
    clauses = []
    params: Dict[str, Any] = {"limit": int(limit), "offset": int(skip)}
    for idx, (k, v) in enumerate((filter_query or {}).items()):
        if k in allowed_fields:
            pname = f"p_{idx}"
            if isinstance(v, dict) and "$in" in v:
                params[pname] = [str(x) for x in v["$in"]]
                clauses.append(f"{k} IN {{{pname}:Array(String)}}")
            else:
                params[pname] = str(v)
                clauses.append(f"{k} = {{{pname}:String}}")
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return where_sql, params


class ClickHouseEventsRepository:
    TABLE = "network_events"
    COLUMNS = [
        "event_id", "tenant_id", "sensor_id", "event_time", "timestamp",
        "source_ip", "destination_ip", "source_port", "destination_port",
        "protocol", "event_type", "detection_source", "severity",
        "evidence_json", "ingestion_time", "created_at",
    ]

    def _row_to_doc(self, row: Dict[str, Any]) -> Dict[str, Any]:
        ev_raw = row.get("evidence_json") or "{}"
        try:
            evidence = json.loads(ev_raw)
        except Exception:
            evidence = {}
        return {
            "id": row.get("event_id"),
            "event_id": row.get("event_id"),
            "tenant_id": row.get("tenant_id", "default"),
            "sensor_id": row.get("sensor_id", ""),
            "timestamp": row.get("ingestion_time") or _to_dt(row.get("timestamp")).isoformat(),
            "timestamp_epoch": float(row.get("timestamp") or 0.0),
            "source_ip": row.get("source_ip", ""),
            "destination_ip": row.get("destination_ip", ""),
            "source_port": int(row.get("source_port") or 0),
            "destination_port": int(row.get("destination_port") or 0),
            "protocol": row.get("protocol", "TCP"),
            "event_type": row.get("event_type", "connection"),
            "detection_source": row.get("detection_source", "sensor"),
            "severity": row.get("severity", "INFO"),
            "evidence": evidence,
            "ingestion_time": row.get("ingestion_time", ""),
            "created_at": float(row.get("created_at") or 0.0),
        }

    async def filter_existing_event_ids(self, tenant_id: str, event_ids: List[str]) -> Set[str]:
        """Returns the subset of event_ids already present in ClickHouse network_events for tenant_id."""
        return await _filter_existing_event_ids(self.TABLE, tenant_id, event_ids)

    async def create(self, data: Dict[str, Any]) -> str:
        eid = str(data.get("event_id") or data.get("id") or uuid.uuid4().hex)
        tid = str(data.get("tenant_id", "default"))
        existing = await ClickHouseManager.query_rows(
            f"SELECT event_id FROM {self.TABLE} WHERE tenant_id = {{tid:String}} AND event_id = {{eid:String}} LIMIT 1",
            {"tid": tid, "eid": eid},
        )
        if existing:
            return eid
        ts_epoch = _parse_ts(data.get("timestamp_epoch") or data.get("timestamp"))
        dt = _to_dt(ts_epoch)
        row = [
            eid,
            tid,
            str(data.get("sensor_id", "")),
            dt,
            ts_epoch,
            str(data.get("source_ip", "")),
            str(data.get("destination_ip", "")),
            int(data.get("source_port") or 0),
            int(data.get("destination_port") or 0),
            str(data.get("protocol", "TCP")),
            str(data.get("event_type", "connection")),
            str(data.get("detection_source", "sensor")),
            str(data.get("severity", "INFO")),
            json.dumps(data.get("evidence") or {}, default=str),
            str(data.get("ingestion_time") or dt.isoformat()),
            float(data.get("created_at") or time.time()),
        ]
        await ClickHouseManager.insert_rows(self.TABLE, self.COLUMNS, [row])
        return eid

    async def list(
        self,
        filter_query: Optional[Dict[str, Any]] = None,
        limit: int = 50,
        skip: int = 0,
        sort_by: Optional[List[Any]] = None,
    ) -> List[Dict[str, Any]]:
        where_sql, params = _build_string_filters(
            filter_query,
            ("tenant_id", "sensor_id", "source_ip", "destination_ip", "protocol", "event_type", "severity", "event_id"),
            limit,
            skip,
        )
        sql = f"SELECT * FROM {self.TABLE} {where_sql} ORDER BY event_time DESC LIMIT {{limit:UInt32}} OFFSET {{offset:UInt32}}"
        rows = await ClickHouseManager.query_rows(sql, params)
        return [self._row_to_doc(r) for r in rows]

    async def list_by_tenant(
        self,
        tenant_id: str,
        filter_query: Optional[Dict[str, Any]] = None,
        limit: int = 50,
        skip: int = 0,
        sort_by: Optional[List[Any]] = None,
    ) -> List[Dict[str, Any]]:
        clean_tid = (tenant_id or "").strip() if tenant_id is not None else ""
        if not clean_tid:
            raise ValueError("Explicit tenant_id is required for list_by_tenant.")
        query = dict(filter_query) if filter_query else {}
        if clean_tid != "global":
            query["tenant_id"] = clean_tid
        return await self.list(query, limit=limit, skip=skip, sort_by=sort_by)

    async def list_by_field_in(
        self,
        tenant_id: str,
        field: str,
        values: List[Any],
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if not values:
            return []
        return await self.list_by_tenant(tenant_id, {field: {"$in": values}}, limit=limit)

    async def count(self, filter_query: Optional[Dict[str, Any]] = None) -> int:
        clauses = []
        params: Dict[str, Any] = {}
        for idx, (k, v) in enumerate((filter_query or {}).items()):
            if k in ("tenant_id", "sensor_id", "severity", "event_type"):
                pname = f"p_{idx}"
                params[pname] = str(v)
                clauses.append(f"{k} = {{{pname}:String}}")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = await ClickHouseManager.query_rows(f"SELECT count() AS cnt FROM {self.TABLE} {where_sql}", params)
        return int(rows[0]["cnt"]) if rows else 0

    async def clear_all(self) -> int:
        cnt = await self.count()
        await ClickHouseManager.command(f"TRUNCATE TABLE IF EXISTS {self.TABLE}")
        return cnt

    async def clear_by_tenant(self, tenant_id: str) -> int:
        clean_tenant = str(tenant_id or "").strip()
        if not clean_tenant or clean_tenant == "global":
            raise ValueError("Explicit tenant_id is required for clear_by_tenant.")
        cnt = await self.count({"tenant_id": clean_tenant})
        await ClickHouseManager.command(
            f"ALTER TABLE {self.TABLE} DELETE WHERE tenant_id = {{tid:String}}",
            {"tid": clean_tenant},
        )
        return cnt


class ClickHouseAlertsRepository:
    TABLE = "alerts"
    COLUMNS = [
        "id", "event_id", "tenant_id", "sensor_id", "event_time", "timestamp",
        "timestamp_iso", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "prediction", "severity", "confidence", "action", "is_anomaly",
        "is_internal", "detection_source", "raw_data_json",
    ]

    def _row_to_doc(self, row: Dict[str, Any]) -> Dict[str, Any]:
        raw_json = row.get("raw_data_json") or "{}"
        try:
            extra = json.loads(raw_json)
        except Exception:
            extra = {}
        doc = {
            "id": row.get("id"),
            "event_id": row.get("event_id"),
            "tenant_id": row.get("tenant_id", "default"),
            "sensor_id": row.get("sensor_id", ""),
            "timestamp": float(row.get("timestamp") or 0.0),
            "timestamp_iso": row.get("timestamp_iso", ""),
            "src_ip": row.get("src_ip", ""),
            "dst_ip": row.get("dst_ip", ""),
            "src_port": int(row.get("src_port") or 0),
            "dst_port": int(row.get("dst_port") or 0),
            "protocol": row.get("protocol", "TCP"),
            "prediction": row.get("prediction", "BENIGN"),
            "severity": row.get("severity", "low"),
            "confidence": float(row.get("confidence") or 0.0),
            "action": row.get("action", "NOTIFY"),
            "is_anomaly": bool(row.get("is_anomaly")),
            "is_internal": bool(row.get("is_internal")),
            "detection_source": row.get("detection_source", "sensor"),
        }
        for k, v in extra.items():
            doc.setdefault(k, v)
        return doc

    async def filter_existing_event_ids(self, tenant_id: str, event_ids: List[str]) -> Set[str]:
        """Returns the subset of event_ids already present in ClickHouse alerts for tenant_id."""
        return await _filter_existing_event_ids(self.TABLE, tenant_id, event_ids)

    async def create(self, data: Dict[str, Any]) -> str:
        aid = str(data.get("id") or data.get("alert_id") or uuid.uuid4().hex)
        eid = str(data.get("event_id") or "")
        tid = str(data.get("tenant_id", "default"))
        if eid:
            existing = await ClickHouseManager.query_rows(
                f"SELECT id FROM {self.TABLE} WHERE tenant_id = {{tid:String}} AND event_id = {{eid:String}} LIMIT 1",
                {"tid": tid, "eid": eid},
            )
            if existing:
                return str(existing[0].get("id") or aid)
        ts = _parse_ts(data.get("timestamp"))
        dt = _to_dt(ts)
        known = {
            "id", "alert_id", "event_id", "tenant_id", "sensor_id", "timestamp",
            "timestamp_iso", "src_ip", "source_ip", "dst_ip", "destination_ip",
            "src_port", "source_port", "dst_port", "destination_port", "protocol",
            "prediction", "severity", "confidence", "action", "is_anomaly",
            "is_internal", "detection_source",
        }
        extra = {k: v for k, v in data.items() if k not in known}
        row = [
            aid,
            eid,
            tid,
            str(data.get("sensor_id", "")),
            dt,
            ts,
            str(data.get("timestamp_iso") or dt.isoformat()),
            str(data.get("src_ip") or data.get("source_ip") or ""),
            str(data.get("dst_ip") or data.get("destination_ip") or ""),
            int(data.get("src_port") or data.get("source_port") or 0),
            int(data.get("dst_port") or data.get("destination_port") or 0),
            str(data.get("protocol", "TCP")),
            str(data.get("prediction") or data.get("title") or "BENIGN"),
            str(data.get("severity", "low")).lower(),
            float(data.get("confidence") or 0.0),
            str(data.get("action", "NOTIFY")),
            1 if data.get("is_anomaly") else 0,
            1 if data.get("is_internal") else 0,
            str(data.get("detection_source", "sensor")),
            json.dumps(extra, default=str),
        ]
        await ClickHouseManager.insert_rows(self.TABLE, self.COLUMNS, [row])
        return aid

    async def get(self, doc_id: str) -> Dict[str, Any]:
        rows = await ClickHouseManager.query_rows(
            f"SELECT * FROM {self.TABLE} WHERE id = {{id:String}} LIMIT 1",
            {"id": str(doc_id)},
        )
        if not rows:
            raise DocumentNotFoundError(f"Alert {doc_id} not found in ClickHouse")
        return self._row_to_doc(rows[0])

    async def get_by_tenant(self, tenant_id: str, doc_id: str) -> Dict[str, Any]:
        clean_tid = (tenant_id or "").strip() if tenant_id is not None else ""
        if not clean_tid:
            raise ValueError("Explicit tenant_id is required for get_by_tenant.")
        if clean_tid == "global":
            return await self.get(doc_id)
        rows = await ClickHouseManager.query_rows(
            f"SELECT * FROM {self.TABLE} WHERE id = {{id:String}} AND tenant_id = {{tid:String}} LIMIT 1",
            {"id": str(doc_id), "tid": clean_tid},
        )
        if not rows:
            raise DocumentNotFoundError(f"Alert {doc_id} not found in ClickHouse for tenant {clean_tid}")
        return self._row_to_doc(rows[0])

    async def list(
        self,
        filter_query: Optional[Dict[str, Any]] = None,
        limit: int = 50,
        skip: int = 0,
        sort_by: Optional[List[Any]] = None,
    ) -> List[Dict[str, Any]]:
        where_sql, params = _build_string_filters(
            filter_query,
            ("tenant_id", "severity", "src_ip", "dst_ip", "sensor_id", "event_id"),
            limit,
            skip,
        )
        sql = f"SELECT * FROM {self.TABLE} {where_sql} ORDER BY timestamp DESC LIMIT {{limit:UInt32}} OFFSET {{offset:UInt32}}"
        rows = await ClickHouseManager.query_rows(sql, params)
        return [self._row_to_doc(r) for r in rows]

    async def list_by_tenant(
        self,
        tenant_id: str,
        filter_query: Optional[Dict[str, Any]] = None,
        limit: int = 50,
        skip: int = 0,
        sort_by: Optional[List[Any]] = None,
    ) -> List[Dict[str, Any]]:
        clean_tid = (tenant_id or "").strip() if tenant_id is not None else ""
        if not clean_tid:
            raise ValueError("Explicit tenant_id is required for list_by_tenant.")
        query = dict(filter_query) if filter_query else {}
        if clean_tid != "global":
            query["tenant_id"] = clean_tid
        return await self.list(query, limit=limit, skip=skip, sort_by=sort_by)

    async def list_by_field_in(
        self,
        tenant_id: str,
        field: str,
        values: List[Any],
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if not values:
            return []
        return await self.list_by_tenant(tenant_id, {field: {"$in": values}}, limit=limit)

    async def get_dashboard_stats(
        self,
        time_range_start: float,
        time_range_end: float,
        severity: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses = ["timestamp >= {start_ts:Float64}", "timestamp <= {end_ts:Float64}"]
        params: Dict[str, Any] = {"start_ts": float(time_range_start), "end_ts": float(time_range_end)}
        if severity:
            clauses.append("severity = {sev:String}")
            params["sev"] = severity.lower()
        if tenant_id and tenant_id != "global":
            clauses.append("tenant_id = {tid:String}")
            params["tid"] = str(tenant_id)
        sql = f"SELECT * FROM {self.TABLE} WHERE {' AND '.join(clauses)} ORDER BY timestamp DESC LIMIT 100"
        rows = await ClickHouseManager.query_rows(sql, params)
        return [self._row_to_doc(r) for r in rows]

    async def count_anomalies_in_window(
        self,
        start_ts: float,
        end_ts: float,
        inclusive_end: bool = False,
        tenant_id: Optional[str] = None,
    ) -> int:
        end_op = "<=" if inclusive_end else "<"
        clauses = [
            "timestamp >= {start_ts:Float64}",
            f"timestamp {end_op} {{end_ts:Float64}}",
            "(is_anomaly = 1 OR prediction IN ('ANOMALY', 'MALICIOUS', 'SUSPICIOUS') OR action IN ('RECOMMEND_BLOCK', 'QUARANTINE'))",
        ]
        params: Dict[str, Any] = {"start_ts": float(start_ts), "end_ts": float(end_ts)}
        if tenant_id and tenant_id != "global":
            clauses.append("tenant_id = {tid:String}")
            params["tid"] = tenant_id
        sql = f"SELECT count() AS cnt FROM {self.TABLE} WHERE {' AND '.join(clauses)}"
        rows = await ClickHouseManager.query_rows(sql, params)
        return int(rows[0]["cnt"]) if rows else 0

    async def search_logs(
        self,
        severity: Optional[str] = None,
        search: Optional[str] = None,
        ip: Optional[str] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        start_time: Optional[float] = None,
        end_time: Optional[float] = None,
        tenant_id: Optional[str] = None,
        limit: int = 50,
        skip: int = 0,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: Dict[str, Any] = {"limit": int(limit), "offset": int(skip)}
        if severity and severity.upper() != "ALL":
            clauses.append("severity = {sev:String}")
            params["sev"] = severity.lower()
        if search:
            clauses.append("(positionCaseInsensitive(src_ip, {q:String}) > 0 OR positionCaseInsensitive(dst_ip, {q:String}) > 0 OR positionCaseInsensitive(prediction, {q:String}) > 0)")
            params["q"] = search.strip()
        elif ip:
            clauses.append("(src_ip = {ip:String} OR dst_ip = {ip:String})")
            params["ip"] = ip.strip()
        else:
            if src_ip:
                clauses.append("src_ip = {src_ip:String}")
                params["src_ip"] = src_ip.strip()
            if dst_ip:
                clauses.append("dst_ip = {dst_ip:String}")
                params["dst_ip"] = dst_ip.strip()
        if start_time is not None:
            clauses.append("timestamp >= {start_ts:Float64}")
            params["start_ts"] = float(start_time)
        if end_time is not None:
            clauses.append("timestamp <= {end_ts:Float64}")
            params["end_ts"] = float(end_time)
        if tenant_id and tenant_id != "global":
            clauses.append("tenant_id = {tid:String}")
            params["tid"] = tenant_id

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM {self.TABLE} {where_sql} ORDER BY timestamp DESC LIMIT {{limit:UInt32}} OFFSET {{offset:UInt32}}"
        rows = await ClickHouseManager.query_rows(sql, params)
        return [self._row_to_doc(r) for r in rows]

    async def count(self, filter_query: Optional[Dict[str, Any]] = None) -> int:
        where_sql, params = _build_string_filters(
            filter_query,
            ("tenant_id", "severity", "src_ip", "dst_ip", "sensor_id", "event_id"),
            limit=1,
            skip=0,
        )
        params.pop("limit", None)
        params.pop("offset", None)
        rows = await ClickHouseManager.query_rows(f"SELECT count() AS cnt FROM {self.TABLE} {where_sql}", params)
        return int(rows[0]["cnt"]) if rows else 0

    async def clear_all(self) -> int:
        cnt = await self.count()
        await ClickHouseManager.command(f"TRUNCATE TABLE IF EXISTS {self.TABLE}")
        return cnt

    async def clear_by_tenant(self, tenant_id: str) -> int:
        clean_tenant = str(tenant_id or "").strip()
        if not clean_tenant or clean_tenant == "global":
            raise ValueError("Explicit tenant_id is required for clear_by_tenant.")
        cnt = await self.count({"tenant_id": clean_tenant})
        await ClickHouseManager.command(
            f"ALTER TABLE {self.TABLE} DELETE WHERE tenant_id = {{tid:String}}",
            {"tid": clean_tenant},
        )
        return cnt


class ClickHouseSensorHealthRepository:
    TABLE = "sensor_health"
    COLUMNS = [
        "id", "tenant_id", "sensor_id", "event_time", "timestamp",
        "cpu_pct", "ram_mb", "kernel_drops", "packets_processed",
        "uptime_seconds", "status",
    ]

    async def create(self, data: Dict[str, Any]) -> str:
        hid = str(data.get("id") or uuid.uuid4().hex)
        ts = float(data.get("timestamp") or time.time())
        row = [
            hid,
            str(data.get("tenant_id", "default")),
            str(data.get("sensor_id", "")),
            _to_dt(ts),
            ts,
            float(data.get("cpu_pct") or data.get("cpu_usage_pct") or 0.0),
            float(data.get("ram_mb") or data.get("memory_usage_mb") or 0.0),
            int(data.get("kernel_drops") or data.get("kernel_drops_count") or 0),
            int(data.get("packets_processed") or 0),
            float(data.get("uptime_seconds") or 0.0),
            str(data.get("status", "healthy")),
        ]
        await ClickHouseManager.insert_rows(self.TABLE, self.COLUMNS, [row])
        return hid

    async def list(
        self,
        filter_query: Optional[Dict[str, Any]] = None,
        limit: int = 50,
        skip: int = 0,
        sort_by: Optional[List[Any]] = None,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: Dict[str, Any] = {"limit": int(limit), "offset": int(skip)}
        for idx, (k, v) in enumerate((filter_query or {}).items()):
            if k in ("tenant_id", "sensor_id", "status"):
                pname = f"p_{idx}"
                params[pname] = str(v)
                clauses.append(f"{k} = {{{pname}:String}}")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM {self.TABLE} {where_sql} ORDER BY timestamp DESC LIMIT {{limit:UInt32}} OFFSET {{offset:UInt32}}"
        return await ClickHouseManager.query_rows(sql, params)


class ClickHousePredictionsRepository:
    TABLE = "predictions"
    COLUMNS = [
        "id", "tenant_id", "event_time", "created_at", "fusion_source",
        "model_used", "effective_confidence", "anomaly_score", "raw_features_json",
    ]

    async def store_prediction(self, record: Dict[str, Any]) -> str:
        pid = str(record.get("id") or uuid.uuid4().hex)
        ts = float(record.get("created_at") or time.time())
        row = [
            pid,
            str(record.get("tenant_id", "default")),
            _to_dt(ts),
            ts,
            str(record.get("fusion_source", "supervised")),
            str(record.get("model_used", "unknown")),
            float(record.get("effective_confidence") or 0.0),
            float(record.get("anomaly_score") or 0.0),
            json.dumps(record.get("raw_features") or {}, default=str),
        ]
        await ClickHouseManager.insert_rows(self.TABLE, self.COLUMNS, [row])
        return pid

    async def get_prediction(self, prediction_id: str, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        clauses = ["id = {id:String}"]
        params: Dict[str, Any] = {"id": str(prediction_id)}
        if tenant_id and tenant_id != "global":
            clauses.append("tenant_id = {tid:String}")
            params["tid"] = str(tenant_id)
        rows = await ClickHouseManager.query_rows(
            f"SELECT * FROM {self.TABLE} WHERE {' AND '.join(clauses)} LIMIT 1",
            params,
        )
        if not rows:
            raise DocumentNotFoundError(f"Prediction {prediction_id} not found in ClickHouse")
        row = rows[0]
        return {
            "id": row["id"],
            "tenant_id": row.get("tenant_id", "default"),
            "created_at": float(row.get("created_at") or 0.0),
            "fusion_source": row.get("fusion_source"),
            "model_used": row.get("model_used"),
            "effective_confidence": float(row.get("effective_confidence") or 0.0),
            "anomaly_score": float(row.get("anomaly_score") or 0.0),
            "raw_features": json.loads(row.get("raw_features_json") or "{}"),
        }
