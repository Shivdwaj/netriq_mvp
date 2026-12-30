import asyncio
import re
from typing import Any, Dict, List, Optional
from bson import ObjectId
from backend.database.database import DatabaseManager
from backend.database.exceptions import DocumentNotFoundError
from pymongo.errors import DuplicateKeyError as MongoDuplicateKeyError
from backend.database.exceptions import DuplicateKeyError

class BaseRepository:
    def __init__(self, collection_name: str, pg_repo: Optional[Any] = None, ch_repo: Optional[Any] = None):
        self.collection_name = collection_name
        self._pg_repo = pg_repo
        self._ch_repo = ch_repo

    def _active_pg_delegate(self) -> Optional[Any]:
        """Returns the PostgreSQL repository delegate when PostgresManager is active."""
        if self._pg_repo is None:
            return None
        from backend.database.postgres.connection import PostgresManager
        if PostgresManager.is_connected():
            return self._pg_repo
        return None

    def _active_ch_delegate(self) -> Optional[Any]:
        """Returns the ClickHouse repository delegate when ClickHouseManager is active."""
        if self._ch_repo is None:
            return None
        from backend.database.clickhouse import ClickHouseManager
        if ClickHouseManager.is_connected():
            return self._ch_repo
        return None

    def _active_delegate(self) -> Optional[Any]:
        return self._active_pg_delegate() or self._active_ch_delegate()

    @property
    def collection(self):
        return DatabaseManager.get_db()[self.collection_name]

    def _prepare_doc(self, doc: dict) -> dict:
        """Removes None values and converts id string to ObjectId if necessary."""
        return {k: v for k, v in doc.items() if v is not None}

    def _format_out(self, doc: Optional[dict]) -> dict:
        """Converts ObjectId to string for Pydantic compatibility."""
        if not doc:
            return {}
        if "_id" in doc:
            doc["id"] = str(doc.pop("_id"))
        return doc

    def _parse_id(self, doc_id: str) -> ObjectId:
        """Parses ObjectId or raises DocumentNotFoundError."""
        try:
            return ObjectId(doc_id)
        except Exception:
            raise DocumentNotFoundError(f"Invalid ID format: {doc_id}")

    async def get(self, doc_id: str) -> dict:
        """Retrieves a single document by ID."""
        delegate = self._active_delegate()
        if delegate is not None:
            return await delegate.get(doc_id)
        obj_id = self._parse_id(doc_id)
        doc = await self.collection.find_one({"_id": obj_id})
        if not doc:
            raise DocumentNotFoundError(f"Document with ID {doc_id} not found in {self.collection_name}")
        return self._format_out(doc)

    async def create(self, data: dict) -> str:
        """Inserts a new document."""
        delegate = self._active_delegate()
        if delegate is not None:
            return await delegate.create(self._prepare_doc(data))
        clean_data = self._prepare_doc(data)
        # Remove 'id' if passed, MongoDB uses '_id'
        clean_data.pop("id", None) 
        
        try:
            result = await self.collection.insert_one(clean_data)
            return str(result.inserted_id)
        except MongoDuplicateKeyError as e:
            raise DuplicateKeyError(f"Duplicate key error inserting into {self.collection_name}") from e

    _EXPLICIT_NULLABLE_FIELDS = frozenset({"active_refresh_token_hash", "mfa_secret", "pending_mfa_secret"})

    async def update(self, doc_id: str, data: dict, *, null_fields: Optional[List[str]] = None) -> bool:
        """Updates a document by ID, supporting explicit field nullification for security tokens."""
        explicit_nulls = set(null_fields or [])
        for nf in self._EXPLICIT_NULLABLE_FIELDS:
            if nf in data and data[nf] is None:
                explicit_nulls.add(nf)

        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.update(doc_id, self._prepare_doc(data), null_fields=list(explicit_nulls))
        obj_id = self._parse_id(doc_id)
        clean_data = self._prepare_doc(data)
        clean_data.pop("id", None)
        clean_data.pop("_id", None)
        unset_map = {k: "" for k in explicit_nulls if k not in ("id", "_id")}

        if not clean_data and not unset_map:
            return False

        update_ops: Dict[str, Any] = {}
        if clean_data:
            update_ops["$set"] = clean_data
        if unset_map:
            update_ops["$unset"] = unset_map

        try:
            result = await self.collection.update_one(
                {"_id": obj_id},
                update_ops,
            )
            if result.matched_count == 0:
                raise DocumentNotFoundError(f"Document with ID {doc_id} not found in {self.collection_name}")
            return result.modified_count > 0
        except MongoDuplicateKeyError as e:
            raise DuplicateKeyError(f"Duplicate key error updating {self.collection_name}") from e

    async def delete(self, doc_id: str) -> bool:
        """Deletes a document by ID."""
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.delete(doc_id)
        obj_id = self._parse_id(doc_id)
        result = await self.collection.delete_one({"_id": obj_id})
        if result.deleted_count == 0:
            raise DocumentNotFoundError(f"Document with ID {doc_id} not found in {self.collection_name}")
        return True

    async def list(self, filter_query: Optional[Dict[str, Any]] = None, limit: int = 50, skip: int = 0, sort_by: Optional[List[Any]] = None) -> List[Dict[str, Any]]:
        """Lists documents matching the filter."""
        delegate = self._active_delegate()
        if delegate is not None:
            return await delegate.list(filter_query=filter_query, limit=limit, skip=skip, sort_by=sort_by)
        query = filter_query or {}
        cursor = self.collection.find(query).skip(skip).limit(limit)
        
        if sort_by:
            cursor = cursor.sort(sort_by)
            
        docs = await cursor.to_list(length=limit)
        return [self._format_out(doc) for doc in docs]

    # --- Tenant-Scoped Enforcement Methods ---
    async def get_by_tenant(self, tenant_id: str, doc_id: str) -> dict:
        """Retrieves a single document by ID, strictly enforcing tenant isolation."""
        clean_tid = (tenant_id or "").strip() if tenant_id is not None else ""
        if not clean_tid:
            raise ValueError("Explicit tenant_id is required for get_by_tenant.")
        delegate = self._active_delegate()
        if delegate is not None and hasattr(delegate, "get_by_tenant"):
            return await delegate.get_by_tenant(clean_tid, doc_id)
        obj_id = self._parse_id(doc_id)
        query: Dict[str, Any] = {"_id": obj_id}
        if clean_tid != "global":
            query["tenant_id"] = clean_tid
        doc = await self.collection.find_one(query)
        if not doc:
            raise DocumentNotFoundError(f"Document with ID {doc_id} not found in {self.collection_name} for tenant {clean_tid}")
        return self._format_out(doc)

    async def list_by_tenant(
        self,
        tenant_id: str,
        filter_query: Optional[Dict[str, Any]] = None,
        limit: int = 50,
        skip: int = 0,
        sort_by: Optional[List[Any]] = None
    ) -> List[Dict[str, Any]]:
        """Lists documents matching the filter, scoped strictly to the specified tenant."""
        clean_tid = (tenant_id or "").strip() if tenant_id is not None else ""
        if not clean_tid:
            raise ValueError("Explicit tenant_id is required for list_by_tenant.")
        delegate = self._active_delegate()
        if delegate is not None and hasattr(delegate, "list_by_tenant"):
            return await delegate.list_by_tenant(clean_tid, filter_query=filter_query, limit=limit, skip=skip, sort_by=sort_by)
        query = dict(filter_query) if filter_query else {}
        if clean_tid != "global":
            query["tenant_id"] = clean_tid
        return await self.list(query, limit=limit, skip=skip, sort_by=sort_by)

    async def update_by_tenant(self, tenant_id: str, doc_id: str, data: dict) -> bool:
        """Updates a document by ID, strictly enforcing tenant isolation."""
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.update_by_tenant(tenant_id, doc_id, self._prepare_doc(data))
        obj_id = self._parse_id(doc_id)
        query: Dict[str, Any] = {"_id": obj_id}
        if tenant_id and tenant_id != "global":
            query["tenant_id"] = tenant_id
        clean_data = self._prepare_doc(data)
        clean_data.pop("id", None)
        clean_data.pop("_id", None)
        if not clean_data:
            return False
        result = await self.collection.update_one(query, {"$set": clean_data})
        if result.matched_count == 0:
            raise DocumentNotFoundError(f"Document with ID {doc_id} not found in {self.collection_name} for tenant {tenant_id}")
        return result.modified_count > 0

    async def delete_by_tenant(self, tenant_id: str, doc_id: str) -> bool:
        """Deletes a document by ID, strictly enforcing tenant isolation."""
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.delete_by_tenant(tenant_id, doc_id)
        obj_id = self._parse_id(doc_id)
        query: Dict[str, Any] = {"_id": obj_id}
        if tenant_id and tenant_id != "global":
            query["tenant_id"] = tenant_id
        result = await self.collection.delete_one(query)
        if result.deleted_count == 0:
            raise DocumentNotFoundError(f"Document with ID {doc_id} not found in {self.collection_name} for tenant {tenant_id}")
        return True

    async def count_by_tenant(self, tenant_id: str, filter_query: Optional[dict] = None) -> int:
        """Counts documents for a tenant matching the filter."""
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.count_by_tenant(tenant_id, filter_query=filter_query)
        query = dict(filter_query) if filter_query else {}
        if tenant_id and tenant_id != "global":
            query["tenant_id"] = tenant_id
        return await self.collection.count_documents(query)

    async def count(self, filter_query: Optional[Dict[str, Any]] = None) -> int:
        """Counts documents matching filter (or fast estimated count when empty)."""
        delegate = self._active_delegate()
        if delegate is not None and hasattr(delegate, "count"):
            return await delegate.count(filter_query=filter_query)
        if not filter_query:
            if hasattr(self.collection, "estimated_document_count"):
                return await self.collection.estimated_document_count()
            return await self.collection.count_documents({})
        return await self.collection.count_documents(filter_query)

    async def clear_all(self) -> int:
        """Deletes all records in the repository. Returns deleted count."""
        delegate = self._active_delegate()
        if delegate is not None and hasattr(delegate, "clear_all"):
            return await delegate.clear_all()
        res = await self.collection.delete_many({})
        return getattr(res, "deleted_count", 0)

    async def clear_by_tenant(self, tenant_id: str) -> int:
        """Deletes records belonging strictly to the specified tenant."""
        clean_tenant = str(tenant_id or "").strip()
        if not clean_tenant or clean_tenant == "global":
            raise ValueError("Explicit tenant_id is required for clear_by_tenant.")
        delegate = self._active_delegate()
        if delegate is not None and hasattr(delegate, "clear_by_tenant"):
            return await delegate.clear_by_tenant(clean_tenant)
        res = await self.collection.delete_many({"tenant_id": clean_tenant})
        return getattr(res, "deleted_count", 0)

    async def list_by_field_in(
        self,
        tenant_id: str,
        field: str,
        values: List[Any],
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Lists tenant-scoped records where `field` is in `values`."""
        delegate = self._active_delegate()
        if delegate is not None and hasattr(delegate, "list_by_field_in"):
            return await delegate.list_by_field_in(tenant_id, field, values, limit=limit)
        if not values:
            return []
        return await self.list_by_tenant(
            tenant_id=tenant_id,
            filter_query={field: {"$in": values}},
            limit=limit,
        )

class ThreatRepository(BaseRepository):
    """Specialized repository for alerts and high-volume Layer 1 threats/flows."""
    def __init__(self, collection_name: str = "alerts"):
        from backend.database.clickhouse_repos import ClickHouseAlertsRepository
        super().__init__(collection_name, ch_repo=ClickHouseAlertsRepository())

    def _prepare_doc(self, doc: dict) -> dict:
        clean = super()._prepare_doc(doc)
        # Ensure redundant / bloat attributes are never persisted to the high-volume collection
        clean.pop("risk_category", None)
        clean.pop("action_taken", None)
        clean.pop("raw_data", None)
        clean.pop("source", None)
        clean.pop("model_used", None)
        clean.pop("reason", None)
        return clean

    async def get_dashboard_stats(
        self,
        time_range_start: float,
        time_range_end: float,
        severity: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> List[dict]:
        """
        Specialized method leveraging the compound index for the dashboard.
        Query matches order: timestamp -> severity -> src_ip (implied), scoped by tenant_id.
        """
        ch = self._active_ch_delegate()
        if ch is not None:
            return await ch.get_dashboard_stats(
                time_range_start, time_range_end, severity=severity, tenant_id=tenant_id
            )
        query: Dict[str, Any] = {
            "timestamp": {"$gte": time_range_start, "$lte": time_range_end}
        }
        if severity:
            query["severity"] = severity
        if tenant_id and tenant_id != "global":
            query["tenant_id"] = tenant_id
            
        # Example aggregation or just raw pull
        cursor = self.collection.find(query).sort("timestamp", -1).limit(100)
        docs = await cursor.to_list(length=100)
        return [self._format_out(doc) for doc in docs]

    async def count_anomalies_in_window(
        self,
        start_ts: float,
        end_ts: float,
        inclusive_end: bool = False,
        tenant_id: Optional[str] = None,
    ) -> int:
        """Counts anomaly/malicious/actionable threat records within a time window."""
        ch = self._active_ch_delegate()
        if ch is not None:
            return await ch.count_anomalies_in_window(start_ts, end_ts, inclusive_end=inclusive_end, tenant_id=tenant_id)
        time_filter = {"$gte": start_ts, "$lte": end_ts} if inclusive_end else {"$gte": start_ts, "$lt": end_ts}
        query: Dict[str, Any] = {
            "timestamp": time_filter,
            "$or": [
                {"is_anomaly": True},
                {"prediction": {"$in": ["ANOMALY", "MALICIOUS", "SUSPICIOUS"]}},
                {"action": {"$in": ["RECOMMEND_BLOCK", "QUARANTINE"]}},
            ],
        }
        if tenant_id and tenant_id != "global":
            query["tenant_id"] = tenant_id
        return await self.collection.count_documents(query)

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
        """Structured search over threat/alert logs without leaking DB query syntax to routes."""
        ch = self._active_ch_delegate()
        if ch is not None:
            return await ch.search_logs(
                severity=severity, search=search, ip=ip, src_ip=src_ip, dst_ip=dst_ip,
                start_time=start_time, end_time=end_time, tenant_id=tenant_id,
                limit=limit, skip=skip,
            )
        filters: Dict[str, Any] = {}
        if severity and severity.upper() != "ALL":
            filters["severity"] = severity.lower()
        if search:
            s = re.escape(search.strip()[:128])
            filters["$or"] = [
                {"src_ip": {"$regex": s, "$options": "i"}},
                {"dst_ip": {"$regex": s, "$options": "i"}},
                {"prediction": {"$regex": s, "$options": "i"}},
            ]
        elif ip:
            filters["$or"] = [
                {"src_ip": ip.strip()},
                {"dst_ip": ip.strip()},
            ]
        else:
            if src_ip:
                filters["src_ip"] = src_ip.strip()
            if dst_ip:
                filters["dst_ip"] = dst_ip.strip()
        if start_time is not None:
            filters.setdefault("timestamp", {})["$gte"] = start_time
        if end_time is not None:
            filters.setdefault("timestamp", {})["$lte"] = end_time
        if tenant_id and tenant_id != "global":
            filters["tenant_id"] = tenant_id
        return await self.list(filter_query=filters, limit=limit, skip=skip, sort_by=[("timestamp", -1)])


class OrganizationsRepository(BaseRepository):
    """Domain repository for customer organizations."""

    def __init__(self):
        from backend.database.postgres.repositories import PostgresOrganizationsRepository
        super().__init__("organizations", pg_repo=PostgresOrganizationsRepository())

    async def increment_sensor_count(self, tenant_id: str, delta: int = 1) -> None:
        pg = self._active_pg_delegate()
        if pg is not None:
            await pg.increment_sensor_count(tenant_id, delta=delta)
            return
        await self.collection.update_one(
            {"tenant_id": tenant_id},
            {"$inc": {"sensor_count": delta}},
        )


class SensorsRepository(BaseRepository):
    """Domain repository for registered sensors, trust state, and ARC containment."""

    def __init__(self):
        from backend.database.postgres.repositories import PostgresSensorsRepository
        super().__init__("sensors", pg_repo=PostgresSensorsRepository())

    async def get_by_sensor_id(self, sensor_id: str, tenant_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.get_by_sensor_id(sensor_id, tenant_id=tenant_id)
        filter_q: Dict[str, Any] = {"sensor_id": sensor_id}
        if tenant_id and tenant_id != "global":
            filter_q["tenant_id"] = tenant_id
        docs = await self.list(filter_query=filter_q, limit=1)
        return docs[0] if docs else None

    async def upsert_trust_state(
        self,
        sensor_id: str,
        tenant_id: str,
        payload: Dict[str, Any],
        expected_version: Optional[int] = None,
    ) -> bool:
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.upsert_trust_state(
                sensor_id, tenant_id, payload, expected_version=expected_version
            )
        if expected_version is not None:
            existing = await self.collection.find_one({"sensor_id": sensor_id, "tenant_id": tenant_id})
            if existing is not None:
                cur_ver = int(
                    existing.get("trust_state_version")
                    or ((existing.get("trust_state") or {}).get("state_version"))
                    or 0
                )
                if cur_ver != expected_version:
                    return False
                cond_query = {"sensor_id": sensor_id, "tenant_id": tenant_id}
                if "trust_state_version" in existing:
                    cond_query["trust_state_version"] = expected_version
                try:
                    res = await self.collection.update_one(cond_query, {"$set": payload}, upsert=False)
                except TypeError:
                    res = await self.collection.update_one(cond_query, {"$set": payload})
                return getattr(res, "matched_count", 1) > 0 if res is not True else True
        try:
            await self.collection.update_one(
                {"sensor_id": sensor_id, "tenant_id": tenant_id},
                {"$set": payload},
                upsert=True,
            )
        except TypeError:
            await self.collection.update_one(
                {"sensor_id": sensor_id, "tenant_id": tenant_id},
                {"$set": payload},
            )
        return True

    async def update_sensor_fields(
        self,
        sensor_id: str,
        updates: Dict[str, Any],
        tenant_id: Optional[str] = None,
    ) -> bool:
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.update_sensor_fields(sensor_id, updates, tenant_id=tenant_id)
        query: Dict[str, Any] = {"sensor_id": sensor_id}
        if tenant_id and tenant_id != "global":
            query["tenant_id"] = tenant_id
        res = await self.collection.update_one(query, {"$set": updates})
        return getattr(res, "modified_count", 0) > 0 or getattr(res, "matched_count", 0) > 0


class IncidentsRepository(BaseRepository):
    """Domain repository for correlated security incidents."""

    def __init__(self):
        from backend.database.postgres.repositories import PostgresIncidentsRepository
        super().__init__("incidents", pg_repo=PostgresIncidentsRepository())

    async def find_active_for_device(
        self,
        device_key: str,
        cutoff_ts: float,
        tenant_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.find_active_for_device(device_key, cutoff_ts, tenant_id=tenant_id)
        filter_q: Dict[str, Any] = {
            "status": {"$in": ["new", "investigating", "open", "in_progress"]},
            "updated_at": {"$gte": cutoff_ts},
            "$or": [{"src_ip": device_key}, {"affected_assets": device_key}],
        }
        if tenant_id and tenant_id != "global":
            filter_q["tenant_id"] = tenant_id
        docs = await self.list(filter_query=filter_q, limit=1, sort_by=[("updated_at", -1)])
        return docs[0] if docs else None

    async def update_with_audit(
        self,
        incident_id: str,
        updates: Dict[str, Any],
        audit_entry: Dict[str, Any],
    ) -> None:
        pg = self._active_pg_delegate()
        if pg is not None:
            await pg.update_with_audit(incident_id, updates, audit_entry)
            return
        await self.collection.update_one(
            {"_id": self._parse_id(incident_id)},
            {
                "$set": updates,
                "$push": {"audit_history": audit_entry},
            },
        )

    async def add_note_with_audit(
        self,
        incident_id: str,
        updated_at: float,
        content: str,
        note_entry: Dict[str, Any],
        audit_entry: Dict[str, Any],
    ) -> None:
        pg = self._active_pg_delegate()
        if pg is not None:
            await pg.add_note_with_audit(incident_id, updated_at, content, note_entry, audit_entry)
            return
        await self.collection.update_one(
            {"_id": self._parse_id(incident_id)},
            {
                "$set": {"updated_at": updated_at, "notes": content},
                "$push": {
                    "investigation_notes": note_entry,
                    "audit_history": audit_entry,
                },
            },
        )

    async def attach_evidence_with_audit(
        self,
        incident_id: str,
        updated_at: float,
        evidence_item: Dict[str, Any],
        audit_entry: Dict[str, Any],
    ) -> None:
        pg = self._active_pg_delegate()
        if pg is not None:
            await pg.attach_evidence_with_audit(incident_id, updated_at, evidence_item, audit_entry)
            return
        await self.collection.update_one(
            {"_id": self._parse_id(incident_id)},
            {
                "$set": {"updated_at": updated_at},
                "$push": {
                    "evidence": evidence_item,
                    "audit_history": audit_entry,
                },
            },
        )


class PipelineSequenceRepository(BaseRepository):
    """Atomic monotonic sequence repository for anti-replay protection."""

    def __init__(self):
        from backend.database.postgres.repositories import PostgresPipelineSequenceRepository
        super().__init__("pipeline_sequences", pg_repo=PostgresPipelineSequenceRepository())

    async def advance_sequence(
        self,
        tenant_id: str,
        sensor_id: str,
        sequence: int,
        timestamp: float,
        now_ts: float,
    ) -> tuple[str, int]:
        """
        Atomically verifies and advances monotonic sequence for (tenant_id, sensor_id).
        Returns (status, previous_sequence) where status is one of:
        'ok', 'duplicate', 'out_of_order', 'race_conflict'.
        """
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.advance_sequence(tenant_id, sensor_id, sequence, timestamp, now_ts)
        composite_key = f"{tenant_id}:{sensor_id}"
        existing = await self.collection.find_one({"_id": composite_key})
        if existing is None:
            try:
                await self.collection.insert_one({
                    "_id": composite_key,
                    "tenant_id": tenant_id,
                    "sensor_id": sensor_id,
                    "last_sequence": sequence,
                    "last_timestamp": timestamp,
                    "updated_at": now_ts,
                })
                return "ok", 0
            except Exception:
                existing = await self.collection.find_one({"_id": composite_key})
                if existing is None:
                    return "race_conflict", 0

        current_last = int(existing.get("last_sequence", 0))
        if sequence == current_last:
            return "duplicate", current_last
        if sequence < current_last:
            return "out_of_order", current_last

        update_res = await self.collection.update_one(
            {"_id": composite_key, "last_sequence": {"$lt": sequence}},
            {"$set": {"last_sequence": sequence, "last_timestamp": timestamp, "updated_at": now_ts}},
        )
        if getattr(update_res, "matched_count", 0) == 0:
            return "race_conflict", current_last
        return "ok", current_last


class AuditLogsRepository(BaseRepository):
    """Sealed audit log repository with serialized PostgreSQL chain appends."""

    def __init__(self):
        from backend.database.postgres.repositories import PostgresAuditLogsRepository
        super().__init__("audit_logs", pg_repo=PostgresAuditLogsRepository())

    async def append_sealed_entry_atomic(self, genesis_hash: str, build_entry_fn: Any) -> Dict[str, Any]:
        pg = self._active_pg_delegate()
        if pg is not None:
            return await pg.append_sealed_entry_atomic(genesis_hash, build_entry_fn)
        raise RuntimeError("append_sealed_entry_atomic requires active PostgreSQL connection")

class PredictionsRepository(BaseRepository):
    """
    Stores raw prediction records (raw_features + fusion metadata) for lazy on-demand
    explainability. Each document corresponds to one inference call.

    DATA RETENTION: Raw flow prediction records follow configurable TTL retention
    (default 30 days in ClickHouse/analytics store) to bound analytical storage growth.
    """
    def __init__(self):
        from backend.database.clickhouse_repos import ClickHousePredictionsRepository
        super().__init__("predictions", ch_repo=ClickHousePredictionsRepository())

    async def store_prediction(self, record: dict) -> str:
        """Inserts a prediction record and returns its string ID."""
        ch = self._active_ch_delegate()
        if ch is not None:
            return await ch.store_prediction(record)
        return await self.create(record)

    async def get_prediction(self, prediction_id: str) -> dict:
        """Retrieves a prediction record by ID. Raises DocumentNotFoundError if absent."""
        ch = self._active_ch_delegate()
        if ch is not None:
            return await ch.get_prediction(prediction_id)
        return await self.get(prediction_id)


def _build_pg_repo(model_name: str, collection_name: str):
    from backend.database.postgres import models as pg_models
    from backend.database.postgres.repositories import PostgresBaseRepository
    return PostgresBaseRepository(getattr(pg_models, model_name), collection_name)


# ==============================================================================
# The 12 Canonical Entity Repositories
# ==============================================================================
# 1. Customer Organisations
organizations_repo = OrganizationsRepository()
organisations_repo = organizations_repo  # Backward compatibility alias

# 2. User Accounts
users_repo = BaseRepository("users", pg_repo=_build_pg_repo("UserModel", "users"))

# 3. Access Permissions / Roles
roles_repo = BaseRepository("roles", pg_repo=_build_pg_repo("RoleModel", "roles"))

# 4. Registered Network Sensors
sensors_repo = SensorsRepository()

def _build_ch_repo(cls_name: str):
    from backend.database import clickhouse_repos
    return getattr(clickhouse_repos, cls_name)()


# 5. Sensor Operational Status
sensor_health_repo = BaseRepository("sensor_health", ch_repo=_build_ch_repo("ClickHouseSensorHealthRepository"))

# 6. Normalised Events
network_events_repo = BaseRepository("network_events", ch_repo=_build_ch_repo("ClickHouseEventsRepository"))
events_repo = network_events_repo  # Backward compatibility alias

# 7. Detection Configurations
detection_rules_repo = BaseRepository("detection_rules", pg_repo=_build_pg_repo("DetectionRuleModel", "detection_rules"))
rules_repo = detection_rules_repo  # Backward compatibility alias

# 8. Individual Detection Alerts
alerts_repo = ThreatRepository("alerts")
threats_repo = alerts_repo  # Backward compatibility alias

# 9. Correlated Investigations
incidents_repo = IncidentsRepository()

# 10. Events Linked to Incidents (Join Entity)
incident_events_repo = BaseRepository("incident_events", pg_repo=_build_pg_repo("IncidentEventModel", "incident_events"))

# 11. Supporting Evidence References (External PCAP & File Metadata)
evidence_repo = BaseRepository("evidence", pg_repo=_build_pg_repo("EvidenceModel", "evidence"))

# 12. User and Administrative Action Audit Logs
audit_logs_repo = AuditLogsRepository()

# Supporting operational stores
responses_repo = BaseRepository("responses", pg_repo=_build_pg_repo("ResponseRecordModel", "responses"))
feedback_repo = BaseRepository("feedback", pg_repo=_build_pg_repo("FeedbackModel", "feedback"))
reports_repo = BaseRepository("reports", pg_repo=_build_pg_repo("ReportModel", "reports"))
settings_repo = BaseRepository("settings", pg_repo=_build_pg_repo("SettingModel", "settings"))
predictions_repo = PredictionsRepository()
idempotency_repo = BaseRepository("idempotency", pg_repo=_build_pg_repo("IdempotencyRecordModel", "idempotency"))

# 13. Pipeline Sequence State for Anti-Replay (Stage 2 Step 3)
pipeline_sequences_repo = PipelineSequenceRepository()

# 14. Transactional Outbox for ARC & Durable Command Dispatch
from backend.database.postgres.repositories import PostgresOutboxRepository
outbox_repo = BaseRepository("outbox_events", pg_repo=PostgresOutboxRepository())
