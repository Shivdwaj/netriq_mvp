"""
backend/database/postgres/repositories/base.py

Generic SQLAlchemy 2.x async repository matching NetrIQ's existing
BaseRepository contract while storing structured columns + extra_metadata JSON.
"""

import uuid
from typing import Any, Dict, List, Optional, Type

from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError

from backend.database.exceptions import DocumentNotFoundError, DuplicateKeyError
from backend.database.postgres.connection import PostgresManager


class PostgresBaseRepository:
    """Async SQLAlchemy repository compatible with BaseRepository method signatures."""

    def __init__(self, model_cls: Type[Any], entity_name: Optional[str] = None):
        self.model_cls = model_cls
        self.collection_name = entity_name or model_cls.__tablename__
        self._column_names = {c.name for c in model_cls.__table__.columns}

    def _split_payload(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Splits a dict into ORM column attributes and overflow extra_metadata."""
        cols: Dict[str, Any] = {}
        extra: Dict[str, Any] = {}
        for k, v in data.items():
            if k in ("_id", "id") and "id" in self._column_names:
                if v is not None:
                    cols["id"] = str(v)
                continue
            if k in self._column_names:
                cols[k] = v
            elif k != "extra_metadata":
                extra[k] = v

        if "extra_metadata" in self._column_names:
            merged_extra = dict(data.get("extra_metadata") or {})
            merged_extra.update(extra)
            cols["extra_metadata"] = merged_extra
        return cols

    def _to_dict(self, obj: Any) -> Dict[str, Any]:
        """Serializes an ORM instance into the canonical dict expected by NetrIQ services."""
        if obj is None:
            return {}
        out: Dict[str, Any] = {}
        extra = {}
        for col_name in self._column_names:
            val = getattr(obj, col_name)
            if col_name == "extra_metadata":
                if isinstance(val, dict):
                    extra = dict(val)
                continue
            out[col_name] = val
        # Merge extra fields without clobbering primary columns
        for ek, ev in extra.items():
            out.setdefault(ek, ev)
        return out

    def _apply_filters(self, stmt: Any, filter_query: Optional[Dict[str, Any]]) -> Any:
        if not filter_query:
            return stmt
        for field, cond in filter_query.items():
            col_name = "id" if field == "_id" else field
            if col_name not in self._column_names:
                continue
            col = getattr(self.model_cls, col_name)
            if isinstance(cond, dict):
                for op_name, op_val in cond.items():
                    if op_name == "$in":
                        stmt = stmt.where(col.in_(list(op_val)))
                    elif op_name == "$nin":
                        stmt = stmt.where(~col.in_(list(op_val)))
                    elif op_name == "$gte":
                        stmt = stmt.where(col >= op_val)
                    elif op_name == "$lte":
                        stmt = stmt.where(col <= op_val)
                    elif op_name == "$gt":
                        stmt = stmt.where(col > op_val)
                    elif op_name == "$lt":
                        stmt = stmt.where(col < op_val)
                    elif op_name == "$ne":
                        stmt = stmt.where(col != op_val)
            else:
                stmt = stmt.where(col == cond)
        return stmt

    def _matches_in_python(self, doc: Dict[str, Any], filter_query: Optional[Dict[str, Any]]) -> bool:
        """Fallback matcher for JSON/extra_metadata-only filter keys."""
        if not filter_query:
            return True
        for field, cond in filter_query.items():
            if field == "$or":
                if not any(self._matches_in_python(doc, sub) for sub in cond):
                    return False
                continue
            val = doc.get("id" if field == "_id" else field)
            if isinstance(cond, dict):
                for op_name, op_val in cond.items():
                    if op_name == "$in" and val not in op_val:
                        return False
                    if op_name == "$gte" and not (val is not None and val >= op_val):
                        return False
                    if op_name == "$lte" and not (val is not None and val <= op_val):
                        return False
                    if op_name == "$gt" and not (val is not None and val > op_val):
                        return False
                    if op_name == "$lt" and not (val is not None and val < op_val):
                        return False
                    if op_name == "$ne" and val == op_val:
                        return False
            elif val != cond:
                return False
        return True

    async def get(self, doc_id: str) -> Dict[str, Any]:
        async with PostgresManager.session() as sess:
            obj = await sess.get(self.model_cls, str(doc_id))
            if obj is None:
                raise DocumentNotFoundError(f"Document with ID {doc_id} not found in {self.collection_name}")
            return self._to_dict(obj)

    async def create(self, data: Dict[str, Any]) -> str:
        payload = self._split_payload(data)
        if "id" not in payload or not payload["id"]:
            payload["id"] = uuid.uuid4().hex
        obj = self.model_cls(**payload)
        async with PostgresManager.session() as sess:
            sess.add(obj)
            try:
                await sess.commit()
            except IntegrityError as exc:
                await sess.rollback()
                raise DuplicateKeyError(f"Duplicate key error inserting into {self.collection_name}") from exc
            return str(obj.id)

    _EXPLICIT_NULLABLE_FIELDS = frozenset({"active_refresh_token_hash", "mfa_secret", "pending_mfa_secret"})

    async def update(
        self,
        doc_id: str,
        data: Dict[str, Any],
        *,
        null_fields: Optional[List[str]] = None,
    ) -> bool:
        explicit_nulls = set(null_fields or [])
        for nf in self._EXPLICIT_NULLABLE_FIELDS:
            if nf in data and data[nf] is None:
                explicit_nulls.add(nf)
        clean = {k: v for k, v in data.items() if k not in ("id", "_id") and v is not None}
        if not clean and not explicit_nulls:
            return False
        async with PostgresManager.session() as sess:
            obj = await sess.get(self.model_cls, str(doc_id))
            if obj is None:
                raise DocumentNotFoundError(f"Document with ID {doc_id} not found in {self.collection_name}")
            changed = False
            extra = dict(getattr(obj, "extra_metadata", {}) or {}) if "extra_metadata" in self._column_names else {}
            for k, v in clean.items():
                if k in self._column_names:
                    if getattr(obj, k) != v:
                        setattr(obj, k, v)
                        changed = True
                elif "extra_metadata" in self._column_names:
                    if extra.get(k) != v:
                        extra[k] = v
                        changed = True
            for nk in explicit_nulls:
                if nk in ("id", "_id"):
                    continue
                if nk in self._column_names:
                    if getattr(obj, nk) is not None:
                        setattr(obj, nk, None)
                        changed = True
                elif "extra_metadata" in self._column_names and nk in extra:
                    extra.pop(nk, None)
                    changed = True
            if "extra_metadata" in self._column_names:
                obj.extra_metadata = extra
            try:
                await sess.commit()
            except IntegrityError as exc:
                await sess.rollback()
                raise DuplicateKeyError(f"Duplicate key error updating {self.collection_name}") from exc
            return changed

    async def delete(self, doc_id: str) -> bool:
        async with PostgresManager.session() as sess:
            obj = await sess.get(self.model_cls, str(doc_id))
            if obj is None:
                raise DocumentNotFoundError(f"Document with ID {doc_id} not found in {self.collection_name}")
            await sess.delete(obj)
            await sess.commit()
            return True

    async def list(
        self,
        filter_query: Optional[Dict[str, Any]] = None,
        limit: int = 50,
        skip: int = 0,
        sort_by: Optional[List[Any]] = None,
    ) -> List[Dict[str, Any]]:
        query = filter_query or {}
        has_unmapped = any(
            (k == "$or" or ("id" if k == "_id" else k) not in self._column_names)
            for k in query.keys()
        )

        async with PostgresManager.session() as sess:
            stmt = select(self.model_cls)
            stmt = self._apply_filters(stmt, query)
            if sort_by:
                for field, direction in sort_by:
                    col_name = "id" if field == "_id" else field
                    if col_name in self._column_names:
                        col = getattr(self.model_cls, col_name)
                        stmt = stmt.order_by(col.desc() if int(direction) < 0 else col.asc())
            if not has_unmapped:
                stmt = stmt.offset(skip).limit(limit)
                rows = (await sess.execute(stmt)).scalars().all()
                return [self._to_dict(r) for r in rows]

            rows = (await sess.execute(stmt)).scalars().all()
            docs = [self._to_dict(r) for r in rows]
            filtered = [d for d in docs if self._matches_in_python(d, query)]
            return filtered[skip : skip + limit]

    async def get_by_tenant(self, tenant_id: str, doc_id: str) -> Dict[str, Any]:
        clean_tid = (tenant_id or "").strip() if tenant_id is not None else ""
        if not clean_tid:
            raise ValueError("Explicit tenant_id is required for get_by_tenant.")
        doc = await self.get(doc_id)
        if clean_tid != "global" and doc.get("tenant_id") != clean_tid:
            raise DocumentNotFoundError(
                f"Document with ID {doc_id} not found in {self.collection_name} for tenant {clean_tid}"
            )
        return doc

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

    async def update_by_tenant(self, tenant_id: str, doc_id: str, data: Dict[str, Any]) -> bool:
        if not tenant_id or tenant_id == "global" or "tenant_id" not in self._column_names:
            await self.get_by_tenant(tenant_id, doc_id)
            return await self.update(doc_id, data)
        async with PostgresManager.session() as sess:
            existing = (
                await sess.execute(
                    select(self.model_cls).where(
                        self.model_cls.id == str(doc_id),
                        self.model_cls.tenant_id == str(tenant_id),
                    )
                )
            ).scalar_one_or_none()
            if existing is None:
                raise DocumentNotFoundError(
                    f"Document with ID {doc_id} not found in {self.collection_name} for tenant {tenant_id}"
                )
            split = self._split_payload(data)
            split.pop("id", None)
            extra = split.pop("extra_metadata", None)
            values_map: Dict[str, Any] = dict(split)
            if extra and "extra_metadata" in self._column_names:
                merged_extra = dict(getattr(existing, "extra_metadata", None) or {})
                merged_extra.update(extra)
                values_map["extra_metadata"] = merged_extra
            if not values_map:
                return True
            res = await sess.execute(
                update(self.model_cls)
                .where(
                    self.model_cls.id == str(doc_id),
                    self.model_cls.tenant_id == str(tenant_id),
                )
                .values(**values_map)
            )
            await sess.commit()
            return (res.rowcount or 0) == 1

    async def delete_by_tenant(self, tenant_id: str, doc_id: str) -> bool:
        if not tenant_id or tenant_id == "global" or "tenant_id" not in self._column_names:
            await self.get_by_tenant(tenant_id, doc_id)
            return await self.delete(doc_id)
        async with PostgresManager.session() as sess:
            res = await sess.execute(
                delete(self.model_cls).where(
                    self.model_cls.id == str(doc_id),
                    self.model_cls.tenant_id == str(tenant_id),
                )
            )
            await sess.commit()
            if (res.rowcount or 0) == 0:
                raise DocumentNotFoundError(
                    f"Document with ID {doc_id} not found in {self.collection_name} for tenant {tenant_id}"
                )
            return True

    async def count_by_tenant(self, tenant_id: str, filter_query: Optional[Dict[str, Any]] = None) -> int:
        query = dict(filter_query) if filter_query else {}
        if tenant_id and tenant_id != "global":
            query["tenant_id"] = tenant_id
        return await self.count(query)

    async def count(self, filter_query: Optional[Dict[str, Any]] = None) -> int:
        async with PostgresManager.session() as sess:
            stmt = select(func.count()).select_from(self.model_cls)
            stmt = self._apply_filters(stmt, filter_query)
            res = await sess.execute(stmt)
            return int(res.scalar_one() or 0)

    async def clear_all(self) -> int:
        async with PostgresManager.session() as sess:
            res = await sess.execute(delete(self.model_cls))
            await sess.commit()
            return int(res.rowcount or 0)

    async def clear_by_tenant(self, tenant_id: str) -> int:
        clean_tenant = str(tenant_id or "").strip()
        if not clean_tenant or clean_tenant == "global":
            raise ValueError("Explicit tenant_id is required for clear_by_tenant.")
        if "tenant_id" not in self._column_names:
            raise ValueError(f"Repository {self.collection_name} does not support tenant_id scoping.")
        async with PostgresManager.session() as sess:
            res = await sess.execute(
                delete(self.model_cls).where(self.model_cls.tenant_id == clean_tenant)
            )
            await sess.commit()
            return int(res.rowcount or 0)

    async def list_by_field_in(
        self,
        tenant_id: str,
        field: str,
        values: List[Any],
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if not values:
            return []
        return await self.list_by_tenant(
            tenant_id=tenant_id,
            filter_query={field: {"$in": values}},
            limit=limit,
        )
