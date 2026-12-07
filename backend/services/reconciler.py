"""
backend/services/reconciler.py

Cross-store reconciliation engine verifying consistency across:
- PostgreSQL (incidents, evidence metadata, audit hash chain, outbox events)
- MinIO / Local S3 object storage (missing objects, SHA-256 corruption, orphaned objects)
"""

import time
from typing import Any, Dict, List, Optional

from backend.database.collections import (
    audit_logs_repo,
    evidence_repo,
    incidents_repo,
    outbox_repo,
)
from backend.database.minio_store import MinioManager
from backend.services.evidence_service import evidence_service


class CrossStoreReconciler:
    """Audits cross-database consistency and flags orphaned, missing, or tampered state."""

    async def reconcile_evidence(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        if tenant_id and tenant_id != "global":
            ev_rows = await evidence_repo.list_by_tenant(tenant_id, limit=5000)
            prefix = f"{tenant_id}/"
        else:
            ev_rows = await evidence_repo.list({}, limit=5000)
            prefix = ""

        missing_objects: List[str] = []
        corrupt_objects: List[str] = []
        known_minio_keys = set()

        for row in ev_rows:
            eid = row.get("evidence_id") or row.get("id")
            tid = row.get("tenant_id", "default")
            if row.get("storage_backend") in ("minio", "s3") and row.get("file_path"):
                known_minio_keys.add(row["file_path"])
            check = await evidence_service.verify_evidence_integrity(eid, tid)
            if not check.get("verified"):
                if check.get("is_tampered"):
                    corrupt_objects.append(eid)
                else:
                    missing_objects.append(eid)

        store_keys = set(await MinioManager.list_objects(prefix=prefix)) if MinioManager.is_connected() else set()
        orphaned_objects = sorted(store_keys - known_minio_keys) if store_keys else []

        return {
            "checked_evidence": len(ev_rows),
            "missing_objects": missing_objects,
            "corrupt_objects": corrupt_objects,
            "orphaned_objects": orphaned_objects,
            "healthy": not (missing_objects or corrupt_objects or orphaned_objects),
        }

    async def reconcile_incidents_and_outbox(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        flt = {"tenant_id": tenant_id} if (tenant_id and tenant_id != "global") else {}
        inc_rows = await incidents_repo.list(flt, limit=5000)
        ev_rows = await evidence_repo.list(flt, limit=5000)
        known_evidence_ids = {r.get("evidence_id") for r in ev_rows if r.get("evidence_id")}
        known_evidence_ids.update(r.get("id") for r in ev_rows if r.get("id"))

        broken_incident_evidence: List[Dict[str, str]] = []
        for inc in inc_rows:
            inc_id = inc.get("id")
            for item in inc.get("evidence") or []:
                ref_id = item.get("evidence_id") if isinstance(item, dict) else str(item)
                if ref_id and ref_id not in known_evidence_ids:
                    broken_incident_evidence.append({"incident_id": str(inc_id), "missing_evidence_id": str(ref_id)})

        stuck_outbox = await outbox_repo.list({"status": "processing"}, limit=500)
        failed_outbox = await outbox_repo.list({"status": "failed"}, limit=500)

        return {
            "checked_incidents": len(inc_rows),
            "broken_incident_evidence": broken_incident_evidence,
            "stuck_outbox_count": len(stuck_outbox),
            "failed_outbox_count": len(failed_outbox),
        }

    async def verify_audit_chain(self) -> Dict[str, Any]:
        logs = await audit_logs_repo.list({}, limit=5000, sort_by=[("sequence_number", 1)])
        sequenced = [row for row in logs if row.get("sequence_number") is not None]
        sequenced.sort(key=lambda r: int(r["sequence_number"]))

        gaps: List[int] = []
        broken_links: List[int] = []
        prev_seq = 0
        prev_hash: Optional[str] = None
        for entry in sequenced:
            seq = int(entry["sequence_number"])
            if seq != prev_seq + 1:
                gaps.append(seq)
            if prev_hash is not None and entry.get("prev_hash") != prev_hash:
                broken_links.append(seq)
            prev_seq = seq
            prev_hash = entry.get("entry_hash")

        return {
            "checked_entries": len(sequenced),
            "gaps": gaps,
            "broken_links": broken_links,
            "chain_intact": not (gaps or broken_links),
        }

    async def reconcile_all(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        ev = await self.reconcile_evidence(tenant_id)
        inc = await self.reconcile_incidents_and_outbox(tenant_id)
        audit = await self.verify_audit_chain()
        overall = (
            ev["healthy"]
            and not inc["broken_incident_evidence"]
            and inc["stuck_outbox_count"] == 0
            and audit["chain_intact"]
        )
        return {
            "timestamp": time.time(),
            "overall_consistent": overall,
            "evidence": ev,
            "incidents_and_outbox": inc,
            "audit_chain": audit,
        }


cross_store_reconciler = CrossStoreReconciler()
