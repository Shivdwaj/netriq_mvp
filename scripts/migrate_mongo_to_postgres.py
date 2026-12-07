"""
scripts/migrate_mongo_to_postgres.py

Stage 5 Production Cutover Utility: MongoDB -> Neon/PostgreSQL Data Migration,
Reconciliation, Hash-Chain Verification, and Batch Rollback.

Usage:
  python scripts/migrate_mongo_to_postgres.py --batch-id cutover-001
  python scripts/migrate_mongo_to_postgres.py --verify-only
  python scripts/migrate_mongo_to_postgres.py --rollback --batch-id cutover-001

Rollback Runbook:
1. Run `--rollback --batch-id <id>` to remove migrated PostgreSQL rows tagged with that batch ID
   (without deleting native operational rows created outside the migration batch).
2. Switch `DATABASE_URL` off or restore legacy MongoDB primary via `MONGO_URI` in `backend/.env`
   and restart NetrIQ backend processes.
"""

import argparse
import asyncio
import os
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select

from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import (
    AuditLogModel,
    DetectionRuleModel,
    DeviceBehaviorModel,
    EvidenceModel,
    FeedbackModel,
    IncidentEventModel,
    IncidentModel,
    OrganizationModel,
    PipelineSequenceModel,
    ReportModel,
    ResponseRecordModel,
    RoleModel,
    SensorModel,
    SettingModel,
    UserModel,
)
from backend.database.postgres.repositories import PostgresBaseRepository

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

MIGRATION_SPECS: List[Tuple[str, Any, Optional[str]]] = [
    ("organizations", OrganizationModel, "tenant_id"),
    ("users", UserModel, "email"),
    ("roles", RoleModel, "role_name"),
    ("sensors", SensorModel, "sensor_id"),
    ("detection_rules", DetectionRuleModel, "rule_id"),
    ("device_behaviors", DeviceBehaviorModel, "mac"),
    ("incidents", IncidentModel, None),
    ("incident_events", IncidentEventModel, None),
    ("evidence", EvidenceModel, "evidence_id"),
    ("audit_logs", AuditLogModel, "sequence_number"),
    ("pipeline_sequences", PipelineSequenceModel, None),
    ("responses", ResponseRecordModel, None),
    ("settings", SettingModel, "key"),
    ("feedback", FeedbackModel, None),
    ("reports", ReportModel, None),
]


def _normalize_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
    clean = dict(doc)
    raw_id = clean.pop("_id", None)
    if "id" not in clean or clean["id"] is None:
        clean["id"] = str(raw_id) if raw_id is not None else uuid.uuid4().hex
    else:
        clean["id"] = str(clean["id"])
    return clean


async def _collect_mongo_docs(collection) -> List[Dict[str, Any]]:
    res = collection.find({})
    if hasattr(res, "to_list"):
        return await res.to_list(length=100000)
    if asyncio.iscoroutine(res):
        res = await res
    return list(res)


class MongoToPostgresMigrator:
    """Transfers MongoDB collections into PostgreSQL with full verification & rollback."""

    def __init__(self, mongo_db: Any, batch_id: Optional[str] = None):
        self.mongo_db = mongo_db
        self.batch_id = batch_id or f"mig-{int(time.time())}"

    async def migrate(self, dry_run: bool = False) -> Dict[str, Any]:
        summary: Dict[str, Dict[str, int]] = {}
        for coll_name, model_cls, natural_key in MIGRATION_SPECS:
            docs = await _collect_mongo_docs(self.mongo_db[coll_name])
            inserted = 0
            skipped_existing = 0
            repo = PostgresBaseRepository(model_cls, coll_name)
            has_extra = hasattr(model_cls, "extra_metadata")

            for raw in docs:
                norm = _normalize_doc(raw)
                if coll_name == "audit_logs" and norm.get("entry_id"):
                    norm["id"] = str(norm["entry_id"])
                if has_extra:
                    extra = dict(norm.get("extra_metadata") or {})
                    extra["migrated_from_mongo_batch"] = self.batch_id
                    norm["extra_metadata"] = extra

                async with PostgresManager.session() as sess:
                    exists = await sess.get(model_cls, norm["id"])
                    if exists is None and natural_key and norm.get(natural_key) is not None:
                        exists = (
                            await sess.execute(
                                select(model_cls).where(getattr(model_cls, natural_key) == norm[natural_key]).limit(1)
                            )
                        ).scalar_one_or_none()

                    if exists is not None:
                        skipped_existing += 1
                        continue

                    if not dry_run:
                        split = repo._split_payload(norm)
                        sess.add(model_cls(**split))
                        await sess.commit()
                    inserted += 1

            summary[coll_name] = {
                "source_count": len(docs),
                "migrated": inserted,
                "already_present": skipped_existing,
            }
        return {"batch_id": self.batch_id, "dry_run": dry_run, "collections": summary}

    async def verify(self) -> Dict[str, Any]:
        counts: Dict[str, Dict[str, Any]] = {}
        all_counts_ok = True

        for coll_name, model_cls, _ in MIGRATION_SPECS:
            src_docs = await _collect_mongo_docs(self.mongo_db[coll_name])
            async with PostgresManager.session() as sess:
                pg_rows = (await sess.execute(select(model_cls))).scalars().all()

            pg_ids = {str(getattr(r, "id")) for r in pg_rows}
            src_ids = set()
            for d in src_docs:
                nd = _normalize_doc(d)
                if coll_name == "audit_logs" and nd.get("entry_id"):
                    nd["id"] = str(nd["entry_id"])
                src_ids.add(str(nd["id"]))

            missing = sorted(src_ids - pg_ids)
            ok = (len(pg_rows) >= len(src_docs)) and not missing
            if not ok:
                all_counts_ok = False
            counts[coll_name] = {
                "source_count": len(src_docs),
                "postgres_count": len(pg_rows),
                "missing_ids": missing,
                "matched": ok,
            }

        # Referential integrity & hash checks
        broken_incident_links: List[str] = []
        broken_evidence_links: List[str] = []
        invalid_sha256: List[str] = []
        audit_gaps: List[int] = []
        audit_broken_hashes: List[int] = []

        async with PostgresManager.session() as sess:
            inc_ids = {str(r) for r in (await sess.execute(select(IncidentModel.id))).scalars().all()}
            ie_rows = (await sess.execute(select(IncidentEventModel))).scalars().all()
            for ie in ie_rows:
                if str(ie.incident_id) not in inc_ids:
                    broken_incident_links.append(str(ie.id))

            ev_rows = (await sess.execute(select(EvidenceModel))).scalars().all()
            for ev in ev_rows:
                if str(ev.incident_id) not in inc_ids:
                    broken_evidence_links.append(str(ev.evidence_id))
                if not _SHA256_RE.match(str(ev.file_hash_sha256 or "")):
                    invalid_sha256.append(str(ev.evidence_id))

            audit_rows = (
                await sess.execute(select(AuditLogModel).order_by(AuditLogModel.sequence_number.asc()))
            ).scalars().all()
            sequenced = [a for a in audit_rows if a.sequence_number is not None]
            prev_seq = 0
            prev_hash: Optional[str] = None
            for a in sequenced:
                seq = int(a.sequence_number)
                if seq != prev_seq + 1:
                    audit_gaps.append(seq)
                if prev_hash is not None and a.prev_hash != prev_hash:
                    audit_broken_hashes.append(seq)
                prev_seq = seq
                prev_hash = a.entry_hash

        referential_ok = not (broken_incident_links or broken_evidence_links)
        hashes_ok = not (invalid_sha256 or audit_gaps or audit_broken_hashes)
        return {
            "verified": all_counts_ok and referential_ok and hashes_ok,
            "counts": counts,
            "referential_integrity": {
                "ok": referential_ok,
                "broken_incident_event_links": broken_incident_links,
                "broken_evidence_links": broken_evidence_links,
            },
            "cryptographic_integrity": {
                "ok": hashes_ok,
                "invalid_evidence_sha256": invalid_sha256,
                "audit_sequence_gaps": audit_gaps,
                "audit_broken_hash_links": audit_broken_hashes,
            },
        }

    async def rollback(self, batch_id: Optional[str] = None) -> Dict[str, int]:
        target_batch = batch_id or self.batch_id
        deleted_counts: Dict[str, int] = {}
        # Reverse dependency order for cleanup
        for coll_name, model_cls, _ in reversed(MIGRATION_SPECS):
            if not hasattr(model_cls, "extra_metadata"):
                continue
            removed = 0
            async with PostgresManager.session() as sess:
                rows = (await sess.execute(select(model_cls))).scalars().all()
                for obj in rows:
                    meta = obj.extra_metadata or {}
                    if meta.get("migrated_from_mongo_batch") == target_batch:
                        await sess.delete(obj)
                        removed += 1
                await sess.commit()
            if removed:
                deleted_counts[coll_name] = removed
        return deleted_counts


async def _run_cli(args: argparse.Namespace) -> int:
    from motor.motor_asyncio import AsyncIOMotorClient
    from dotenv import load_dotenv

    load_dotenv("backend/.env", override=False)
    load_dotenv(".env.local", override=False)

    mongo_uri = os.getenv("MONGO_URI")
    mongo_db_name = os.getenv("MONGO_DB", "netriq_db")
    if not mongo_uri:
        raise RuntimeError("MONGO_URI must be configured to run MongoDB->PostgreSQL migration.")

    await PostgresManager.connect()
    mongo_client = AsyncIOMotorClient(mongo_uri, serverSelectionTimeoutMS=5000)
    try:
        migrator = MongoToPostgresMigrator(mongo_client[mongo_db_name], batch_id=args.batch_id)
        if args.rollback:
            res = await migrator.rollback(args.batch_id)
            print("Rollback result:", res)
        elif args.verify_only:
            res = await migrator.verify()
            print("Verification result:", res)
            return 0 if res["verified"] else 1
        else:
            mig_res = await migrator.migrate(dry_run=args.dry_run)
            print("Migration result:", mig_res)
            if not args.dry_run:
                ver_res = await migrator.verify()
                print("Verification result:", ver_res)
                return 0 if ver_res["verified"] else 1
        return 0
    finally:
        mongo_client.close()
        await PostgresManager.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="NetrIQ MongoDB to PostgreSQL Migration & Reconciliation")
    parser.add_argument("--batch-id", default=None, help="Migration batch identifier for audit & rollback")
    parser.add_argument("--dry-run", action="store_true", help="Inspect records without writing to PostgreSQL")
    parser.add_argument("--verify-only", action="store_true", help="Only verify record counts & hash integrity")
    parser.add_argument("--rollback", action="store_true", help="Remove rows created by --batch-id")
    args = parser.parse_args()
    return asyncio.run(_run_cli(args))


if __name__ == "__main__":
    raise SystemExit(main())
