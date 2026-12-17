"""
backend/self_defense/outbox_dispatcher.py

Crash-safe transactional outbox dispatcher for NetrIQ ARC and containment commands:
- Atomically claims pending commands via SELECT ... FOR UPDATE SKIP LOCKED
- Enforces idempotency ledger check (`outbox_exec:<key>`) before side-effecting execution
- Supports crash recovery via `reclaim_stale_processing` without duplicate execution
"""

import time
import uuid
from typing import Any, Awaitable, Callable, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from backend.database.postgres.connection import PostgresManager
from backend.database.postgres.models import IdempotencyRecordModel, OutboxEventModel
from backend.database.postgres.repositories import PostgresOutboxRepository
from backend.utils.logger import get_logger

logger = get_logger(__name__)

OutboxExecutor = Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]]
OutboxStateVerifier = Callable[[Dict[str, Any], str], Awaitable[Optional[Dict[str, Any]]]]


class DeferredOutboxEvent(Exception):
    """Raised by an executor when a durable outbox task's scheduled window has not arrived yet."""
    pass


class OutboxDispatcher:
    """Claims, deduplicates, executes, and completes durable PostgreSQL outbox commands."""

    def __init__(
        self,
        worker_id: Optional[str] = None,
        max_attempts: int = 5,
        state_verifier: Optional[OutboxStateVerifier] = None,
    ):
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"
        self.max_attempts = max_attempts
        self.state_verifier = state_verifier
        self.outbox_repo = PostgresOutboxRepository()

    @staticmethod
    def _exec_key(event: Dict[str, Any]) -> str:
        tenant_id = str(event.get("tenant_id") or "default")
        idem = str(event.get("idempotency_key") or event.get("id") or "")
        if f":{tenant_id}:" in idem or idem.startswith(f"{tenant_id}:"):
            return f"outbox_exec:{idem}"
        return f"outbox_exec:{tenant_id}:{idem}"

    async def _already_executed(self, exec_key: str) -> bool:
        async with PostgresManager.session() as sess:
            existing = (
                await sess.execute(
                    select(IdempotencyRecordModel.id).where(IdempotencyRecordModel.key == exec_key)
                )
            ).scalar_one_or_none()
            return existing is not None

    async def _record_executed_and_complete(
        self,
        outbox_id: str,
        tenant_id: str,
        exec_key: str,
        result: Dict[str, Any],
    ) -> None:
        now = time.time()
        async with PostgresManager.session() as sess:
            existing_idem = (
                await sess.execute(
                    select(IdempotencyRecordModel.id).where(IdempotencyRecordModel.key == exec_key)
                )
            ).scalar_one_or_none()
            if existing_idem is None:
                sess.add(
                    IdempotencyRecordModel(
                        id=uuid.uuid4().hex,
                        key=exec_key,
                        tenant_id=tenant_id or "default",
                        timestamp=now,
                        created_at=now,
                    )
                )
            obj = await sess.get(OutboxEventModel, outbox_id)
            if obj is not None:
                obj.status = "dispatched"
                obj.dispatched_at = now
                obj.completed_at = now
                obj.execution_result = result
            try:
                await sess.commit()
            except IntegrityError:
                await sess.rollback()
                await self.outbox_repo.mark_dispatched(outbox_id, execution_result=result)

    async def dispatch_once(
        self,
        executor: OutboxExecutor,
        limit: int = 20,
        reclaim_stale_seconds: Optional[float] = 60.0,
        state_verifier: Optional[OutboxStateVerifier] = None,
    ) -> Dict[str, Any]:
        """Reclaims stale in-flight work, claims a batch atomically, and executes idempotently."""
        reclaimed = 0
        if reclaim_stale_seconds is not None and reclaim_stale_seconds > 0:
            reclaimed = await self.outbox_repo.reclaim_stale_processing(stale_seconds=reclaim_stale_seconds)

        verifier = state_verifier or self.state_verifier
        claimed = await self.outbox_repo.claim_pending_batch(self.worker_id, limit=limit)
        dispatched_ids: List[str] = []
        skipped_duplicate_ids: List[str] = []
        failed_ids: List[str] = []

        for event in claimed:
            oid = str(event["id"])
            tenant_id = str(event.get("tenant_id") or "default")
            exec_key = self._exec_key(event)

            if await self._already_executed(exec_key):
                await self.outbox_repo.mark_dispatched(
                    oid, execution_result={"deduplicated": True, "reason": "already_executed"}
                )
                skipped_duplicate_ids.append(oid)
                continue

            # Independent target-state verification closes the uncertain crash window
            # between an external enforcement side effect and PostgreSQL commit.
            if verifier is not None:
                verified_state = await verifier(event, exec_key)
                if verified_state is not None:
                    await self._record_executed_and_complete(
                        oid,
                        tenant_id,
                        exec_key,
                        {"deduplicated": True, "verified_external_state": verified_state},
                    )
                    skipped_duplicate_ids.append(oid)
                    continue

            try:
                enriched_event = {**event, "exec_idempotency_key": exec_key}
                result = await executor(enriched_event)
                await self._record_executed_and_complete(oid, tenant_id, exec_key, result or {"ok": True})
                dispatched_ids.append(oid)
            except DeferredOutboxEvent:
                prior_attempts = max(0, int(event.get("attempts") or 1) - 1)
                await self.outbox_repo.update(
                    oid,
                    {
                        "status": "pending",
                        "worker_id": None,
                        "claimed_at": None,
                        "attempts": prior_attempts,
                    },
                )
            except Exception as exc:
                attempts = int(event.get("attempts") or 1)
                if attempts >= self.max_attempts:
                    await self.outbox_repo.mark_failed(oid, str(exc), attempts)
                    failed_ids.append(oid)
                else:
                    await self.outbox_repo.update(
                        oid,
                        {"status": "pending", "worker_id": None, "claimed_at": None, "last_error": str(exc)},
                    )
                    failed_ids.append(oid)
                logger.warning(f"[OutboxDispatcher] Command {oid} failed (attempt {attempts}): {exc}")

        return {
            "worker_id": self.worker_id,
            "reclaimed": reclaimed,
            "claimed": len(claimed),
            "dispatched": dispatched_ids,
            "deduplicated": skipped_duplicate_ids,
            "failed": failed_ids,
        }
