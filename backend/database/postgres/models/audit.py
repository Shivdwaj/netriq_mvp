"""
backend/database/postgres/models/audit.py
Cryptographically sealed audit ledger entries (hash-chained + HMAC-SHA256).
"""

import time
import uuid
from typing import Any, Dict, Optional
from sqlalchemy import Float, Index, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.postgres.base import Base


class AuditLogModel(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_tenant_ts", "tenant_id", "timestamp"),
        Index("ix_audit_logs_sequence", "sequence_number"),
        Index("ix_audit_logs_action", "tenant_id", "action"),
        {"schema": "audit"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    audit_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    entry_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    sequence_number: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, unique=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="global", index=True)
    user_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    actor: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="SUCCESS")
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    prev_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    entry_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    hmac_signature: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    timestamp: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    timestamp_iso: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
