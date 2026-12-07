"""
backend/database/postgres/models/reliability.py
Reliability & operational support tables:
- pipeline_sequences (atomic compare-and-swap anti-replay for PipelineIntegrityGuard)
- outbox_events (transactional outbox for durable ARC enforcement dispatch)
- idempotency (batch & event deduplication fallback)
- responses (firewall/quarantine action records)
- settings, feedback, reports
"""

import time
import uuid
from typing import Any, Dict, Optional
from sqlalchemy import Boolean, Float, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.postgres.base import Base


class PipelineSequenceModel(Base):
    __tablename__ = "pipeline_sequences"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sensor_id", name="uq_pipeline_seq_tenant_sensor"),
        {"schema": "reliability"},
    )

    id: Mapped[str] = mapped_column(String(192), primary_key=True)  # f"{tenant_id}:{sensor_id}"
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    sensor_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    last_sequence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_timestamp: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)


class OutboxEventModel(Base):
    __tablename__ = "outbox_events"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_outbox_idempotency_key"),
        Index("ix_outbox_status_created", "status", "created_at"),
        Index("ix_outbox_tenant_agg", "tenant_id", "aggregate_type", "aggregate_id"),
        {"schema": "reliability"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="global")
    aggregate_type: Mapped[str] = mapped_column(String(64), nullable=False)  # e.g. "arc_containment"
    aggregate_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    payload: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")  # pending, processing, dispatched, failed
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    worker_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    claimed_at: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    completed_at: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    execution_result: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    dispatched_at: Mapped[Optional[float]] = mapped_column(Float, nullable=True)


class IdempotencyRecordModel(Base):
    __tablename__ = "idempotency"
    __table_args__ = (
        UniqueConstraint("key", name="uq_idempotency_key"),
        Index("ix_idempotency_created_at", "created_at"),
        {"schema": "reliability"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    key: Mapped[str] = mapped_column(String(255), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    timestamp: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)


class ResponseRecordModel(Base):
    __tablename__ = "responses"
    __table_args__ = (
        Index("ix_responses_tenant_ts", "tenant_id", "timestamp"),
        {"schema": "reliability"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="default", index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, default="NOTIFY")
    target_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    target_mac: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    timestamp: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class SettingModel(Base):
    __tablename__ = "settings"
    __table_args__ = (
        UniqueConstraint("key", name="uq_settings_key"),
        {"schema": "reliability"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    key: Mapped[str] = mapped_column(String(128), nullable=False)
    value: Mapped[Any] = mapped_column(JSON, nullable=True)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)


class FeedbackModel(Base):
    __tablename__ = "feedback"
    __table_args__ = (
        Index("ix_feedback_tenant_ts", "tenant_id", "created_at"),
        {"schema": "reliability"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    payload: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)


class ReportModel(Base):
    __tablename__ = "reports"
    __table_args__ = (
        Index("ix_reports_tenant_created", "tenant_id", "created_at"),
        {"schema": "reliability"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    report_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="completed")
    format: Mapped[str] = mapped_column(String(16), nullable=False, default="pdf")
    start_time: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    end_time: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    download_url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)


class RateLimitCounterModel(Base):
    """Shared atomic fixed-window rate-limit counter fallback when Redis is offline."""

    __tablename__ = "rate_limit_counters"
    __table_args__ = (
        UniqueConstraint("bucket_key", name="uq_rate_limit_bucket_key"),
        Index("ix_rate_limit_reset_at", "reset_at"),
        {"schema": "reliability"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    bucket_key: Mapped[str] = mapped_column(String(255), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    reset_at: Mapped[float] = mapped_column(Float, nullable=False)
