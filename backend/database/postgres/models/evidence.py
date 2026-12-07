"""
backend/database/postgres/models/evidence.py
Forensic evidence metadata references (object key in MinIO/S3 + SHA-256 digest).
"""

import time
import uuid
from typing import Any, Dict
from sqlalchemy import Boolean, Float, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.postgres.base import Base


class EvidenceModel(Base):
    __tablename__ = "evidence"
    __table_args__ = (
        Index("ix_evidence_incident_id", "tenant_id", "incident_id"),
        Index("ix_evidence_sha256", "file_hash_sha256"),
        Index("ix_evidence_sensor_id", "tenant_id", "sensor_id"),
        Index("ix_evidence_expires_at", "expires_at"),
        {"schema": "evidence"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(String(64), nullable=False)
    sensor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False, default="selective_pcap")
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    file_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    storage_backend: Mapped[str] = mapped_column(String(32), nullable=False, default="minio")
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    filter_criteria: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    captured_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    captured_at_iso: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    expires_at: Mapped[float] = mapped_column(Float, nullable=False)
    expires_at_iso: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    is_immutable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
