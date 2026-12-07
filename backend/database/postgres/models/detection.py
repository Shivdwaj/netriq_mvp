"""
backend/database/postgres/models/detection.py
Detection rules and Layer 2 device behavioral baselines.
"""

import time
import uuid
from typing import Any, Dict, List, Optional
from sqlalchemy import Boolean, Float, Index, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.postgres.base import Base


class DetectionRuleModel(Base):
    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint("tenant_id", "rule_id", name="uq_detection_rules_tenant_rule_id"),
        Index("ix_detection_rules_tenant_enabled", "tenant_id", "enabled"),
        Index("ix_detection_rules_tenant_engine", "tenant_id", "engine"),
        {"schema": "detection"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="global", index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    rule_type: Mapped[str] = mapped_column(String(64), nullable=False, default="threshold")
    engine: Mapped[str] = mapped_column(String(64), nullable=False, default="local_sensor")
    pattern: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="MEDIUM")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)


class DeviceBehaviorModel(Base):
    __tablename__ = "device_behaviors"
    __table_args__ = (
        UniqueConstraint("mac", name="uq_device_behaviors_mac"),
        Index("ix_device_behaviors_current_ip", "current_ip"),
        Index("ix_device_behaviors_status", "status"),
        {"schema": "detection"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="default", index=True)
    mac: Mapped[str] = mapped_column(String(32), nullable=False)
    current_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    role: Mapped[str] = mapped_column(String(64), nullable=False, default="workstation")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="NORMAL")
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    quarantine_reason: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    time_profile: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    network_policy: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    traffic_baseline: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    recent_violations: Mapped[List[Any]] = mapped_column(JSON, nullable=False, default=list)
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    last_seen: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
