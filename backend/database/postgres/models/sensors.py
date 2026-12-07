"""
backend/database/postgres/models/sensors.py
Registered network sensors, trust state (STE), and ARC containment state.
"""

import time
import uuid
from typing import Any, Dict, Optional
from sqlalchemy import Boolean, Float, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.postgres.base import Base


class SensorModel(Base):
    __tablename__ = "sensors"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sensor_id", name="uq_sensors_tenant_sensor_id"),
        Index("ix_sensors_api_key_hash", "api_key_hash"),
        Index("ix_sensors_tenant_status", "tenant_id", "status"),
        {"schema": "sensors"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    sensor_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="default", index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    software_type: Mapped[str] = mapped_column(String(64), nullable=False, default="netriq_collector")
    software_version: Mapped[str] = mapped_column(String(64), nullable=False, default="1.0.0")
    benchmark_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    is_version_outdated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    listening_interface: Mapped[str] = mapped_column(String(64), nullable=False, default="eth0")
    environment: Mapped[str] = mapped_column(String(64), nullable=False, default="bare_metal")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="online")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    api_key_hash: Mapped[str] = mapped_column(String(128), nullable=False, default="")

    # Sensor Trust Engine (STE) state
    trust_score: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    trust_tier: Mapped[str] = mapped_column(String(32), nullable=False, default="trusted")
    trust_state: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)

    # ARC containment & recovery metadata
    quarantined_at: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    quarantine_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    revoked_at: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    revocation_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    restored_at: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    restored_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    # Telemetry & config snapshots
    last_heartbeat: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    last_heartbeat_iso: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    cpu_usage_pct: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    memory_usage_mb: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    kernel_drops_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    uptime_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    local_pcap_buffer_mb: Mapped[int] = mapped_column(Integer, nullable=False, default=256)
    port_scan_window_sec: Mapped[float] = mapped_column(Float, nullable=False, default=60.0)
    config: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
