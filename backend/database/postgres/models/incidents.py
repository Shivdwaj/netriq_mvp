"""
backend/database/postgres/models/incidents.py
Correlated security incidents and incident-to-event linkage table.
"""

import time
import uuid
from typing import Any, Dict, List, Optional
from sqlalchemy import Boolean, Float, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.postgres.base import Base


class IncidentModel(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status_queue", "tenant_id", "status", "created_at"),
        Index("ix_incidents_severity", "tenant_id", "severity"),
        Index("ix_incidents_src_ip", "tenant_id", "src_ip"),
        {"schema": "incidents"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, default="default", index=True)
    incident_code: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    incident_type: Mapped[str] = mapped_column(String(128), nullable=False, default="Possible reconnaissance")
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="MEDIUM")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.75)
    confidence_label: Mapped[str] = mapped_column(String(32), nullable=False, default="PROBABLE")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="new")
    attack_chain: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    affected_assets: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    src_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mac: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    assigned_to: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    response_action: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    action_executed: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    response_success: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    why_connected: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    risk_reasoning: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    active_signals: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    evidence: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    audit_history: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    investigation_notes: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    recommended_investigation_steps: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    closed_at: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    closed_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    resolution_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)


class IncidentEventModel(Base):
    __tablename__ = "incident_events"
    __table_args__ = (
        Index("ix_incident_events_incident_id", "tenant_id", "incident_id"),
        Index("ix_incident_events_event_id", "tenant_id", "event_id"),
        Index("ix_incident_events_alert_id", "tenant_id", "alert_id"),
        {"schema": "incidents"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    alert_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    timestamp: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    timestamp_epoch: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    role_in_incident: Mapped[str] = mapped_column(String(64), nullable=False, default="supporting_evidence")
    added_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    added_at_iso: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
