"""
backend/database/postgres/models/tenancy.py
Customer organizations and tenant boundary settings.
"""

import time
import uuid
from typing import Any, Dict, List
from sqlalchemy import Float, Integer, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.postgres.base import Base


class OrganizationModel(Base):
    __tablename__ = "organizations"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_organizations_tenant_id"),
        UniqueConstraint("slug", name="uq_organizations_slug"),
        {"schema": "tenancy"},
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: uuid.uuid4().hex)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(255), nullable=False)
    admin_email: Mapped[str] = mapped_column(String(255), nullable=False)
    plan_tier: Mapped[str] = mapped_column(String(50), nullable=False, default="community")
    internal_subnets: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    crown_jewel_assets: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    event_retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    pcap_retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    sensor_health_retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    sensor_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    active_incidents_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False, default=time.time)
    created_at_iso: Mapped[str] = mapped_column(String(64), nullable=False, default="")
