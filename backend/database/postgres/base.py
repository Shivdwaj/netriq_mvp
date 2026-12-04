"""
backend/database/postgres/base.py

SQLAlchemy 2.x DeclarativeBase and logical schema helpers.
Supports logical PostgreSQL schemas (identity, tenancy, sensors, detection,
incidents, evidence, audit, reliability) while remaining compatible with
SQLite in-memory/file test harnesses via schema translation maps.
"""

from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

# Logical PostgreSQL schemas matching NetrIQ domain boundaries
NETRIQ_SCHEMAS = (
    "tenancy",
    "identity",
    "sensors",
    "detection",
    "incidents",
    "evidence",
    "audit",
    "reliability",
)

# Deterministic naming conventions for Alembic migrations
NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

# Used when running tests against SQLite (which lacks PostgreSQL multi-schema support)
SQLITE_SCHEMA_TRANSLATE_MAP = {schema: None for schema in NETRIQ_SCHEMAS}


class Base(DeclarativeBase):
    """Base ORM class for all NetrIQ PostgreSQL entities."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)
