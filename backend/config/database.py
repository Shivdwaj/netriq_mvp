"""
backend/config/database.py

Centralized multi-database configuration using pydantic-settings.
Manages connection settings for:
1. Neon / PostgreSQL (operational & security source of truth)
2. ClickHouse (high-volume telemetry & analytics)
3. MinIO / S3 (forensic PCAP & artifact object storage)
4. Redis (optional ephemeral caching, rate limiting & replay state)
"""

import os
from functools import lru_cache
from pathlib import Path
from typing import Optional
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_BACKEND_ENV = Path(__file__).resolve().parent.parent / ".env"
_ROOT_ENV = Path(__file__).resolve().parent.parent.parent / ".env"
_ROOT_ENV_LOCAL = Path(__file__).resolve().parent.parent.parent / ".env.local"
_ENV_FILES = tuple(str(p) for p in (_ROOT_ENV_LOCAL, _ROOT_ENV, _BACKEND_ENV) if p.exists()) or ".env"


class DatabaseSettings(BaseSettings):
    """Typed configuration for NetrIQ's 4-tier database architecture."""

    environment: str = Field(default="development", alias="ENVIRONMENT")

    # 1. PostgreSQL / Neon
    database_url: Optional[str] = Field(default=None, alias="DATABASE_URL")
    database_direct_url: Optional[str] = Field(default=None, alias="DATABASE_DIRECT_URL")
    database_url_unpooled: Optional[str] = Field(default=None, alias="DATABASE_URL_UNPOOLED")
    postgres_pool_size: int = Field(default=10, alias="POSTGRES_POOL_SIZE")
    postgres_max_overflow: int = Field(default=20, alias="POSTGRES_MAX_OVERFLOW")
    postgres_echo: bool = Field(default=False, alias="POSTGRES_ECHO")

    # Neon Platform Primitives (branching, Auth, Functions, AI Gateway, Realtime)
    neon_branch: Optional[str] = Field(default=None, alias="NEON_BRANCH")
    neon_branch_id: Optional[str] = Field(default=None, alias="NEON_BRANCH_ID")
    neon_function_host_suffix: Optional[str] = Field(default=None, alias="NEON_FUNCTION_HOST_SUFFIX")
    neon_auth_base_url: Optional[str] = Field(default=None, alias="NEON_AUTH_BASE_URL")
    neon_auth_jwks_url: Optional[str] = Field(default=None, alias="NEON_AUTH_JWKS_URL")
    neon_realtime_url: Optional[str] = Field(default=None, alias="NEON_REALTIME_URL")
    neon_realtime_secret: Optional[str] = Field(default=None, alias="NEON_REALTIME_SECRET")
    neon_ai_gateway_base_url: Optional[str] = Field(default=None, alias="NEON_AI_GATEWAY_BASE_URL")
    neon_ai_gateway_token: Optional[str] = Field(default=None, alias="NEON_AI_GATEWAY_TOKEN")

    # 2. ClickHouse
    clickhouse_enabled: bool = Field(default=False, alias="CLICKHOUSE_ENABLED")
    clickhouse_engine: str = Field(default="auto", alias="CLICKHOUSE_ENGINE")
    clickhouse_duckdb_path: str = Field(default="storage/netriq_analytics.duckdb", alias="CLICKHOUSE_DUCKDB_PATH")
    clickhouse_host: str = Field(default="localhost", alias="CLICKHOUSE_HOST")
    clickhouse_port: int = Field(default=8123, alias="CLICKHOUSE_PORT")
    clickhouse_secure: bool = Field(default=False, alias="CLICKHOUSE_SECURE")
    clickhouse_user: str = Field(default="netriq_analytics", alias="CLICKHOUSE_USER")
    clickhouse_password: str = Field(default="", alias="CLICKHOUSE_PASSWORD")
    clickhouse_database: str = Field(default="netriq_analytics", alias="CLICKHOUSE_DATABASE")

    # 3. MinIO / S3
    minio_enabled: bool = Field(default=False, alias="MINIO_ENABLED")
    minio_engine: str = Field(default="auto", alias="MINIO_ENGINE")
    minio_local_dir: str = Field(default="storage/evidence_s3", alias="MINIO_LOCAL_DIR")
    minio_endpoint: str = Field(default="http://localhost:9000", alias="MINIO_ENDPOINT")
    minio_access_key: str = Field(default="", alias="MINIO_ACCESS_KEY")
    minio_secret_key: str = Field(default="", alias="MINIO_SECRET_KEY")
    minio_bucket: str = Field(default="netriq-evidence", alias="MINIO_BUCKET")
    minio_region: str = Field(default="us-east-1", alias="MINIO_REGION")
    minio_secure: bool = Field(default=False, alias="MINIO_SECURE")

    # 4. Redis (optional)
    redis_enabled: bool = Field(default=False, alias="REDIS_ENABLED")
    redis_url: str = Field(default="redis://localhost:6379/0", alias="REDIS_URL")

    model_config = SettingsConfigDict(
        env_file=_ENV_FILES,
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in ("production", "prod")

    @property
    def effective_direct_url(self) -> Optional[str]:
        """Returns the direct (unpooled) URL for Alembic DDL/migrations."""
        return self.database_direct_url or self.database_url_unpooled or self.database_url


@lru_cache(maxsize=1)
def get_database_settings() -> DatabaseSettings:
    return DatabaseSettings()
