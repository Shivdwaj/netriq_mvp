"""
backend/database/postgres/connection.py

Async SQLAlchemy 2.x connection manager tailored for Neon PostgreSQL (serverless
pooler + direct endpoints) as well as standard PostgreSQL and SQLite test DBs.
"""

import os
import ssl as ssl_lib
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.config.database import get_database_settings
from backend.database.exceptions import DatabaseConnectionError
from backend.database.postgres.base import Base, SQLITE_SCHEMA_TRANSLATE_MAP
from backend.utils.logger import get_logger

logger = get_logger(__name__)


def normalize_async_postgres_url(raw_url: str) -> Tuple[str, Dict[str, Any]]:
    """
    Normalizes a PostgreSQL/Neon connection URL for SQLAlchemy + asyncpg.

    - Converts postgres:// or postgresql:// -> postgresql+asyncpg://
    - Translates libpq query flags (sslmode, channel_binding) into asyncpg
      connect_args['ssl'] so Neon URLs work out of the box.
    - Disables asyncpg prepared statement cache when using Neon's PgBouncer
      (-pooler) endpoint to avoid DuplicatePreparedStatementError.
    """
    if raw_url.startswith("sqlite"):
        return raw_url, {}

    url = raw_url
    if url.startswith("postgres://"):
        url = "postgresql+asyncpg://" + url[len("postgres://"):]
    elif url.startswith("postgresql://") and "+asyncpg" not in url:
        url = "postgresql+asyncpg://" + url[len("postgresql://"):]

    parsed = urlparse(url)
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    connect_args: Dict[str, Any] = {}

    ssl_modes = query_params.pop("sslmode", []) or query_params.pop("ssl", [])
    query_params.pop("channel_binding", None)

    is_neon = "neon.tech" in (parsed.hostname or "").lower()
    is_pooler = "-pooler" in (parsed.hostname or "").lower()

    if ssl_modes:
        mode = ssl_modes[0].lower()
        if mode in ("require", "verify-ca", "verify-full", "true", "1"):
            connect_args["ssl"] = ssl_lib.create_default_context() if mode in ("verify-ca", "verify-full") else "require"
    elif is_neon:
        connect_args["ssl"] = "require"

    if is_pooler:
        # PgBouncer transaction pooling cannot share prepared statements across connections
        connect_args["statement_cache_size"] = 0

    clean_query = urlencode(
        {k: v[0] if len(v) == 1 else v for k, v in query_params.items()},
        doseq=True,
    )
    normalized = urlunparse(parsed._replace(query=clean_query))
    return normalized, connect_args


class PostgresManager:
    """Async singleton connection and session manager for Neon / PostgreSQL."""

    engine: Optional[AsyncEngine] = None
    session_factory: Optional[async_sessionmaker[AsyncSession]] = None
    _dialect_name: str = "postgresql"

    @classmethod
    async def connect(cls, database_url: Optional[str] = None) -> None:
        if cls.engine is not None:
            return

        settings = get_database_settings()
        raw_url = database_url or os.getenv("DATABASE_URL") or settings.database_url
        if not raw_url:
            if settings.is_production:
                raise DatabaseConnectionError(
                    "DATABASE_URL is not configured in production. Refusing to start without PostgreSQL."
                )
            logger.info("[PostgresManager] DATABASE_URL not set; PostgreSQL engine remaining inactive.")
            return

        normalized_url, connect_args = normalize_async_postgres_url(raw_url)
        is_sqlite = normalized_url.startswith("sqlite")
        cls._dialect_name = "sqlite" if is_sqlite else "postgresql"

        engine_kwargs: Dict[str, Any] = {
            "echo": settings.postgres_echo,
            "pool_pre_ping": True,
        }
        if not is_sqlite:
            engine_kwargs["pool_size"] = settings.postgres_pool_size
            engine_kwargs["max_overflow"] = settings.postgres_max_overflow
            engine_kwargs["connect_args"] = connect_args
        else:
            engine_kwargs["execution_options"] = {"schema_translate_map": SQLITE_SCHEMA_TRANSLATE_MAP}

        cls.engine = create_async_engine(normalized_url, **engine_kwargs)
        cls.session_factory = async_sessionmaker(
            bind=cls.engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )

        # Verify connectivity
        async with cls.engine.connect() as conn:
            await conn.execute(text("SELECT 1"))

        logger.info(f"[PostgresManager] Connected async SQLAlchemy engine ({cls._dialect_name}).")

    @classmethod
    async def close(cls) -> None:
        if cls.engine is not None:
            await cls.engine.dispose()
            cls.engine = None
            cls.session_factory = None
            logger.info("[PostgresManager] PostgreSQL connection pool disposed.")

    @classmethod
    def is_connected(cls) -> bool:
        return cls.engine is not None and cls.session_factory is not None

    @classmethod
    def is_sqlite(cls) -> bool:
        return cls._dialect_name == "sqlite"

    @classmethod
    @asynccontextmanager
    async def session(cls) -> AsyncIterator[AsyncSession]:
        if cls.session_factory is None:
            raise DatabaseConnectionError("PostgresManager is not connected.")
        async with cls.session_factory() as sess:
            try:
                yield sess
            except Exception:
                await sess.rollback()
                raise

    @classmethod
    async def get_db(cls) -> AsyncIterator[AsyncSession]:
        """FastAPI Depends() generator yielding an AsyncSession."""
        async with cls.session() as sess:
            yield sess

    @classmethod
    async def create_all_tables(cls) -> None:
        """Creates all ORM tables (intended strictly for isolated test harnesses; use Alembic in production)."""
        if cls.engine is None:
            raise DatabaseConnectionError("PostgresManager is not connected.")
        import backend.database.postgres.models  # noqa: F401 - ensure all models are registered on Base.metadata

        async with cls.engine.begin() as conn:
            if not cls.is_sqlite():
                from backend.database.postgres.base import NETRIQ_SCHEMAS
                for schema in NETRIQ_SCHEMAS:
                    await conn.execute(text(f"CREATE SCHEMA IF NOT EXISTS {schema}"))
            await conn.run_sync(Base.metadata.create_all)

    @classmethod
    async def health_check(cls) -> bool:
        if cls.engine is None:
            return False
        try:
            async with cls.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return True
        except Exception as exc:
            logger.warning(f"[PostgresManager] Health check failed: {exc}")
            return False
