"""Alembic async migration environment for NetrIQ (Neon PostgreSQL + SQLite test support)."""

import asyncio
import os
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from dotenv import load_dotenv
from sqlalchemy import pool, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

_ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(_ROOT_DIR / "backend" / ".env", override=False)
load_dotenv(_ROOT_DIR / ".env.local", override=False)

from backend.config.database import get_database_settings
from backend.database.postgres.base import Base, NETRIQ_SCHEMAS, SQLITE_SCHEMA_TRANSLATE_MAP
from backend.database.postgres.connection import normalize_async_postgres_url
import backend.database.postgres.models  # noqa: F401

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_migration_url() -> tuple[str, dict]:
    settings = get_database_settings()
    raw = (
        config.get_main_option("sqlalchemy.url")
        or os.getenv("DATABASE_DIRECT_URL")
        or os.getenv("DATABASE_URL_UNPOOLED")
        or os.getenv("DATABASE_URL")
        or settings.effective_direct_url
        or "sqlite+aiosqlite:///./storage/netriq_dev.db"
    )
    return normalize_async_postgres_url(raw)


def run_migrations_offline() -> None:
    url, _ = _resolve_migration_url()
    is_sqlite = url.startswith("sqlite")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        include_schemas=not is_sqlite,
        version_table_schema=None if is_sqlite else "public",
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    is_sqlite = connection.dialect.name == "sqlite"
    if is_sqlite:
        connection = connection.execution_options(schema_translate_map=SQLITE_SCHEMA_TRANSLATE_MAP)

    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        include_schemas=not is_sqlite,
        version_table_schema=None if is_sqlite else "public",
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    url, connect_args = _resolve_migration_url()
    is_sqlite = url.startswith("sqlite")

    cfg_section = config.get_section(config.config_ini_section, {})
    cfg_section["sqlalchemy.url"] = url

    engine_kwargs = {
        "prefix": "sqlalchemy.",
        "poolclass": pool.NullPool,
    }
    if not is_sqlite:
        engine_kwargs["connect_args"] = connect_args

    connectable = async_engine_from_config(cfg_section, **engine_kwargs)

    async with connectable.connect() as connection:
        if not is_sqlite:
            for schema in NETRIQ_SCHEMAS:
                await connection.execute(text(f"CREATE SCHEMA IF NOT EXISTS {schema}"))
            await connection.commit()
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
