"""Stage 5 hardening: durable outbox claims/idempotency and shared Postgres rate-limit counters.

Revision ID: 0002_stage5_hardening
Revises: 0001_initial_netriq_schema
Create Date: 2026-12-07 11:40:00.000000
"""

from typing import Optional, Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_stage5_hardening"
down_revision: Union[str, Sequence[str], None] = "0001_initial_netriq_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _is_sqlite() -> bool:
    return op.get_bind().dialect.name == "sqlite"


def _schema(name: str) -> Optional[str]:
    return None if _is_sqlite() else name


def upgrade() -> None:
    rel_schema = _schema("reliability")

    with op.batch_alter_table("outbox_events", schema=rel_schema) as batch_op:
        batch_op.add_column(sa.Column("idempotency_key", sa.String(255), nullable=True))
        batch_op.add_column(sa.Column("worker_id", sa.String(128), nullable=True))
        batch_op.add_column(sa.Column("claimed_at", sa.Float(), nullable=True))
        batch_op.add_column(sa.Column("completed_at", sa.Float(), nullable=True))
        batch_op.add_column(sa.Column("execution_result", sa.JSON(), nullable=True))
        batch_op.create_unique_constraint("uq_outbox_idempotency_key", ["idempotency_key"])

    op.create_table(
        "rate_limit_counters",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("bucket_key", sa.String(255), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("reset_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("bucket_key", name="uq_rate_limit_bucket_key"),
        schema=rel_schema,
    )
    op.create_index("ix_rate_limit_reset_at", "rate_limit_counters", ["reset_at"], schema=rel_schema)


def downgrade() -> None:
    rel_schema = _schema("reliability")

    op.drop_index("ix_rate_limit_reset_at", table_name="rate_limit_counters", schema=rel_schema)
    op.drop_table("rate_limit_counters", schema=rel_schema)

    with op.batch_alter_table("outbox_events", schema=rel_schema) as batch_op:
        batch_op.drop_constraint("uq_outbox_idempotency_key", type_="unique")
        batch_op.drop_column("execution_result")
        batch_op.drop_column("completed_at")
        batch_op.drop_column("claimed_at")
        batch_op.drop_column("worker_id")
        batch_op.drop_column("idempotency_key")
