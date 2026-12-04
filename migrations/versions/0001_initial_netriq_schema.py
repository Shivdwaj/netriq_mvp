"""Initial NetrIQ operational PostgreSQL schema across logical domain schemas.

Revision ID: 0001_initial_netriq_schema
Revises:
Create Date: 2026-12-04 18:15:00.000000

"""
from typing import Optional, Sequence, Union

from alembic import op
import sqlalchemy as sa

from backend.database.postgres.base import NETRIQ_SCHEMAS

revision: str = "0001_initial_netriq_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _is_sqlite() -> bool:
    return op.get_bind().dialect.name == "sqlite"


def _schema(name: str) -> Optional[str]:
    return None if _is_sqlite() else name


def upgrade() -> None:
    if not _is_sqlite():
        for schema in NETRIQ_SCHEMAS:
            op.execute(sa.text(f"CREATE SCHEMA IF NOT EXISTS {schema}"))

    # 1. tenancy.organizations
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("slug", sa.String(255), nullable=False),
        sa.Column("admin_email", sa.String(255), nullable=False),
        sa.Column("plan_tier", sa.String(50), nullable=False, server_default="community"),
        sa.Column("internal_subnets", sa.JSON(), nullable=False),
        sa.Column("crown_jewel_assets", sa.JSON(), nullable=False),
        sa.Column("event_retention_days", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("pcap_retention_days", sa.Integer(), nullable=False, server_default="7"),
        sa.Column("sensor_health_retention_days", sa.Integer(), nullable=False, server_default="7"),
        sa.Column("sensor_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("active_incidents_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.Column("created_at_iso", sa.String(64), nullable=False, server_default=""),
        sa.UniqueConstraint("tenant_id", name="uq_organizations_tenant_id"),
        sa.UniqueConstraint("slug", name="uq_organizations_slug"),
        schema=_schema("tenancy"),
    )
    op.create_index("ix_organizations_tenant_id", "organizations", ["tenant_id"], schema=_schema("tenancy"))

    # 2. identity.users
    op.create_table(
        "users",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="default"),
        sa.Column("username", sa.String(128), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("role", sa.String(64), nullable=False, server_default="analyst"),
        sa.Column("status", sa.String(32), nullable=False, server_default="active"),
        sa.Column("hashed_password", sa.String(255), nullable=True),
        sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.Float(), nullable=False, server_default="0"),
        sa.Column("active_refresh_token_hash", sa.String(128), nullable=True),
        sa.Column("last_login_at", sa.Float(), nullable=True),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("email", name="uq_users_email"),
        schema=_schema("identity"),
    )
    op.create_index("ix_users_tenant_id", "users", ["tenant_id"], schema=_schema("identity"))
    op.create_index("ix_users_tenant_username", "users", ["tenant_id", "username"], schema=_schema("identity"))
    op.create_index("ix_users_tenant_role", "users", ["tenant_id", "role"], schema=_schema("identity"))

    # 3. identity.roles
    op.create_table(
        "roles",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="global"),
        sa.Column("role_name", sa.String(128), nullable=False),
        sa.Column("description", sa.String(512), nullable=False, server_default=""),
        sa.Column("capabilities", sa.JSON(), nullable=False),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("tenant_id", "role_name", name="uq_roles_tenant_name"),
        schema=_schema("identity"),
    )
    op.create_index("ix_roles_tenant_id", "roles", ["tenant_id"], schema=_schema("identity"))

    # 4. sensors.sensors
    op.create_table(
        "sensors",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("sensor_id", sa.String(128), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="default"),
        sa.Column("name", sa.String(255), nullable=False, server_default=""),
        sa.Column("software_type", sa.String(64), nullable=False, server_default="netriq_collector"),
        sa.Column("software_version", sa.String(64), nullable=False, server_default="1.0.0"),
        sa.Column("benchmark_version", sa.String(64), nullable=True),
        sa.Column("is_version_outdated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("hostname", sa.String(255), nullable=False, server_default=""),
        sa.Column("listening_interface", sa.String(64), nullable=False, server_default="eth0"),
        sa.Column("environment", sa.String(64), nullable=False, server_default="bare_metal"),
        sa.Column("status", sa.String(32), nullable=False, server_default="online"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("api_key_hash", sa.String(128), nullable=False, server_default=""),
        sa.Column("trust_score", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("trust_tier", sa.String(32), nullable=False, server_default="trusted"),
        sa.Column("trust_state", sa.JSON(), nullable=True),
        sa.Column("quarantined_at", sa.Float(), nullable=True),
        sa.Column("quarantine_reason", sa.Text(), nullable=True),
        sa.Column("revoked_at", sa.Float(), nullable=True),
        sa.Column("revocation_reason", sa.Text(), nullable=True),
        sa.Column("restored_at", sa.Float(), nullable=True),
        sa.Column("restored_by", sa.String(128), nullable=True),
        sa.Column("last_heartbeat", sa.Float(), nullable=True),
        sa.Column("last_heartbeat_iso", sa.String(64), nullable=True),
        sa.Column("cpu_usage_pct", sa.Float(), nullable=False, server_default="0"),
        sa.Column("memory_usage_mb", sa.Float(), nullable=False, server_default="0"),
        sa.Column("kernel_drops_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("packets_processed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("uptime_seconds", sa.Float(), nullable=False, server_default="0"),
        sa.Column("local_pcap_buffer_mb", sa.Integer(), nullable=False, server_default="256"),
        sa.Column("port_scan_window_sec", sa.Float(), nullable=False, server_default="60.0"),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("tenant_id", "sensor_id", name="uq_sensors_tenant_sensor_id"),
        schema=_schema("sensors"),
    )
    op.create_index("ix_sensors_sensor_id", "sensors", ["sensor_id"], schema=_schema("sensors"))
    op.create_index("ix_sensors_tenant_id", "sensors", ["tenant_id"], schema=_schema("sensors"))
    op.create_index("ix_sensors_api_key_hash", "sensors", ["api_key_hash"], schema=_schema("sensors"))
    op.create_index("ix_sensors_tenant_status", "sensors", ["tenant_id", "status"], schema=_schema("sensors"))

    # 5. detection.detection_rules
    op.create_table(
        "detection_rules",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("rule_id", sa.String(128), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="global"),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("rule_type", sa.String(64), nullable=False, server_default="threshold"),
        sa.Column("engine", sa.String(64), nullable=False, server_default="local_sensor"),
        sa.Column("pattern", sa.JSON(), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False, server_default="MEDIUM"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("tenant_id", "rule_id", name="uq_detection_rules_tenant_rule_id"),
        schema=_schema("detection"),
    )
    op.create_index("ix_detection_rules_tenant_id", "detection_rules", ["tenant_id"], schema=_schema("detection"))
    op.create_index("ix_detection_rules_tenant_enabled", "detection_rules", ["tenant_id", "enabled"], schema=_schema("detection"))
    op.create_index("ix_detection_rules_tenant_engine", "detection_rules", ["tenant_id", "engine"], schema=_schema("detection"))

    # 6. detection.device_behaviors
    op.create_table(
        "device_behaviors",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="default"),
        sa.Column("mac", sa.String(32), nullable=False),
        sa.Column("current_ip", sa.String(64), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=False, server_default=""),
        sa.Column("role", sa.String(64), nullable=False, server_default="workstation"),
        sa.Column("status", sa.String(32), nullable=False, server_default="NORMAL"),
        sa.Column("anomaly_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("quarantine_reason", sa.String(512), nullable=True),
        sa.Column("time_profile", sa.JSON(), nullable=False),
        sa.Column("network_policy", sa.JSON(), nullable=False),
        sa.Column("traffic_baseline", sa.JSON(), nullable=False),
        sa.Column("recent_violations", sa.JSON(), nullable=False),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        sa.Column("last_seen", sa.Float(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("mac", name="uq_device_behaviors_mac"),
        schema=_schema("detection"),
    )
    op.create_index("ix_device_behaviors_tenant_id", "device_behaviors", ["tenant_id"], schema=_schema("detection"))
    op.create_index("ix_device_behaviors_current_ip", "device_behaviors", ["current_ip"], schema=_schema("detection"))
    op.create_index("ix_device_behaviors_status", "device_behaviors", ["status"], schema=_schema("detection"))

    # 7. incidents.incidents
    op.create_table(
        "incidents",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="default"),
        sa.Column("incident_code", sa.String(64), nullable=True),
        sa.Column("title", sa.String(512), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("incident_type", sa.String(128), nullable=False, server_default="Possible reconnaissance"),
        sa.Column("severity", sa.String(32), nullable=False, server_default="MEDIUM"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.75"),
        sa.Column("confidence_label", sa.String(32), nullable=False, server_default="PROBABLE"),
        sa.Column("status", sa.String(32), nullable=False, server_default="new"),
        sa.Column("attack_chain", sa.JSON(), nullable=False),
        sa.Column("affected_assets", sa.JSON(), nullable=False),
        sa.Column("src_ip", sa.String(64), nullable=True),
        sa.Column("hostname", sa.String(255), nullable=True),
        sa.Column("mac", sa.String(64), nullable=True),
        sa.Column("user", sa.String(128), nullable=True),
        sa.Column("assigned_to", sa.String(128), nullable=True),
        sa.Column("event_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("response_action", sa.String(64), nullable=True),
        sa.Column("action_executed", sa.Boolean(), nullable=True),
        sa.Column("response_success", sa.Boolean(), nullable=True),
        sa.Column("why_connected", sa.Text(), nullable=True),
        sa.Column("risk_reasoning", sa.Text(), nullable=True),
        sa.Column("active_signals", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("audit_history", sa.JSON(), nullable=False),
        sa.Column("investigation_notes", sa.JSON(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("recommended_investigation_steps", sa.JSON(), nullable=False),
        sa.Column("closed_at", sa.Float(), nullable=True),
        sa.Column("closed_by", sa.String(128), nullable=True),
        sa.Column("resolution_notes", sa.Text(), nullable=True),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        schema=_schema("incidents"),
    )
    op.create_index("ix_incidents_tenant_id", "incidents", ["tenant_id"], schema=_schema("incidents"))
    op.create_index("ix_incidents_status_queue", "incidents", ["tenant_id", "status", "created_at"], schema=_schema("incidents"))
    op.create_index("ix_incidents_severity", "incidents", ["tenant_id", "severity"], schema=_schema("incidents"))
    op.create_index("ix_incidents_src_ip", "incidents", ["tenant_id", "src_ip"], schema=_schema("incidents"))

    # 8. incidents.incident_events
    op.create_table(
        "incident_events",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("incident_id", sa.String(64), nullable=False),
        sa.Column("event_id", sa.String(128), nullable=False),
        sa.Column("alert_id", sa.String(128), nullable=True),
        sa.Column("timestamp", sa.String(64), nullable=False, server_default=""),
        sa.Column("timestamp_epoch", sa.Float(), nullable=False),
        sa.Column("role_in_incident", sa.String(64), nullable=False, server_default="supporting_evidence"),
        sa.Column("added_at", sa.Float(), nullable=False),
        sa.Column("added_at_iso", sa.String(64), nullable=False, server_default=""),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        schema=_schema("incidents"),
    )
    op.create_index("ix_incident_events_tenant_id", "incident_events", ["tenant_id"], schema=_schema("incidents"))
    op.create_index("ix_incident_events_incident_id", "incident_events", ["tenant_id", "incident_id"], schema=_schema("incidents"))
    op.create_index("ix_incident_events_event_id", "incident_events", ["tenant_id", "event_id"], schema=_schema("incidents"))
    op.create_index("ix_incident_events_alert_id", "incident_events", ["tenant_id", "alert_id"], schema=_schema("incidents"))

    # 9. evidence.evidence
    op.create_table(
        "evidence",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("evidence_id", sa.String(64), nullable=False, unique=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("incident_id", sa.String(64), nullable=False),
        sa.Column("sensor_id", sa.String(128), nullable=False),
        sa.Column("evidence_type", sa.String(64), nullable=False, server_default="selective_pcap"),
        sa.Column("file_path", sa.Text(), nullable=False),
        sa.Column("file_hash_sha256", sa.String(64), nullable=False),
        sa.Column("file_size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("storage_backend", sa.String(32), nullable=False, server_default="minio"),
        sa.Column("packet_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("filter_criteria", sa.JSON(), nullable=False),
        sa.Column("captured_at", sa.Float(), nullable=False),
        sa.Column("captured_at_iso", sa.String(64), nullable=False, server_default=""),
        sa.Column("expires_at", sa.Float(), nullable=False),
        sa.Column("expires_at_iso", sa.String(64), nullable=False, server_default=""),
        sa.Column("is_immutable", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        schema=_schema("evidence"),
    )
    op.create_index("ix_evidence_tenant_id", "evidence", ["tenant_id"], schema=_schema("evidence"))
    op.create_index("ix_evidence_incident_id", "evidence", ["tenant_id", "incident_id"], schema=_schema("evidence"))
    op.create_index("ix_evidence_sha256", "evidence", ["file_hash_sha256"], schema=_schema("evidence"))
    op.create_index("ix_evidence_sensor_id", "evidence", ["tenant_id", "sensor_id"], schema=_schema("evidence"))
    op.create_index("ix_evidence_expires_at", "evidence", ["expires_at"], schema=_schema("evidence"))

    # 10. audit.audit_logs
    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("audit_id", sa.String(64), nullable=True),
        sa.Column("entry_id", sa.String(64), nullable=True),
        sa.Column("sequence_number", sa.Integer(), nullable=True, unique=True),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="global"),
        sa.Column("user_id", sa.String(128), nullable=True),
        sa.Column("username", sa.String(128), nullable=True),
        sa.Column("actor", sa.JSON(), nullable=False),
        sa.Column("action", sa.String(128), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False, server_default="system"),
        sa.Column("resource_id", sa.String(128), nullable=False, server_default=""),
        sa.Column("status", sa.String(32), nullable=False, server_default="SUCCESS"),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=True),
        sa.Column("entry_hash", sa.String(64), nullable=True),
        sa.Column("hmac_signature", sa.String(64), nullable=True),
        sa.Column("timestamp", sa.Float(), nullable=False),
        sa.Column("timestamp_iso", sa.String(64), nullable=False, server_default=""),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        schema=_schema("audit"),
    )
    op.create_index("ix_audit_logs_tenant_id", "audit_logs", ["tenant_id"], schema=_schema("audit"))
    op.create_index("ix_audit_logs_tenant_ts", "audit_logs", ["tenant_id", "timestamp"], schema=_schema("audit"))
    op.create_index("ix_audit_logs_sequence", "audit_logs", ["sequence_number"], schema=_schema("audit"))
    op.create_index("ix_audit_logs_action", "audit_logs", ["tenant_id", "action"], schema=_schema("audit"))

    # 11. reliability tables
    op.create_table(
        "pipeline_sequences",
        sa.Column("id", sa.String(192), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("sensor_id", sa.String(128), nullable=False),
        sa.Column("last_sequence", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_timestamp", sa.Float(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("tenant_id", "sensor_id", name="uq_pipeline_seq_tenant_sensor"),
        schema=_schema("reliability"),
    )
    op.create_index("ix_pipeline_sequences_tenant_id", "pipeline_sequences", ["tenant_id"], schema=_schema("reliability"))
    op.create_index("ix_pipeline_sequences_sensor_id", "pipeline_sequences", ["sensor_id"], schema=_schema("reliability"))

    op.create_table(
        "outbox_events",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="global"),
        sa.Column("aggregate_type", sa.String(64), nullable=False),
        sa.Column("aggregate_id", sa.String(128), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="pending"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("dispatched_at", sa.Float(), nullable=True),
        schema=_schema("reliability"),
    )
    op.create_index("ix_outbox_status_created", "outbox_events", ["status", "created_at"], schema=_schema("reliability"))
    op.create_index("ix_outbox_tenant_agg", "outbox_events", ["tenant_id", "aggregate_type", "aggregate_id"], schema=_schema("reliability"))

    op.create_table(
        "idempotency",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("key", sa.String(255), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="default"),
        sa.Column("timestamp", sa.Float(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("key", name="uq_idempotency_key"),
        schema=_schema("reliability"),
    )
    op.create_index("ix_idempotency_created_at", "idempotency", ["created_at"], schema=_schema("reliability"))

    op.create_table(
        "responses",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="default"),
        sa.Column("action", sa.String(64), nullable=False, server_default="NOTIFY"),
        sa.Column("target_ip", sa.String(64), nullable=True),
        sa.Column("target_mac", sa.String(64), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("success", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("timestamp", sa.Float(), nullable=False),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        schema=_schema("reliability"),
    )
    op.create_index("ix_responses_tenant_id", "responses", ["tenant_id"], schema=_schema("reliability"))
    op.create_index("ix_responses_tenant_ts", "responses", ["tenant_id", "timestamp"], schema=_schema("reliability"))

    op.create_table(
        "settings",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("key", sa.String(128), nullable=False),
        sa.Column("value", sa.JSON(), nullable=True),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("key", name="uq_settings_key"),
        schema=_schema("reliability"),
    )

    op.create_table(
        "feedback",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="default"),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        schema=_schema("reliability"),
    )
    op.create_index("ix_feedback_tenant_ts", "feedback", ["tenant_id", "created_at"], schema=_schema("reliability"))

    op.create_table(
        "reports",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False, server_default="default"),
        sa.Column("report_type", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="completed"),
        sa.Column("format", sa.String(16), nullable=False, server_default="pdf"),
        sa.Column("start_time", sa.Float(), nullable=False, server_default="0"),
        sa.Column("end_time", sa.Float(), nullable=False, server_default="0"),
        sa.Column("download_url", sa.String(512), nullable=False, server_default=""),
        sa.Column("extra_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        schema=_schema("reliability"),
    )
    op.create_index("ix_reports_tenant_created", "reports", ["tenant_id", "created_at"], schema=_schema("reliability"))


def downgrade() -> None:
    op.drop_table("reports", schema=_schema("reliability"))
    op.drop_table("feedback", schema=_schema("reliability"))
    op.drop_table("settings", schema=_schema("reliability"))
    op.drop_table("responses", schema=_schema("reliability"))
    op.drop_table("idempotency", schema=_schema("reliability"))
    op.drop_table("outbox_events", schema=_schema("reliability"))
    op.drop_table("pipeline_sequences", schema=_schema("reliability"))
    op.drop_table("audit_logs", schema=_schema("audit"))
    op.drop_table("evidence", schema=_schema("evidence"))
    op.drop_table("incident_events", schema=_schema("incidents"))
    op.drop_table("incidents", schema=_schema("incidents"))
    op.drop_table("device_behaviors", schema=_schema("detection"))
    op.drop_table("detection_rules", schema=_schema("detection"))
    op.drop_table("sensors", schema=_schema("sensors"))
    op.drop_table("roles", schema=_schema("identity"))
    op.drop_table("users", schema=_schema("identity"))
    op.drop_table("organizations", schema=_schema("tenancy"))
