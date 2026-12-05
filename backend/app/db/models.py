from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


# 1. users
class User(TimestampMixin, Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('admin', 'analyst', 'viewer')", name="valid_user_role"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="analyst", server_default="analyst")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    programs: Mapped[list[Program]] = relationship(back_populates="created_by_user")


# 2. programs
class Program(TimestampMixin, Base):
    __tablename__ = "programs"
    __table_args__ = (
        CheckConstraint("max_requests_per_second > 0 AND max_requests_per_second <= 100", name="valid_rps_limit"),
        CheckConstraint(
            "authorization_status IN ('draft', 'verified', 'suspended', 'expired')",
            name="valid_program_auth_status",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False, unique=True, index=True)
    platform: Mapped[str] = mapped_column(String(64), nullable=False, default="self_hosted")
    program_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    authorization_reference: Mapped[str] = mapped_column(String(512), nullable=False)
    authorization_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="draft", server_default="draft"
    )
    testing_window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    testing_window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    max_requests_per_second: Mapped[float] = mapped_column(Float, nullable=False, default=2.0, server_default="2.0")
    allow_private_ips: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=text("false"))
    policy_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    prohibited_techniques: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    created_by_user: Mapped[User | None] = relationship(back_populates="programs")
    targets: Mapped[list[Target]] = relationship(back_populates="program", cascade="all, delete-orphan")
    scope_rules: Mapped[list[ScopeRule]] = relationship(back_populates="program", cascade="all, delete-orphan")
    assets: Mapped[list[Asset]] = relationship(back_populates="program", cascade="all, delete-orphan")
    jobs: Mapped[list[Job]] = relationship(back_populates="program", cascade="all, delete-orphan")
    findings: Mapped[list[Finding]] = relationship(back_populates="program", cascade="all, delete-orphan")
    reports: Mapped[list[Report]] = relationship(back_populates="program", cascade="all, delete-orphan")


# 3. targets
class Target(TimestampMixin, Base):
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("program_id", "normalized_root", name="uq_targets_program_root"),
        CheckConstraint("status IN ('pending_validation', 'authorized', 'rejected', 'archived')", name="valid_target_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    program_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    raw_input: Mapped[str] = mapped_column(String(512), nullable=False)
    normalized_root: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False, default="web_domain")
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="pending_validation", server_default="pending_validation"
    )
    validation_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )

    program: Mapped[Program] = relationship(back_populates="targets")


# 4. scope_rules
class ScopeRule(TimestampMixin, Base):
    __tablename__ = "scope_rules"
    __table_args__ = (
        UniqueConstraint("program_id", "rule_type", "asset_type", "normalized_pattern", name="uq_scope_rule_unique"),
        CheckConstraint("rule_type IN ('include', 'exclude')", name="valid_scope_rule_type"),
        CheckConstraint(
            "asset_type IN ('domain', 'wildcard', 'url_prefix', 'ip_cidr', 'repository')",
            name="valid_scope_asset_type",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    program_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_type: Mapped[str] = mapped_column(String(16), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(24), nullable=False)
    raw_pattern: Mapped[str] = mapped_column(String(512), nullable=False)
    normalized_pattern: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    allowed_modes: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=lambda: ["passive_recon"], server_default=text("'[\"passive_recon\"]'::jsonb")
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))

    program: Mapped[Program] = relationship(back_populates="scope_rules")


# 5. assets
class Asset(TimestampMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("program_id", "asset_type", "normalized_value", name="uq_assets_program_type_value"),
        Index("ix_assets_tech_stack_gin", "tech_stack", postgresql_using="gin"),
        CheckConstraint(
            "asset_type IN ('domain', 'subdomain', 'ip', 'http_service', 'repository', 'api_base')",
            name="valid_asset_type",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    program_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("targets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    asset_type: Mapped[str] = mapped_column(String(32), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    resolved_ips: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tech_stack: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    in_scope_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=text("false"))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    program: Mapped[Program] = relationship(back_populates="assets")
    endpoints: Mapped[list[Endpoint]] = relationship(back_populates="asset", cascade="all, delete-orphan")


# 6. endpoints
class Endpoint(TimestampMixin, Base):
    __tablename__ = "endpoints"
    __table_args__ = (
        UniqueConstraint("asset_id", "http_method", "normalized_path", name="uq_endpoints_asset_method_path"),
        Index("ix_endpoints_parameters_gin", "parameters", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    http_method: Mapped[str] = mapped_column(String(12), nullable=False, default="GET", server_default="GET")
    normalized_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    parameters: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    auth_boundary: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown", server_default="unknown")
    owasp_wstg_categories: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    discovery_source: Mapped[str] = mapped_column(String(64), nullable=False, default="passive")

    asset: Mapped[Asset] = relationship(back_populates="endpoints")


# 7. jobs
class Job(TimestampMixin, Base):
    __tablename__ = "jobs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'awaiting_approval', 'running', 'completed', 'failed', 'cancelled')",
            name="valid_job_status",
        ),
        CheckConstraint(
            "approval_status IN ('not_required', 'pending', 'approved', 'denied')",
            name="valid_job_approval_status",
        ),
        Index("ix_jobs_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    program_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("targets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    workflow_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued", server_default="queued")
    approval_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="not_required", server_default="not_required"
    )
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    initiated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    budget_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=600, server_default="600")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    program: Mapped[Program] = relationship(back_populates="jobs")
    steps: Mapped[list[JobStep]] = relationship(back_populates="job", cascade="all, delete-orphan")


# 8. job_steps
class JobStep(TimestampMixin, Base):
    __tablename__ = "job_steps"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed', 'skipped', 'retrying')",
            name="valid_job_step_status",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    step_name: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending", server_default="pending")
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)

    job: Mapped[Job] = relationship(back_populates="steps")
    agent_runs: Mapped[list[AgentRun]] = relationship(back_populates="job_step", cascade="all, delete-orphan")
    tool_runs: Mapped[list[ToolRun]] = relationship(back_populates="job_step", cascade="all, delete-orphan")


# 9. agent_runs
class AgentRun(TimestampMixin, Base):
    __tablename__ = "agent_runs"
    __table_args__ = (
        CheckConstraint("status IN ('running', 'succeeded', 'failed', 'schema_error')", name="valid_agent_run_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    job_step_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("job_steps.id", ondelete="CASCADE"), nullable=False, index=True
    )
    agent_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running", server_default="running")
    input_payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    output_payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    job_step: Mapped[JobStep] = relationship(back_populates="agent_runs")
    model_usages: Mapped[list[ModelUsage]] = relationship(back_populates="agent_run", cascade="all, delete-orphan")


# 10. tool_runs
class ToolRun(TimestampMixin, Base):
    __tablename__ = "tool_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('blocked_scope', 'running', 'completed', 'timed_out', 'failed')",
            name="valid_tool_run_status",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    job_step_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("job_steps.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    execution_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    sanitized_args: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running", server_default="running")
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    artifact_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)

    job_step: Mapped[JobStep] = relationship(back_populates="tool_runs")


# 11. findings
class Finding(TimestampMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("program_id", "fingerprint_hash", name="uq_findings_program_fingerprint"),
        CheckConstraint(
            "status IN ('hypothesis', 'needs_review', 'confirmed', 'false_positive', 'duplicate', 'remediated')",
            name="valid_finding_status",
        ),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="valid_finding_severity",
        ),
        CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="valid_finding_confidence"),
        CheckConstraint("cvss_score IS NULL OR (cvss_score >= 0.0 AND cvss_score <= 10.0)", name="valid_cvss_score"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    program_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    endpoint_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("endpoints.id", ondelete="SET NULL"), nullable=True, index=True
    )
    fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    owasp_category: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="hypothesis", server_default="hypothesis")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info", server_default="info")
    cvss_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5, server_default="0.5")
    description: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    validation_limitations: Mapped[str | None] = mapped_column(Text, nullable=True)

    program: Mapped[Program] = relationship(back_populates="findings")
    evidence_items: Mapped[list[Evidence]] = relationship(back_populates="finding", cascade="all, delete-orphan")


# 12. evidence
class Evidence(TimestampMixin, Base):
    __tablename__ = "evidence"
    __table_args__ = (
        CheckConstraint(
            "artifact_type IN ('http_exchange', 'tool_output', 'screenshot', 'code_snippet', 'sarif', 'note')",
            name="valid_evidence_type",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True
    )
    tool_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tool_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    artifact_type: Mapped[str] = mapped_column(String(32), nullable=False)
    storage_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    redacted_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    redaction_applied: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )

    finding: Mapped[Finding | None] = relationship(back_populates="evidence_items")


# 13. reports
class Report(TimestampMixin, Base):
    __tablename__ = "reports"
    __table_args__ = (
        CheckConstraint("report_format IN ('markdown', 'html', 'pdf')", name="valid_report_format"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    program_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    generated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    summary_stats: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )

    program: Mapped[Program] = relationship(back_populates="reports")


# 14. audit_logs (append-only governance trail)
class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_created_at", "created_at"),
        Index("ix_audit_logs_details_gin", "details", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False, default="user", server_default="user")
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


# 15. model_usage
class ModelUsage(Base):
    __tablename__ = "model_usage"
    __table_args__ = (
        CheckConstraint("prompt_tokens >= 0 AND completion_tokens >= 0", name="non_negative_tokens"),
        Index("ix_model_usage_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    agent_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agent_runs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    model_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    is_local: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="succeeded", server_default="succeeded")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    agent_run: Mapped[AgentRun | None] = relationship(back_populates="model_usages")


# 16. knowledge_chunks (RoE-filtered playbooks & disclosed-report RAG corpus)
class KnowledgeChunk(TimestampMixin, Base):
    __tablename__ = "knowledge_chunks"
    __table_args__ = (
        UniqueConstraint("content_sha256", name="uq_knowledge_chunks_sha256"),
        CheckConstraint(
            "source_corpus IN ('claude_bughunter', 'claude_red_snail', 'disclosed_report', 'custom')",
            name="valid_knowledge_corpus",
        ),
        CheckConstraint(
            "roe_tier IN ('tier1_web_api', 'tier2_ai_oss')",
            name="valid_knowledge_roe_tier",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    source_corpus: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_path: Mapped[str] = mapped_column(String(512), nullable=False)
    skill_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    section_heading: Mapped[str] = mapped_column(String(255), nullable=False)
    vuln_class: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    roe_tier: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    tech_tags: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    token_estimate: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


# 17. coverage_ledger (Autopilot attack coverage matrix per program)
class CoverageLedger(TimestampMixin, Base):
    __tablename__ = "coverage_ledger"
    __table_args__ = (
        UniqueConstraint(
            "program_id",
            "vuln_class",
            "playbook_skill",
            name="uq_coverage_program_vuln_skill",
        ),
        CheckConstraint(
            "status IN ('planned', 'in_progress', 'tested_clean', 'finding_flagged', 'not_applicable')",
            name="valid_coverage_status",
        ),
        CheckConstraint(
            "priority IN ('low', 'medium', 'high', 'critical')",
            name="valid_coverage_priority",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()")
    )
    program_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    endpoint_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("endpoints.id", ondelete="SET NULL"), nullable=True, index=True
    )
    vuln_class: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    playbook_skill: Mapped[str] = mapped_column(String(128), nullable=False)
    owasp_2025_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="planned", server_default="planned")
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="medium", server_default="medium")
    matched_tech_tags: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
