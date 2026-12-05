"""Add knowledge_chunks (weighted FTS) and coverage_ledger tables.

Revision ID: p14a9b2c3d4e
Revises: e06c46b5dfd4
Create Date: 2026-12-05
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "p14a9b2c3d4e"
down_revision: Union[str, None] = "e06c46b5dfd4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "knowledge_chunks",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("source_corpus", sa.String(length=32), nullable=False),
        sa.Column("source_path", sa.String(length=512), nullable=False),
        sa.Column("skill_name", sa.String(length=128), nullable=False),
        sa.Column("section_heading", sa.String(length=255), nullable=False),
        sa.Column("vuln_class", sa.String(length=64), nullable=False),
        sa.Column("roe_tier", sa.String(length=24), nullable=False),
        sa.Column("tech_tags", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("token_estimate", sa.Integer(), server_default="0", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("content_sha256", name="uq_knowledge_chunks_sha256"),
        sa.CheckConstraint(
            "source_corpus IN ('claude_bughunter', 'claude_red_snail', 'disclosed_report', 'custom')",
            name="valid_knowledge_corpus",
        ),
        sa.CheckConstraint(
            "roe_tier IN ('tier1_web_api', 'tier2_ai_oss')",
            name="valid_knowledge_roe_tier",
        ),
    )
    op.create_index("ix_knowledge_chunks_source_corpus", "knowledge_chunks", ["source_corpus"])
    op.create_index("ix_knowledge_chunks_skill_name", "knowledge_chunks", ["skill_name"])
    op.create_index("ix_knowledge_chunks_vuln_class", "knowledge_chunks", ["vuln_class"])
    op.create_index("ix_knowledge_chunks_roe_tier", "knowledge_chunks", ["roe_tier"])

    # Weighted PostgreSQL generated tsvector (A = skill/heading/vuln_class, B = content) + GIN index
    op.execute(
        """
        ALTER TABLE knowledge_chunks
        ADD COLUMN search_tsv tsvector
        GENERATED ALWAYS AS (
            setweight(to_tsvector('english', coalesce(skill_name, '') || ' ' || coalesce(section_heading, '') || ' ' || coalesce(vuln_class, '')), 'A')
            || setweight(to_tsvector('english', coalesce(content, '')), 'B')
        ) STORED
        """
    )
    op.execute(
        "CREATE INDEX ix_knowledge_chunks_search_tsv ON knowledge_chunks USING GIN (search_tsv)"
    )

    op.create_table(
        "coverage_ledger",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("program_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("endpoint_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("vuln_class", sa.String(length=64), nullable=False),
        sa.Column("playbook_skill", sa.String(length=128), nullable=False),
        sa.Column("owasp_2025_category", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=24), server_default="planned", nullable=False),
        sa.Column("priority", sa.String(length=16), server_default="medium", nullable=False),
        sa.Column("matched_tech_tags", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["program_id"], ["programs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoints.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("program_id", "vuln_class", "playbook_skill", name="uq_coverage_program_vuln_skill"),
        sa.CheckConstraint(
            "status IN ('planned', 'in_progress', 'tested_clean', 'finding_flagged', 'not_applicable')",
            name="valid_coverage_status",
        ),
        sa.CheckConstraint(
            "priority IN ('low', 'medium', 'high', 'critical')",
            name="valid_coverage_priority",
        ),
    )
    op.create_index("ix_coverage_ledger_program_id", "coverage_ledger", ["program_id"])
    op.create_index("ix_coverage_ledger_asset_id", "coverage_ledger", ["asset_id"])
    op.create_index("ix_coverage_ledger_endpoint_id", "coverage_ledger", ["endpoint_id"])
    op.create_index("ix_coverage_ledger_vuln_class", "coverage_ledger", ["vuln_class"])


def downgrade() -> None:
    op.drop_table("coverage_ledger")
    op.drop_table("knowledge_chunks")
