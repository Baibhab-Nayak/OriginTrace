"""Initial OriginTrace database schema.

Revision ID: 0001
Revises:
Create Date: 2026-12-15 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.String(length=20), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email"),
    )
    op.create_table(
        "signing_keys",
        sa.Column("key_id", sa.String(length=16), nullable=False),
        sa.Column("public_key_pem", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=10), nullable=False),
        sa.Column("created_at", sa.String(length=20), nullable=False),
        sa.CheckConstraint(
            "status IN ('active', 'retired')",
            name="ck_signing_keys_status",
        ),
        sa.PrimaryKeyConstraint("key_id"),
    )
    op.create_table(
        "records",
        sa.Column("record_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("file_sha256", sa.String(length=64), nullable=False),
        sa.Column("record_json", sa.Text(), nullable=False),
        sa.Column("record_hash", sa.String(length=64), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("public_key_id", sa.String(length=16), nullable=False),
        sa.Column("parent_record_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.String(length=20), nullable=False),
        sa.ForeignKeyConstraint(["parent_record_id"], ["records.record_id"]),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("record_id"),
        sa.UniqueConstraint(
            "user_id",
            "file_sha256",
            name="uq_records_user_file_sha256",
        ),
    )
    op.create_index(
        "ix_records_file_sha256", "records", ["file_sha256"], unique=False
    )
    op.create_index(
        "ix_records_parent_record_id",
        "records",
        ["parent_record_id"],
        unique=False,
    )
    op.create_index("ix_records_user_id", "records", ["user_id"], unique=False)
    op.create_table(
        "verification_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("submitted_sha256", sa.String(length=64), nullable=False),
        sa.Column("matched_record_id", sa.String(length=36), nullable=True),
        sa.Column("outcome", sa.String(length=30), nullable=False),
        sa.Column("created_at", sa.String(length=20), nullable=False),
        sa.CheckConstraint(
            "outcome IN ('exact_match', 'no_match', 'insufficient_provenance')",
            name="ck_verification_logs_outcome",
        ),
        sa.ForeignKeyConstraint(["matched_record_id"], ["records.record_id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_verification_logs_submitted_sha256",
        "verification_logs",
        ["submitted_sha256"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_verification_logs_submitted_sha256",
        table_name="verification_logs",
    )
    op.drop_table("verification_logs")
    op.drop_index("ix_records_user_id", table_name="records")
    op.drop_index("ix_records_parent_record_id", table_name="records")
    op.drop_index("ix_records_file_sha256", table_name="records")
    op.drop_table("records")
    op.drop_table("signing_keys")
    op.drop_table("users")
