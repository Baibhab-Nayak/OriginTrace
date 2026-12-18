"""SQLAlchemy 2.0 ORM models for OriginTrace."""

from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utc_now_str() -> str:
    """Return current UTC timestamp formatted as YYYY-MM-DDTHH:MM:SSZ."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Base(DeclarativeBase):
    """Base declarative class for OriginTrace database models."""


class User(Base):
    """Registered user account."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[str] = mapped_column(
        String(20), nullable=False, default=utc_now_str
    )


class SigningKey(Base):
    """Public signing key registry entry."""

    __tablename__ = "signing_keys"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'retired')",
            name="ck_signing_keys_status",
        ),
    )

    key_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(10), nullable=False)
    created_at: Mapped[str] = mapped_column(
        String(20), nullable=False, default=utc_now_str
    )


class ProvenanceRecord(Base):
    """Stored signed provenance record envelope."""

    __tablename__ = "records"
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "file_sha256",
            name="uq_records_user_file_sha256",
        ),
        Index("ix_records_file_sha256", "file_sha256"),
        Index("ix_records_user_id", "user_id"),
        Index("ix_records_parent_record_id", "parent_record_id"),
    )

    record_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id"), nullable=False
    )
    file_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    record_json: Mapped[str] = mapped_column(Text, nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    public_key_id: Mapped[str] = mapped_column(String(16), nullable=False)
    parent_record_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("records.record_id"), nullable=True
    )
    created_at: Mapped[str] = mapped_column(
        String(20), nullable=False, default=utc_now_str
    )


class VerificationLog(Base):
    """Privacy-preserving verification audit log (hash and outcome only)."""

    __tablename__ = "verification_logs"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('exact_match', 'no_match', 'insufficient_provenance')",
            name="ck_verification_logs_outcome",
        ),
        Index("ix_verification_logs_submitted_sha256", "submitted_sha256"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    submitted_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    matched_record_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("records.record_id"), nullable=True
    )
    outcome: Mapped[str] = mapped_column(String(30), nullable=False)
    created_at: Mapped[str] = mapped_column(
        String(20), nullable=False, default=utc_now_str
    )


class AuthToken(Base):
    """Bearer authentication token metadata (stores SHA-256 hash only)."""

    __tablename__ = "auth_tokens"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_auth_tokens_token_hash"),
        Index("ix_auth_tokens_user_id", "user_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", name="fk_auth_tokens_user_id_users"),
        nullable=False,
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[str] = mapped_column(
        String(20), nullable=False, default=utc_now_str
    )
    expires_at: Mapped[str] = mapped_column(String(20), nullable=False)
    revoked_at: Mapped[str | None] = mapped_column(String(20), nullable=True)
