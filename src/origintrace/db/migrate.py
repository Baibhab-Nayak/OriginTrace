"""Programmatic Alembic migration helpers for OriginTrace."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect

from origintrace.db.session import create_db_engine, get_database_url

_ORIGINTRACE_TABLES = frozenset(
    {"users", "signing_keys", "records", "verification_logs"}
)


class MigrationError(Exception):
    """Raised when database migration state is unsafe to proceed automatically."""


def get_alembic_config(url: str | None = None) -> Config:
    """Build an Alembic Config pointing to the packaged migrations directory."""
    cfg = Config()
    migrations_dir = Path(__file__).parent / "migrations"
    cfg.set_main_option("script_location", str(migrations_dir))
    if url is not None:
        cfg.attributes["url"] = url
    return cfg


def upgrade_to_head(url: str | None = None) -> None:
    """Upgrade the target database to the latest Alembic revision."""
    target_url = url if url is not None else get_database_url()
    engine = create_db_engine(target_url)
    try:
        existing_tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()

    if (
        existing_tables & _ORIGINTRACE_TABLES
        and "alembic_version" not in existing_tables
    ):
        raise MigrationError(
            "Database already contains OriginTrace tables without migration "
            "history; migrate or recreate it manually."
        )

    command.upgrade(get_alembic_config(url), "head")


def downgrade_to_base(url: str | None = None) -> None:
    """Downgrade the target database back to base (empty schema)."""
    command.downgrade(get_alembic_config(url), "base")


def current_revision(url: str | None = None) -> str | None:
    """Return the current Alembic revision ID, or None if uninitialized."""
    target_url = url if url is not None else get_database_url()
    engine = create_db_engine(target_url)
    try:
        with engine.connect() as connection:
            context = MigrationContext.configure(connection)
            return context.get_current_revision()
    finally:
        engine.dispose()
