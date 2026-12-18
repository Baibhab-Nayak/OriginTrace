"""Runtime configuration for the OriginTrace API."""

import os
from dataclasses import dataclass

from origintrace.db.session import get_database_url


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    lowered = raw.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    raise ValueError(f"{name} must be 'true' or 'false'.")


@dataclass(frozen=True)
class Settings:
    """API runtime settings loaded at call time."""

    database_url: str
    token_ttl_hours: int
    cors_origins: tuple[str, ...]
    environment: str
    max_upload_mb: int = 20
    public_registrant: str = "show"
    trust_forwarded_for: bool = False
    rate_limit_enabled: bool = True
    enable_docs: bool = True
    hsts: bool = False
    frontend_dir: str | None = None

    def __repr__(self) -> str:
        return (
            "Settings("
            "database_url='<redacted>', "
            f"token_ttl_hours={self.token_ttl_hours!r}, "
            f"cors_origins={self.cors_origins!r}, "
            f"environment={self.environment!r}, "
            f"max_upload_mb={self.max_upload_mb!r}, "
            f"public_registrant={self.public_registrant!r}, "
            f"trust_forwarded_for={self.trust_forwarded_for!r}, "
            f"rate_limit_enabled={self.rate_limit_enabled!r}, "
            f"enable_docs={self.enable_docs!r}, "
            f"hsts={self.hsts!r}, "
            f"frontend_dir={self.frontend_dir!r})"
        )


def get_settings(database_url: str | None = None) -> Settings:
    """Read API settings from environment variables at call time."""
    resolved_db_url = (
        database_url if database_url is not None else get_database_url()
    )

    ttl_raw = os.environ.get("ORIGINTRACE_TOKEN_TTL_HOURS")
    if ttl_raw is None or ttl_raw == "":
        token_ttl_hours = 24
    else:
        try:
            token_ttl_hours = int(ttl_raw)
        except ValueError as exc:
            raise ValueError(
                "ORIGINTRACE_TOKEN_TTL_HOURS must be an integer between 1 and 720."
            ) from exc
        if not (1 <= token_ttl_hours <= 720):
            raise ValueError(
                "ORIGINTRACE_TOKEN_TTL_HOURS must be between 1 and 720."
            )

    cors_raw = os.environ.get("ORIGINTRACE_CORS_ORIGINS") or ""
    origins: list[str] = []
    for item in cors_raw.split(","):
        origin = item.strip()
        if not origin:
            continue
        if origin == "*" or not (
            origin.startswith("http://") or origin.startswith("https://")
        ):
            raise ValueError(
                "CORS origins must start with http:// or https:// and cannot be '*'."
            )
        origins.append(origin)

    environment = os.environ.get("ORIGINTRACE_ENV") or "development"

    max_upload_raw = os.environ.get("MAX_UPLOAD_MB")
    if max_upload_raw is None or max_upload_raw == "":
        max_upload_mb = 20
    else:
        try:
            max_upload_mb = int(max_upload_raw)
        except ValueError as exc:
            raise ValueError(
                "MAX_UPLOAD_MB must be an integer between 1 and 100."
            ) from exc
        if not (1 <= max_upload_mb <= 100):
            raise ValueError("MAX_UPLOAD_MB must be between 1 and 100.")

    pub_reg_raw = os.environ.get("ORIGINTRACE_PUBLIC_REGISTRANT")
    if pub_reg_raw is None or pub_reg_raw == "":
        public_registrant = "show"
    else:
        public_registrant = pub_reg_raw.strip().lower()
        if public_registrant not in ("show", "hide"):
            raise ValueError(
                "ORIGINTRACE_PUBLIC_REGISTRANT must be 'show' or 'hide'."
            )

    trust_forwarded_for = _parse_bool_env(
        "ORIGINTRACE_TRUST_FORWARDED_FOR", False
    )
    rate_limit_enabled = _parse_bool_env(
        "ORIGINTRACE_RATE_LIMIT_ENABLED", True
    )
    enable_docs = _parse_bool_env(
        "ORIGINTRACE_ENABLE_DOCS", environment != "production"
    )
    hsts = _parse_bool_env("ORIGINTRACE_HSTS", False)
    frontend_dir = os.environ.get("ORIGINTRACE_FRONTEND_DIR") or None

    return Settings(
        database_url=resolved_db_url,
        token_ttl_hours=token_ttl_hours,
        cors_origins=tuple(origins),
        environment=environment,
        max_upload_mb=max_upload_mb,
        public_registrant=public_registrant,
        trust_forwarded_for=trust_forwarded_for,
        rate_limit_enabled=rate_limit_enabled,
        enable_docs=enable_docs,
        hsts=hsts,
        frontend_dir=frontend_dir,
    )
