"""Health check endpoints."""

from alembic.script import ScriptDirectory
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

import origintrace
from origintrace import keymanager
from origintrace.api.deps import get_session
from origintrace.api.schemas import HealthResponse
from origintrace.db import migrate

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """Return service status and package version."""
    return HealthResponse(status="ok", version=origintrace.__version__)


@router.get("/health/ready")
def readiness_check(
    request: Request, session: Session = Depends(get_session)
) -> JSONResponse:
    """Return 200 ready only when DB, migrations, and signing key are ready."""
    try:
        session.execute(text("SELECT 1"))
        head_rev = ScriptDirectory.from_config(
            migrate.get_alembic_config()
        ).get_current_head()
        current_rev = migrate.current_revision(
            request.app.state.settings.database_url
        )
        if current_rev is None or current_rev != head_rev:
            return JSONResponse(status_code=503, content={"status": "not_ready"})
        keymanager.load_signer(session)
    except Exception:
        return JSONResponse(status_code=503, content={"status": "not_ready"})
    return JSONResponse(status_code=200, content={"status": "ready"})
