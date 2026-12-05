"""Health and system status endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import check_db_health, get_db
from app.integrations.strix_adapter import evaluate_strix_readiness
from app.schemas.common import HealthResponse, StrixStatusResponse, SystemStatusResponse

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health_check(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> HealthResponse:
    """Verify API availability and database connectivity."""
    try:
        check_db_health(db)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connectivity check failed.",
        ) from exc

    return HealthResponse(
        status="ok",
        service="cybershield-backend",
        version=settings.app_version,
        environment=settings.app_env,
        database="connected",
        timestamp=datetime.now(timezone.utc),
    )


@router.get("/system/status", response_model=SystemStatusResponse)
def system_status(settings: Settings = Depends(get_settings)) -> SystemStatusResponse:
    """Return non-secret operational configuration summary."""
    return SystemStatusResponse(
        app_name=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        ai_configured=settings.ai_configured,
        ai_model=settings.openrouter_model,
        docker_execution_enabled=settings.docker_execution_enabled,
        controlled_lab_mode=settings.controlled_lab_mode,
        max_upload_bytes=settings.max_upload_bytes,
        strix_enabled=settings.strix_enabled,
    )


@router.get("/system/strix-status", response_model=StrixStatusResponse)
def strix_status(settings: Settings = Depends(get_settings)) -> StrixStatusResponse:
    """Return Strix autonomous pentesting safety gate evaluation."""
    return evaluate_strix_readiness(settings)
