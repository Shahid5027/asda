"""Version 1 API router aggregation."""

from fastapi import APIRouter

from app.api.v1 import findings, health, patches, projects, scans

api_router = APIRouter()
api_router.include_router(health.router, tags=["system"])
api_router.include_router(projects.router, prefix="/projects", tags=["projects"])
api_router.include_router(scans.router, prefix="/scans", tags=["scans"])
api_router.include_router(findings.router, prefix="/findings", tags=["findings"])
api_router.include_router(patches.router, prefix="/patches", tags=["patches"])
