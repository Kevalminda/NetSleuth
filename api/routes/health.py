"""Liveness only: this route never enumerates interfaces or opens a capture."""
from fastapi import APIRouter

from api import API_VERSION, SERVICE_VERSION
from api.config import Settings
from api.schemas import CaptureLimits, CaptureReadiness, HealthResponse


def health_router(settings: Settings) -> APIRouter:
    router = APIRouter(tags=["health"])

    @router.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(
            api_version=API_VERSION,
            service_version=SERVICE_VERSION,
            capture=CaptureReadiness(limits=CaptureLimits(
                max_duration_seconds=settings.capture_max_duration_seconds,
                max_packets=settings.capture_max_packets,
                max_concurrent_captures=settings.max_concurrent_captures,
            )),
        )

    return router
