"""Run with python -m api.main, independently of Streamlit."""
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import asyncio

from api import API_VERSION, SERVICE_VERSION
from api.config import Settings, load_settings
from api.routes.health import health_router
from api.routes.interfaces import router as interfaces_router
from api.routes.captures import router as captures_router
from api.routes.datasets import router as datasets_router
from api.datasets import DatasetRepository
from api.jobs import CaptureJobs, JobError
from api.schemas import APIError, APIErrorResponse


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings if settings is not None else load_settings()
    @asynccontextmanager
    async def lifespan(app):
        datasets = DatasetRepository(settings)
        manager = CaptureJobs(settings, datasets)
        app.state.capture_jobs = manager
        app.state.datasets = datasets
        try:
            yield
        finally:
            await asyncio.to_thread(manager.close)
            del app.state.capture_jobs
            del app.state.datasets

    application = FastAPI(title="NetSleuth API", version=SERVICE_VERSION, lifespan=lifespan)
    application.add_middleware(CORSMiddleware,
        allow_origins=["http://127.0.0.1:5173", "http://localhost:5173",
                       "http://127.0.0.1:4173", "http://localhost:4173"],
        allow_methods=["GET", "POST"], allow_headers=["Content-Type"], allow_credentials=False)

    @application.exception_handler(JobError)
    async def job_error(request, exc):
        return JSONResponse(status_code=exc.status, content=APIErrorResponse(error=exc.error).model_dump())

    @application.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        return JSONResponse(status_code=422, content=APIErrorResponse(error=APIError(
            code="INVALID_REQUEST", message="Request fields are missing, invalid, or outside the allowed limits."
        )).model_dump())
    application.include_router(health_router(settings), prefix=f"/api/{API_VERSION}")
    application.include_router(interfaces_router, prefix=f"/api/{API_VERSION}")
    application.include_router(captures_router, prefix=f"/api/{API_VERSION}")
    application.include_router(datasets_router, prefix=f"/api/{API_VERSION}")
    return application


def main() -> None:
    import uvicorn

    settings = load_settings()
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
