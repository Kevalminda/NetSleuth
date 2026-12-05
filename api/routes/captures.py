"""Start bounded passive capture and poll metadata; no stop/stream endpoint."""
from fastapi import APIRouter, Request, Response

from api.jobs import JobError
from api.schemas import APIErrorResponse, CaptureJobStatus, CaptureRequest

router = APIRouter(tags=["captures"])


@router.post("/captures", status_code=202, response_model=CaptureJobStatus,
             responses={409: {"model": APIErrorResponse}, 422: {"model": APIErrorResponse},
                        503: {"model": APIErrorResponse}})
def start_capture(body: CaptureRequest, request: Request, response: Response):
    manager = getattr(request.app.state, "capture_jobs", None)
    if manager is None:
        raise JobError(503, "CAPTURE_SERVICE_UNAVAILABLE", "Capture service has not started.")
    job = manager.start(body)
    response.headers["Location"] = f"/api/v1/captures/{job.job_id}"
    return job


@router.get("/captures/{job_id}", response_model=CaptureJobStatus,
            responses={404: {"model": APIErrorResponse}, 503: {"model": APIErrorResponse}})
def capture_status(job_id: str, request: Request):
    manager = getattr(request.app.state, "capture_jobs", None)
    if manager is None:
        raise JobError(503, "CAPTURE_SERVICE_UNAVAILABLE", "Capture service has not started.")
    return manager.get(job_id)
