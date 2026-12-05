"""Single-process, bounded capture jobs. Never changes a V1 dataset or file."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import logging
from uuid import uuid4

from api.config import Settings
from api.datasets import DatasetRepository
from api.errors import ServiceError as JobError
from api.routes import interfaces
from api.schemas import APIError, CaptureJobStatus, CaptureRequest, DatasetProvenance, DatasetSource

logger = logging.getLogger(__name__)


def utcnow():
    return datetime.now(timezone.utc)


class CaptureJobs:
    MAX_JOBS = 16

    def __init__(self, settings: Settings, datasets: DatasetRepository | None = None):
        self.settings = settings
        self.datasets = datasets if datasets is not None else DatasetRepository(settings)
        self._lock = self.datasets.lock
        self.MAX_RESULT_BYTES = settings.dataset_max_result_bytes
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="netsleuth-capture")
        self._jobs: dict[str, CaptureJobStatus] = {}
        self._active: str | None = None
        self._closed = False

    def start(self, request: CaptureRequest) -> CaptureJobStatus:
        # Also validate callers outside HTTP; never let larger V1 limits leak in.
        request = CaptureRequest.model_validate(request.model_dump())
        if (request.duration_seconds > self.settings.capture_max_duration_seconds
                or request.packet_limit > self.settings.capture_max_packets):
            raise JobError(422, "CAPTURE_LIMIT_EXCEEDED", "Requested capture exceeds configured API limits.")
        with self._lock:
            if self._closed:
                raise JobError(503, "CAPTURE_SERVICE_STOPPING", "The capture service is shutting down.")
            if self._active is not None:
                raise JobError(409, "CAPTURE_BUSY", "A capture job is already queued or running.")
            # Reclaim failed metadata only; a failed attempt never evicts success.
            if len(self._jobs) >= self.MAX_JOBS:
                failed = next((key for key, job in self._jobs.items() if job.state == "failed"), None)
                if failed is not None:
                    del self._jobs[failed]
            if len(self._jobs) >= self.MAX_JOBS:
                raise JobError(503, "CAPTURE_STORAGE_FULL", "Capture retention capacity is full; successful results were preserved.")
            job_id = str(uuid4())
            job = CaptureJobStatus(
                job_id=job_id, state="queued", created_at=utcnow(), request=request,
                provenance=DatasetProvenance(kind="live_capture", display_name=request.interface,
                                             interface_id=request.interface, synthetic=False),
            )
            self._jobs[job_id] = job
            self._active = job_id
            try:
                self._executor.submit(self._run, job_id)
            except Exception:
                del self._jobs[job_id]
                self._active = None
                logger.exception("Could not schedule capture")
                raise JobError(503, "CAPTURE_SCHEDULING_FAILED", "Could not schedule capture.") from None
            return job.model_copy(deep=True)

    def get(self, job_id: str) -> CaptureJobStatus:
        with self._lock:
            if job_id not in self._jobs:
                raise JobError(404, "JOB_NOT_FOUND", "Job is unknown or no longer retained.")
            return self._jobs[job_id].model_copy(deep=True)

    def _run(self, job_id: str):
        with self._lock:
            job = self._jobs[job_id]
            job.state = "running"
            job.started_at = utcnow()
            request = job.request.model_copy(deep=True)
        count = None
        result = None
        prepared = None
        error = None
        phase = "discovery"
        try:
            # Same discovery contract as GET /interfaces, checked immediately
            # before capture. Disappearance after this check fails in Scapy.
            inventory = interfaces.get_interfaces()
            if not hasattr(inventory, "interfaces"):
                error = APIError.model_validate(json.loads(inventory.body)["error"])
                raise JobError(inventory.status_code, error.code, error.message)
            if request.interface not in {item.name for item in inventory.interfaces}:
                raise JobError(422, "INTERFACE_UNAVAILABLE", "Requested interface is not in the discovered inventory.")
            phase = "capture"
            capture_started_at = utcnow()
            packets = interfaces.interface_provider().capture_live(
                request.interface, duration=request.duration_seconds, packet_limit=request.packet_limit,
            )
            capture_finished_at = utcnow()
            count = len(packets)
            if count > request.packet_limit:
                raise JobError(500, "CAPTURE_LIMIT_EXCEEDED", "Capture provider exceeded the requested packet limit.")
            if count == 0:
                raise JobError(422, "EMPTY_CAPTURE", "No packets were received; no result was published.")
            phase = "decode"
            from analyzer.packet_decoder import decode_packets
            from api.serializers import normalize_json
            frame = decode_packets(packets)
            del packets
            if len(frame) != count:
                raise ValueError("Decoder returned an inconsistent packet count")
            # Persist bounded immutable JSON bytes, not Scapy objects or DataFrames.
            encoder = json.JSONEncoder(allow_nan=False, separators=(",", ":"))
            payload = bytearray()
            for chunk in encoder.iterencode(normalize_json(frame)):
                payload.extend(chunk.encode("utf-8"))
                if len(payload) > self.MAX_RESULT_BYTES:
                    raise JobError(503, "CAPTURE_RESULT_TOO_LARGE", "Decoded result exceeds the retention byte limit.")
            result = bytes(payload)
            phase = "publication"
            source = DatasetSource(
                job_id=job_id, interface=request.interface,
                interface_label=next(item.display_label for item in inventory.interfaces if item.name == request.interface),
                duration_limit_seconds=request.duration_seconds, packet_limit=request.packet_limit,
                capture_started_at=capture_started_at, capture_finished_at=capture_finished_at,
            )
            prepared = self.datasets.prepare(result, job.provenance, source)
        except Exception as exc:
            logger.exception("Capture job %s failed during %s", job_id, phase)
            if isinstance(exc, JobError):
                error = exc.error
            else:
                error = APIError.model_validate(json.loads(interfaces.discovery_error(exc).body)["error"])
                if error.code == "INTERFACE_PERMISSION_DENIED":
                    error.code = "CAPTURE_PERMISSION_DENIED"
                    error.message = "Permission denied while capturing packets."
                elif error.code == "INTERFACE_DISCOVERY_FAILED":
                    error.code = {"decode": "DECODE_FAILED", "publication": "DATASET_PUBLICATION_FAILED"}.get(phase, "CAPTURE_FAILED")
                    error.message = "Capture processing could not be completed."
        finally:
            with self._lock:
                if prepared is not None:
                    try:
                        self.datasets.publish(prepared)
                    except JobError as exc:
                        error = exc.error
                        prepared = None
                    except Exception:
                        logger.exception("Dataset publication failed for %s", job_id)
                        error = APIError(code="DATASET_PUBLICATION_FAILED", message="Dataset publication could not be completed.")
                        prepared = None
                if prepared is not None:
                    job.dataset_id = prepared.dataset_id
                    job.decoded_packets = count
                    job.result_available = True
                    job.state = "completed"
                    # The helper does not report timeout vs. packet-count stop.
                    job.stop_reason = "bounded_capture_returned"
                else:
                    job.state = "failed"
                    job.error = error
                job.captured_packets = count
                job.finished_at = utcnow()
                self._active = None

    def close(self):
        with self._lock:
            self._closed = True
        # Synchronous sniff has no safe cancellation handle. Drain, don't pretend
        # Future.cancel() stops it. The API lifespan runs this wait off-loop.
        self._executor.shutdown(wait=True)
        with self._lock:
            self.datasets.clear()
            self._jobs.clear()
