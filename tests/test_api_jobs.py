"""Capture is mocked; decoding uses real Scapy fixtures. No packets transmitted."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
import socket
from threading import Event, Thread
import time
from unittest.mock import Mock
from uuid import UUID

import pytest
import uvicorn
from pydantic import ValidationError
from scapy.all import IP, TCP, Raw

from api.config import Settings
from api.jobs import CaptureJobs, JobError
from api.main import create_app
from api.routes import interfaces
from api.schemas import CaptureRequest


def wait_job(manager, job_id):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status = manager.get(job_id)
        if status.state in ("completed", "failed"):
            assert status.finished_at is not None
            return status
        time.sleep(0.005)
    pytest.fail("Job did not reach a terminal state")


@pytest.fixture
def provider(monkeypatch):
    packet = IP(src="192.0.2.1", dst="198.51.100.2") / TCP(sport=1234, dport=80) / Raw(b"hello")
    packet.time = 1700000000.125
    fake = Mock()
    fake.list_interfaces.return_value = ["test-interface"]
    fake.default_interface.return_value = "test-interface"
    fake.interface_label.side_effect = lambda name: name
    fake.capture_live.return_value = [packet]
    monkeypatch.setattr(interfaces, "interface_provider", lambda: fake)
    return fake


@pytest.fixture
def manager(provider):
    service = CaptureJobs(Settings())
    yield service
    service.close()


def start(manager, **kwargs):
    return manager.start(CaptureRequest(interface="test-interface", **kwargs))


def test_success_queued_running_and_atomic_result(manager, provider):
    entered, release = Event(), Event()
    packets = provider.capture_live.return_value
    def capture(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return packets
    provider.capture_live.side_effect = capture
    try:
        queued = start(manager)
        assert queued.state == "queued" and queued.started_at is None
        UUID(queued.job_id)
        assert entered.wait(5)
        running = manager.get(queued.job_id)
        assert running.state == "running" and running.captured_packets is None
        assert not running.result_available and not running.cancellation_supported
        assert running.provenance.kind == "live_capture"
        assert running.provenance.interface_id == "test-interface"
        assert running.provenance.synthetic is False
        # Returned models cannot mutate internal state.
        running.request.interface = "tampered"
        assert manager.get(queued.job_id).request.interface == "test-interface"
    finally:
        release.set()
    result = wait_job(manager, queued.job_id)
    assert result.state == "completed" and result.error is None
    assert result.captured_packets == result.decoded_packets == 1
    assert result.created_at <= result.started_at <= result.finished_at
    assert result.created_at.utcoffset().total_seconds() == 0
    rows = json.loads(manager.datasets._get(result.dataset_id).records_json)
    assert rows[0]["packet_no"] == 1 and rows[0]["timestamp"] == 1700000000.125
    assert rows[0]["payload_preview"] == "hello"
    provider.capture_live.assert_called_once_with("test-interface", duration=10, packet_limit=100)


@pytest.mark.parametrize("values", [
    {"duration_seconds": 0}, {"duration_seconds": 11}, {"duration_seconds": True},
    {"duration_seconds": "1"}, {"duration_seconds": 1.5},
    {"packet_limit": 0}, {"packet_limit": 101}, {"packet_limit": True},
    {"packet_limit": "10"}, {"interface": ""}, {"interface": 123}, {"unknown": True},
])
def test_request_limits(values):
    with pytest.raises(ValidationError):
        CaptureRequest.model_validate({"interface": "test-interface", **values})


@pytest.mark.parametrize("values", [{"capture_max_packets": 101}, {"capture_max_duration_seconds": 11}])
def test_configuration_cannot_raise_hard_caps(values):
    with pytest.raises(ValidationError):
        Settings(**values)


def test_lower_configured_caps(provider):
    service = CaptureJobs(Settings(capture_max_packets=2, capture_max_duration_seconds=1))
    try:
        with pytest.raises(JobError) as error:
            start(service)
        assert error.value.status == 422
        job = start(service, duration_seconds=1, packet_limit=2)
        assert wait_job(service, job.job_id).state == "completed"
        provider.capture_live.assert_called_once_with("test-interface", duration=1, packet_limit=2)
    finally:
        service.close()


def test_racing_start_requests_have_exactly_one_winner(manager, provider):
    release = Event()
    packets = provider.capture_live.return_value
    def capture(*args, **kwargs):
        assert release.wait(5)
        return packets
    provider.capture_live.side_effect = capture
    def submit(_):
        try:
            return start(manager)
        except JobError as exc:
            assert exc.status == 409
            return None
    try:
        with ThreadPoolExecutor(max_workers=12) as clients:
            results = list(clients.map(submit, range(24)))
        winners = [result for result in results if result is not None]
        assert len(winners) == 1
    finally:
        release.set()
    assert wait_job(manager, winners[0].job_id).state == "completed"
    assert wait_job(manager, start(manager).job_id).state == "completed"


@pytest.mark.parametrize("failure,code", [
    (PermissionError("secret"), "CAPTURE_PERMISSION_DENIED"),
    (OSError("This operation requires Npcap."), "NPCAP_UNAVAILABLE"),
    (RuntimeError("secret"), "CAPTURE_FAILED"),
])
def test_capture_failures_release_slot_and_preserve_success(manager, provider, failure, code):
    first = wait_job(manager, start(manager).job_id)
    original = manager.datasets._get(first.dataset_id)
    provider.capture_live.side_effect = failure
    failed = wait_job(manager, start(manager).job_id)
    assert failed.state == "failed" and failed.error.code == code
    assert not failed.result_available and failed.captured_packets is None
    assert "secret" not in failed.model_dump_json()
    assert manager.datasets._get(first.dataset_id) == original
    assert manager.get(first.job_id) == first
    provider.capture_live.side_effect = None
    assert wait_job(manager, start(manager).job_id).state == "completed"


def test_empty_capture_does_not_publish_or_replace(manager, provider):
    first = wait_job(manager, start(manager).job_id)
    provider.capture_live.return_value = []
    result = wait_job(manager, start(manager).job_id)
    assert result.state == "failed" and result.error.code == "EMPTY_CAPTURE"
    assert result.captured_packets == 0 and result.decoded_packets is None
    assert list(manager.datasets._datasets) == [first.dataset_id]


def test_missing_interface_and_discovery_failure(manager, provider):
    provider.list_interfaces.return_value = []
    assert wait_job(manager, start(manager).job_id).error.code == "INTERFACE_UNAVAILABLE"
    provider.list_interfaces.side_effect = PermissionError("denied")
    assert wait_job(manager, start(manager).job_id).error.code == "INTERFACE_PERMISSION_DENIED"
    provider.capture_live.assert_not_called()


def test_decode_failure_and_malformed_packet(manager, provider, monkeypatch):
    from analyzer import packet_decoder
    original = packet_decoder.decode_packets
    monkeypatch.setattr(packet_decoder, "decode_packets", Mock(side_effect=RuntimeError("bad decode")))
    assert wait_job(manager, start(manager).job_id).error.code == "DECODE_FAILED"
    monkeypatch.setattr(packet_decoder, "decode_packets", original)
    provider.capture_live.return_value = [IP(ihl=4)/TCP()]
    job = wait_job(manager, start(manager).job_id)
    assert job.state == "completed"
    assert manager.datasets.packet(job.dataset_id, 1).inspection["warnings"]


def test_provider_cannot_overrun_packet_limit(manager, provider):
    provider.capture_live.return_value *= 2
    job = wait_job(manager, start(manager, packet_limit=1).job_id)
    assert job.error.code == "CAPTURE_LIMIT_EXCEEDED" and not manager.datasets._datasets


def test_result_byte_limit(manager, monkeypatch):
    monkeypatch.setattr(manager, "MAX_RESULT_BYTES", 1)
    job = wait_job(manager, start(manager).job_id)
    assert job.error.code == "CAPTURE_RESULT_TOO_LARGE" and not manager.datasets._datasets


def test_capacity_preserves_success_and_reclaims_failed_metadata(manager, provider, monkeypatch):
    monkeypatch.setattr(manager, "MAX_JOBS", 2)
    first = wait_job(manager, start(manager).job_id)
    provider.capture_live.side_effect = RuntimeError("failure")
    failed = wait_job(manager, start(manager).job_id)
    provider.capture_live.side_effect = None
    second = wait_job(manager, start(manager).job_id)
    with pytest.raises(JobError) as missing:
        manager.get(failed.job_id)
    assert missing.value.status == 404
    with pytest.raises(JobError) as full:
        start(manager)
    assert full.value.error.code == "CAPTURE_STORAGE_FULL"
    assert set(manager.datasets._datasets) == {first.dataset_id, second.dataset_id}


def test_total_byte_capacity_rejects_publication(manager, provider, monkeypatch):
    first = wait_job(manager, start(manager).job_id)
    monkeypatch.setattr(manager.datasets, "settings", Settings(
        dataset_max_total_bytes=manager.datasets._total_bytes))
    failed = wait_job(manager, start(manager).job_id)
    assert failed.error.code == "DATASET_CAPACITY_EXCEEDED"
    assert failed.dataset_id is None and not failed.result_available
    assert manager.get(first.job_id).state == "completed"
    assert provider.capture_live.call_count == 2


def test_scheduling_failure_rolls_back_reservation(manager, monkeypatch):
    original = manager._executor.submit
    monkeypatch.setattr(manager._executor, "submit", Mock(side_effect=RuntimeError("no worker")))
    with pytest.raises(JobError) as error:
        start(manager)
    assert error.value.error.code == "CAPTURE_SCHEDULING_FAILED"
    assert not manager._jobs and manager._active is None
    monkeypatch.setattr(manager._executor, "submit", original)
    assert wait_job(manager, start(manager).job_id).state == "completed"


def test_shutdown_drains_capture_and_clears_memory(manager, provider):
    entered, release, closed = Event(), Event(), Event()
    packets = provider.capture_live.return_value
    def capture(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return packets
    provider.capture_live.side_effect = capture
    job = start(manager)
    assert entered.wait(5)
    thread = Thread(target=lambda: (manager.close(), closed.set()))
    thread.start()
    try:
        assert not closed.wait(0.05)
        assert manager.get(job.job_id).state == "running"
        with pytest.raises(JobError) as error:
            start(manager)
        assert error.value.error.code == "CAPTURE_SERVICE_STOPPING"
    finally:
        release.set()
        thread.join(5)
    assert closed.is_set() and not manager.datasets._datasets and not manager._jobs


@pytest.fixture
def http_api(provider):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    app = create_app(Settings())
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started
        def call(path, body=None, method=None):
            # urllib forces Connection: close. An early 405 can then close the
            # Windows transport before the separately sent request body arrives.
            # Use HTTP/1.1 keep-alive until the response is fully read, then close.
            # HTTPConnection connects directly and never consults proxy settings.
            connection = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                connection.request(method or ("GET" if body is None else "POST"),
                                   f"/api/v1{path}",
                                   body=None if body is None else json.dumps(body).encode(),
                                   headers={"Content-Type": "application/json"})
                with connection.getresponse() as response:
                    return response.status, json.load(response), response.headers
            finally:
                connection.close()
        yield call, app.state.capture_jobs
    finally:
        server.should_exit = True
        thread.join(10)
        sock.close()
        assert not thread.is_alive()


def test_early_method_response_with_delayed_request_body(http_api, monkeypatch):
    """A 405 may be generated before the body reaches the Windows server."""
    original_send = HTTPConnection.send

    def delayed_send(connection, data):
        if data == b"{}":
            time.sleep(0.01)
        return original_send(connection, data)

    monkeypatch.setattr(HTTPConnection, "send", delayed_send)
    call, _ = http_api
    for endpoint in ("statistics", "protocols", "traffic", "alerts", "alerts/missing"):
        code, body, headers = call(f"/datasets/missing/{endpoint}", {}, "POST")
        assert code == 405
        assert body == {"detail": "Method Not Allowed"}
        assert "GET" in headers["Allow"]
    assert call("/health")[0] == 200


def test_real_http_start_poll_and_no_cancel(http_api):
    call, manager = http_api
    code, job, headers = call("/captures", {"interface": "test-interface"})
    assert code == 202 and job["state"] == "queued"
    assert headers["Location"] == f'/api/v1/captures/{job["job_id"]}'
    wait_job(manager, job["job_id"])
    code, result, _ = call(f'/captures/{job["job_id"]}')
    assert code == 200 and result["state"] == "completed"
    assert result["result_available"] and not result["cancellation_supported"]
    assert call(f'/captures/{job["job_id"]}', method="DELETE")[0] == 405
    assert call("/captures/missing")[1]["error"]["code"] == "JOB_NOT_FOUND"
    assert call("/health")[1]["capture"]["readiness"] == "not_checked"
    assert call("/interfaces")[0] == 200


@pytest.mark.parametrize("body", [{}, {"interface": "test-interface", "packet_limit": 101},
                                  {"interface": "test-interface", "duration_seconds": 11}])
def test_http_validation_uses_error_envelope(http_api, provider, body):
    call, _ = http_api
    code, data, _ = call("/captures", body)
    assert code == 422 and data["error"]["code"] == "INVALID_REQUEST"
    provider.capture_live.assert_not_called()


def test_two_managers_do_not_share_jobs(provider):
    first, second = CaptureJobs(Settings()), CaptureJobs(Settings())
    try:
        job = wait_job(first, start(first).job_id)
        with pytest.raises(JobError):
            second.get(job.job_id)
    finally:
        first.close()
        second.close()
