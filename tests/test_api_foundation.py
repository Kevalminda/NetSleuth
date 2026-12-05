"""API contracts and actual loopback HTTP; no capture hardware is accessed."""
import json
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, build_opener

import numpy as np
import pandas as pd
import pytest
import uvicorn
from pydantic import ValidationError
from scapy.all import IP, TCP, UDP, Raw

from analyzer.packet_decoder import decode_packet, decode_packets
from api.config import Settings, load_settings
from api.main import create_app
from api.routes.health import health_router
from api.schemas import APIError, APIErrorResponse, DatasetProvenance, JobStatus
from api.serializers import normalize_address, normalize_json, normalize_port, packet_summary


@pytest.fixture(scope="module")
def api_url():
    # Retain the bound socket to avoid a free-port selection race.
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app(Settings()), log_level="error"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started, "Temporary HTTP server did not start"
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        sock.close()
        assert not thread.is_alive(), "Temporary HTTP server did not stop"


def test_health_over_http(api_url):
    with build_opener(ProxyHandler({})).open(f"{api_url}/api/v1/health", timeout=5) as response:
        assert response.status == 200
        data = json.load(response)
    assert data["service"] == "NetSleuth API"
    assert data["api_version"] == "v1"
    assert data["status"] == "ok"
    assert data["service_version"]
    assert data["capture"]["readiness"] == "not_checked"
    assert data["capture"]["orchestration_available"] is True
    assert data["capture"]["stop_supported"] is False
    assert data["capture"]["limits"] == {
        "max_duration_seconds": 10, "max_packets": 100, "max_concurrent_captures": 1,
    }


def test_only_foundation_resources_exposed(api_url):
    with pytest.raises(HTTPError) as error:
        build_opener(ProxyHandler({})).open(f"{api_url}/api/v1/captures", timeout=5)
    assert error.value.code == 405
    app = create_app(Settings())
    assert app.title == "NetSleuth API"
    assert set(app.openapi()["paths"]) == {
        "/api/v1/health", "/api/v1/interfaces", "/api/v1/captures", "/api/v1/captures/{job_id}",
        "/api/v1/datasets/{dataset_id}", "/api/v1/datasets/{dataset_id}/packets",
        "/api/v1/datasets/{dataset_id}/packets/{packet_no}",
        "/api/v1/datasets/{dataset_id}/statistics", "/api/v1/datasets/{dataset_id}/protocols",
        "/api/v1/datasets/{dataset_id}/traffic", "/api/v1/datasets/{dataset_id}/alerts",
        "/api/v1/datasets/{dataset_id}/alerts/{alert_id}",
    }


def test_configuration_defaults_and_environment():
    settings = load_settings({})
    assert settings.host == "127.0.0.1" and settings.port == 8001
    configured = load_settings({"NETSLEUTH_API_PORT": "8001", "NETSLEUTH_API_CAPTURE_MAX_PACKETS": "50"})
    assert configured.port == 8001 and configured.capture_max_packets == 50
    with pytest.raises(ValidationError):
        settings.port = 9000


@pytest.mark.parametrize("values", [
    {"host": "0.0.0.0"}, {"host": "not-a-host"}, {"port": 0}, {"port": 65536},
    {"port": True}, {"port": "8000"}, {"capture_max_duration_seconds": 0},
    {"capture_max_duration_seconds": 61}, {"capture_max_duration_seconds": 1.5},
    {"capture_max_packets": 0}, {"capture_max_packets": 2001},
    {"max_concurrent_captures": 0}, {"max_concurrent_captures": 2}, {"unknown": 1},
])
def test_invalid_configuration(values):
    with pytest.raises(ValidationError):
        Settings(**values)


@pytest.mark.parametrize("raw", ["ten", "1.5", "", "true"])
def test_invalid_environment(raw):
    with pytest.raises(ValueError):
        load_settings({"NETSLEUTH_API_CAPTURE_MAX_PACKETS": raw})


def test_health_routers_have_independent_configuration():
    first = health_router(Settings(capture_max_packets=25))
    second = health_router(Settings(capture_max_packets=75))
    def response(router):
        return next(r.endpoint for r in router.routes if r.path == "/health")()
    assert response(first).capture.limits.max_packets == 25
    assert response(second).capture.limits.max_packets == 75


def test_normalize_nested_pandas_numpy_and_paths():
    timestamp = datetime(2026, 12, 5, 12, 30, tzinfo=timezone.utc)
    frame = pd.DataFrame([{"count": np.int64(7), "value": float("nan"), "missing": pd.NA}])
    data = normalize_json({
        "frame": frame, "series": pd.Series({"valid": np.bool_(True), "missing": pd.NaT}),
        "when": timestamp, "path": Path("capture.pcap"),
        "nested": (np.float32(1.5), np.str_("TCP")),
    })
    assert data["frame"] == [{"count": 7, "value": None, "missing": None}]
    assert data["series"] == {"valid": True, "missing": None}
    assert data["when"] == "2026-12-05T12:30:00+00:00"
    assert data["path"] == "capture.pcap" and data["nested"] == [1.5, "TCP"]
    json.dumps(data, allow_nan=False)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), np.float64("nan"), np.float32("inf"), pd.NA, pd.NaT, np.datetime64("NaT")])
def test_nonfinite_and_missing_are_null(value):
    assert normalize_json(value) is None
    assert json.dumps(normalize_json(value), allow_nan=False) == "null"


def test_datetime_precision_and_naive_timezone_not_invented():
    assert normalize_json(datetime(2026, 1, 1)) == "2026-01-01T00:00:00"
    assert normalize_json(pd.Timestamp("2026-01-01T00:00:00.123456789Z")) == "2026-01-01T00:00:00.123456789+00:00"
    assert normalize_json(np.datetime64("2026-01-01T00:00:00.123456789")) == "2026-01-01T00:00:00.123456789"


@pytest.mark.parametrize("value", [object(), b"raw", complex(1, 2), {1: "non-string-key"}])
def test_unsupported_json_values_fail_explicitly(value):
    with pytest.raises(TypeError):
        normalize_json(value)


def test_duplicate_labels_are_not_silently_lost():
    with pytest.raises(ValueError):
        normalize_json(pd.DataFrame([[1, 2]], columns=["x", "x"]))
    with pytest.raises(ValueError):
        normalize_json(pd.Series([1, 2], index=["x", "x"]))
    assert normalize_json(pd.DataFrame()) == []


@pytest.mark.parametrize("value", [None, "-", "", pd.NA, float("nan")])
def test_missing_addresses_and_ports(value):
    assert normalize_address(value) is None
    assert normalize_port(value) is None


@pytest.mark.parametrize("value", [True, -1, 65536, "443.5", 443.5, "bad"])
def test_invalid_ports_rejected(value):
    with pytest.raises(ValueError):
        normalize_port(value)


def test_port_zero_and_ipv6_preserved():
    assert normalize_port("0") == 0
    assert normalize_port(np.int64(443)) == 443
    assert normalize_address("2001:db8::1") == "2001:db8::1"


def test_real_decoder_summary_mapping_and_null_flags():
    packet = IP(src="192.0.2.1", dst="198.51.100.1") / TCP(sport=1234, dport=80, flags="") / Raw(b"hello")
    packet.time = 1700000000.125
    frame = decode_packets([packet])
    summary = packet_summary(frame.iloc[0])
    assert summary.packet_no == 1 and summary.src_port == 1234 and summary.dst_port == 80
    assert summary.timestamp_epoch_seconds == 1700000000.125
    assert summary.tcp_flags == ""
    assert summary.network_protocol == "IPv4" and summary.transport_protocol == "TCP"
    json.dumps(summary.model_dump(), allow_nan=False)
    assert frame.iloc[0]["src_port"] == "1234"  # Input remains unchanged.


def test_absent_fields_and_invalid_timestamp_not_fabricated():
    row = decode_packet(UDP(), 9)
    row["timestamp"] = float("inf")
    result = packet_summary(row)
    assert result.src_ip is None and result.dst_ip is None
    assert result.timestamp_epoch_seconds is None
    minimal = packet_summary({"packet_no": 4, "time": "12:00:00.000"})
    assert minimal.timestamp_epoch_seconds is None and minimal.length is None
    assert minimal.protocol is None and minimal.src_port is None
    with pytest.raises(ValidationError):
        packet_summary({"time": "12:00:00.000"})


def test_provenance_and_reserved_contracts():
    simulation = DatasetProvenance(kind="simulation", display_name="Demo", scenario_id="complete_demo", synthetic=True)
    assert simulation.synthetic is True
    uploaded = DatasetProvenance(kind="pcap_upload", display_name="example.pcap", original_filename="example.pcap")
    assert uploaded.synthetic is None
    with pytest.raises(ValidationError):
        DatasetProvenance(kind="live_capture", display_name="Demo", scenario_id="complete_demo")
    with pytest.raises(ValidationError):
        DatasetProvenance(kind="simulation", display_name="Demo", scenario_id="complete_demo", synthetic=False)
    error = APIError(code="NOT_IMPLEMENTED", message="Capture orchestration is not implemented.")
    assert APIErrorResponse(error=error).model_dump()["error"]["code"] == "NOT_IMPLEMENTED"
    job = JobStatus(job_id="example", kind="live_capture", state="failed", created_at=datetime.now(timezone.utc), error=error)
    assert job.captured_packets is None and job.dataset_id is None
