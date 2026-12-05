"""Dataset publication and retrieval with mocked capture and real decoding."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
import json
from threading import Event
from unittest.mock import Mock
from uuid import UUID

import pytest
from pydantic import ValidationError
from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Raw

from analyzer.packet_decoder import decode_packets
from api.config import Settings, load_settings
from api.datasets import DatasetRepository
from api.errors import ServiceError
from api.schemas import DatasetProvenance, DatasetSource
from api.serializers import normalize_json
from test_api_jobs import provider, manager, http_api, start, wait_job


def prepared(repo, rows=None):
    if rows is None:
        rows = normalize_json(decode_packets([IP()/TCP(flags="")/Raw(b"hello")]))
    now = datetime.now(timezone.utc)
    return repo.prepare(
        json.dumps(rows, allow_nan=False).encode(),
        DatasetProvenance(kind="live_capture", display_name="test", interface_id="test", synthetic=False),
        DatasetSource(job_id="test-job", interface="test", interface_label="Test adapter",
                      duration_limit_seconds=10, packet_limit=100,
                      capture_started_at=now, capture_finished_at=now),
    )


def test_success_creates_unique_dataset_with_metadata(manager):
    first = wait_job(manager, start(manager).job_id)
    second = wait_job(manager, start(manager).job_id)
    assert first.dataset_id != second.dataset_id
    UUID(first.dataset_id)
    assert first.dataset_id != first.job_id
    metadata = manager.datasets.metadata(first.dataset_id)
    assert metadata.provenance == first.provenance
    assert metadata.provenance.kind == "live_capture" and metadata.provenance.synthetic is False
    assert metadata.packet_count == first.decoded_packets == 1
    assert metadata.protocol_summary == {"TCP": 1}
    assert metadata.total_captured_bytes == 45
    assert metadata.source.interface == "test-interface"
    assert metadata.source.interface_label == "test-interface"
    assert metadata.source.job_id == first.job_id
    assert first.started_at <= metadata.source.capture_started_at <= metadata.source.capture_finished_at
    assert metadata.source.capture_finished_at <= metadata.created_at <= first.finished_at


@pytest.mark.parametrize("failure", [[], RuntimeError("capture failure")])
def test_no_dataset_on_capture_failure(manager, provider, failure):
    if isinstance(failure, Exception):
        provider.capture_live.side_effect = failure
    else:
        provider.capture_live.return_value = failure
    job = wait_job(manager, start(manager).job_id)
    assert job.state == "failed" and job.dataset_id is None and not job.result_available
    assert not manager.datasets._datasets


def test_no_publication_on_prepare_failure(manager, monkeypatch):
    monkeypatch.setattr(manager.datasets, "prepare", Mock(side_effect=ValueError("bad metadata")))
    job = wait_job(manager, start(manager).job_id)
    assert job.error.code == "DATASET_PUBLICATION_FAILED"
    assert job.dataset_id is None and not manager.datasets._datasets
    assert manager._active is None


def test_no_publication_on_unexpected_storage_failure(manager, monkeypatch):
    monkeypatch.setattr(manager.datasets, "publish", Mock(side_effect=RuntimeError("storage fault")))
    job = wait_job(manager, start(manager).job_id)
    assert job.error.code == "DATASET_PUBLICATION_FAILED"
    assert job.dataset_id is None and not job.result_available
    assert not manager.datasets._datasets and manager._active is None


def test_count_limit_preserves_success(manager, monkeypatch):
    monkeypatch.setattr(manager.datasets, "settings", Settings(dataset_max_count=1))
    first = wait_job(manager, start(manager).job_id)
    original = manager.datasets.metadata(first.dataset_id)
    failed = wait_job(manager, start(manager).job_id)
    assert failed.error.code == "DATASET_CAPACITY_EXCEEDED"
    assert failed.dataset_id is None and not failed.result_available
    assert list(manager.datasets._datasets) == [first.dataset_id]
    assert manager.datasets.metadata(first.dataset_id) == original


def test_publication_and_job_status_are_atomic(manager, monkeypatch):
    published, release, reader_started = Event(), Event(), Event()
    actual_publish = manager.datasets.publish
    captured = []
    def paused_publish(dataset):
        actual_publish(dataset)
        captured.append(dataset.dataset_id)
        published.set()
        assert release.wait(5)
    monkeypatch.setattr(manager.datasets, "publish", paused_publish)
    job = start(manager)
    try:
        assert published.wait(5)
        def read():
            reader_started.set()
            metadata = manager.datasets.metadata(captured[0])
            return metadata, manager.get(job.job_id)
        with ThreadPoolExecutor(max_workers=1) as readers:
            future = readers.submit(read)
            assert reader_started.wait(5)
            assert not future.done()  # Shared lock hides the partial transaction.
            release.set()
            metadata, status = future.result(timeout=5)
        assert status.state == "completed" and status.dataset_id == metadata.dataset_id
        assert status.finished_at is not None and status.result_available
    finally:
        release.set()


def test_immutable_snapshots_and_no_overwrite():
    repo = DatasetRepository(Settings())
    dataset = prepared(repo)
    repo.publish(dataset)
    with pytest.raises(FrozenInstanceError):
        dataset.records_json = b"[]"
    meta = repo.metadata(dataset.dataset_id)
    meta.provenance.interface_id = "tampered"
    meta.protocol_summary.clear()
    detail = repo.packet(dataset.dataset_id, 1)
    detail.inspection["network"]["source"] = "tampered"
    detail.summary.src_ip = "tampered"
    assert repo.metadata(dataset.dataset_id).provenance.interface_id == "test"
    assert repo.metadata(dataset.dataset_id).protocol_summary == {"TCP": 1}
    assert repo.packet(dataset.dataset_id, 1).summary.src_ip != "tampered"
    with pytest.raises(ServiceError) as error:
        repo.publish(dataset)
    assert error.value.error.code == "DATASET_EXISTS"


def test_byte_limits_count_utf8_and_metadata():
    base = DatasetRepository(Settings())
    dataset = prepared(base)
    too_small = DatasetRepository(Settings(dataset_max_result_bytes=len(dataset.records_json) - 1))
    with pytest.raises(ServiceError) as error:
        too_small.publish(dataset)
    assert error.value.error.code == "DATASET_RESULT_TOO_LARGE"
    total_small = DatasetRepository(Settings(dataset_max_total_bytes=dataset.size - 1))
    with pytest.raises(ServiceError) as error:
        total_small.publish(dataset)
    assert error.value.error.code == "DATASET_CAPACITY_EXCEEDED"
    exact = DatasetRepository(Settings(dataset_max_total_bytes=dataset.size,
                                       dataset_max_result_bytes=len(dataset.records_json)))
    exact.publish(dataset)
    assert exact._total_bytes == dataset.size
    assert exact._total_bytes > len(dataset.records_json)


@pytest.mark.parametrize("settings", [
    {"dataset_max_count": 0}, {"dataset_max_count": 129}, {"dataset_max_count": True},
    {"dataset_max_result_bytes": 0}, {"dataset_max_result_bytes": 16 * 1024 * 1024 + 1},
    {"dataset_max_total_bytes": 0}, {"dataset_max_total_bytes": 128 * 1024 * 1024 + 1},
])
def test_invalid_storage_settings(settings):
    with pytest.raises(ValidationError):
        Settings(**settings)


def test_storage_configuration_from_environment():
    settings = load_settings({"NETSLEUTH_API_DATASET_MAX_COUNT": "3",
                              "NETSLEUTH_API_DATASET_MAX_RESULT_BYTES": "20000",
                              "NETSLEUTH_API_DATASET_MAX_TOTAL_BYTES": "50000"})
    assert settings.dataset_max_count == 3
    assert settings.dataset_max_result_bytes == 20000
    assert settings.dataset_max_total_bytes == 50000


def test_concurrent_publication_respects_capacity_and_reads_are_independent():
    repo = DatasetRepository(Settings(dataset_max_count=2))
    candidates = [prepared(repo) for _ in range(12)]
    def publish(item):
        try:
            repo.publish(item)
            return item.dataset_id
        except ServiceError as error:
            assert error.error.code == "DATASET_CAPACITY_EXCEEDED"
            return None
    with ThreadPoolExecutor(max_workers=12) as workers:
        ids = [value for value in workers.map(publish, candidates) if value is not None]
        assert len(ids) == 2
        pages = list(workers.map(lambda _: repo.packets(ids[0]), range(50)))
    assert all(page == pages[0] for page in pages)
    pages[0].packets[0].src_ip = "changed"
    assert repo.packets(ids[0]).packets[0].src_ip != "changed"
    assert repo._total_bytes == sum(item.size for item in repo._datasets.values())


def test_packet_order_and_unknown_length_are_not_invented():
    repo = DatasetRepository(Settings())
    rows = [{"packet_no": 2, "src_ip": "-", "dst_port": "-", "protocol": "Unknown"},
            {"packet_no": 7, "timestamp": 1700000000.123, "length": 40, "protocol": "TCP"}]
    dataset = prepared(repo, rows)
    repo.publish(dataset)
    meta = repo.metadata(dataset.dataset_id)
    assert meta.total_captured_bytes is None and meta.protocol_summary == {"TCP": 1}
    page = repo.packets(dataset.dataset_id)
    assert [packet.packet_no for packet in page.packets] == [2, 7]
    assert page.packets[0].src_ip is page.packets[0].dst_port is page.packets[0].protocol is None
    detail = repo.packet(dataset.dataset_id, 2)
    assert not detail.details_available and detail.inspection["transport"] is None
    assert any("unavailable" in note for note in detail.limitations)
    with pytest.raises(ServiceError) as error:
        repo.packet(dataset.dataset_id, 1)
    assert error.value.error.code == "PACKET_NOT_FOUND"


@pytest.mark.parametrize("rows", [[], [{"packet_no": 1}, {"packet_no": 1}],
                                  [{"packet_no": 2}, {"packet_no": 1}]])
def test_invalid_order_or_empty_dataset_not_published(rows):
    repo = DatasetRepository(Settings())
    with pytest.raises(ServiceError):
        prepared(repo, rows)
    assert not repo._datasets


def test_http_metadata_packet_details_and_payload(http_api, provider):
    call, manager = http_api
    packets = [IP()/TCP(flags="")/Raw(b"GET / HTTP/1.1\r\n\r\n"),
               IP()/UDP(dport=53)/DNS(qd=DNSQR(qname="example.test")),
               IP()/ICMP(id=7, seq=3),
               IP()/TCP(dport=443)/Raw(b"\x17\x03\x03\x00\x03abc")]
    for number, packet in enumerate(packets):
        packet.time = 1700000000.125 + number
    provider.capture_live.return_value = packets
    status, accepted, _ = call("/captures", {"interface": "test-interface"})
    assert status == 202
    job = wait_job(manager, accepted["job_id"])
    base = f"/datasets/{job.dataset_id}"
    code, metadata, _ = call(base)
    assert code == 200 and metadata["packet_count"] == 4
    assert metadata["provenance"]["synthetic"] is False
    assert metadata["protocol_summary"] == {"TCP": 2, "DNS": 1, "ICMP": 1}
    code, page, _ = call(base + "/packets?offset=0&limit=2")
    assert code == 200 and page["returned_count"] == 2 and page["total_count"] == 4
    assert page["next_offset"] == 2
    assert page["packets"][0]["tcp_flags"] == ""
    assert page["packets"][0]["timestamp_epoch_seconds"] == 1700000000.125
    assert page["packets"][1]["dst_port"] == 53
    assert page["packets"][1]["application_protocol"] == "DNS"
    detail = call(base + "/packets/1")[1]
    assert detail["inspection"]["payload_preview"].startswith("GET /")
    assert detail["inspection"]["payload_hex"].startswith("47 45 54")
    assert detail["detail_source"] == "stored_decoder_output"
    assert detail["inspection"]["transport"]["flags"] == ""
    assert call(base + "/packets/2")[1]["inspection"]["dns"]["questions"][0]["domain"] == "example.test."
    assert call(base + "/packets/3")[1]["inspection"]["transport"]["identifier"] == 7
    encrypted = call(base + "/packets/4")[1]["inspection"]
    assert encrypted["payload_status"] == "likely_encrypted" and encrypted["payload_preview"] == ""
    assert "No decryption" in encrypted["payload_note"]


@pytest.mark.parametrize("offset,limit,returned,next_offset", [(0, 1, 1, 1), (1, 2, 2, None),
                                                              (3, 50, 0, None), (99, 100, 0, None)])
def test_pagination_boundaries(http_api, provider, offset, limit, returned, next_offset):
    call, manager = http_api
    provider.capture_live.return_value *= 3
    job = wait_job(manager, start(manager).job_id)
    path = f"/datasets/{job.dataset_id}/packets?offset={offset}&limit={limit}"
    code, page, _ = call(path)
    assert code == 200 and page["returned_count"] == returned
    assert page["next_offset"] == next_offset and page["total_count"] == 3
    assert [row["packet_no"] for row in page["packets"]] == list(range(1, 4))[offset:offset + limit]
    assert call(path)[1] == page


@pytest.mark.parametrize("suffix", ["?offset=-1", "?limit=0", "?limit=101", "?limit=1.5", "?offset=abc", "/0", "/-1", "/abc"])
def test_invalid_pagination_and_packet_numbers(http_api, suffix):
    call, manager = http_api
    job = wait_job(manager, start(manager).job_id)
    code, body, _ = call(f"/datasets/{job.dataset_id}/packets{suffix}")
    assert code == 422 and body["error"]["code"] == "INVALID_REQUEST"


@pytest.mark.parametrize("suffix", ["", "/packets", "/packets/1"])
def test_unknown_dataset_http_error(http_api, suffix):
    call, _ = http_api
    code, body, _ = call("/datasets/missing" + suffix)
    assert code == 404 and body["error"]["code"] == "DATASET_NOT_FOUND"


def test_unknown_packet_and_read_only_routes(http_api):
    call, manager = http_api
    job = wait_job(manager, start(manager).job_id)
    base = f"/datasets/{job.dataset_id}"
    code, body, _ = call(base + "/packets/99")
    assert code == 404 and body["error"]["code"] == "PACKET_NOT_FOUND"
    assert call(base, method="DELETE")[0] == 405
    assert call(base + "/packets", {}, "POST")[0] == 405


def test_capture_decode_is_not_repeated_on_retrieval(manager, monkeypatch):
    from analyzer import packet_decoder
    decoder = Mock(wraps=packet_decoder.decode_packets)
    monkeypatch.setattr(packet_decoder, "decode_packets", decoder)
    job = wait_job(manager, start(manager).job_id)
    for _ in range(5):
        manager.datasets.metadata(job.dataset_id)
        manager.datasets.packets(job.dataset_id)
        manager.datasets.packet(job.dataset_id, 1)
    decoder.assert_called_once()


def test_restart_has_no_persisted_datasets(manager):
    job = wait_job(manager, start(manager).job_id)
    fresh = DatasetRepository(Settings())
    with pytest.raises(ServiceError) as error:
        fresh.metadata(job.dataset_id)
    assert error.value.status == 404
    manager.close()
    assert manager.datasets._total_bytes == 0 and not manager.datasets._datasets
