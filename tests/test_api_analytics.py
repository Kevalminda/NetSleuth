"""Read-only analytics using decoder fixtures and mocked capture; no hardware."""
from concurrent.futures import ThreadPoolExecutor
import json
from unittest.mock import Mock

import numpy as np
import pandas as pd
import pytest
from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR, Raw
from scapy.layers.inet6 import ICMPv6EchoRequest

from analyzer.packet_decoder import decode_packets
from api import analytics
from api.config import Settings
from api.datasets import DatasetRepository
from api.errors import ServiceError
from api.serializers import normalize_json
from security import traffic_monitor
from test_api_datasets import prepared
from test_api_jobs import provider, http_api, start, wait_job


def security_rows(count=6, flags="S", same_port=False, udp=False, start_time=1700000000):
    packets = []
    for i in range(count):
        transport = UDP(sport=50000, dport=9999) if udp else TCP(sport=50000, dport=80 if same_port else 20+i, flags=flags)
        packet = IP(src="192.0.2.1", dst="198.51.100.1") / transport
        packet.time = start_time + i * 0.001
        packets.append(packet)
    rows = normalize_json(decode_packets(packets))
    for i, row in enumerate(rows):
        row["packet_no"] = 10 + i * 2  # Evidence must not be renumbered by row position.
    return rows


def publish(repo, rows):
    dataset = prepared(repo, rows)
    repo.publish(dataset)
    return dataset.dataset_id


def test_statistics_exact_values_and_canonical_ip_counts():
    rows = [
        {"packet_no": 1, "length": 40, "timestamp": 3.5, "src_ip": "192.0.2.1", "dst_ip": "2001:db8::1", "protocol": "TCP"},
        {"packet_no": 2, "length": 60, "timestamp": 1.25, "src_ip": "2001:0db8:0:0:0:0:0:1", "dst_ip": "192.0.2.1", "protocol": "DNS"},
        {"packet_no": 3, "length": 80, "timestamp": 2.0, "src_ip": "192.0.2.1", "dst_ip": "198.51.100.2", "protocol": "TCP"},
    ]
    result = analytics.statistics("dataset", rows)
    assert result.total_packets == 3 and result.total_bytes == 180
    assert result.average_packet_size == 60
    assert (result.unique_source_ips, result.unique_destination_ips, result.unique_ips) == (2, 3, 3)
    assert result.first_packet_timestamp == 1.25 and result.last_packet_timestamp == 3.5
    assert result.protocol_counts == {"DNS": 1, "TCP": 2}
    assert result.packets_with_known_length == result.packets_with_valid_timestamp == 3


def test_empty_analytics_without_weakening_dataset_publication():
    result = analytics.statistics("empty", [])
    assert result.total_packets == result.total_bytes == result.unique_ips == 0
    assert result.average_packet_size is result.first_packet_timestamp is result.last_packet_timestamp is None
    assert not result.protocol_counts
    assert analytics.protocols("empty", []).protocols == []
    assert analytics.traffic("empty", []).buckets == []
    assert analytics.alerts("empty", []).alerts == []
    with pytest.raises(ServiceError):
        prepared(DatasetRepository(Settings()), [])


@pytest.mark.parametrize("value", [None, 0, -1, True, "40", float("nan"), float("inf")])
def test_unavailable_lengths_do_not_become_zero_totals(value):
    rows = [{"packet_no": 1, "length": 40, "protocol": "TCP", "timestamp": 1},
            {"packet_no": 2, "length": value, "protocol": "TCP", "timestamp": 1.5}]
    result = analytics.statistics("partial", rows)
    assert result.total_bytes is result.average_packet_size is None
    assert result.packets_with_known_length == 1
    assert analytics.protocols("partial", rows).protocols[0].byte_count is None
    assert analytics.traffic("partial", rows).buckets[0].bytes is None
    json.dumps(result.model_dump(), allow_nan=False)


@pytest.mark.parametrize("value", [None, True, "12:00:00", "1700000000", float("nan"), float("inf"), 1e300])
def test_invalid_timestamps_are_omitted_and_reported(value):
    rows = [{"packet_no": 1, "timestamp": value, "length": 40}]
    result = analytics.statistics("invalid", rows)
    assert result.first_packet_timestamp is result.last_packet_timestamp is None
    assert result.packets_with_valid_timestamp == 0
    series = analytics.traffic("invalid", rows)
    assert series.omitted_packet_count == 1 and series.buckets == []
    json.dumps(series.model_dump(), allow_nan=False)


def test_missing_invalid_addresses_excluded_and_unknown_protocol_retained():
    rows = [{"packet_no": 1, "src_ip": "-", "dst_ip": None},
            {"packet_no": 2, "src_ip": True, "dst_ip": "not-an-ip"}]
    result = analytics.statistics("missing", rows)
    assert result.unique_ips == result.unique_source_ips == result.unique_destination_ips == 0
    assert result.protocol_counts == {"Unknown": 2}
    distribution = analytics.protocols("missing", rows)
    assert distribution.protocols[0].percentage == 100 and distribution.protocols[0].byte_count is None


def test_protocol_distribution_real_decoder_preserves_categories_without_double_counting():
    packets = [IP()/UDP()/DNS(qd=DNSQR(qname="example.test")),
               IP()/TCP()/DNS(qd=DNSQR(qname="example.test")), IP()/UDP(), IP()/TCP(),
               ARP(), IP(proto=2)/Raw(bytes.fromhex("11 00 00 00 e0 00 00 01")),
               IPv6()/ICMPv6EchoRequest(), IP()/ICMP(), Raw(b"other")]
    rows = normalize_json(decode_packets(packets))
    result = analytics.protocols("protocols", rows)
    counts = {item.protocol: item.packet_count for item in result.protocols}
    assert counts == {"DNS": 2, "UDP": 1, "TCP": 1, "ARP": 1, "IGMP": 1, "ICMPv6": 1, "ICMP": 1, "OTHER": 1}
    assert sum(counts.values()) == len(packets)
    assert sum(item.percentage for item in result.protocols) == pytest.approx(100)
    assert sum(item.byte_count for item in result.protocols) == sum(row["length"] for row in rows)


def test_traffic_sparse_sorted_boundaries_and_unknown_direction():
    rows = [{"packet_no": i+1, "timestamp": stamp, "length": 40, "src_ip": "192.168.1.2", "dst_ip": "8.8.8.8"}
            for i, stamp in enumerate([10.999, 10.0, 11.0, 2000000000.0, None])]
    series = analytics.traffic("traffic", rows)
    assert [item.timestamp for item in series.buckets] == [10, 11, 2000000000]
    assert [item.packet_count for item in series.buckets] == [2, 1, 1]
    assert [item.bytes for item in series.buckets] == [80, 40, 40]
    assert all(item.direction == "unknown" for item in series.buckets)
    assert series.omitted_packet_count == 1 and series.total_packets == 5
    assert "incoming" not in series.model_dump_json() and "outgoing" not in series.model_dump_json()
    assert analytics.traffic("traffic", rows, 10).buckets[0].packet_count == 3


@pytest.mark.parametrize("bucket", [0, -1, 3601, True, 1.5])
def test_invalid_bucket_size(bucket):
    with pytest.raises(ServiceError) as error:
        analytics.traffic("bad", [], bucket)
    assert error.value.status == 422


@pytest.mark.parametrize("count,flags,same_port,udp,rule,severity", [
    (6, "S", False, False, "port_scan", "Medium"),
    (20, "S", False, False, "port_scan", "High"),
    (5, "S", True, False, "repeated_syn", "Medium"),
    (20, "S", True, False, "repeated_syn", "High"),
    (100, "A", True, True, "high_frequency", "Medium"),
    (1, "", False, False, "unusual_tcp_flags", "Informational"),
    (5, "SF", False, False, "unusual_tcp_flags", "Medium"),
])
def test_existing_engine_rules_and_evidence(count, flags, same_port, udp, rule, severity):
    rows = security_rows(count, flags, same_port, udp)
    original = traffic_monitor.analyze_traffic(pd.DataFrame(rows))
    result = analytics.alerts("alerts-dataset", rows)
    assert result.total_alerts == len(original)
    selected = next(item for item in result.alerts if item.alert_type == rule)
    engine = next(item for item in original if item["rule"] == rule)
    assert selected.severity == severity
    assert selected.reason == engine["reason"]
    assert selected.packet_count == count
    assert selected.packet_numbers == [row["packet_no"] for row in rows]
    assert selected.timestamp == engine["timestamp"]
    assert selected.first_seen == engine["first_seen"] and selected.last_seen == engine["last_seen"]
    assert selected.evidence.destination_ports == engine["destination_ports"]
    assert selected.evidence.threshold == engine["threshold"]
    assert selected.evidence.flags_counts == engine["flags_counts"]
    assert selected.evidence.evidence_truncated is False
    detail = analytics.alert_detail("alerts-dataset", rows, selected.alert_id)
    assert [packet.packet_no for packet in detail.packets] == selected.packet_numbers
    assert all(packet.src_ip == selected.source and packet.dst_ip == selected.destination for packet in detail.packets)


def test_alert_ids_are_stable_dataset_scoped_and_preserve_engine_order():
    rows = security_rows()
    first = analytics.alerts("one", rows)
    assert first == analytics.alerts("one", rows)
    assert first.alerts[0].alert_id != analytics.alerts("two", rows).alerts[0].alert_id
    with pytest.raises(ServiceError) as error:
        analytics.alert_detail("two", rows, first.alerts[0].alert_id)
    assert error.value.error.code == "ALERT_NOT_FOUND"


def test_engine_is_called_without_duplicating_rules(monkeypatch):
    rows = security_rows()
    engine = Mock(wraps=traffic_monitor.analyze_traffic)
    monkeypatch.setattr(traffic_monitor, "analyze_traffic", engine)
    analytics.alerts("engine", rows)
    engine.assert_called_once()
    assert engine.call_args.args[0].to_dict("records") == rows


def test_no_alerts_without_valid_evidence_and_no_cross_dataset_combination():
    rows = security_rows()
    assert not analytics.alerts("first-half", rows[:3]).alerts
    assert not analytics.alerts("second-half", rows[3:]).alerts
    for row in rows:
        row["timestamp"] = None
    assert not analytics.alerts("no-times", rows).alerts
    for row in rows:
        row["timestamp"] = 1700000000
        row["src_ip"] = None
    assert not analytics.alerts("no-endpoints", rows).alerts


def test_serialization_of_normalized_numpy_and_missing_values():
    rows = normalize_json([{"packet_no": np.int64(1), "length": np.int64(40),
                            "timestamp": np.float64(1700000000.125), "src_ip": pd.NA,
                            "dst_ip": "192.0.2.1", "protocol": "UDP"},
                           {"packet_no": np.int64(2), "length": pd.NA, "timestamp": float("inf")}])
    for result in [analytics.statistics("json", rows), analytics.protocols("json", rows),
                   analytics.traffic("json", rows), analytics.alerts("json", rows)]:
        json.dumps(result.model_dump(), allow_nan=False)


def test_concurrent_read_only_analysis_does_not_mutate_or_grow_storage():
    repo = DatasetRepository(Settings())
    dataset_id = publish(repo, security_rows())
    original = repo._get(dataset_id)
    size = repo._total_bytes
    def read(_):
        rows = repo.records(dataset_id)
        results = (analytics.statistics(dataset_id, rows), analytics.alerts(dataset_id, rows))
        rows[0]["src_ip"] = "changed"
        return results
    with ThreadPoolExecutor(max_workers=8) as workers:
        results = list(workers.map(read, range(30)))
    assert all(result == results[0] for result in results)
    assert repo._get(dataset_id) == original and repo._total_bytes == size


def test_http_statistics_protocols_traffic_and_alert_detail(http_api):
    call, manager = http_api
    rows = security_rows()
    dataset_id = publish(manager.datasets, rows)
    base = f"/datasets/{dataset_id}"
    code, stats, _ = call(base + "/statistics")
    assert code == 200 and stats["total_packets"] == 6 and stats["total_bytes"] == 240
    assert stats["unique_ips"] == 2 and stats["dataset_id"] == dataset_id
    assert call(base + "/protocols")[1]["protocols"][0]["percentage"] == 100
    assert call(base + "/traffic?bucket_seconds=10")[1]["buckets"][0]["packet_count"] == 6
    code, alerts, _ = call(base + "/alerts")
    assert code == 200 and alerts["total_alerts"] == 1
    alert = alerts["alerts"][0]
    code, detail, _ = call(base + "/alerts/" + alert["alert_id"])
    assert code == 200 and detail["dataset_id"] == dataset_id
    assert detail["alert"] == alert
    assert [packet["packet_no"] for packet in detail["packets"]] == [10, 12, 14, 16, 18, 20]
    other_id = publish(manager.datasets, rows[:1])
    assert call(f"/datasets/{other_id}/statistics")[1]["total_packets"] == 1
    assert call(f"/datasets/{other_id}/alerts")[1]["alerts"] == []
    code, error, _ = call(f"/datasets/{other_id}/alerts/{alert['alert_id']}")
    assert code == 404 and error["error"]["code"] == "ALERT_NOT_FOUND"


@pytest.mark.parametrize("endpoint", ["statistics", "protocols", "traffic", "alerts", "alerts/missing"])
def test_unknown_dataset_errors(http_api, endpoint):
    call, _ = http_api
    code, error, _ = call(f"/datasets/unknown/{endpoint}")
    assert code == 404 and error["error"]["code"] == "DATASET_NOT_FOUND"


@pytest.mark.parametrize("endpoint", ["statistics", "protocols", "traffic", "alerts", "alerts/missing"])
def test_endpoints_are_read_only(http_api, endpoint):
    call, manager = http_api
    dataset_id = publish(manager.datasets, security_rows())
    assert call(f"/datasets/{dataset_id}/{endpoint}", {}, "POST")[0] == 405


@pytest.mark.parametrize("bucket", ["0", "-1", "3601", "1.5", "abc"])
def test_http_bucket_validation(http_api, bucket):
    call, manager = http_api
    dataset_id = publish(manager.datasets, security_rows())
    code, error, _ = call(f"/datasets/{dataset_id}/traffic?bucket_seconds={bucket}")
    assert code == 422 and error["error"]["code"] == "INVALID_REQUEST"


@pytest.mark.parametrize("mode", ["exception", "invalid_evidence"])
def test_security_failure_returns_structured_error(http_api, monkeypatch, mode):
    call, manager = http_api
    rows = security_rows()
    dataset_id = publish(manager.datasets, rows)
    if mode == "exception":
        replacement = Mock(side_effect=RuntimeError("private details"))
    else:
        bad = traffic_monitor.analyze_traffic(pd.DataFrame(rows))
        bad[0]["packet_numbers"] = [999]
        replacement = Mock(return_value=bad)
    monkeypatch.setattr(traffic_monitor, "analyze_traffic", replacement)
    code, error, _ = call(f"/datasets/{dataset_id}/alerts")
    assert code == 500 and error["error"]["code"] == "SECURITY_ANALYSIS_FAILED"
    assert "private details" not in json.dumps(error)
    assert call(f"/datasets/{dataset_id}/statistics")[0] == 200


def test_existing_capture_publishes_data_usable_by_all_analytics(http_api):
    call, manager = http_api
    job = wait_job(manager, start(manager).job_id)
    base = f"/datasets/{job.dataset_id}"
    for endpoint in ("statistics", "protocols", "traffic", "alerts"):
        assert call(base + "/" + endpoint)[0] == 200
    assert call(base + "/alerts/missing")[0] == 404
    assert call("/health")[0] == 200 and call("/interfaces")[0] == 200
