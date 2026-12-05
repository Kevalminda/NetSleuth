"""Read-only aggregation and adaptation of the existing security engine."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import logging
import math

import pandas as pd

from api.errors import ServiceError
from api.schemas import (AlertDetail, AlertEvidence, AlertList, DatasetStatistics,
                         ProtocolCount, ProtocolDistribution, SecurityAlert,
                         TrafficBucket, TrafficSeries)
from api.serializers import normalize_json, packet_summary
from security import traffic_monitor

logger = logging.getLogger(__name__)


def _length(row):
    value = row.get("length")
    # Matches dataset metadata: zero is also the decoder's unmeasured default.
    return value if type(value) is int and value > 0 else None


def _bytes(rows):
    lengths = [_length(row) for row in rows]
    return sum(lengths) if all(value is not None for value in lengths) else None


def _timestamp(row):
    value = row.get("timestamp")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        if not math.isfinite(value):
            return None
        datetime.fromtimestamp(value, timezone.utc)
        return float(value)
    except (ValueError, OverflowError, OSError):
        return None


def _ip(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _protocol(row):
    value = row.get("protocol")
    return value if isinstance(value, str) and value.strip() and value != "-" else "Unknown"


def statistics(dataset_id, rows):
    sources = {_ip(row.get("src_ip")) for row in rows} - {None}
    destinations = {_ip(row.get("dst_ip")) for row in rows} - {None}
    timestamps = [value for row in rows if (value := _timestamp(row)) is not None]
    total_bytes = _bytes(rows)
    return DatasetStatistics(
        dataset_id=dataset_id, total_packets=len(rows), total_bytes=total_bytes,
        unique_source_ips=len(sources), unique_destination_ips=len(destinations),
        unique_ips=len(sources | destinations),
        first_packet_timestamp=min(timestamps) if timestamps else None,
        last_packet_timestamp=max(timestamps) if timestamps else None,
        average_packet_size=total_bytes / len(rows) if rows and total_bytes is not None else None,
        protocol_counts=dict(sorted(Counter(_protocol(row) for row in rows).items())),
        packets_with_known_length=sum(_length(row) is not None for row in rows),
        packets_with_valid_timestamp=len(timestamps),
    )


def protocols(dataset_id, rows):
    groups = defaultdict(list)
    for row in rows:
        groups[_protocol(row)].append(row)
    return ProtocolDistribution(dataset_id=dataset_id, total_packets=len(rows), protocols=[
        ProtocolCount(protocol=name, packet_count=len(group), percentage=len(group) * 100 / len(rows),
                      byte_count=_bytes(group)) for name, group in sorted(groups.items())
    ])


def traffic(dataset_id, rows, bucket_seconds=1):
    if type(bucket_seconds) is not int or not 1 <= bucket_seconds <= 3600:
        raise ServiceError(422, "INVALID_REQUEST", "Traffic bucket_seconds must be between 1 and 3600.")
    groups = defaultdict(list)
    omitted = 0
    for row in rows:
        timestamp = _timestamp(row)
        if timestamp is None:
            omitted += 1
        else:
            groups[math.floor(timestamp / bucket_seconds) * bucket_seconds].append(row)
    # Sparse buckets: an extreme timestamp gap never allocates a giant series.
    return TrafficSeries(dataset_id=dataset_id, bucket_seconds=bucket_seconds,
                         total_packets=len(rows), omitted_packet_count=omitted, buckets=[
        TrafficBucket(timestamp=stamp, packet_count=len(group), bytes=_bytes(group))
        for stamp, group in sorted(groups.items())
    ])


def alerts(dataset_id, rows):
    try:
        # dtype=object preserves missing fields/bools for the engine's validation.
        detected = normalize_json(traffic_monitor.analyze_traffic(pd.DataFrame(rows, dtype=object)))
        result = []
        known_numbers = {row["packet_no"] for row in rows}
        for item in detected:
            if not set(item["packet_numbers"]).issubset(known_numbers):
                raise ValueError("Security evidence references packets outside the dataset")
            identity = json.dumps([dataset_id, item], sort_keys=True, separators=(",", ":"), allow_nan=False)
            result.append(SecurityAlert(
                dataset_id=dataset_id, alert_id=hashlib.sha256(identity.encode("utf-8")).hexdigest(),
                alert_type=item["rule"],
                **{key: item[key] for key in ("severity", "source", "destination", "reason", "packet_count",
                                              "packet_numbers", "timestamp", "first_seen", "last_seen")},
                evidence=AlertEvidence(**{key: item[key] for key in AlertEvidence.model_fields}),
            ))
        return AlertList(dataset_id=dataset_id, total_alerts=len(result), alerts=result)
    except Exception:
        logger.exception("Security analysis failed for dataset %s", dataset_id)
        raise ServiceError(500, "SECURITY_ANALYSIS_FAILED", "Security analysis could not be completed.") from None


def alert_detail(dataset_id, rows, alert_id):
    result = alerts(dataset_id, rows)
    selected = next((item for item in result.alerts if item.alert_id == alert_id), None)
    if selected is None:
        raise ServiceError(404, "ALERT_NOT_FOUND", "Alert does not exist in this dataset.")
    records = {row["packet_no"]: row for row in rows}
    return AlertDetail(dataset_id=dataset_id, alert=selected,
                       packets=[packet_summary(records[number]) for number in selected.packet_numbers])
