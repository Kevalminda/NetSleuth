"""Explicit JSON normalization and adaptation of existing decoder summaries.

No packet inspection is duplicated here. Unsupported objects fail explicitly;
arbitrary objects are never silently stringified into invented packet fields.
"""
import math
from collections.abc import Mapping
from datetime import date, datetime
from pathlib import PurePath

import numpy as np
import pandas as pd

from api.schemas import PacketSummary


def normalize_json(value):
    """DataFrames become records; Series become mappings. Missing values → null.

    Naive datetimes remain naive: no timezone is invented. ISO strings preserve
    offsets when supplied. Duplicate labels and non-string object keys are
    rejected to avoid silently losing information during JSON encoding.
    """
    if value is None or value is pd.NA or value is pd.NaT:
        return None
    if isinstance(value, pd.DataFrame):
        if not value.columns.is_unique:
            raise ValueError("DataFrame column labels must be unique")
        return normalize_json(value.to_dict(orient="records"))
    if isinstance(value, pd.Series):
        if not value.index.is_unique:
            raise ValueError("Series labels must be unique")
        return normalize_json(value.to_dict())
    if isinstance(value, np.datetime64):
        return None if np.isnat(value) else pd.Timestamp(value).isoformat()
    if isinstance(value, np.bool_):
        return bool(value)
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, np.floating):
        return normalize_json(float(value))
    if isinstance(value, np.str_):
        return str(value)
    if isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, PurePath):
        return str(value)
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("JSON object keys must be strings")
        return {str(key): normalize_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [normalize_json(item) for item in value]
    raise TypeError(f"Unsupported JSON value: {type(value).__name__}")


def normalize_address(value) -> str | None:
    value = normalize_json(value)
    if value is None or value in ("", "-"):
        return None
    if not isinstance(value, str):
        raise TypeError("Address must be a string or missing")
    return value


def normalize_port(value) -> int | None:
    value = normalize_json(value)
    if value is None or value in ("", "-"):
        return None
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        value = int(value)
    if type(value) is not int or not 0 <= value <= 65535:
        raise ValueError("Port must be an integer from 0 through 65535 or missing")
    return value


def packet_summary(row: Mapping | pd.Series) -> PacketSummary:
    """Map only inspected decoder keys; never derive timestamps from display time."""
    record = normalize_json(row)
    if not isinstance(record, dict):
        raise TypeError("Packet summary requires a mapping or Series")
    values = {name: record[name] for name in (
        "packet_no", "protocol", "network_protocol", "ip_protocol",
        "transport_protocol", "application_protocol", "length", "info", "warnings"
    ) if name in record}
    for name in ("protocol", "network_protocol", "ip_protocol", "transport_protocol", "application_protocol"):
        if values.get(name) in ("Unknown", "", "-"):
            values[name] = None
    values["timestamp_epoch_seconds"] = record.get("timestamp")
    for name in ("src_ip", "dst_ip"):
        values[name] = normalize_address(record.get(name))
    for name in ("src_port", "dst_port"):
        values[name] = normalize_port(record.get(name))
    flags = record.get("tcp_flags")
    transport = record.get("transport")
    # decode_packet uses '-' for empty flags; the detail retains observed NULL flags.
    if isinstance(transport, dict) and transport.get("protocol") == "TCP" and transport.get("flags") == "":
        flags = ""
    values["tcp_flags"] = None if flags == "-" else flags
    return PacketSummary.model_validate(values)
