"""Validated configuration without an additional settings dependency."""
import os
from collections.abc import Mapping
from ipaddress import ip_address

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    host: str = "127.0.0.1"
    port: int = Field(default=8001, ge=1, le=65535)
    capture_max_duration_seconds: int = Field(default=10, ge=1, le=10)
    capture_max_packets: int = Field(default=100, ge=1, le=100)
    # One worker per API application; deploy exactly one application process.
    max_concurrent_captures: int = Field(default=1, ge=1, le=1)
    dataset_max_count: int = Field(default=16, ge=1, le=128)
    dataset_max_result_bytes: int = Field(default=1024 * 1024, ge=1, le=16 * 1024 * 1024)
    dataset_max_total_bytes: int = Field(default=8 * 1024 * 1024, ge=1, le=128 * 1024 * 1024)

    @field_validator("host")
    @classmethod
    def loopback_host(cls, value: str) -> str:
        if value != "localhost" and not ip_address(value).is_loopback:
            raise ValueError("Only loopback hosts are supported by this API foundation")
        return value


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    """Read explicit NETSLEUTH_API_* variables; reject malformed values."""
    environ = os.environ if environ is None else environ
    values = {}
    for field in Settings.model_fields:
        key = f"NETSLEUTH_API_{field.upper()}"
        if key in environ:
            raw = environ[key]
            if field == "host":
                values[field] = raw
            else:
                try:
                    values[field] = int(raw)
                except ValueError as exc:
                    raise ValueError(f"{key} must be an integer") from exc
    return Settings(**values)
