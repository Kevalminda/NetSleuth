"""Public API contracts, not replicas of every decoder detail field."""
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class CaptureLimits(APIModel):
    max_duration_seconds: int = Field(ge=1, le=10)
    max_packets: int = Field(ge=1, le=100)
    max_concurrent_captures: Literal[1] = 1


class CaptureReadiness(APIModel):
    readiness: Literal["not_checked"] = "not_checked"
    orchestration_available: Literal[True] = True
    stop_supported: Literal[False] = False
    note: str = "Npcap and hardware capture have not been checked by this API."
    limits: CaptureLimits


class HealthResponse(APIModel):
    service: Literal["NetSleuth API"] = "NetSleuth API"
    status: Literal["ok"] = "ok"
    api_version: str
    service_version: str
    capture: CaptureReadiness


class APIError(APIModel):
    code: str
    message: str
    suggested_action: str | None = None
    retryable: bool = False
    request_id: str | None = None


class APIErrorResponse(APIModel):
    error: APIError


class NetworkInterface(APIModel):
    name: str = Field(strict=True, min_length=1)
    display_label: str = Field(strict=True, min_length=1)
    is_default: bool


class InterfacesResponse(APIModel):
    interfaces: list[NetworkInterface]


class DatasetProvenance(APIModel):
    kind: Literal["simulation", "pcap_upload", "live_capture"]
    display_name: str
    original_filename: str | None = None
    interface_id: str | None = None
    scenario_id: str | None = None
    synthetic: bool | None = None

    @model_validator(mode="after")
    def check_source(self):
        if self.kind == "simulation":
            if not self.scenario_id or self.synthetic is not True:
                raise ValueError("Simulation requires a scenario and synthetic=true")
            if self.interface_id is not None or self.original_filename is not None:
                raise ValueError("Simulation cannot have live or upload provenance")
        elif self.kind == "live_capture":
            if not self.interface_id:
                raise ValueError("Live capture requires an interface identifier")
            if self.scenario_id is not None or self.original_filename is not None:
                raise ValueError("Live capture cannot have simulation or upload provenance")
        elif not self.original_filename or self.interface_id is not None or self.scenario_id is not None:
            raise ValueError("PCAP upload requires a filename and no live/simulation source")
        return self


class PacketSummary(APIModel):
    packet_no: int = Field(strict=True, ge=1)
    timestamp_epoch_seconds: float | None = None
    # Unknown fields remain null; protocol names are extensible, including IGMP/ARP.
    protocol: str | None = None
    network_protocol: str | None = None
    ip_protocol: str | None = None
    transport_protocol: str | None = None
    application_protocol: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = Field(default=None, strict=True, ge=0, le=65535)
    dst_port: int | None = Field(default=None, strict=True, ge=0, le=65535)
    length: int | None = Field(default=None, strict=True, ge=0)
    tcp_flags: str | None = None
    info: str | None = None
    warnings: list[str] = Field(default_factory=list)


class JobStatus(APIModel):
    """Common job metadata; legacy reserved states remain compatible."""
    job_id: str
    kind: Literal["live_capture", "pcap_analysis", "simulation"]
    state: Literal["queued", "running", "starting", "capturing", "stopping", "decoding",
                   "analyzing", "completed", "cancelled", "failed"]
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    captured_packets: int | None = Field(default=None, strict=True, ge=0)
    dataset_id: str | None = None
    stop_reason: str | None = None
    error: APIError | None = None


class CaptureRequest(APIModel):
    interface: str = Field(strict=True, min_length=1, max_length=1024)
    duration_seconds: int = Field(default=10, strict=True, ge=1, le=10)
    packet_limit: int = Field(default=100, strict=True, ge=1, le=100)


class CaptureJobStatus(JobStatus):
    kind: Literal["live_capture"] = "live_capture"
    state: Literal["queued", "running", "completed", "failed"]
    request: CaptureRequest
    provenance: DatasetProvenance
    cancellation_supported: Literal[False] = False
    decoded_packets: int | None = Field(default=None, ge=0)
    result_available: bool = False


class DatasetSource(APIModel):
    job_id: str
    interface: str
    interface_label: str
    duration_limit_seconds: int
    packet_limit: int
    capture_started_at: datetime
    capture_finished_at: datetime


class DatasetMetadata(APIModel):
    dataset_id: str
    provenance: DatasetProvenance
    created_at: datetime
    packet_count: int = Field(ge=1)
    total_captured_bytes: int | None = Field(default=None, ge=0)
    protocol_summary: dict[str, int]
    source: DatasetSource
    serialized_result_bytes: int = Field(ge=1)


class PacketPage(APIModel):
    dataset_id: str
    offset: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    total_count: int = Field(ge=0)
    returned_count: int = Field(ge=0)
    next_offset: int | None = None
    packets: list[PacketSummary]


class PacketDetail(APIModel):
    dataset_id: str
    summary: PacketSummary
    inspection: dict[str, Any]
    details_available: bool
    detail_source: Literal["stored_decoder_output"] = "stored_decoder_output"
    limitations: list[str]


class DatasetStatistics(APIModel):
    dataset_id: str
    total_packets: int
    total_bytes: int | None
    unique_source_ips: int
    unique_destination_ips: int
    unique_ips: int
    first_packet_timestamp: float | None
    last_packet_timestamp: float | None
    average_packet_size: float | None
    protocol_counts: dict[str, int]
    packets_with_known_length: int
    packets_with_valid_timestamp: int


class ProtocolCount(APIModel):
    protocol: str
    packet_count: int
    percentage: float
    byte_count: int | None


class ProtocolDistribution(APIModel):
    dataset_id: str
    total_packets: int
    protocols: list[ProtocolCount]


class TrafficBucket(APIModel):
    timestamp: float
    packet_count: int
    bytes: int | None
    direction: Literal["unknown"] = "unknown"


class TrafficSeries(APIModel):
    dataset_id: str
    bucket_seconds: int
    total_packets: int
    omitted_packet_count: int
    buckets: list[TrafficBucket]
    direction_note: str = "Local interface addresses were not recorded; direction cannot be established."


class AlertEvidence(APIModel):
    destination_ports: list[int]
    distinct_destination_ports: int
    window_seconds: float
    threshold: int
    observed_span_seconds: float
    evidence_truncated: bool
    flags_counts: dict[str, int]


class SecurityAlert(APIModel):
    dataset_id: str
    alert_id: str
    alert_type: str
    severity: Literal["Informational", "Medium", "High"]
    source: str
    destination: str
    reason: str
    packet_count: int
    packet_numbers: list[int]
    timestamp: str
    first_seen: str
    last_seen: str
    evidence: AlertEvidence


class AlertList(APIModel):
    dataset_id: str
    total_alerts: int
    alerts: list[SecurityAlert]
    note: str = "Capture-local heuristic indicators, not proof of an attack. Missing endpoints or timestamps may prevent detection."


class AlertDetail(APIModel):
    dataset_id: str
    alert: SecurityAlert
    packets: list[PacketSummary]
