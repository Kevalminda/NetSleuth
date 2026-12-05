"""Immutable JSON snapshots, bounded retention, and shared publication locking."""
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from threading import RLock
from uuid import uuid4

from api.config import Settings
from api.errors import ServiceError
from api.schemas import DatasetMetadata, DatasetProvenance, DatasetSource, PacketDetail, PacketPage
from api.serializers import packet_summary


@dataclass(frozen=True)
class StoredDataset:
    dataset_id: str
    metadata_json: bytes
    records_json: bytes

    @property
    def size(self):
        return len(self.metadata_json) + len(self.records_json)


class DatasetRepository:
    def __init__(self, settings: Settings):
        self.settings = settings
        # CaptureJobs uses this same lock to publish dataset + terminal job state.
        self.lock = RLock()
        self._datasets: dict[str, StoredDataset] = {}
        self._total_bytes = 0

    def prepare(self, result: bytes, provenance: DatasetProvenance, source: DatasetSource) -> StoredDataset:
        """Validate existing decoder records; no packet decoding is performed."""
        if len(result) > self.settings.dataset_max_result_bytes:
            raise ServiceError(503, "DATASET_RESULT_TOO_LARGE", "Serialized dataset exceeds the per-result byte limit.")
        records = json.loads(result)
        if not isinstance(records, list) or not records or len(records) > 100:
            raise ServiceError(500, "INVALID_DATASET", "Decoded dataset must contain 1 through 100 packet records.")
        summaries = [packet_summary(row) for row in records]
        numbers = [item.packet_no for item in summaries]
        if numbers != sorted(set(numbers)):
            raise ServiceError(500, "INVALID_DATASET", "Packet identifiers must be unique and ordered.")
        lengths = [item.length for item in summaries]
        # Decoder initializes length to zero before inspecting a packet. Zero
        # cannot establish whether length was actually measured for a bad row.
        total = sum(lengths) if all(value is not None and value > 0 for value in lengths) else None
        dataset_id = str(uuid4())
        metadata = DatasetMetadata(
            dataset_id=dataset_id, provenance=provenance.model_copy(deep=True),
            created_at=datetime.now(timezone.utc), packet_count=len(records),
            total_captured_bytes=total,
            protocol_summary=dict(Counter(item.protocol for item in summaries if item.protocol is not None)),
            source=source.model_copy(deep=True), serialized_result_bytes=len(result),
        )
        return StoredDataset(dataset_id, metadata.model_dump_json().encode("utf-8"), bytes(result))

    def publish(self, dataset: StoredDataset):
        """Called under the shared transaction lock by the capture worker."""
        with self.lock:
            if dataset.dataset_id in self._datasets:
                raise ServiceError(409, "DATASET_EXISTS", "An immutable dataset cannot be overwritten.")
            if len(dataset.records_json) > self.settings.dataset_max_result_bytes:
                raise ServiceError(503, "DATASET_RESULT_TOO_LARGE", "Serialized dataset exceeds the per-result byte limit.")
            if (len(self._datasets) >= self.settings.dataset_max_count
                    or self._total_bytes + dataset.size > self.settings.dataset_max_total_bytes):
                raise ServiceError(503, "DATASET_CAPACITY_EXCEEDED", "Dataset storage is full; existing datasets were preserved.")
            self._datasets[dataset.dataset_id] = dataset
            self._total_bytes += dataset.size

    def _get(self, dataset_id: str) -> StoredDataset:
        with self.lock:
            dataset = self._datasets.get(dataset_id)
            if dataset is None:
                raise ServiceError(404, "DATASET_NOT_FOUND", "Dataset does not exist in this API process.")
            return dataset

    def metadata(self, dataset_id: str) -> DatasetMetadata:
        return DatasetMetadata.model_validate_json(self._get(dataset_id).metadata_json)

    def records(self, dataset_id: str) -> list[dict]:
        """Independent decoder records for read-only analysis outside the lock."""
        return json.loads(self._get(dataset_id).records_json)

    def packets(self, dataset_id: str, offset: int = 0, limit: int = 50) -> PacketPage:
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 100:
            raise ServiceError(422, "INVALID_REQUEST", "Offset must be nonnegative and limit must be between 1 and 100.")
        records = json.loads(self._get(dataset_id).records_json)
        selected = records[offset:offset + limit]
        end = offset + len(selected)
        return PacketPage(dataset_id=dataset_id, offset=offset, limit=limit,
                          total_count=len(records), returned_count=len(selected),
                          next_offset=end if end < len(records) else None,
                          packets=[packet_summary(row) for row in selected])

    def packet(self, dataset_id: str, packet_no: int) -> PacketDetail:
        records = json.loads(self._get(dataset_id).records_json)
        row = next((row for row in records if row["packet_no"] == packet_no), None)
        if row is None:
            raise ServiceError(404, "PACKET_NOT_FOUND", "Packet number does not exist in this dataset.")
        # These values were already produced by inspect_packet via decode_packets.
        keys = ("network", "transport", "dns", "igmp", "payload_length", "payload_preview",
                "payload_hex", "payload_status", "payload_note", "payload_truncated", "warnings")
        inspection = {key: row.get(key) for key in keys}
        for key in ("network", "transport", "dns", "igmp"):
            inspection[key] = inspection[key] or None
        available = any(inspection[key] for key in ("network", "transport", "dns", "igmp")) or (
            inspection["payload_status"] in ("available", "empty", "likely_encrypted"))
        limitations = ["Stored decoder inspection only; original packets are not retained for reinspection.",
                       "Payload previews are limited by the existing inspector (256 bytes); no reassembly or TLS decryption."]
        if not available:
            limitations.append("Detailed protocol inspection is unavailable for this stored packet.")
        return PacketDetail(dataset_id=dataset_id, summary=packet_summary(row),
                            inspection=inspection, details_available=bool(available), limitations=limitations)

    def clear(self):
        """Shutdown cleanup only; no HTTP deletion or automatic success eviction."""
        with self.lock:
            self._datasets.clear()
            self._total_bytes = 0
