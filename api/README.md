# NetSleuth API — milestones 2.3 through 2.5

Run from the project root with the existing environment:

```powershell
.\.venv\Scripts\python.exe -m api.main
```

Default URL: `http://127.0.0.1:8001`; OpenAPI documentation: `/docs`.
Use exactly one API process/worker. In-memory jobs and the capture slot are
application-owned, not coordinated across processes or with Streamlit.
The API remains loopback-only. No authentication or remote deployment is provided.

## Capture lifecycle

1. Read `GET /api/v1/interfaces` and select an exact returned `name`.
2. Send `POST /api/v1/captures` with JSON:

   ```json
   {"interface": "<discovered interface name>", "duration_seconds": 10, "packet_limit": 100}
   ```

3. The response is HTTP 202 with a unique `job_id`, `queued` status and a
   `Location` header. Poll `GET /api/v1/captures/{job_id}` (for example once per
   second). The worker validates the discovered interface immediately before
   calling the unchanged passive capture helper.
4. States are `queued`, `running`, `completed`, or `failed`. Completed jobs have
   a real `dataset_id` and `result_available=true`. Failed jobs have no published
   dataset and contain a structured `error`. No packets received is an
   `EMPTY_CAPTURE` failure, not proof of working capture.

The hard API limits are 10 seconds, 100 packets, and one active job. Configuration
can lower those limits. Concurrent starts return HTTP 409. Request validation
errors return HTTP 422 with the common `error` envelope. Discovery/capture errors
after acceptance are reported in the failed job, rather than changing the earlier
HTTP 202 response.

There is no cancellation endpoint. The synchronous Scapy helper has no safe
external stop handle. Shutdown waits for it to return and then clears memory;
a stalled driver can delay shutdown beyond the requested sniff timeout. The
timeout bounds sniffing, not discovery, decoding, or total job wall time.
Health reports orchestration support separately from unverified hardware readiness.

## Dataset and packet retrieval

| Endpoint | Response |
| --- | --- |
| `GET /api/v1/datasets/{dataset_id}` | Provenance, creation time, packet count, captured byte total when known, protocol counts, source interface/label and capture bounds/times |
| `GET /api/v1/datasets/{dataset_id}/packets?offset=0&limit=50` | Normalized packet summaries, total/returned counts, and next offset |
| `GET /api/v1/datasets/{dataset_id}/packets/{packet_no}` | Packet summary plus stored network, transport, DNS, IGMP and payload inspection fields |

Offset is zero-based and nonnegative. Limit defaults to 50 and ranges from 1 to
100. Ordering follows the decoder's unique ascending packet numbers, not sorted
timestamps. Offsets beyond the end return an empty page and `next_offset=null`.
Unknown datasets or packet numbers return structured HTTP 404 errors. Invalid
pagination returns HTTP 422. Packet numbers are identifiers, not page offsets.

Packet summaries preserve numeric epoch timestamps, observed empty TCP flags,
addresses, ports, lengths, and protocol identity. Missing fields and decoder
sentinels are normalized to JSON null. Protocol counts use the decoder's displayed
protocol classification (for example, DNS is counted as DNS, even over TCP).
No traffic direction or active-connection count is inferred.

The existing decoder already invokes the packet inspector; retrieval does not
decode again. Dataset records retain that inspection output as immutable JSON
bytes. Raw Scapy packets are released after decoding. No raw PCAP export, deeper
reinspection, fragment reassembly, or TLS decryption is available. Payload previews
retain the existing 256-byte limit and the inspector's empty/unavailable/likely
encrypted labels. Details identify their source as `stored_decoder_output` and
explicitly state when no detailed inspection is available.

## Storage and consistency

Each application owns a thread-safe dataset repository. The repository and job
manager share a lock, so a dataset and its completed job status become visible
together. Only fully decoded, validated results are published. Returned models
are independent copies; stored records and metadata are immutable bytes.

Configuration uses validated integer environment variables:

| Variable | Default | Allowed range |
| --- | --- | --- |
| `NETSLEUTH_API_DATASET_MAX_COUNT` | 16 | 1–128 |
| `NETSLEUTH_API_DATASET_MAX_RESULT_BYTES` | 1048576 (1 MiB) | 1–16777216 |
| `NETSLEUTH_API_DATASET_MAX_TOTAL_BYTES` | 8388608 (8 MiB) | 1–134217728 |

The per-result limit counts UTF-8 serialized decoder records. The total limit
includes serialized records **and metadata**. These are serialized storage
budgets, not a process-RAM ceiling; decoding and response construction require
temporary Python objects. At most 100 packets enter a capture result.

The job registry separately retains at most 16 jobs. Old failed job metadata can
be reclaimed when full; successful jobs/datasets are never automatically evicted.
Consequently, this milestone accepts at most 16 successful captures per process,
even if the dataset count setting is higher. Storage exhaustion fails publication
with a structured error while preserving earlier datasets; a full job registry
rejects new starts. There is no dataset deletion endpoint in this milestone.

All datasets and jobs are lost on process restart. Restarting an already-running
API also discards its existing capture results; no disk migration or persistence
is performed. V1 dashboard state, project PCAP files, and benchmark artifacts are
not modified.

## Validation

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q api tests
```

API tests mock capture/discovery, use real decoder fixtures, and exercise loopback
HTTP plus concurrent repository/job access. They do not validate physical adapters
or Npcap hardware capture.

## Analytics and security (milestone 2.5)

All endpoints below are read-only and scoped to `/api/v1/datasets/{dataset_id}`.
They read independent copies of immutable decoder records. There is no cache,
additional retained analysis state, or change to capture/dataset limits.

| Suffix | Response fields |
| --- | --- |
| `/statistics` | `dataset_id`, `total_packets`, `total_bytes`, `unique_source_ips`, `unique_destination_ips`, `unique_ips`, `first_packet_timestamp`, `last_packet_timestamp`, `average_packet_size`, `protocol_counts`, `packets_with_known_length`, `packets_with_valid_timestamp` |
| `/protocols` | `dataset_id`, `total_packets`, `protocols`: entries with `protocol`, `packet_count`, `percentage`, `byte_count` |
| `/traffic?bucket_seconds=1` | `dataset_id`, `bucket_seconds`, `total_packets`, `omitted_packet_count`, `direction_note`, `buckets`: entries with `timestamp`, `packet_count`, `bytes`, `direction` |
| `/alerts` | `dataset_id`, `total_alerts`, `note`, `alerts`: entries with `dataset_id`, `alert_id`, `alert_type`, `severity`, `source`, `destination`, `reason`, `packet_count`, `packet_numbers`, `timestamp`, `first_seen`, `last_seen`, `evidence` |
| `/alerts/{alert_id}` | `dataset_id`, full `alert`, and supporting packet summaries in `packets` |

Statistics count valid observed IP addresses (canonical IPv4/IPv6 forms), not
connections. Invalid/missing addresses are ignored. First/last timestamps are
the earliest/latest usable numeric epoch seconds, not packet ordering. Unknown
lengths make byte totals and average packet size null instead of undercounting;
zero lengths are also treated as unavailable because zero is the decoder's
unmeasured default. Completeness counts expose partial measurements. Empty-input
calculations return zero counts and null averages/timestamps; this does not change
the existing prohibition on publishing empty captures.

Protocol categories use exactly one decoder display classification per packet.
DNS over TCP/UDP counts as DNS only, while ARP, IGMP, ICMPv6, OTHER and other
observed protocol names remain distinct. Missing classification uses an explicit
`Unknown` category so distribution counts still sum to the packet total.
Percentages are unrounded numeric values in the range 0–100. Protocol bytes are
null if any length in that category is unavailable.

Traffic timestamps are UTC epoch seconds at the start of each bucket. Intervals
are half-open and epoch-aligned: `[timestamp, timestamp + bucket_seconds)`.
`bucket_seconds` ranges from 1 to 3600. Only occupied buckets are returned, sorted
by timestamp; gaps are not filled, which keeps output bounded even for extreme
timestamp spans. Packets without usable timestamps are counted in
`omitted_packet_count`. Bucket bytes are null if a member's length is unknown.
Datasets do not snapshot local-interface IP addresses, so all buckets explicitly
report `direction="unknown"`. Private/public address ranges do not establish
direction. These are byte counts per interval, not precomputed throughput rates.

Security analysis calls `security.traffic_monitor.analyze_traffic()` unchanged,
with its default thresholds. It does not call the older capture-wide compatibility
port-scan detector or reimplement its rules. Alerts remain heuristic indicators,
not proof of attacks; zero alerts does not establish safety. The engine ignores
unusable endpoints/timestamps. Its UTC ISO timestamp strings, severity names
(`Informational`, `Medium`, `High`), reasons and original packet numbers are
preserved. Evidence includes destination ports, distinct-port count, window size,
threshold, observed span, truncation flag and flags counts.

Alert IDs are deterministic SHA-256 identifiers derived from dataset ID and the
full engine alert. Identical evidence in separate datasets has different IDs.
Detail evidence follows the engine's packet-number order and references only
packets in that dataset. Full packet inspection remains available via the packet
detail endpoint. Unknown datasets/alerts return structured HTTP 404; engine
failures return `SECURITY_ANALYSIS_FAILED` (HTTP 500), never an empty success.
Alerts are recomputed on reads and IDs may change after detection-engine changes.

## Existing React contract comparison (no frontend changes)

Compared against `frontend/src/types/index.ts`, `data/demo.ts`, and chart/KPI/
security components:

| Existing frontend contract | Actual API contract / integration work still needed |
| --- | --- |
| `Packet.id`, `timestamp`, `source`, `destination`, `sourcePort`, `destinationPort`, `flags` | Map `packet_no`, `timestamp_epoch_seconds`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `tcp_flags`. Format numeric epoch timestamps with an explicit timezone. |
| Packet addresses, timestamp, length and info required/non-null | API fields can be null when unavailable; show an honest missing-value state. |
| `Protocol = 'TCP' \| 'UDP' \| 'DNS' \| 'ICMP'` | Widen protocol handling for ARP, IGMP, ICMPv6, OTHER, Unknown and future names; packet summaries may have null protocol. |
| Demo flags `SYN` / `PSH, ACK` | Observed Scapy flags such as `S` / `PA`; empty string is a valid observed NULL-flags packet, distinct from null. |
| Donut entries `{name, value, color}`, hardcoded 120 packets / 4 protocols | Adapt `{protocol, packet_count, percentage, byte_count}` and envelope totals; assign display colors in the frontend. |
| `TrafficPoint {time, incoming, outgoing}` displayed as KiB/s | API provides epoch `timestamp`, aggregate `bytes`, `packet_count`, `direction="unknown"`. Display an aggregate series, format time, and derive KiB/s as bytes / bucket_seconds / 1024 only when bytes are known. Never populate both directions with invented values. |
| KPI values derived from demo imports; active connections hardcoded to 24 | Use statistics for packets/IPs/bytes (convert bytes to KiB). No supported active-connection metric exists; remove or label unavailable when integrating. |
| Security UI and `scanEvidence` are authored constants; no alert TypeScript model | Add a typed alert adapter, use severity/reason/timestamps/evidence from responses, and map detail `packets` to packet rows. |
| `NetworkNode` requires role, label, position and inferred local/remote nodes | These endpoints do not establish gateway roles, local-network membership, or 3D coordinates. Do not substitute demo topology as live evidence. |

No frontend API fetching, CORS changes, frontend build changes, or live hardware
retest is included in this milestone. Existing in-memory datasets are not migrated
into a new process; restarting an older API to load this code loses its datasets.
