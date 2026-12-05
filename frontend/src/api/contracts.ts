export interface ApiErrorBody { code: string; message: string; suggested_action?: string | null }
export interface Health { status: string; api_version: string; capture: { readiness: string; stop_supported: boolean; limits: { max_duration_seconds: number; max_packets: number } } }
export interface NetworkInterface { name: string; display_label: string; is_default: boolean }
export interface Dataset { dataset_id: string; created_at: string; packet_count: number; provenance: { kind: 'live_capture' | 'simulation' | 'pcap_upload'; synthetic: boolean | null }; source: { interface: string; interface_label: string } }
export interface CaptureRequest { interface: string; duration_seconds: number; packet_limit: number }
export interface CaptureJob { job_id: string; state: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'; dataset_id: string | null; captured_packets: number | null; error: ApiErrorBody | null; cancellation_supported: boolean }
export interface PacketSummary { packet_no: number; timestamp_epoch_seconds: number | null; protocol: string | null; src_ip: string | null; dst_ip: string | null; src_port: number | null; dst_port: number | null; length: number | null; tcp_flags: string | null; info: string | null; warnings: string[] }
export interface PacketPage { dataset_id: string; offset: number; limit: number; total_count: number; returned_count: number; next_offset: number | null; packets: PacketSummary[] }
export interface PacketDetail { summary: PacketSummary; inspection: Record<string, unknown>; details_available: boolean; limitations: string[] }
export interface Statistics { total_packets: number; total_bytes: number | null; unique_source_ips: number; unique_destination_ips: number; unique_ips: number; first_packet_timestamp: number | null; last_packet_timestamp: number | null; average_packet_size: number | null; protocol_counts: Record<string, number> }
export interface Protocols { total_packets: number; protocols: { protocol: string; packet_count: number; percentage: number; byte_count: number | null }[] }
export interface Traffic { bucket_seconds: number; omitted_packet_count: number; direction_note: string; buckets: { timestamp: number; packet_count: number; bytes: number | null; direction: string }[] }
export interface SecurityAlert { dataset_id: string; alert_id: string; alert_type: string; severity: 'Informational' | 'Medium' | 'High'; source: string; destination: string; reason: string; packet_count: number; packet_numbers: number[]; timestamp: string; first_seen: string; last_seen: string; evidence: { destination_ports: number[]; window_seconds: number; threshold: number; observed_span_seconds: number; evidence_truncated: boolean; flags_counts: Record<string, number> } }
export interface Alerts { total_alerts: number; note: string; alerts: SecurityAlert[] }
export interface AlertDetail { dataset_id: string; alert: SecurityAlert; packets: PacketSummary[] }
