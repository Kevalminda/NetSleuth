import type { PacketSummary, Protocols, SecurityAlert, Statistics, Traffic } from './contracts.ts'
import type { Packet } from '../types/index.ts'

export const displayTime = (seconds: number | null) => {
  if (seconds === null || !Number.isFinite(seconds)) return 'Unavailable'
  const date = new Date(seconds * 1000)
  return Number.isNaN(date.valueOf()) ? 'Unavailable' : date.toISOString().replace('T', ' ').replace('Z', ' UTC')
}
export const packetAdapter = (p: PacketSummary): Packet => ({ id: p.packet_no, timestamp: displayTime(p.timestamp_epoch_seconds), protocol: p.protocol,
  source: p.src_ip, destination: p.dst_ip, sourcePort: p.src_port, destinationPort: p.dst_port, length: p.length, flags: p.tcp_flags, info: p.info })
const colors: Record<string, string> = { TCP: '#43c6ba', UDP: '#628db9', DNS: '#a7b9c9', ICMP: '#b9a87c', ICMPv6: '#b9a87c', ARP: '#9d94b8', IGMP: '#8da798' }
export const protocolAdapter = (data: Protocols) => data.protocols.map(p => ({ name: p.protocol, value: p.packet_count, percentage: p.percentage, color: colors[p.protocol] ?? '#8e9faa' }))
export const trafficAdapter = (data: Traffic) => data.buckets.map(p => ({ time: displayTime(p.timestamp), timestamp: p.timestamp, packets: p.packet_count,
  kibPerSecond: p.bytes === null ? null : p.bytes / data.bucket_seconds / 1024, direction: p.direction }))
export const statisticsAdapter = (data: Statistics) => [
  { label: 'Total Packets', value: data.total_packets.toLocaleString(), note: 'Observed in this dataset' },
  { label: 'Active Connections', value: 'Unavailable', note: 'Not established by packet counts' },
  { label: 'Unique Source IPs', value: data.unique_source_ips.toLocaleString(), note: 'Valid observed source addresses' },
  { label: 'Total Traffic', value: data.total_bytes === null ? 'Unavailable' : `${(data.total_bytes / 1024).toFixed(1)} KiB`, note: 'Captured packet bytes' },
]
export const alertAdapter = (a: SecurityAlert) => ({ ...a, id: a.alert_id, title: a.alert_type.replaceAll('_', ' '), packetNumbers: a.packet_numbers,
  firstSeen: a.first_seen, lastSeen: a.last_seen, destinationPorts: a.evidence.destination_ports })
