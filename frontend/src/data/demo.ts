import type { NetworkNode, Packet, Protocol, TrafficPoint } from '../types'
export const protocolColors: Record<Protocol, string> = { TCP: '#43c6ba', UDP: '#628db9', DNS: '#a7b9c9', ICMP: '#b9a87c' }
export const packets: Packet[] = Array.from({ length: 120 }, (_, i) => {
  const protocol: Protocol = i % 10 < 6 ? 'TCP' : i % 10 < 8 ? 'UDP' : i % 10 === 8 ? 'DNS' : 'ICMP'
  const scan = i >= 100 && i < 106
  return { id: i + 1, timestamp: `14:32:${String(Math.floor(i / 2)).padStart(2, '0')}.${i % 2 ? '500' : '000'}`, protocol,
    source: scan ? '192.0.2.44' : `192.0.2.${[10, 12, 18, 24][i % 4]}`, destination: protocol === 'DNS' ? '203.0.113.53' : '198.51.100.20',
    sourcePort: protocol === 'ICMP' ? null : 51000 + i, destinationPort: protocol === 'ICMP' ? null : scan ? [21, 22, 23, 25, 80, 443][i - 100] : protocol === 'DNS' ? 53 : protocol === 'TCP' ? 443 : 5353,
    length: protocol === 'TCP' ? 740 + i % 8 * 90 : protocol === 'UDP' ? 256 : protocol === 'DNS' ? 84 : 64,
    flags: protocol === 'TCP' ? scan ? 'SYN' : 'PSH, ACK' : null, info: scan ? 'Synthetic initial connection attempt' : protocol === 'DNS' ? 'Query A · example.test' : protocol === 'ICMP' ? 'Echo request' : 'Demonstration traffic' }
})
export const protocolData = (Object.keys(protocolColors) as Protocol[]).map(name => ({ name, value: packets.filter(p => p.protocol === name).length, color: protocolColors[name] }))
export const totalBytes = packets.reduce((sum, p) => sum + (p.length ?? 0), 0)
export const traffic: TrafficPoint[] = Array.from({ length: 12 }, (_, i) => ({ time: `14:32:${String(i * 5).padStart(2, '0')}`, incoming: [21, 28, 24, 40, 34, 52, 47, 63, 42, 49, 35, 44][i], outgoing: [12, 16, 13, 23, 18, 29, 24, 32, 23, 27, 18, 21][i] }))
export const nodes: NetworkNode[] = [
  { id: 'gateway', label: 'Gateway', address: '192.0.2.1', role: 'Local network', position: [0, 0, 0], packets: 120 },
  { id: 'web', label: 'Web service', address: '198.51.100.20', role: 'Remote endpoint', position: [2.7, .6, .2], packets: 108 },
  { id: 'dns', label: 'DNS resolver', address: '203.0.113.53', role: 'Remote endpoint', position: [-2.5, 1, -.4], packets: 12 },
  { id: 'client', label: 'Workstation', address: '192.0.2.10', role: 'Local client', position: [-1.9, -1.2, 1], packets: packets.filter(p => p.source === '192.0.2.10').length },
  { id: 'sensor', label: 'Sensor', address: '192.0.2.18', role: 'Local client', position: [1.2, -1.5, -1.4], packets: 29 },
]
export const scanEvidence = packets.filter(p => p.id >= 101 && p.id <= 106)

