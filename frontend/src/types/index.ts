export type Page = 'Overview' | 'Live Traffic' | 'Packets' | 'Security' | 'Settings'
export type Protocol = 'TCP' | 'UDP' | 'DNS' | 'ICMP'

export interface Packet {
  id: number
  timestamp: string
  protocol: Protocol
  source: string
  destination: string
  sourcePort: number | null
  destinationPort: number | null
  length: number
  flags: string | null
  info: string
}

export interface TrafficPoint {
  time: string
  incoming: number
  outgoing: number
}

export interface NetworkNode {
  id: string
  label: string
  address: string
  role: string
  position: [number, number, number]
  packets: number
}
