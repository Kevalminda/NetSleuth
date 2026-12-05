export type Page = 'Overview' | 'Live Traffic' | 'Packets' | 'Security' | 'Settings'
export type Protocol = string

export interface Packet {
  id: number
  timestamp: string
  protocol: Protocol | null
  source: string | null
  destination: string | null
  sourcePort: number | null
  destinationPort: number | null
  length: number | null
  flags: string | null
  info: string | null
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
