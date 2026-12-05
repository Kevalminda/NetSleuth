import { Activity, ArrowDownUp, Layers, Users } from 'lucide-react'
import { packets, totalBytes } from '../../data/demo'
export function KpiCards() {
  const cards = [{ label: 'Total Packets', value: packets.length.toLocaleString(), note: 'Across 4 protocols', icon: Layers }, { label: 'Active Connections', value: '24', note: 'Synthetic connection snapshot', icon: Activity }, { label: 'Unique Source IPs', value: new Set(packets.map(p => p.source)).size.toString(), note: 'Observed in demo packet set', icon: Users }, { label: 'Total Traffic', value: `${(totalBytes / 1024).toFixed(1)}`, unit: 'KiB', note: 'Captured packet bytes', icon: ArrowDownUp }]
  return <div className="kpi-grid">{cards.map(({ label, value, unit, note, icon: Icon }) => <section className="kpi-card" key={label}>
<div className="kpi-label">{label}<Icon size={17} />
</div>
<div className="kpi-value">{value}<span>{unit}</span>
</div>
<div className="kpi-note">
<span className="tiny-line" />{note}</div>
</section>)}</div>
}

