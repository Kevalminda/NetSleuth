import { ArrowUpRight, ShieldCheck, Clock3 } from 'lucide-react'
import { KpiCards } from '../components/dashboard/KpiCards'
import { ProtocolChart, TrafficChart } from '../components/charts/DashboardCharts'
import { Topology } from '../components/topology/Topology'
import { PacketTable } from '../components/packets/PacketTable'
import { Panel } from '../components/dashboard/Panel'
export function Overview({ motion }: { motion: boolean }) { return <>
<div className="page-heading">
<div>
<div className="eyebrow">NETWORK OPERATIONS</div>
<h1>Network overview</h1>
<p>A clear view of your network, from traffic to threats.</p>
</div>
<div className="snapshot">
<Clock3 size={14} />
<span>Demo snapshot<strong>05 Dec 2026 · 14:32 UTC</strong>
</span>
</div>
</div>
<div className="demo-notice">
<span className="demo-badge">DEMO</span>Explore a synthetic network snapshot. No live traffic is connected.</div>
<KpiCards />
<div className="chart-grid">
<TrafficChart />
<ProtocolChart />
</div>
<div className="network-grid">
<Topology motion={motion} />
<Panel title="Security overview" subtitle="Synthetic monitoring indicators">
<div className="security-summary">
<span className="security-icon">
<ShieldCheck size={26} />
</span>
<div>
<strong>1 review item</strong>
<p>Heuristic indicator · not a confirmed attack</p>
</div>
</div>
<div className="alert-preview">
<span className="severity">MEDIUM</span>
<span className="quiet-label">14:32:52 UTC</span>
<h3>Possible port scan</h3>
<p>6 initial SYN attempts to distinct ports on one destination.</p>
<code>192.0.2.44 → 198.51.100.20</code>
<a href="#security" className="text-link">Review packet evidence <ArrowUpRight size={14} />
</a>
</div>
<div className="security-counts">
<span>
<b>0</b>High</span>
<span>
<b>1</b>Medium</span>
<span>
<b>0</b>Informational</span>
</div>
</Panel>
</div>
<PacketTable compact />
</> }
