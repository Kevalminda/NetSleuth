import { useState } from 'react'
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { protocolData, traffic } from '../../data/demo'
import { Panel } from '../dashboard/Panel'
const tooltipStyle = { background: '#222c35', border: '1px solid #40515f', borderRadius: 8, color: '#e5edf3', fontSize: 12 }
export function ProtocolChart() {
  const [hover, setHover] = useState<string | null>(null)
  return <Panel title="Protocol distribution" subtitle="Share of captured packets" action={<span className="quiet-label">120 packets</span>}>
<div className="protocol-body">
<div className="donut">
<ResponsiveContainer width="100%" height={190}>
<PieChart>
<Tooltip contentStyle={tooltipStyle} itemStyle={{ color: '#e5edf3' }} formatter={(value) => [`${value} packets`, 'Count']} />
<Pie data={protocolData} dataKey="value" nameKey="name" innerRadius={60} outerRadius={78} paddingAngle={4} stroke="none" isAnimationActive={false} onMouseEnter={(_, i) => setHover(protocolData[i].name)} onMouseLeave={() => setHover(null)}>{protocolData.map(p => <Cell key={p.name} fill={p.color} opacity={hover && hover !== p.name ? .35 : 1} />)}</Pie>
</PieChart>
</ResponsiveContainer>
<div className="donut-center">
<strong>{hover ?? '4'}</strong>
<span>{hover ? 'PROTOCOL' : 'PROTOCOLS'}</span>
</div>
</div>
<ul className="chart-legend">{protocolData.map(p => <li key={p.name} onMouseEnter={() => setHover(p.name)} onMouseLeave={() => setHover(null)}>
<span className="swatch" style={{ background: p.color }} />
<strong>{p.name}</strong>
<span>{p.value}</span>
<b>{Math.round(p.value / 120 * 100)}%</b>
</li>)}</ul>
</div>
</Panel>
}
export function TrafficChart() {
  const [range, setRange] = useState('60')
  const [incoming, setIncoming] = useState(true)
  const [outgoing, setOutgoing] = useState(true)
  return <Panel title="Traffic analytics" subtitle="Synthetic throughput · KiB/s" action={<select aria-label="Traffic time range" value={range} onChange={e => setRange(e.target.value)}>
<option value="60">Last 60 seconds</option>
<option value="30">Last 30 seconds</option>
</select>}>
<div className="traffic-legend">
<button aria-pressed={incoming} onClick={() => setIncoming(!incoming)} className={!incoming ? 'muted' : ''}>
<span className="swatch teal" />Incoming</button>
<button aria-pressed={outgoing} onClick={() => setOutgoing(!outgoing)} className={!outgoing ? 'muted' : ''}>
<span className="swatch blue" />Outgoing</button>
</div>
<div className="traffic-chart">
<ResponsiveContainer width="100%" height={185}>
<AreaChart data={range === '60' ? traffic : traffic.slice(6)} margin={{ top: 10, right: 12, bottom: 0, left: -22 }}>
<CartesianGrid stroke="#2c363e" vertical={false} strokeDasharray="3 4" />
<XAxis dataKey="time" tick={{ fill: '#8e9faa', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={30} />
<YAxis tick={{ fill: '#8e9faa', fontSize: 10 }} axisLine={false} tickLine={false} />
<Tooltip contentStyle={tooltipStyle} formatter={(v, name) => [`${v} KiB/s`, name]} />{incoming && <Area type="monotone" dataKey="incoming" name="Incoming" stroke="#43c6ba" fill="#43c6ba" fillOpacity={.08} strokeWidth={2} isAnimationActive={false} />}{outgoing && <Area type="monotone" dataKey="outgoing" name="Outgoing" stroke="#628db9" fill="#628db9" fillOpacity={.03} strokeWidth={2} isAnimationActive={false} />}</AreaChart>
</ResponsiveContainer>
</div>{!incoming && !outgoing && <p className="chart-empty" role="status">Select a series above to display traffic.</p>}</Panel>
}

