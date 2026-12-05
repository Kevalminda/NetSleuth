import { useState } from 'react'
import { PacketTable } from '../components/packets/PacketTable'
import { TrafficChart } from '../components/charts/DashboardCharts'
import { Panel } from '../components/dashboard/Panel'
import { scanEvidence } from '../data/demo'
import type { Page } from '../types'
export function Workspace({ page, motion, setMotion }: { page: Page; motion: boolean; setMotion: (value: boolean) => void }) {
  const [saved, setSaved] = useState(false)
  return <>
<div className="page-heading">
<div>
<div className="eyebrow">DEMO WORKSPACE</div>
<h1>{page}</h1>
<p>{page === 'Packets' ? 'Explore the demonstration packet dataset.' : page === 'Security' ? 'Review synthetic indicators with traceable packet evidence.' : page === 'Settings' ? 'Presentation preferences for this demo session.' : 'Inspect synthetic throughput. No capture interface is connected.'}</p>
</div>
<span className="demo-badge">DEMO ONLY</span>
</div>
    {page === 'Packets' && <PacketTable />}
    {page === 'Live Traffic' && <>
<div className="demo-notice">Live capture is not connected. The chart below is a fixed demonstration series, not current network activity.</div>
<TrafficChart />
<div className="section-gap">
<PacketTable compact />
</div>
</>}
    {page === 'Security' && <>
<Panel title="Possible port scan" subtitle="Synthetic example · heuristic indicator" action={<span className="severity">MEDIUM</span>}>
<div className="security-evidence">
<p>Six initial TCP SYN packets reached six distinct destination ports within 2.5 seconds. Retransmissions or legitimate services can produce similar patterns; this does not prove an attack.</p>
<dl>
<div>
<dt>Source</dt>
<dd>192.0.2.44</dd>
</div>
<div>
<dt>Destination</dt>
<dd>198.51.100.20</dd>
</div>
<div>
<dt>Evidence window (UTC)</dt>
<dd>14:32:50.000 – 14:32:52.500</dd>
</div>
<div>
<dt>Destination ports</dt>
<dd>21, 22, 23, 25, 80, 443</dd>
</div>
<div>
<dt>Supporting packets</dt>
<dd>#101–#106 · 6 packets</dd>
</div>
<div>
<dt>Detection source</dt>
<dd>Authored DEMO fixture · no live analysis</dd>
</div>
</dl>
</div>
</Panel>
<div className="section-gap">
<PacketTable data={scanEvidence} />
</div>
</>}
    {page === 'Settings' && <Panel title="Workspace preferences" subtitle="Changes apply to this browser session">
<div className="settings-content">
<label className="setting-row">
<span>
<strong>Subtle topology motion</strong>
<small>Animate node orientation. Turn off to reduce GPU usage.</small>
</span>
<input type="checkbox" checked={motion} onChange={e => { setMotion(e.target.checked); setSaved(true) }} />
</label>{saved && <p role="status" className="success">Preference applied for this session.</p>}<div className="setting-row">
<span>
<strong>Data source</strong>
<small>Built-in, synthetic demonstration fixtures</small>
</span>
<span className="demo-badge">DEMO</span>
</div>
<div className="setting-row">
<span>
<strong>Backend connection</strong>
<small>No API calls, packet capture or live interface access.</small>
</span>
<span className="quiet-label">Not connected</span>
</div>
<p className="quiet-label">Times are displayed in UTC. Addresses use documentation ranges. Refreshing resets presentation preferences.</p>
</div>
</Panel>}
  </>
}
