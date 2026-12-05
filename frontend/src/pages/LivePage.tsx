import { useEffect, useState } from 'react'
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useSession } from '../api/Session'
import { message, request } from '../api/client'
import { alertAdapter, packetAdapter, protocolAdapter, statisticsAdapter, trafficAdapter } from '../api/adapters'
import type { AlertDetail, PacketPage } from '../api/contracts'
import type { Page } from '../types'
import { Panel } from '../components/dashboard/Panel'
import { CaptureControls } from '../components/dashboard/CaptureControls'
import { PacketTable } from '../components/packets/PacketTable'

function useRemote<T>(path: string) {
  const [state, setState] = useState<{ path: string; attempt: number; data?: T; error?: string }>({ path: '', attempt: -1 })
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    request<T>(path, { signal: controller.signal }).then(data => { if (!controller.signal.aborted) setState({ path, attempt, data }) })
      .catch(error => { if (!controller.signal.aborted) setState({ path, attempt, error: message(error) }) })
    return () => controller.abort()
  }, [path, attempt])
  return { ...(state.path === path && state.attempt === attempt ? state : {}), retry: () => setAttempt(value => value + 1) }
}

function LivePackets({ datasetId, compact = false, total }: { datasetId: string; compact?: boolean; total: number }) {
  const size = compact ? 6 : 12
  const [offset, setOffset] = useState(compact ? Math.max(0, total - size) : 0)
  const state = useRemote<PacketPage>(`/datasets/${encodeURIComponent(datasetId)}/packets?offset=${offset}&limit=${size}`)
  if (state.error) return <Panel title="Packets"><p role="alert">{state.error}</p><button onClick={state.retry}>Retry packets</button></Panel>
  if (!state.data) return <Panel title="Packets"><p role="status">Loading packet page…</p></Panel>
  return <>
    <PacketTable key={`${datasetId}:${offset}`} compact={compact} datasetId={datasetId} data={state.data.packets.map(packetAdapter)} />
    {!compact && <div className="table-footer"><span>Server page · {state.data.total_count} packets total · filters apply to this page</span><div>
      <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - size))}>Previous server page</button>
      <span>{Math.floor(offset / size) + 1}</span><button disabled={state.data.next_offset === null} onClick={() => setOffset(state.data!.next_offset!)}>Next server page</button>
    </div></div>}
  </>
}

const tooltip = { background: '#222c35', border: '1px solid #40515f', color: '#e5edf3' }
function LiveCharts({ trafficOnly = false }: { trafficOnly?: boolean }) {
  const { snapshot } = useSession()
  if (!snapshot) return null
  const protocols = protocolAdapter(snapshot.protocols)
  const traffic = trafficAdapter(snapshot.traffic)
  return <div className={trafficOnly ? '' : 'chart-grid'}>
    <Panel title="Traffic analytics" subtitle="Aggregate captured traffic · KiB/s · direction unknown">
      {traffic.length ? <div className="traffic-chart"><ResponsiveContainer width="100%" height={220}><AreaChart data={traffic} margin={{ left: 0, right: 20 }}>
        <CartesianGrid stroke="#2c363e" vertical={false} /><XAxis dataKey="time" tickFormatter={value => String(value).split(' ')[1] ?? value} tick={{ fill: '#8e9faa', fontSize: 10 }} minTickGap={30} /><YAxis tick={{ fill: '#8e9faa', fontSize: 10 }} />
        <Tooltip contentStyle={tooltip} formatter={value => [value == null ? 'Unavailable' : `${Number(value).toFixed(3)} KiB/s`, 'Aggregate']} />
        <Area type="stepAfter" dataKey="kibPerSecond" stroke="#43c6ba" fill="#43c6ba" fillOpacity={.08} isAnimationActive={false} connectNulls={false} dot={{ r: 2 }} />
      </AreaChart></ResponsiveContainer></div> : <p className="empty-state">No timestamped traffic buckets available.</p>}
      <p className="panel-foot">{snapshot.traffic.direction_note} {snapshot.traffic.omitted_packet_count} packets omitted for unavailable timestamps. Occupied buckets only; gaps are not zero-filled.</p>
    </Panel>
    {!trafficOnly && <Panel title="Protocol distribution" subtitle="One classification per packet" action={<span>{snapshot.protocols.total_packets} packets</span>}>
      {protocols.length ? <div className="protocol-body"><div className="donut"><ResponsiveContainer width="100%" height={210}><PieChart>
        <Tooltip contentStyle={tooltip} /><Pie data={protocols} nameKey="name" dataKey="value" innerRadius={60} outerRadius={80} isAnimationActive={false}>{protocols.map(item => <Cell key={item.name} fill={item.color} />)}</Pie>
      </PieChart></ResponsiveContainer></div><ul className="chart-legend">{protocols.map(item => <li key={item.name}><span className="swatch" style={{ background: item.color }} /><strong>{item.name}</strong><span>{item.value}</span><b>{item.percentage.toFixed(1)}%</b></li>)}</ul></div> : <p className="empty-state">No protocol observations available.</p>}
    </Panel>}
  </div>
}

function Evidence({ datasetId, alertId }: { datasetId: string; alertId: string }) {
  const state = useRemote<AlertDetail>(`/datasets/${encodeURIComponent(datasetId)}/alerts/${encodeURIComponent(alertId)}`)
  if (state.error) return <div role="alert">{state.error}<button onClick={state.retry}>Retry evidence</button></div>
  if (!state.data) return <p role="status">Loading supporting packets…</p>
  return <><p>{state.data.alert.evidence.evidence_truncated ? 'Evidence is truncated.' : 'All supporting packet references returned.'}</p><pre className="evidence-json">{JSON.stringify(state.data.alert.evidence, null, 2)}</pre><PacketTable datasetId={datasetId} data={state.data.packets.map(packetAdapter)} /></>
}

function LiveSecurity({ compact = false }: { compact?: boolean }) {
  const { snapshot } = useSession()
  const [selected, setSelected] = useState<string | null>(null)
  if (!snapshot) return null
  const alerts = snapshot.alerts.alerts.map(alertAdapter)
  return <Panel title="Security monitoring" subtitle={`${alerts.length} heuristic indicators · not confirmed attacks`}>
    <p>{snapshot.alerts.note}</p>
    {!alerts.length && <div className="empty-state">No heuristic alerts reported. This does not establish that the traffic is safe.</div>}
    {(compact ? alerts.slice(0, 2) : alerts).map(alert => <article className="alert-preview" key={alert.id}>
      <span className="severity" data-severity={alert.severity}>{alert.severity}</span><h3>{alert.title}</h3><p>{alert.reason}</p>
      <code className="wrap-text">{alert.source} → {alert.destination}</code><p>{alert.firstSeen} – {alert.lastSeen}</p>
      <p>{alert.packet_count} supporting packets · Ports: {alert.destinationPorts.join(', ') || 'Unavailable'}</p>
      <p className="wrap-text">Packet numbers: {alert.packetNumbers.join(', ')}</p>
      {compact ? <a href="#security">Review evidence</a> : <button onClick={() => setSelected(selected === alert.id ? null : alert.id)}>{selected === alert.id ? 'Close evidence' : 'Inspect evidence'}</button>}
      {!compact && selected === alert.id && <Evidence key={alert.id} datasetId={snapshot.dataset.dataset_id} alertId={alert.id} />}
    </article>)}
  </Panel>
}

export function LivePage({ page }: { page: Page }) {
  const session = useSession()
  const { snapshot } = session
  return <>
    <div className="page-heading"><div><div className="eyebrow">API WORKSPACE</div><h1>{page === 'Overview' ? 'Network overview' : page}</h1><p>Observed packet data · no silent demo fallback</p></div></div>
    {session.loading && <p role="status">Loading dataset and analytics… {snapshot ? 'Previous dataset remains displayed until the new dataset loads.' : ''}</p>}
    {session.error && <div className="api-error" role="alert">{session.error}{snapshot && <p>Still displaying the previously loaded dataset below.</p>}</div>}
    {snapshot && <div className="demo-notice wrap-text">{snapshot.dataset.provenance.kind} · {snapshot.dataset.dataset_id} · {snapshot.dataset.source.interface_label} · Captured snapshot, not streaming</div>}
    {(page === 'Settings' || page === 'Live Traffic' || !snapshot) && <CaptureControls />}
    {!snapshot && <div className="empty-state">No API dataset loaded. Start a bounded capture or enter an existing dataset ID. DEMO is available only through the data-source selector.</div>}
    {snapshot && page === 'Overview' && <>
      <div className="kpi-grid">{statisticsAdapter(snapshot.statistics).map(card => <section className="kpi-card" key={card.label}><div className="kpi-label">{card.label}</div><div className="kpi-value">{card.value}</div><div className="kpi-note">{card.note}</div></section>)}</div>
      <LiveCharts /><div className="network-grid"><Panel title="Network topology" subtitle="Relationship roles unavailable"><div className="empty-state">This dataset does not establish a gateway or local/remote roles. Interactive 3D demonstration topology remains available in explicit DEMO mode.</div></Panel><LiveSecurity compact /></div>
      <LivePackets datasetId={snapshot.dataset.dataset_id} total={snapshot.dataset.packet_count} compact />
    </>}
    {snapshot && page === 'Live Traffic' && <div className="section-gap"><LiveCharts trafficOnly /><LivePackets datasetId={snapshot.dataset.dataset_id} total={snapshot.dataset.packet_count} compact /></div>}
    {snapshot && page === 'Packets' && <LivePackets datasetId={snapshot.dataset.dataset_id} total={snapshot.dataset.packet_count} />}
    {snapshot && page === 'Security' && <LiveSecurity />}
  </>
}
