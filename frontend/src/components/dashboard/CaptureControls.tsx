import { useEffect, useState } from 'react'
import { useSession } from '../../api/Session'
import { API_BASE } from '../../api/client'
import { Panel } from './Panel'

export function CaptureControls() {
  const session = useSession()
  const [selected, setSelected] = useState('')
  const [duration, setDuration] = useState(10)
  const [limit, setLimit] = useState(100)
  const [datasetId, setDatasetId] = useState('')
  const refresh = session.refresh
  useEffect(() => { void refresh() }, [refresh])
  const durationMax = Math.min(10, session.health?.capture.limits.max_duration_seconds ?? 10)
  const packetMax = Math.min(100, session.health?.capture.limits.max_packets ?? 100)
  const defaultInterface = session.interfaces.find(item => item.is_default)?.name ?? ''
  const interfaceId = session.interfaces.some(item => item.name === selected) ? selected : defaultInterface
  return <Panel title="Capture & connection" subtitle="Passive capture · no early cancellation">
    <div className="settings-content">
      <p role="status">{session.connection}</p><code className="wrap-text">{API_BASE}</code>
      <button onClick={() => void session.refresh()} disabled={session.busy}>Refresh connection & interfaces</button>
      <form className="capture-form" onSubmit={e => { e.preventDefault(); void session.capture({ interface: interfaceId, duration_seconds: Math.min(duration, durationMax), packet_limit: Math.min(limit, packetMax) }) }}>
        <label>Network interface<select aria-label="Network interface" value={interfaceId} disabled={session.busy} onChange={e => setSelected(e.target.value)}>
          <option value="">Select an interface</option>{session.interfaces.map(item => <option key={item.name} value={item.name}>{item.display_label}{item.is_default ? ' · default' : ''}</option>)}
        </select></label>
        <label>Duration (seconds)<input aria-label="Capture duration" type="number" min={1} max={durationMax} step={1} required value={Math.min(duration, durationMax)} disabled={session.busy} onChange={e => setDuration(Number(e.target.value))} /></label>
        <label>Packet limit<input aria-label="Capture packet limit" type="number" min={1} max={packetMax} step={1} required value={Math.min(limit, packetMax)} disabled={session.busy} onChange={e => setLimit(Number(e.target.value))} /></label>
        <button type="submit" disabled={session.busy || !session.health || !interfaceId}>{session.busy ? 'Capture in progress…' : 'Start passive capture'}</button>
      </form>
      {session.job && <p role="status">Job {session.job.job_id}: {session.job.state} · Received: {session.job.captured_packets ?? 'not yet known'} packets</p>}
      {session.pollError && <div role="alert">Status unavailable: {session.pollError}<button onClick={session.resumePolling}>Retry job status</button></div>}
      <form className="capture-form" onSubmit={e => { e.preventDefault(); void session.load(datasetId) }}>
        <label>Existing dataset ID<input aria-label="Dataset ID" value={datasetId} onChange={e => setDatasetId(e.target.value)} required /></label>
        <button disabled={session.loading || session.busy || !datasetId.trim()}>Load dataset</button>
      </form>
      <small>Datasets are snapshots, not a stream. API restart clears in-memory datasets. API availability does not prove Npcap capture readiness.</small>
    </div>
  </Panel>
}
