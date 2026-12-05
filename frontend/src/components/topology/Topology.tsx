import { Component, lazy, Suspense, useState, type ReactNode } from 'react'
import { RotateCcw, Network } from 'lucide-react'
import { nodes } from '../../data/demo'
import { Panel } from '../dashboard/Panel'
const Scene = lazy(() => import('./TopologyScene'))
function supportsWebGL() { try { const canvas = document.createElement('canvas'); const gl = canvas.getContext('webgl2'); if (!gl) return false; gl.getExtension('WEBGL_lose_context')?.loseContext(); return true } catch { return false } }
export function TopologyFallback() { return <div className="topology-fallback" role="status">
<Network size={25} />
<strong>Network relationships</strong>
<p>3D is unavailable. The demo gateway connects these endpoints:</p>
<ul>{nodes.slice(1).map(n => <li key={n.id}>Gateway → {n.label} <code>{n.address}</code>
</li>)}</ul>
</div> }
class SceneBoundary extends Component<{ children: ReactNode }, { failed: boolean }> { state = { failed: false }; static getDerivedStateFromError() { return { failed: true } }; render() { return this.state.failed ? <TopologyFallback /> : this.props.children } }
export function Topology({ motion }: { motion: boolean }) {
  const [supported] = useState(supportsWebGL)
  const [reset, setReset] = useState(0)
  const [selected, setSelected] = useState(nodes[0])
  const [contextLost, setContextLost] = useState(false)
  return <Panel title="Network topology" subtitle="Demo relationships · 5 nodes / 4 links" action={<button className="text-button" onClick={() => { setReset(reset + 1); setSelected(nodes[0]); setContextLost(false) }}>
<RotateCcw size={13} />Reset view</button>}>
<div className="topology-body">
<div className="topology-canvas" aria-label="Interactive 3D network. Drag to rotate, scroll to zoom. Select a node using the endpoint buttons.">{supported && !contextLost ? <SceneBoundary key={reset}>
<Suspense fallback={<div className="loading" role="status">Loading network view…</div>}>
<Scene motion={motion} selected={selected.id} onSelect={setSelected} onContextLost={() => setContextLost(true)} />
</Suspense>
</SceneBoundary> : <TopologyFallback />}</div>
<div className="topology-detail">
<span className="eyebrow">SELECTED NODE</span>
<strong>{selected.label}</strong>
<code>{selected.address}</code>
<span>{selected.role}</span>
<div className="node-stat">
<b>{selected.packets}</b> demo packets</div>
<div className="node-buttons">{nodes.map(n => <button key={n.id} aria-pressed={selected.id === n.id} onClick={() => setSelected(n)}>{n.label}</button>)}</div>
</div>
</div>
<div className="panel-foot">
<span>
<span className="swatch teal" />Local network <span className="swatch blue" />Remote endpoint</span>
<span>Drag to rotate · Scroll to zoom</span>
</div>
</Panel>
}
