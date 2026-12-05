import { useEffect, useMemo, useState } from 'react'
import { api, message } from '../../api/client'
import type { PacketDetail } from '../../api/contracts'
import { Search, ChevronLeft, ChevronRight, X } from 'lucide-react'
import { packets, protocolColors } from '../../data/demo'
import type { Packet } from '../../types'
import { Panel } from '../dashboard/Panel'
export function PacketTable({ compact = false, data = packets, datasetId }: { compact?: boolean; data?: Packet[]; datasetId?: string }) {
  const [detail, setDetail] = useState<PacketDetail | null>(null)
  const [detailError, setDetailError] = useState('')
  const [query, setQuery] = useState(''); const [protocol, setProtocol] = useState('All'); const [page, setPage] = useState(0); const [selected, setSelected] = useState<Packet | null>(null)
  const size = compact ? 6 : 12
  useEffect(() => {
    if (!datasetId || !selected) return
    const controller = new AbortController()
    api.packet(datasetId, selected.id, controller.signal).then(result => { if (!controller.signal.aborted) setDetail(result) }).catch(e => { if (!controller.signal.aborted) setDetailError(message(e)) })
    return () => controller.abort()
  }, [datasetId, selected])
  const filtered = useMemo(() => {
    const result = data.filter(packet =>
      (protocol === 'All' || packet.protocol === protocol) &&
      Object.values(packet).join(' ').toLowerCase().includes(query.toLowerCase().trim()),
    )
    return compact ? result.sort((a, b) => b.id - a.id) : result
  }, [data, query, protocol, compact])
  const count = Math.max(1, Math.ceil(filtered.length / size)); const current = Math.min(page, count - 1)
  return <Panel title={compact ? 'Recent packet activity' : 'Packet explorer'} subtitle={datasetId ? 'API packets · search/filter current loaded page · UTC' : 'Synthetic packets · 05 Dec 2026 · UTC'} action={compact ? <a className="text-link" href="#packets">View all packets <ChevronRight size={13} />
</a> : <span className="demo-badge">{datasetId ? 'API DATA' : 'DEMO DATA'}</span>}>
<div className="table-tools">
<label className="search">
<Search size={15} />
<input aria-label="Search packets" placeholder="Search IP, port, protocol or packet…" value={query} onChange={e => { setQuery(e.target.value); setPage(0); setSelected(null) }} />{query && <button className="icon-button" aria-label="Clear search" onClick={() => { setQuery(''); setPage(0) }}>
<X size={14} />
</button>}</label>
<select aria-label="Filter packet protocol" value={protocol} onChange={e => { setProtocol(e.target.value); setPage(0); setSelected(null) }}>{['All', ...new Set(data.map(p => p.protocol).filter((p): p is string => p !== null))].map(p => <option key={p} value={p}>{p === 'All' ? 'All protocols' : p}</option>)}</select>
<span className="quiet-label" aria-live="polite">{filtered.length} packets</span>
</div>
    <div className="table-scroll">
<table>
<caption className="sr-only">{datasetId ? 'API' : 'Demo'} packets. Select a packet number to view its details.</caption>
<thead>
<tr>{['No.', 'Timestamp', 'Protocol', 'Source IP', 'Destination IP', 'Src port', 'Dst port', 'Length', 'Flags'].map(h => <th key={h}>{h}</th>)}</tr>
</thead>
<tbody>{filtered.slice(current * size, (current + 1) * size).map(p => <tr key={p.id} className={selected?.id === p.id ? 'selected-row' : ''}>
<td>
<button className="packet-link" aria-label={`Inspect packet ${p.id}`} onClick={() => { if (selected?.id !== p.id || detailError) { setSelected({ ...p }); setDetail(null); setDetailError('') } }}>#{String(p.id).padStart(3, '0')}</button>
</td>
<td>{p.timestamp}</td>
<td>
<span className="protocol-tag" style={{ color: protocolColors[p.protocol ?? ''] ?? '#a7b9c9' }}>{p.protocol ?? 'Unavailable'}</span>
</td>
<td>{p.source ?? 'Unavailable'}</td>
<td>{p.destination ?? 'Unavailable'}</td>
<td>{p.sourcePort ?? '—'}</td>
<td>{p.destinationPort ?? '—'}</td>
<td>{p.length === null ? 'Unavailable' : `${p.length} B`}</td>
<td className="flags">{p.flags === '' ? 'NULL flags' : p.flags ?? '—'}</td>
</tr>)}</tbody>
</table>{!filtered.length && <div className="empty-state">
<Search size={24} />
<strong>No matching packets</strong>
<p>Try a different IP address, port or protocol.</p>
<button onClick={() => { setQuery(''); setProtocol('All'); setPage(0) }}>Reset filters</button>
</div>}</div>
    <div className="table-footer">
<span>{filtered.length ? `${current * size + 1}–${Math.min((current + 1) * size, filtered.length)} of ${filtered.length}` : '0'} packets</span>
<div>
<button className="icon-button" aria-label="Previous packet page" disabled={current === 0} onClick={() => setPage(current - 1)}>
<ChevronLeft size={16} />
</button>
<span>{current + 1} / {count}</span>
<button className="icon-button" aria-label="Next packet page" disabled={current === count - 1} onClick={() => setPage(current + 1)}>
<ChevronRight size={16} />
</button>
</div>
</div>
    {selected && <div className="packet-detail" role="region" aria-label="Selected packet details">
<div>
<strong>Packet #{selected.id} <span className="demo-badge">{datasetId ? 'API DATA' : 'DEMO'}</span>
</strong>
<button className="icon-button" aria-label="Close packet details" onClick={() => setSelected(null)}>
<X size={16} />
</button>
</div>
<p>{selected.info}</p>
<code>{selected.source ?? 'Unavailable'}:{selected.sourcePort ?? 'Unavailable'} → {selected.destination ?? 'Unavailable'}:{selected.destinationPort ?? 'Unavailable'}</code>
<p>{selected.timestamp} · {selected.protocol ?? 'Unavailable'} · {selected.length === null ? 'Length unavailable' : `${selected.length} bytes`} · Flags: {selected.flags === '' ? 'NULL flags' : selected.flags ?? 'Unavailable'}</p>
{!datasetId ? <small>Payload unavailable: this frontend fixture contains packet metadata only.</small> : detailError ? <p role="alert">{detailError}</p> : !detail ? <p role="status">Loading inspection…</p> : <>
<p>{String(detail.inspection.payload_status ?? 'unavailable')}: {String(detail.inspection.payload_note ?? 'No payload information available.')}</p>
<h4>Readable payload</h4><pre>{String(detail.inspection.payload_preview ?? '') || 'No readable payload available'}</pre>
<h4>Hexadecimal payload</h4><pre>{String(detail.inspection.payload_hex ?? '') || 'No payload bytes available'}</pre>
<h4>Protocol inspection</h4><pre>{JSON.stringify(detail.inspection, null, 2)}</pre>
{detail.limitations.map(note => <p key={note}>{note}</p>)}</>}
</div>}</Panel>
}
