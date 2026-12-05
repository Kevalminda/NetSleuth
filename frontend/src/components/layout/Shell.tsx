import { useState, type ReactNode } from 'react'
import { Shield, LayoutDashboard, Activity, Layers, ShieldAlert, Settings, Bell, ChevronRight, Network, Menu, X } from 'lucide-react'
import type { Page } from '../../types'
import { useSession } from '../../api/Session'
const links = [{ name: 'Overview', icon: LayoutDashboard }, { name: 'Live Traffic', icon: Activity }, { name: 'Packets', icon: Layers }, { name: 'Security', icon: ShieldAlert }, { name: 'Settings', icon: Settings }] as const
export function Shell({ page, children }: { page: Page; children: ReactNode }) {
  const session = useSession()
  const demo = session.mode === 'demo'
  const live = session.snapshot?.dataset.provenance.kind === 'live_capture' && session.snapshot.dataset.provenance.synthetic === false
  const label = demo ? 'DEMO' : session.snapshot ? live ? 'LIVE DATA' : 'API DATA' : 'API · NO DATA'
  const [open, setOpen] = useState(false)
  const [notice, setNotice] = useState(false)
  return <div className="app-shell">
<a className="skip-link" href="#main" onClick={event => { event.preventDefault(); document.getElementById('main')?.focus() }}>Skip to content</a>
    {open && <button className="scrim" aria-label="Close navigation" onClick={() => setOpen(false)} />}
    <aside className={`sidebar ${open ? 'open' : ''}`}>
<a href="#overview" className="brand">
<span className="brand-mark">
<Shield size={23} />
</span>
<span>NetSleuth<small>NETWORK INTELLIGENCE</small>
</span>
</a>
      <div className="nav-label">WORKSPACE</div>
<nav aria-label="Main navigation">{links.map(({ name, icon: Icon }) => <a key={name} href={`#${name.toLowerCase().replace(' ', '-')}`} aria-current={page === name ? 'page' : undefined} onClick={() => setOpen(false)}>
<Icon size={18} />
<span>{name}</span>{name === 'Security' && <span className="nav-count">{demo ? 1 : session.snapshot?.alerts.total_alerts ?? '—'}</span>}</a>)}</nav>
      <div className="sidebar-bottom">
<div className="environment">
<span className="status-dot" />
<span>{label}<small>{demo ? 'Synthetic demonstration data' : 'Captured dataset snapshots'}</small>
</span>
</div>
<div className="version">NETSLEUTH V2 <span>Milestone 2.6</span>
</div>
</div>
</aside>
    <div className="workspace">
<header className="header">
<div className="header-title">
<button className="icon-button mobile-menu" aria-label={open ? 'Close navigation' : 'Open navigation'} aria-expanded={open} onClick={() => setOpen(!open)}>{open ? <X size={20} /> : <Menu size={20} />}</button>
<span className="breadcrumb">Workspace <ChevronRight size={14} />
</span>
<strong>{page}</strong>
<span className="demo-badge">{label}</span>
</div>
<div className="header-actions">
<span className="interface">
<Network size={15} /> {demo ? 'Demo interface' : session.snapshot?.dataset.source.interface_label ?? 'No dataset selected'}
</span>
<div className="notification-wrap">
<button className="icon-button" aria-label="Notifications" aria-expanded={notice} onClick={() => setNotice(!notice)}>
<Bell size={18} />
<i />
</button>{notice && <div className="notification" role="status">
<strong>{label}</strong>
<p>{demo ? 'All displayed metrics and alerts are synthetic.' : session.connection}</p>
<button onClick={() => setNotice(false)}>Dismiss</button>
</div>}</div>
<span className="header-divider" />
<div className="profile">
<span className="avatar">AN</span>
<span>Analyst<small>{demo ? 'Demo workspace' : 'API workspace'}</small>
</span>
</div>
</div>
</header>
    <main id="main" tabIndex={-1}>{children}</main>
<footer>
<span>
<span className="status-dot" /> {demo ? 'Demonstration environment · synthetic data' : 'API datasets · bounded capture snapshots'}</span>
<span>NetSleuth / Network visibility, clearly.</span>
</footer>
</div>
</div>
}

