import { useEffect, useState } from 'react'
import { Shell } from './components/layout/Shell'
import { Overview } from './pages/Overview'
import { Workspace } from './pages/Workspace'
import type { Page } from './types'
import './styles/dashboard.css'
import { SessionProvider, useSession } from './api/Session'
import { LivePage } from './pages/LivePage'

const pages: Page[] = ['Overview', 'Live Traffic', 'Packets', 'Security', 'Settings']
const readPage = (): Page =>
  pages.find(page => page.toLowerCase().replace(' ', '-') === location.hash.slice(1)) ?? 'Overview'

function Dashboard() {
  const session = useSession()
  useEffect(() => { document.title = `NetSleuth — ${session.mode === 'demo' ? 'DEMO' : 'API Workspace'}` }, [session.mode])
  const [page, setPage] = useState<Page>(readPage)
  const [motion, setMotion] = useState(
    !window.matchMedia('(prefers-reduced-motion: reduce)').matches,
  )

  useEffect(() => {
    const change = () => {
      setPage(readPage())
      window.scrollTo(0, 0)
    }
    window.addEventListener('hashchange', change)
    return () => window.removeEventListener('hashchange', change)
  }, [])

  return (
    <Shell page={page}>
      <div className="data-toolbar"><label>Data source <select aria-label="Data source" value={session.mode} onChange={e => session.setMode(e.target.value as 'demo' | 'api')}><option value="demo">DEMO · synthetic fixtures</option><option value="api">API · captured datasets</option></select></label>
      {session.busy && <span role="status">Capture running · no early cancellation</span>}</div>
      {session.mode === 'api' ? <LivePage key={session.snapshot?.dataset.dataset_id ?? 'none'} page={page} /> : page === 'Overview'
        ? <Overview motion={motion} />
        : <Workspace page={page} motion={motion} setMotion={setMotion} />}
    </Shell>
  )
}
export default function App() { return <SessionProvider><Dashboard /></SessionProvider> }
