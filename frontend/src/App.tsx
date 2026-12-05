import { useEffect, useState } from 'react'
import { Shell } from './components/layout/Shell'
import { Overview } from './pages/Overview'
import { Workspace } from './pages/Workspace'
import type { Page } from './types'
import './styles/dashboard.css'

const pages: Page[] = ['Overview', 'Live Traffic', 'Packets', 'Security', 'Settings']
const readPage = (): Page =>
  pages.find(page => page.toLowerCase().replace(' ', '-') === location.hash.slice(1)) ?? 'Overview'

export default function App() {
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
      {page === 'Overview'
        ? <Overview motion={motion} />
        : <Workspace page={page} motion={motion} setMotion={setMotion} />}
    </Shell>
  )
}
