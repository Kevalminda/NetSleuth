import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { api, ApiError, message } from './client'
import type { Alerts, CaptureJob, CaptureRequest, Dataset, Health, NetworkInterface, Protocols, Statistics, Traffic } from './contracts'

interface Snapshot { dataset: Dataset; statistics: Statistics; protocols: Protocols; traffic: Traffic; alerts: Alerts }
function useSessionState() {
  const [mode, setMode] = useState<'demo' | 'api'>('demo')
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [health, setHealth] = useState<Health | null>(null)
  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([])
  const [connection, setConnection] = useState('Not checked')
  const [job, setJob] = useState<CaptureJob | null>(null)
  const [busy, setBusy] = useState(false)
  const [pollError, setPollError] = useState('')
  const [pollAttempt, setPollAttempt] = useState(0)
  const submitting = useRef(false)
  const datasetRequest = useRef<AbortController | null>(null)
  const connectionRequest = useRef<AbortController | null>(null)
  const load = useCallback(async (datasetId: string) => {
    datasetRequest.current?.abort()
    const controller = new AbortController(); datasetRequest.current = controller
    setLoading(true); setError('')
    try {
      const args = [datasetId.trim(), controller.signal] as const
      const [dataset, statistics, protocols, traffic, alerts] = await Promise.all([
        api.dataset(...args), api.statistics(...args), api.protocols(...args), api.traffic(...args), api.alerts(...args),
      ])
      if (!controller.signal.aborted) setSnapshot({ dataset, statistics, protocols, traffic, alerts })
    } catch (e) { if (!controller.signal.aborted) setError(message(e)) }
    finally { if (!controller.signal.aborted) setLoading(false) }
  }, [])
  const refresh = useCallback(async () => {
    connectionRequest.current?.abort()
    const controller = new AbortController(); connectionRequest.current = controller
    setConnection('Checking…'); setHealth(null); setInterfaces([])
    try {
      const h = await api.health(controller.signal)
      if (controller.signal.aborted) return
      setHealth(h)
      const list = await api.interfaces(controller.signal)
      if (controller.signal.aborted) return
      setInterfaces(list.interfaces)
      setConnection('API reachable · hardware readiness not verified')
    } catch (e) { if (!controller.signal.aborted) setConnection(message(e)) }
  }, [])
  useEffect(() => { return () => { datasetRequest.current?.abort(); connectionRequest.current?.abort() } }, [])
  const capture = async (body: CaptureRequest) => {
    if (submitting.current || busy) return
    submitting.current = true; setBusy(true); setError(''); setPollError('')
    try { setJob(await api.capture(body)) }
    catch (e) { setError(`${message(e)} If acceptance is uncertain, the server may still be capturing; do not repeatedly retry.`); setBusy(false) }
    finally { submitting.current = false }
  }
  const jobId = job?.job_id
  useEffect(() => {
    if (!jobId) return
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    const poll = async () => {
      try {
        const status = await api.job(jobId, controller.signal)
        if (controller.signal.aborted) return
        setJob(status); setPollError('')
        if (status.state === 'completed') {
          setBusy(false)
          if (status.dataset_id) await load(status.dataset_id)
          else setError('Capture completed without a dataset ID. No data loaded.')
        } else if (status.state === 'failed' || status.state === 'cancelled') {
          setBusy(false); setError(status.error ? new ApiError(status.error).message : `Capture ${status.state}.`)
        } else timer = setTimeout(poll, 1000)
      } catch (e) {
        if (!controller.signal.aborted) {
          setPollError(message(e))
          // A polling failure is not proof that capture stopped. Keep start disabled.
          if (e instanceof ApiError && e.status === 404) setBusy(false)
        }
      }
    }
    void poll()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [jobId, pollAttempt, load])
  return { mode, setMode, snapshot, load, loading, error, health, interfaces, connection, refresh, capture, busy, job, pollError,
    resumePolling: () => setPollAttempt(value => value + 1) }
}
type Session = ReturnType<typeof useSessionState>
const Context = createContext<Session | null>(null)
export function SessionProvider({ children }: { children: ReactNode }) { const value = useSessionState(); return <Context.Provider value={value}>{children}</Context.Provider> }
// Context and provider intentionally share a module; the hook is not a component.
// oxlint-disable-next-line react/only-export-components
export function useSession() { const value = useContext(Context); if (!value) throw new Error('SessionProvider missing'); return value }
