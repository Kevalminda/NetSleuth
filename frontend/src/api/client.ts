import type { Alerts, AlertDetail, ApiErrorBody, CaptureJob, CaptureRequest, Dataset, Health, NetworkInterface, PacketDetail, PacketPage, Protocols, Statistics, Traffic } from './contracts.ts'

export const API_BASE = (import.meta.env?.VITE_API_BASE_URL || 'http://127.0.0.1:8001/api/v1').replace(/\/$/, '')
export class ApiError extends Error {
  code: string
  status: number
  constructor(body: ApiErrorBody, status = 0) {
    super(`${body.message}${body.suggested_action ? ` ${body.suggested_action}` : ''}`)
    this.name = 'ApiError'; this.code = body.code; this.status = status
  }
}
export async function request<T>(path: string, options: RequestInit = {}, timeoutMs = 10000): Promise<T> {
  const timeout = AbortSignal.timeout(timeoutMs)
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout
  try {
    const response = await fetch(`${API_BASE}${path}`, { ...options, signal,
      headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...options.headers } })
    const body = await response.json().catch(() => null)
    if (!response.ok) throw new ApiError(body?.error ?? { code: 'HTTP_ERROR', message: `API returned HTTP ${response.status}.` }, response.status)
    if (body === null) throw new ApiError({ code: 'INVALID_RESPONSE', message: 'API returned an invalid JSON response.' })
    return body as T
  } catch (error) {
    if (options.signal?.aborted) throw error
    if (error instanceof ApiError) throw error
    throw new ApiError({ code: timeout.aborted ? 'TIMEOUT' : 'CONNECTION_FAILED', message: timeout.aborted ? 'API request timed out.' : 'Cannot reach the API. Check the server URL and local CORS configuration.' })
  }
}
const id = encodeURIComponent
export const api = {
  health: (signal?: AbortSignal) => request<Health>('/health', { signal }),
  interfaces: (signal?: AbortSignal) => request<{ interfaces: NetworkInterface[] }>('/interfaces', { signal }),
  capture: (body: CaptureRequest) => request<CaptureJob>('/captures', { method: 'POST', body: JSON.stringify(body) }),
  job: (jobId: string, signal?: AbortSignal) => request<CaptureJob>(`/captures/${id(jobId)}`, { signal }),
  dataset: (datasetId: string, signal?: AbortSignal) => request<Dataset>(`/datasets/${id(datasetId)}`, { signal }),
  statistics: (datasetId: string, signal?: AbortSignal) => request<Statistics>(`/datasets/${id(datasetId)}/statistics`, { signal }),
  protocols: (datasetId: string, signal?: AbortSignal) => request<Protocols>(`/datasets/${id(datasetId)}/protocols`, { signal }),
  traffic: (datasetId: string, signal?: AbortSignal) => request<Traffic>(`/datasets/${id(datasetId)}/traffic`, { signal }),
  alerts: (datasetId: string, signal?: AbortSignal) => request<Alerts>(`/datasets/${id(datasetId)}/alerts`, { signal }),
  alert: (datasetId: string, alertId: string, signal?: AbortSignal) => request<AlertDetail>(`/datasets/${id(datasetId)}/alerts/${id(alertId)}`, { signal }),
  packets: (datasetId: string, offset: number, limit: number, signal?: AbortSignal) => request<PacketPage>(`/datasets/${id(datasetId)}/packets?offset=${offset}&limit=${limit}`, { signal }),
  packet: (datasetId: string, number: number, signal?: AbortSignal) => request<PacketDetail>(`/datasets/${id(datasetId)}/packets/${number}`, { signal }),
}
export const message = (error: unknown) => error instanceof Error ? error.message : 'Unexpected request failure.'
