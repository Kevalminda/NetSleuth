import test from 'node:test'
import assert from 'node:assert/strict'
import { packetAdapter, displayTime, protocolAdapter, trafficAdapter, statisticsAdapter } from '../src/api/adapters.ts'
import { api, request, ApiError } from '../src/api/client.ts'
import type { PacketSummary, Statistics } from '../src/api/contracts.ts'

const packet: PacketSummary = { packet_no: 7, timestamp_epoch_seconds: 1700000000.125, protocol: 'IGMP', src_ip: null, dst_ip: null, src_port: 0, dst_port: null, length: null, tcp_flags: '', info: null, warnings: [] }
test('adapter preserves missing values, zero ports, empty flags and expanded protocols', () => {
  const p = packetAdapter(packet)
  assert.equal(p.source, null); assert.equal(p.sourcePort, 0); assert.equal(p.flags, '')
  assert.equal(p.length, null); assert.equal(p.protocol, 'IGMP'); assert.match(p.timestamp, /\.125 UTC$/)
  assert.equal(packetAdapter({ ...packet, tcp_flags: null }).flags, null)
})
test('timestamps retain date and UTC; missing and invalid dates are unavailable', () => {
  assert.match(displayTime(0), /^1970-01-01/)
  for (const value of [null, NaN, Infinity, 1e300]) assert.equal(displayTime(value), 'Unavailable')
})
test('aggregate traffic does not invent directions or replace null with zero', () => {
  const result = trafficAdapter({ bucket_seconds: 2, omitted_packet_count: 0, direction_note: '', buckets: [
    { timestamp: 1, packet_count: 2, bytes: 2048, direction: 'unknown' }, { timestamp: 3, packet_count: 1, bytes: null, direction: 'unknown' },
  ] })
  assert.equal(result[0].kibPerSecond, 1); assert.equal(result[1].kibPerSecond, null)
  assert.equal(result[0].direction, 'unknown'); assert.equal('incoming' in result[0], false)
})
test('empty protocol series stays empty and unknown protocols retain their counts', () => {
  assert.deepEqual(protocolAdapter({ total_packets: 0, protocols: [] }), [])
  assert.equal(protocolAdapter({ total_packets: 2, protocols: [{ protocol: 'OTHER', packet_count: 2, percentage: 100, byte_count: null }] })[0].value, 2)
})
test('statistics distinguish unavailable total bytes from zero', () => {
  const data = { total_packets: 0, unique_source_ips: 0, total_bytes: null } as Statistics
  assert.equal(statisticsAdapter(data)[3].value, 'Unavailable')
  assert.equal(statisticsAdapter({ ...data, total_bytes: 0 })[3].value, '0.0 KiB')
  assert.equal(statisticsAdapter(data)[1].value, 'Unavailable')
})
test('structured API errors preserve code, status and corrective action', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({ error: { code: 'NPCAP_UNAVAILABLE', message: 'Provider unavailable.', suggested_action: 'Check Npcap.' } }), { status: 503 }))
  await assert.rejects(request('/interfaces'), e => e instanceof ApiError && e.code === 'NPCAP_UNAVAILABLE' && e.status === 503 && e.message.includes('Check Npcap'))
})
test('invalid JSON and failed network requests never return demo data', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('not-json'))
  await assert.rejects(request('/health'), e => e instanceof ApiError && e.code === 'INVALID_RESPONSE')
  t.mock.method(globalThis, 'fetch', async () => { throw new TypeError('network down') })
  await assert.rejects(request('/health'), e => e instanceof ApiError && e.code === 'CONNECTION_FAILED')
})
test('timeout aborts stalled requests', async t => {
  t.mock.method(globalThis, 'fetch', (_url, options) => new Promise((_resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('stalled')), 100)
    options?.signal?.addEventListener('abort', () => { clearTimeout(timer); reject(new Error('aborted')) }, { once: true })
  }))
  await assert.rejects(request('/health', {}, 5), e => e instanceof ApiError && e.code === 'TIMEOUT')
})
test('pagination, capture body and evidence IDs use exact endpoint contracts', async t => {
  const calls: { url: string; options?: RequestInit }[] = []
  t.mock.method(globalThis, 'fetch', async (url, options) => { calls.push({ url: String(url), options }); return new Response('{}') })
  await api.packets('dataset', 12, 12)
  await api.capture({ interface: 'device', duration_seconds: 2, packet_limit: 25 })
  await api.alert('dataset', 'alert/id')
  assert.match(calls[0].url, /offset=12&limit=12$/)
  assert.equal(calls[1].options?.method, 'POST')
  assert.equal(JSON.parse(String(calls[1].options?.body)).packet_limit, 25)
  assert.match(calls[2].url, /alerts\/alert%2Fid$/)
})
