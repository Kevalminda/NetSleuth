import { before, after, test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer, type ViteDevServer } from 'vite'
import react from '@vitejs/plugin-react'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'

let server: ViteDevServer
before(async () => { server = await createServer({ configFile: false, plugins: [react()], server: { middlewareMode: true, watch: null }, appType: 'custom' }) })
after(async () => { await server?.close() })

test('WebGL unavailable renders the existing relationship fallback', async () => {
  const { Topology } = await server.ssrLoadModule('/src/components/topology/Topology.tsx')
  const html = renderToStaticMarkup(createElement(Topology, { motion: false }))
  assert.match(html, /3D is unavailable/)
  assert.match(html, /demo gateway/)
  assert.match(html, /DNS resolver/)
})
test('empty API packet table never substitutes demonstration packets', async () => {
  const { PacketTable } = await server.ssrLoadModule('/src/components/packets/PacketTable.tsx')
  const html = renderToStaticMarkup(createElement(PacketTable, { data: [], datasetId: 'empty' }))
  assert.match(html, /No matching packets/)
  assert.doesNotMatch(html, /Inspect packet 120|DEMO DATA/)
})
test('API packet table renders nullable fields and expanded protocols', async () => {
  const { PacketTable } = await server.ssrLoadModule('/src/components/packets/PacketTable.tsx')
  const html = renderToStaticMarkup(createElement(PacketTable, { datasetId: 'test', data: [
    { id: 1, timestamp: 'Unavailable', protocol: 'ICMPv6', source: null, destination: null, sourcePort: null, destinationPort: 0, length: null, flags: '', info: null },
  ] }))
  assert.match(html, /ICMPv6/); assert.match(html, /Unavailable/); assert.match(html, /NULL flags/)
  assert.doesNotMatch(html, /null B|undefined/)
})
test('API page without a dataset renders an honest empty state', async () => {
  const { SessionProvider } = await server.ssrLoadModule('/src/api/Session.tsx')
  const { LivePage } = await server.ssrLoadModule('/src/pages/LivePage.tsx')
  const html = renderToStaticMarkup(createElement(SessionProvider, null, createElement(LivePage, { page: 'Overview' })))
  assert.match(html, /No API dataset loaded/)
  assert.doesNotMatch(html, /Synthetic connection snapshot|120 packets/)
})
