# NetSleuth V2 — Dashboard foundation

React + TypeScript + Vite frontend. All information is clearly labelled DEMO.
There are no backend API calls, live capture controls, authentication or PCAP decoding in this milestone.

## Run

From `frontend/`:

```powershell
npm run dev -- --host 127.0.0.1 --port 5173
npm run build
npm run lint
```

The development server may already be running at http://localhost:5173.

## Structure

- `src/components/layout/`: sidebar, page header, notifications and responsive navigation.
- `src/components/dashboard/`: reusable panels and KPI cards.
- `src/components/charts/`: Recharts traffic and protocol visualizations.
- `src/components/topology/`: lazy-loaded React Three Fiber scene and fallback.
- `src/components/packets/`: searchable, filterable, paginated table and metadata inspector.
- `src/pages/`: Overview and the Live Traffic, Packets, Security and Settings workspace pages.
- `src/data/`: deterministic demonstration fixtures, including six synthetic scan-evidence packets.
- `src/types/`: packet, protocol, traffic and topology models.
- `src/styles/`: base typography and responsive component styles.

## Interactions

Hash navigation supports direct links and browser back/forward. Search matches packet metadata;
protocol filtering combines with search. Packet numbers open metadata details, with payloads
explicitly marked unavailable. The security evidence references packets 101–106 in the same fixture.

Charts provide hover tooltips. Traffic has a 30/60-second range and individual series toggles.
The topology supports rotation, zoom, node selection and camera reset. Endpoint buttons provide
keyboard access to node information. Motion respects the initial reduced-motion preference and
can be disabled in Settings. Preferences last for this page session only.

The 3D scene uses five low-poly nodes, four links, local canvas-texture labels, capped device pixel
ratio, and a separate lazy chunk. WebGL creation failure, context loss and scene-loading failures
show a relationship-list fallback. No remote fonts, models or textures are requested.

## Validation and limitations

- Production TypeScript/Vite build and oxlint pass.
- Desktop and 400px mobile layouts checked in Edge.
- Navigation, packet search, empty results, protocol filter, pagination, detail view, security evidence,
  chart tooltips/range, topology rotation/zoom/selection and motion preference checked in browser.
- A Drei HTML-label unmount issue found during validation was fixed by using WebGL sprite labels.
- Installed React Three Fiber/Three.js emit a `THREE.Clock` deprecation warning; it is not suppressed.
- Vite warns that the chart/main and lazy 3D chunks exceed 500 kB. No dependencies were added.
- WebGL fallback is implemented but an unavailable-WebGL device was not used for validation.
- Packet totals/bytes/protocol counts derive from the 120 packet fixture. Connection count and
  throughput are separate synthetic demonstration metrics, not estimates from a live capture.
- Existing Python source, tests, captures and benchmark artifacts are outside this frontend milestone.
