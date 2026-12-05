# NetSleuth V2 — React/API integration

Explicit DEMO and API modes preserve the original dashboard design. API errors never substitute fixtures. LIVE DATA requires non-synthetic live-capture provenance. Demo mode retains interactive 3D; API mode explains that topology and active-connection metrics are unavailable.

## Run

Start the API from the repository root in PowerShell terminal 1:

```powershell
.\.venv\Scripts\python.exe -m api.main
```

The API listens on http://127.0.0.1:8001 by default.
Health endpoint: http://127.0.0.1:8001/api/v1/health

Start the frontend in PowerShell terminal 2:

```powershell
cd .\frontend
npm.cmd run dev
```

Open http://127.0.0.1:5173.
The frontend uses /api/v1 through the Vite proxy, which targets API port 8001.
To override the API URL, edit .env.development.local and restart Vite.

### Frontend validation

```powershell
npm.cmd test
npm.cmd run build
npm.cmd run lint
```

Run these commands from the frontend directory.

### Backend validation

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q api tests
```

Run these commands from the repository root.

Use exactly one API process/worker. API datasets and capture jobs are stored in memory and are cleared when the API restarts. The API is loopback-only and does not provide authentication or remote deployment.

## Endpoint mapping

Paths are relative to /api/v1.

| Page/component | Endpoint | Use |
|---|---|---|
| Settings / capture controls | GET /health | Status and bounds; not hardware readiness |
| Capture controls | GET /interfaces | Enumerated interfaces and default |
| Capture controls | POST /captures | Bounded passive capture |
| Session | GET /captures/{job_id} | Poll each second until terminal; retry on polling error |
| Session / header | GET /datasets/{dataset_id} | Metadata and provenance |
| Overview | GET /datasets/{dataset_id}/statistics | Packets, bytes, source IP count |
| Overview / Live Traffic | GET /datasets/{dataset_id}/protocols | Expanded protocol distribution |
| Overview / Live Traffic | GET /datasets/{dataset_id}/traffic | Aggregate throughput with unknown direction |
| Overview / Packets | GET /datasets/{dataset_id}/packets?offset=…&limit=… | Server pagination |
| Packet inspector | GET /datasets/{dataset_id}/packets/{packet_number} | Protocol details, payload text/hex, limitations |
| Overview / Security | GET /datasets/{dataset_id}/alerts | Severity, reason, timestamps, evidence summary |
| Security evidence | GET /datasets/{dataset_id}/alerts/{alert_id} | Original packet evidence |

## Contract adaptations and limitations

src/api/contracts.ts defines wire types; client.ts centralizes fetch/timeouts/errors; adapters.ts converts snake_case, epoch seconds to UTC dates, nullable values and expanded protocol names. Session.tsx loads metadata/analytics atomically and preserves the previous dataset with an explicit error on replacement failure.

Original demo types assumed populated fields, a fixed protocol union, directional traffic and synthetic topology roles. API adapters preserve missing values, zero ports and empty flags. Bucket bytes become KiB/s using the supplied duration. Unknown direction remains aggregate. Missing metrics are unavailable, not zero. Search and protocol filters apply only to the current server page because the API does not expose those filters.

No upload, simulation-generation, streaming, authentication or cancellation endpoint is invented. Capture bounds remain at most 10 seconds and 100 packets. Payload previews can be truncated by existing storage; TLS decryption is not claimed. Reload resets frontend session state; backend concurrency protection remains active.

## Validation

- Backend: **338 passed**, including all 334 baseline tests and four local-CORS tests.
- Frontend: **13 passed**, covering adapters, missing/zero values, errors/timeouts, request contracts, empty rendering and unavailable-WebGL fallback rendering.
- Production build, lint and Python compileall passed.
- Browser: all five pages checked against the current API, server pagination, packet inspector, failed dataset load retaining previous data, explicit demo/API switching, capture lifecycle, 1366×768 desktop and 390×844 mobile layouts.
- Hardware: Intel Wi-Fi 6 AX201 passive capture configured for **5 seconds / 50 packets** received and decoded **50 packets**. Dataset f3682070-4575-4220-a7dd-8d4efcae2e38 auto-loaded as LIVE DATA. ARP 1, DNS 3, TCP 24, UDP 22. No attack traffic generated.
- Security correctly showed zero alerts for that capture. Nonempty API alert evidence was not browser-verified; existing backend tests cover detection/evidence.
- Empty datasets and nullable fields were tested automatically. WebGL fallback was tested by server rendering, not by disabling a physical GPU.
- Console: deliberate invalid-dataset 404 requests and existing THREE.Clock deprecation; no observed uncaught application exception.
- Existing large bundles remain: approximately 707 kB main and 953 kB lazy topology before gzip. No dependencies added.

## Changed files

New: src/api/{contracts,client,adapters}.ts, src/api/Session.tsx, src/components/dashboard/CaptureControls.tsx, src/pages/LivePage.tsx, tests/{api,render}.test.ts, .env.example and local environment configuration.

Updated: src/App.tsx, src/components/layout/Shell.tsx, src/components/packets/PacketTable.tsx, src/types/index.ts, src/data/demo.ts (nullable size handling), src/styles/dashboard.css, package.json, vite.config.ts and this README. Backend: api/main.py adds local CORS; tests/test_api_cors.py verifies it. Capture, decoder, security engines and Streamlit remain unchanged.
