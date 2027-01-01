# DPI Network Intelligence

Deployed PCAP analysis service: a C++17 offline analyzer invoked by a FastAPI backend, with a React dashboard for viewing and downloading reports.

## Architecture

```
Browser (frontend/dist)
   | upload / poll / download
   v
FastAPI (backend/main.py) --run--> dpi_offline_analyzer (C++)
   |                                     | writes
   v                                     v
work/<uuid>/  <---------------- capture_report.json + capture_report.md
  capture.pcap, engine.log
```

| Component | Location | Role |
|---|---|---|
| Analyzer | `src/offline_main.cpp`, `src/offline_analyzer.cpp`, `include/`, `CMakeLists.txt` | Parses PCAP, extracts DNS/TLS SNI/QUIC/mDNS/SSDP/ARP, builds flow/device/timeline statistics, writes JSON + Markdown reports |
| API | `backend/main.py` | Uploads, queues and runs the analyzer, serves reports and static frontend, cleans up expired work directories |
| Dashboard | `frontend/` (React + TypeScript + Vite) | Upload UI, report tabs (overview, traffic, applications, DNS, QUIC, unknown, devices, discovery, timeline, security, flows), report downloads |

## Deploy

Run from `Packet_analyzer/`.

```bash
# 1. Build the analyzer (Linux production target)
cmake -S . -B build-linux -DCMAKE_BUILD_TYPE=Release
cmake --build build-linux --target dpi_offline_analyzer

# 2. Build the frontend into frontend/dist (served by the backend)
cd frontend && npm ci && npm run build && cd ..

# 3. Install API dependencies and start the service
python -m pip install -r backend/requirements.txt
uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

Check `GET /health` to confirm the resolved engine path is present and executable. For Windows builds see `WINDOWS_SETUP.md`.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `DPI_ENGINE` | auto-detected (`build-linux/dpi_offline_analyzer`, `dpi_engine.exe`, etc.) | Explicit analyzer executable path |
| `DPI_WORK` | `work/` | Directory for uploads, reports and `engine.log` |
| `DPI_RETENTION_HOURS` | `24` | Delete completed/failed/abandoned analysis directories older than this |
| `DPI_CLEANUP_INTERVAL_SECONDS` | `3600` | Cleanup loop interval |
| `DPI_ALLOWED_ORIGINS` | localhost + `null` (local file) | Comma-separated CORS origins for the frontend |
| `VITE_API_URL` | `http://localhost:8000` | Frontend API base URL (set before `npm run build`) |

## API

| Endpoint | Description |
|---|---|
| `GET /health` | Service status, engine path/executability, work dir and cleanup state |
| `POST /api/analyses` | Upload `.pcap`/`.pcapng` (max 100 MiB); returns analysis `id` |
| `GET /api/analyses/{id}` | Status: `UPLOADING`, `QUEUED`, `ANALYZING`, `COMPLETED`, `FAILED` |
| `GET /api/analyses/{id}/report` | JSON report |
| `GET /api/analyses/{id}/download?format=json\|md` | Download report file |

One analysis runs at a time (additional uploads return `429`); analyzer execution times out after 600 seconds.

## Analyzer CLI

```bash
build-linux/dpi_offline_analyzer analyze capture.pcap --output reports [--format json,md]
```

Writes `<input_stem>_report.json` and/or `<input_stem>_report.md` to the output directory.

## Operational notes

- Uploads named `.pcapng` are accepted by the API, but the analyzer supports **classic PCAP only**; convert pcapng captures to pcap first.
- Parsing covers Ethernet II / IPv4 / TCP / UDP; there is no IPv6, VLAN, TCP reassembly, live capture or active blocking. This is a reporting tool, not a firewall.
- Active analyses and in-flight downloads are protected from retention cleanup; only UUID-named directories under `DPI_WORK` are deleted.

## Tests

```bash
ctest --test-dir build-linux --output-on-failure
python -m pytest backend/test_storage_cleanup.py -q   # needs backend/requirements-dev.txt
cd frontend && npm run lint
```
