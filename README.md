# Loom Fabric Enterprise

**Zero-Trust AI Privacy Gateway, Atomic WAL State Plane, Hardware Auto-Discovery & Parametric 3D CAD.**

- **License**: Free for personal, academic, and single-node evaluation (`BSL-1.1`). Paid Ed25519 `.lic` key required for business, production, multi-node, or OEM use ([LICENSE](LICENSE), [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)).
- **Investor & Commercial Brief**: See [INVESTOR_OVERVIEW.md](INVESTOR_OVERVIEW.md).

## Quickstart

```bash
pip install fastapi uvicorn cryptography numpy psutil pydantic httpx
uvicorn loom_enterprise.gateway.app:app --host 0.0.0.0 --port 8087
```

Open `http://127.0.0.1:8087/` for the Executive Cockpit, or `http://127.0.0.1:8087/docs` for OpenAPI docs.

## Core Endpoints
- `POST /v1/privacy/scrub` — In-flight PII & credential redaction before external LLM calls.
- `GET /v1/telemetry/hardware` — Cross-vendor CPU/RAM/GPU auto-discovery (NVML + Windows Registry).
- `POST /v1/cad/export` — Parametric 3D solid geometry with binary `.stl` and ISO-10303-21 AP214 `.step` export.
- `GET /v1/state/wal_status` & `GET /v1/state/{namespace}` — Crash-safe SQLite WAL state backend.
- `GET /v1/license/status` — Offline Ed25519 `.lic` license verification.
