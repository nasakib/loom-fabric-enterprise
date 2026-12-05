# Loom Fabric Enterprise

**Zero-Trust AI Privacy Gateway, Atomic WAL State Plane & Hardware Auto-Discovery.**

- **License**: Free for personal, academic, and single-node evaluation (`BSL-1.1`). Paid Ed25519 `.lic` key required for business, production, multi-node, or OEM use ([LICENSE](LICENSE), [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)).
- **Investor & Commercial Brief**: See [INVESTOR_OVERVIEW.md](INVESTOR_OVERVIEW.md).

## Quickstart (One-Command Demo)

### Option A — Local Python
```bash
pip install fastapi uvicorn cryptography psutil pydantic httpx
python -m loom_enterprise.demo
```

### Option B — Docker Compose
```bash
docker compose up --build
```

Open `http://127.0.0.1:8087/` for the Executive Cockpit, or `http://127.0.0.1:8087/docs` for OpenAPI docs.

## Running Tests (Self-Contained)
```bash
pytest tests/test_enterprise_suite.py -v
```

## Core Endpoints
- `POST /v1/privacy/scrub` — In-flight PII & credential redaction before external LLM calls.
- `GET /v1/telemetry/hardware` — Cross-vendor CPU/RAM/GPU auto-discovery (NVML + Windows Registry).
- `GET /v1/state/wal_status` & `GET /v1/state/{namespace}` — Crash-safe SQLite WAL state backend.
- `GET /v1/license/status` — Offline Ed25519 `.lic` license verification.
