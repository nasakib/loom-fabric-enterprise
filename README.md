# Loom Fabric Enterprise

**Zero-Trust AI Privacy Gateway, Atomic WAL State Plane & Hardware Auto-Discovery.**

- **License**: Free for personal, academic, and single-node evaluation (`BSL-1.1`). Paid Ed25519 `.lic` key required for business, production, multi-node, or OEM use ([LICENSE](LICENSE), [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)).
- **Commercial Docs**: [PRICING.md](PRICING.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [BUYER_AND_INVESTOR_PACKET.md](BUYER_AND_INVESTOR_PACKET.md) · [INVESTOR_OVERVIEW.md](INVESTOR_OVERVIEW.md).

## Quickstart (One-Command Demo)

### Option A — Local Python / CLI
```bash
pip install -e .
python -m loom_enterprise.demo
# or after installing console scripts:
loom-enterprise demo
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
- `POST /v1/chat/completions` & `GET /v1/models` — OpenAI-compatible privacy proxy (scrubs before upstream, rehydrates locally).
- `POST /v1/messages` — Anthropic Messages API drop-in privacy proxy.
- `POST /v1/privacy/scrub` — In-flight PII & credential redaction with `standard`, `hipaa`, `pci`, `strict` policy packs.
- `GET /v1/audit/events`, `GET /v1/audit/verify`, `GET /v1/audit/export` — Tamper-evident SHA-256 hash-chained audit ledger (`export` gated by `enterprise_compliance`).
- `GET /v1/policy/profiles` — Lists active policy packs and license unlock status.
- `GET /v1/telemetry/hardware` — Cross-vendor CPU/RAM/GPU auto-discovery (NVML + Windows Registry).
- `GET /v1/state/wal_status` & `GET /v1/state/{namespace}` — Crash-safe SQLite WAL state backend.
- `GET /v1/license/status` — Offline Ed25519 `.lic` license verification.
- `GET /v1/metrics` — Prometheus/OpenMetrics observability counters.
