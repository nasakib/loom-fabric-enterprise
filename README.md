# Loom Fabric Enterprise

**Zero-Config AI App for Gamers & Pro Teams — Game-Aware Autopilot Compute • LAN & Tailscale Auto-Discovery • Privacy Airlock • Usage Metering.**

- **Invisible Compute & Game Protection:** Launch the app on any PCs in your house or tailnet. Nodes automatically find each other over LAN UDP broadcast and Tailscale, sense active games or heavy GPU/VRAM load (`detect_local_workload`), and silently offload AI requests to an idle peer without lowering your FPS — no manual server picking needed.
- **License**: Free for personal, academic, and single-node evaluation (`BSL-1.1`). Paid Ed25519 `.lic` key required for business, production, multi-node, or OEM use ([LICENSE](LICENSE), [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)).
- **Business & Commercial Docs**: [BUSINESS_PLAN.md](BUSINESS_PLAN.md) · [FINANCIAL_PLAN.md](FINANCIAL_PLAN.md) · [PRICING.md](PRICING.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [BUYER_AND_INVESTOR_PACKET.md](BUYER_AND_INVESTOR_PACKET.md) · [INVESTOR_OVERVIEW.md](INVESTOR_OVERVIEW.md).

## Download & Run in One Command

### Option A — One-Click Windows Installer (Creates `.venv` + Desktop Shortcut)
```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
# Or auto-join an existing peer on launch:
powershell -ExecutionPolicy Bypass -File .\install.ps1 -SeedUrl http://192.168.1.50:8087
```

### Option B — One-Command macOS / Linux Installer
```bash
chmod +x install.sh && ./install.sh
# Or auto-join a peer:
./install.sh http://192.168.1.50:8087
```

### Option C — Python / CLI
```bash
pip install -e .
python -m loom_enterprise.app_launcher
# Or via CLI:
loom-app --join http://192.168.1.50:8087
loom-enterprise connect http://192.168.1.50:8087
loom-enterprise demo
```

### Option D — Docker Compose
```bash
docker compose up --build
```

Opening the app launches a standalone desktop window at `http://127.0.0.1:8087/` (or installable mobile PWA companion at **`http://<your-node-ip>:8087/companion`** / `:8088/companion` on phone or desktop Edge/Chrome):
1. **Network & Connect** — Auto-detects localhost/LAN/Tailscale transports, connects to any peer URL, swaps peer tables via 1-hop gossip, and pools GPU/VRAM/CPU/RAM metrics.
2. **Privacy Airlock** — Runs live PII/secret redaction -> local model / remote peer failover (sending *only* scrubbed text) -> local rehydration, plus SDK snippets.
3. **Audit Chain** — Verifies the SHA-256 tamper-evident hash chain and exports CSV/JSON audit trails (`enterprise_compliance`).
4. **Usage & Licensing** — Displays HMAC-SHA256 signed local usage metering receipts (`$0.0025 / 1K` tokens, `1%` fee schedule) and license status.

## Running Tests (Self-Contained)
```bash
pytest tests/test_enterprise_suite.py -v
```

## Core API Endpoints
- `POST /v1/chat/completions` & `GET /v1/models` — OpenAI-compatible privacy proxy with automatic scrubbed peer failover (`X-Loom-Mesh-Hop: 1`).
- `POST /v1/messages` — Anthropic Messages API drop-in privacy proxy.
- `POST /v1/privacy/scrub` — In-flight PII & credential redaction with `standard`, `hipaa`, `pci`, `strict` policy packs.
- `GET /v1/mesh/identity`, `GET /v1/mesh/peers`, `POST /v1/mesh/join`, `POST /v1/mesh/gossip`, `POST /v1/mesh/connect` — Self-networking peer discovery & capacity aggregation.
- `GET /v1/mesh/discovery`, `POST /v1/mesh/discover`, `POST /v1/mesh/discovery/toggle` — Zero-click UDP LAN beacon + Tailscale auto-discovery status, manual scan trigger, and toggle.
- `GET /v1/mesh/autopilot`, `POST /v1/mesh/autopilot` — Game-aware workload detection and `auto` / `game_protect` / `local_first` routing mode control.
- `GET /v1/metering/summary` — Signed HMAC-SHA256 local usage receipts ready for billing integration.
- `GET /v1/audit/events`, `GET /v1/audit/verify`, `GET /v1/audit/export` — Tamper-evident SHA-256 hash-chained audit ledger (`export` gated by `enterprise_compliance`).
- `GET /v1/policy/profiles`, `GET /v1/telemetry/hardware`, `GET /v1/state/wal_status`, `GET /v1/license/status`, `GET /v1/metrics` — Policy, hardware telemetry, WAL state, offline Ed25519 license check, and OpenMetrics.
