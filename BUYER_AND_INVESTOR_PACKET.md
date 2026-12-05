# Loom Fabric Enterprise — Buyer & Investor Packet

Think of **`loom-fabric-enterprise`** as a **turnkey, move-in-ready house**: clean foundation, locked doors, clear property lines, and no clutter in the yard.

---

## 1. What You Are Buying (The Rooms of the House)
1. **Front Door (`POST /v1/chat/completions`)**: Drop-in OpenAI-compatible endpoint (`http://localhost:8087/v1`). Any IDE, agent, or app points here instead of sending raw company data to the cloud.
2. **Airlock (`TorqueScrubber` + `RehydrationVault`)**: Automatically masks emails, API keys, and sensitive tokens locally before prompts leave the network, and restores them on the way back.
3. **Foundation (`SQLiteWALStateStore`)**: Crash-safe, concurrent SQLite Write-Ahead Log state plane (`data/enterprise_state.db`)—no brittle flat-file JSON race conditions.
4. **Utility Room (`telemetry/hardware.py`)**: Auto-discovers local CPUs, RAM, and GPUs (NVML + Windows Registry) with zero hardcoded hardware profiles.
5. **Deed & Lock (`license_gate.py` + `BSL-1.1`)**: Publicly auditable code (`Free for Personal/Evaluation`), gated for commercial production/multi-node use by an offline-verifiable **Ed25519 `.lic` key**.

---

## 2. Two-Minute Live Demo Script (For Buyers or Investors)
1. **Start the server**:
   ```powershell
   uvicorn loom_enterprise.gateway.app:app --host 0.0.0.0 --port 8087
   ```
2. **Open the Executive Cockpit**: `http://127.0.0.1:8087/`
3. **Show the Airlock**: Click **Scrub Prompt** to watch `alice@acme.com` and `sk-proj-...` turn into safe `<SEC_...>` tokens in real time.
4. **Show Hardware Auto-Discovery & WAL State**: Point to the live GPU/CPU panel and `journal_mode: "WAL"`.
5. **Show Air-Gapped Licensing**: Point any customer to `/v1/license/status` with an Ed25519 `.lic` file minted offline.

---

## 3. Pricing & Packaging
| Tier | Target Buyer | License |
| :--- | :--- | :--- |
| **Personal / Eval** | Individual developers & security auditors | **Free (`BSL-1.1`)** |
| **Pro / Team** | Startups & dev teams | **$49/seat/mo** or **$499/node/mo** |
| **Enterprise Air-Gapped** | Healthcare, legal, finance, defense | **$15,000+/yr site license** (offline `.lic` + compiled binaries) |
| **OEM** | Software/hardware vendors embedding the proxy | **Custom annual royalty** |

---

## 4. Technical Proof & Supporting Artifacts
- **Drop-In Multi-Protocol Proxy**: Supports both OpenAI (`/v1/chat/completions`, `/v1/models`) and Anthropic (`/v1/messages`).
- **Tamper-Evident Audit Chain**: Verify cryptographic hash integrity anytime via `GET /v1/audit/verify` or `loom-enterprise audit-verify`, and export JSON/CSV via `GET /v1/audit/export` (`enterprise_compliance`).
- **Price Sheet & Feature Mapping**: See [PRICING.md](PRICING.md).
- **Security Threat Model & Scrubber Boundaries**: See [THREAT_MODEL.md](THREAT_MODEL.md).
