# NEXT_STEPS — `loom-fabric-enterprise`

> Running document. Update it when you finish something, not when you remember.
> **Last updated:** 2026-12-05 · **Owner:** Najmos Sakib · **Audit report:** [../_PORTFOLIO/ANALYSIS/02_loom-fabric-enterprise.md]

---

## Status

- **Phase:** commercial v1.2.0, downloadable self-networking app + business/financial plan complete
- **Health:** standalone Python package (`pyproject.toml` + `loom-enterprise` / `loom-app` CLI + `install.ps1` / `install.sh`), self-networking peer mesh + scrubbed peer failover, local HMAC-SHA256 usage metering ledger, 4-tab Network App UI, tamper-evident SHA-256 audit chain, Luhn/secret/policy engine, OpenAI + Anthropic drop-in proxy, self-contained pytest suite.
- **Blocking:** design-partner interviews and recorded 3-minute screen-capture video.

## Do next (in order)

- [x] **P0 — make the test suite self-contained.** Replaced the `../commercial-releases/license-authority` import
      with `LICENSE_AUTHORITY_PATH` override support plus an ephemeral Ed25519 test signer (`LOOM_LICENSE_PUBLIC_KEY_B64`)
      and decoupled `loom_enterprise.privacy` from `loom-fabric`.
- [x] **P0 — one-command demo.** Added `python -m loom_enterprise.demo` plus `Dockerfile` and `docker-compose.yml`
      starting on `:8087`, seeding demo SQLite WAL state (`cluster`, `sl_gas_ledger`, `fiber_leases`), and printing a sample PII prompt.
- [ ] **P1 — record the 3-minute proof.** Email + card number + API key in a prompt → scrub → external call →
      rehydrate; show `entities_redacted` and the tamper-evident audit chain in the Executive Cockpit (`GET /`).
- [x] **P1 — price sheet.** Published `PRICING.md` beside `BUYER_AND_INVESTOR_PACKET.md` with Community/Eval, Team Pro, Enterprise Air-Gapped, and OEM tiers plus `.lic` field mapping and SLA terms.
- [x] **P1 — remove committed state** (`clothos_state.db`, `enterprise_state.db`) and add a seed script (`loom_enterprise.demo.seed_demo_state`, `data/` gitignored, zero eager DB creation on import).
- [ ] **P2 — two design-partner calls** with healthcare/legal/finance; log objections verbatim in `INTERVIEWS.md`.
- [x] **P2 — threat model.** Published `THREAT_MODEL.md` documenting assets, trust boundaries, zero-PII audit invariant, ephemeral vault clearing, and explicit scrubber limitations.

## Decisions already made
- BSL-1.1: free for personal/single-node, paid for business/multi-node/OEM.
- Offline Ed25519 `.lic` verification, no phone-home.
- Data plane stays on the customer's hardware; only policy/metering is central.

## Open questions
- Is the product the gateway, the scrubber, or the fleet telemetry? (Recommendation: the scrubber + gateway.)
- Do we ship a signed Windows installer or Docker only?

## Context worth preserving
- `BUYER_AND_INVESTOR_PACKET.md` already answers 'who buys and why' — do not rewrite it, extend it.
- The privacy claim is only credible if the audit log is tamper-evident. That is the next technical differentiator.

## Change log
| Date | Change |
| :--- | :--- |
| 2026-12-05 | Packaged v1.2.0 downloadable self-networking app (`loom_enterprise/mesh/` discovery/gossip/failover + `UsageMeteringLedger`, `app_launcher.py`, `install.ps1`, `install.sh`, 4-tab UI) and authored `BUSINESS_PLAN.md` + `FINANCIAL_PLAN.md` |
| 2026-12-05 | Added tamper-evident SHA-256 audit chain (`audit/ledger.py`), compliance policy engine + Luhn/PEM/JWT/API-key detection, Anthropic `/v1/messages` proxy, upgraded Executive Cockpit, `loom-enterprise` CLI, CI workflow, `PRICING.md`, and `THREAT_MODEL.md` |
| 2026-12-05 | Decoupled `loom_enterprise.privacy` from `loom.*`, made `tests/test_enterprise_suite.py` self-contained, and added `python -m loom_enterprise.demo` + `Dockerfile` + `docker-compose.yml` |
| 2026-11-30 | Created; identified the cross-repo test dependency as the top blocker |