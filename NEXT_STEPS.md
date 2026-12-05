# NEXT_STEPS — `loom-fabric-enterprise`

> Running document. Update it when you finish something, not when you remember.
> **Last updated:** 2026-11-30 · **Owner:** Najmos Sakib · **Audit report:** [../_PORTFOLIO/ANALYSIS/02_loom-fabric-enterprise.md]

---

## Status

- **Phase:** productised extract, pre-revenue
- **Health:** 17 source files, 1,685 LOC, 2 tests, clean git, public BSL repo.
- **Blocking:** demo is not one-command; tests depend on a sibling folder; no price.

## Do next (in order)

- [ ] **P0 — make the test suite self-contained.** Replace the `../commercial-releases/license-authority` import
      with an env var (`LICENSE_AUTHORITY_PATH`) plus a committed **test-only** key pair. A buyer must be able to
      run `pytest` after cloning.
- [ ] **P0 — one-command demo.** `docker compose up` (or `python -m loom_enterprise.demo`) that starts on `:8087`,
      seeds a demo tenant, and opens the cockpit. Include a sample prompt with fake PII.
- [ ] **P1 — record the 3-minute proof.** Email + card number + API key in a prompt → scrub → external call →
      rehydrate; show `entities_redacted` and the audit log.
- [ ] **P1 — price sheet.** Three tiers (single node / cluster / OEM), what the `.lic` fields map to, support terms.
      Put it beside `BUYER_AND_INVESTOR_PACKET.md`.
- [ ] **P1 — remove committed state** (`clothos_state.db`, `enterprise_state.db`) and add a seed script.
- [ ] **P2 — two design-partner calls** with healthcare/legal/finance; log objections verbatim in `INTERVIEWS.md`.
- [ ] **P2 — threat model.** What the scrubber misses (images, base64, non-Latin scripts), where logs live,
      what leaves the machine. Publish it; security buyers ask.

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
| 2026-11-30 | Created; identified the cross-repo test dependency as the top blocker |