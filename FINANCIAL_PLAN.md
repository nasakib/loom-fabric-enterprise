# Loom Fabric Enterprise — Financial Plan & Unit Economics

> **Transparency Note:** Projections below combine our published price sheet (`PRICING.md`) and implemented local usage metering (`loom_enterprise/mesh/metering.py`) with explicit operational assumptions. Current `v1.2.0` records signed HMAC-SHA256 receipts locally (`local_hmac_sha256_wal`); live Stripe card charging and multi-party automated clearing are Phase 2 billing integrations triggered once initial customer volume warrants automation.

---

## 1. Revenue Streams & Pricing Architecture

| Revenue Stream | Price Schedule | Target Customer | How It Meters / Enforces |
| :--- | :--- | :--- | :--- |
| **1. Community / Eval** | **\$0** (`BSL-1.1`) | Individual devs, students, single-node PoC | 1 node, `standard` policy, read-only audit chain |
| **2. Team Pro** | **\$499 / node / mo** (\$4,990/yr billed annually) or **\$49 / seat / mo** | 5–40 person engineering, AI, or advisory teams | Multi-node mesh + OpenMetrics + SLA via Ed25519 `.lic` |
| **3. Enterprise Air-Gapped** | **\$15,000 / year** site license (baseline; \$25k–\$50k for multi-site + custom SLA) | Healthcare, finance, legal, defense/air-gapped VPC | Offline `.lic` with `enterprise_compliance` (`hipaa`, `pci`, `strict`, CSV/JSON audit export) |
| **4. Usage & Mesh Fee** *(Phase 2 Billing Hook)* | **\$0.0025 / 1K routed tokens** (**1% platform fee** = \$0.000025 / 1K tokens) | High-volume metered API / shared compute pools | Tracked now via HMAC-SHA256 WAL receipts (`/v1/metering/summary`); settled monthly via Stripe / invoice |
| **5. OEM / Redistribution** | **\$25,000+ / year** minimum commitment or per-appliance royalty | Software vendors & MSPs embedding the airlock | Custom OEM Ed25519 signing profile |

---

## 2. Unit Economics (Per Customer Cohort)

Because **data-plane inference runs on the customer's own hardware or customer-paid API keys**, our gross margin behaves like pure enterprise software (90%+):

| Metric | Team Pro (Avg 3 Nodes) | Enterprise Air-Gapped (Site License) |
| :--- | :--- | :--- |
| **Annual Contract Value (ACV)** | **\$17,964 / yr** (`3 x $499 x 12`) *(or \$14,970 w/ 2-mo annual discount)* | **\$15,000 / yr** (baseline) |
| **Vendor Hosting / Inference COGS** | **\$0** (runs on customer hardware) | **\$0** (runs inside customer VPC) |
| **Onboarding, Signing & Support COGS** | ~\$900 / yr (email support + updates) | ~\$1,800 / yr (onboarding + 4h SLA reserve) |
| **Gross Margin** | **~94%** | **~88%** |
| **Target CAC** *(PLG download -> inbound -> founder close)* | **\$2,500** | **\$4,500** |
| **CAC Payback Period** | **~2.0 months** | **~4.1 months** |
| **3-Year LTV** *(assuming 15% annual churn / 85% GRR)* | **~\$40,000** | **~\$37,000** |
| **LTV : CAC Ratio** | **16x** *(early PLG)* | **8.2x** |

---

## 3. Fixed Cost Structure & Break-Even Analysis (Lean Bootstrapped)

We intentionally avoid heavy cloud GPU burn. Customers bring their own silicon/API keys; the company only funds core engineering, code-signing certificates, test lab electricity/hardware, and security/legal overhead.

### Monthly Operating Budget (Pre-Scale Lean Phase: Months 1–12)

| Expense Category | Monthly Cost | Annualized | Notes |
| :--- | :--- | :--- | :--- |
| **Founder Engineering / Living Stipend** | \$4,000 | \$48,000 | Bootstrapped founder baseline (scales cleanly with ARR) |
| **Code-Signing Certs, Domains, CI & Test Hardware** | \$450 | \$5,400 | EV Authenticode cert (Windows SmartScreen), Apple Developer ID, CI runners |
| **Legal, Compliance Templates & Accounting** | \$650 | \$7,800 | BSL-1.1 / commercial EULA templates, CPA, LLC/Corp filings |
| **Travel / Design-Partner Sales & Demos** | \$400 | \$4,800 | Targeted industry outreach & demo collateral |
| **Total Monthly Burn (Fixed OpEx)** | **\$5,500 / mo** | **\$66,000 / yr** | |

### Exact Break-Even Math
- **At \$5,500 / month fixed burn:**
  - **4 Enterprise Air-Gapped annual contracts (\$15,000 each)** = **\$60,000 / yr** (almost full break-even after ~\$7k support COGS), **OR**
  - **11 Team Pro single-node subscriptions (\$499/mo)** = **\$5,489 / mo** gross revenue, **OR**
  - **Realistic Blended Break-Even:** **3 Enterprise (\$45,000/yr) + 5 Team Pro nodes (\$2,495/mo = \$29,940/yr) = \$74,940 ARR (~68k gross profit)** -> **Cash-flow positive at just 8 paying accounts.**

---

## 4. 24-Month Financial Scenarios (Conservative vs. Base vs. Growth)

*Note: Figures represent Annual Recurring Revenue (ARR) run-rate and cash net operating income assuming zero external VC required if operating under Lean Bootstrapped mode, or optional \$250k–\$500k pre-seed to hire 1 Enterprise AE + 1 Solutions Engineer.*

### Scenario A — Conservative (Bootstrapped Founder-Led Sales)
| Milestone | Free Installs | Team Pro Nodes | Enterprise Sites | ARR Run-Rate | Annualized OpEx + COGS | Net Annual Cash Flow |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Month 6** | 150 | 4 (\$1,996/mo) | 2 (\$30,000/yr) | **\$53,952** | ~\$71,000 | -\$17,048 |
| **Month 12** | 500 | 10 (\$4,990/mo) | 5 (\$75,000/yr) | **\$134,880** | ~\$80,000 | **+\$54,880** |
| **Month 18** | 1,200 | 18 (\$8,982/mo) | 9 (\$135,000/yr) | **\$242,784** | ~\$120,000 | **+\$122,784** |
| **Month 24** | 2,500 | 28 (\$13,972/mo) | 14 (\$210,000/yr) | **\$377,664** | ~\$175,000 | **+\$202,664** |

### Scenario B — Base Case (+1 Part-Time / Full-Time Enterprise AE in Month 9)
| Milestone | Free Installs | Team Pro Nodes | Enterprise Sites | OEM Deals | ARR Run-Rate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Month 6** | 300 | 6 | 3 | 0 | **\$80,928** |
| **Month 12** | 1,000 | 16 | 10 | 0 | **\$245,808** |
| **Month 18** | 3,000 | 32 | 18 | 1 (\$35k) | **\$496,616** |
| **Month 24** | 6,000 | 55 | 30 | 2 (\$75k) | **\$854,340** |

### Scenario C — High-Growth (With \$400k Pre-Seed & Dedicated Security Channel)
| Milestone | Team Pro Nodes | Enterprise Sites | OEM / Metered Revenue | ARR Run-Rate |
| :--- | :--- | :--- | :--- | :--- |
| **Month 12** | 30 | 18 | \$40,000 | **\$489,640** |
| **Month 24** | 110 | 55 | \$160,000 | **\$1,643,680** |

---

## 5. How the Metered Usage Ledger Supports Expansion Revenue

1. Every prompt routed through a node records a tamper-resistant local receipt at **\$0.0025 / 1K estimated tokens** (with a **1% platform fee schedule** tracked separately in `platform_fee_usd`).
2. **Today (`v1.2.0`):** Enterprises inspect `GET /v1/metering/summary` or the `Usage & Licensing` tab to allocate internal AI costs cleanly across departments (chargeback / showback) with cryptographically verifiable HMAC-SHA256 receipts.
3. **Phase 2 Expansion:** Enabling the optional Stripe Usage Connector lets MSPs and shared-cluster operators automatically bill clients or sub-teams for overflow peer tokens with a zero-dispute receipt trail.

---

## 6. Key Financial Risks & Practical Mitigations

| Risk | Impact | Concrete Mitigation |
| :--- | :--- | :--- |
| **Free tier cannibalization** | Users stay on 1 free node forever | Keep single-node `standard` free for viral adoption; enforce hard value gates (`hipaa`/`pci`/`strict` packs, CSV/JSON audit export, multi-node SLA) in signed `.lic` files. |
| **Long enterprise procurement cycles** | Delayed Q1 cash | Offer \$499/mo self-serve Team Pro via card/invoice for immediate departmental start, plus zero-cloud offline `.lic` deployment that skips vendor DPA wait times. |
| **Windows SmartScreen / macOS Gatekeeper friction** | Lower install conversion | Allocate \$450/mo budget from Day 1 to purchase an EV code-signing cert and Apple Developer ID once ready for public binary downloads. |
| **Audit / Compliance scope creep** | Support hours spike | Keep `THREAT_MODEL.md` crystal clear on regex/scrubber scope vs. legal BAA responsibilities; build deterministic policy packs rather than bespoke consulting fixes. |
