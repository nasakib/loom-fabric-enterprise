# Loom Fabric Enterprise — Business Plan

> **One-sentence summary:** A single downloadable desktop and server app that installs on any laptop, workstation, or GPU box, connects peers into a shared private AI network in one click, scrubs sensitive PII and secrets *before* prompts leave the machine, and logs every action to a tamper-evident SHA-256 audit chain.

---

## 1. The Problem We Solve (In Plain English)

Every company using ChatGPT, Claude, or internal open-weight models hits the exact same three walls:

1. **The Data-Leak Wall:** Employees paste customer emails, SSNs, credit cards, API keys, and patient records straight into AI chats. Blocking AI hurts productivity; allowing it unguarded fails HIPAA, PCI-DSS, SOC 2, and client NDAs.
2. **The Proof Wall:** Security teams ask *"Prove we never sent raw customer SSNs to an external model in Q3."* Most AI gateways either log the raw PII (creating a second breach risk!) or keep no cryptographically verifiable proof at all.
3. **The Scattered-Hardware Wall:** Teams already own gaming GPUs, Mac Studios, Linux workstations, and cloud VMs sitting idle across offices or over Tailscale—but wiring Kubernetes, Ray, TLS certs, and reverse proxies just to share capacity takes weeks of DevOps time.

---

## 2. The Solution: Download -> Connect -> Protected AI Mesh

Instead of deploying three heavy SaaS tools, the customer downloads **one self-contained app** (`loom-app` via `install.ps1` / `install.sh` / Docker / `pip install -e .`):

1. **Download & Run (`install.ps1` / `install.sh` / `loom-app`):**
   - Auto-detects the machine's CPU cores, RAM, NVIDIA/AMD/Apple GPUs, and active network transports (`localhost`, LAN IPv4, optional Tailscale / WireGuard).
   - Opens as a clean standalone desktop app window (`Network & Connect`, `Privacy Airlock`, `Audit Chain`, `Usage & Licensing`).
2. **Connect to the Network Using the Network Itself:**
   - Paste **any single peer URL** into the `Network & Connect` tab (or run `loom-app --join http://<peer>:8087`).
   - Nodes automatically swap peer tables over 1-hop gossip (`POST /v1/mesh/join` -> `POST /v1/mesh/gossip`), aggregate pooled GPUs/VRAM/RAM, and route failover requests to the healthiest high-VRAM peer automatically.
   - **Zero-trust invariant:** Sensitive PII and API keys are stripped *at the origin node* (`RehydrationVault` stays ephemeral in local RAM). Remote peers receive **only scrubbed tokens** (`<<SEC_...>>`) and `X-Loom-Mesh-Hop: 1`.
3. **Drop-In Protection & Tamper-Evident Audit:**
   - Existing apps only change one line (`base_url="http://127.0.0.1:8087/v1"` for OpenAI SDK or `http://127.0.0.1:8087` for Anthropic SDK).
   - Every prompt and response passes through `TorqueScrubber`, logs a **zero-PII** entry in the SHA-256 hash-chained SQLite WAL ledger (`TamperEvidentAuditLedger`), and writes an HMAC-SHA256 signed usage receipt (`UsageMeteringLedger`).

---

## 3. Ideal Customer Profile (Beachhead Segments)

| Segment | Why They Buy First | Trigger Event | Starting Plan |
| :--- | :--- | :--- | :--- |
| **Boutique Healthcare / Digital Clinics (15–150 staff)** | Staff want AI note-drafting & triage without violating HIPAA | Security questionnaire or BA agreement audit | **Enterprise Air-Gapped** (\$15k/yr) or **Team Pro** |
| **Financial Advisory, Tax & Fintech Teams** | Card numbers, SSNs, routing numbers, and API tokens appear daily in analyst workflows | PCI-DSS / SOC 2 Type II audit window | **Team Pro** (\$499/node/mo) -> **Enterprise** |
| **Law Firms & Boutique Consultancies** | Client privilege forbids raw client names/contracts reaching third-party logs | Client InfoSec vendor onboarding gate | **Enterprise Air-Gapped** (\$15k/yr) |
| **AI / Engineering Studios** | Developers paste live `sk-...` / `ghp_...` / AWS keys into coding assistants; team has 2–8 GPU workstations across offices | Secret leak incident or GPU sharing need | **Community Free** -> **Team Pro** |

---

## 4. Go-to-Market Strategy (Low Friction, Land-and-Expand)

### Motion 1: Product-Led Download (`Community / Eval`, \$0)
- **Developer / IT lead installs in under 2 minutes** (`install.ps1` or `docker compose up`) with zero credit card, zero cloud account, and zero phone-home.
- They test the interactive 3-column **Privacy Airlock** on real internal documents and connect 2 laptops/workstations on the LAN to see automatic failover work immediately.

### Motion 2: Team Upgrade (`Team Pro`, \$499/node/month or \$49/seat/month)
- Triggered when the team moves from 1 evaluation machine to sharing 2–8 nodes across workstations/offices, needs OpenMetrics fleet monitoring, or wants next-business-day SLA.

### Motion 3: Regulated Annual Contract (`Enterprise Air-Gapped`, \$15,000/year)
- Triggered the moment CISO / Legal asks for:
  1. `hipaa`, `pci`, or `strict` compliance packs,
  2. One-click **CSV / JSON SHA-256 audit log export** for external auditors, or
  3. **Offline Ed25519 `.lic` licensing** inside an air-gapped VPC with zero external calls.
- Because license checks are offline (`loom_enterprise/licensing/license_gate.py`), procurement clears firewall review cleanly in days rather than months.

---

## 5. Competitive Advantage & Defensive Moat

| Capability | Raw Cloud APIs | SaaS Proxy Gateways | DIY Ollama + Nginx | **Loom Fabric Enterprise** |
| :--- | :--- | :--- | :--- | :--- |
| Data stays on your machine before leaving | No | No (SaaS proxy sees raw PII first) | Yes, if single box | **Yes (local RAM RehydrationVault)** |
| Works across customer LAN / Tailscale nodes automatically | No | No | Manual DevOps | **Yes (1-click peer join + 1-hop gossip)** |
| Tamper-evident SHA-256 audit proof without storing PII | No | Vendor DB logs | No | **Yes (local hash chain + CSV/JSON export)** |
| Runs 100% air-gapped with offline cryptographic `.lic` | No | Impossible | Partial | **Yes (Ed25519 offline keys, BSL-1.1)** |

---

## 6. 18-Month Execution Roadmap

| Quarter | Focus | Concrete Milestones |
| :--- | :--- | :--- |
| **Q1 (Now)** | **App Packaging & Design Partners** | Ship v1.2.0 downloadable self-networking app + 3-minute demo recording; sign 2–3 unpaid design partners in healthcare/fintech/legal and log objections verbatim. |
| **Q2** | **First Paid Conversions & Billing Hook** | Convert 2 design partners to annual Enterprise (\$15k site license) or Team Pro; connect `UsageMeteringLedger` receipts to Stripe metered invoicing / CSV enterprise billing export. |
| **Q3** | **Signed Installers & SSO / RBAC** | Ship signed Windows `.msi` / macOS `.pkg` bundles; add optional SAML/OIDC SSO for multi-user team dashboards; expand to 10 paying organizations. |
| **Q4–Q6** | **OEM Partnerships & Regulated Scale** | Sign 1–2 OEM / Managed Service Provider (MSP) bundle agreements; expand Enterprise compliance templates (FedRAMP / GDPR custom pack builder). |
