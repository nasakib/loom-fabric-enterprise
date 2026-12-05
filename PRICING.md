# Pricing & Commercial Licensing Tiers — Loom Fabric Enterprise

`loom-fabric-enterprise` is **source-available under BSL 1.1**:
- **Personal, academic, and single-node evaluation use** is **free**.
- **Commercial production, multi-node/multi-GPU clusters, regulated compliance packs, hosted SaaS, or OEM redistribution** requires an offline-verifiable **Ed25519 `.lic` key**.

---

## 1. Tiers at a Glance

| Tier | List Price | Deployment Scope | Unlocked Features | Support & SLA |
| :--- | :--- | :--- | :--- | :--- |
| **Community / Eval** | **Free** (`BSL-1.1`) | 1 node, personal or non-production testing | Standard PII scrubber, OpenAI/Anthropic proxy, SHA-256 audit log view & verification, SQLite WAL state | Community / GitHub issues |
| **Team Pro** | **$499 / node / month** (or $49 / seat / month) | Up to 8 nodes / 16 GPUs per `.lic` | Everything in Eval + multi-node mesh routing + OpenMetrics fleet export + automated audit reports | Business-hours email, next-business-day response |
| **Enterprise Air-Gapped** | **$15,000 / year** (site license) | Unlimited internal nodes / air-gapped VPCs | Everything in Pro + **`enterprise_compliance`** (`hipaa`, `pci`, `strict` policy packs & JSON/CSV audit export) + offline `.lic` with zero phone-home + compiled native distribution | Dedicated onboarding, 4-hour critical SLA, custom term packs |
| **OEM / Redistribution** | **Custom annual royalty** | Embedded inside vendor software/appliances | White-label distribution rights for the privacy proxy, scrubber, and WAL state engine | Engineering co-design + priority patches |

---

## 2. How `.lic` Payload Fields Map to Runtime Enforcement

Every issued `.lic` file contains a canonical JSON `payload` signed with an offline Ed25519 private key:

```json
{
  "org": "Acme Health Systems",
  "product": "torque-gateway-pro",
  "tier": "enterprise",
  "max_nodes": 8,
  "max_gpus": 16,
  "features": ["cluster_mesh", "enterprise_compliance"],
  "issued_at": "2026-12-05T00:00:00+00:00",
  "expires_at": "2027-12-05T00:00:00+00:00"
}
```

| Field | Enforcement Behavior |
| :--- | :--- |
| `product` | Must match `"torque-gateway-pro"` or `"all"`. |
| `expires_at` | Checked against UTC system clock offline; expired keys fail closed (`licensed: false` / HTTP `402`). |
| `features` | `"enterprise_compliance"` unlocks `/v1/audit/export` and `hipaa`, `pci`, `strict` policy packs. `"cluster_mesh"` governs multi-node deployments. |
| `max_nodes` / `max_gpus` | Contracted fleet capacity recorded inside the signed license artifact and audit metadata. |
| `signature` | Verified offline against the embedded Ed25519 public key in `loom_enterprise/licensing/license_gate.py`. |

---

## 3. Verification & Purchase Flow

1. Run `python -m loom_enterprise.demo` to validate redaction and hash-chain verification locally.
2. Contact **VectorCore Holdings (`sales@vectorcore.holdings`)** with your organization name, target node/GPU count, and compliance requirements.
3. Receive your signed `.lic` file, place it at `~/.clothos/license.lic` (or set `CLOTHOS_LICENSE_FILE`), and verify offline:
   ```bash
   loom-enterprise license-check --license /path/to/company.lic --feature enterprise_compliance
   ```
