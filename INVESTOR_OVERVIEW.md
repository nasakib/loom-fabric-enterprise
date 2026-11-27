# Loom Fabric Enterprise — Investor & Commercial Overview

## 1. The Problem
Mid-market and regulated enterprises (healthcare, legal, finance, defense, hardware R&D) face three blockers when adopting AI and local compute:
1. **Data Leakage**: Employees paste PII, source code, and API keys into cloud LLMs.
2. **Cluster & State Fragility**: Ad-hoc local AI scripts suffer from flat-file race conditions, port sprawl, and hardcoded hardware assumptions.
3. **Air-Gapped Licensing**: Regulated buyers cannot run SaaS tools that require constant external phone-home.

## 2. The Solution (`loom-fabric-enterprise`)
A single, self-contained enterprise gateway (`:8087`) combining:
- **Zero-Trust Privacy Proxy (`TorqueScrubber`)**: Automatically redacts PII/secrets in-flight before upstream LLM calls and rehydrates responses locally.
- **Hardware Auto-Discovery**: Dynamically discovers NVIDIA (NVML) and AMD/other GPUs without static hardware profiles.
- **Atomic SQLite WAL State Plane**: Eliminates concurrent JSON file corruption under multi-worker load.
- **Parametric 3D CAD API**: Exports manufacturing-ready binary `.stl` and ISO-10303-21 `.step` solids.
- **Offline Ed25519 Licensing**: Cryptographically signed `.lic` files work 100% air-gapped.

## 3. Commercialization & IP Moat
- **Open-Core / BSL-1.1 Model**: Source-available for security audits and single-node personal evaluation; paid commercial license required for production, multi-node clusters, compliance packs, and OEM redistribution.
- **Revenue Streams**:
  1. **Team / Pro** (per-node/seat `.lic`)
  2. **Enterprise Air-Gapped** (annual site license + compiled `.whl`/container builds)
  3. **OEM SDK Licensing** (embedding privacy proxy or CAD kernel into third-party products)
