# Threat Model — Loom Fabric Enterprise

This document describes what **Loom Fabric Enterprise** protects against, where trust boundaries sit, and what its scrubber explicitly does **not** catch.

---

## 1. Assets Protected
- **Credentials & Cryptographic Material**: OpenAI/Anthropic/Stripe/AWS/GitHub API keys, JWT bearer tokens, PEM private keys, Ethereum wallet addresses.
- **Regulated Identity & Payment Data**: Email addresses, US SSNs, Luhn-validated payment card PANs, and (with Enterprise compliance packs) HIPAA MRNs/DOBs/US phones and PCI IBANs/CVVs.
- **Audit Integrity**: Chronological proof of redactions, policies applied, upstream targets, and digests via SHA-256 hash chaining (`audit_chain`).
- **Licensing Authority**: Offline Ed25519 signature verification without transmitting tenant telemetry externally.

---

## 2. Trust Boundaries
1. **Local Boundary (`127.0.0.1` / Customer VPC)**: Holds the raw prompt, ephemeral `RehydrationVault`, SQLite WAL database (`data/enterprise_state.db`), and Ed25519 `.lic` file.
2. **Egress Boundary (`/v1/chat/completions`, `/v1/messages`)**: Only the scrubbed prompt leaves the gateway toward the configured upstream (`LOOM_UPSTREAM_URL` or `LOOM_ANTHROPIC_URL`).
3. **Zero-PII Audit Invariant**: `audit_chain` stores **SHA-256 digests (`prompt_sha256`, `scrubbed_sha256`) and category counts only** — raw prompt text and raw sensitive values are **never** written to disk in the audit table.
4. **Ephemeral Vault Lifecycle**: Each request constructs a fresh `RehydrationVault()`, rehydrates any echoed tokens in the response, and calls `vault.clear()` in a `finally:` block so secrets are never retained across requests in process memory.

---

## 3. Explicit Scrubber Scope & Limitations
Pattern-based deterministic scrubbing provides microsecond latency and predictable behavior, with clear boundaries:
- **Does catch**:
  - PEM private key blocks, known provider key prefixes (`sk-`, `sk-proj-`, `sk-ant-`, `sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `AIza`), JWTs, emails, SSNs, Luhn-valid 13–19 digit card numbers, IPv4 addresses, ETH wallets, custom `LOOM_PROPRIETARY_TERMS`, and HIPAA/PCI identifiers under paid packs.
- **Does NOT catch**:
  - **Images / screenshots / PDFs**: The proxy inspects text payloads only; OCR is out of scope.
  - **Obfuscated / encoded secrets**: Arbitrary base64, hex-encoded, rot13, or split secrets inserted deliberately across messages.
  - **Free-form human names / unstructured context**: General prose names (`"John Doe"`) or paraphrased business secrets without NER or custom `LOOM_PROPRIETARY_TERMS`.
  - **Keys with custom/unknown prefixes**: High-entropy strings lacking a recognized prefix/context tag.

*Operators deploying upstream cloud models in high-risk environments should combine `strict` mode with network egress allowlists and transport TLS.*
