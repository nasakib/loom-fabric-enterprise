"""Comprehensive self-contained verification suite for Loom Fabric Enterprise."""

from __future__ import annotations

import base64
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
from typing import List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from loom_enterprise.cli import main as cli_main  # noqa: E402
from loom_enterprise.demo import SAMPLE_PII_PROMPT, seed_demo_state  # noqa: E402
from loom_enterprise.gateway.app import app  # noqa: E402
from loom_enterprise.privacy.scrubber import RehydrationVault, TorqueScrubber  # noqa: E402


def _mint_test_license(
    *,
    org: str,
    product: str = "torque-gateway-pro",
    features: Optional[List[str]] = None,
    days: int = 30,
    priv_key: Optional[Ed25519PrivateKey] = None,
) -> tuple[dict, str, Optional[Ed25519PrivateKey]]:
    """Mint an Ed25519 test license (uses LICENSE_AUTHORITY_PATH if set, else ephemeral test key)."""
    auth_dir = os.environ.get("LICENSE_AUTHORITY_PATH", "").strip()
    if auth_dir and (Path(auth_dir) / "issue_license.py").is_file():
        spec = importlib.util.spec_from_file_location("lic_auth", Path(auth_dir) / "issue_license.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        _, pub_b64 = mod.ensure_keypair()
        lic = mod.issue_license(org=org, product=product, features=features or ["enterprise_compliance"], days=days)
        return lic, pub_b64, None

    priv = priv_key or Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    now = dt.datetime.now(dt.timezone.utc)
    payload = {
        "org": org,
        "product": product,
        "tier": "enterprise",
        "max_nodes": 4,
        "max_gpus": 8,
        "features": sorted(set(features or ["enterprise_compliance"])),
        "issued_at": now.isoformat(),
        "expires_at": (now + dt.timedelta(days=days)).isoformat(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = priv.sign(canonical)
    return {"payload": payload, "signature": base64.b64encode(sig).decode("ascii")}, pub_b64, priv


def test_scrubber_luhn_and_secret_detection():
    sample = (
        "PEM: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeymaterial123\n-----END RSA PRIVATE KEY-----\n"
        "Stripe: sk_live_1234567890abcdef1234 "
        "Anthropic: sk-ant-abcdef1234567890abcdef "
        "AWS: AKIAIOSFODNN7EXAMPLE "
        "GitHub: ghp_1234567890abcdefghijklmnop "
        "JWT: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk "
        "Email: alice@acme.com SSN: 123-45-6789 "
        "ValidCardA: 4111-1111-1111-1111 ValidCardB: 4242 4242 4242 4242 "
        "OrderIDNotCard: 1234-5678-1234-5678"
    )
    vault = RehydrationVault()
    scrubber = TorqueScrubber(vault=vault)
    res = scrubber.tokenize_and_store(sample)

    assert "1234-5678-1234-5678" in res.scrubbed_text  # non-Luhn ID preserved
    for leaked in (
        "MIIEowIBAAKCAQEAtestkeymaterial123",
        "sk_live_1234567890abcdef1234",
        "sk-ant-abcdef1234567890abcdef",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_1234567890abcdefghijklmnop",
        "eyJhbGciOiJIUzI1NiJ9",
        "alice@acme.com",
        "123-45-6789",
        "4111-1111-1111-1111",
        "4242 4242 4242 4242",
    ):
        assert leaked not in res.scrubbed_text

    assert res.categories.get("CREDIT_CARD") == 2
    assert res.categories.get("PEM_KEY") == 1
    assert res.categories.get("JWT") == 1
    assert res.categories.get("EMAIL") == 1
    assert res.categories.get("SSN") == 1
    assert res.categories.get("API_KEY", 0) >= 4
    assert scrubber.rehydrate(res.scrubbed_text, res.vault_token_map) == sample


def test_ephemeral_vault_isolation(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(tmp_path / "ephemeral.db"))
    monkeypatch.setenv("LOOM_UPSTREAM_URL", "http://127.0.0.1:1/unreachable")
    client = TestClient(app)

    r1 = client.post("/v1/privacy/scrub", json={"text": "First secret alice@acme.com"})
    assert r1.status_code == 200
    tok1 = r1.json()["rehydration_tokens"][0]

    # Second request must NOT resolve tokens minted for the first request
    r2 = client.post(
        "/v1/chat/completions",
        json={"model": "qwen2.5:7b", "messages": [{"role": "user", "content": f"Echo {tok1} for bob@acme.com"}]},
    )
    assert r2.status_code == 200
    content2 = r2.json()["choices"][0]["message"]["content"]
    assert "alice@acme.com" not in content2
    assert "bob@acme.com" in content2


def test_tamper_evident_audit_chain_detects_db_modification(tmp_path: Path, monkeypatch):
    db_path = tmp_path / "audit.db"
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(db_path))
    monkeypatch.setenv("LOOM_UPSTREAM_URL", "http://127.0.0.1:1/unreachable")
    client = TestClient(app)

    assert client.post("/v1/privacy/scrub", json={"text": SAMPLE_PII_PROMPT}).status_code == 200
    assert client.post(
        "/v1/chat/completions",
        json={"model": "qwen2.5:7b", "messages": [{"role": "user", "content": "Review for alice@acme.com"}]},
    ).status_code == 200

    ver = client.get("/v1/audit/verify").json()
    assert ver["valid"] is True
    assert ver["checked_events"] >= 2

    # Zero-PII invariant: raw PII strings never persisted in audit_chain rows
    with sqlite3.connect(str(db_path)) as conn:
        raw_dump = json.dumps([tuple(r) for r in conn.execute("SELECT * FROM audit_chain").fetchall()])
        assert "alice@acme.com" not in raw_dump
        assert "4111-1111-1111-1111" not in raw_dump

        # Tamper with event #1 and verify hash-chain check catches it cleanly
        conn.execute("UPDATE audit_chain SET entities_redacted = 0 WHERE seq = 1")
        conn.commit()

    tampered_ver = client.get("/v1/audit/verify").json()
    assert tampered_ver["valid"] is False
    assert tampered_ver["broken_at_seq"] == 1


def test_policy_and_export_ed25519_license_gating(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(tmp_path / "licensed.db"))
    monkeypatch.delenv("CLOTHOS_LICENSE_FILE", raising=False)

    valid_lic, pub_b64, priv = _mint_test_license(org="Investor Demo Corp", days=30)
    monkeypatch.setenv("LOOM_LICENSE_PUBLIC_KEY_B64", pub_b64)
    client = TestClient(app)

    # Unlicensed requests to enterprise policy / audit export fail with 402
    r_hipaa_denied = client.post(
        "/v1/privacy/scrub",
        json={"text": "MRN: MRN-88412A DOB: 1990-04-12 Call 404-555-0199", "policy": "hipaa"},
    )
    assert r_hipaa_denied.status_code == 402
    assert client.get("/v1/audit/export?format=csv").status_code == 402

    # Valid Ed25519 license unlocks HIPAA policy & CSV export
    valid_path = tmp_path / "investor.lic"
    valid_path.write_text(json.dumps(valid_lic), encoding="utf-8")
    r_status = client.get("/v1/license/status", params={"license_path": str(valid_path)})
    assert r_status.status_code == 200 and r_status.json()["licensed"] is True
    assert r_status.json()["payload"]["org"] == "Investor Demo Corp"

    r_hipaa_ok = client.post(
        "/v1/privacy/scrub",
        json={"text": "MRN: MRN-88412A DOB: 1990-04-12 Call 404-555-0199", "policy": "hipaa"},
        headers={"X-Loom-License-Path": str(valid_path)},
    )
    assert r_hipaa_ok.status_code == 200
    body_h = r_hipaa_ok.json()
    assert "MRN-88412A" not in body_h["scrubbed_text"]
    assert "1990-04-12" not in body_h["scrubbed_text"]
    assert "404-555-0199" not in body_h["scrubbed_text"]
    assert body_h["entities_redacted"] >= 3

    r_export = client.get("/v1/audit/export?format=csv", params={"license_path": str(valid_path)})
    assert r_export.status_code == 200
    assert "entry_hash" in r_export.text

    # Tampered and expired licenses remain rejected
    tampered = json.loads(json.dumps(valid_lic))
    tampered["payload"]["org"] = "Attacker Corp"
    tampered_path = tmp_path / "tampered.lic"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    assert client.get("/v1/license/status", params={"license_path": str(tampered_path)}).json()["licensed"] is False
    assert client.get("/v1/audit/export?format=csv", params={"license_path": str(tampered_path)}).status_code == 402

    expired_lic, _, _ = _mint_test_license(org="Expired Corp", days=-1, priv_key=priv)
    expired_path = tmp_path / "expired.lic"
    expired_path.write_text(json.dumps(expired_lic), encoding="utf-8")
    r_exp = client.get("/v1/license/status", params={"license_path": str(expired_path)}).json()
    assert r_exp["licensed"] is False
    assert "expired" in r_exp["detail"].lower()
    assert client.get("/v1/audit/export?format=csv", params={"license_path": str(expired_path)}).status_code == 402


def test_openai_and_anthropic_dropin_endpoints(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(tmp_path / "dropin.db"))
    monkeypatch.setenv("LOOM_UPSTREAM_URL", "http://127.0.0.1:1/unreachable")
    monkeypatch.setenv("LOOM_OLLAMA_TAGS_URL", "http://127.0.0.1:1/unreachable")
    monkeypatch.delenv("LOOM_ANTHROPIC_API_KEY", raising=False)
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert "Loom Fabric Enterprise" in client.get("/").text

    r_models = client.get("/v1/models")
    assert r_models.status_code == 200
    assert r_models.json()["object"] == "list"
    assert len(r_models.json()["data"]) >= 1

    r_chat = client.post(
        "/v1/chat/completions",
        json={"model": "qwen2.5:7b", "messages": [{"role": "user", "content": "Email alice@acme.com"}]},
    )
    assert r_chat.status_code == 200
    assert int(r_chat.headers["X-Loom-Privacy-Redacted"]) >= 1
    assert len(r_chat.headers["X-Loom-Audit-Hash"]) == 64

    r_ant = client.post(
        "/v1/messages",
        json={
            "model": "claude-sonnet-4-5",
            "max_tokens": 128,
            "system": "Support SSN 123-45-6789",
            "messages": [{"role": "user", "content": [{"type": "text", "text": "Reply to alice@acme.com"}]}],
        },
    )
    assert r_ant.status_code == 200
    ant_body = r_ant.json()
    assert ant_body["type"] == "message"
    assert ant_body["privacy_audit"]["entities_redacted"] >= 2
    assert int(r_ant.headers["X-Loom-Audit-Seq"]) >= 2

    assert client.get("/v1/policy/profiles").status_code == 200
    assert "gpus" in client.get("/v1/telemetry/hardware").json()
    assert client.get("/v1/state/wal_status").json()["journal_mode"] == "WAL"
    assert "loom_enterprise_audit_chain_valid 1" in client.get("/v1/metrics").text


def test_demo_seed_and_cli_audit_verify(tmp_path: Path, monkeypatch, capsys):
    demo_db = tmp_path / "demo_state.db"
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(demo_db))
    status = seed_demo_state(demo_db)
    assert status["journal_mode"] == "WAL"
    assert "cluster" in status["namespaces"]
    assert "sl_gas_ledger" in status["namespaces"]
    assert "fiber_leases" in status["namespaces"]
    assert status["audit_chain"]["valid"] is True
    assert status["audit_chain"]["checked_events"] >= 2

    rc = cli_main(["audit-verify", "--db", str(demo_db)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True
