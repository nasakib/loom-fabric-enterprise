"""Self-contained verification suite for Loom Fabric Enterprise."""

from __future__ import annotations

import base64
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import sys
from typing import List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from loom_enterprise.demo import SAMPLE_PII_PROMPT, seed_demo_state  # noqa: E402
from loom_enterprise.gateway.app import app  # noqa: E402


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


def test_enterprise_endpoints_and_ui(monkeypatch):
    monkeypatch.setenv("LOOM_UPSTREAM_URL", "http://127.0.0.1:1/unreachable")
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert "Loom Fabric Enterprise" in client.get("/").text

    r_scrub = client.post("/v1/privacy/scrub", json={"text": SAMPLE_PII_PROMPT})
    assert r_scrub.status_code == 200
    body_scrub = r_scrub.json()
    assert "alice@acme.com" not in body_scrub["scrubbed_text"]
    assert "4111-1111-1111-1111" not in body_scrub["scrubbed_text"]
    assert "sk-proj-demo1234567890abcdef" not in body_scrub["scrubbed_text"]
    assert body_scrub["entities_redacted"] >= 3

    r_hw = client.get("/v1/telemetry/hardware")
    assert r_hw.status_code == 200
    assert "gpus" in r_hw.json()

    r_wal = client.get("/v1/state/wal_status")
    assert r_wal.status_code == 200
    assert r_wal.json()["journal_mode"] == "WAL"

    r_chat = client.post(
        "/v1/chat/completions",
        json={"model": "qwen2.5:7b", "messages": [{"role": "user", "content": "Reply OK for alice@acme.com"}]},
    )
    assert r_chat.status_code == 200
    body_chat = r_chat.json()
    assert body_chat["privacy_audit"]["entities_redacted"] >= 1
    assert body_chat["privacy_audit"]["rehydrated"] is True
    assert len(body_chat["choices"]) == 1


def test_enterprise_ed25519_license_verification(tmp_path: Path, monkeypatch):
    valid_lic, pub_b64, priv = _mint_test_license(org="Investor Demo Corp", days=30)
    monkeypatch.setenv("LOOM_LICENSE_PUBLIC_KEY_B64", pub_b64)

    client = TestClient(app)

    valid_path = tmp_path / "investor.lic"
    valid_path.write_text(json.dumps(valid_lic), encoding="utf-8")
    r_valid = client.get("/v1/license/status", params={"license_path": str(valid_path)})
    assert r_valid.status_code == 200
    assert r_valid.json()["licensed"] is True
    assert r_valid.json()["payload"]["org"] == "Investor Demo Corp"

    tampered = json.loads(json.dumps(valid_lic))
    tampered["payload"]["org"] = "Attacker Corp"
    tampered_path = tmp_path / "tampered.lic"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    r_tampered = client.get("/v1/license/status", params={"license_path": str(tampered_path)})
    assert r_tampered.status_code == 200
    assert r_tampered.json()["licensed"] is False
    assert "Invalid Ed25519" in r_tampered.json()["detail"]

    expired_lic, _, _ = _mint_test_license(org="Expired Corp", days=-1, priv_key=priv)
    expired_path = tmp_path / "expired.lic"
    expired_path.write_text(json.dumps(expired_lic), encoding="utf-8")
    r_expired = client.get("/v1/license/status", params={"license_path": str(expired_path)})
    assert r_expired.status_code == 200
    assert r_expired.json()["licensed"] is False
    assert "expired" in r_expired.json()["detail"].lower()


def test_demo_seed_populates_sqlite_wal(tmp_path: Path, monkeypatch):
    demo_db = tmp_path / "demo_state.db"
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(demo_db))
    status = seed_demo_state(demo_db)
    assert status["journal_mode"] == "WAL"
    assert "cluster" in status["namespaces"]
    assert "sl_gas_ledger" in status["namespaces"]
    assert "fiber_leases" in status["namespaces"]
