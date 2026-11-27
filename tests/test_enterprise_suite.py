"""Verification suite for Loom Fabric Enterprise."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from loom_enterprise.gateway.app import app  # noqa: E402


def test_enterprise_endpoints_and_ui():
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert "Loom Fabric Enterprise" in client.get("/").text

    r_scrub = client.post("/v1/privacy/scrub", json={"text": "Email alice@acme.com sk-1234567890abcdef1234567890"})
    assert r_scrub.status_code == 200
    assert "alice@acme.com" not in r_scrub.json()["scrubbed_text"]
    assert r_scrub.json()["entities_redacted"] >= 1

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
    body = r_chat.json()
    assert body["privacy_audit"]["entities_redacted"] >= 1
    assert len(body["choices"]) == 1


def test_enterprise_ed25519_license_verification(tmp_path: Path):
    sys.path.insert(0, str(ROOT.parent / "commercial-releases" / "license-authority"))
    from issue_license import issue_license

    lic = issue_license(org="Investor Demo Corp", product="torque-gateway-pro", features=["enterprise_compliance"])
    lic_path = tmp_path / "investor.lic"
    lic_path.write_text(json.dumps(lic), encoding="utf-8")

    client = TestClient(app)
    r = client.get("/v1/license/status", params={"license_path": str(lic_path)})
    assert r.status_code == 200
    assert r.json()["licensed"] is True
    assert r.json()["payload"]["org"] == "Investor Demo Corp"
