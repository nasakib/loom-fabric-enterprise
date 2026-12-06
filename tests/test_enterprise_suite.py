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
import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from loom_enterprise.cli import main as cli_main  # noqa: E402
from loom_enterprise.demo import SAMPLE_PII_PROMPT, seed_demo_state  # noqa: E402
from loom_enterprise.gateway.app import app  # noqa: E402
from loom_enterprise.mesh import network as mesh_network  # noqa: E402
from loom_enterprise.privacy.scrubber import RehydrationVault, TorqueScrubber  # noqa: E402
from loom_enterprise.state.state_store import SQLiteWALStateStore  # noqa: E402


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


def test_self_networking_mesh_join_and_gossip(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mesh_network, "detect_tailscale_ip", lambda timeout=1.5: None)
    db_seed = tmp_path / "seed.db"
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(db_seed))
    client = TestClient(app)

    r_id = client.get("/v1/mesh/identity")
    assert r_id.status_code == 200
    seed_id = r_id.json()
    assert seed_id["node_id"].startswith("node-")
    assert seed_id["transports"]["preferred_transport"] in ("localhost", "lan_ipv4", "tailscale")

    # Seed learns about a third peer via join
    r_join_c = client.post(
        "/v1/mesh/join",
        json={
            "node_id": "node-peer-c",
            "hostname": "gpu-box-c",
            "advertised_url": "http://10.0.0.13:8087",
            "hardware": {"gpu_count": 2, "total_vram_mb": 24576, "cpu_cores": 16, "memory_total_gb": 64.0},
        },
    )
    assert r_join_c.status_code == 200
    assert r_join_c.json()["accepted"] is True

    # Standalone node A connects to Seed over simulated HTTP transport
    store_a = SQLiteWALStateStore(db_path=tmp_path / "node_a.db")
    mgr_a = mesh_network.MeshNetworkManager(store=store_a, default_port=8091)

    def _fake_post(url: str, json=None, headers=None, timeout=5.0):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        resp = client.post(path, json=json, headers=headers or {})

        class _Resp:
            status_code = resp.status_code

            def raise_for_status(self_inner):
                if resp.status_code >= 400:
                    raise httpx.HTTPStatusError("err", request=None, response=None)

            def json(self_inner):
                return resp.json()

        return _Resp()

    monkeypatch.setattr(mesh_network.httpx, "post", _fake_post)
    conn = mgr_a.connect_to_seed("http://seed-node:8087", advertised_url="http://10.0.0.11:8091")
    assert conn["connected"] is True
    assert conn["gossiped_peers"] >= 1
    peer_ids = {p["node_id"] for p in conn["network"]["peers"]}
    assert seed_id["node_id"] in peer_ids
    assert "node-peer-c" in peer_ids
    assert conn["network"]["summary"]["total_gpus"] >= 2


def test_mesh_peer_failover_routes_scrubbed_payload(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mesh_network, "detect_tailscale_ip", lambda timeout=1.5: None)
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(tmp_path / "failover.db"))
    monkeypatch.setenv("LOOM_UPSTREAM_URL", "http://127.0.0.1:1/unreachable")
    client = TestClient(app)

    r_join = client.post(
        "/v1/mesh/join",
        json={
            "node_id": "node-gpu-peer",
            "hostname": "rtx-peer",
            "advertised_url": "http://peer-gpu:8087",
            "hardware": {
                "gpu_count": 1,
                "total_vram_mb": 12288,
                "cpu_cores": 8,
                "memory_total_gb": 32.0,
                "memory_available_gb": 24.0,
            },
        },
    )
    assert r_join.status_code == 200

    captured = {}

    def _mock_gateway_post(url: str, json=None, headers=None, timeout=15.0):
        if "127.0.0.1:1" in url:
            raise httpx.ConnectError("local upstream down")
        captured["url"] = url
        captured["json"] = json
        captured["headers"] = headers or {}

        scrubbed_prompt = json["messages"][0]["content"]

        class _PeerResp:
            status_code = 200

            def raise_for_status(self_inner):
                return None

            def json(self_inner):
                return {
                    "id": "chatcmpl-peer-1",
                    "object": "chat.completion",
                    "model": json["model"],
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": f"Peer verified: {scrubbed_prompt}"},
                            "finish_reason": "stop",
                        }
                    ],
                }

        return _PeerResp()

    from loom_enterprise.gateway import app as gw_module

    monkeypatch.setattr(gw_module.httpx, "post", _mock_gateway_post)

    r = client.post(
        "/v1/chat/completions",
        json={
            "model": "qwen2.5:7b",
            "messages": [{"role": "user", "content": "Contact alice@acme.com with SSN 123-45-6789"}],
        },
    )
    assert r.status_code == 200
    body = r.json()

    # Remote peer must receive ONLY scrubbed tokens + loop guard header
    assert captured["url"] == "http://peer-gpu:8087/v1/chat/completions"
    assert captured["headers"].get("X-Loom-Mesh-Hop") == "1"
    outbound_text = captured["json"]["messages"][0]["content"]
    assert "alice@acme.com" not in outbound_text
    assert "123-45-6789" not in outbound_text
    assert "<<SEC_" in outbound_text

    # Caller receives rehydrated output and metering receipt
    reply_text = body["choices"][0]["message"]["content"]
    assert "alice@acme.com" in reply_text
    assert "123-45-6789" in reply_text
    assert body["privacy_audit"]["served_by_node_id"] == "node-gpu-peer"
    assert body["privacy_audit"]["upstream_online"] is True
    assert body["usage_receipt"]["estimated_tokens"] >= 1

    meter = client.get("/v1/metering/summary").json()
    assert meter["total_requests"] >= 1
    assert meter["recent_receipts_valid"] is True
    assert meter["total_entities_scrubbed"] >= 2


def test_app_launcher_and_cockpit_tabs(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr(mesh_network, "detect_tailscale_ip", lambda timeout=1.5: None)
    app_db = tmp_path / "app_launch.db"
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(app_db))

    rc = cli_main(["app", "--seed-only"])
    assert rc == 0
    boot = json.loads(capsys.readouterr().out)
    assert boot["app_ready"] is True
    assert boot["node_id"].startswith("node-")

    client = TestClient(app)
    html = client.get("/").text
    assert "Network &amp; Connect" in html
    assert "Privacy Airlock" in html
    assert "Audit Chain" in html
    assert "Usage &amp; Licensing" in html
    assert "/v1/mesh/connect" in html
    assert "/v1/metering/summary" in html
    assert "/v1/mesh/discover" in html
    assert "/v1/mesh/autopilot" in html


def test_mesh_auto_discovery_tailscale_and_udp(tmp_path: Path, monkeypatch):
    from loom_enterprise.mesh import discovery as mesh_discovery

    monkeypatch.setattr(mesh_network, "detect_tailscale_ip", lambda timeout=1.5: None)
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(tmp_path / "disc.db"))
    monkeypatch.setenv("LOOM_ENTERPRISE_PORT", "8088")

    client = TestClient(app)

    # Status + toggle endpoints
    st0 = client.get("/v1/mesh/discovery").json()
    assert "enabled" in st0
    assert client.post("/v1/mesh/discovery/toggle", json={"enabled": False}).json()["enabled"] is False
    assert client.post("/v1/mesh/discovery/toggle", json={"enabled": True}).json()["enabled"] is True

    # Mock Tailscale peer IP probe & peer /v1/mesh/identity + /v1/mesh/join handshake
    monkeypatch.setattr(mesh_discovery, "discover_tailscale_peer_ips", lambda timeout=1.5: ["100.74.98.21"])
    monkeypatch.setattr(mesh_discovery.MeshAutoDiscovery, "broadcast_beacon", lambda self: 1)

    peer_identity = {
        "node_id": "node-ts-auto-1",
        "hostname": "WIN-TS-AUTO",
        "advertised_url": "http://100.74.98.21:8088",
        "hardware": {"gpu_count": 1, "total_vram_mb": 8192, "cpu_cores": 16, "memory_total_gb": 32.0},
        "workload": {"gaming_active": False, "max_gpu_util_pct": 0.0, "reason": "local_idle"},
    }

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url: str):
            if url == "http://100.74.98.21:8088/v1/mesh/identity":
                return type("_R", (), {"status_code": 200, "json": lambda s: peer_identity})()
            return type("_R", (), {"status_code": 404, "json": lambda s: {}})()

    monkeypatch.setattr(mesh_discovery.httpx, "Client", _FakeClient)

    def _fake_join_post(url: str, json=None, timeout=5.0):
        return type(
            "_R",
            (),
            {
                "status_code": 200,
                "raise_for_status": lambda s: None,
                "json": lambda s: {"accepted": True, "seed": peer_identity, "peers": []},
            },
        )()

    monkeypatch.setattr(mesh_network.httpx, "post", _fake_join_post)

    r_disc = client.post("/v1/mesh/discover")
    assert r_disc.status_code == 200
    body = r_disc.json()
    assert "node-ts-auto-1" in body["discovery"]["last_discovered_nodes"]
    peers = body["network"]["peers"]
    assert any(p["node_id"] == "node-ts-auto-1" and p["via"] == "auto:tailscale" for p in peers)

    # Test UDP beacon handler: ignores self, accepts remote peer with via="auto:udp_lan"
    from loom_enterprise.gateway import app as gw_module

    self_id = client.get("/v1/mesh/identity").json()["node_id"]
    assert gw_module._auto_discovery._handle_beacon_packet(
        {"magic": mesh_discovery.BEACON_MAGIC, "node_id": self_id, "port": 8088},
        "192.168.1.10",
    ) is None

    udp_peer = dict(peer_identity, node_id="node-udp-auto-2", advertised_url="http://192.168.1.99:8088")
    monkeypatch.setattr(
        mesh_network.httpx,
        "post",
        lambda url, json=None, timeout=5.0: type(
            "_R",
            (),
            {
                "status_code": 200,
                "raise_for_status": lambda s: None,
                "json": lambda s: {"accepted": True, "seed": udp_peer, "peers": []},
            },
        )(),
    )
    discovered_id = gw_module._auto_discovery._handle_beacon_packet(
        {"magic": mesh_discovery.BEACON_MAGIC, "node_id": "node-udp-auto-2", "port": 8088, "advertised_url": "http://192.168.1.99:8088"},
        "192.168.1.99",
    )
    assert discovered_id == "node-udp-auto-2"
    all_peers = client.get("/v1/mesh/peers").json()["peers"]
    assert any(p["node_id"] == "node-udp-auto-2" and p["via"] == "auto:udp_lan" for p in all_peers)


def test_game_mode_autopilot_offloads_before_touching_local_gpu(tmp_path: Path, monkeypatch):
    from loom_enterprise.gateway import app as gw_module
    from loom_enterprise.mesh import workload as mesh_workload

    monkeypatch.setattr(mesh_network, "detect_tailscale_ip", lambda timeout=1.5: None)
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(tmp_path / "autopilot.db"))
    monkeypatch.setenv("LOOM_UPSTREAM_URL", "http://127.0.0.1:11434/v1/chat/completions")
    client = TestClient(app)

    # Register a higher-VRAM peer currently gaming AND a slightly smaller idle peer
    client.post(
        "/v1/mesh/join",
        json={
            "node_id": "node-busy-gamer",
            "hostname": "GAMER-RIG",
            "advertised_url": "http://gamer-rig:8088",
            "hardware": {
                "gpu_count": 1,
                "total_vram_mb": 24576,
                "cpu_cores": 16,
                "memory_total_gb": 64.0,
                "memory_available_gb": 48.0,
                "gpus": [{"total_mb": 24576, "used_mb": 20000, "util_pct": 95.0}],
            },
            "workload": {"gaming_active": True, "gpu_busy": True, "reason": "active_game:eldenring.exe"},
        },
    )
    client.post(
        "/v1/mesh/join",
        json={
            "node_id": "node-idle-helper",
            "hostname": "IDLE-BOX",
            "advertised_url": "http://idle-box:8088",
            "hardware": {
                "gpu_count": 1,
                "total_vram_mb": 12288,
                "cpu_cores": 16,
                "memory_total_gb": 32.0,
                "memory_available_gb": 24.0,
                "gpus": [{"total_mb": 12288, "used_mb": 512, "util_pct": 2.0}],
            },
            "workload": {"gaming_active": False, "gpu_busy": False, "reason": "local_idle"},
        },
    )

    # 1. Idle peer wins selection even against higher-VRAM gaming peer
    ap_state = client.get("/v1/mesh/autopilot").json()
    assert ap_state["config"]["mode"] == "auto"

    calls = []

    def _mock_post(url: str, json=None, headers=None, timeout=15.0):
        calls.append({"url": url, "json": json, "headers": headers or {}})
        scrubbed_prompt = json["messages"][0]["content"]
        return type(
            "_R",
            (),
            {
                "status_code": 200,
                "raise_for_status": lambda s: None,
                "json": lambda s: {
                    "id": "chatcmpl-auto-peer",
                    "object": "chat.completion",
                    "model": json["model"],
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": f"OK: {scrubbed_prompt}"}, "finish_reason": "stop"}],
                },
            },
        )()

    monkeypatch.setattr(gw_module.httpx, "post", _mock_post)

    # 2. Simulate active game locally -> mode="auto" offloads directly to IDLE-BOX without calling local 11434!
    monkeypatch.setattr(mesh_workload, "detect_active_games", lambda extra_processes=None: ["cyberpunk2077.exe"])
    r_game = client.post(
        "/v1/chat/completions",
        json={"model": "qwen2.5:7b", "messages": [{"role": "user", "content": "Help bob@acme.com optimize build"}]},
    )
    assert r_game.status_code == 200
    assert r_game.headers["X-Loom-Served-By"] == "IDLE-BOX"
    assert r_game.headers["X-Loom-Route-Reason"] == "active_game:cyberpunk2077.exe"
    assert len(calls) == 1
    assert calls[0]["url"] == "http://idle-box:8088/v1/chat/completions"
    assert "bob@acme.com" not in calls[0]["json"]["messages"][0]["content"]
    assert "bob@acme.com" in r_game.json()["choices"][0]["message"]["content"]

    # 3. Even when local GPU becomes completely idle, mode="game_protect" proactively offloads to IDLE-BOX!
    calls.clear()
    monkeypatch.setattr(mesh_workload, "detect_active_games", lambda extra_processes=None: [])
    assert client.post("/v1/mesh/autopilot", json={"mode": "game_protect"}).json()["config"]["mode"] == "game_protect"
    r_gp = client.post(
        "/v1/chat/completions",
        json={"model": "qwen2.5:7b", "messages": [{"role": "user", "content": "Hello peer"}]},
    )
    assert r_gp.status_code == 200
    assert r_gp.headers["X-Loom-Route-Reason"] == "game_protect_mode"
    assert calls[0]["url"] == "http://idle-box:8088/v1/chat/completions"


def test_pwa_companion_manifest_icons_and_sw(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("LOOM_ENTERPRISE_DB", str(tmp_path / "pwa.db"))
    client = TestClient(app)

    home = client.get("/")
    assert home.status_code == 200
    assert 'href="/manifest.webmanifest"' in home.text
    assert "/companion" in home.text

    comp = client.get("/companion")
    assert comp.status_code == 200
    assert "Loom Mesh Companion" in comp.text
    assert "serviceWorker" in comp.text

    man = client.get("/manifest.webmanifest")
    assert man.status_code == 200
    assert "application/manifest+json" in man.headers["content-type"]
    man_json = man.json()
    assert man_json["start_url"] == "/companion"
    assert man_json["display"] == "standalone"
    assert len(man_json["icons"]) >= 3

    sw = client.get("/sw.js")
    assert sw.status_code == 200
    assert sw.headers.get("service-worker-allowed") == "/"
    assert "CACHE_NAME" in sw.text

    svg = client.get("/icon.svg")
    assert svg.status_code == 200
    assert "<svg" in svg.text

    png192 = client.get("/icon-192.png")
    png512 = client.get("/icon-512.png")
    assert png192.status_code == 200 and png192.content.startswith(b"\x89PNG\r\n\x1a\n")
    assert png512.status_code == 200 and png512.content.startswith(b"\x89PNG\r\n\x1a\n")
