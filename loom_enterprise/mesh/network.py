"""Self-networking mesh transport detection, peer registry, gossip, and failover."""

from __future__ import annotations

from datetime import datetime, timezone
import os
import platform
import shutil
import socket
import subprocess
from typing import Any, Dict, List, Optional
import uuid

import httpx

from loom_enterprise.mesh.workload import detect_local_workload
from loom_enterprise.state.state_store import SQLiteWALStateStore
from loom_enterprise.telemetry.hardware import get_hardware_snapshot

_IDENTITY_NS = "mesh_identity"
_PEERS_NS = "mesh_peers"
_STALE_AFTER_SEC = 180.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(ts: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _normalize_url(url: str) -> str:
    clean = str(url or "").strip().rstrip("/")
    if clean and not clean.startswith(("http://", "https://")):
        clean = f"http://{clean}"
    return clean


def detect_local_ip() -> str:
    """Detect the primary outbound LAN IPv4 address without transmitting packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        host_ip = socket.gethostbyname(socket.gethostname())
        if host_ip and not host_ip.startswith("127."):
            return host_ip
    except OSError:
        pass
    return "127.0.0.1"


def detect_tailscale_ip(timeout: float = 1.5) -> Optional[str]:
    """Probe optional Tailscale CLI cleanly with strict non-blocking timeout."""
    exe = shutil.which("tailscale")
    if not exe:
        return None
    try:
        res = subprocess.run(
            [exe, "ip", "-4"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                candidate = line.strip()
                if candidate and "." in candidate:
                    return candidate
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None


def detect_transports(port: int = 8002) -> Dict[str, Any]:
    """Inspect available network transports so the app can advertise reachable endpoints."""
    lan_ip = detect_local_ip()
    ts_ip = detect_tailscale_ip()
    wg_up = shutil.which("wg") is not None
    transports: List[Dict[str, Any]] = [
        {"name": "localhost", "available": True, "url": f"http://127.0.0.1:{port}"},
        {"name": "lan_ipv4", "available": lan_ip != "127.0.0.1", "ip": lan_ip, "url": f"http://{lan_ip}:{port}"},
        {"name": "tailscale", "available": ts_ip is not None, "ip": ts_ip, "url": f"http://{ts_ip}:{port}" if ts_ip else None},
        {"name": "wireguard", "available": wg_up, "ip": None, "url": None},
    ]
    return {
        "preferred_transport": "tailscale" if ts_ip else ("lan_ipv4" if lan_ip != "127.0.0.1" else "localhost"),
        "lan_ip": lan_ip,
        "tailscale_ip": ts_ip,
        "wireguard_installed": wg_up,
        "transports": transports,
    }


def detect_advertised_url(port: int = 8002) -> str:
    """Resolve the best reachable URL for peers to call back into this node."""
    override = os.environ.get("LOOM_ENTERPRISE_ADVERTISE_URL", "").strip()
    if override:
        return _normalize_url(override)
    ts_ip = detect_tailscale_ip()
    if ts_ip:
        return f"http://{ts_ip}:{port}"
    lan_ip = detect_local_ip()
    if lan_ip and lan_ip != "127.0.0.1":
        return f"http://{lan_ip}:{port}"
    return f"http://127.0.0.1:{port}"


class MeshNetworkManager:
    """SQLite-backed self-networking node registry, peer gossip, and capacity aggregator."""

    def __init__(self, store: SQLiteWALStateStore, default_port: int = 8002):
        self.store = store
        self.default_port = default_port
        self._node_id = self._ensure_identity()["node_id"]

    def _ensure_identity(self) -> Dict[str, Any]:
        existing = self.store.get_state(_IDENTITY_NS)
        if existing.get("node_id"):
            return existing
        identity = {
            "node_id": f"node-{uuid.uuid4().hex[:12]}",
            "hostname": socket.gethostname(),
            "created_at": _utc_now(),
        }
        self.store.set_state(_IDENTITY_NS, identity)
        return identity

    def get_identity(self, advertised_url: Optional[str] = None) -> Dict[str, Any]:
        """Return live node identity, hardware summary, and detected network transports."""
        base = self._ensure_identity()
        port = int(os.environ.get("LOOM_ENTERPRISE_PORT", str(self.default_port)))
        transports = detect_transports(port=port)
        hw = get_hardware_snapshot()
        return {
            "node_id": base["node_id"],
            "hostname": hw["hostname"],
            "os": platform.platform(),
            "advertised_url": _normalize_url(advertised_url) if advertised_url else detect_advertised_url(port=port),
            "transports": transports,
            "hardware": {
                "cpu_cores": hw["cpu"]["logical_cores"],
                "memory_total_gb": hw["memory"]["total_gb"],
                "memory_available_gb": hw["memory"]["available_gb"],
                "gpus": hw["gpus"],
                "gpu_count": len(hw["gpus"]),
                "total_vram_mb": sum(int(g.get("total_mb", 0) or 0) for g in hw["gpus"]),
            },
            "workload": detect_local_workload(hw_snapshot=hw),
            "status": "online",
            "timestamp": _utc_now(),
        }

    def list_peers(self) -> List[Dict[str, Any]]:
        """List known remote peers with live/stale classification and self-exclusion."""
        state = self.store.get_state(_PEERS_NS, default={"peers": {}})
        peers_map: Dict[str, Dict[str, Any]] = state.get("peers", {})
        now = datetime.now(timezone.utc)
        out: List[Dict[str, Any]] = []
        for node_id, peer in sorted(peers_map.items()):
            if node_id == self._node_id:
                continue
            item = dict(peer)
            seen = _parse_iso(str(item.get("last_seen", "")))
            if seen is not None and (now - seen).total_seconds() > _STALE_AFTER_SEC:
                item["health"] = "stale"
            else:
                item.setdefault("health", "online")
            out.append(item)
        return out

    def register_peer(self, peer_info: Dict[str, Any]) -> Dict[str, Any]:
        """Upsert a peer record in SQLite WAL state; never registers self."""
        node_id = str(peer_info.get("node_id") or "").strip()
        url = _normalize_url(str(peer_info.get("advertised_url") or peer_info.get("url") or ""))
        if not node_id:
            raise ValueError("peer_info must include a non-empty node_id")
        if node_id == self._node_id:
            return {"status": "ignored_self", "node_id": node_id}
        if not url:
            raise ValueError("peer_info must include a non-empty advertised_url")

        record = {
            "node_id": node_id,
            "hostname": str(peer_info.get("hostname") or node_id),
            "advertised_url": url,
            "hardware": peer_info.get("hardware", {}),
            "workload": peer_info.get("workload", {}),
            "health": str(peer_info.get("health") or "online"),
            "last_seen": _utc_now(),
            "via": str(peer_info.get("via") or "direct"),
        }

        def _mutator(state: Dict[str, Any]) -> Dict[str, Any]:
            peers = dict(state.get("peers", {}))
            peers[node_id] = record
            state["peers"] = peers
            return state

        self.store.update_state(_PEERS_NS, _mutator, legacy_path=None)
        return record

    def accept_join(self, caller_info: Dict[str, Any]) -> Dict[str, Any]:
        """Handle an inbound /v1/mesh/join request and return seed identity + known peers."""
        registered = self.register_peer(caller_info)
        return {
            "accepted": True,
            "seed": self.get_identity(),
            "peers": self.list_peers(),
            "caller": registered,
        }

    def accept_gossip(self, sender_id: str, peers: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Merge a 1-hop gossip payload from a known peer into the local peer table."""
        accepted_count = 0
        for item in peers:
            if not isinstance(item, dict):
                continue
            nid = str(item.get("node_id") or "").strip()
            url = _normalize_url(str(item.get("advertised_url") or item.get("url") or ""))
            if not nid or not url or nid == self._node_id:
                continue
            self.register_peer({**item, "via": f"gossip:{sender_id}"})
            accepted_count += 1
        return {"accepted_peers": accepted_count, "total_peers": len(self.list_peers())}

    def connect_to_seed(
        self,
        seed_url: str,
        advertised_url: Optional[str] = None,
        timeout: float = 5.0,
        via: str = "seed",
    ) -> Dict[str, Any]:
        """Connect this node to a seed node and exchange peer tables (self-networking)."""
        target = _normalize_url(seed_url)
        if not target:
            raise ValueError("seed_url must not be empty")
        my_identity = self.get_identity(advertised_url=advertised_url)
        join_resp = httpx.post(f"{target}/v1/mesh/join", json=my_identity, timeout=timeout)
        join_resp.raise_for_status()
        payload = join_resp.json()

        seed_node = payload.get("seed") or {}
        if seed_node.get("node_id") and seed_node.get("node_id") != self._node_id:
            seed_node.setdefault("advertised_url", target)
            seed_node["via"] = via
            self.register_peer(seed_node)

        gossiped_count = 0
        for peer in payload.get("peers") or []:
            if isinstance(peer, dict) and peer.get("node_id") and peer.get("node_id") != self._node_id:
                self.register_peer({**peer, "via": "seed_gossip"})
                gossiped_count += 1

        # Push our current non-seed peers back 1 hop so the seed discovers our side of the mesh.
        my_peers = self.list_peers()
        try:
            httpx.post(
                f"{target}/v1/mesh/gossip",
                json={"sender_id": self._node_id, "peers": my_peers},
                timeout=timeout,
            )
        except Exception:
            # Gossip push is best-effort; primary join already succeeded.
            pass

        return {
            "connected": True,
            "seed_url": target,
            "seed_node_id": seed_node.get("node_id"),
            "gossiped_peers": gossiped_count,
            "network": self.get_network_summary(),
        }

    def select_best_peer(self) -> Optional[Dict[str, Any]]:
        """Pick the highest-capacity healthy peer for scrubbed inference failover."""
        candidates = [
            p for p in self.list_peers()
            if p.get("health") != "offline" and _normalize_url(str(p.get("advertised_url") or ""))
        ]
        if not candidates:
            return None

        def _score(peer: Dict[str, Any]) -> tuple[int, int, float, int, float]:
            hw = peer.get("hardware") or {}
            wl = peer.get("workload") or {}
            gpus = hw.get("gpus") or []
            free_vram = sum(
                max(0.0, float(g.get("total_mb", 0) or 0) - float(g.get("used_mb", 0) or 0))
                for g in gpus
                if isinstance(g, dict)
            )
            vram = int(hw.get("total_vram_mb", 0) or 0)
            cores = int(hw.get("cpu_cores", 0) or 0)
            mem = float(hw.get("memory_available_gb", 0.0) or 0.0)
            online_bonus = 1 if peer.get("health") == "online" else 0
            idle_bonus = 0 if (wl.get("gaming_active") or wl.get("gpu_busy")) else 1
            return (online_bonus, idle_bonus, free_vram, vram, cores + mem)

        candidates.sort(key=_score, reverse=True)
        return candidates[0]

    def mark_peer_health(self, node_id: str, health: str) -> None:
        """Update cached peer health after a live request succeeds or fails."""
        def _mutator(state: Dict[str, Any]) -> Dict[str, Any]:
            peers = dict(state.get("peers", {}))
            if node_id in peers:
                updated = dict(peers[node_id])
                updated["health"] = health
                if health == "online":
                    updated["last_seen"] = _utc_now()
                peers[node_id] = updated
                state["peers"] = peers
            return state

        self.store.update_state(_PEERS_NS, _mutator, legacy_path=None)

    def get_network_summary(self) -> Dict[str, Any]:
        """Aggregate local + peer compute capacity into one unified network view."""
        self_id = self.get_identity()
        peers = self.list_peers()
        online_peers = [p for p in peers if p.get("health") == "online"]

        total_gpus = int(self_id["hardware"]["gpu_count"])
        total_vram_mb = int(self_id["hardware"]["total_vram_mb"])
        total_cores = int(self_id["hardware"]["cpu_cores"])
        total_ram_gb = float(self_id["hardware"]["memory_total_gb"])

        for peer in peers:
            hw = peer.get("hardware") or {}
            total_gpus += int(hw.get("gpu_count", 0) or 0)
            total_vram_mb += int(hw.get("total_vram_mb", 0) or 0)
            total_cores += int(hw.get("cpu_cores", 0) or 0)
            total_ram_gb += float(hw.get("memory_total_gb", 0.0) or 0.0)

        return {
            "self": self_id,
            "peers": peers,
            "summary": {
                "total_nodes": 1 + len(peers),
                "online_peers": len(online_peers),
                "total_gpus": total_gpus,
                "total_vram_gb": round(total_vram_mb / 1024.0, 2),
                "total_cpu_cores": total_cores,
                "total_ram_gb": round(total_ram_gb, 2),
            },
        }
