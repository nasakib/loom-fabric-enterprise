"""Zero-click mesh auto-discovery (UDP LAN beacon + Tailscale peer probe + heartbeat)."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import threading
from typing import Any, Callable, Dict, List, Optional

import httpx
import psutil

from loom_enterprise.mesh.network import MeshNetworkManager

DEFAULT_BEACON_PORT = 48787
BEACON_MAGIC = "LOOM_MESH_V1"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_bool_env(name: str, default: bool = True) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


def discover_tailscale_peer_ips(timeout: float = 2.0) -> List[str]:
    """Return sorted IPv4 addresses of online Tailscale peers excluding this machine."""
    exe = shutil.which("tailscale")
    if not exe:
        return []
    try:
        res = subprocess.run(
            [exe, "status", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        data = json.loads(res.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []

    ips: List[str] = []
    peers = data.get("Peer") or {}
    if isinstance(peers, dict):
        for entry in peers.values():
            if not isinstance(entry, dict) or not entry.get("Online"):
                continue
            for ip in entry.get("TailscaleIPs") or []:
                s_ip = str(ip).strip()
                if s_ip and "." in s_ip:
                    ips.append(s_ip)
    return sorted(set(ips))


def detect_broadcast_targets() -> List[str]:
    """Compute global and interface-directed IPv4 broadcast targets."""
    targets = ["255.255.255.255"]
    try:
        addrs = psutil.net_if_addrs()
        for iface_addrs in addrs.values():
            for addr in iface_addrs:
                if addr.family != socket.AF_INET:
                    continue
                ip_str = str(addr.address or "").strip()
                mask_str = str(addr.netmask or "").strip() or "255.255.255.0"
                if not ip_str or ip_str.startswith("127.") or ip_str.startswith("169.254."):
                    continue
                try:
                    net = ipaddress.IPv4Interface(f"{ip_str}/{mask_str}").network
                    bcast = str(net.broadcast_address)
                    if bcast not in targets:
                        targets.append(bcast)
                except ValueError:
                    continue
    except Exception:
        pass
    return targets


class MeshAutoDiscovery:
    """Background UDP LAN beacon + Tailscale peer probe + peer heartbeat manager."""

    def __init__(
        self,
        manager_fn: Callable[[], MeshNetworkManager],
        *,
        beacon_port: int = DEFAULT_BEACON_PORT,
        scan_interval_sec: float = 15.0,
        probe_ports: Optional[List[int]] = None,
        enabled: Optional[bool] = None,
    ):
        self._manager_fn = manager_fn
        self.beacon_port = int(os.environ.get("LOOM_MESH_BEACON_PORT", str(beacon_port)))
        self.scan_interval_sec = float(scan_interval_sec)
        self._probe_ports = probe_ports
        self._enabled = _parse_bool_env("LOOM_MESH_AUTODISCOVERY", True) if enabled is None else bool(enabled)

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._running = False
        self._udp_listening = False
        self._scan_count = 0
        self._last_scan_utc: Optional[str] = None
        self._last_discovered_nodes: List[str] = []
        self._last_sources: Dict[str, int] = {"tailscale": 0, "udp_lan": 0, "heartbeat": 0}
        self._scan_thread: Optional[threading.Thread] = None
        self._udp_thread: Optional[threading.Thread] = None

    def _candidate_ports(self) -> List[int]:
        if self._probe_ports is not None:
            ports = [int(p) for p in self._probe_ports]
        else:
            active = int(os.environ.get("LOOM_ENTERPRISE_PORT", "8087"))
            ports = [active, 8088, 8087]
        deduped: List[int] = []
        for p in ports:
            if p not in deduped:
                deduped.append(p)
        return deduped

    def start(self) -> None:
        """Start UDP beacon listener and periodic discovery scanner threads."""
        with self._lock:
            if self._running:
                return
            self._stop_event.clear()
            self._running = True
            self._udp_thread = threading.Thread(target=self._udp_listen_loop, name="loom-mesh-udp", daemon=True)
            self._scan_thread = threading.Thread(target=self._scan_loop, name="loom-mesh-scan", daemon=True)
            self._udp_thread.start()
            self._scan_thread.start()

    def stop(self) -> None:
        """Signal background threads to terminate cleanly."""
        with self._lock:
            self._running = False
            self._stop_event.set()
            self._wake_event.set()

    def set_enabled(self, enabled: bool) -> Dict[str, Any]:
        """Enable or disable periodic auto-discovery scans dynamically."""
        with self._lock:
            self._enabled = bool(enabled)
            if self._enabled:
                self._wake_event.set()
        return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        """Return live auto-discovery telemetry and configuration."""
        with self._lock:
            return {
                "enabled": self._enabled,
                "running": self._running,
                "udp_listening": self._udp_listening,
                "beacon_port": self.beacon_port,
                "scan_interval_sec": self.scan_interval_sec,
                "tailscale_available": shutil.which("tailscale") is not None,
                "scan_count": self._scan_count,
                "last_scan_utc": self._last_scan_utc,
                "last_discovered_nodes": list(self._last_discovered_nodes),
                "last_sources": dict(self._last_sources),
            }

    def broadcast_beacon(self) -> int:
        """Emit a best-effort UDP LAN presence beacon across broadcast interfaces."""
        mgr = self._manager_fn()
        me = mgr.get_identity()
        port = int(os.environ.get("LOOM_ENTERPRISE_PORT", str(mgr.default_port)))
        packet = json.dumps(
            {
                "magic": BEACON_MAGIC,
                "node_id": me["node_id"],
                "hostname": me["hostname"],
                "port": port,
                "advertised_url": me["advertised_url"],
            }
        ).encode("utf-8")

        sent = 0
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.settimeout(0.5)
                for target in detect_broadcast_targets():
                    try:
                        sock.sendto(packet, (target, self.beacon_port))
                        sent += 1
                    except OSError:
                        continue
        except OSError:
            return 0
        return sent

    def _handle_beacon_packet(self, packet: Dict[str, Any], sender_ip: str) -> Optional[str]:
        """Process a parsed UDP beacon packet and connect to the advertising peer."""
        if not isinstance(packet, dict) or packet.get("magic") != BEACON_MAGIC:
            return None
        peer_node_id = str(packet.get("node_id") or "").strip()
        if not peer_node_id:
            return None

        mgr = self._manager_fn()
        me = mgr.get_identity()
        if peer_node_id == me["node_id"]:
            return None

        port = int(packet.get("port") or 8087)
        peer_url = str(packet.get("advertised_url") or "").strip() or f"http://{sender_ip}:{port}"
        try:
            res = mgr.connect_to_seed(peer_url, timeout=2.5, via="auto:udp_lan")
            return str(res.get("seed_node_id") or peer_node_id)
        except Exception:
            if sender_ip and f"http://{sender_ip}:{port}" != peer_url:
                try:
                    res = mgr.connect_to_seed(f"http://{sender_ip}:{port}", timeout=2.5, via="auto:udp_lan")
                    return str(res.get("seed_node_id") or peer_node_id)
                except Exception:
                    return None
            return None

    def _udp_listen_loop(self) -> None:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(1.0)
            sock.bind(("0.0.0.0", self.beacon_port))
            with self._lock:
                self._udp_listening = True
        except OSError:
            with self._lock:
                self._udp_listening = False
            if sock is not None:
                sock.close()
            return

        try:
            while not self._stop_event.is_set():
                try:
                    raw, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not self._enabled:
                    continue
                try:
                    packet = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    continue
                nid = self._handle_beacon_packet(packet, addr[0])
                if nid:
                    with self._lock:
                        if nid not in self._last_discovered_nodes:
                            self._last_discovered_nodes.append(nid)
                        self._last_sources["udp_lan"] = self._last_sources.get("udp_lan", 0) + 1
        finally:
            with self._lock:
                self._udp_listening = False
            sock.close()

    def scan_once(self, probe_timeout: float = 1.2) -> Dict[str, Any]:
        """Run one immediate discovery pass across UDP LAN, Tailscale tailnet, and existing peers."""
        mgr = self._manager_fn()
        me = mgr.get_identity()
        self_id = me["node_id"]

        udp_beacons_sent = self.broadcast_beacon()
        discovered: List[str] = []
        ts_count = 0
        hb_count = 0

        tailscale_ips = discover_tailscale_peer_ips(timeout=1.5)
        ports = self._candidate_ports()

        with httpx.Client(trust_env=False, timeout=probe_timeout) as client:
            for ip in tailscale_ips:
                for port in ports:
                    url = f"http://{ip}:{port}"
                    try:
                        r = client.get(f"{url}/v1/mesh/identity")
                        if r.status_code != 200:
                            continue
                        peer_id_doc = r.json()
                        pid = str(peer_id_doc.get("node_id") or "").strip()
                        if not pid or pid == self_id:
                            continue
                        mgr.connect_to_seed(url, timeout=max(probe_timeout, 2.5), via="auto:tailscale")
                        discovered.append(pid)
                        ts_count += 1
                        break
                    except Exception:
                        continue

            # Heartbeat refresh all existing peers so online peers stay healthy and up to date.
            for peer in mgr.list_peers():
                peer_url = str(peer.get("advertised_url") or "").rstrip("/")
                if not peer_url:
                    continue
                try:
                    hr = client.get(f"{peer_url}/v1/mesh/identity")
                    if hr.status_code == 200:
                        info = hr.json()
                        if info.get("node_id") and info.get("node_id") != self_id:
                            mgr.register_peer({**info, "via": peer.get("via", "auto:heartbeat")})
                            hb_count += 1
                except Exception:
                    continue

        with self._lock:
            self._scan_count += 1
            self._last_scan_utc = _utc_now()
            self._last_discovered_nodes = discovered
            self._last_sources = {
                "tailscale": ts_count,
                "udp_lan": udp_beacons_sent,
                "heartbeat": hb_count,
            }
            return self.get_status()

    def _scan_loop(self) -> None:
        # Initial quick scan right after server startup, then wait scan_interval_sec per cycle.
        self._stop_event.wait(0.8)
        while not self._stop_event.is_set():
            if self._enabled:
                try:
                    self.scan_once()
                except Exception:
                    pass
            self._wake_event.wait(self.scan_interval_sec)
            self._wake_event.clear()
