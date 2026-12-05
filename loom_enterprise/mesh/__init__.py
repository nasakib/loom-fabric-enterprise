"""Self-networking peer discovery, auto-discovery, autopilot routing, and usage metering."""

from loom_enterprise.mesh.discovery import (
    DEFAULT_BEACON_PORT,
    MeshAutoDiscovery,
    discover_tailscale_peer_ips,
)
from loom_enterprise.mesh.metering import UsageMeteringLedger
from loom_enterprise.mesh.network import (
    MeshNetworkManager,
    detect_advertised_url,
    detect_local_ip,
    detect_tailscale_ip,
    detect_transports,
)
from loom_enterprise.mesh.workload import (
    AutopilotComputeRouter,
    detect_active_games,
    detect_local_workload,
)

__all__ = [
    "AutopilotComputeRouter",
    "DEFAULT_BEACON_PORT",
    "MeshAutoDiscovery",
    "MeshNetworkManager",
    "UsageMeteringLedger",
    "detect_active_games",
    "detect_advertised_url",
    "detect_local_ip",
    "detect_local_workload",
    "detect_tailscale_ip",
    "detect_transports",
    "discover_tailscale_peer_ips",
]
