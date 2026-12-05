"""Self-networking peer discovery, failover routing, and usage metering."""

from loom_enterprise.mesh.metering import UsageMeteringLedger
from loom_enterprise.mesh.network import (
    MeshNetworkManager,
    detect_advertised_url,
    detect_local_ip,
    detect_tailscale_ip,
    detect_transports,
)

__all__ = [
    "MeshNetworkManager",
    "UsageMeteringLedger",
    "detect_advertised_url",
    "detect_local_ip",
    "detect_tailscale_ip",
    "detect_transports",
]
