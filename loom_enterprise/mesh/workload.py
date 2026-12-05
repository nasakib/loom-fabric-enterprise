"""Game-aware workload sensing and invisible compute autopilot router."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, List, Optional

import psutil

from loom_enterprise.state.state_store import SQLiteWALStateStore
from loom_enterprise.telemetry.hardware import get_hardware_snapshot

if TYPE_CHECKING:
    from loom_enterprise.mesh.network import MeshNetworkManager

_AUTOPILOT_NS = "mesh_autopilot"
ALLOWED_MODES = ("auto", "game_protect", "local_first")

KNOWN_GAME_EXECUTABLES = frozenset({
    "cyberpunk2077.exe",
    "eldenring.exe",
    "cs2.exe",
    "dota2.exe",
    "valorant-win64-shipping.exe",
    "league of legends.exe",
    "fortniteclient-win64-shipping.exe",
    "gta5.exe",
    "rdr2.exe",
    "robloxplayerbeta.exe",
    "overwatch.exe",
    "bg3.exe",
    "bg3_dx11.exe",
    "helldivers2.exe",
    "starfield.exe",
    "r5apex.exe",
    "cod.exe",
    "minecraft.windows.exe",
    "vrserver.exe",
    "easyanticheat_eos.exe",
    "beservice.exe",
    "vgc.exe",
    "palworld-win64-shipping.exe",
    "poe2.exe",
    "marvel-win64-shipping.exe",
    "deadlock.exe",
    "witcher3.exe",
    "ffxiv_dx11.exe",
    "wow.exe",
    "genshinimpact.exe",
    "starrail.exe",
})


def detect_active_games(extra_processes: Optional[List[str]] = None) -> List[str]:
    """Scan running processes quickly for active PC games / VR / anti-cheat titles."""
    targets = set(KNOWN_GAME_EXECUTABLES)
    if extra_processes:
        for item in extra_processes:
            clean = str(item or "").strip().lower()
            if clean:
                targets.add(clean)

    found: List[str] = []
    try:
        for proc in psutil.process_iter(["name"]):
            try:
                name = str((proc.info or {}).get("name") or "").strip().lower()
                if name in targets and name not in found:
                    found.append(name)
            except (psutil.Error, OSError):
                continue
    except (psutil.Error, OSError):
        return []
    return sorted(found)


def detect_local_workload(
    hw_snapshot: Optional[Dict[str, Any]] = None,
    extra_processes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Summarize local GPU/VRAM/CPU load and active games to protect FPS transparently."""
    hw = hw_snapshot if hw_snapshot is not None else get_hardware_snapshot()
    gpus = hw.get("gpus") or []

    max_gpu_util = 0.0
    max_vram_pct = 0.0
    for gpu in gpus:
        util = float(gpu.get("util_pct", 0.0) or 0.0)
        total_mb = float(gpu.get("total_mb", 0.0) or 0.0)
        used_mb = float(gpu.get("used_mb", 0.0) or 0.0)
        max_gpu_util = max(max_gpu_util, util)
        if total_mb > 0.0:
            max_vram_pct = max(max_vram_pct, (used_mb / total_mb) * 100.0)

    cpu_pct = float((hw.get("cpu") or {}).get("overall_percent", 0.0) or 0.0)
    active_games = detect_active_games(extra_processes=extra_processes)

    gpu_busy = (max_gpu_util >= 65.0) or (max_vram_pct >= 75.0)
    cpu_busy = cpu_pct >= 80.0
    gaming_active = bool(active_games) or gpu_busy
    offload_recommended = gaming_active or cpu_busy

    if active_games:
        reason = f"active_game:{active_games[0]}"
    elif max_gpu_util >= 65.0:
        reason = f"gpu_util_high:{round(max_gpu_util, 1)}%"
    elif max_vram_pct >= 75.0:
        reason = f"vram_pressure:{round(max_vram_pct, 1)}%"
    elif cpu_busy:
        reason = f"cpu_busy:{round(cpu_pct, 1)}%"
    else:
        reason = "local_idle"

    return {
        "gaming_active": gaming_active,
        "gpu_busy": gpu_busy,
        "cpu_busy": cpu_busy,
        "offload_recommended": offload_recommended,
        "max_gpu_util_pct": round(max_gpu_util, 1),
        "max_vram_pct": round(max_vram_pct, 1),
        "cpu_percent": round(cpu_pct, 1),
        "active_games": active_games,
        "reason": reason,
    }


class AutopilotComputeRouter:
    """Decides transparently whether to compute locally or offload to an idle peer."""

    def __init__(self, store: SQLiteWALStateStore):
        self.store = store

    def get_config(self) -> Dict[str, Any]:
        """Return persisted autopilot routing configuration."""
        state = self.store.get_state(
            _AUTOPILOT_NS,
            default={"mode": "auto", "custom_game_processes": []},
        )
        mode = str(state.get("mode") or "auto").strip().lower()
        if mode not in ALLOWED_MODES:
            mode = "auto"
        custom = [str(x).strip().lower() for x in (state.get("custom_game_processes") or []) if str(x).strip()]
        return {"mode": mode, "custom_game_processes": custom}

    def set_config(
        self,
        *,
        mode: Optional[str] = None,
        custom_game_processes: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Validate and persist autopilot routing preferences in SQLite WAL state."""
        cfg = self.get_config()
        if mode is not None:
            clean_mode = str(mode).strip().lower()
            if clean_mode not in ALLOWED_MODES:
                raise ValueError(f"Unsupported autopilot mode '{mode}'. Allowed: {', '.join(ALLOWED_MODES)}.")
            cfg["mode"] = clean_mode
        if custom_game_processes is not None:
            cfg["custom_game_processes"] = sorted(
                {str(x).strip().lower() for x in custom_game_processes if str(x).strip()}
            )
        self.store.set_state(_AUTOPILOT_NS, cfg)
        return cfg

    def decide_route(
        self,
        mesh_mgr: "MeshNetworkManager",
        *,
        is_hop: bool = False,
    ) -> Dict[str, Any]:
        """Pick local vs. remote peer transparently based on mode, active games, and peer idle status."""
        cfg = self.get_config()
        workload = detect_local_workload(extra_processes=cfg["custom_game_processes"])

        if is_hop:
            return {
                "target": "local",
                "reason": "mesh_hop_local_exec",
                "peer": None,
                "workload": workload,
                "mode": cfg["mode"],
            }

        best_peer = mesh_mgr.select_best_peer()
        mode = cfg["mode"]

        if mode == "game_protect" and best_peer is not None:
            return {
                "target": "peer",
                "reason": "game_protect_mode",
                "peer": best_peer,
                "workload": workload,
                "mode": mode,
            }

        if mode == "auto" and workload["offload_recommended"] and best_peer is not None:
            return {
                "target": "peer",
                "reason": workload["reason"],
                "peer": best_peer,
                "workload": workload,
                "mode": mode,
            }

        return {
            "target": "local",
            "reason": workload["reason"] if best_peer is None else "local_idle",
            "peer": best_peer,
            "workload": workload,
            "mode": mode,
        }
