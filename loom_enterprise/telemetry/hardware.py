"""
Cross-Vendor Hardware Auto-Discovery Telemetry (`loom_enterprise/telemetry/hardware.py`).

Auto-discovers local CPU, RAM, and GPUs (NVML for NVIDIA; Windows Display Class
Registry for AMD/Intel) with zero hardcoded device profiles.
"""

from __future__ import annotations

import platform
import sys
from typing import Any, Dict, List

import psutil


def discover_gpus() -> List[Dict[str, Any]]:
    """Auto-discovers local GPUs via NVML and Windows Display Class Registry."""
    gpus: List[Dict[str, Any]] = []
    seen_names: set[str] = set()

    try:
        import pynvml
        pynvml.nvmlInit()
        for idx in range(pynvml.nvmlDeviceGetCount()):
            h = pynvml.nvmlDeviceGetHandleByIndex(idx)
            raw_name = pynvml.nvmlDeviceGetName(h)
            name = raw_name.decode("utf-8", errors="ignore") if isinstance(raw_name, bytes) else str(raw_name)
            mem = pynvml.nvmlDeviceGetMemoryInfo(h)
            util = pynvml.nvmlDeviceGetUtilizationRates(h)
            temp = pynvml.nvmlDeviceGetTemperature(h, pynvml.NVML_TEMPERATURE_GPU)
            gpus.append({
                "index": idx,
                "name": name,
                "vendor": "NVIDIA",
                "total_mb": round(mem.total / (1024 * 1024), 1),
                "used_mb": round(mem.used / (1024 * 1024), 1),
                "util_pct": float(util.gpu),
                "temp_c": float(temp),
                "source": "NVML",
            })
            seen_names.add(name.lower())
    except Exception:
        pass

    if sys.platform == "win32":
        try:
            import winreg
            reg_path = r"SYSTEM\ControlSet001\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
                for i in range(16):
                    try:
                        sub = winreg.EnumKey(key, i)
                        if not sub.isdigit():
                            continue
                        with winreg.OpenKey(key, sub) as sk:
                            desc, _ = winreg.QueryValueEx(sk, "DriverDesc")
                            name = str(desc)
                            if name.lower() in seen_names:
                                continue
                            vram_bytes = 0
                            try:
                                qw, _ = winreg.QueryValueEx(sk, "HardwareInformation.qwMemorySize")
                                vram_bytes = int.from_bytes(qw, "little") if isinstance(qw, bytes) else int(qw)
                            except OSError:
                                pass
                            gpus.append({
                                "index": len(gpus),
                                "name": name,
                                "vendor": "AMD/Other",
                                "total_mb": round(vram_bytes / (1024 * 1024), 1) if vram_bytes > 0 else 0.0,
                                "used_mb": 0.0,
                                "util_pct": 0.0,
                                "temp_c": 0.0,
                                "source": "Windows Registry",
                            })
                            seen_names.add(name.lower())
                    except OSError:
                        continue
        except Exception:
            pass

    return gpus


def get_hardware_snapshot() -> Dict[str, Any]:
    """Returns live CPU, memory, and auto-discovered GPU telemetry."""
    mem = psutil.virtual_memory()
    return {
        "hostname": platform.node(),
        "os": f"{platform.system()} {platform.release()}",
        "cpu": {
            "physical_cores": psutil.cpu_count(logical=False) or 0,
            "logical_cores": psutil.cpu_count(logical=True) or 0,
            "overall_percent": psutil.cpu_percent(interval=None),
        },
        "memory": {
            "total_gb": round(mem.total / (1024 ** 3), 2),
            "used_gb": round(mem.used / (1024 ** 3), 2),
            "available_gb": round(mem.available / (1024 ** 3), 2),
            "percent": float(mem.percent),
        },
        "gpus": discover_gpus(),
    }
