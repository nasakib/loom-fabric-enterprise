"""Desktop & CLI launcher for the downloadable Loom Fabric Enterprise Network App."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import List, Optional
import webbrowser

import httpx

from loom_enterprise.demo import seed_demo_state
from loom_enterprise.mesh.metering import UsageMeteringLedger
from loom_enterprise.mesh.network import MeshNetworkManager, detect_advertised_url
from loom_enterprise.state.state_store import SQLiteWALStateStore


def seed_app_state(db_path: Optional[Path] = None, port: int = 8087) -> dict:
    """Ensure local node identity, demo audit proof, and metering ledger exist cleanly."""
    if db_path is None:
        env_p = os.environ.get("LOOM_ENTERPRISE_DB", "").strip()
        db_path = Path(env_p) if env_p else (Path.cwd() / "data" / "enterprise_state.db")
    os.environ["LOOM_ENTERPRISE_DB"] = str(db_path)
    os.environ["LOOM_ENTERPRISE_PORT"] = str(port)

    seed_demo_state(db_path=db_path)
    store = SQLiteWALStateStore(db_path=db_path)
    mgr = MeshNetworkManager(store=store, default_port=port)
    identity = mgr.get_identity()
    meter = UsageMeteringLedger(store=store)
    if meter.get_summary()["total_requests"] == 0:
        meter.record_usage(
            node_id=identity["node_id"],
            route="/v1/privacy/scrub",
            model="airlock-bootstrap",
            input_chars=128,
            output_chars=96,
            entities_scrubbed=3,
        )
    return {
        "db_path": str(db_path),
        "node_id": identity["node_id"],
        "advertised_url": identity["advertised_url"],
        "preferred_transport": identity["transports"]["preferred_transport"],
    }


def _find_chromium_app_browser() -> Optional[str]:
    """Locate Edge or Chrome executable for standalone `--app=` window launch."""
    for name in ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found

    if sys.platform.startswith("win"):
        candidates = [
            Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
            Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        ]
        for cand in candidates:
            if cand.exists():
                return str(cand)
    return None


def open_app_window(url: str) -> str:
    """Open the Network App in a dedicated Edge/Chrome app window or default browser."""
    exe = _find_chromium_app_browser()
    if exe:
        try:
            subprocess.Popen(
                [exe, f"--app={url}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return f"app-window:{Path(exe).name}"
        except OSError:
            pass
    webbrowser.open(url)
    return "default-browser"


def _local_base_url(host: str, port: int) -> str:
    local_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    return f"http://{local_host}:{port}"


def _is_server_running(host: str, port: int) -> bool:
    """Return True if Loom Fabric Enterprise is already listening locally on port."""
    base_url = _local_base_url(host, port)
    try:
        with httpx.Client(trust_env=False, timeout=0.6) as client:
            r = client.get(f"{base_url}/health")
            return r.status_code == 200 and r.json().get("service") == "Loom Fabric Enterprise"
    except Exception:
        return False


def _startup_worker(
    host: str,
    port: int,
    join_url: Optional[str],
    open_window: bool,
) -> None:
    """Wait for local server readiness, optionally connect to a seed node, and open UI."""
    base_url = _local_base_url(host, port)

    with httpx.Client(trust_env=False, timeout=2.0) as client:
        for _ in range(40):
            try:
                r = client.get(f"{base_url}/health", timeout=0.5)
                if r.status_code == 200:
                    break
            except Exception:
                time.sleep(0.25)

        if join_url:
            try:
                client.post(
                    f"{base_url}/v1/mesh/connect",
                    json={"seed_url": join_url, "advertised_url": detect_advertised_url(port=port)},
                    timeout=5.0,
                )
            except Exception as exc:
                print(f"[loom-app] Warning: initial seed join to {join_url} failed: {exc}")

    if open_window:
        mode = open_app_window(base_url)
        print(f"[loom-app] Launched UI via {mode} -> {base_url}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="loom-app", description="Launch Loom Fabric Enterprise Network App")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8087)
    parser.add_argument("--join", default="", help="Optional seed peer URL to connect on startup")
    parser.add_argument("--no-window", action="store_true", help="Do not open a desktop browser window")
    parser.add_argument("--seed-only", action="store_true", help="Initialize node state and exit cleanly")
    args = parser.parse_args(argv)

    info = seed_app_state(port=args.port)
    print(json.dumps({"app_ready": True, **info}, indent=2))
    if args.seed_only:
        return 0

    if _is_server_running(args.host, args.port):
        base_url = _local_base_url(args.host, args.port)
        if args.join.strip():
            try:
                with httpx.Client(trust_env=False, timeout=5.0) as client:
                    client.post(
                        f"{base_url}/v1/mesh/connect",
                        json={
                            "seed_url": args.join.strip(),
                            "advertised_url": detect_advertised_url(port=args.port),
                        },
                    )
            except Exception as exc:
                print(f"[loom-app] Warning: seed join failed: {exc}")
        if not args.no_window:
            mode = open_app_window(base_url)
            print(f"[loom-app] Reusing running instance; launched UI via {mode} -> {base_url}")
        return 0

    threading.Thread(
        target=_startup_worker,
        args=(args.host, args.port, args.join.strip() or None, not args.no_window),
        daemon=True,
    ).start()

    import uvicorn

    uvicorn.run("loom_enterprise.gateway.app:app", host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
