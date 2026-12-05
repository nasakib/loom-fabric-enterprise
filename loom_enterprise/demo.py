"""
One-command demo launcher for Loom Fabric Enterprise (`python -m loom_enterprise.demo`).

Seeds an isolated SQLite WAL demo database, prints a ready-to-paste PII scrub
sample payload, optionally opens the Executive Cockpit, and starts Uvicorn on :8087.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import time
from typing import Any, Dict
import webbrowser

from loom_enterprise.state.state_store import SQLiteWALStateStore

SAMPLE_PII_PROMPT = (
    "Review contract for alice@acme.com using card 4111-1111-1111-1111 "
    "and key sk-proj-demo1234567890abcdef"
)


def seed_demo_state(db_path: Path) -> Dict[str, Any]:
    """Seeds isolated demo tenant state into SQLite WAL."""
    store = SQLiteWALStateStore(db_path=db_path)
    now = time.time()
    store.set_state(
        "cluster",
        {
            "tenant": "Acme Demo Corp",
            "mode": "EVALUATION_FREE",
            "nodes": [{"name": "local-gateway", "role": "privacy-proxy", "status": "ONLINE"}],
            "seeded_at": now,
        },
    )
    store.set_state(
        "sl_gas_ledger",
        {
            "wallets": {"demo_tenant": {"owner_name": "Acme Demo Corp", "balance_usd": 250.0}},
            "seeded_at": now,
        },
    )
    store.set_state(
        "fiber_leases",
        {
            "active_circuits": {},
            "policy": "single-node-eval",
            "seeded_at": now,
        },
    )
    return store.get_wal_status()


def main() -> int:
    parser = argparse.ArgumentParser(description="Start the Loom Fabric Enterprise one-command demo.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8087)
    parser.add_argument("--db", default="", help="Override SQLite WAL path (defaults to ./data/enterprise_state.db)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
    parser.add_argument("--seed-only", action="store_true", help="Seed demo DB and exit without starting HTTP server")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    db_path = Path(args.db) if args.db else (repo_root / "data" / "enterprise_state.db")
    os.environ["LOOM_ENTERPRISE_DB"] = str(db_path)

    wal_status = seed_demo_state(db_path)
    url = f"http://{'127.0.0.1' if args.host == '0.0.0.0' else args.host}:{args.port}/"
    print(f"[demo] SQLite {wal_status['journal_mode']} seeded at {db_path}")
    print(f"[demo] Sample PII prompt: {SAMPLE_PII_PROMPT}")
    print(f"[demo] Executive Cockpit: {url}")

    if args.seed_only:
        return 0

    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    import uvicorn

    uvicorn.run("loom_enterprise.gateway.app:app", host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
