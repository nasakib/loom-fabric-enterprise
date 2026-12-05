"""
One-command demo launcher for Loom Fabric Enterprise (`python -m loom_enterprise.demo`).

Seeds an isolated SQLite WAL demo database and initial tamper-evident audit
chain entries, prints a sample PII scrub payload, and starts Uvicorn on :8087.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional
import webbrowser

from loom_enterprise.audit.ledger import TamperEvidentAuditLedger
from loom_enterprise.privacy.scrubber import RehydrationVault, TorqueScrubber
from loom_enterprise.state.state_store import SQLiteWALStateStore

SAMPLE_PII_PROMPT = (
    "Review contract for alice@acme.com using card 4111-1111-1111-1111 "
    "and key sk-proj-demo1234567890abcdef"
)


def seed_demo_state(db_path: Path) -> Dict[str, Any]:
    """Seeds isolated demo tenant state and initial audit events into SQLite WAL."""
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

    ledger = TamperEvidentAuditLedger(db_path=db_path)
    ver = ledger.verify_chain()
    if ver["checked_events"] == 0:
        samples = [
            ("/v1/chat/completions", "qwen2.5:7b", SAMPLE_PII_PROMPT),
            ("/v1/messages", "claude-sonnet-4-5", "Forward invoice for bob@client.org with SSN 123-45-6789"),
        ]
        for ep, model, raw in samples:
            vault = RehydrationVault()
            try:
                res = TorqueScrubber(vault=vault).tokenize_and_store(raw)
                ledger.record(
                    endpoint=ep,
                    model=model,
                    upstream_host="demo-seed",
                    policy_profile="standard",
                    license_org="evaluation",
                    entities_redacted=res.replacements_count,
                    categories=res.categories,
                    prompt_text=raw,
                    scrubbed_text=res.scrubbed_text,
                    rehydrated=True,
                    upstream_online=False,
                    latency_ms=1.2,
                )
            finally:
                vault.clear()

    wal_status = store.get_wal_status()
    wal_status["audit_chain"] = ledger.verify_chain()
    return wal_status


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Start the Loom Fabric Enterprise one-command demo.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8087)
    parser.add_argument("--db", default="", help="Override SQLite WAL path (defaults to ./data/enterprise_state.db)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
    parser.add_argument("--seed-only", action="store_true", help="Seed demo DB and exit without starting HTTP server")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[1]
    db_path = Path(args.db) if args.db else (repo_root / "data" / "enterprise_state.db")
    os.environ["LOOM_ENTERPRISE_DB"] = str(db_path)

    wal_status = seed_demo_state(db_path)
    url = f"http://{'127.0.0.1' if args.host == '0.0.0.0' else args.host}:{args.port}/"
    print(f"[demo] SQLite {wal_status['journal_mode']} seeded at {db_path} (audit events: {wal_status['audit_chain']['checked_events']})")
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
