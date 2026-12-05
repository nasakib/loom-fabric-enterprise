"""
Unified Operator CLI for Loom Fabric Enterprise (`loom_enterprise/cli.py`).

Subcommands:
  app           Launch the downloadable desktop Network App (auto-discovers peers)
  connect       Pair this running node with any peer or seed URL
  serve         Start the FastAPI gateway (`uvicorn`)
  demo          Launch the seeded one-command demo cockpit
  scrub         Run ephemeral PII/credential scrubbing on input text
  audit-verify  Verify the SQLite WAL SHA-256 audit hash chain
  license-check Verify an Ed25519 `.lic` file
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import List, Optional

from loom_enterprise.audit.ledger import TamperEvidentAuditLedger
from loom_enterprise.licensing.license_gate import LicenseError, verify_license_file
from loom_enterprise.policy.engine import PolicyLicenseRequiredError, resolve_policy
from loom_enterprise.privacy.scrubber import RehydrationVault, TorqueScrubber


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="loom-enterprise", description="Loom Fabric Enterprise CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run the FastAPI gateway server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8087)

    p_app = sub.add_parser("app", help="Launch the self-networking desktop app")
    p_app.add_argument("--host", default="0.0.0.0")
    p_app.add_argument("--port", type=int, default=8087)
    p_app.add_argument("--join", default="", help="Optional seed peer URL")
    p_app.add_argument("--no-window", action="store_true")
    p_app.add_argument("--seed-only", action="store_true")

    p_conn = sub.add_parser("connect", help="Connect local node to a seed peer URL")
    p_conn.add_argument("seed_url", help="Peer URL, e.g. http://192.168.1.50:8087")
    p_conn.add_argument("--local-url", default="http://127.0.0.1:8087", help="Local app API URL")

    p_demo = sub.add_parser("demo", help="Seed demo data and start the Executive Cockpit")
    p_demo.add_argument("--host", default="127.0.0.1")
    p_demo.add_argument("--port", type=int, default=8087)
    p_demo.add_argument("--no-browser", action="store_true")
    p_demo.add_argument("--seed-only", action="store_true")

    p_scrub = sub.add_parser("scrub", help="Scrub PII/credentials from input text")
    p_scrub.add_argument("text", help="Input string to sanitize")
    p_scrub.add_argument("--policy", default="standard")
    p_scrub.add_argument("--license", default=None)

    p_audit = sub.add_parser("audit-verify", help="Verify SHA-256 audit hash chain integrity")
    p_audit.add_argument("--db", default="", help="Optional path to enterprise_state.db")

    p_lic = sub.add_parser("license-check", help="Verify an offline Ed25519 .lic file")
    p_lic.add_argument("--license", default=None)
    p_lic.add_argument("--product", default="torque-gateway-pro")
    p_lic.add_argument("--feature", default=None)

    args = parser.parse_args(argv)

    if args.cmd == "serve":
        import uvicorn

        uvicorn.run("loom_enterprise.gateway.app:app", host=args.host, port=args.port)
        return 0

    if args.cmd == "app":
        from loom_enterprise.app_launcher import main as app_main

        app_argv = ["--host", args.host, "--port", str(args.port)]
        if args.join:
            app_argv.extend(["--join", args.join])
        if args.no_window:
            app_argv.append("--no-window")
        if args.seed_only:
            app_argv.append("--seed-only")
        return app_main(app_argv)

    if args.cmd == "connect":
        import httpx

        resp = httpx.post(
            f"{args.local_url.rstrip('/')}/v1/mesh/connect",
            json={"seed_url": args.seed_url},
            timeout=5.0,
        )
        print(json.dumps(resp.json(), indent=2))
        return 0 if resp.status_code == 200 else 1

    if args.cmd == "demo":
        from loom_enterprise.demo import main as demo_main

        demo_argv = ["--host", args.host, "--port", str(args.port)]
        if args.no_browser:
            demo_argv.append("--no-browser")
        if args.seed_only:
            demo_argv.append("--seed-only")
        return demo_main(demo_argv)

    if args.cmd == "scrub":
        try:
            ctx = resolve_policy(args.policy, license_path=args.license)
        except (ValueError, PolicyLicenseRequiredError) as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        vault = RehydrationVault()
        try:
            res = TorqueScrubber(vault=vault, pii_patterns=ctx.patterns).tokenize_and_store(args.text)
            print(json.dumps({
                "policy": ctx.profile,
                "scrubbed_text": res.scrubbed_text,
                "entities_redacted": res.replacements_count,
                "categories": res.categories,
            }, indent=2))
        finally:
            vault.clear()
        return 0

    if args.cmd == "audit-verify":
        db_p = Path(args.db) if args.db else Path(
            os.environ.get("LOOM_ENTERPRISE_DB") or (Path.cwd() / "data" / "enterprise_state.db")
        )
        ver = TamperEvidentAuditLedger(db_path=db_p).verify_chain()
        print(json.dumps(ver, indent=2))
        return 0 if ver["valid"] else 1

    if args.cmd == "license-check":
        try:
            payload = verify_license_file(args.license, expected_product=args.product, required_feature=args.feature)
            print(json.dumps({"licensed": True, "payload": payload}, indent=2))
            return 0
        except LicenseError as exc:
            print(json.dumps({"licensed": False, "error": str(exc)}, indent=2))
            return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
