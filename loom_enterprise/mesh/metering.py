"""Local HMAC-SHA256 signed usage metering ledger stored in SQLite WAL state."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from typing import Any, Dict, List
import uuid

from loom_enterprise.state.state_store import SQLiteWALStateStore

_METERING_NS = "mesh_metering"
_DEFAULT_FREE_KEY = "loom-local-metering-secret-dev"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class UsageMeteringLedger:
    """Records verifiable request/token metering receipts ready for Stripe or invoice export.

    Note: This is a local signed accounting ledger; it does not directly charge cards or
    run a remote blockchain. External billing connectors read `/v1/metering/summary`.
    """

    RATE_PER_1K_TOKENS_USD = 0.0025
    PROTOCOL_FEE_RATE = 0.01

    def __init__(self, store: SQLiteWALStateStore, hmac_secret: str | None = None):
        self.store = store
        self.hmac_secret = (
            hmac_secret
            or os.environ.get("LOOM_METERING_SECRET")
            or _DEFAULT_FREE_KEY
        ).encode("utf-8")

    def _sign_receipt(self, payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self.hmac_secret, canonical, hashlib.sha256).hexdigest()

    def verify_receipt(self, receipt: Dict[str, Any]) -> bool:
        """Verify the HMAC-SHA256 signature on an individual metering receipt."""
        sig = receipt.get("signature")
        if not sig or not isinstance(sig, str):
            return False
        body = {k: v for k, v in receipt.items() if k != "signature"}
        expected = self._sign_receipt(body)
        return hmac.compare_digest(expected, sig)

    def record_usage(
        self,
        *,
        node_id: str,
        route: str,
        model: str,
        input_chars: int,
        output_chars: int,
        entities_scrubbed: int,
        peer_node_id: str | None = None,
    ) -> Dict[str, Any]:
        """Append a signed usage receipt and update cumulative metering totals."""
        est_tokens = max(1, (max(0, input_chars) + max(0, output_chars)) // 4)
        gross_usd = round((est_tokens / 1000.0) * self.RATE_PER_1K_TOKENS_USD, 6)
        platform_fee_usd = round(gross_usd * self.PROTOCOL_FEE_RATE, 6)
        receipt_body = {
            "receipt_id": f"rcpt-{uuid.uuid4().hex[:12]}",
            "timestamp": _utc_now(),
            "node_id": node_id,
            "served_by_node_id": peer_node_id or node_id,
            "route": route,
            "model": model,
            "estimated_tokens": est_tokens,
            "entities_scrubbed": max(0, entities_scrubbed),
            "gross_usd": gross_usd,
            "platform_fee_usd": platform_fee_usd,
        }
        receipt = {**receipt_body, "signature": self._sign_receipt(receipt_body)}

        def _mutator(state: Dict[str, Any]) -> Dict[str, Any]:
            receipts: List[Dict[str, Any]] = list(state.get("receipts", []))
            receipts.append(receipt)
            # Retain the most recent 250 receipts in the compact state blob while keeping totals exact.
            state["receipts"] = receipts[-250:]
            state["total_requests"] = int(state.get("total_requests", 0)) + 1
            state["total_tokens"] = int(state.get("total_tokens", 0)) + est_tokens
            state["total_entities_scrubbed"] = int(state.get("total_entities_scrubbed", 0)) + max(0, entities_scrubbed)
            state["total_gross_usd"] = round(float(state.get("total_gross_usd", 0.0)) + gross_usd, 6)
            state["total_platform_fee_usd"] = round(
                float(state.get("total_platform_fee_usd", 0.0)) + platform_fee_usd, 6
            )
            state["last_updated"] = receipt["timestamp"]
            return state

        self.store.update_state(_METERING_NS, _mutator, legacy_path=None)
        return receipt

    def get_summary(self, limit: int = 20) -> Dict[str, Any]:
        """Return cumulative metered usage and recent signed receipts."""
        state = self.store.get_state(
            _METERING_NS,
            default={
                "total_requests": 0,
                "total_tokens": 0,
                "total_entities_scrubbed": 0,
                "total_gross_usd": 0.0,
                "total_platform_fee_usd": 0.0,
                "receipts": [],
            },
        )
        recent = list(reversed(state.get("receipts", [])))[:limit]
        all_valid = all(self.verify_receipt(r) for r in recent)
        return {
            "total_requests": int(state.get("total_requests", 0)),
            "total_tokens": int(state.get("total_tokens", 0)),
            "total_entities_scrubbed": int(state.get("total_entities_scrubbed", 0)),
            "total_gross_usd": round(float(state.get("total_gross_usd", 0.0)), 6),
            "total_platform_fee_usd": round(float(state.get("total_platform_fee_usd", 0.0)), 6),
            "rate_per_1k_tokens_usd": self.RATE_PER_1K_TOKENS_USD,
            "protocol_fee_rate": self.PROTOCOL_FEE_RATE,
            "recent_receipts_valid": all_valid,
            "recent_receipts": recent,
            "accounting_mode": "local_hmac_sha256_wal",
        }
