"""
Tamper-Evident SHA-256 Hash-Chained Audit Ledger (`loom_enterprise/audit/ledger.py`).

Zero-PII invariant: raw prompt strings and raw redacted entities are NEVER stored.
Only SHA-256 digests (`prompt_sha256`, `scrubbed_sha256`), category counts, policy
metadata, and chained `prev_hash -> entry_hash` records are persisted in SQLite WAL.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import threading
import uuid
from typing import Any, Dict, List, Optional

GENESIS_HASH = "0" * 64


def _canonical_json(obj: Dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_entry_hash(prev_hash: str, fields: Dict[str, Any]) -> str:
    payload = f"{prev_hash}|{_canonical_json(fields)}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class TamperEvidentAuditLedger:
    """SQLite WAL append-only audit chain with independent cryptographic verification."""

    def __init__(self, db_path: Optional[Path] = None):
        env_path = os.environ.get("LOOM_ENTERPRISE_DB")
        default_path = Path(__file__).resolve().parents[2] / "data" / "enterprise_state.db"
        self.db_path = Path(env_path) if env_path else (db_path or default_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_chain (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT NOT NULL UNIQUE,
                        timestamp_utc TEXT NOT NULL,
                        endpoint TEXT NOT NULL,
                        model TEXT NOT NULL,
                        upstream_host TEXT NOT NULL,
                        policy_profile TEXT NOT NULL,
                        license_org TEXT NOT NULL,
                        entities_redacted INTEGER NOT NULL,
                        categories_json TEXT NOT NULL,
                        prompt_sha256 TEXT NOT NULL,
                        scrubbed_sha256 TEXT NOT NULL,
                        rehydrated INTEGER NOT NULL,
                        upstream_online INTEGER NOT NULL,
                        latency_ms REAL NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    )
                    """
                )

    def record(
        self,
        *,
        endpoint: str,
        model: str,
        upstream_host: str,
        policy_profile: str,
        license_org: str,
        entities_redacted: int,
        categories: Dict[str, int],
        prompt_text: str,
        scrubbed_text: str,
        rehydrated: bool,
        upstream_online: bool,
        latency_ms: float,
    ) -> Dict[str, Any]:
        """Appends a zero-PII audit event cryptographically chained to the prior entry."""
        event_id = f"aud_{uuid.uuid4().hex[:12]}"
        timestamp_utc = dt.datetime.now(dt.timezone.utc).isoformat()
        categories_json = json.dumps(categories, sort_keys=True, separators=(",", ":"))
        prompt_sha256 = hashlib.sha256(prompt_text.encode("utf-8", errors="replace")).hexdigest()
        scrubbed_sha256 = hashlib.sha256(scrubbed_text.encode("utf-8", errors="replace")).hexdigest()
        rehydrated_int = 1 if rehydrated else 0
        upstream_int = 1 if upstream_online else 0
        lat_val = round(float(latency_ms), 3)

        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute(
                        "SELECT entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    prev_hash = str(row["entry_hash"]) if row else GENESIS_HASH

                    fields = {
                        "event_id": event_id,
                        "timestamp_utc": timestamp_utc,
                        "endpoint": endpoint,
                        "model": model,
                        "upstream_host": upstream_host,
                        "policy_profile": policy_profile,
                        "license_org": license_org,
                        "entities_redacted": int(entities_redacted),
                        "categories_json": categories_json,
                        "prompt_sha256": prompt_sha256,
                        "scrubbed_sha256": scrubbed_sha256,
                        "rehydrated": rehydrated_int,
                        "upstream_online": upstream_int,
                        "latency_ms": lat_val,
                        "prev_hash": prev_hash,
                    }
                    entry_hash = _compute_entry_hash(prev_hash, fields)

                    cur = conn.execute(
                        """
                        INSERT INTO audit_chain (
                            event_id, timestamp_utc, endpoint, model, upstream_host,
                            policy_profile, license_org, entities_redacted, categories_json,
                            prompt_sha256, scrubbed_sha256, rehydrated, upstream_online,
                            latency_ms, prev_hash, entry_hash
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            event_id,
                            timestamp_utc,
                            endpoint,
                            model,
                            upstream_host,
                            policy_profile,
                            license_org,
                            int(entities_redacted),
                            categories_json,
                            prompt_sha256,
                            scrubbed_sha256,
                            rehydrated_int,
                            upstream_int,
                            lat_val,
                            prev_hash,
                            entry_hash,
                        ),
                    )
                    seq = int(cur.lastrowid)
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise

        return {
            "seq": seq,
            "event_id": event_id,
            "timestamp_utc": timestamp_utc,
            "endpoint": endpoint,
            "model": model,
            "upstream_host": upstream_host,
            "policy_profile": policy_profile,
            "license_org": license_org,
            "entities_redacted": int(entities_redacted),
            "categories": dict(categories),
            "prompt_sha256": prompt_sha256,
            "scrubbed_sha256": scrubbed_sha256,
            "rehydrated": bool(rehydrated_int),
            "upstream_online": bool(upstream_int),
            "latency_ms": lat_val,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    @staticmethod
    def _row_to_dict(r: sqlite3.Row) -> Dict[str, Any]:
        try:
            cats = json.loads(r["categories_json"])
        except Exception:
            cats = {}
        return {
            "seq": int(r["seq"]),
            "event_id": str(r["event_id"]),
            "timestamp_utc": str(r["timestamp_utc"]),
            "endpoint": str(r["endpoint"]),
            "model": str(r["model"]),
            "upstream_host": str(r["upstream_host"]),
            "policy_profile": str(r["policy_profile"]),
            "license_org": str(r["license_org"]),
            "entities_redacted": int(r["entities_redacted"]),
            "categories": cats,
            "prompt_sha256": str(r["prompt_sha256"]),
            "scrubbed_sha256": str(r["scrubbed_sha256"]),
            "rehydrated": bool(r["rehydrated"]),
            "upstream_online": bool(r["upstream_online"]),
            "latency_ms": float(r["latency_ms"]),
            "prev_hash": str(r["prev_hash"]),
            "entry_hash": str(r["entry_hash"]),
        }

    def list_events(self, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        """Returns recent audit events ordered newest-first."""
        lim = max(1, min(500, int(limit)))
        off = max(0, int(offset))
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM audit_chain ORDER BY seq DESC LIMIT ? OFFSET ?",
                    (lim, off),
                ).fetchall()
                return [self._row_to_dict(r) for r in rows]

    def verify_chain(self) -> Dict[str, Any]:
        """Independently recomputes every SHA-256 link in `audit_chain`."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute("SELECT * FROM audit_chain ORDER BY seq ASC").fetchall()

        expected_prev = GENESIS_HASH
        checked = 0
        head_hash = GENESIS_HASH

        for r in rows:
            seq = int(r["seq"])
            if str(r["prev_hash"]) != expected_prev:
                return {
                    "valid": False,
                    "checked_events": checked,
                    "head_hash": head_hash,
                    "broken_at_seq": seq,
                    "reason": "prev_hash_mismatch",
                }
            fields = {
                "event_id": str(r["event_id"]),
                "timestamp_utc": str(r["timestamp_utc"]),
                "endpoint": str(r["endpoint"]),
                "model": str(r["model"]),
                "upstream_host": str(r["upstream_host"]),
                "policy_profile": str(r["policy_profile"]),
                "license_org": str(r["license_org"]),
                "entities_redacted": int(r["entities_redacted"]),
                "categories_json": str(r["categories_json"]),
                "prompt_sha256": str(r["prompt_sha256"]),
                "scrubbed_sha256": str(r["scrubbed_sha256"]),
                "rehydrated": int(r["rehydrated"]),
                "upstream_online": int(r["upstream_online"]),
                "latency_ms": float(r["latency_ms"]),
                "prev_hash": str(r["prev_hash"]),
            }
            recomputed = _compute_entry_hash(expected_prev, fields)
            if recomputed != str(r["entry_hash"]):
                return {
                    "valid": False,
                    "checked_events": checked,
                    "head_hash": head_hash,
                    "broken_at_seq": seq,
                    "reason": "entry_hash_tampered",
                }
            expected_prev = str(r["entry_hash"])
            head_hash = expected_prev
            checked += 1

        return {
            "valid": True,
            "checked_events": checked,
            "head_hash": head_hash,
            "broken_at_seq": None,
            "reason": None,
        }

    def summary_stats(self) -> Dict[str, Any]:
        """Returns aggregate event and category redaction totals."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT entities_redacted, categories_json FROM audit_chain"
                ).fetchall()
        total_events = len(rows)
        total_redacted = 0
        cat_totals: Dict[str, int] = {}
        for r in rows:
            total_redacted += int(r["entities_redacted"])
            try:
                cats = json.loads(r["categories_json"])
            except Exception:
                cats = {}
            for k, v in cats.items():
                cat_totals[k] = cat_totals.get(k, 0) + int(v)
        return {
            "total_events": total_events,
            "total_entities_redacted": total_redacted,
            "category_totals": cat_totals,
        }

    def export_json(self) -> List[Dict[str, Any]]:
        """Exports the full chronological audit chain."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute("SELECT * FROM audit_chain ORDER BY seq ASC").fetchall()
                return [self._row_to_dict(r) for r in rows]

    def export_csv(self) -> str:
        """Exports the full chronological audit chain as RFC 4180 CSV."""
        events = self.export_json()
        buf = io.StringIO()
        fieldnames = [
            "seq",
            "event_id",
            "timestamp_utc",
            "endpoint",
            "model",
            "upstream_host",
            "policy_profile",
            "license_org",
            "entities_redacted",
            "categories",
            "prompt_sha256",
            "scrubbed_sha256",
            "rehydrated",
            "upstream_online",
            "latency_ms",
            "prev_hash",
            "entry_hash",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for ev in events:
            row = dict(ev)
            row["categories"] = json.dumps(ev["categories"], sort_keys=True)
            writer.writerow(row)
        return buf.getvalue()
