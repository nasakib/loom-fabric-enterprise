"""
Loom Fabric Enterprise API & Executive Cockpit (`loom_enterprise/gateway/app.py`).

Production FastAPI gateway providing:
- OpenAI-compatible privacy proxy (`POST /v1/chat/completions`, `GET /v1/models`)
- Anthropic Messages privacy proxy (`POST /v1/messages`)
- Policy-enforced in-flight PII & credential scrubbing (`POST /v1/privacy/scrub`)
- Tamper-evident SHA-256 hash-chained audit ledger (`/v1/audit/*`)
- Compliance policy catalog (`/v1/policy/profiles`)
- Auto-discovered hardware telemetry (`GET /v1/telemetry/hardware`)
- Atomic SQLite WAL state plane (`/v1/state/wal_status`, `/v1/state/{namespace}`)
- Offline Ed25519 license verification (`/v1/license/status`) & OpenMetrics (`/v1/metrics`)
"""

from __future__ import annotations

import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
import uuid

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
import httpx
from pydantic import BaseModel, Field

from loom_enterprise.audit.ledger import TamperEvidentAuditLedger
from loom_enterprise.licensing.license_gate import LicenseError, verify_license_file
from loom_enterprise.policy.engine import (
    PolicyContext,
    PolicyLicenseRequiredError,
    list_profiles,
    resolve_policy,
)
from loom_enterprise.privacy.scrubber import RehydrationVault, TorqueScrubber
from loom_enterprise.state.state_store import SQLiteWALStateStore
from loom_enterprise.telemetry.hardware import get_hardware_snapshot

app = FastAPI(
    title="Loom Fabric Enterprise",
    version="1.1.0",
    description="Zero-Trust AI Privacy Gateway, Tamper-Evident Audit Ledger, Atomic WAL State Plane & Hardware Telemetry",
)

_store_cache: Dict[str, SQLiteWALStateStore] = {}
_ledger_cache: Dict[str, TamperEvidentAuditLedger] = {}


def _resolve_db_path() -> Path:
    env_path = os.environ.get("LOOM_ENTERPRISE_DB", "").strip()
    if env_path:
        return Path(env_path)
    return Path.cwd() / "data" / "enterprise_state.db"


def _get_state_store() -> SQLiteWALStateStore:
    db_path = _resolve_db_path()
    key = str(db_path.resolve()) if db_path.exists() else str(db_path)
    store = _store_cache.get(key)
    if store is None:
        store = SQLiteWALStateStore(db_path=db_path)
        _store_cache[key] = store
    return store


def _get_audit_ledger() -> TamperEvidentAuditLedger:
    db_path = _resolve_db_path()
    key = str(db_path.resolve()) if db_path.exists() else str(db_path)
    ledger = _ledger_cache.get(key)
    if ledger is None:
        ledger = TamperEvidentAuditLedger(db_path=db_path)
        _ledger_cache[key] = ledger
    return ledger


def _resolve_policy_or_http_error(profile_name: Optional[str], license_path: Optional[str]) -> PolicyContext:
    try:
        return resolve_policy(profile_name=profile_name, license_path=license_path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PolicyLicenseRequiredError as exc:
        raise HTTPException(
            status_code=402,
            detail={
                "error": "commercial_license_required",
                "profile": exc.profile,
                "required_feature": exc.required_feature,
                "message": exc.detail,
                "pricing_doc": "PRICING.md",
            },
        ) from exc


def _extract_host(url: str) -> str:
    parsed = urlparse(url)
    return parsed.netloc or url


def _merge_categories(dst: Dict[str, int], src: Dict[str, int]) -> None:
    for k, v in src.items():
        dst[k] = dst.get(k, 0) + int(v)


def _apply_audit_headers(response: Response, redacted: int, audit_event: Dict[str, Any]) -> None:
    response.headers["X-Loom-Privacy-Redacted"] = str(int(redacted))
    response.headers["X-Loom-Audit-Seq"] = str(audit_event["seq"])
    response.headers["X-Loom-Audit-Hash"] = str(audit_event["entry_hash"])


class ScrubRequest(BaseModel):
    text: str
    policy: Optional[str] = None


class ChatMessage(BaseModel):
    role: str
    content: Any


class ChatCompletionRequest(BaseModel):
    model: str = "qwen2.5:7b"
    messages: List[ChatMessage]
    temperature: float = 0.2
    policy: Optional[str] = None


class AnthropicMessageRequest(BaseModel):
    model: str = "claude-sonnet-4-5"
    max_tokens: int = 1024
    system: Optional[str] = None
    messages: List[Dict[str, Any]] = Field(default_factory=list)
    policy: Optional[str] = None


def _scrub_content_value(content: Any, scrubber: TorqueScrubber) -> Tuple[Any, int, Dict[str, int]]:
    """Scrubs string or Anthropic/OpenAI structured content-block lists."""
    if isinstance(content, str):
        res = scrubber.tokenize_and_store(content)
        return res.scrubbed_text, res.replacements_count, dict(res.categories)
    if isinstance(content, list):
        out_blocks = []
        total = 0
        cats: Dict[str, int] = {}
        for block in content:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                res = scrubber.tokenize_and_store(block["text"])
                nb = dict(block)
                nb["text"] = res.scrubbed_text
                out_blocks.append(nb)
                total += res.replacements_count
                _merge_categories(cats, res.categories)
            else:
                out_blocks.append(block)
        return out_blocks, total, cats
    return content, 0, {}


@app.get("/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ONLINE",
        "service": "Loom Fabric Enterprise",
        "version": "1.1.0",
        "timestamp": time.time(),
    }


@app.get("/v1/models")
def list_models() -> Dict[str, Any]:
    """OpenAI-compatible models listing (probes loopback Ollama briefly, with configured fallback)."""
    default_model = os.environ.get("LOOM_DEFAULT_MODEL", "qwen2.5:7b")
    models: List[Dict[str, Any]] = []
    tags_url = os.environ.get("LOOM_OLLAMA_TAGS_URL", "http://127.0.0.1:11434/api/tags")
    try:
        r = httpx.get(tags_url, timeout=0.8)
        if r.status_code == 200:
            for item in r.json().get("models", []):
                mid = item.get("name") or item.get("model")
                if mid:
                    models.append({"id": mid, "object": "model", "owned_by": "local-ollama"})
    except Exception:
        pass
    if not models:
        models.append({"id": default_model, "object": "model", "owned_by": "loom-fabric-enterprise"})
    return {"object": "list", "data": models}


@app.post("/v1/privacy/scrub")
def scrub_text(req: ScrubRequest, request: Request, response: Response) -> Dict[str, Any]:
    """Masks sensitive PII and credentials in-flight under an active policy profile."""
    profile = req.policy or request.headers.get("X-Loom-Policy") or "standard"
    lic_path = request.headers.get("X-Loom-License-Path")
    ctx = _resolve_policy_or_http_error(profile, lic_path)

    t0 = time.perf_counter()
    vault = RehydrationVault()
    try:
        scrubber = TorqueScrubber(vault=vault, pii_patterns=ctx.patterns)
        res = scrubber.tokenize_and_store(req.text)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        audit_event = _get_audit_ledger().record(
            endpoint="/v1/privacy/scrub",
            model="scrubber-only",
            upstream_host="local-airlock",
            policy_profile=ctx.profile,
            license_org=ctx.license_org,
            entities_redacted=res.replacements_count,
            categories=res.categories,
            prompt_text=req.text,
            scrubbed_text=res.scrubbed_text,
            rehydrated=False,
            upstream_online=False,
            latency_ms=latency_ms,
        )
        _apply_audit_headers(response, res.replacements_count, audit_event)
        return {
            "scrubbed_text": res.scrubbed_text,
            "entities_redacted": res.replacements_count,
            "categories": res.categories,
            "rehydration_tokens": list(res.vault_token_map.keys()),
            "policy": ctx.profile,
            "audit_seq": audit_event["seq"],
            "audit_hash": audit_event["entry_hash"],
        }
    finally:
        vault.clear()


@app.post("/v1/chat/completions")
def chat_completions(req: ChatCompletionRequest, request: Request, response: Response) -> Dict[str, Any]:
    """OpenAI-compatible privacy proxy: scrubs PII/secrets before upstream LLM and rehydrates on return."""
    profile = req.policy or request.headers.get("X-Loom-Policy") or "standard"
    lic_path = request.headers.get("X-Loom-License-Path")
    ctx = _resolve_policy_or_http_error(profile, lic_path)

    t0 = time.perf_counter()
    vault = RehydrationVault()
    upstream_url = os.environ.get("LOOM_UPSTREAM_URL", "http://127.0.0.1:11434/v1/chat/completions")
    upstream_key = os.environ.get("LOOM_UPSTREAM_API_KEY", "").strip()

    try:
        scrubber = TorqueScrubber(vault=vault, pii_patterns=ctx.patterns)
        scrubbed_messages: List[Dict[str, Any]] = []
        redacted_total = 0
        categories: Dict[str, int] = {}
        raw_parts: List[str] = []
        scrub_parts: List[str] = []

        for m in req.messages:
            if isinstance(m.content, str):
                raw_parts.append(m.content)
            scrubbed_c, count, cats = _scrub_content_value(m.content, scrubber)
            if isinstance(scrubbed_c, str):
                scrub_parts.append(scrubbed_c)
            redacted_total += count
            _merge_categories(categories, cats)
            scrubbed_messages.append({"role": m.role, "content": scrubbed_c})

        vault_map = vault.snapshot()
        raw_joined = "\n".join(raw_parts)
        scrub_joined = "\n".join(scrub_parts)

        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if upstream_key:
            headers["Authorization"] = f"Bearer {upstream_key}"

        upstream_online = False
        try:
            r = httpx.post(
                upstream_url,
                json={
                    "model": req.model,
                    "messages": scrubbed_messages,
                    "temperature": req.temperature,
                    "stream": False,
                },
                headers=headers,
                timeout=30.0,
            )
            r.raise_for_status()
            data = r.json()
            for choice in data.get("choices", []):
                msg = choice.get("message", {})
                if isinstance(msg.get("content"), str):
                    msg["content"] = scrubber.rehydrate(msg["content"], vault_map)
            upstream_online = True
        except Exception as exc:
            last_scrubbed = scrubbed_messages[-1]["content"] if scrubbed_messages else ""
            if not isinstance(last_scrubbed, str):
                last_scrubbed = str(last_scrubbed)
            data = {
                "id": f"chatcmpl-offline-{int(time.time())}",
                "object": "chat.completion",
                "model": req.model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": scrubber.rehydrate(
                                f"[Upstream unavailable: {exc}] Scrubbed payload verified: {last_scrubbed}",
                                vault_map,
                            ),
                        },
                        "finish_reason": "stop",
                    }
                ],
            }

        latency_ms = (time.perf_counter() - t0) * 1000.0
        audit_event = _get_audit_ledger().record(
            endpoint="/v1/chat/completions",
            model=req.model,
            upstream_host=_extract_host(upstream_url),
            policy_profile=ctx.profile,
            license_org=ctx.license_org,
            entities_redacted=redacted_total,
            categories=categories,
            prompt_text=raw_joined,
            scrubbed_text=scrub_joined,
            rehydrated=True,
            upstream_online=upstream_online,
            latency_ms=latency_ms,
        )
        data["privacy_audit"] = {
            "entities_redacted": redacted_total,
            "categories": categories,
            "policy": ctx.profile,
            "rehydrated": True,
            "upstream_online": upstream_online,
            "scrubbed_preview": scrub_joined[:240],
            "audit_seq": audit_event["seq"],
            "audit_hash": audit_event["entry_hash"],
        }
        _apply_audit_headers(response, redacted_total, audit_event)
        return data
    finally:
        vault.clear()


@app.post("/v1/messages")
def anthropic_messages(req: AnthropicMessageRequest, request: Request, response: Response) -> Dict[str, Any]:
    """Anthropic Messages API drop-in privacy proxy: scrubs system/messages before forwarding."""
    profile = req.policy or request.headers.get("X-Loom-Policy") or "standard"
    lic_path = request.headers.get("X-Loom-License-Path")
    ctx = _resolve_policy_or_http_error(profile, lic_path)

    t0 = time.perf_counter()
    vault = RehydrationVault()
    upstream_url = os.environ.get("LOOM_ANTHROPIC_URL", "https://api.anthropic.com/v1/messages")
    api_key = os.environ.get("LOOM_ANTHROPIC_API_KEY", "").strip()

    try:
        scrubber = TorqueScrubber(vault=vault, pii_patterns=ctx.patterns)
        redacted_total = 0
        categories: Dict[str, int] = {}
        raw_parts: List[str] = []
        scrub_parts: List[str] = []

        scrubbed_system: Optional[str] = None
        if isinstance(req.system, str):
            raw_parts.append(req.system)
            sys_res = scrubber.tokenize_and_store(req.system)
            scrubbed_system = sys_res.scrubbed_text
            scrub_parts.append(scrubbed_system)
            redacted_total += sys_res.replacements_count
            _merge_categories(categories, sys_res.categories)

        scrubbed_messages: List[Dict[str, Any]] = []
        for m in req.messages:
            nm = dict(m)
            raw_c = m.get("content", "")
            if isinstance(raw_c, str):
                raw_parts.append(raw_c)
            scrub_c, count, cats = _scrub_content_value(raw_c, scrubber)
            if isinstance(scrub_c, str):
                scrub_parts.append(scrub_c)
            elif isinstance(scrub_c, list):
                scrub_parts.append(" ".join(b.get("text", "") for b in scrub_c if isinstance(b, dict)))
            nm["content"] = scrub_c
            scrubbed_messages.append(nm)
            redacted_total += count
            _merge_categories(categories, cats)

        vault_map = vault.snapshot()
        raw_joined = "\n".join(raw_parts)
        scrub_joined = "\n".join(scrub_parts)
        upstream_online = False

        if api_key:
            body: Dict[str, Any] = {
                "model": req.model,
                "max_tokens": req.max_tokens,
                "messages": scrubbed_messages,
            }
            if scrubbed_system is not None:
                body["system"] = scrubbed_system
            try:
                r = httpx.post(
                    upstream_url,
                    json=body,
                    headers={
                        "x-api-key": api_key,
                        "anthropic-version": "2023-06-01",
                        "Content-Type": "application/json",
                    },
                    timeout=30.0,
                )
                r.raise_for_status()
                data = r.json()
                for block in data.get("content", []):
                    if isinstance(block, dict) and isinstance(block.get("text"), str):
                        block["text"] = scrubber.rehydrate(block["text"], vault_map)
                upstream_online = True
            except Exception as exc:
                data = _offline_anthropic_reply(req.model, scrubber, scrub_joined, vault_map, str(exc))
        else:
            data = _offline_anthropic_reply(req.model, scrubber, scrub_joined, vault_map, "no LOOM_ANTHROPIC_API_KEY configured")

        latency_ms = (time.perf_counter() - t0) * 1000.0
        audit_event = _get_audit_ledger().record(
            endpoint="/v1/messages",
            model=req.model,
            upstream_host=_extract_host(upstream_url) if api_key else "local-offline-fallback",
            policy_profile=ctx.profile,
            license_org=ctx.license_org,
            entities_redacted=redacted_total,
            categories=categories,
            prompt_text=raw_joined,
            scrubbed_text=scrub_joined,
            rehydrated=True,
            upstream_online=upstream_online,
            latency_ms=latency_ms,
        )
        data["privacy_audit"] = {
            "entities_redacted": redacted_total,
            "categories": categories,
            "policy": ctx.profile,
            "rehydrated": True,
            "upstream_online": upstream_online,
            "audit_seq": audit_event["seq"],
            "audit_hash": audit_event["entry_hash"],
        }
        _apply_audit_headers(response, redacted_total, audit_event)
        return data
    finally:
        vault.clear()


def _offline_anthropic_reply(
    model: str,
    scrubber: TorqueScrubber,
    scrub_joined: str,
    vault_map: Dict[str, str],
    reason: str,
) -> Dict[str, Any]:
    preview = scrub_joined.splitlines()[-1] if scrub_joined else ""
    text = scrubber.rehydrate(
        f"[Anthropic offline fallback ({reason})] Scrubbed payload verified: {preview}",
        vault_map,
    )
    return {
        "id": f"msg_offline_{uuid.uuid4().hex[:10]}",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": len(scrub_joined.split()), "output_tokens": len(text.split())},
    }


@app.get("/v1/audit/events")
def audit_events(limit: int = Query(default=50, ge=1, le=500), offset: int = Query(default=0, ge=0)) -> Dict[str, Any]:
    ledger = _get_audit_ledger()
    return {
        "events": ledger.list_events(limit=limit, offset=offset),
        "stats": ledger.summary_stats(),
    }


@app.get("/v1/audit/verify")
def audit_verify() -> Dict[str, Any]:
    return _get_audit_ledger().verify_chain()


@app.get("/v1/audit/export")
def audit_export(
    request: Request,
    format: str = Query(default="json"),
    license_path: Optional[str] = Query(default=None),
) -> Response:
    """Exports the full cryptographic audit chain (requires enterprise_compliance license)."""
    lic_p = license_path or request.headers.get("X-Loom-License-Path")
    try:
        verify_license_file(lic_p, expected_product="torque-gateway-pro", required_feature="enterprise_compliance")
    except LicenseError as exc:
        raise HTTPException(
            status_code=402,
            detail={
                "error": "commercial_license_required",
                "required_feature": "enterprise_compliance",
                "message": str(exc),
                "pricing_doc": "PRICING.md",
            },
        ) from exc

    fmt = format.strip().lower()
    ledger = _get_audit_ledger()
    if fmt == "csv":
        return PlainTextResponse(
            ledger.export_csv(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=loom_enterprise_audit.csv"},
        )
    if fmt == "json":
        return JSONResponse({"events": ledger.export_json(), "verification": ledger.verify_chain()})
    raise HTTPException(status_code=400, detail="format must be 'json' or 'csv'")


@app.get("/v1/policy/profiles")
def policy_profiles(request: Request, license_path: Optional[str] = Query(default=None)) -> Dict[str, Any]:
    lic_p = license_path or request.headers.get("X-Loom-License-Path")
    return {"profiles": list_profiles(license_path=lic_p)}


@app.get("/v1/telemetry/hardware")
def telemetry_hardware() -> Dict[str, Any]:
    return get_hardware_snapshot()


@app.get("/v1/state/wal_status")
def wal_status() -> Dict[str, Any]:
    return _get_state_store().get_wal_status()


@app.get("/v1/state/{namespace}")
def state_read(namespace: str) -> Dict[str, Any]:
    allowed = {"cluster", "fiber_leases", "sl_gas_ledger", "learned_patterns"}
    if namespace not in allowed:
        raise HTTPException(status_code=404, detail=f"Unknown namespace: {namespace}")
    return {"namespace": namespace, "data": _get_state_store().get_state(namespace)}


@app.get("/v1/license/status")
def license_status(license_path: Optional[str] = None) -> Dict[str, Any]:
    try:
        payload = verify_license_file(license_path, expected_product="torque-gateway-pro")
        return {"licensed": True, "mode": "COMMERCIAL_ENTERPRISE", "payload": payload}
    except LicenseError as exc:
        return {"licensed": False, "mode": "EVALUATION_FREE", "detail": str(exc)}


@app.get("/v1/metrics", response_class=PlainTextResponse)
def openmetrics() -> PlainTextResponse:
    """OpenMetrics / Prometheus exposition for fleet observability."""
    ledger = _get_audit_ledger()
    stats = ledger.summary_stats()
    ver = ledger.verify_chain()
    lines = [
        "# HELP loom_enterprise_audit_events_total Total recorded privacy audit events.",
        "# TYPE loom_enterprise_audit_events_total counter",
        f"loom_enterprise_audit_events_total {stats['total_events']}",
        "# HELP loom_enterprise_entities_redacted_total Total PII/secret entities redacted.",
        "# TYPE loom_enterprise_entities_redacted_total counter",
        f"loom_enterprise_entities_redacted_total {stats['total_entities_redacted']}",
        "# HELP loom_enterprise_audit_chain_valid 1 if SHA-256 audit hash chain verifies cleanly, else 0.",
        "# TYPE loom_enterprise_audit_chain_valid gauge",
        f"loom_enterprise_audit_chain_valid {1 if ver['valid'] else 0}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.get("/", response_class=HTMLResponse)
def executive_cockpit() -> HTMLResponse:
    return HTMLResponse(r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Loom Fabric Enterprise — Zero-Trust AI Privacy Gateway</title>
<style>
  :root { --bg:#070b14; --card:#0e1627; --border:#1e293b; --accent:#38bdf8; --ok:#10b981; --warn:#f59e0b; --bad:#ef4444; --text:#e2e8f0; --muted:#94a3b8; }
  * { box-sizing: border-box; }
  body { font-family: Inter, Segoe UI, system-ui, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; }
  .wrap { max-width: 1220px; margin: 0 auto; }
  .hdr { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }
  .title { font-size: 22px; font-weight: 800; color: #f8fafc; letter-spacing: -.01em; }
  .sub { font-size: 12px; color: var(--muted); margin-top: 3px; }
  .pills { display: flex; flex-wrap: wrap; gap: 8px; }
  .pill { padding: 5px 11px; border-radius: 999px; font-size: 11px; font-weight: 700; background: var(--card); border: 1px solid #334155; }
  .pill.ok { border-color: rgba(16,185,129,.5); color: #34d399; }
  .pill.bad { border-color: rgba(239,68,68,.5); color: #f87171; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; margin-bottom: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
  .card h3 { margin: 0 0 10px; font-size: 13px; color: var(--accent); text-transform: uppercase; letter-spacing: .05em; display: flex; justify-content: space-between; align-items: center; }
  textarea, select { width: 100%; background: #030712; color: var(--text); border: 1px solid #334155; border-radius: 6px; padding: 9px; font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 10px; }
  button { background: #2563eb; color: #fff; border: none; border-radius: 6px; padding: 8px 14px; font-size: 12px; font-weight: 700; cursor: pointer; }
  button.sec { background: #1e293b; border: 1px solid #334155; color: var(--text); }
  button.ok { background: #059669; }
  pre { background: #030712; border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-size: 11px; overflow: auto; max-height: 190px; white-space: pre-wrap; word-break: break-word; }
  .proof-cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; margin-top: 12px; }
  .proof-box { background: #030712; border: 1px solid var(--border); border-radius: 8px; padding: 10px; }
  .proof-label { font-size: 10px; font-weight: 800; text-transform: uppercase; color: var(--muted); margin-bottom: 6px; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; background: rgba(56,189,248,.14); color: #7dd3fc; font-size: 10px; font-weight: 700; margin-right: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 11px; font-family: ui-monospace, Consolas, monospace; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-size: 10px; text-transform: uppercase; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <div class="title">Loom Fabric Enterprise</div>
      <div class="sub">Zero-Trust AI Privacy Gateway • OpenAI &amp; Anthropic Drop-In Proxy • SHA-256 Tamper-Evident Audit Chain</div>
    </div>
    <div class="pills">
      <div class="pill" id="lic-pill">Checking License...</div>
      <div class="pill" id="chain-pill">Checking Audit Chain...</div>
      <div class="pill" id="stat-pill">0 Redactions</div>
      <div class="pill" id="wal-pill">SQLite WAL</div>
    </div>
  </div>

  <div class="card">
    <h3>
      <span>1. Live Privacy Proof Workbench (Airlock &rarr; Model &rarr; Rehydrate)</span>
      <span id="cat-badges"></span>
    </h3>
    <textarea id="proof-in" rows="3">Draft onboarding memo for alice@acme.com, billing card 4111-1111-1111-1111, key sk-proj-demo1234567890abcdef, SSN 123-45-6789.</textarea>
    <div class="row">
      <label style="font-size:11px;color:var(--muted);">Policy:</label>
      <select id="policy-sel" style="width:170px;">
        <option value="standard">standard (Free Tier)</option>
        <option value="hipaa">hipaa (Enterprise)</option>
        <option value="pci">pci (Enterprise)</option>
        <option value="strict">strict (Enterprise)</option>
      </select>
      <button onclick="runLiveProof()">Run End-to-End Privacy Proof</button>
      <button class="sec" onclick="runScrubOnly()">Scrub Only (/v1/privacy/scrub)</button>
      <span id="proof-status" style="font-size:11px;color:var(--muted);"></span>
    </div>
    <div class="proof-cols">
      <div class="proof-box">
        <div class="proof-label">A. Inbound Raw Prompt (Local Only)</div>
        <pre id="col-raw" style="margin:0;border:none;padding:0;">Ready.</pre>
      </div>
      <div class="proof-box">
        <div class="proof-label">B. Scrubbed Payload Sent Upstream</div>
        <pre id="col-scrub" style="margin:0;border:none;padding:0;color:#fbbf24;">Click a button above to run proof.</pre>
      </div>
      <div class="proof-box">
        <div class="proof-label">C. Rehydrated Local Response</div>
        <pre id="col-rehy" style="margin:0;border:none;padding:0;color:#34d399;">Rehydrated output appears here.</pre>
      </div>
    </div>
  </div>

  <div class="card">
    <h3>
      <span>2. Tamper-Evident SHA-256 Audit Ledger (Zero-PII Digests)</span>
      <span>
        <button class="ok" onclick="verifyChain()">Verify Chain Integrity</button>
        <button class="sec" onclick="exportAudit('csv')">Export CSV (Enterprise)</button>
      </span>
    </h3>
    <div id="chain-report" style="font-size:11px;color:var(--muted);margin-bottom:8px;">Loading audit ledger...</div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr><th>Seq</th><th>UTC Time</th><th>Endpoint</th><th>Policy</th><th>Redacted</th><th>Categories</th><th>SHA-256 Entry Hash</th></tr>
        </thead>
        <tbody id="audit-tbody"></tbody>
      </table>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <h3><span>3. Drop-In SDK Quick-Connect</span></h3>
      <pre id="sdk-box">from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8087/v1", api_key="local")
resp = client.chat.completions.create(
    model="qwen2.5:7b",
    messages=[{"role": "user", "content": "Email alice@acme.com"}],
)

# Anthropic SDK:
# Anthropic(base_url="http://127.0.0.1:8087", api_key="local")</pre>
    </div>
    <div class="card">
      <h3>
        <span>4. Auto-Discovered Hardware &amp; WAL State</span>
        <button class="sec" onclick="loadHwAndWal()">Refresh</button>
      </h3>
      <pre id="hw-out">Loading hardware snapshot...</pre>
    </div>
  </div>
</div>

<script>
async function refreshHeaderAndAudit() {
  const lic = await (await fetch('/v1/license/status')).json();
  const licEl = document.getElementById('lic-pill');
  licEl.innerText = lic.licensed ? ('LICENSED: ' + lic.payload.org) : 'EVALUATION MODE (BSL-1.1)';
  licEl.className = 'pill ' + (lic.licensed ? 'ok' : '');

  const wal = await (await fetch('/v1/state/wal_status')).json();
  document.getElementById('wal-pill').innerText = 'SQLite ' + (wal.journal_mode || 'WAL');

  await verifyChain();
  await loadAuditEvents();
}

async function verifyChain() {
  const v = await (await fetch('/v1/audit/verify')).json();
  const cp = document.getElementById('chain-pill');
  const rep = document.getElementById('chain-report');
  if (v.valid) {
    cp.innerText = 'CHAIN VERIFIED (' + v.checked_events + ')';
    cp.className = 'pill ok';
    rep.innerText = 'SHA-256 chain intact across ' + v.checked_events + ' events. Head hash: ' + v.head_hash;
  } else {
    cp.innerText = 'TAMPER DETECTED @ #' + v.broken_at_seq;
    cp.className = 'pill bad';
    rep.innerText = 'Chain broken at seq=' + v.broken_at_seq + ' (' + v.reason + ')';
  }
}

async function loadAuditEvents() {
  const d = await (await fetch('/v1/audit/events?limit=10')).json();
  document.getElementById('stat-pill').innerText = (d.stats.total_entities_redacted || 0) + ' Redactions';
  const tb = document.getElementById('audit-tbody');
  tb.innerHTML = (d.events || []).map(ev => (
    '<tr>' +
    '<td>#' + ev.seq + '</td>' +
    '<td>' + String(ev.timestamp_utc || '').slice(0, 19).replace('T', ' ') + '</td>' +
    '<td>' + ev.endpoint + '</td>' +
    '<td>' + ev.policy_profile + '</td>' +
    '<td>' + ev.entities_redacted + '</td>' +
    '<td>' + JSON.stringify(ev.categories || {}) + '</td>' +
    '<td>' + String(ev.entry_hash || '').slice(0, 16) + '...</td>' +
    '</tr>'
  )).join('');
}

function renderBadges(cats) {
  const el = document.getElementById('cat-badges');
  el.innerHTML = Object.entries(cats || {}).map(([k, v]) => '<span class="badge">' + k + ': ' + v + '</span>').join('');
}

async function runScrubOnly() {
  const text = document.getElementById('proof-in').value;
  const policy = document.getElementById('policy-sel').value;
  document.getElementById('col-raw').innerText = text;
  const res = await fetch('/v1/privacy/scrub', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({text, policy})
  });
  const body = await res.json();
  if (!res.ok) {
    document.getElementById('col-scrub').innerText = JSON.stringify(body, null, 2);
    document.getElementById('proof-status').innerText = 'Blocked (HTTP ' + res.status + ')';
    return;
  }
  document.getElementById('col-scrub').innerText = body.scrubbed_text;
  document.getElementById('col-rehy').innerText = 'Audit #' + body.audit_seq + ' hash ' + String(body.audit_hash).slice(0, 16) + '...';
  document.getElementById('proof-status').innerText = body.entities_redacted + ' entities redacted';
  renderBadges(body.categories);
  await refreshHeaderAndAudit();
}

async function runLiveProof() {
  const text = document.getElementById('proof-in').value;
  const policy = document.getElementById('policy-sel').value;
  document.getElementById('col-raw').innerText = text;
  const res = await fetch('/v1/chat/completions', {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-Loom-Policy': policy},
    body: JSON.stringify({model: 'qwen2.5:7b', policy, messages: [{role: 'user', content: text}]})
  });
  const body = await res.json();
  if (!res.ok) {
    document.getElementById('col-scrub').innerText = JSON.stringify(body, null, 2);
    document.getElementById('proof-status').innerText = 'Blocked (HTTP ' + res.status + ')';
    return;
  }
  const pa = body.privacy_audit || {};
  document.getElementById('col-scrub').innerText = pa.scrubbed_preview || '(scrubbed)';
  document.getElementById('col-rehy').innerText = ((body.choices || [])[0] || {}).message?.content || JSON.stringify(body);
  document.getElementById('proof-status').innerText = 'Redacted ' + pa.entities_redacted + ' items | Audit #' + pa.audit_seq;
  renderBadges(pa.categories);
  await refreshHeaderAndAudit();
}

async function exportAudit(fmt) {
  const res = await fetch('/v1/audit/export?format=' + fmt);
  if (!res.ok) {
    const err = await res.json();
    alert('Enterprise license required to export audit logs (HTTP ' + res.status + '): ' + JSON.stringify(err.detail));
    return;
  }
  const txt = await res.text();
  const blob = new Blob([txt], {type: 'text/csv'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'loom_enterprise_audit.' + fmt;
  a.click();
}

async function loadHwAndWal() {
  const [hw, wal] = await Promise.all([
    fetch('/v1/telemetry/hardware').then(r => r.json()),
    fetch('/v1/state/wal_status').then(r => r.json()),
  ]);
  document.getElementById('hw-out').innerText = JSON.stringify({hardware: hw, wal_state: wal}, null, 2);
}

refreshHeaderAndAudit();
loadHwAndWal();
</script>
</body>
</html>""")
