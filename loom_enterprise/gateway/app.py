"""
Loom Fabric Enterprise API & Executive Cockpit (`loom_enterprise/gateway/app.py`).

Provides a clean, production-grade FastAPI service with:
- Zero-Trust PII/credential scrubbing (`/v1/privacy/scrub`)
- Auto-discovered hardware telemetry (`/v1/telemetry/hardware`)
- Parametric 3D CAD `.stl` & `.step` generation (`/v1/cad/export`)
- Atomic SQLite WAL state endpoints (`/v1/state/wal_status`, `/v1/state/{namespace}`)
- Offline Ed25519 license verification (`/v1/license/status`)
"""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import time
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from loom_enterprise.cad.cad_kernel import generate_archetype_mesh, write_binary_stl, write_step_ap214
from loom_enterprise.licensing.license_gate import LicenseError, verify_license_file
from loom_enterprise.privacy.scrubber import TorqueScrubber
from loom_enterprise.state.state_store import SQLiteWALStateStore
from loom_enterprise.telemetry.hardware import get_hardware_snapshot

app = FastAPI(
    title="Loom Fabric Enterprise",
    version="1.0.0",
    description="Zero-Trust AI Privacy Gateway, Atomic WAL State Plane, Hardware Telemetry & Parametric CAD",
)

_scrubber = TorqueScrubber()
_state_store = SQLiteWALStateStore(
    db_path=Path(os.environ.get("LOOM_ENTERPRISE_DB", str(Path.cwd() / "data" / "enterprise_state.db")))
)


class ScrubRequest(BaseModel):
    text: str


class CadExportRequest(BaseModel):
    archetype: str = "gyroid"
    format: str = "step"
    resolution: int = 16


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "ONLINE", "service": "Loom Fabric Enterprise", "version": "1.0.0", "timestamp": time.time()}


@app.post("/v1/privacy/scrub")
def scrub_text(req: ScrubRequest) -> Dict[str, Any]:
    """Masks sensitive PII and credentials in-flight before external LLM calls."""
    res = _scrubber.tokenize_and_store(req.text)
    return {
        "scrubbed_text": res.scrubbed_text,
        "entities_redacted": res.replacements_count,
        "rehydration_tokens": list(res.vault_token_map.keys()),
    }


@app.get("/v1/telemetry/hardware")
def telemetry_hardware() -> Dict[str, Any]:
    return get_hardware_snapshot()


@app.post("/v1/cad/export")
def cad_export(req: CadExportRequest) -> Dict[str, Any]:
    """Generates parametric 3D geometry and exports binary STL or ISO-10303-21 STEP."""
    fmt = req.format.lower()
    if fmt not in ("stl", "step"):
        raise HTTPException(status_code=400, detail="format must be 'stl' or 'step'")
    mesh = generate_archetype_mesh(req.archetype, resolution=max(8, min(32, req.resolution)))
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / f"part.{fmt}"
        if fmt == "stl":
            write_binary_stl(out_path, mesh)
            size_bytes = out_path.stat().st_size
            preview = f"<binary STL {size_bytes} bytes>"
        else:
            write_step_ap214(out_path, mesh, title=req.archetype.upper())
            txt = out_path.read_text(encoding="utf-8")
            size_bytes = len(txt.encode("utf-8"))
            preview = "\n".join(txt.splitlines()[:12])
    return {
        "archetype": req.archetype,
        "format": fmt,
        "triangles": int(mesh.get("triangle_count", len(mesh.get("faces", [])))),
        "vertices": int(mesh.get("vertex_count", len(mesh.get("vertices", [])))),
        "bytes": size_bytes,
        "preview": preview,
    }


@app.get("/v1/state/wal_status")
def wal_status() -> Dict[str, Any]:
    return _state_store.get_wal_status()


@app.get("/v1/state/{namespace}")
def state_read(namespace: str) -> Dict[str, Any]:
    allowed = {"cluster", "fiber_leases", "sl_gas_ledger", "learned_patterns"}
    if namespace not in allowed:
        raise HTTPException(status_code=404, detail=f"Unknown namespace: {namespace}")
    return {"namespace": namespace, "data": _state_store.get_state(namespace)}


@app.get("/v1/license/status")
def license_status(license_path: Optional[str] = None) -> Dict[str, Any]:
    try:
        payload = verify_license_file(license_path, expected_product="torque-gateway-pro")
        return {"licensed": True, "mode": "COMMERCIAL_ENTERPRISE", "payload": payload}
    except LicenseError as exc:
        return {"licensed": False, "mode": "EVALUATION_FREE", "detail": str(exc)}


@app.get("/", response_class=HTMLResponse)
def executive_cockpit() -> HTMLResponse:
    return HTMLResponse("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Loom Fabric Enterprise — Executive Cockpit</title>
<style>
  body { font-family: Inter, Segoe UI, sans-serif; background: #090d16; color: #e2e8f0; margin: 0; padding: 24px; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  .hdr { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e293b; padding-bottom: 14px; margin-bottom: 20px; }
  .title { font-size: 20px; font-weight: 800; color: #f8fafc; }
  .pill { padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; background: #0f172a; border: 1px solid #334155; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 16px; }
  .card h3 { margin: 0 0 10px; font-size: 14px; color: #38bdf8; text-transform: uppercase; letter-spacing: .04em; }
  textarea, select { width: 100%; background: #020617; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 8px; box-sizing: border-box; font-family: monospace; font-size: 12px; }
  button { margin-top: 8px; background: #2563eb; color: #fff; border: none; border-radius: 6px; padding: 8px 14px; font-weight: 700; cursor: pointer; }
  pre { background: #020617; border: 1px solid #1e293b; border-radius: 6px; padding: 10px; font-size: 11px; overflow: auto; max-height: 180px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <div class="title">Loom Fabric Enterprise</div>
      <div style="font-size:12px;color:#94a3b8;">Zero-Trust AI Privacy • Auto-Discovered Telemetry • SQLite WAL State • Parametric 3D CAD</div>
    </div>
    <div class="pill" id="lic-pill">Checking License...</div>
  </div>
  <div class="grid">
    <div class="card">
      <h3>1. Zero-Trust PII Scrubber</h3>
      <textarea id="scrub-in" rows="3">Contact alice@acme.com or use key sk-proj-1234567890abcdef1234567890</textarea>
      <button onclick="runScrub()">Scrub Prompt</button>
      <pre id="scrub-out">Click "Scrub Prompt" to test in-flight redaction.</pre>
    </div>
    <div class="card">
      <h3>2. Auto-Discovered Hardware</h3>
      <button onclick="loadHw()">Refresh Hardware</button>
      <pre id="hw-out">Loading...</pre>
    </div>
    <div class="card">
      <h3>3. Parametric 3D CAD Export</h3>
      <select id="cad-arch"><option value="gyroid">Gyroid Heat Exchanger</option><option value="flexure">Flexure Bracket</option><option value="cavity">RF Cavity</option></select>
      <button onclick="runCad()">Generate STEP Metadata</button>
      <pre id="cad-out">Click to generate parametric geometry.</pre>
    </div>
  </div>
</div>
<script>
async function loadInit() {
  const l = await (await fetch('/v1/license/status')).json();
  document.getElementById('lic-pill').innerText = l.licensed ? 'LICENSED: ' + l.payload.org : 'EVALUATION MODE (BSL-1.1)';
  loadHw();
}
async function loadHw() {
  const h = await (await fetch('/v1/telemetry/hardware')).json();
  document.getElementById('hw-out').innerText = JSON.stringify(h, null, 2);
}
async function runScrub() {
  const text = document.getElementById('scrub-in').value;
  const r = await (await fetch('/v1/privacy/scrub', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({text})})).json();
  document.getElementById('scrub-out').innerText = JSON.stringify(r, null, 2);
}
async function runCad() {
  const archetype = document.getElementById('cad-arch').value;
  const r = await (await fetch('/v1/cad/export', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({archetype, format:'step', resolution:12})})).json();
  document.getElementById('cad-out').innerText = JSON.stringify(r, null, 2);
}
loadInit();
</script>
</body>
</html>""")
