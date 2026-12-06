"""Installable Mobile & Desktop PWA Companion (`loom_enterprise/gateway/pwa.py`)."""

from __future__ import annotations

from functools import lru_cache
import struct
import zlib
from typing import Any, Dict

ICON_SVG = r"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#070b14"/>
      <stop offset="100%" stop-color="#0f172a"/>
    </linearGradient>
    <linearGradient id="mesh" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#10b981"/>
    </linearGradient>
  </defs>
  <rect width="192" height="192" rx="40" fill="url(#bg)"/>
  <circle cx="96" cy="46" r="16" fill="url(#mesh)"/>
  <circle cx="48" cy="134" r="16" fill="url(#mesh)"/>
  <circle cx="144" cy="134" r="16" fill="url(#mesh)"/>
  <path d="M96 46 L48 134 L144 134 Z" fill="none" stroke="url(#mesh)" stroke-width="8" stroke-linejoin="round"/>
  <circle cx="96" cy="102" r="10" fill="#f8fafc"/>
</svg>"""


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)


@lru_cache(maxsize=4)
def render_loom_png(size: int) -> bytes:
    """Render a valid crisp RGBA PNG icon with zero external Pillow dependency."""
    w = h = int(size)
    rows = bytearray()
    cx1, cy1 = w * 0.50, w * 0.25
    cx2, cy2 = w * 0.26, w * 0.72
    cx3, cy3 = w * 0.74, w * 0.72
    ccx, ccy = w * 0.50, w * 0.56
    r_node = (w * 0.085) ** 2
    r_core = (w * 0.05) ** 2

    def _dist_seg(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
        dx, dy = bx - ax, by - ay
        len2 = dx * dx + dy * dy
        if len2 <= 0:
            return (px - ax) ** 2 + (py - ay) ** 2
        t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / len2))
        qx, qy = ax + t * dx, ay + t * dy
        return (px - qx) ** 2 + (py - qy) ** 2

    stroke_r2 = (w * 0.028) ** 2

    for y in range(h):
        rows.append(0)
        for x in range(w):
            # Rounded-square mask look with dark gradient background
            r, g, b, a = 9, 14, 26, 255
            on_edge = (
                _dist_seg(x, y, cx1, cy1, cx2, cy2) <= stroke_r2
                or _dist_seg(x, y, cx2, cy2, cx3, cy3) <= stroke_r2
                or _dist_seg(x, y, cx3, cy3, cx1, cy1) <= stroke_r2
            )
            on_node = (
                (x - cx1) ** 2 + (y - cy1) ** 2 <= r_node
                or (x - cx2) ** 2 + (y - cy2) ** 2 <= r_node
                or (x - cx3) ** 2 + (y - cy3) ** 2 <= r_node
            )
            on_core = (x - ccx) ** 2 + (y - ccy) ** 2 <= r_core
            if on_core:
                r, g, b = 248, 250, 252
            elif on_node or on_edge:
                mix = (x + y) / (2.0 * w)
                r = int(56 * (1 - mix) + 16 * mix)
                g = int(189 * (1 - mix) + 185 * mix)
                b = int(248 * (1 - mix) + 129 * mix)
            rows.extend((r, g, b, a))

    ihdr = struct.pack("!IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), level=6)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


MANIFEST_JSON: Dict[str, Any] = {
    "name": "Loom Network Companion",
    "short_name": "Loom Mesh",
    "description": "Zero-Config AI Chat, Game-Aware Autopilot Remote & Self-Networking Mesh Monitor",
    "start_url": "/companion",
    "scope": "/",
    "display": "standalone",
    "orientation": "any",
    "background_color": "#070b14",
    "theme_color": "#0e1627",
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
        {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml"},
    ],
}


SERVICE_WORKER_JS = r"""const CACHE_NAME = 'loom-companion-v1';
const APP_SHELL = ['/', '/companion', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png', '/icon.svg'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL)).catch(() => undefined)
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(
      keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))
    ))
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (req.method !== 'GET') return;

  if (url.pathname.startsWith('/v1/') || url.pathname === '/health') {
    event.respondWith(
      fetch(req).catch(() => new Response(JSON.stringify({
        offline: true,
        error: 'Loom node unreachable right now'
      }), {
        status: 503,
        headers: {'Content-Type': 'application/json'}
      }))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((cached) => {
      const netFetch = fetch(req).then((resp) => {
        if (resp && resp.status === 200) {
          const copy = resp.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => undefined);
        }
        return resp;
      }).catch(() => cached);
      return cached || netFetch;
    })
  );
});
"""


COMPANION_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="theme-color" content="#0e1627">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/icon-192.png">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<title>Loom Network Companion PWA</title>
<style>
  :root { --bg:#070b14; --card:#0e1627; --border:#1e293b; --accent:#38bdf8; --ok:#10b981; --warn:#f59e0b; --text:#e2e8f0; --muted:#94a3b8; }
  * { box-sizing: border-box; }
  body { font-family: Inter, Segoe UI, system-ui, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 0 0 74px; }
  .top { position: sticky; top: 0; z-index: 10; background: #0e1627; border-bottom: 1px solid var(--border); padding: 12px 16px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .top-title { font-size: 16px; font-weight: 800; color: #f8fafc; }
  .top-sub { font-size: 11px; color: var(--muted); }
  .install-btn { background: var(--ok); color: #052e16; border: none; border-radius: 999px; padding: 7px 13px; font-size: 11px; font-weight: 800; cursor: pointer; display: none; }
  .main { max-width: 760px; margin: 0 auto; padding: 14px; }
  .panel { display: none; }
  .panel.active { display: block; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px; margin-bottom: 12px; }
  .card h3 { margin: 0 0 8px; font-size: 12px; text-transform: uppercase; color: var(--accent); letter-spacing: .05em; }
  .chat-log { display: flex; flex-direction: column; gap: 10px; min-height: 220px; max-height: 55vh; overflow-y: auto; padding-bottom: 8px; }
  .msg { padding: 10px 13px; border-radius: 12px; font-size: 13px; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }
  .msg.user { background: #1d4ed8; color: #fff; align-self: flex-end; max-width: 86%; }
  .msg.ai { background: #030712; border: 1px solid var(--border); align-self: flex-start; max-width: 92%; }
  .msg-meta { font-size: 10px; color: var(--muted); margin-top: 5px; }
  .chat-bar { display: flex; gap: 8px; margin-top: 10px; }
  input[type=text], textarea { flex: 1; background: #030712; color: var(--text); border: 1px solid #334155; border-radius: 10px; padding: 11px; font-size: 14px; }
  button.btn { background: #2563eb; color: #fff; border: none; border-radius: 10px; padding: 11px 15px; font-size: 13px; font-weight: 700; cursor: pointer; }
  button.btn.ok { background: #059669; }
  button.btn.sec { background: #1e293b; border: 1px solid #334155; color: var(--text); }
  .mode-stack { display: flex; flex-direction: column; gap: 8px; }
  .kpi-row { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; margin-bottom: 12px; }
  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
  .kpi-lbl { font-size: 10px; color: var(--muted); text-transform: uppercase; font-weight: 700; }
  .kpi-val { font-size: 20px; font-weight: 800; color: #f8fafc; margin-top: 4px; }
  .peer-item { background: #030712; border: 1px solid var(--border); border-radius: 10px; padding: 11px; margin-bottom: 8px; font-size: 12px; }
  .nav { position: fixed; bottom: 0; left: 0; right: 0; background: #0e1627; border-top: 1px solid var(--border); display: grid; grid-template-columns: repeat(4, 1fr); padding-bottom: env(safe-area-inset-bottom); }
  .nav button { background: transparent; border: none; color: var(--muted); padding: 12px 6px; font-size: 12px; font-weight: 700; cursor: pointer; }
  .nav button.active { color: var(--accent); border-top: 2px solid var(--accent); }
</style>
</head>
<body>
<div class="top">
  <div>
    <div class="top-title">Loom Mesh Companion</div>
    <div class="top-sub" id="top-status">Connecting to mesh...</div>
  </div>
  <div>
    <button class="install-btn" id="install-btn" onclick="triggerInstall()">Install PWA</button>
    <a href="/" style="font-size:11px;color:var(--accent);text-decoration:none;margin-left:8px;">Desktop View</a>
  </div>
</div>

<div class="main">
  <div id="p-chat" class="panel active">
    <div class="card">
      <h3>Invisible AI Chat</h3>
      <div class="chat-log" id="chat-log">
        <div class="msg ai">Ready. Ask anything — Autopilot picks an idle computer automatically if you are gaming.<div class="msg-meta" id="chat-hint">Autopilot active</div></div>
      </div>
      <div class="chat-bar">
        <input id="chat-in" type="text" placeholder="Message your mesh..." />
        <button class="btn" onclick="sendChat()">Send</button>
      </div>
    </div>
  </div>

  <div id="p-remote" class="panel">
    <div class="card">
      <h3>Gaming &amp; FPS Remote Control</h3>
      <div id="wl-summary" style="font-size:12px;color:var(--muted);margin-bottom:10px;">Loading GPU / game telemetry...</div>
      <div class="mode-stack">
        <button class="btn ok" id="rm-auto" onclick="setMode('auto')">Autopilot (Auto-Offload While Gaming)</button>
        <button class="btn sec" id="rm-game" onclick="setMode('game_protect')">Game Mode (Max FPS — Always Offload)</button>
        <button class="btn sec" id="rm-local" onclick="setMode('local_first')">Local First</button>
      </div>
    </div>
    <div class="card">
      <h3>Mesh Discovery</h3>
      <button class="btn ok" style="width:100%;" onclick="scanMesh()">Scan LAN &amp; Tailscale Now</button>
      <div id="scan-msg" style="font-size:12px;color:var(--muted);margin-top:8px;"></div>
    </div>
  </div>

  <div id="p-mesh" class="panel">
    <div class="kpi-row">
      <div class="kpi"><div class="kpi-lbl">Nodes</div><div class="kpi-val" id="k-nodes">1</div></div>
      <div class="kpi"><div class="kpi-lbl">GPUs / VRAM</div><div class="kpi-val" id="k-gpu">0</div></div>
      <div class="kpi"><div class="kpi-lbl">CPU Cores</div><div class="kpi-val" id="k-cpu">0</div></div>
      <div class="kpi"><div class="kpi-lbl">RAM</div><div class="kpi-val" id="k-ram">0 GB</div></div>
    </div>
    <div class="card">
      <h3>Active Computers</h3>
      <div id="peer-list"></div>
    </div>
  </div>

  <div id="p-audit" class="panel">
    <div class="card">
      <h3>Privacy, Audit &amp; Usage</h3>
      <pre id="audit-box" style="margin:0;white-space:pre-wrap;font-size:12px;color:var(--muted);">Loading...</pre>
    </div>
  </div>
</div>

<div class="nav">
  <button class="active" onclick="openPanel('chat', this)">Chat</button>
  <button onclick="openPanel('remote', this)">Remote</button>
  <button onclick="openPanel('mesh', this)">Mesh</button>
  <button onclick="openPanel('audit', this)">Audit</button>
</div>

<script>
let deferredPrompt = null;

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').catch(() => undefined);
}

window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  deferredPrompt = e;
  document.getElementById('install-btn').style.display = 'inline-block';
});

async function triggerInstall() {
  if (!deferredPrompt) return;
  deferredPrompt.prompt();
  await deferredPrompt.userChoice;
  deferredPrompt = null;
  document.getElementById('install-btn').style.display = 'none';
}

function openPanel(name, btn) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav button').forEach(b => b.classList.remove('active'));
  document.getElementById('p-' + name).classList.add('active');
  if (btn) btn.classList.add('active');
}

async function syncState() {
  const [net, ap, chain, lic, meter] = await Promise.all([
    fetch('/v1/mesh/peers').then(r => r.json()),
    fetch('/v1/mesh/autopilot').then(r => r.json()),
    fetch('/v1/audit/verify').then(r => r.json()),
    fetch('/v1/license/status').then(r => r.json()),
    fetch('/v1/metering/summary').then(r => r.json())
  ]);

  const s = net.summary || {};
  const wl = ap.workload || {};
  const cfg = ap.config || {};
  const dec = ap.decision || {};
  document.getElementById('top-status').innerText =
    (s.total_nodes || 1) + ' nodes • Route: ' + (dec.target === 'peer' ? (dec.selected_peer || 'peer') : 'local') + ' (' + (dec.reason || 'idle') + ')';

  document.getElementById('k-nodes').innerText = s.total_nodes || 1;
  document.getElementById('k-gpu').innerText = (s.total_gpus || 0) + ' / ' + (s.total_vram_gb || 0) + 'GB';
  document.getElementById('k-cpu').innerText = s.total_cpu_cores || 0;
  document.getElementById('k-ram').innerText = (s.total_ram_gb || 0) + ' GB';

  document.getElementById('wl-summary').innerText =
    'Mode: ' + (cfg.mode || 'auto') + ' | GPU: ' + (wl.max_gpu_util_pct || 0) + '% | VRAM: ' + (wl.max_vram_pct || 0) + '% | CPU: ' + (wl.cpu_percent || 0) + '%';

  const btnMap = {auto: 'rm-auto', game_protect: 'rm-game', local_first: 'rm-local'};
  Object.entries(btnMap).forEach(([k, id]) => {
    const el = document.getElementById(id);
    if (el) el.className = 'btn ' + (cfg.mode === k ? 'ok' : 'sec');
  });

  const peers = net.peers || [];
  const me = net.self || {};
  const allNodes = [{hostname: me.hostname + ' (this device)', advertised_url: me.advertised_url, hardware: me.hardware, workload: wl, health: 'online', via: 'local'}].concat(peers);
  document.getElementById('peer-list').innerHTML = allNodes.map(n => {
    const hw = n.hardware || {};
    const nwl = n.workload || {};
    return '<div class="peer-item"><strong>' + (n.hostname || n.node_id) + '</strong> • ' + (n.health || 'online') +
      '<div style="color:var(--muted);margin-top:3px;">GPUs: ' + (hw.gpu_count || 0) + ' • RAM: ' + (hw.memory_total_gb || 0) + ' GB • Load: ' +
      (nwl.gaming_active ? ('Gaming (' + (nwl.reason || 'busy') + ')') : 'Idle') + '</div></div>';
  }).join('');

  document.getElementById('audit-box').innerText = JSON.stringify({
    license_mode: lic.mode,
    licensed: lic.licensed,
    audit_chain_valid: chain.valid,
    checked_events: chain.checked_events,
    metered_requests: meter.total_requests,
    total_tokens: meter.total_tokens
  }, null, 2);
}

async function setMode(mode) {
  await fetch('/v1/mesh/autopilot', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({mode})
  });
  await syncState();
}

async function scanMesh() {
  document.getElementById('scan-msg').innerText = 'Scanning...';
  const r = await (await fetch('/v1/mesh/discover', {method: 'POST'})).json();
  document.getElementById('scan-msg').innerText = 'Found nodes: ' + ((r.network || {}).summary || {}).total_nodes;
  await syncState();
}

async function sendChat() {
  const input = document.getElementById('chat-in');
  const prompt = input.value.trim();
  if (!prompt) return;
  input.value = '';
  const log = document.getElementById('chat-log');
  log.innerHTML += '<div class="msg user">' + prompt.replace(/</g, '&lt;') + '</div>';
  const res = await fetch('/v1/chat/completions', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({model: 'qwen2.5:7b', messages: [{role: 'user', content: prompt}]})
  });
  const body = await res.json();
  const pa = body.privacy_audit || {};
  const txt = (((body.choices || [])[0] || {}).message || {}).content || JSON.stringify(body);
  log.innerHTML += '<div class="msg ai">' + String(txt).replace(/</g, '&lt;') +
    '<div class="msg-meta">Served by ' + (pa.served_by_hostname || 'local') + ' (' + (pa.routing_reason || 'idle') + ') • ' + (pa.entities_redacted || 0) + ' redacted</div></div>';
  log.scrollTop = log.scrollHeight;
  await syncState();
}

syncState();
</script>
</body>
</html>"""
