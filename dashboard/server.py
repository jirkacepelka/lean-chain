#!/usr/bin/env python3
"""
Ultra-lightweight Web Dashboard GUI for LeanChain ($LEAN).
Zero external dependencies (Python 3 stdlib only).
Talks to the local `leanchain node` over length-prefixed TCP (port 9001)
and reads real Linux /proc CPU & RAM metrics of the `leanchain` process.
"""
import http.server
import json
import os
import socket
import struct
import subprocess
import time
import urllib.parse

NODE_HOST = os.environ.get("LEANCHAIN_NODE_HOST", "127.0.0.1")
NODE_PORT = int(os.environ.get("LEANCHAIN_NODE_PORT", "9001"))
WEB_PORT = int(os.environ.get("LEANCHAIN_WEB_PORT", "8080"))

_prev_cpu = {"proc": 0, "total": 0, "pct": 0.0}
_events = []


def add_event(msg: str):
    ts = time.strftime("%H:%M:%S")
    _events.insert(0, f"[{ts}] {msg}")
    if len(_events) > 40:
        _events.pop()


def tcp_rpc(cmd: str) -> str:
    data = cmd.encode("utf-8")
    with socket.create_connection((NODE_HOST, NODE_PORT), timeout=3.0) as s:
        s.sendall(struct.pack(">I", len(data)) + data)
        hdr = b""
        while len(hdr) < 4:
            chunk = s.recv(4 - len(hdr))
            if not chunk:
                raise RuntimeError("EOF reading header")
            hdr += chunk
        length = struct.unpack(">I", hdr)[0]
        body = b""
        while len(body) < length:
            chunk = s.recv(length - len(body))
            if not chunk:
                raise RuntimeError("EOF reading body")
            body += chunk
        return body.decode("utf-8", errors="replace")


def parse_kv(resp: str) -> dict:
    out = {"raw": resp, "ok": resp.startswith("OK")}
    for token in resp.split():
        if "=" in token:
            k, v = token.split("=", 1)
            out[k] = v
    return out


def find_leanchain_pid():
    try:
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    with open(f"/proc/{entry}/comm", "r") as f:
                        if f.read().strip() == "leanchain":
                            return int(entry)
                except OSError:
                    continue
    except OSError:
        pass
    return None


def read_system_metrics() -> dict:
    pid = find_leanchain_pid()
    ram_mb = 0.0
    cpu_pct = 0.0
    total_ram_mb = 0.0
    try:
        with open("/proc/meminfo", "r") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total_ram_mb = round(int(line.split()[1]) / 1024.0, 1)
                    break
    except OSError:
        pass

    if pid is not None:
        try:
            with open(f"/proc/{pid}/status", "r") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        ram_mb = round(int(line.split()[1]) / 1024.0, 2)
                        break
        except OSError:
            pass
        try:
            with open(f"/proc/{pid}/stat", "r") as f:
                parts = f.read().split()
                proc_ticks = int(parts[13]) + int(parts[14])
            with open("/proc/stat", "r") as f:
                cpu_parts = f.readline().split()[1:]
                total_ticks = sum(int(x) for x in cpu_parts)
            if _prev_cpu["total"] > 0 and total_ticks > _prev_cpu["total"]:
                d_proc = proc_ticks - _prev_cpu["proc"]
                d_tot = total_ticks - _prev_cpu["total"]
                cores = os.cpu_count() or 1
                cpu_pct = round(max(0.0, (d_proc / d_tot) * 100.0 * cores), 2)
            _prev_cpu["proc"] = proc_ticks
            _prev_cpu["total"] = total_ticks
            _prev_cpu["pct"] = cpu_pct
        except OSError:
            pass

    return {
        "pid": pid,
        "ram_mb": ram_mb,
        "total_ram_mb": total_ram_mb,
        "cpu_pct": cpu_pct,
        "cpu_cores": os.cpu_count() or 1,
    }


HTML_PAGE = """<!DOCTYPE html>
<html lang="cs">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LeanChain ($LEAN) — Black-Box Node Dashboard</title>
<style>
  :root {
    --bg: #0b0f17; --card: #131a26; --border: #233046;
    --text: #e6edf7; --muted: #8b9bb4; --accent: #38bdf8;
    --green: #34d399; --amber: #fbbf24; --purple: #a78bfa;
  }
  * { box-sizing: border-box; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 20px; }
  .wrap { max-width: 980px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; flex-wrap: wrap; gap: 10px; }
  h1 { margin: 0; font-size: 1.4rem; display: flex; align-items: center; gap: 10px; }
  .badge { background: rgba(52,211,153,0.15); color: var(--green); border: 1px solid rgba(52,211,153,0.4); padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
  .label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
  .val { font-size: 1.55rem; font-weight: 700; margin-top: 6px; }
  .sub { color: var(--muted); font-size: 0.82rem; margin-top: 4px; font-family: ui-monospace, SFMono-Regular, monospace; word-break: break-all; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 12px; }
  input { background: #0b0f17; border: 1px solid var(--border); color: var(--text); padding: 10px 12px; border-radius: 8px; width: 130px; font-size: 0.95rem; }
  button { cursor: pointer; border: none; border-radius: 8px; padding: 10px 16px; font-weight: 600; font-size: 0.9rem; transition: opacity .15s; }
  button:hover { opacity: 0.88; }
  .btn-primary { background: var(--accent); color: #05131f; }
  .btn-green { background: var(--green); color: #042217; }
  .btn-amber { background: var(--amber); color: #241802; }
  .log { background: #080b11; border: 1px solid var(--border); border-radius: 10px; padding: 12px; height: 220px; overflow-y: auto; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.82rem; line-height: 1.5; color: #b8c7dc; }
  .mono { font-family: ui-monospace, SFMono-Regular, monospace; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>LeanChain ($LEAN) <span class="badge" id="conn">ONLINE · BLACK-BOX</span></h1>
    <div class="sub">Ed25519 + BLAKE2b-256 + X25519 · Zero-sorry Lean 4</div>
  </header>

  <div class="grid">
    <div class="card">
      <div class="label">Výška bloku / BFT Finalita</div>
      <div class="val"><span id="height">-</span> <span style="color:var(--green);font-size:1rem;">(Fin: #<span id="finalized">-</span>)</span></div>
      <div class="sub">Kolo: <span id="round">-</span> · Validátoři: <span id="vals">-</span> · P2P Peery: <span id="peers">-</span></div>
    </div>
    <div class="card">
      <div class="label">Soukromé poznámky (Black-Box)</div>
      <div class="val" style="color:var(--purple)" id="notes">-</div>
      <div class="sub">Celková zásoba: <span id="supply">-</span> $LEAN</div>
    </div>
    <div class="card">
      <div class="label">RAM (leanchain proces)</div>
      <div class="val" style="color:var(--accent)"><span id="ram">-</span> MB</div>
      <div class="sub">Disk archiv: <span id="disk">-</span> MB · PID: <span id="pid">-</span></div>
    </div>
    <div class="card">
      <div class="label">CPU vytížení</div>
      <div class="val" style="color:var(--green)"><span id="cpu">-</span> %</div>
      <div class="sub">Dostupná jádra: <span id="cores">-</span></div>
    </div>
  </div>

  <div class="card" style="margin-bottom: 18px;">
    <div class="label">Ověřený BLAKE2b-256 State Root</div>
    <div class="sub" style="font-size:1rem;color:var(--text);margin-top:6px;" id="root">-</div>
  </div>

  <div class="card" style="margin-bottom: 18px;">
    <div class="label">Akce validátoru &amp; soukromé transakce</div>
    <div class="controls">
      <input id="amt" type="number" min="1" value="250" placeholder="Částka $LEAN" />
      <button class="btn-primary" onclick="sendTx()">Odeslat soukromou TX (Soft-Confirm)</button>
      <button class="btn-primary" style="background:var(--purple);color:#140826" onclick="doCmd('BATCH 1000')">Dávka 1 000 TX (1 blok · 4 jádra)</button>
      <button class="btn-green" onclick="doCmd('CHECKPOINT')">Potvrdit BFT Checkpoint (3/4 Finalita)</button>
      <button class="btn-primary" style="background:#f472b6;color:#2a0818" onclick="doCmd('STORAGE_CHALLENGE')">Proof of Storage (<span id="sproofs">0</span>)</button>
      <button class="btn-amber" onclick="doCmd('SKIP')">Simulovat Timeout Skip (0% Slashing)</button>
    </div>
  </div>

  <div class="card">
    <div class="label" style="margin-bottom:8px;">Živý log událostí</div>
    <div class="log" id="log"></div>
  </div>
</div>

<script>
async function refresh() {
  try {
    const r = await fetch('/api/status');
    const d = await r.json();
    const n = d.node || {};
    const s = d.sys || {};
    document.getElementById('conn').textContent = n.ok ? ('ONLINE · ' + (n.MODE || 'BLACK-BOX')) : 'OFFLINE';
    document.getElementById('height').textContent = '#' + (n.HEIGHT ?? '-');
    document.getElementById('finalized').textContent = n.FINALIZED ?? '-';
    document.getElementById('round').textContent = n.ROUND ?? '-';
    document.getElementById('vals').textContent = (n.ACTIVE_VALS ?? '-') + '/4';
    document.getElementById('peers').textContent = n.PEERS ?? '0';
    document.getElementById('sproofs').textContent = n.STORAGE_PROOFS ?? '0';
    document.getElementById('notes').textContent = n.NOTES ?? '-';
    document.getElementById('supply').textContent = n.SUPPLY ?? '-';
    document.getElementById('root').textContent = n.ROOT ?? '-';
    document.getElementById('ram').textContent = s.ram_mb ?? '0';
    document.getElementById('disk').textContent = n.DISK_MB ?? '0.00';
    document.getElementById('pid').textContent = s.pid ?? '-';
    document.getElementById('cpu').textContent = s.cpu_pct ?? '0';
    document.getElementById('cores').textContent = s.cpu_cores ?? '-';
    document.getElementById('log').innerHTML = (d.events || []).map(e => `<div>${e}</div>`).join('');
  } catch (e) {
    document.getElementById('conn').textContent = 'DISCONNECTED';
  }
}

async function doCmd(cmd) {
  await fetch('/api/cmd?c=' + encodeURIComponent(cmd), { method: 'POST' });
  refresh();
}

function sendTx() {
  const amt = document.getElementById('amt').value || '100';
  doCmd('SEND ' + amt);
}

refresh();
setInterval(refresh, 1500);
</script>
</body>
</html>
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/status":
            try:
                node = parse_kv(tcp_rpc("STATUS"))
            except Exception as ex:
                node = {"ok": False, "error": str(ex)}
            self._json({"node": node, "sys": read_system_metrics(), "events": _events})
        else:
            self.send_error(404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/cmd":
            qs = urllib.parse.parse_qs(parsed.query)
            cmd = qs.get("c", [""])[0].strip()
            allowed = cmd in ("STATUS", "CHECKPOINT", "SKIP", "STORAGE_CHALLENGE") or (
                (cmd.startswith("SEND ") or cmd.startswith("BATCH "))
                and len(cmd.split()) == 2
                and cmd.split()[1].isdigit()
            )
            if not allowed:
                return self._json({"ok": False, "error": "Command not allowed"}, 400)
            try:
                resp = tcp_rpc(cmd)
                add_event(f"{cmd} -> {resp}")
                self._json(parse_kv(resp))
            except Exception as ex:
                add_event(f"ERR {cmd} -> {ex}")
                self._json({"ok": False, "error": str(ex)}, 500)
        else:
            self.send_error(404)


if __name__ == "__main__":
    add_event(f"Dashboard started on :{WEB_PORT} -> node {NODE_HOST}:{NODE_PORT}")
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", WEB_PORT), Handler)
    srv.serve_forever()
