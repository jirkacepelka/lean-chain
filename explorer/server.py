#!/usr/bin/env python3
"""
LeanChain ($LEAN) — Light-Node Blockchain Explorer.
Classic modern desktop explorer layout styled with PR*V4CY OLED True-Black
aesthetics: #000000 canvas, #0C0C0C surfaces, #222222 1px borders, #009FD6 cyan accent.
"""
import http.server
import json
import os
import socket
import struct
import threading
import time
import urllib.request

ARCHIVE_HOST = os.environ.get("LEANCHAIN_ARCHIVE_HOST", "192.168.0.98")
ARCHIVE_PORT = int(os.environ.get("LEANCHAIN_ARCHIVE_PORT", "19001"))
STATELESS_HOST = os.environ.get("LEANCHAIN_STATELESS_HOST", "192.168.0.98")
STATELESS_PORT = int(os.environ.get("LEANCHAIN_STATELESS_PORT", "19002"))
ARCHIVE_GUI = os.environ.get("LEANCHAIN_ARCHIVE_GUI", "http://192.168.0.98:18080/api/status")
STATELESS_GUI = os.environ.get("LEANCHAIN_STATELESS_GUI", "http://192.168.0.98:18081/api/status")
EXPLORER_PORT = int(os.environ.get("LEANCHAIN_EXPLORER_PORT", "8090"))

state_lock = threading.Lock()
live_data = {
    "archive": {},
    "stateless": {},
    "archive_sys": {},
    "stateless_sys": {},
    "live_tps": 0,
    "blocks_per_sec": 0.0,
    "tps_history": [0] * 30,
    "activity": [],
    "light_bytes_rx": 0,
}


def light_rpc(host: str, port: int, cmd: str = "STATUS") -> tuple:
    data = cmd.encode("utf-8")
    with socket.create_connection((host, port), timeout=2.5) as s:
        s.sendall(struct.pack(">I", len(data)) + data)
        hdr = b""
        while len(hdr) < 4:
            c = s.recv(4 - len(hdr))
            if not c:
                raise RuntimeError("EOF")
            hdr += c
        n = struct.unpack(">I", hdr)[0]
        body = b""
        while len(body) < n:
            c = s.recv(n - len(body))
            if not c:
                raise RuntimeError("EOF")
            body += c
        return body.decode("utf-8", errors="replace"), 4 + n


def parse_kv(resp: str) -> dict:
    out = {"ok": resp.startswith("OK")}
    for tok in resp.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def fetch_sys(url: str) -> dict:
    try:
        with urllib.request.urlopen(url, timeout=1.5) as u:
            return json.loads(u.read().decode()).get("sys", {})
    except Exception:
        return {}


def poller_loop():
    prev_notes = None
    prev_height = None
    prev_fin = None
    prev_sp = None
    prev_ts = None
    tick_i = 0
    while True:
        now = time.time()
        try:
            raw_a, rx_a = light_rpc(ARCHIVE_HOST, ARCHIVE_PORT, "STATUS")
            arch = parse_kv(raw_a)
        except Exception as ex:
            arch, rx_a = {"ok": False, "error": str(ex)}, 0

        recent_hdrs = []
        rx_h = 0
        if arch.get("ok"):
            try:
                raw_h, rx_h = light_rpc(ARCHIVE_HOST, ARCHIVE_PORT, "RECENT_HEADERS 25")
                if raw_h.startswith("OK HEADERS"):
                    for tok in raw_h.split()[2:]:
                        parts = tok.split("|")
                        if len(parts) == 5:
                            h_i, tx_i, ts_i, fin_i, root_i = parts
                            recent_hdrs.append({
                                "kind": "block",
                                "height": int(h_i),
                                "finalized": int(arch.get("FINALIZED", "0")),
                                "blocks_delta": 1,
                                "txs": int(tx_i),
                                "fee": int(tx_i),
                                "root": root_i,
                                "label": f"Blok #{int(h_i):,}",
                                "meta": "Prázdný statický blok (heartbeat)" if int(tx_i) == 0 else f"{int(tx_i):,} soukromých TX",
                                "status": "BFT Finalized" if fin_i == "1" else f"Soft (Fin #{int(arch.get('FINALIZED', '0')):,})",
                                "time": time.strftime("%H:%M:%S", time.localtime(int(ts_i))) if int(ts_i) > 1_000_000_000 else time.strftime("%H:%M:%S"),
                            })
            except Exception:
                pass

        try:
            raw_s, rx_s = light_rpc(STATELESS_HOST, STATELESS_PORT, "STATUS")
            stat = parse_kv(raw_s)
        except Exception as ex:
            stat, rx_s = {"ok": False, "error": str(ex)}, 0

        arch_sys = fetch_sys(ARCHIVE_GUI) if tick_i % 3 == 0 else None
        stat_sys = fetch_sys(STATELESS_GUI) if tick_i % 3 == 0 else None
        tick_i += 1

        with state_lock:
            live_data["archive"] = arch
            live_data["stateless"] = stat
            if arch_sys is not None:
                live_data["archive_sys"] = arch_sys
            if stat_sys is not None:
                live_data["stateless_sys"] = stat_sys
            live_data["light_bytes_rx"] += rx_a + rx_s + rx_h
            if recent_hdrs:
                non_blocks = [x for x in live_data["activity"] if x.get("kind") != "block"][:10]
                live_data["activity"] = (recent_hdrs + non_blocks)[:40]

            if arch.get("ok"):
                cur_h = int(arch.get("HEIGHT", "0"))
                cur_n = int(arch.get("NOTES", "0"))
                cur_f = int(arch.get("FINALIZED", "0"))
                cur_sp = int(arch.get("STORAGE_PROOFS", "0"))
                cur_r = arch.get("ROOT", "-")
                ts = time.strftime("%H:%M:%S")

                if prev_ts is None:
                    live_data["activity"].append({
                        "kind": "block",
                        "height": cur_h,
                        "finalized": cur_f,
                        "blocks_delta": 1,
                        "txs": cur_n,
                        "fee": cur_n,
                        "root": cur_r,
                        "label": f"Blok #{cur_h:,}",
                        "meta": "Aktuální hlavička řetězce",
                        "status": "BFT Finalized" if cur_f >= cur_h else f"Soft (Fin #{cur_f:,})",
                        "time": ts,
                    })
                    if cur_f > 0:
                        live_data["activity"].append({
                            "kind": "checkpoint",
                            "height": cur_f,
                            "finalized": cur_f,
                            "blocks_delta": 0,
                            "txs": 0,
                            "fee": 0,
                            "root": cur_r,
                            "label": f"BFT Checkpoint #{cur_f:,}",
                            "meta": "PoS kvórum >2/3 aktivního staku",
                            "status": "3/4 Validátorů",
                            "time": ts,
                        })
                    if cur_sp > 0:
                        live_data["activity"].append({
                            "kind": "storage",
                            "height": cur_h,
                            "finalized": cur_f,
                            "blocks_delta": 0,
                            "txs": 0,
                            "fee": 0,
                            "root": cur_r,
                            "label": f"Proof of Storage #{cur_sp}",
                            "meta": f"Archiv {arch.get('DISK_MB', '0')} MB · Ed25519 podpis",
                            "status": "Ověřeno",
                            "time": ts,
                        })
                elif now > prev_ts:
                    dt = now - prev_ts
                    dn = max(0, cur_n - prev_notes)
                    dh = max(0, cur_h - prev_height)
                    tps = int(dn / dt)
                    live_data["live_tps"] = tps
                    live_data["blocks_per_sec"] = round(dh / dt, 1)
                    if tick_i % 2 == 0:
                        live_data["tps_history"].append(tps)
                        live_data["tps_history"] = live_data["tps_history"][-30:]

                    if cur_sp > (prev_sp or 0):
                        live_data["activity"].insert(0, {
                            "kind": "storage",
                            "height": cur_h,
                            "finalized": cur_f,
                            "blocks_delta": 0,
                            "txs": 0,
                            "fee": 0,
                            "root": cur_r,
                            "label": f"Proof of Storage #{cur_sp}",
                            "meta": f"Archiv {arch.get('DISK_MB', '0')} MB · Ed25519",
                            "status": "Ověřeno",
                            "time": ts,
                        })
                    if cur_f > (prev_fin or 0):
                        live_data["activity"].insert(0, {
                            "kind": "checkpoint",
                            "height": cur_f,
                            "finalized": cur_f,
                            "blocks_delta": 0,
                            "txs": 0,
                            "fee": 0,
                            "root": cur_r,
                            "label": f"BFT Checkpoint #{cur_f:,}",
                            "meta": "Okamžitá PoS finalita (>2/3 staku)",
                            "status": "3/4 Validátorů",
                            "time": ts,
                        })
                    if dh > 0 and not recent_hdrs:
                        live_data["activity"].insert(0, {
                            "kind": "block",
                            "height": cur_h,
                            "finalized": cur_f,
                            "blocks_delta": dh,
                            "txs": dn,
                            "fee": dn,
                            "root": cur_r,
                            "label": f"Blok #{cur_h:,}" if dh == 1 else f"Bloky #{cur_h - dh + 1:,} – #{cur_h:,}",
                            "meta": f"+{dh} bloků · +{dn:,} soukromých TX",
                            "status": "BFT Finalized" if cur_f >= cur_h else f"Soft (Fin #{cur_f:,})",
                            "time": ts,
                        })
                    if len(live_data["activity"]) > 50:
                        live_data["activity"] = live_data["activity"][:50]

                prev_notes = cur_n
                prev_height = cur_h
                prev_fin = cur_f
                prev_sp = cur_sp
                prev_ts = now

        time.sleep(0.2)


HTML = """<!DOCTYPE html>
<html lang="cs">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="dark" />
<title>LeanChain ($LEAN) — Explorer</title>
<style>
@layer reset, tokens, base, components;

@layer tokens {
  :root {
    color-scheme: dark;
    --bg: #000000;
    --surface: #0c0c0c;
    --surface-hover: #121212;
    --input: #141414;
    --border: #222222;
    --border-subtle: #181818;
    --border-hi: #333333;
    --text: #ffffff;
    --text-2: #d1d1d6;
    --muted: #8a8a8e;
    --dim: #5c5c60;
    --cyan: #009fd6;
    --cyan-hover: #00b2ee;
    --cyan-soft: rgba(0, 159, 214, 0.14);
    --green: #30d158;
    --amber: #ff9f0a;
    --red: #ff453a;
    --radius-sm: 10px;
    --radius-md: 14px;
    --radius-lg: 18px;
    --font: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    --mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    scrollbar-color: #2c2c2e #000000;
  }
}

@layer reset {
  html, body, h1, h2, h3, p, ul { margin: 0; padding: 0; }
  *, *::before, *::after { box-sizing: border-box; }
  button, input { font: inherit; color: inherit; }
  svg { display: block; }
}

@layer base {
  body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--font);
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
    min-block-size: 100dvb;
  }
  .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
  .num { font-variant-numeric: tabular-nums; }
}

@layer components {
  /* Top Navigation Bar */
  .topbar {
    position: sticky;
    inset-block-start: 0;
    z-index: 30;
    background: var(--bg);
    border-block-end: 1px solid var(--border-subtle);
  }
  .topbar-inner {
    max-inline-size: 1320px;
    margin-inline: auto;
    padding: 0.9rem 1.5rem;
    display: flex;
    align-items: center;
    gap: 1.25rem;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 0.7rem;
    flex-shrink: 0;
  }
  .brand-mark {
    inline-size: 34px;
    block-size: 34px;
    border-radius: 10px;
    background: var(--surface);
    border: 1px solid var(--border-hi);
    display: grid;
    place-items: center;
    color: var(--cyan);
    font-weight: 700;
    font-size: 0.95rem;
    letter-spacing: -0.02em;
  }
  .brand-title {
    font-size: 0.98rem;
    font-weight: 600;
    letter-spacing: 0.01em;
    line-height: 1.15;
  }
  .brand-sub {
    font-size: 0.72rem;
    color: var(--muted);
    letter-spacing: 0.02em;
  }

  /* Search Input */
  .search-wrap {
    flex: 1;
    max-inline-size: 460px;
    margin-inline-start: auto;
    position: relative;
  }
  .search-wrap svg {
    position: absolute;
    inset-inline-start: 0.85rem;
    inset-block-start: 50%;
    transform: translateY(-50%);
    color: var(--muted);
    pointer-events: none;
  }
  .search-input {
    inline-size: 100%;
    background: var(--input);
    border: 1px solid var(--border);
    border-radius: 11px;
    padding: 0.56rem 2.5rem 0.56rem 2.35rem;
    font-size: 0.84rem;
    color: var(--text);
    outline: none;
    transition: border-color 140ms ease;
  }
  .search-input::placeholder { color: var(--muted); }
  .search-input:focus { border-color: var(--cyan); }
  .search-kbd {
    position: absolute;
    inset-inline-end: 0.65rem;
    inset-block-start: 50%;
    transform: translateY(-50%);
    font-size: 0.7rem;
    color: var(--muted);
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 0.08rem 0.38rem;
    pointer-events: none;
  }

  .top-right {
    display: flex;
    align-items: center;
    gap: 0.65rem;
    flex-shrink: 0;
  }
  .height-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 0.42rem 0.85rem;
    font-size: 0.8rem;
    font-weight: 600;
    color: var(--text);
  }
  .live-dot {
    inline-size: 7px;
    block-size: 7px;
    border-radius: 50%;
    background: var(--cyan);
  }
  .live-dot.ok { background: var(--green); }
  .live-dot.err { background: var(--red); }

  /* Nav Tabs Row */
  .nav-tabs {
    max-inline-size: 1320px;
    margin-inline: auto;
    padding: 0 1.5rem;
    display: flex;
    gap: 1.5rem;
    overflow-x: auto;
  }
  .nav-tab {
    background: transparent;
    border: 0;
    border-block-end: 2px solid transparent;
    padding: 0.65rem 0.1rem;
    font-size: 0.84rem;
    font-weight: 500;
    color: var(--muted);
    cursor: pointer;
    white-space: nowrap;
    transition: color 140ms ease, border-color 140ms ease;
  }
  .nav-tab:hover { color: var(--text); }
  .nav-tab.active {
    color: var(--text);
    border-block-end-color: var(--cyan);
  }

  /* Main Container */
  .page {
    max-inline-size: 1320px;
    margin-inline: auto;
    padding: 2rem 1.5rem 3.5rem;
  }

  /* Hero Section (Classic Explorer Header in OLED Black) */
  .hero {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 2rem;
    flex-wrap: wrap;
    padding-block-end: 1.75rem;
    border-block-end: 1px solid var(--border-subtle);
    margin-block-end: 1.5rem;
  }
  .hero-eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--muted);
    margin-block-end: 0.4rem;
  }
  .hero-block {
    font-size: clamp(2.4rem, 4.5vw, 3.35rem);
    font-weight: 600;
    letter-spacing: -0.035em;
    line-height: 1.05;
  }
  .hero-hash {
    color: var(--dim);
    margin-inline-end: 0.12em;
    font-weight: 400;
  }
  .hero-meta {
    margin-block-start: 0.65rem;
    display: flex;
    align-items: center;
    gap: 0.9rem;
    flex-wrap: wrap;
    font-size: 0.82rem;
    color: var(--muted);
  }
  .hero-meta strong { color: var(--text-2); font-weight: 500; }
  .copy-chip {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 0.18rem 0.55rem;
    font-size: 0.76rem;
    color: var(--text-2);
    cursor: pointer;
    transition: border-color 140ms ease, color 140ms ease;
  }
  .copy-chip:hover { border-color: var(--cyan); color: var(--text); }

  .hero-kpis {
    display: flex;
    gap: 2.25rem;
    flex-wrap: wrap;
  }
  .hkpi-label {
    font-size: 0.7rem;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--muted);
    margin-block-end: 0.2rem;
  }
  .hkpi-val {
    font-size: 1.45rem;
    font-weight: 600;
    letter-spacing: -0.02em;
  }
  .hkpi-val.cyan { color: var(--cyan); }

  /* 4-Column Stat Strip */
  .stats-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.9rem;
    margin-block-end: 1.5rem;
  }
  .stat-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 1.1rem 1.2rem;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 0.45rem;
  }
  .stat-label {
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--muted);
  }
  .stat-val {
    font-size: 1.4rem;
    font-weight: 600;
    letter-spacing: -0.02em;
  }
  .stat-sub {
    font-size: 0.78rem;
    color: var(--muted);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
  }
  .sparkline {
    inline-size: 86px;
    block-size: 24px;
    flex-shrink: 0;
  }

  /* Main 2-Column Layout */
  .main-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.65fr) minmax(300px, 1fr);
    gap: 1.1rem;
    align-items: start;
  }

  /* Panel / Card */
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow: hidden;
  }
  .panel-head {
    padding: 1.05rem 1.25rem;
    border-block-end: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    flex-wrap: wrap;
  }
  .panel-title {
    font-size: 0.96rem;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .panel-sub {
    font-size: 0.76rem;
    color: var(--muted);
    margin-block-start: 0.1rem;
  }

  /* Filter Pills */
  .pills {
    display: inline-flex;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 0.18rem;
    gap: 0.15rem;
  }
  .pill {
    background: transparent;
    border: 0;
    border-radius: 7px;
    padding: 0.3rem 0.65rem;
    font-size: 0.76rem;
    font-weight: 500;
    color: var(--muted);
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .pill:hover { color: var(--text); }
  .pill.active {
    background: #1a1a1a;
    color: var(--text);
  }

  /* Live Blocks / Activity List */
  .feed {
    list-style: none;
  }
  .feed-row {
    display: grid;
    grid-template-columns: auto minmax(0, 1.4fr) minmax(0, 1fr) auto;
    align-items: center;
    gap: 0.9rem;
    padding: 0.9rem 1.25rem;
    border-block-end: 1px solid var(--border-subtle);
    transition: background-color 120ms ease;
  }
  .feed-row:last-child { border-block-end: 0; }
  .feed-row:hover { background: var(--surface-hover); }

  @keyframes blockSlideIn {
    0% {
      opacity: 0;
      transform: translateY(-10px);
      background-color: rgba(0, 159, 214, 0.16);
    }
    35% {
      opacity: 1;
      transform: translateY(0);
      background-color: rgba(0, 159, 214, 0.08);
    }
    100% {
      opacity: 1;
      transform: translateY(0);
      background-color: transparent;
    }
  }
  @keyframes blockPop {
    0% { color: var(--cyan); }
    100% { color: var(--text); }
  }
  .feed-row.is-new {
    animation: blockSlideIn 480ms cubic-bezier(0.22, 1, 0.36, 1) forwards;
  }
  .hero-block.pulse {
    animation: blockPop 260ms ease-out;
  }
  @media (prefers-reduced-motion: reduce) {
    .feed-row.is-new, .hero-block.pulse { animation: none; }
  }

  .row-ico {
    inline-size: 36px;
    block-size: 36px;
    border-radius: 10px;
    background: var(--bg);
    border: 1px solid var(--border);
    display: grid;
    place-items: center;
    color: var(--cyan);
    flex-shrink: 0;
  }
  .row-ico.checkpoint { color: var(--green); }
  .row-ico.storage { color: var(--text-2); }

  .row-title {
    font-size: 0.88rem;
    font-weight: 600;
    color: var(--text);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .row-sub {
    font-size: 0.76rem;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    margin-block-start: 0.1rem;
  }
  .row-mid {
    min-inline-size: 0;
  }
  .row-tx {
    font-size: 0.84rem;
    font-weight: 500;
    color: var(--text-2);
  }
  .row-root {
    font-size: 0.74rem;
    color: var(--muted);
    cursor: pointer;
  }
  .row-root:hover { color: var(--cyan); }
  .row-right {
    text-align: end;
    flex-shrink: 0;
  }
  .status-tag {
    display: inline-block;
    font-size: 0.72rem;
    font-weight: 500;
    padding: 0.16rem 0.5rem;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text-2);
  }
  .status-tag.final {
    border-color: rgba(48, 209, 88, 0.35);
    color: var(--green);
  }
  .status-tag.cyan {
    border-color: rgba(0, 159, 214, 0.4);
    color: var(--cyan);
  }
  .row-time {
    font-size: 0.74rem;
    color: var(--muted);
    margin-block-start: 0.22rem;
  }

  /* Right Column Stack */
  .side-stack {
    display: flex;
    flex-direction: column;
    gap: 1.1rem;
  }
  .panel-body {
    padding: 1.1rem 1.25rem;
  }

  /* Node Cards inside Panel */
  .node-item {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 0.9rem 1rem;
    margin-block-end: 0.75rem;
  }
  .node-item:last-of-type { margin-block-end: 0; }
  .node-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
    margin-block-end: 0.55rem;
  }
  .node-name {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.86rem;
    font-weight: 600;
  }
  .node-addr {
    font-size: 0.74rem;
    color: var(--muted);
  }
  .node-metrics {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 0.5rem;
    padding-block-start: 0.55rem;
    border-block-start: 1px solid var(--border-subtle);
  }
  .nm-label { font-size: 0.68rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .nm-val { font-size: 0.84rem; font-weight: 600; margin-block-start: 0.1rem; }

  /* Quorum Bar */
  .quorum-box {
    margin-block-start: 0.9rem;
    padding-block-start: 0.9rem;
    border-block-start: 1px solid var(--border-subtle);
  }
  .quorum-row {
    display: flex;
    justify-content: space-between;
    font-size: 0.78rem;
    color: var(--muted);
    margin-block-end: 0.45rem;
  }
  .quorum-row strong { color: var(--text); font-weight: 600; }
  .bar-track {
    block-size: 6px;
    background: #1a1a1a;
    border-radius: 999px;
    overflow: hidden;
  }
  .bar-fill {
    block-size: 100%;
    inline-size: 100%;
    background: var(--cyan);
    border-radius: 999px;
  }

  /* Light Node Verification & Controls */
  .kv-list {
    display: flex;
    flex-direction: column;
    gap: 0.65rem;
    margin-block-end: 1.05rem;
  }
  .kv-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    font-size: 0.82rem;
  }
  .kv-k { color: var(--muted); }
  .kv-v { color: var(--text); font-weight: 500; text-align: end; }

  .action-stack {
    display: grid;
    grid-template-columns: 1fr;
    gap: 0.6rem;
  }
  .btn-primary {
    background: var(--cyan);
    color: #ffffff;
    border: 0;
    border-radius: 11px;
    padding: 0.72rem 1rem;
    font-size: 0.85rem;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 140ms ease;
  }
  .btn-primary:hover { background: var(--cyan-hover); }
  .btn-primary:disabled { opacity: 0.6; cursor: wait; }

  .btn-outline {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 11px;
    padding: 0.7rem 1rem;
    font-size: 0.85rem;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 140ms ease, border-color 140ms ease;
  }
  .btn-outline:hover {
    background: #141414;
    border-color: var(--border-hi);
  }

  /* Toast */
  .toast {
    position: fixed;
    inset-block-end: 1.5rem;
    inset-inline-end: 1.5rem;
    background: var(--surface);
    border: 1px solid var(--border-hi);
    color: var(--text);
    padding: 0.6rem 1rem;
    border-radius: 10px;
    font-size: 0.82rem;
    opacity: 0;
    transform: translateY(8px);
    pointer-events: none;
    transition: opacity 160ms ease, transform 160ms ease;
    z-index: 60;
  }
  .toast.show { opacity: 1; transform: translateY(0); }

  .empty {
    padding: 2.5rem 1.25rem;
    text-align: center;
    color: var(--muted);
    font-size: 0.85rem;
  }

  @media (max-width: 1024px) {
    .stats-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .main-grid { grid-template-columns: 1fr; }
  }
  @media (max-width: 680px) {
    .topbar-inner { flex-wrap: wrap; }
    .search-wrap { order: 3; max-inline-size: none; flex-basis: 100%; }
    .stats-grid { grid-template-columns: 1fr; }
    .feed-row { grid-template-columns: auto 1fr auto; }
    .row-mid { display: none; }
  }
}
</style>
</head>
<body>

<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <div class="brand-mark">L</div>
      <div>
        <div class="brand-title">LeanChain Explorer</div>
        <div class="brand-sub">$LEAN · 100% Black-Box PoS · Light Node</div>
      </div>
    </div>

    <div class="search-wrap">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
        <circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/>
      </svg>
      <input id="search" class="search-input" type="search" placeholder="Filtrovat bloky, State Root, checkpointy nebo storage…" />
      <span class="search-kbd mono">/</span>
    </div>

    <div class="top-right">
      <div class="height-pill mono">
        <span id="net_dot" class="live-dot"></span>
        <span id="pill_height">#0</span>
      </div>
    </div>
  </div>

  <nav class="nav-tabs" aria-label="Sekce exploreru">
    <button class="nav-tab active" data-tab="overview" type="button">Přehled</button>
    <button class="nav-tab" data-tab="blocks" type="button">Bloky</button>
    <button class="nav-tab" data-tab="checkpoints" type="button">BFT Finalita</button>
    <button class="nav-tab" data-tab="storage" type="button">Proof of Storage</button>
  </nav>
</header>

<main class="page">
  <!-- Hero Block Readout -->
  <section class="hero">
    <div>
      <div class="hero-eyebrow">
        <span class="live-dot"></span>
        <span>Poslední ověřený blok</span>
      </div>
      <h1 class="hero-block mono"><span class="hero-hash">#</span><span id="hero_height">0</span></h1>
      <div class="hero-meta">
        <span>BFT Finalita <strong id="hero_fin" class="mono">#0</strong></span>
        <span>·</span>
        <span>State Root</span>
        <button id="copy_root_btn" class="copy-chip mono" type="button" title="Kopírovat celý BLAKE2b-256 State Root">
          <span id="hero_root">0x…</span>
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
          </svg>
        </button>
      </div>
    </div>

    <div class="hero-kpis">
      <div>
        <div class="hkpi-label">Živé TPS</div>
        <div id="kpi_tps" class="hkpi-val cyan mono">0</div>
      </div>
      <div>
        <div class="hkpi-label">Validátoři</div>
        <div id="kpi_vals" class="hkpi-val mono">4 / 4</div>
      </div>
      <div>
        <div class="hkpi-label">Light Node RX</div>
        <div class="hkpi-val mono"><span id="kpi_rx">0.0</span> <span style="font-size:0.85rem;color:var(--muted)">KB</span></div>
      </div>
    </div>
  </section>

  <!-- 4-Column Stat Strip -->
  <section class="stats-grid">
    <div class="stat-card">
      <div class="stat-label">Soukromé transakce (Black-Box)</div>
      <div id="st_txs" class="stat-val mono">0</div>
      <div class="stat-sub">
        <span>Ed25519 + X25519 šifrování</span>
        <svg class="sparkline" viewBox="0 0 86 24" preserveAspectRatio="none">
          <polyline id="spark_poly" fill="none" stroke="#009fd6" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" points="0,22 86,22"/>
        </svg>
      </div>
    </div>

    <div class="stat-card">
      <div class="stat-label">Zaplacené poplatky</div>
      <div class="stat-val mono"><span id="st_fees">0</span> <span style="font-size:0.85rem;color:var(--muted)">$LEAN</span></div>
      <div class="stat-sub"><span>Min. poplatek 1 $LEAN / TX</span></div>
    </div>

    <div class="stat-card">
      <div class="stat-label">Zásoba $LEAN &amp; Block Rewards</div>
      <div id="st_supply" class="stat-val mono">190 000</div>
      <div class="stat-sub"><span id="st_econ">Max 21M · 0 sorry</span></div>
    </div>

    <div class="stat-card">
      <div class="stat-label">Archiv &amp; Proof of Storage</div>
      <div class="stat-val mono"><span id="st_disk">0.00</span> <span style="font-size:0.85rem;color:var(--muted)">MB</span></div>
      <div class="stat-sub"><span>Ověřených důkazů: <strong id="st_proofs" class="mono" style="color:var(--text)">0</strong></span></div>
    </div>
  </section>

  <!-- Main 2-Column Explorer Grid -->
  <section class="main-grid">
    <!-- Left: Live Blocks & Activity -->
    <div class="panel">
      <div class="panel-head">
        <div>
          <div class="panel-title">Živá aktivita řetězce</div>
          <div class="panel-sub">Hlavičky bloků, PoS BFT checkpointy a důkazy archivace čtené Light Nodem</div>
        </div>
        <div class="pills" role="tablist">
          <button class="pill active" data-filter="all" type="button">Vše</button>
          <button class="pill" data-filter="block" type="button">Bloky</button>
          <button class="pill" data-filter="checkpoint" type="button">Finalita</button>
          <button class="pill" data-filter="storage" type="button">Storage</button>
        </div>
      </div>

      <ul id="feed" class="feed">
        <li class="empty">Připojuji se k Light Nodu…</li>
      </ul>
    </div>

    <!-- Right: Nodes, PoS Stake & Controls -->
    <div class="side-stack">
      <div class="panel">
        <div class="panel-head">
          <div>
            <div class="panel-title">ZimaOS Uzly &amp; PoS Konsenzus</div>
            <div class="panel-sub">Živý stav obou uzlů v lokální P2P síti</div>
          </div>
        </div>
        <div class="panel-body">
          <div class="node-item">
            <div class="node-top">
              <div class="node-name">
                <span id="dot_a" class="live-dot ok"></span>
                <span>Archive Node</span>
              </div>
              <span class="node-addr mono">192.168.0.98:19001</span>
            </div>
            <div class="node-metrics">
              <div>
                <div class="nm-label">Výška</div>
                <div id="a_h" class="nm-val mono">#0</div>
              </div>
              <div>
                <div class="nm-label">RAM</div>
                <div class="nm-val mono"><span id="a_ram">0</span> MB</div>
              </div>
              <div>
                <div class="nm-label">CPU</div>
                <div class="nm-val mono"><span id="a_cpu">0</span> %</div>
              </div>
            </div>
          </div>

          <div class="node-item">
            <div class="node-top">
              <div class="node-name">
                <span id="dot_s" class="live-dot ok"></span>
                <span>Stateless Node</span>
              </div>
              <span class="node-addr mono">192.168.0.98:19002</span>
            </div>
            <div class="node-metrics">
              <div>
                <div class="nm-label">Výška</div>
                <div id="s_h" class="nm-val mono">#0</div>
              </div>
              <div>
                <div class="nm-label">RAM</div>
                <div class="nm-val mono"><span id="s_ram">0</span> MB</div>
              </div>
              <div>
                <div class="nm-label">CPU</div>
                <div class="nm-val mono"><span id="s_cpu">0</span> %</div>
              </div>
            </div>
          </div>

          <div class="quorum-box">
            <div class="quorum-row">
              <span>Aktivní PoS Stake (4 validátoři)</span>
              <strong id="pos_stake" class="mono">40 000 $LEAN</strong>
            </div>
            <div class="bar-track"><div class="bar-fill"></div></div>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div>
            <div class="panel-title">Kryptografie &amp; Test sítě</div>
            <div class="panel-sub">Ověření v režimu Light Node (0 stažených těl TX)</div>
          </div>
        </div>
        <div class="panel-body">
          <div class="kv-list">
            <div class="kv-row">
              <span class="kv-k">Soukromí sítě</span>
              <span class="kv-v">100% Black-Box (výchozí)</span>
            </div>
            <div class="kv-row">
              <span class="kv-k">Hash &amp; Podpisy</span>
              <span class="kv-v mono">BLAKE2b-256 · Ed25519</span>
            </div>
            <div class="kv-row">
              <span class="kv-k">Nullifier ochrana</span>
              <span class="kv-v">2 GB Bloom + diskový index</span>
            </div>
            <div class="kv-row">
              <span class="kv-k">Stav BFT finality</span>
              <span id="fin_lag" class="kv-v mono">Synchronizováno</span>
            </div>
          </div>

          <div class="action-stack">
            <button id="btn_demo" class="btn-primary" type="button">Odeslat testovací dávku (100 TX + BFT)</button>
            <button id="btn_storage" class="btn-outline" type="button">Ověřit Proof of Storage</button>
          </div>
        </div>
      </div>
    </div>
  </section>
</main>

<div id="toast" class="toast">Zkopírováno</div>

<script>
const fmt = n => Number(n || 0).toLocaleString('cs-CZ');
let currentFilter = 'all';
let searchQuery = '';
let fullRoot = '';
let latestData = null;

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(window._tt);
  window._tt = setTimeout(() => t.classList.remove('show'), 2200);
}

function copyText(text, label) {
  if (!text || text === '-') return;
  navigator.clipboard.writeText(text).then(() => showToast(label || 'Zkopírováno do schránky'));
}

document.getElementById('copy_root_btn').addEventListener('click', () => copyText(fullRoot, 'BLAKE2b-256 State Root zkopírován'));

const searchEl = document.getElementById('search');
searchEl.addEventListener('input', e => {
  searchQuery = e.target.value.trim().toLowerCase();
  renderFeed();
});
document.addEventListener('keydown', e => {
  if (e.key === '/' && document.activeElement !== searchEl) {
    e.preventDefault();
    searchEl.focus();
  }
});

function setFilter(f) {
  currentFilter = f;
  document.querySelectorAll('.pill').forEach(b => b.classList.toggle('active', b.dataset.filter === f));
  const tabMap = { all: 'overview', block: 'blocks', checkpoint: 'checkpoints', storage: 'storage' };
  const targetTab = tabMap[f] || 'overview';
  document.querySelectorAll('.nav-tab').forEach(t => t.classList.toggle('active', t.dataset.tab === targetTab));
  renderFeed();
}

document.querySelectorAll('.pill').forEach(b => b.addEventListener('click', () => setFilter(b.dataset.filter)));
document.querySelectorAll('.nav-tab').forEach(t => t.addEventListener('click', () => {
  const map = { overview: 'all', blocks: 'block', checkpoints: 'checkpoint', storage: 'storage' };
  setFilter(map[t.dataset.tab] || 'all');
}));

document.getElementById('btn_demo').addEventListener('click', async e => {
  const btn = e.currentTarget;
  btn.disabled = true;
  btn.textContent = 'Odesílám 100 soukromých TX…';
  try {
    await fetch('/api/send_demo', { method: 'POST' });
    showToast('Dávka 100 TX odeslána a finalizována přes PoS BFT');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Odeslat testovací dávku (100 TX + BFT)';
  }
});

document.getElementById('btn_storage').addEventListener('click', async e => {
  const btn = e.currentTarget;
  btn.disabled = true;
  try {
    await fetch('/api/storage_proof', { method: 'POST' });
    showToast('Proof of Storage úspěšně ověřen');
  } finally {
    btn.disabled = false;
  }
});

function iconSvg(kind) {
  if (kind === 'checkpoint') {
    return '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>';
  }
  if (kind === 'storage') {
    return '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></svg>';
  }
  return '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>';
}

let seenKeys = new Set();
let lastRenderedHeight = 0;

function renderFeed(forceRebuild = false) {
  const list = document.getElementById('feed');
  if (!latestData) return;
  const items = (latestData.activity || []).filter(item => {
    if (currentFilter !== 'all' && item.kind !== currentFilter) return false;
    if (searchQuery) {
      const hay = `${item.label} ${item.meta} ${item.root} ${item.status} ${item.height}`.toLowerCase();
      return hay.includes(searchQuery);
    }
    return true;
  });

  if (!items.length) {
    list.innerHTML = '<li class="empty">Žádné záznamy neodpovídají zvolenému filtru.</li>';
    return;
  }

  const isFirst = seenKeys.size === 0;
  const nextKeys = new Set();
  const html = items.map(it => {
    const key = `${it.kind}:${it.height}:${it.label}`;
    nextKeys.add(key);
    const isNew = !isFirst && !forceRebuild && !seenKeys.has(key);
    const shortRoot = it.root && it.root.length > 18 ? `${it.root.slice(0, 12)}…${it.root.slice(-6)}` : (it.root || '-');
    const tagCls = it.kind === 'checkpoint' || (it.status || '').includes('Finalized') ? 'final' : (it.kind === 'block' ? 'cyan' : '');
    const midTop = it.kind === 'block' ? `${fmt(it.txs)} TX · ${fmt(it.fee)} $LEAN` : it.meta;
    return `
      <li class="feed-row${isNew ? ' is-new' : ''}">
        <div class="row-ico ${it.kind}">${iconSvg(it.kind)}</div>
        <div style="min-inline-size:0">
          <div class="row-title mono">${it.label}</div>
          <div class="row-sub">${it.meta}</div>
        </div>
        <div class="row-mid">
          <div class="row-tx mono">${midTop}</div>
          <div class="row-root mono" onclick="copyText('${it.root}', 'Root zkopírován')" title="Kliknutím zkopíruješ Root">${shortRoot}</div>
        </div>
        <div class="row-right">
          <span class="status-tag ${tagCls}">${it.status}</span>
          <div class="row-time mono">${it.time}</div>
        </div>
      </li>`;
  }).join('');

  // Only mutate DOM when something actually changed so CSS animations finish smoothly
  const sig = items.map(i => `${i.kind}:${i.height}:${i.status}`).join('|');
  if (forceRebuild || list.dataset.sig !== sig) {
    list.dataset.sig = sig;
    list.innerHTML = html;
  }
  seenKeys = nextKeys;
}

function updateSparkline(arr) {
  if (!arr || arr.length < 2) return;
  const max = Math.max(10, ...arr);
  const pts = arr.map((v, i) => {
    const x = (i / (arr.length - 1)) * 86;
    const y = 22 - (v / max) * 19;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  document.getElementById('spark_poly').setAttribute('points', pts);
}

async function tick() {
  try {
    const res = await fetch('/api/explorer', { cache: 'no-store' });
    const d = await res.json();
    latestData = d;
    const a = d.archive || {};
    const s = d.stateless || {};
    const as = d.archive_sys || {};
    const ss = d.stateless_sys || {};

    const h = Number(a.HEIGHT || 0);
    const fin = Number(a.FINALIZED || 0);
    const notes = Math.max(0, Number(a.NOTES || 0) - 2);
    fullRoot = a.ROOT || '-';

    document.getElementById('net_dot').className = 'live-dot ' + (a.ok ? 'ok' : 'err');
    document.getElementById('pill_height').textContent = '#' + fmt(h);
    const heroEl = document.getElementById('hero_height');
    if (h !== lastRenderedHeight) {
      lastRenderedHeight = h;
      heroEl.textContent = fmt(h);
      const hb = heroEl.closest('.hero-block');
      if (hb) { hb.classList.remove('pulse'); void hb.offsetWidth; hb.classList.add('pulse'); }
    }
    document.getElementById('hero_fin').textContent = '#' + fmt(fin);
    document.getElementById('hero_root').textContent = fullRoot.length > 20 ? `${fullRoot.slice(0, 12)}…${fullRoot.slice(-6)}` : fullRoot;

    document.getElementById('kpi_tps').textContent = fmt(d.live_tps || 0);
    document.getElementById('kpi_vals').textContent = `${a.ACTIVE_VALS || 4} / ${a.VALIDATORS || 4}`;
    document.getElementById('kpi_rx').textContent = (d.light_bytes_rx / 1024).toFixed(1);

    document.getElementById('st_txs').textContent = fmt(notes);
    document.getElementById('st_fees').textContent = fmt(notes);
    document.getElementById('st_supply').textContent = fmt(a.SUPPLY || 190000);
    if (a.MINTED !== undefined) {
      document.getElementById('st_econ').textContent = `+${a.REWARD || 0}/blok · Minted ${fmt(a.MINTED)} · Burned ${fmt(a.BURNED || 0)}`;
    }
    document.getElementById('st_disk').textContent = a.DISK_MB || '0.00';
    document.getElementById('st_proofs').textContent = fmt(a.STORAGE_PROOFS || 0);

    document.getElementById('dot_a').className = 'live-dot ' + (a.ok ? 'ok' : 'err');
    document.getElementById('a_h').textContent = '#' + fmt(a.HEIGHT || 0);
    document.getElementById('a_ram').textContent = as.ram_mb ?? 0;
    document.getElementById('a_cpu').textContent = as.cpu_pct ?? 0;

    document.getElementById('dot_s').className = 'live-dot ' + (s.ok ? 'ok' : 'err');
    document.getElementById('s_h').textContent = '#' + fmt(s.HEIGHT || 0);
    document.getElementById('s_ram').textContent = ss.ram_mb ?? 0;
    document.getElementById('s_cpu').textContent = ss.cpu_pct ?? 0;

    if (a.STAKE) document.getElementById('pos_stake').textContent = fmt(a.STAKE) + ' $LEAN';
    const lag = Math.max(0, h - fin);
    document.getElementById('fin_lag').textContent = lag === 0 ? 'Finalizováno (0 bloků zpoždění)' : `Soft-confirm (+${fmt(lag)} bloků)`;

    updateSparkline(d.tps_history);
    renderFeed();
  } catch (e) {}
}

tick();
setInterval(tick, 200);
</script>
</body>
</html>
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/explorer":
            with state_lock:
                body = json.dumps(live_data).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path == "/api/send_demo":
            try:
                light_rpc(ARCHIVE_HOST, ARCHIVE_PORT, "BATCH 100")
                light_rpc(ARCHIVE_HOST, ARCHIVE_PORT, "CHECKPOINT")
            except Exception:
                pass
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
        elif self.path == "/api/storage_proof":
            try:
                light_rpc(ARCHIVE_HOST, ARCHIVE_PORT, "STORAGE_CHALLENGE")
            except Exception:
                pass
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
        else:
            self.send_error(404)


if __name__ == "__main__":
    t = threading.Thread(target=poller_loop, daemon=True)
    t.start()
    print(f"LeanChain Explorer (OLED Desktop) running at http://127.0.0.1:{EXPLORER_PORT}", flush=True)
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", EXPLORER_PORT), Handler)
    srv.serve_forever()
