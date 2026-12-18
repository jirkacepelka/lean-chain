#!/bin/sh
set -e
DATA_DIR="${LEANCHAIN_DATA_DIR:-/data}"
ARCHIVE_FILE="${LEANCHAIN_ARCHIVE_FILE:-$DATA_DIR/archive.bin}"
CONFIG_FILE="$DATA_DIR/node_config.json"
mkdir -p "$DATA_DIR" "$DATA_DIR/upgrades"

CURRENT_BIN="/usr/local/bin/leanchain"
if [ -x "$DATA_DIR/current_leanchain" ]; then
  CURRENT_BIN="$DATA_DIR/current_leanchain"
fi
if [ -f "$DATA_DIR/current_version" ]; then
  export LEANCHAIN_VERSION="$(cat "$DATA_DIR/current_version")"
fi

DASH_DIR="/opt/leanchain/dashboard"
if [ -f "$DATA_DIR/dashboard/server.py" ]; then
  DASH_DIR="$DATA_DIR/dashboard"
fi

# Always start Setup / Dashboard API first so Walkthrough Setup UI is reachable on :8080!
python3 "$DASH_DIR/server.py" &
WEB_PID=$!

STOP_SUPERVISOR=0
NODE_PID=""
RELAYER_PID=""

graceful_shutdown() {
  STOP_SUPERVISOR=1
  echo "[entrypoint] SIGTERM/SIGINT received -> flushing atomic state snapshot..."
  "$CURRENT_BIN" client 127.0.0.1 9001 SHUTDOWN >/dev/null 2>&1 || true
  if [ -n "$RELAYER_PID" ]; then kill "$RELAYER_PID" 2>/dev/null || true; fi
  if [ -n "$NODE_PID" ]; then wait "$NODE_PID" 2>/dev/null || true; fi
  kill "$WEB_PID" 2>/dev/null || true
  exit 0
}
trap graceful_shutdown TERM INT

while [ "$STOP_SUPERVISOR" -eq 0 ]; do
  # If Walkthrough Setup has not been completed yet and LEANCHAIN_SKIP_SETUP != 1, wait cleanly for /data/node_config.json
  if [ ! -f "$CONFIG_FILE" ] && [ "${LEANCHAIN_SKIP_SETUP:-0}" != "1" ]; then
    echo "[entrypoint] Waiting for Walkthrough Setup at http://<host>:18080 ..."
    while [ ! -f "$CONFIG_FILE" ] && [ "$STOP_SUPERVISOR" -eq 0 ]; do
      sleep 1
    done
    [ "$STOP_SUPERVISOR" -eq 1 ] && break
  fi

  # Apply role configuration from /data/node_config.json into env vars
  if [ -f "$CONFIG_FILE" ]; then
    eval "$(python3 - "$CONFIG_FILE" <<'PYEOF'
import json, shlex, sys
cfg = json.load(open(sys.argv[1]))
roles = cfg.get("roles", {})
l3 = cfg.get("l3", {})
mode = "archive" if roles.get("archive_data", True) else "stateless"
bt = int(cfg.get("block_time_ms", 50)) if (roles.get("build_blocks", True) and not cfg.get("peers")) else 0
ep = int(cfg.get("epoch_blocks", 20))
bloom = int(cfg.get("bloom_mb", 2048))
peers = ",".join(cfg.get("peers", []))
prove = "1" if (roles.get("prove_batches", False) and l3.get("enabled", False)) else "0"
print(f"export LEANCHAIN_MODE={shlex.quote(mode)}")
print(f"export LEANCHAIN_BLOCK_TIME_MS={shlex.quote(str(bt))}")
print(f"export LEANCHAIN_CHECKPOINT_INTERVAL={shlex.quote(str(ep))}")
print(f"export LEANCHAIN_BLOOM_MB={shlex.quote(str(bloom))}")
print(f"export LEANCHAIN_PEERS={shlex.quote(peers)}")
print(f"export L3_RELAYER_ENABLED={shlex.quote(prove)}")
print(f"export L3_RPC_URL={shlex.quote(str(l3.get('rpc_url', '')))}")
print(f"export L3_ROLLUP_ADDRESS={shlex.quote(str(l3.get('rollup_address', '')))}")
print(f"export L3_SIGNER_KEY={shlex.quote(str(l3.get('signer_key', '')))}")
print(f"export L3_SETTLE_EVERY_BLOCKS={shlex.quote(str(l3.get('settle_every_blocks', 200)))}")
PYEOF
)"
  fi

  rm -f "$DATA_DIR/reload_requested"
  MODE="${LEANCHAIN_MODE:-archive}"
  "$CURRENT_BIN" node 0.0.0.0 9001 "$MODE" "$ARCHIVE_FILE" &
  NODE_PID=$!

  # Start Arbitrum L3 Validium Relayer if `prove_batches` role is enabled
  RELAYER_PID=""
  if [ "${L3_RELAYER_ENABLED:-0}" = "1" ] && [ -n "$L3_ROLLUP_ADDRESS" ] && [ -n "$L3_SIGNER_KEY" ]; then
    sleep 0.5
    NODE_PATH=/opt/leanchain/contracts/node_modules node "$DASH_DIR/l3_relayer.js" &
    RELAYER_PID=$!
  fi

  set +e
  wait "$NODE_PID"
  RC=$?
  set -e
  if [ -n "$RELAYER_PID" ]; then kill "$RELAYER_PID" 2>/dev/null || true; RELAYER_PID=""; fi

  if [ "$STOP_SUPERVISOR" -eq 1 ]; then break; fi

  if [ "$RC" -eq 42 ]; then
    echo "[entrypoint] Coordinated >2/3 PoS upgrade triggered (exit 42)!"
    TRIGGER_FILE="$DATA_DIR/upgrade_trigger.json"
    if [ -f "$TRIGGER_FILE" ]; then
      python3 - "$TRIGGER_FILE" "$DATA_DIR" <<'PYEOF'
import hashlib, json, os, shutil, stat, sys, urllib.request
tf, data_dir = sys.argv[1], sys.argv[2]
meta = json.load(open(tf))
ver = meta.get("version", "v2.1.0")
url = (meta.get("download_url") or "").strip()
expected_sha = (meta.get("sha256") or "").strip().lower()
if url:
    dst_dir = os.path.join(data_dir, "upgrades", ver)
    os.makedirs(dst_dir, exist_ok=True)
    tmp_bin = os.path.join(dst_dir, "leanchain.tmp")
    final_bin = os.path.join(dst_dir, "leanchain")
    req = urllib.request.Request(url, headers={"User-Agent": "LeanChain-Upgrader/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r, open(tmp_bin, "wb") as out:
        shutil.copyfileobj(r, out)
    if expected_sha:
        h = hashlib.sha256(open(tmp_bin, "rb").read()).hexdigest().lower()
        if h != expected_sha:
            raise SystemExit(f"SHA256 mismatch: expected {expected_sha}, got {h}")
    os.chmod(tmp_bin, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    os.replace(tmp_bin, final_bin)
    cur_link = os.path.join(data_dir, "current_leanchain")
    shutil.copy2(final_bin, cur_link + ".tmp")
    os.replace(cur_link + ".tmp", cur_link)
# Also hot-swap Web UI + server.py + l3_relayer.js from release asset `leanchain-ui.tar.gz` with retries!
if url and "leanchain-linux-amd64" in url:
    ui_url = url.replace("leanchain-linux-amd64", "leanchain-ui.tar.gz")
    import tarfile, time
    ui_tar = os.path.join(data_dir, "upgrades", ver, "leanchain-ui.tar.gz")
    for attempt in range(4):
        try:
            req = urllib.request.Request(ui_url, headers={"User-Agent": "LeanChain-Upgrader/1.0"})
            with urllib.request.urlopen(req, timeout=45) as r, open(ui_tar, "wb") as out:
                shutil.copyfileobj(r, out)
            dash_dst = os.path.join(data_dir, "dashboard")
            os.makedirs(dash_dst, exist_ok=True)
            with tarfile.open(ui_tar, "r:gz") as tf_arc:
                tf_arc.extractall(dash_dst)
            print(f"[upgrader] Hot-swapped Web UI & server.py to {ver}!", flush=True)
            break
        except Exception as ex:
            print(f"[upgrader] UI bundle attempt {attempt+1}/4 failed: {ex}", flush=True)
            if attempt < 3:
                time.sleep(5)
open(os.path.join(data_dir, "current_version"), "w").write(ver)
os.remove(tf)
PYEOF
      [ -x "$DATA_DIR/current_leanchain" ] && CURRENT_BIN="$DATA_DIR/current_leanchain"
      [ -f "$DATA_DIR/current_version" ] && export LEANCHAIN_VERSION="$(cat "$DATA_DIR/current_version")"
      if [ -f "$DATA_DIR/dashboard/server.py" ]; then
        DASH_DIR="$DATA_DIR/dashboard"
        kill "$WEB_PID" 2>/dev/null || true
        sleep 0.3
        python3 "$DASH_DIR/server.py" &
        WEB_PID=$!
      fi
      continue
    fi
  fi

  sleep 1
done
