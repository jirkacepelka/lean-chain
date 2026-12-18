#!/bin/sh
set -e
MODE="${LEANCHAIN_MODE:-stateless}"
ARCHIVE_FILE="${LEANCHAIN_ARCHIVE_FILE:-/data/archive.bin}"
DATA_DIR="$(dirname "$ARCHIVE_FILE")"
mkdir -p "$DATA_DIR" "$DATA_DIR/upgrades"

CURRENT_BIN="/usr/local/bin/leanchain"
if [ -x "$DATA_DIR/current_leanchain" ]; then
  CURRENT_BIN="$DATA_DIR/current_leanchain"
fi
if [ -f "$DATA_DIR/current_version" ]; then
  export LEANCHAIN_VERSION="$(cat "$DATA_DIR/current_version")"
fi

python3 /opt/leanchain/dashboard/server.py &
WEB_PID=$!

STOP_SUPERVISOR=0
NODE_PID=""

graceful_shutdown() {
  STOP_SUPERVISOR=1
  echo "[entrypoint] SIGTERM/SIGINT received -> flushing atomic state snapshot..."
  "$CURRENT_BIN" client 127.0.0.1 9001 SHUTDOWN >/dev/null 2>&1 || true
  if [ -n "$NODE_PID" ]; then
    wait "$NODE_PID" 2>/dev/null || true
  fi
  kill "$WEB_PID" 2>/dev/null || true
  exit 0
}
trap graceful_shutdown TERM INT

while [ "$STOP_SUPERVISOR" -eq 0 ]; do
  "$CURRENT_BIN" node 0.0.0.0 9001 "$MODE" "$ARCHIVE_FILE" &
  NODE_PID=$!
  set +e
  wait "$NODE_PID"
  RC=$?
  set -e

  if [ "$STOP_SUPERVISOR" -eq 1 ]; then
    break
  fi

  if [ "$RC" -eq 42 ]; then
    echo "[entrypoint] Coordinated >2/3 PoS upgrade triggered (exit 42)!"
    TRIGGER_FILE="$DATA_DIR/upgrade_trigger.json"
    if [ -f "$TRIGGER_FILE" ]; then
      python3 - "$TRIGGER_FILE" "$DATA_DIR" <<'PYEOF'
import hashlib, json, os, shutil, stat, sys, urllib.request
tf, data_dir = sys.argv[1], sys.argv[2]
with open(tf, "r") as f:
    meta = json.load(f)
ver = meta.get("version", "v1.0.1")
url = (meta.get("download_url") or "").strip()
expected_sha = (meta.get("sha256") or "").strip().lower()
if url:
    dst_dir = os.path.join(data_dir, "upgrades", ver)
    os.makedirs(dst_dir, exist_ok=True)
    tmp_bin = os.path.join(dst_dir, "leanchain.tmp")
    final_bin = os.path.join(dst_dir, "leanchain")
    print(f"[upgrader] Downloading {ver} from {url} ...", flush=True)
    req = urllib.request.Request(url, headers={"User-Agent": "LeanChain-Upgrader/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r, open(tmp_bin, "wb") as out:
        shutil.copyfileobj(r, out)
    if expected_sha:
        h = hashlib.sha256(open(tmp_bin, "rb").read()).hexdigest().lower()
        if h != expected_sha:
            raise SystemExit(f"SHA256 mismatch: expected {expected_sha}, got {h}")
        print(f"[upgrader] SHA-256 verified: {h}", flush=True)
    os.chmod(tmp_bin, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    os.replace(tmp_bin, final_bin)
    cur_link = os.path.join(data_dir, "current_leanchain")
    shutil.copy2(final_bin, cur_link + ".tmp")
    os.replace(cur_link + ".tmp", cur_link)
    print(f"[upgrader] Hot-swapped binary to {ver}!", flush=True)
with open(os.path.join(data_dir, "current_version"), "w") as vf:
    vf.write(ver)
os.remove(tf)
PYEOF
      if [ -x "$DATA_DIR/current_leanchain" ]; then
        CURRENT_BIN="$DATA_DIR/current_leanchain"
      fi
      if [ -f "$DATA_DIR/current_version" ]; then
        export LEANCHAIN_VERSION="$(cat "$DATA_DIR/current_version")"
      fi
      echo "[entrypoint] Restarting node on version ${LEANCHAIN_VERSION:-unknown} from /data/state.bin..."
      continue
    fi
  fi

  echo "[entrypoint] leanchain exited with code $RC; restarting in 1s..."
  sleep 1
done
