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
import hashlib, json, os, re, shutil, stat, subprocess, sys, tarfile, time, urllib.request
tf, data_dir = sys.argv[1], sys.argv[2]
meta = json.load(open(tf))
ver = str(meta.get("version") or "").strip()
if not re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?", ver):
    raise SystemExit(f"[upgrader] Rejected invalid version string: {ver!r}")
url = str(meta.get("download_url") or "").strip()
expected_sha = str(meta.get("sha256") or "").strip().lower()
allowed_prefix = os.environ.get(
    "LEANCHAIN_ALLOWED_RELEASE_PREFIX",
    "https://github.com/jirkacepelka/lean-chain/releases/download/",
)
if url and not url.startswith(allowed_prefix):
    raise SystemExit(f"[upgrader] Rejected untrusted download_url outside {allowed_prefix}: {url}")

def fetch_to(src_url, dst_path, timeout=60):
    req = urllib.request.Request(src_url, headers={"User-Agent": "LeanChain-Upgrader/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r, open(dst_path, "wb") as out:
        shutil.copyfileobj(r, out)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()

def safe_extract_tar(tar_path, stage_dir):
    stage_real = os.path.realpath(stage_dir)
    with tarfile.open(tar_path, "r:gz") as tf_arc:
        for member in tf_arc.getmembers():
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise SystemExit(f"[upgrader] Rejected unsafe tar member type: {member.name}")
            if os.path.isabs(member.name) or ".." in member.name.replace("\\", "/").split("/"):
                raise SystemExit(f"[upgrader] Rejected path traversal in tar: {member.name}")
            target = os.path.realpath(os.path.join(stage_real, member.name))
            if target != stage_real and not target.startswith(stage_real + os.sep):
                raise SystemExit(f"[upgrader] Rejected out-of-tree tar member: {member.name}")
        tf_arc.extractall(stage_real)

checksums = {}
if url and "leanchain-linux-amd64" in url:
    dst_dir = os.path.join(data_dir, "upgrades", ver)
    os.makedirs(dst_dir, exist_ok=True)
    sums_url = url.replace("leanchain-linux-amd64", "SHA256SUMS.txt")
    sums_path = os.path.join(dst_dir, "SHA256SUMS.txt")
    try:
        fetch_to(sums_url, sums_path, timeout=30)
        pubkey_path = os.environ.get("LEANCHAIN_RELEASE_PUBKEY", "").strip()
        if pubkey_path:
            sig_path = os.path.join(dst_dir, "SHA256SUMS.txt.sig")
            fetch_to(sums_url + ".sig", sig_path, timeout=30)
            res = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pubkey_path, "-rawin", "-in", sums_path, "-sigfile", sig_path],
                capture_output=True, text=True,
            )
            if res.returncode != 0:
                raise SystemExit(f"[upgrader] Ed25519 release signature verification FAILED: {res.stderr}")
            print(f"[upgrader] Verified Ed25519 signature for {ver}", flush=True)
        for line in open(sums_path, "r", encoding="utf-8", errors="ignore"):
            parts = line.strip().split()
            if len(parts) >= 2 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
                checksums[os.path.basename(parts[-1].lstrip("*"))] = parts[0].lower()
    except SystemExit:
        raise
    except Exception as ex:
        print(f"[upgrader] Warning: SHA256SUMS.txt fetch failed: {ex}", flush=True)

    tmp_bin = os.path.join(dst_dir, "leanchain.tmp")
    final_bin = os.path.join(dst_dir, "leanchain")
    fetch_to(url, tmp_bin, timeout=60)
    bin_sha = sha256_file(tmp_bin)
    req_bin_sha = expected_sha or checksums.get("leanchain-linux-amd64", "")
    if req_bin_sha and bin_sha != req_bin_sha:
        os.remove(tmp_bin)
        raise SystemExit(f"[upgrader] Binary SHA256 mismatch: expected {req_bin_sha}, got {bin_sha}")
    os.chmod(tmp_bin, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    os.replace(tmp_bin, final_bin)
    cur_link = os.path.join(data_dir, "current_leanchain")
    shutil.copy2(final_bin, cur_link + ".tmp")
    os.replace(cur_link + ".tmp", cur_link)

    ui_url = url.replace("leanchain-linux-amd64", "leanchain-ui.tar.gz")
    ui_tar = os.path.join(dst_dir, "leanchain-ui.tar.gz")
    req_ui_sha = checksums.get("leanchain-ui.tar.gz", "")
    for attempt in range(4):
        try:
            fetch_to(ui_url, ui_tar, timeout=45)
            ui_sha = sha256_file(ui_tar)
            if req_ui_sha and ui_sha != req_ui_sha:
                raise RuntimeError(f"UI SHA256 mismatch: expected {req_ui_sha}, got {ui_sha}")
            stage_dir = os.path.join(data_dir, f"dashboard.staging.{ver}")
            if os.path.exists(stage_dir):
                shutil.rmtree(stage_dir)
            os.makedirs(stage_dir, exist_ok=True)
            safe_extract_tar(ui_tar, stage_dir)
            if not (os.path.isfile(os.path.join(stage_dir, "server.py")) and os.path.isfile(os.path.join(stage_dir, "ui", "index.html"))):
                raise RuntimeError("Staged UI bundle missing server.py or ui/index.html")
            dash_dst = os.path.join(data_dir, "dashboard")
            dash_prev = os.path.join(data_dir, "dashboard.prev")
            if os.path.exists(dash_prev):
                shutil.rmtree(dash_prev)
            if os.path.exists(dash_dst):
                os.replace(dash_dst, dash_prev)
            os.replace(stage_dir, dash_dst)
            print(f"[upgrader] Verified & atomically hot-swapped Web UI + server.py to {ver}!", flush=True)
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
