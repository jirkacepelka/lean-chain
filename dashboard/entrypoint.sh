#!/bin/sh
set -e
MODE="${LEANCHAIN_MODE:-stateless}"
ARCHIVE_FILE="${LEANCHAIN_ARCHIVE_FILE:-/data/archive.bin}"
mkdir -p "$(dirname "$ARCHIVE_FILE")"

leanchain node 0.0.0.0 9001 "$MODE" "$ARCHIVE_FILE" &
NODE_PID=$!
sleep 0.3
python3 /opt/leanchain/dashboard/server.py &
WEB_PID=$!

graceful_shutdown() {
  echo "[entrypoint] SIGTERM/SIGINT received -> flushing atomic state snapshot..."
  leanchain client 127.0.0.1 9001 SHUTDOWN >/dev/null 2>&1 || true
  wait "$NODE_PID" 2>/dev/null || true
  kill "$WEB_PID" 2>/dev/null || true
  exit 0
}
trap graceful_shutdown TERM INT

wait -n $NODE_PID $WEB_PID
