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
wait -n $NODE_PID $WEB_PID
