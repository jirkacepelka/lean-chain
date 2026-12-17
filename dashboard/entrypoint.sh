#!/bin/sh
set -e
leanchain node 0.0.0.0 9001 &
NODE_PID=$!
sleep 0.3
python3 /opt/leanchain/dashboard/server.py &
WEB_PID=$!
wait -n $NODE_PID $WEB_PID
