#!/usr/bin/env bash
# t01 demo — loopback only: never contacts 10.10.10.20.
#   harness on 127.0.0.1:4445, agent -t 127.0.0.1 -p 4445, console sends id.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
cd "$ROOT"
B="$ROOT"

DEMO=/tmp/t01demo
rm -rf "$DEMO"; mkdir -p "$DEMO"
rm -f /tmp/.kill /tmp/t01ctl

"$B/server" -b 127.0.0.1 -p 4445 >"$DEMO/harness.log" 2>&1 &
HARNESS=$!
sleep 0.3

"$B/agent" -t 127.0.0.1 -p 4445 -v >"$DEMO/agent.log" 2>&1 &
AGENT=$!
sleep 0.5

echo "== 1. console: send a command into the agent's shell =="
"$B/console" "send id"
sleep 0.4

echo "== 2. harness log (connect + INFO + DATA + heartbeat) =="
sleep 0.2
cat "$DEMO/harness.log"
echo

echo "== 3. kill switch =="
"$B/console" "kill"
sleep 0.6
if kill -0 "$AGENT" 2>/dev/null; then
    echo "FAIL: agent still alive after kill file"
else
    echo "PASS: agent exited on /tmp/.kill"
fi

echo
echo "== 4. logs =="
echo "-- agent.log --"; cat "$DEMO/agent.log"

"$B/console" "quit" >/dev/null 2>&1
wait "$HARNESS" 2>/dev/null
rm -f /tmp/.kill /tmp/t01ctl
echo "demo complete (harness stopped)"
