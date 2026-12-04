#!/usr/bin/env bash
# End-to-end loopback verification for control_t01 (127.0.0.1 only).
# Never contacts 10.10.10.20.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR" || exit 1
AGENT=./control_t01
SRV=./c2_server.py
PORT=${PORT:-4460}
HOST=127.0.0.1
LOG="$DIR/loopback_run.log"
FAIL=0
: > "$LOG"

say() { printf '%s\n' "$*" | tee -a "$LOG"; }
cleanup() {
    [ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null
    [ -n "${AG_PID:-}" ] && kill "$AG_PID" 2>/dev/null
    pkill -f "$DIR/control_t01" 2>/dev/null
    rm -f /tmp/.kill /tmp/.control_t01.lock /tmp/.control_t01-cmd.log /tmp/.control_t01-log
}
trap cleanup EXIT

stop_agent() {
    if [ -n "${AG_PID:-}" ]; then
        kill "$AG_PID" 2>/dev/null
        wait "$AG_PID" 2>/dev/null
        AG_PID=
    fi
    sleep 0.5
    rm -f /tmp/.control_t01.lock
}

rm -f /tmp/.kill /tmp/.control_t01.lock /tmp/.control_t01-log
pkill -f "$DIR/control_t01" 2>/dev/null
sleep 0.3

say "== 0. build + selftest =="
make -s re >/dev/null 2>&1 || { say "build failed"; exit 1; }
"$AGENT" --self-test 2>&1 | tee -a "$LOG" || FAIL=1

say ""
say "== 1. end-to-end protocol / command exec / abort / clean exit ($HOST:$PORT) =="
"$SRV" --listen "$HOST:$PORT" --auto > "$DIR/loopback_auto.log" 2>&1 &
SRV_PID=$!
sleep 0.5
"$AGENT" -t "$HOST" -p "$PORT" -v > "$DIR/loopback_agent1.log" 2>&1 &
AG_PID=$!
wait "$SRV_PID"; SRV_RC=$?
SRV_PID=
say "server rc=$SRV_RC (expect 0)"
grep -E 'AUTO RESULT|    ' "$DIR/loopback_auto.log" | tee -a "$LOG"
[ "$SRV_RC" -eq 0 ] || FAIL=1
stop_agent

say ""
say "== 2. heartbeat cadence at default 30 s =="
"$SRV" --listen "$HOST:$PORT" --watch 33 > "$DIR/loopback_hb.log" 2>&1 &
SRV_PID=$!
sleep 0.5
"$AGENT" -t "$HOST" -p "$PORT" > "$DIR/loopback_agent2.log" 2>&1 &
AG_PID=$!
wait "$SRV_PID"
HB_COUNT=$(grep -c HEARTBEAT "$DIR/loopback_hb.log")
say "heartbeat frames in 33 s window: $HB_COUNT (expect >= 1)"
[ "$HB_COUNT" -ge 1 ] || { say "HB FAIL"; FAIL=1; }
stop_agent

say ""
say "== 3. reconnect after listener drop, jitter sampling =="
"$SRV" --listen "$HOST:$PORT" --watch 2.5 > "$DIR/loopback_rc1.log" 2>&1 &
SRV_PID=$!
sleep 0.5
"$AGENT" -t "$HOST" -p "$PORT" -v > "$DIR/loopback_agent3.log" 2>&1 &
AG_PID=$!
wait "$SRV_PID"; SRV_PID=
sleep 1.5
"$SRV" --listen "$HOST:$PORT" --watch 3.5 > "$DIR/loopback_rc2.log" 2>&1 &
SRV_PID=$!
wait "$SRV_PID"; SRV_PID=
sleep 1.5
kill "$AG_PID" 2>/dev/null; wait "$AG_PID" 2>/dev/null; AG_PID=
sleep 0.3
rm -f /tmp/.control_t01.lock

grep -a 'reconnecting in' "$DIR/loopback_agent3.log" | tail -5 | tee -a "$LOG"
JITTERS=$(grep -a 'reconnecting in' "$DIR/loopback_agent3.log" | grep -o 'reconnecting in [0-9]*' | grep -o '[0-9]*' | head -3)
JITTER_OK=1
JITTER_N=0
for j in $JITTERS; do
    JITTER_N=$((JITTER_N + 1))
    if [ "$j" -lt 1500 ] || [ "$j" -gt 2500 ]; then JITTER_OK=0; fi
done
if [ "$JITTER_N" -ge 2 ] && [ "$JITTER_OK" -eq 1 ]; then
    say "jitter delays observed: $(echo $JITTERS) -> in [1500,2500] OK"
else
    say "jitter check FAIL: samples=${JITTERS:-none}"
    FAIL=1
fi

say ""
say "== 4. kill switch while agent is running =="
"$SRV" --listen "$HOST:$PORT" --watch 30 > "$DIR/loopback_kill.log" 2>&1 &
SRV_PID=$!
sleep 0.5
"$AGENT" -t "$HOST" -p "$PORT" -v > "$DIR/loopback_agent4.log" 2>&1 &
AG_PID=$!
sleep 1
touch /tmp/.kill
sleep 2
if kill -0 "$AG_PID" 2>/dev/null; then
    say "agent still running -> FAIL"
    FAIL=1
else
    say "agent exited after /tmp/.kill appeared -> OK"
fi
grep -a -E 'kill switch|agent stopped' "$DIR/loopback_agent4.log" | tail -3 | tee -a "$LOG"
AG_PID=
kill "$SRV_PID" 2>/dev/null; wait "$SRV_PID" 2>/dev/null; SRV_PID=

say ""
say "== 5. kill switch at startup (silent) =="
touch /tmp/.kill
OUT=$("$AGENT" -t "$HOST" -p "$PORT" 2>&1)
RC=$?
say "rc=$RC output_bytes=${#OUT} (expect rc=0, empty output)"
if [ "$RC" -ne 0 ] || [ -n "$OUT" ]; then FAIL=1; say "startup kill FAIL"; fi
rm -f /tmp/.kill

say ""
say "== 6. single-instance lock =="
"$AGENT" -t "$HOST" -p "$PORT" > /dev/null 2>&1 &
AG_PID=$!
sleep 0.4
OUT=$("$AGENT" -t "$HOST" -p "$PORT" -v 2>&1); RC=$?
say "second instance rc=$RC (expect 0) :: $OUT"
if [ "$RC" -ne 0 ]; then FAIL=1; fi
stop_agent

say ""
if [ "$FAIL" -eq 0 ]; then
    say "LOOPBACK RESULT PASS"
else
    say "LOOPBACK RESULT FAIL"
fi
exit "$FAIL"
