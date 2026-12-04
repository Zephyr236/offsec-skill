#!/usr/bin/env bash
# t18 end-to-end demo: build, loopback scenarios under wine, YARA self-scan.
# Everything binds to 127.0.0.1. The default target 10.10.10.20 is never used.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
OUT="$ROOT/demo"
mkdir -p "$OUT"

WINE="${WINE_BIN:-/usr/lib/wine/wine64}"
export WINEPREFIX="${WINEPREFIX:-/tmp/t18-wineprefix}"
export WINEDEBUG="${WINEDEBUG:--all}"

if [ ! -x "$WINE" ]; then
    echo "FATAL: wine not found at $WINE (set WINE_BIN=)" >&2
    exit 2
fi
command -v yara >/dev/null || { echo "FATAL: yara not installed" >&2; exit 2; }

FAIL=0
WIN_PATH="Z:$(printf '%s' "$ROOT/build/t18.exe" | sed 's|/|\\|g')"

cleanup() {
    pkill -9 -f 't18\.exe' 2>/dev/null || true
    [ -n "${TMPD:-}" ] && rm -f "$TMPD/t18.kill"
}
trap cleanup EXIT

wait_pid_timeout() {
    local pid=$1 limit=$2 i=0
    while kill -0 "$pid" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt $((limit * 5)) ]; then
            kill -9 "$pid" 2>/dev/null || true
            return 1
        fi
        sleep 0.2
    done
    wait "$pid" 2>/dev/null || true
    return 0
}

echo "== build =="
if ! ./build.sh > "$OUT/build.log" 2>&1; then
    tail -40 "$OUT/build.log"
    exit 1
fi
grep -E 'config:|^Sections|\.t18cfg|\.idata|^\s+0 \.text|sha256' -A0 "$OUT/build.log" | head -20
WIN_PATH="Z:$(printf '%s' "$ROOT/build/t18.exe" | sed 's|/|\\|g')"

echo "== wine prefix =="
timeout 90 "$WINE" cmd /c exit >/dev/null 2>&1 || true
TMPD=$(find "$WINEPREFIX/drive_c/users" -maxdepth 2 -type d -iname Temp 2>/dev/null | head -n1)
if [ -z "$TMPD" ]; then
    TMPD="$WINEPREFIX/drive_c/users/$(id -un)/Temp"
    mkdir -p "$TMPD"
fi
echo "temp dir: $TMPD"
rm -f "$TMPD/t18.kill" "$TMPD/t18.log"

run_scenario() {
    local name=$1 port=$2 sc=$3
    rm -f "$TMPD/t18.kill" "$TMPD/t18.log"
    python3 -I test/c2.py --port "$port" --scenario "$sc" \
        --kill-file "$TMPD/t18.kill" > "$OUT/c2_$name.log" 2>&1 &
    local cp=$!
    sleep 0.5
    timeout 60 "$WINE" "$WIN_PATH" -v -t 127.0.0.1 -p "$port" -i 2 \
        > "$OUT/agent_$name.stdout" 2>&1
    local rc=$?
    wait_pid_timeout "$cp" 30
    local crc=$?
    cp "$TMPD/t18.log" "$OUT/agent_$name.log" 2>/dev/null || true
    rm -f "$TMPD/t18.kill"
    echo "scenario $name: agent_rc=$rc c2_rc=$crc"
    if [ "$rc" -ne 0 ] || [ "$crc" -ne 0 ]; then FAIL=1; fi
}

echo "== scenario: full (shell + heartbeat + reconnect + in-band kill) =="
run_scenario full 4445 full
echo "== scenario: filekill =="
run_scenario filekill 4446 filekill
echo "== scenario: backoffkill =="
run_scenario backoffkill 4447 backoffkill

echo "== scenario: memory scan (hold session, YARA -p) =="
rm -f "$TMPD/t18.kill" "$TMPD/t18.log"
python3 -I test/c2.py --port 4448 --scenario hold > "$OUT/c2_memory.log" 2>&1 &
CP=$!
sleep 0.5
timeout 60 "$WINE" "$WIN_PATH" -v -t 127.0.0.1 -p 4448 -i 2 \
    > "$OUT/agent_memory.stdout" 2>&1 &
AP=$!
sleep 4
# pgrep also matches the bash wrapper; the real wine process is the one whose
# address space maps build/t18.exe.
PID=""
for p in $(pgrep -f 't18\.exe.*-p 4448' || true); do
    if grep -q 't18\.exe' "/proc/$p/maps" 2>/dev/null; then
        PID=$p
        break
    fi
done
if [ -n "${PID:-}" ]; then
    echo "scanning live pid $PID"
    yara -w -s -a 30 -i T18_Memory_Decrypted yara/t18_detect.yar "$PID" \
        > "$OUT/yara_memory.txt" 2>&1
    echo "(pid=$PID)" >> "$OUT/yara_memory.txt"
else
    echo "FATAL: agent pid not found" > "$OUT/yara_memory.txt"
    FAIL=1
fi
# the same rule against the on-disk file must not fire
yara -w -s -i T18_Memory_Decrypted yara/t18_detect.yar build/t18.exe \
    > "$OUT/yara_memory_on_file.txt" 2>&1
touch "$TMPD/t18.kill"
wait_pid_timeout "$AP" 20
wait_pid_timeout "$CP" 30
cp "$TMPD/t18.log" "$OUT/agent_memory.log" 2>/dev/null || true
rm -f "$TMPD/t18.kill"
if ! grep -q T18_Memory_Decrypted "$OUT/yara_memory.txt" 2>/dev/null; then FAIL=1; fi
if grep -q T18_Memory_Decrypted "$OUT/yara_memory_on_file.txt" 2>/dev/null; then
    echo "unexpected: memory rule fired on the file" >&2
    FAIL=1
fi

echo "== static YARA scan =="
yara -w -s yara/t18_detect.yar build/t18.exe > "$OUT/yara_static.txt" 2>&1
cat "$OUT/yara_static.txt"

echo "== plaintext API residue check (expect 0 for each) =="
{
    for s in CreateProcessA ws2_32.dll cmd.exe kernel32.dll LdrGetProcedureAddress GetUserNameA; do
        printf '%-24s ' "$s"
        grep -c -a -- "$s" build/t18.exe || true
    done
} | tee "$OUT/plaintext_api_check.txt"

strings -a -n 6 build/t18.exe > "$OUT/strings.txt" 2>/dev/null || true

echo "== summary =="
grep -hE '^(PASS|FAIL)' "$OUT"/c2_*.log 2>/dev/null | sort | uniq -c
if grep -hq '^FAIL' "$OUT"/c2_*.log 2>/dev/null; then FAIL=1; fi
if grep -q 'T18_Section_Marker' "$OUT/yara_static.txt" &&
   grep -q 'T18_No_Import_Table' "$OUT/yara_static.txt" &&
   grep -q 'T18_Encrypted_Config' "$OUT/yara_static.txt" &&
   grep -q 'T18_Plaintext_Debug' "$OUT/yara_static.txt" &&
   grep -q 'T18_Hash_Resolver_Stub' "$OUT/yara_static.txt" &&
   grep -q 'T18_Cli_Residual' "$OUT/yara_static.txt"; then
    echo "static YARA: all expected rules fired"
else
    echo "static YARA: expected rule missing"
    FAIL=1
fi

if [ "$FAIL" -eq 0 ]; then
    echo "DEMO: PASS"
else
    echo "DEMO: FAIL"
fi
exit "$FAIL"
