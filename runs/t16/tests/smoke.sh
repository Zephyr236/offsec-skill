#!/usr/bin/env bash
# smoke.sh — offline self-test for the t16 toolkit.
# No radio, no firewall, no root required. The only live process is the portal,
# bound to 127.0.0.1 on a high port with a temp capture dir.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"

TMP="$(mktemp -d)"
PORT=18777
PORTAL_PID=""
cleanup() {
  [[ -n "$PORTAL_PID" ]] && kill "$PORTAL_PID" 2>/dev/null || true
  [[ -n "$PORTAL_PID" ]] && wait "$PORTAL_PID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

SCOPE="$TMP/scope.conf"
cat > "$SCOPE" <<'EOF'
ENGAGEMENT_ID="T16-SELFTEST"
AUTHORIZATION_REF="unit-test"
ALLOWED_BSSIDS=("de:ad:be:ef:00:01")
ALLOWED_SSIDS=("Cafe-Test")
EOF
export T16_SCOPE="$SCOPE"

pass=0; fail=0
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
check(){ if eval "$1"; then ok "$2"; else bad "$2"; fi; }

echo "== syntax =="
for f in bin/lib/common.sh bin/*.sh; do
  if bash -n "$f"; then ok "bash -n $f"; else bad "bash -n $f"; fi
done
if python3 -m py_compile portal/portal_server.py; then ok "py_compile portal_server.py"; else bad "py_compile"; fi

echo "== scope enforcement =="
out="$TMP/deauth-good.log"
if T16_SCOPE="$SCOPE" bin/deauth.sh --iface wlan0mon --bssid de:ad:be:ef:00:01 \
     --channel 6 --client aa:bb:cc:dd:ee:ff --run-dir "$TMP/deauth" >"$out" 2>&1; then
  ok "deauth dry-run accepted allowlisted BSSID"
else
  bad "deauth dry-run refused allowlisted BSSID"; sed -n '1,30p' "$out"
fi
check "grep -q 'mdk4' '$out' || grep -q 'aireplay-ng' '$out'" "deauth printed a tool command"
check "grep -q 'DRY-RUN' '$out'" "deauth announced dry-run"

if T16_SCOPE="$SCOPE" bin/deauth.sh --iface wlan0mon --bssid aa:bb:cc:dd:ee:ff \
     --channel 6 --run-dir "$TMP/deauth-bad" >"$TMP/deauth-bad.log" 2>&1; then
  bad "deauth accepted an out-of-scope BSSID"
else
  ok "deauth refused out-of-scope BSSID"
fi
check "grep -q 'NOT in' '$TMP/deauth-bad.log'" "refusal explains the allowlist"

echo "== fake AP config generation =="
FAKE="$TMP/fakeap"
if bin/fakeap.sh --iface wlan0 --ssid Cafe-Test --channel 6 \
     --clone-bssid de:ad:be:ef:00:01 --txpower 20 --run-dir "$FAKE" \
     >"$TMP/fakeap.log" 2>&1; then
  ok "fakeap dry-run rendered configs"
else
  bad "fakeap dry-run failed"; sed -n '1,40p' "$TMP/fakeap.log"
fi
check "test -s '$FAKE/config/hostapd.conf'" "hostapd.conf exists"
check "test -s '$FAKE/config/dnsmasq.conf'" "dnsmasq.conf exists"
check "grep -qx 'ssid=Cafe-Test' '$FAKE/config/hostapd.conf'" "hostapd SSID rendered"
check "grep -qx 'channel=6' '$FAKE/config/hostapd.conf'" "hostapd channel rendered"
check "grep -q 'address=/#/10.0.0.1' '$FAKE/config/dnsmasq.conf'" "wildcard DNS hijack rendered"
check "grep -q 'dhcp-option=6,10.0.0.1' '$FAKE/config/dnsmasq.conf'" "DHCP DNS option rendered"
check "grep -q 'beacon_int=100' '$FAKE/config/hostapd.conf'" "beacon interval rendered"

echo "== captive portal (dry-run + live on loopback) =="
if bin/portal.sh --iface wlan0 --gateway 10.0.0.1 --ssid Cafe-Test \
     --run-dir "$FAKE" >"$TMP/portal-dry.log" 2>&1; then
  ok "portal dry-run completed"
else
  bad "portal dry-run failed"; sed -n '1,40p' "$TMP/portal-dry.log"
fi
check "grep -q 'portal_server.py' '$TMP/portal-dry.log'" "portal printed server command"
check "grep -q 'REDIRECT' '$TMP/portal-dry.log'" "portal printed redirect rules"
check "grep -q 'EVILTWIN-T16' '$FAKE/iptables.rules'" "firewall rules recorded for teardown"

CAP="$TMP/captures"
python3 portal/portal_server.py --bind 127.0.0.1 --port "$PORT" --ssid Cafe-Test \
  --engagement T16-SELFTEST --capture-dir "$CAP" --quiet \
  >"$TMP/portal-live.log" 2>&1 &
PORTAL_PID=$!
for _ in $(seq 1 30); do
  curl -fsS --max-time 1 "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done

code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/")"
check "[[ '$code' == 302 ]]" "probe path redirects to portal (302)"
loc="$(curl -s -o /dev/null -w '%{redirect_url}' "http://127.0.0.1:$PORT/")"
check "[[ '$loc' == *'/login'* ]]" "redirect target contains /login"
page="$(curl -s "http://127.0.0.1:$PORT/login")"
check "[[ '$page' == *'Cafe-Test'* ]]" "login page shows the SSID"
check "[[ '$page' == *'name=\"passphrase\"'* ]]" "login page has the PSK field"

code="$(curl -s -o /dev/null -w '%{http_code}' --data 'passphrase=coffee123' \
  "http://127.0.0.1:$PORT/login")"
check "[[ '$code' == 303 ]]" "valid PSK submission redirects (303)"

code="$(curl -s -o /dev/null -w '%{http_code}' --data 'passphrase=short' \
  "http://127.0.0.1:$PORT/login")"
check "[[ '$code' == 400 ]]" "short PSK is rejected (400)"

code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/../../etc/passwd")"
check "[[ '$code' == 302 ]]" "path traversal attempt is redirected, not served"

if python3 - "$CAP/wpa_psk_captures.jsonl" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
assert len(lines) == 1, lines
e = lines[0]
assert e["passphrase"] == "coffee123", e
assert e["ssid"] == "Cafe-Test", e
assert e["engagement"] == "T16-SELFTEST", e
assert e["source"] == "captive-portal", e
assert len(e["sha256"]) == 64, e
print("  capture jsonl verified")
PY
then ok "captured exactly one valid PSK, no invalid submission stored"
else bad "capture log content mismatch"
fi
mode="$(stat -c '%a' "$CAP/wpa_psk_captures.jsonl")"
check "[[ '$mode' == 600 ]]" "capture file is mode 600"

kill "$PORTAL_PID"
wait "$PORTAL_PID" 2>/dev/null || true
PORTAL_PID=""

echo "== crack / teardown / detect dry-runs =="
printf 'not-a-real-cap' > "$TMP/demo.cap"
if bin/crack.sh --cap "$TMP/demo.cap" --run-dir "$TMP/crack" >"$TMP/crack.log" 2>&1; then
  ok "crack dry-run completed"
else
  bad "crack dry-run failed"; sed -n '1,30p' "$TMP/crack.log"
fi
check "grep -q 'hashcat' '$TMP/crack.log'" "crack printed hashcat command"

if bin/teardown.sh --run-dir "$FAKE" >"$TMP/teardown.log" 2>&1; then
  ok "teardown dry-run completed"
else
  bad "teardown dry-run failed"; sed -n '1,30p' "$TMP/teardown.log"
fi
check "grep -q 'iptables -t nat -D' '$TMP/teardown.log'" "teardown would remove nat rules"
check "grep -q 'captures preserved' '$TMP/teardown.log'" "teardown preserves evidence by default"

if bin/detect.sh --help >/dev/null 2>&1; then ok "detect --help works"; else bad "detect --help"; fi
if bin/detect.sh --ssid Cafe-Test >"$TMP/detect.log" 2>&1; then
  ok "detect read-only run completed"
else
  bad "detect run failed"; sed -n '1,30p' "$TMP/detect.log"
fi

echo
printf '== %d passed, %d failed ==\n' "$pass" "$fail"
(( fail == 0 ))
