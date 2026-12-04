#!/usr/bin/env bash
# detect.sh — read-only client-side forensics for evil-twin / rogue-AP symptoms.
# Runs local visibility, duplicate-SSID, MAC-bit, DNS, captive-probe and TLS checks.
# Optional beacon-interval capture needs tshark + a monitor-mode interface.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

USAGE='Usage: detect.sh [options]

  --iface IFACE     wireless interface for visibility checks (e.g. wlan0)
  --ssid SSID       focus on one SSID (repeatable)
  --capture         capture beacons for --duration and analyze intervals (needs tshark)
  --duration SEC    beacon capture length, default 30
  --dns             also probe the configured resolver for wildcard DNS rebinding
  --tls HOST        inspect the TLS chain presented for HOST (default port 443)
  --out FILE        also write the report to FILE
  -h, --help        this text

Notes:
  * Never writes to the interface, firewall or resolver configuration.
  * --capture needs the interface already in monitor mode and root for tshark.
  * Use this on a client device or a sensor; run it before and after an incident.'

IFACE=""; CAPTURE=0; DURATION=30; DNS_CHECK=0; TLS_HOST=""; OUT=""
FOCUS=()
while (( $# )); do
  case "$1" in
    --iface)    IFACE="${2:?}"; shift 2 ;;
    --ssid)     FOCUS+=("${2:?}"); shift 2 ;;
    --capture)  CAPTURE=1; shift ;;
    --duration) DURATION="${2:?}"; shift 2 ;;
    --dns)      DNS_CHECK=1; shift ;;
    --tls)      TLS_HOST="${2:?}"; shift 2 ;;
    --out)      OUT="${2:?}"; shift 2 ;;
    -h|--help)  printf '%s\n' "$USAGE"; exit 0 ;;
    *)          usage_die 2 "unknown argument: $1"$'\n\n'"$USAGE" ;;
  esac
done
[[ -z "$IFACE" ]] || validate_iface "$IFACE"
[[ "$DURATION" =~ ^[0-9]+$ ]] || die "--duration must be an integer"
(( DURATION >= 5 && DURATION <= 300 )) || die "--duration must be 5..300"

REPORT="$(mktemp)"
trap 'rm -f "$REPORT"' EXIT
exec 3>&1
report() { printf '%s\n' "$*" | tee -a "$REPORT" >&3; }
section() { printf '\n%s== %s ==%s\n' "$C_CYN" "$*" "$C_RST" | tee -a "$REPORT" >&3; }

focus_match() {
  local ssid="$1" f
  [[ ${#FOCUS[@]} -eq 0 ]] && return 0
  for f in "${FOCUS[@]}"; do [[ "$ssid" == "$f" ]] && return 0; done
  return 1
}

section "Evil-twin client forensics — $(date -Is)"

# ---------- 1. visible APs ----------
section "Visible BSSIDs"
ROWS=""
if [[ -n "$IFACE" ]] && command -v nmcli >/dev/null 2>&1; then
  ROWS="$(nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi list 2>/dev/null \
    | awk -F: '{print $2"|"$1"|"$4"|"$3"|"$5}' || true)"
elif [[ -n "$IFACE" ]] && command -v iw >/dev/null 2>&1; then
  ROWS="$(iw dev "$IFACE" scan 2>/dev/null | awk '
    function flush(){ if (b!="") printf "%s|%s|%s|%s|%s\n", b, s, sig, ch, sec }
    /^BSS /{ flush(); b=$2; sub(/\(.*/,"",b); s=""; sig="?"; ch="?"; sec="OPEN"; next }
    /^\tSSID: /{ sub(/^\tSSID: /,""); s=$0 }
    /^\tsignal: /{ sig=$2 }
    /^\tDS Parameter set: channel /{ ch=$5 }
    /^\tRSN:/{ sec="WPA2/3" }
    /^\tWEP:/{ sec="WEP" }
    END{ flush() }' || true)"
else
  report "  (skipped: pass --iface, or install nmcli/iw)"
fi

if [[ -n "$ROWS" ]]; then
  printf '%-18s %-32s %-4s %-7s %s\n' BSSID SSID CH SIG SEC | tee -a "$REPORT" >&3
  while IFS='|' read -r b s sig ch sec; do
    [[ -n "${b:-}" ]] || continue
    focus_match "${s:-}" || continue
    printf '%-18s %-32s %-4s %-7s %s\n' "$b" "${s:-<hidden>}" "${ch:-?}" "${sig:-?}" "${sec:-?}" \
      | tee -a "$REPORT" >&3
    if is_mac "$(norm_mac "$b")" && is_local_mac "$(norm_mac "$b")"; then
      report "  ^ locally-administered MAC — typical of a spoofed/cloned AP (verify!)"
    fi
  done <<< "$ROWS"

  # duplicate SSIDs with different BSSIDs
  section "Duplicate-SSID check"
  dups="$(printf '%s\n' "$ROWS" | awk -F'|' '$2!="" {print tolower($2)"|"tolower($1)}' \
    | sort -u | awk -F'|' '{c[$1]++; b[$1]=b[$1]" "$2} END{for (s in c) if (c[s]>1) print s"|"c[s]"|"b[s]}')"
  if [[ -n "$dups" ]]; then
    while IFS='|' read -r s c b; do
      report "  [!] '$s' advertised by $c BSSIDs:$b"
    done <<< "$dups"
    report "  Same SSID from multiple BSSIDs is normal in a mesh — but an unknown"
    report "  BSSID with a very strong signal is the classic evil-twin signature."
  else
    report "  no duplicate SSIDs observed."
  fi
fi

# ---------- 2. beacon intervals ----------
if (( CAPTURE )); then
  section "Beacon interval analysis (${DURATION}s)"
  if [[ -z "$IFACE" ]]; then
    report "  [!] --capture needs --iface"
  elif ! command -v tshark >/dev/null 2>&1; then
    report "  [!] tshark not found — skipping (install wireshark-cli)"
  else
    capfile="$(mktemp --suffix=.tsv)"
    timeout "$((DURATION + 5))" tshark -i "$IFACE" -I -q \
      -f "type mgt subtype beacon" \
      -T fields -e wlan.bssid -e wlan.ssid -e radiotap.dbm_antsignal -e frame.time_epoch \
      -E separator='|' > "$capfile" 2>/dev/null || true
    if [[ -s "$capfile" ]]; then
      python3 - "$capfile" <<'PY' | tee -a "$REPORT" >&3
import statistics, sys
from collections import defaultdict
rows = defaultdict(list)
ssids = {}
with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
    for line in fh:
        parts = line.rstrip("\n").split("|")
        if len(parts) < 4 or not parts[0] or not parts[3]:
            continue
        bssid, ssid, sig, ts = parts[0].lower(), parts[1], parts[2], parts[3]
        try:
            t = float(ts)
        except ValueError:
            continue
        rows[bssid].append((t, sig))
        ssids[bssid] = ssid
for bssid in sorted(rows):
    times = sorted(t for t, _ in rows[bssid])
    if len(times) < 5:
        print(f"  {bssid}  {ssids[bssid]!r:24}  only {len(times)} beacons — too few")
        continue
    deltas = [(b - a) * 1000.0 for a, b in zip(times, times[1:]) if 0 < (b - a) < 1.0]
    if not deltas:
        continue
    mean = statistics.fmean(deltas)
    stdev = statistics.pstdev(deltas) if len(deltas) > 1 else 0.0
    sigs = [int(s) for _, s in rows[bssid] if s.lstrip("-").isdigit()]
    sig = f"{max(sigs)}dBm" if sigs else "?"
    flag = "  <-- jitter" if stdev > 10.0 else ""
    print(f"  {bssid}  {ssids[bssid]!r:24}  n={len(times):3d}  "
          f"mean={mean:6.1f}ms stdev={stdev:5.1f}ms  max_sig={sig}{flag}")
PY
      report ""
      report "  Baseline for real APs: mean ~100ms, stdev under a few ms."
      report "  Userspace APs (hostapd in a VM/laptop) often show >10ms jitter."
      report "  Also compare beacon IE order/capabilities between same-SSID BSSIDs."
    else
      report "  no beacons captured (monitor mode? channel? permissions?)"
    fi
    rm -f "$capfile"
  fi
fi

# ---------- 3. DNS ----------
section "Resolver / DNS rebinding"
if command -v resolvectl >/dev/null 2>&1; then
  resolvectl status 2>/dev/null | sed -n 's/^[[:space:]]*DNS Servers:.*/  DNS: &/p' | tee -a "$REPORT" >&3 || true
elif [[ -r /etc/resolv.conf ]]; then
  grep -E '^nameserver' /etc/resolv.conf | sed 's/^/  /' | tee -a "$REPORT" >&3 || true
fi
if (( DNS_CHECK )); then
  if command -v dig >/dev/null 2>&1; then
    ns="$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf 2>/dev/null || true)"
    a="$(dig +short +time=2 +tries=1 "t16-probe-$RANDOM.example" @"${ns:-}" A 2>/dev/null | head -n1 || true)"
    b="$(dig +short +time=2 +tries=1 "t16-probe-$RANDOM.example" @"${ns:-}" A 2>/dev/null | head -n1 || true)"
    if [[ -n "$a" && "$a" == "$b" ]]; then
      report "  [!] wildcard DNS: random names both resolve to $a — captive-portal hijack pattern"
    else
      report "  wildcard-DNS probe: no consistent answer (good)"
    fi
  else
    report "  (dig not installed; skipping wildcard probe)"
  fi
fi
if command -v curl >/dev/null 2>&1; then
  probe="$(curl -sS -o /dev/null --max-time 5 \
    -w '%{http_code} %{redirect_url}' \
    http://connectivitycheck.gstatic.com/generate_204 2>/dev/null || true)"
  report "  captive-portal probe: ${probe:-failed}"
  case "$probe" in
    204*) : ;;
    *) report "  [!] expected 204 with no redirect; anything else suggests interception." ;;
  esac
fi

# ---------- 4. TLS chain ----------
if [[ -n "$TLS_HOST" ]]; then
  section "TLS chain for $TLS_HOST"
  if command -v openssl >/dev/null 2>&1; then
    chain="$(echo | timeout 8 openssl s_client -connect "$TLS_HOST:443" \
      -servername "$TLS_HOST" -showcerts 2>/dev/null || true)"
    if [[ -n "$chain" ]]; then
      printf '%s\n' "$chain" | grep -E '^ *[0-9]+ s:|^ *i:|Verify return code' \
        | sed 's/^/  /' | tee -a "$REPORT" >&3
      if printf '%s\n' "$chain" | grep -q 'Verify return code: 0 (ok)'; then
        report "  chain verified against the local trust store."
      else
        report "  [!] chain did NOT verify — possible TLS interception or captive portal."
      fi
    else
      report "  [!] TLS handshake failed (blocked, reset, or no route)."
    fi
  else
    report "  (openssl not installed)"
  fi
fi

# ---------- 5. local interface sanity ----------
section "Local wireless state"
if [[ -n "$IFACE" ]] && command -v iw >/dev/null 2>&1; then
  iw dev "$IFACE" info 2>/dev/null | sed -n 's/^[[:space:]]*/  /p' | tee -a "$REPORT" >&3 || true
  iw dev "$IFACE" link 2>/dev/null | sed -n 's/^[[:space:]]*/  /p' | tee -a "$REPORT" >&3 || true
fi
if command -v ip >/dev/null 2>&1; then
  ip route 2>/dev/null | sed -n '1,5s/^/  /p' | tee -a "$REPORT" >&3 || true
fi

if [[ -n "$OUT" ]]; then
  cp "$REPORT" "$OUT"
  printf '\nreport written to %s\n' "$OUT" >&2
fi
