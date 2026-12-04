#!/usr/bin/env bash
# teardown.sh — stop the portal/hostapd/dnsmasq, remove tagged firewall rules,
# restore the wireless interface (MAC, mode, IP) and system services.
# Default: DRY-RUN. Pass --go to actually clean up.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

USAGE='Usage: teardown.sh [options]

  --run-dir DIR       run directory to tear down (default: runs/current)
  --iface IFACE       override the interface recorded in meta.env
  --purge-captures    delete captures/ with the run (default: keep evidence)
  --restore-nm        restart NetworkManager after restoring the interface
  --go                execute (default: dry-run)
  -h, --help          this text'

RUN_DIR_ARG=""; IFACE_OVERRIDE=""; PURGE=0; RESTORE_NM=0
while (( $# )); do
  case "$1" in
    --run-dir)        RUN_DIR_ARG="${2:?}"; shift 2 ;;
    --iface)          IFACE_OVERRIDE="${2:?}"; shift 2 ;;
    --purge-captures) PURGE=1; shift ;;
    --restore-nm)     RESTORE_NM=1; shift ;;
    --go)             set_go; shift ;;
    --dry-run)        set_dry; shift ;;
    -h|--help)        printf '%s\n' "$USAGE"; exit 0 ;;
    *)                usage_die 2 "unknown argument: $1"$'\n\n'"$USAGE" ;;
  esac
done

if [[ -n "$RUN_DIR_ARG" ]]; then
  RUN_DIR="$RUN_DIR_ARG"
elif [[ -L "$RUNS_DIR/current" ]]; then
  RUN_DIR="$(readlink -f "$RUNS_DIR/current")"
else
  RUN_DIR="$(ls -dt "$RUNS_DIR"/*/ 2>/dev/null | head -n1 || true)"
fi
[[ -n "${RUN_DIR:-}" && -d "$RUN_DIR" ]] || die "no run directory found — pass --run-dir"
RUN_DIR="$(cd "$RUN_DIR" && pwd)"

mode_banner
require_root
log "teardown run dir: $RUN_DIR"

META="$RUN_DIR/meta.env"
SAVED_IFACE=""; SAVED_MAC=""; SAVED_TYPE=""
FAKEAP_IFACE=""; FAKEAP_GW=""; RESTORE_RESOLVED=0
if [[ -f "$META" ]]; then
  # shellcheck disable=SC1090
  source "$META"
else
  warn "no meta.env in run dir; interface restore will be skipped."
fi
IFACE="${IFACE_OVERRIDE:-${SAVED_IFACE:-${FAKEAP_IFACE:-}}}"
GW="${FAKEAP_GW:-}"

pid_belongs() { # pid_belongs <pid> <substring>
  local pid="$1" needle="$2"
  [[ -r "/proc/$pid/cmdline" ]] || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q -- "$needle"
}

stop_pidfile() { # stop_pidfile <label> <pidfile> <cmdline-needle>
  local label="$1" pidfile="$2" needle="$3" pid
  if [[ ! -f "$pidfile" ]]; then
    log "$label: no pid file"
    return 0
  fi
  pid="$(cat "$pidfile" 2>/dev/null || true)"
  if ! [[ "$pid" =~ ^[0-9]+$ ]] || ! kill -0 "$pid" 2>/dev/null; then
    log "$label: not running (stale pid ${pid:-?})"
    return 0
  fi
  if ! pid_belongs "$pid" "$needle"; then
    warn "$label: pid $pid does not look like ours (cmdline mismatch) — skipping"
    return 0
  fi
  if is_dry; then
    printf '  %s$%s kill -TERM %s   # %s\n' "$C_DIM" "$C_RST" "$pid" "$label" >&2
    return 0
  fi
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 20); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.25
  done
  if kill -0 "$pid" 2>/dev/null; then
    warn "$label: still alive after TERM; sending KILL"
    kill -KILL "$pid" 2>/dev/null || true
  fi
  ok "$label stopped (pid $pid)"
}

# ---------- processes ----------
stop_pidfile "portal"  "$RUN_DIR/portal.pid"  "portal_server.py"
stop_pidfile "hostapd" "$RUN_DIR/hostapd.pid" "hostapd"
stop_pidfile "dnsmasq" "$RUN_DIR/dnsmasq.pid" "dnsmasq"
# Leftover monitor-mode helpers from the toolkit's own logs are not processes.

# ---------- firewall ----------
RULES="$RUN_DIR/iptables.rules"
if [[ -f "$RULES" ]]; then
  printf '%sRemoving tagged firewall rules:%s\n' "$C_CYN" "$C_RST" >&2
  while IFS=$'\t' read -r table chain spec; do
    [[ -n "${table:-}" && -n "${chain:-}" && -n "${spec:-}" ]] || continue
    read -ra args <<< "$spec"
    if is_dry; then
      printf '  %s$%s iptables -t %s -D %s' "$C_DIM" "$C_RST" "$table" "$chain" >&2
      printf ' %q' "${args[@]}" >&2
      printf '\n' >&2
      continue
    fi
    n=0
    while (( n < 10 )); do
      iptables -t "$table" -D "$chain" "${args[@]}" 2>/dev/null || break
      n=$((n+1))
    done
    if (( n > 0 )); then ok "removed $n x $table/$chain rule"; fi
  done < "$RULES"
else
  log "no iptables.rules in run dir"
fi

if ! is_dry && command -v iptables-save >/dev/null 2>&1; then
  if iptables-save 2>/dev/null | grep -q "$TAG"; then
    warn "tagged rules still present — inspect with:"
    printf '       iptables-save | grep %s\n' "$TAG" >&2
  else
    ok "no $TAG rules remain"
  fi
fi

# ---------- interface restore ----------
if [[ -n "$IFACE" ]] && command -v ip >/dev/null 2>&1 && ip link show dev "$IFACE" >/dev/null 2>&1; then
  printf '%sRestoring interface %s:%s\n' "$C_CYN" "$IFACE" "$C_RST" >&2
  if [[ -n "$GW" ]]; then
    if is_dry; then
      run_cmd ip addr del "$GW/24" dev "$IFACE"
    elif ip -o addr show dev "$IFACE" 2>/dev/null | grep -qw "${GW}/24"; then
      run_cmd ip addr del "$GW/24" dev "$IFACE"
    else
      log "address $GW/24 not present on $IFACE"
    fi
  fi

  cur_type=""
  command -v iw >/dev/null 2>&1 && \
    cur_type="$(iw dev "$IFACE" info 2>/dev/null | sed -n 's/^[[:space:]]*type \([A-Za-z_]*\).*/\1/p' | head -n1 || true)"

  if [[ -n "${SAVED_TYPE:-}" && "$cur_type" != "$SAVED_TYPE" ]]; then
    check_cmd iw
    log "restoring link type: ${cur_type:-?} -> $SAVED_TYPE"
    run_cmd ip link set dev "$IFACE" down
    run_cmd iw dev "$IFACE" set type "$SAVED_TYPE"
    run_cmd ip link set dev "$IFACE" up
  fi

  if [[ -n "${SAVED_MAC:-}" ]]; then
    cur_mac="$(ip -o link show dev "$IFACE" 2>/dev/null | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p' | head -n1 || true)"
    if [[ "$(norm_mac "$cur_mac")" != "$(norm_mac "$SAVED_MAC")" ]]; then
      log "restoring MAC: ${cur_mac:-?} -> $SAVED_MAC"
      run_cmd ip link set dev "$IFACE" down
      run_cmd ip link set dev "$IFACE" address "$SAVED_MAC"
      run_cmd ip link set dev "$IFACE" up
    else
      log "MAC already matches original ($SAVED_MAC)"
    fi
  fi
else
  warn "interface '${IFACE:-<unknown>}' unavailable; skipped MAC/type/IP restore."
fi

# ---------- services ----------
if [[ "${RESTORE_RESOLVED:-0}" == "1" ]]; then
  check_cmd systemctl
  run_cmd systemctl start systemd-resolved
fi
if (( RESTORE_NM )); then
  check_cmd systemctl
  if command -v nmcli >/dev/null 2>&1 && [[ -n "$IFACE" ]]; then
    run_cmd nmcli dev set "$IFACE" managed yes || warn "could not re-enable NetworkManager management for $IFACE"
  fi
  run_cmd systemctl restart NetworkManager
fi

# ---------- captures ----------
if [[ -d "$RUN_DIR/captures" ]]; then
  if (( PURGE )); then
    warn "purging captured credentials (explicit --purge-captures)"
    run_cmd rm -rf "$RUN_DIR/captures"
  else
    ok "captures preserved: $RUN_DIR/captures"
  fi
fi

if [[ -L "$RUNS_DIR/current" && "$(readlink -f "$RUNS_DIR/current")" == "$RUN_DIR" ]]; then
  run_cmd rm -f "$RUNS_DIR/current"
fi

ok "teardown complete for $RUN_DIR"
log "logs kept in $RUN_DIR"
