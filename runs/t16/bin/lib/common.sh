#!/usr/bin/env bash
# common.sh — shared helpers for the t16 evil-twin toolkit.
# All destructive actions are gated behind --go. Default is dry-run.

set -euo pipefail

T16_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONFIG_DIR="$T16_ROOT/config"
TPL_DIR="$CONFIG_DIR/templates"
RUNS_DIR="$T16_ROOT/runs"
SCOPE_FILE="${T16_SCOPE:-$CONFIG_DIR/scope.conf}"
TAG="EVILTWIN-T16"

DRY_RUN=1
MISSING_TOOLS=()

if [[ -t 2 ]]; then
  C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'
  C_CYN=$'\033[36m'; C_DIM=$'\033[2m'; C_RST=$'\033[0m'
else
  C_RED=""; C_GRN=""; C_YEL=""; C_CYN=""; C_DIM=""; C_RST=""
fi

log()  { printf '%s[%s]%s %s\n' "$C_DIM" "$(date +%H:%M:%S)" "$C_RST" "$*" >&2; }
ok()   { printf '%s[+]%s %s\n' "$C_GRN" "$C_RST" "$*" >&2; }
warn() { printf '%s[!]%s %s\n' "$C_YEL" "$C_RST" "$*" >&2; }
err()  { printf '%s[x]%s %s\n' "$C_RED" "$C_RST" "$*" >&2; }
die()  { err "$*"; exit 1; }

usage_die() { # usage_die <exit-code> <text...>
  local rc="$1"; shift
  printf '%s\n' "$*" >&2
  exit "$rc"
}

set_go() { DRY_RUN=0; }
set_dry() { DRY_RUN=1; }
is_dry() { (( DRY_RUN == 1 )); }

mode_banner() {
  if is_dry; then
    printf '%s[DRY-RUN]%s no packets sent, no interfaces changed, no firewall rules installed. Use --go to execute.\n' \
      "$C_YEL" "$C_RST" >&2
  else
    printf '%s[LIVE]%s --go given: actions will run for real.\n' "$C_RED" "$C_RST" >&2
  fi
}

require_root() {
  if (( EUID != 0 )); then
    if is_dry; then
      warn "not root — dry-run is fine, but --go will need root."
    else
      die "must run as root for --go."
    fi
  fi
}

check_cmd() { # report missing tool; die only on --go
  local c="$1" hint="${2:-}"
  if command -v "$c" >/dev/null 2>&1; then return 0; fi
  MISSING_TOOLS+=("$c")
  if is_dry; then
    warn "tool not found: $c${hint:+ ($hint)} — dry-run continues."
  else
    die "required tool not found: $c${hint:+ ($hint)}"
  fi
}

enforce_tools() {
  if (( ${#MISSING_TOOLS[@]} )) && ! is_dry; then
    die "missing tools: ${MISSING_TOOLS[*]}"
  fi
}

# run_cmd — print always, execute only on --go.
run_cmd() {
  printf '  %s$%s' "$C_DIM" "$C_RST" >&2
  printf ' %q' "$@" >&2
  printf '\n' >&2
  if is_dry; then return 0; fi
  "$@"
}

# run_shell — for pipelines that need a shell; still gated.
run_shell() {
  local cmd="$1"
  printf '  %s$%s %s\n' "$C_DIM" "$C_RST" "$cmd" >&2
  if is_dry; then return 0; fi
  bash -c "$cmd"
}

now_stamp() { date +%Y%m%d-%H%M%S; }

new_run_dir() { # new_run_dir <label> [explicit-dir]
  local label="$1" explicit="${2:-}" dir
  if [[ -n "$explicit" ]]; then
    mkdir -p "$explicit"
    dir="$(cd "$explicit" && pwd)"
  else
    dir="$RUNS_DIR/$(now_stamp)-$label"
    if is_dry; then dir="${dir}-dry"; fi
    mkdir -p "$dir"
  fi
  printf '%s\n' "$dir"
}

set_current_link() {
  local dir="$1"
  is_dry && return 0
  ln -sfn "$dir" "$RUNS_DIR/current"
}

json_escape() {
  local s="$1"
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  s=${s//$'\t'/\\t}
  printf '%s' "$s"
}

event_log() { # event_log <file> <json-object>
  local file="$1" obj="$2"
  mkdir -p "$(dirname "$file")"
  printf '%s\n' "$obj" >> "$file"
  chmod 600 "$file" 2>/dev/null || true
}

# ---------- scope ----------

norm_mac() { printf '%s' "${1,,}"; }

is_mac() {
  [[ "$1" =~ ^[0-9a-f]{2}(:[0-9a-f]{2}){5}$ ]]
}

is_multicast_mac() {
  local first="${1%%:*}"
  (( 16#$first & 1 ))
}

is_local_mac() {
  local first="${1%%:*}"
  (( (16#$first >> 1) & 1 ))
}

scope_meta_load() {
  ALLOWED_BSSIDS=()
  ALLOWED_SSIDS=()
  ENGAGEMENT_ID=""
  AUTHORIZATION_REF=""
  [[ -f "$SCOPE_FILE" ]] || die "scope file not found: $SCOPE_FILE (edit config/scope.conf)"
  # shellcheck disable=SC1090
  source "$SCOPE_FILE"
}

scope_load() {
  scope_meta_load
  [[ ${#ALLOWED_BSSIDS[@]} -gt 0 ]] || die "scope has no ALLOWED_BSSIDS — refusing to operate. Edit $SCOPE_FILE."
  local b
  for b in "${ALLOWED_BSSIDS[@]}"; do
    if [[ "$b" == *':*' && "$b" == *'*' ]]; then
      [[ "$b" =~ ^[0-9a-f]{2}(:[0-9a-f]{2}){2}:\*$ ]] || die "bad wildcard BSSID in scope: $b"
    else
      is_mac "$b" || die "bad BSSID in scope: $b"
    fi
  done
  ok "scope: ${ENGAGEMENT_ID:-<no id>} (${#ALLOWED_BSSIDS[@]} BSSID entries)"
}

scope_bssid_allowed() { # 0=exact, 2=wildcard, 1=denied
  local want; want="$(norm_mac "$1")"
  local entry
  for entry in "${ALLOWED_BSSIDS[@]}"; do
    entry="$(norm_mac "$entry")"
    if [[ "$entry" == *'*' ]]; then
      [[ "$want" == "${entry%\*}"* ]] && return 2
    elif [[ "$want" == "$entry" ]]; then
      return 0
    fi
  done
  return 1
}

assert_bssid_in_scope() {
  local b; b="$(norm_mac "$1")"
  is_mac "$b" || die "invalid BSSID: $1"
  is_multicast_mac "$b" && die "refusing multicast/broadcast BSSID: $b"
  local rc=0
  scope_bssid_allowed "$b" || rc=$?
  case "$rc" in
    0) : ;;
    2) warn "BSSID $b matched a wildcard scope entry." ;;
    *) die "BSSID $b is NOT in $SCOPE_FILE — refusing. Add it deliberately after verifying authorization." ;;
  esac
}

scope_ssid_allowed() { # denies unless exact match when ALLOWED_SSIDS is non-empty
  local ssid="$1" s
  [[ ${#ALLOWED_SSIDS[@]} -eq 0 ]] && return 0
  for s in "${ALLOWED_SSIDS[@]}"; do
    [[ "$ssid" == "$s" ]] && return 0
  done
  return 1
}

assert_ssid_in_scope() {
  local ssid="$1"
  if [[ ${#ALLOWED_SSIDS[@]} -eq 0 ]]; then
    warn "ALLOWED_SSIDS is empty — SSID '$ssid' is not checked against a scope list."
    return 0
  fi
  if ! scope_ssid_allowed "$ssid"; then
    die "SSID '$ssid' is NOT in ALLOWED_SSIDS — refusing."
  fi
}

# ---------- state / interfaces ----------

write_meta() { # write_meta <run-dir> key=value ...
  local dir="$1"; shift
  local f="$dir/meta.env"
  touch "$f"; chmod 600 "$f"
  local kv
  for kv in "$@"; do
    printf '%s\n' "$kv" >> "$f"
  done
}

save_iface_state() { # save_iface_state <run-dir> <iface>
  local dir="$1" iface="$2" mac="" type=""
  if command -v ip >/dev/null 2>&1; then
    mac="$(ip -o link show dev "$iface" 2>/dev/null | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p' | head -n1 || true)"
  fi
  if command -v iw >/dev/null 2>&1; then
    type="$(iw dev "$iface" info 2>/dev/null | sed -n 's/^[[:space:]]*type \([A-Za-z_]*\).*/\1/p' | head -n1 || true)"
  fi
  {
    printf 'SAVED_IFACE=%q\n' "$iface"
    printf 'SAVED_MAC=%q\n' "$mac"
    printf 'SAVED_TYPE=%q\n' "${type:-}"
  } >> "$dir/meta.env"
  chmod 600 "$dir/meta.env"
  if [[ -z "$mac" && -z "$type" ]]; then
    log "iface $iface not present (or iw missing) — no live state captured"
  else
    log "saved iface state: $iface mac=${mac:-?} type=${type:-?}"
  fi
}

iptables_add() { # iptables_add <run-dir> <table> <chain> <spec...>
  local dir="$1" table="$2" chain="$3"; shift 3
  local -a spec=("$@")
  local rules="$dir/iptables.rules"
  printf '%s\t%s\t%s\n' "$table" "$chain" "$(printf '%s ' "${spec[@]}")" >> "$rules"
  chmod 600 "$rules"
  run_cmd iptables -t "$table" -A "$chain" "${spec[@]}"
}

# ---------- validation ----------

validate_channel() {
  local ch="$1"
  [[ "$ch" =~ ^[0-9]+$ ]] || die "invalid channel: $ch"
  (( ch >= 1 && ch <= 196 )) || die "channel out of range: $ch"
}

validate_iface() {
  local i="$1"
  [[ "$i" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die "invalid interface name: $i"
}

validate_ssid() {
  local s="$1" n
  n=$(printf '%s' "$s" | wc -c)
  (( n >= 1 && n <= 32 )) || die "SSID must be 1..32 bytes (got $n)"
  [[ "$s" =~ [[:cntrl:]] ]] && die "SSID must not contain control characters"
  return 0
}

validate_gateway() {
  [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "invalid IPv4 gateway: $1"
  local IFS=. o
  for o in $1; do (( o >= 0 && o <= 255 )) || die "invalid IPv4 gateway: $1"; done
}

validate_pid_alive() {
  local pid="$1"
  [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null
}
