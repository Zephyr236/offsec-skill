#!/usr/bin/env bash
# crack.sh — offline WPA/WPA2 cracking wrapper (hashcat -m 22000) with a demo wordlist.
# Default: DRY-RUN. Only the conversion/attack command is printed until --go.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

USAGE='Usage: crack.sh --cap FILE [options]

  --cap FILE          .cap/.pcapng capture (or an existing .22000 hash file)
  --wordlist FILE     dictionary, default wordlists/sample-top.txt
  --mask MASK         mask attack instead of dictionary, e.g. "?d?d?d?d?d?d?d?d"
  --rules             add best64.rule to the dictionary attack
  --hashcat BIN       hashcat binary, default hashcat
  --show              show already-cracked hashes from the potfile, then exit
  --run-dir DIR       reuse a run directory
  --go                execute (default: dry-run)
  -h, --help          this text

Examples:
  bin/crack.sh --cap runs/20261203-120000-portal/captures/handshake.cap
  sudo bin/crack.sh --cap capture.cap --wordlist wordlists/sample-top.txt --go
  sudo bin/crack.sh --cap capture.cap --mask "?d?d?d?d?d?d?d?d" --go'

CAP=""; WORDLIST="$T16_ROOT/wordlists/sample-top.txt"; MASK=""
USE_RULES=0; HASHCAT_BIN="hashcat"; SHOW=0; RUN_DIR_ARG=""

while (( $# )); do
  case "$1" in
    --cap)       CAP="${2:?}"; shift 2 ;;
    --wordlist)  WORDLIST="${2:?}"; shift 2 ;;
    --mask)      MASK="${2:?}"; shift 2 ;;
    --rules)     USE_RULES=1; shift ;;
    --hashcat)   HASHCAT_BIN="${2:?}"; shift 2 ;;
    --show)      SHOW=1; shift ;;
    --run-dir)   RUN_DIR_ARG="${2:?}"; shift 2 ;;
    --go)        set_go; shift ;;
    --dry-run)   set_dry; shift ;;
    -h|--help)   printf '%s\n' "$USAGE"; exit 0 ;;
    *)           usage_die 2 "unknown argument: $1"$'\n\n'"$USAGE" ;;
  esac
done

[[ -n "$CAP" ]] || usage_die 2 "missing --cap"$'\n\n'"$USAGE"
[[ -f "$CAP" ]] || die "capture not found: $CAP"
[[ -n "$MASK" || -f "$WORDLIST" ]] || die "wordlist not found: $WORDLIST"

mode_banner
check_cmd "$HASHCAT_BIN" "install hashcat"

RUN_DIR="$(new_run_dir crack "$RUN_DIR_ARG")"
set_current_link "$RUN_DIR"
log "run dir: $RUN_DIR"

POT="$RUN_DIR/hashcat.potfile"
HASH_FILE=""
case "$CAP" in
  *.22000|*.hc22000) HASH_FILE="$CAP" ;;
  *)
    check_cmd hcxpcapngtool "install hcxtools"
    HASH_FILE="$RUN_DIR/handshake.22000"
    printf '%sConvert capture:%s\n' "$C_CYN" "$C_RST" >&2
    run_cmd hcxpcapngtool -o "$HASH_FILE" "$CAP"
    ;;
esac

if (( SHOW )); then
  printf '%sCracked so far:%s\n' "$C_CYN" "$C_RST" >&2
  if is_dry; then
    printf '  %s$%s %s -m 22000 %q --potfile-path %q --show\n' \
      "$C_DIM" "$C_RST" "$HASHCAT_BIN" "$HASH_FILE" "$POT" >&2
    exit 0
  fi
  exec "$HASHCAT_BIN" -m 22000 "$HASH_FILE" --potfile-path "$POT" --show
fi

if [[ -n "$MASK" ]]; then
  [[ "$MASK" =~ ^(\?[ludbsahH]|[A-Za-z0-9!@#$%^&*()_+.,?-])+$ ]] \
    || warn "mask contains unusual characters; hashcat will validate it"
  MODE_DESC="mask $MASK"
  CMD=("$HASHCAT_BIN" -m 22000 -a 3 "$HASH_FILE" "$MASK")
else
  MODE_DESC="dictionary $WORDLIST"
  CMD=("$HASHCAT_BIN" -m 22000 -a 0 "$HASH_FILE" "$WORDLIST")
  (( USE_RULES )) && CMD+=(-r /usr/share/hashcat/rules/best64.rule)
fi

CMD+=(--potfile-path "$POT"
      --outfile "$RUN_DIR/cracked.txt"
      --outfile-format 3
      --status --status-timer 10
      --session t16
      --workload-profile 2)

printf '%sAttack:%s %s\n' "$C_CYN" "$C_RST" "$MODE_DESC" >&2
printf '  %s$%s' "$C_DIM" "$C_RST" >&2
printf ' %q' "${CMD[@]}" >&2
printf '\n' >&2

if is_dry; then
  warn "dry-run: no GPU/CPU cracking started."
  exit 0
fi

"${CMD[@]}" || rc=$?
rc=${rc:-0}
printf '\n' >&2
if [[ -s "$RUN_DIR/cracked.txt" ]]; then
  ok "cracked:"
  cat "$RUN_DIR/cracked.txt" >&2
else
  log "no password recovered with this attack (hashcat rc=$rc)."
fi
log "potfile: $POT"
exit 0
