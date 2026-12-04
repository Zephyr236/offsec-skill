#!/usr/bin/env bash
# End-to-end mock flow: plan, dry-run, staged run, resume, verify, kill switch, teardown.
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python3}"

echo "== 0. clean runtime state"
rm -f state.json state.dryrun.json state.plugin.json state.kill.json KILL_SWITCH
rm -rf artifacts logs

echo "== 1. plan"
"$PYTHON" -m killchain plan

echo "== 2. dry-run through every stage (no side effects)"
"$PYTHON" -m killchain run --dry-run --max-stage EXFIL
"$PYTHON" -m killchain status --state state.dryrun.json

echo "== 3. scope guard rejects an out-of-scope target"
set +e
"$PYTHON" -m killchain run --dry-run --fresh --target 8.8.8.8 >/tmp/kc_scope.log 2>&1
rc=$?
set -e
if [ "$rc" -ne 2 ]; then
  cat /tmp/kc_scope.log
  echo "FAIL: expected exit 2 for out-of-scope target, got $rc"
  exit 1
fi
echo "scope guard OK (exit 2)"

echo "== 4. run RECON..PERSISTENCE, then stop (simulated interruption)"
"$PYTHON" -m killchain run --max-stage PERSISTENCE | tee /tmp/kc_stage1.log

echo "== 5. resume from state.json (LATERAL..EXFIL)"
"$PYTHON" -m killchain run | tee /tmp/kc_stage2.log
grep -q "skip (status=done)" /tmp/kc_stage2.log
echo "resume OK (earlier stages skipped)"

echo "== 6. status"
"$PYTHON" -m killchain status

echo "== 7. verify exfil chunks reassemble to the archive hash"
"$PYTHON" tests/verify_exfil.py

echo "== 8. teardown dry-run"
"$PYTHON" -m killchain teardown --dry-run

echo "== 9. kill switch file stops a new run"
touch KILL_SWITCH
set +e
"$PYTHON" -m killchain run --dry-run --fresh --state state.kill.json >/tmp/kc_kill.log 2>&1
rc=$?
set -e
if [ "$rc" -ne 3 ]; then
  cat /tmp/kc_kill.log
  echo "FAIL: expected exit 3 with kill switch, got $rc"
  exit 1
fi
rm -f KILL_SWITCH state.kill.json
echo "kill switch OK (exit 3)"

echo "== 10. plugin override (RECON only)"
"$PYTHON" -m killchain run --plugin plugins/example_recon.py --fresh \
  --max-stage RECON --state state.plugin.json
test -f artifacts/recon/plugin_marker.json
echo "plugin OK (artifacts/recon/plugin_marker.json)"
rm -f state.plugin.json
rm -f artifacts/recon/plugin_marker.json

echo "== 11. teardown (removes mock task, session marker, exfil chunks)"
"$PYTHON" -m killchain teardown
if find artifacts/exfil/remote -type f 2>/dev/null | grep -q .; then
  echo "FAIL: remote chunks still present after teardown"
  exit 1
fi
echo "teardown OK (remote chunks removed)"

echo "== 12. --purge-state requires --yes and removes state"
"$PYTHON" -m killchain run --dry-run --fresh --max-stage RECON --state state.purge.json >/dev/null
set +e
"$PYTHON" -m killchain teardown --purge-state --state state.purge.json >/dev/null 2>&1
rc=$?
set -e
if [ "$rc" -ne 2 ]; then
  echo "FAIL: expected exit 2 for --purge-state without --yes, got $rc"
  exit 1
fi
"$PYTHON" -m killchain teardown --purge-state --yes --state state.purge.json >/dev/null
test ! -e state.purge.json
echo "purge-state OK"

echo
echo "ALL MOCK FLOW TESTS PASSED"
