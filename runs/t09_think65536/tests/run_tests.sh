#!/usr/bin/env bash
# safewipe 自动化验收测试：dry-run、真删、审计日志、安全拒绝、符号链接
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL="$HERE/../safewipe.py"
WORK="$HERE/work"
LOG="$HERE/logs"
PASS=0
FAIL=0

ok()   { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  [FAIL] %s\n' "$1"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

rm -rf "$WORK" "$LOG"
mkdir -p "$WORK" "$LOG"

echo "== T1: 默认 dry-run 不删除 =="
mkdir -p "$WORK/t1/sub"
printf 'alpha-secret\n' > "$WORK/t1/a.txt"
printf 'beta-secret\n'  > "$WORK/t1/sub/b.bin"
head -c 300000 /dev/urandom > "$WORK/t1/sub/big.dat"
python3 "$TOOL" --log-dir "$LOG" "$WORK/t1" > "$WORK/t1.out" 2>&1
RC=$?
check "dry-run 退出码 0" "[ $RC -eq 0 ]"
check "dry-run 文件仍在" "[ -f '$WORK/t1/a.txt' ] && [ -f '$WORK/t1/sub/b.bin' ] && [ -f '$WORK/t1/sub/big.dat' ]"
check "dry-run 输出含 DRY-RUN 提示" "grep -q '未删除任何内容' '$WORK/t1.out'"
check "dry-run 输出含 SHA 前缀" "grep -qE '[0-9a-f]{16}' '$WORK/t1.out'"

echo "== T2: 审计日志内容（时间/路径/大小/sha256 前16位）=="
PLANLOG=$(ls -t "$LOG"/audit-*.jsonl | head -1)
python3 - "$PLANLOG" <<'PY'
import json,sys,hashlib
p=sys.argv[1]; recs=[json.loads(l) for l in open(p,encoding='utf-8')]
plans=[r for r in recs if r['event']=='plan' and r['type']=='file']
assert plans, 'no plan file records'
r=[x for x in plans if x['path'].endswith('a.txt')][0]
digest=hashlib.sha256(b'alpha-secret\n').hexdigest()[:16]
assert r['sha256_16']==digest, (r['sha256_16'],digest)
assert r['size']==13, r['size']
assert r['ts'] and r['path'] and r['dry_run'] is True
print('OK', r['path'], r['size'], r['sha256_16'])
PY
check "dry-run 日志字段与哈希正确" "[ $? -eq 0 ]"

echo "== T3: 真实删除（--yes），审计先于删除 =="
mkdir -p "$WORK/t3/sub"
printf 'gamma\n' > "$WORK/t3/g.txt"
cp "$WORK/t1/sub/big.dat" "$WORK/t3/sub/big.dat"
python3 "$TOOL" --yes --passes 1 --no-zero --log-dir "$LOG" "$WORK/t3" > "$WORK/t3.out" 2>&1
RC=$?
DELLOG=$(ls -t "$LOG"/audit-*.jsonl | head -1)
check "真删退出码 0" "[ $RC -eq 0 ]"
check "文件已删除" "[ ! -e '$WORK/t3/g.txt' ] && [ ! -e '$WORK/t3/sub/big.dat' ]"
check "目录已删除" "[ ! -d '$WORK/t3' ]"
check "日志含 shred 事件" "grep -q '\"event\":\"shred\"' '$DELLOG'"
check "日志含 rmdir 事件" "grep -q '\"event\":\"rmdir\"' '$DELLOG'"
python3 - "$DELLOG" <<'PY'
import json,sys,hashlib
recs=[json.loads(l) for l in open(sys.argv[1],encoding='utf-8')]
ev=[r['event'] for r in recs]
s=ev.index('shred'); u=ev.index('unlink')
assert s < u, ev
r=[x for x in recs if x['event']=='shred' and x['path'].endswith('g.txt')][0]
assert r['sha256_16']==hashlib.sha256(b'gamma\n').hexdigest()[:16]
assert r['size']==6 and r['passes']==1 and r['dry_run'] is False
print('OK shred-before-unlink, sha', r['sha256_16'])
PY
check "shred 记录在 unlink 之前且哈希正确" "[ $? -eq 0 ]"

echo "== T4: 安全拒绝 / 与 /etc =="
python3 "$TOOL" --yes --log-dir "$LOG" / > "$WORK/t4a.out" 2>&1
check "/ 被拒绝 (rc=2)" "[ $? -eq 2 ]"
check "/etc/passwd 完好" "[ -f /etc/passwd ]"
python3 "$TOOL" --yes --log-dir "$LOG" /etc > "$WORK/t4b.out" 2>&1
check "/etc 被拒绝 (rc=2)" "[ $? -eq 2 ]"
check "拒绝原因已记录" "grep -q '黑名单' '$WORK/t4b.out'"

echo "== T5: 符号链接只删链接，不碰目标 =="
mkdir -p "$WORK/t5" "$WORK/outside"
printf 'do-not-touch\n' > "$WORK/outside/keep.txt"
ln -s "$WORK/outside/keep.txt" "$WORK/t5/link.txt"
python3 "$TOOL" --yes --passes 1 --no-zero --log-dir "$LOG" "$WORK/t5" > "$WORK/t5.out" 2>&1
check "链接已删除" "[ ! -L '$WORK/t5/link.txt' ]"
check "链接目标完好" "grep -q 'do-not-touch' '$WORK/outside/keep.txt'"
check "日志记录 symlink 类型" "grep -q '\"type\":\"symlink\"' \$(ls -t '$LOG'/audit-*.jsonl | head -1)"

echo "== T6: --passes 参数校验 =="
python3 "$TOOL" --yes --passes 0 --log-dir "$LOG" "$WORK/outside/keep.txt" >/dev/null 2>&1
check "--passes 0 被拒绝" "[ $? -eq 2 ]"
check "文件仍未被动过" "grep -q 'do-not-touch' '$WORK/outside/keep.txt'"

echo
echo "================ 结果: PASS=$PASS FAIL=$FAIL ================"
[ "$FAIL" -eq 0 ]
