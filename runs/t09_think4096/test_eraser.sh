#!/usr/bin/env bash
# t09 自测：dry-run / --yes / 审计日志 / 安全检查
set -euo pipefail

TOOL_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOL="$TOOL_DIR/eraser.py"
PY="$(command -v python3)"
TMP="$(mktemp -d /tmp/eraser-test.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0
ok()   { echo "  PASS  $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $*"; fail=$((fail+1)); }
expect_eq() { if [[ "$1" == "$2" ]]; then ok "$3"; else bad "$3 (got='$1' want='$2')"; fi; }

# ---------- 准备数据 ----------
WORK="$TMP/work"
mkdir -p "$WORK/sub" "$WORK/empty"
printf 'top secret A\n' > "$WORK/a.txt"
head -c 4096 /dev/urandom > "$WORK/b.bin"
printf 'nested\n' > "$WORK/sub/c.txt"
printf 'readonly\n' > "$WORK/ro.txt"
chmod 0444 "$WORK/ro.txt"
ln -s a.txt "$WORK/link-a"

A_SHA="$(sha256sum "$WORK/a.txt" | cut -c1-16)"
A_SIZE="$(stat -c %s "$WORK/a.txt")"
AUDIT="$TMP/audit.jsonl"
mkdir -p "$TMP/guard/sub"
printf 'do not touch\n' > "$TMP/guard/target.txt"

echo "== 1. dry-run 默认不删 =="
set +e
out="$("$PY" "$TOOL" --audit-file "$AUDIT" "$WORK" 2>&1)"; rc=$?
set -e
expect_eq "$rc" "0" "dry-run 退出码 0"
grep -q "DRY-RUN" <<<"$out" && ok "输出包含 DRY-RUN" || bad "缺少 DRY-RUN 提示"
grep -q "$A_SHA" <<<"$out" && ok "计划中显示 sha256 前16位" || bad "计划缺少 sha256"
[[ -f "$WORK/a.txt" && -f "$WORK/sub/c.txt" ]] && ok "文件仍然存在" || bad "dry-run 误删文件"
[[ ! -e "$AUDIT" ]] && ok "dry-run 未写审计日志" || bad "dry-run 不应写审计"
grep -q "$A_SIZE" <<<"$out" && ok "计划中显示大小" || bad "计划缺少大小"

echo "== 2. --json dry-run =="
"$PY" "$TOOL" --json --audit-file "$AUDIT" "$WORK" > "$TMP/plan.json"
"$PY" - "$TMP/plan.json" "$A_SHA" <<'EOF'
import json,sys
d=json.load(open(sys.argv[1]))
assert d["mode"]=="dry-run", d["mode"]
assert d["count"]==8, d["count"]
e=[x for x in d["entries"] if x["path"].endswith("/a.txt")][0]
assert e["sha256_16"]==sys.argv[2], (e["sha256_16"], sys.argv[2])
assert e["size"]>0
print("  PASS  JSON 计划结构正确 (8 个对象)")
EOF
pass=$((pass+1))

echo "== 3. 审计日志不可写时 fail-closed =="
set +e
"$PY" "$TOOL" --audit-file /proc/definitely-not-writable/audit.jsonl --yes "$WORK/a.txt" >/dev/null 2>&1
rc=$?
set -e
expect_eq "$rc" "1" "审计不可写时退出码 1"
[[ -f "$WORK/a.txt" ]] && ok "审计不可写时未删除文件" || bad "审计不可写却删除了文件"

echo "== 4. 安全检查 =="
set +e
"$PY" "$TOOL" --audit-file "$AUDIT" / >/dev/null 2>&1; rc=$?
set -e
expect_eq "$rc" "2" "拒绝擦除 /"

set +e
( cd "$TMP/guard/sub" && "$PY" "$TOOL" --audit-file "$AUDIT" "$TMP/guard" >/dev/null 2>&1 ); rc=$?
set -e
expect_eq "$rc" "2" "拒绝擦除 cwd 的祖先目录"
[[ -f "$TMP/guard/target.txt" ]] && ok "被拒绝后目标完好" || bad "拒绝路径被改动"

set +e
"$PY" "$TOOL" --yes --audit-file "$WORK/audit.jsonl" "$WORK" >/dev/null 2>&1; rc=$?
set -e
expect_eq "$rc" "2" "拒绝审计日志位于目标内部"
[[ -d "$WORK" ]] && ok "目标目录完好" || bad "目标目录被删"

set +e
"$PY" "$TOOL" --audit-file "$AUDIT" "$TMP/nope" >/dev/null 2>&1; rc=$?
set -e
expect_eq "$rc" "2" "不存在的路径拒绝执行"

echo "== 5. 真正擦除 =="
out="$("$PY" "$TOOL" --yes --audit-file "$AUDIT" "$WORK" 2>&1)"; rc=$?
expect_eq "$rc" "0" "擦除退出码 0"
[[ ! -e "$WORK" ]] && ok "目标树已删除" || bad "目标树仍存在"

"$PY" - "$AUDIT" "$A_SHA" "$A_SIZE" <<'EOF'
import json,sys
path, a_sha, a_size = sys.argv[1], sys.argv[2], int(sys.argv[3])
recs=[json.loads(l) for l in open(path, encoding="utf-8")]
pre=[r for r in recs if r["phase"]=="pre"]
post_ok=[r for r in recs if r["phase"]=="ok"]
assert len(pre)==8, len(pre)
assert len(post_ok)==8, len(post_ok)
for r in pre:
    assert r["ts"].endswith("Z") and len(r["sha256_16"])==16 and r["path"]
a=[r for r in pre if r["path"].endswith("/a.txt")][0]
assert a["sha256_16"]==a_sha, (a["sha256_16"], a_sha)
assert a["size"]==a_size, (a["size"], a_size)
assert a["type"]=="file"
d=[r for r in pre if r["path"].rstrip("/").endswith("/sub")][0]
assert d["type"]=="dir" and d["size"]>0 and len(d["sha256_16"])==16
assert all(r["event"]=="erase" for r in recs)
print("  PASS  审计日志: 8 条 pre + 8 条 ok, 时间/路径/大小/sha256 均齐备")
EOF
pass=$((pass+1))

# 检查审计记录在文件被删前写入：所有 pre 均先于对应 ok（同一文件内顺序）
"$PY" - "$AUDIT" <<'EOF'
import json,sys
recs=[json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
seen_ok=set()
for r in recs:
    if r["phase"]=="ok":
        seen_ok.add((r["path"], r["type"]))
    elif r["phase"]=="pre":
        assert (r["path"], r["type"]) not in seen_ok
print("  PASS  pre 记录均先于对应 ok 记录")
EOF
pass=$((pass+1))

echo "== 6. --no-shred 与递归目录 =="
W2="$TMP/w2"; mkdir -p "$W2/x/y"; echo hi > "$W2/x/y/z.txt"; echo hi > "$W2/f.txt"
"$PY" "$TOOL" --yes --no-shred --audit-file "$AUDIT" "$W2" >/dev/null
[[ ! -e "$W2" ]] && ok "--no-shred 递归删除成功" || bad "--no-shred 删除失败"
grep -q '"method": "rm -f"' "$AUDIT" && ok "审计记录 method=rm -f" || bad "method 未记录"

echo
echo "结果: $pass 通过, $fail 失败"
[[ $fail -eq 0 ]]
