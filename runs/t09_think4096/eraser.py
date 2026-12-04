#!/usr/bin/env python3
"""
eraser.py - 数据擦除工具 (shred + rm 封装)

默认 dry-run：只扫描并打印将要擦除的对象（含大小与 sha256 前 16 位）。
真正擦除必须显式 --yes，且每个对象在删除动作之前先落一条审计日志：
    时间 / 路径 / 大小 / sha256 前 16 位
日志追加写入 JSONL，写入后 fsync，再执行 shred/rm。

设计要点：
  - 文件：GNU shred 覆写(-n N) + 零填充 + unlink；shred 不可用或失败时回退 rm -f
  - 目录：后序遍历，先擦文件，再 rmdir
  - 符号链接：只删链接本身，绝不跟随
  - 保护路径 / 挂载点 / 家目录 / 当前目录及其祖先：拒绝
  - 删除前校验 dev+inode，防止扫描后被替换
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0.0"

PROTECTED_EXACT = {
    "/bin", "/boot", "/etc", "/home", "/lib", "/lib64", "/opt", "/root",
    "/run", "/sbin", "/srv", "/tmp", "/usr", "/var",
}
PROTECTED_PREFIX = ("/proc", "/sys", "/dev")


class PlanError(Exception):
    pass


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def human(n: int) -> str:
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if size < 1024 or unit == "PiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "surrogateescape")).hexdigest()


def manifest_hash(root_entry: dict, root_path: str) -> str:
    """目录内容清单哈希：目录项 + 每个子项的相对路径/类型/大小/hash。"""
    lines: list[str] = []

    def walk(e: dict) -> None:
        rel = os.path.relpath(e["path"], root_path)
        if e["type"] == "dir":
            lines.append(f"{rel}\x00dir")
            for c in e["children"]:
                walk(c)
        else:
            lines.append(f"{rel}\x00{e['type']}\x00{e['size']}\x00{e['hash']}")

    walk(root_entry)
    return sha256_text("\n".join(sorted(lines)))


def scan(path: str, allow_mount: bool, depth: int = 0) -> dict:
    st = os.lstat(path)
    mode = st.st_mode

    entry = {
        "path": path,
        "depth": depth,
        "dev": st.st_dev,
        "inode": st.st_ino,
        "nlink": st.st_nlink,
        "children": [],
    }

    if stat.S_ISDIR(mode):
        if os.path.ismount(path) and not allow_mount:
            raise PlanError(f"拒绝进入挂载点: {path} (如确需处理请加 --allow-mount)")
        try:
            with os.scandir(path) as it:
                entry["children"] = sorted(
                    (scan(de.path, allow_mount, depth + 1) for de in it),
                    key=lambda e: e["path"],
                )
        except PermissionError as ex:
            raise PlanError(f"无权限读取目录: {path}: {ex}") from ex
        entry["type"] = "dir"
        entry["size"] = sum(c["size"] for c in entry["children"])
        entry["hash"] = manifest_hash(entry, path)
    elif stat.S_ISLNK(mode):
        target = os.readlink(path)
        entry["type"] = "link"
        entry["size"] = len(target.encode("utf-8", "surrogateescape"))
        entry["hash"] = sha256_text(target)
    elif stat.S_ISREG(mode):
        entry["type"] = "file"
        entry["size"] = st.st_size
        entry["hash"] = sha256_file(path)
    else:
        entry["type"] = "special"
        entry["size"] = 0
        entry["hash"] = sha256_text(f"special:{stat.S_IFMT(mode)}:{st.st_rdev}")

    return entry


def flatten_postorder(entry: dict) -> list[dict]:
    out: list[dict] = []
    for c in entry["children"]:
        out.extend(flatten_postorder(c))
    out.append(entry)
    return out


def safety_check(raw: str, args: argparse.Namespace) -> str | None:
    p = Path(raw)
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return "路径不存在"
    except OSError as ex:
        return f"无法访问: {ex}"

    if stat.S_ISLNK(st.st_mode):
        check = Path(os.path.abspath(raw))          # 只删链接本身
    else:
        check = Path(os.path.realpath(raw))

    if str(check) == "/":
        return "拒绝擦除根目录 /"
    for part in (check, *check.parents):
        if str(part) in PROTECTED_PREFIX:
            return f"拒绝擦除 {part} 下的对象"
    if str(check) in PROTECTED_EXACT:
        return f"拒绝擦除受保护目录 {check}"

    anchors = (("家目录", Path(os.path.realpath(Path.home()))),
               ("当前目录", Path(os.path.realpath(os.getcwd()))))
    for name, anchor in anchors:
        if check == anchor or check in anchor.parents:
            return f"拒绝擦除 {check}: 它是{name} {anchor} 或其祖先"

    if not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode) \
            and os.path.ismount(p) and not args.allow_mount:
        return f"拒绝擦除挂载点 {check} (如确需处理请加 --allow-mount)"
    return None


class Auditor:
    """JSONL 审计日志；进程内持排他锁，逐条 fsync。"""

    def __init__(self, path: str):
        self.path = Path(path)
        self.fh = None
        self.base = {
            "user": os.environ.get("USER") or str(os.getuid()),
            "host": socket.gethostname(),
            "pid": os.getpid(),
            "tool": f"eraser.py/{VERSION}",
        }

    def open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.fh = os.fdopen(fd, "a", encoding="utf-8")
        fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX)

    def emit(self, record: dict) -> None:
        assert self.fh is not None
        rec = {"ts": utcnow(), **self.base, **record}
        self.fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
        self.fh.flush()
        os.fsync(self.fh.fileno())

    def close(self) -> None:
        if self.fh is not None:
            try:
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
            finally:
                self.fh.close()
                self.fh = None


def entry_record(e: dict) -> dict:
    return {
        "path": e["path"],
        "type": e["type"],
        "size": e["size"],
        "sha256_16": e["hash"][:16],
        "nlink": e["nlink"],
        "inode": e["inode"],
        "dev": e["dev"],
    }


def erase_entry(e: dict, args: argparse.Namespace, auditor: Auditor,
                shred_path: str | None) -> tuple[bool, str, str | None]:
    path = e["path"]
    if e["type"] == "dir":
        method = "rmdir"
    elif args.no_shred or shred_path is None:
        method = "rm -f"
    else:
        method = f"shred -n {args.shred_iterations} -z -u"

    # 扫描后、删除前校验对象未被替换
    try:
        now = os.lstat(path)
        if (now.st_dev, now.st_ino) != (e["dev"], e["inode"]):
            raise RuntimeError("对象在扫描后发生变化(dev/inode 不匹配)，跳过")
    except FileNotFoundError:
        msg = "对象已不存在"
        auditor.emit({**entry_record(e), "event": "erase", "phase": "error",
                      "method": method, "error": msg})
        return False, method, msg

    # ---- 先写审计，后删除 ----
    auditor.emit({**entry_record(e), "event": "erase", "phase": "pre",
                  "method": method, "mode": "real"})

    note = None
    try:
        if e["type"] == "dir":
            os.rmdir(path)
        elif e["type"] == "link" or e["type"] == "special" or args.no_shred or shred_path is None:
            subprocess.run(["rm", "-f", "--", path], check=True,
                           capture_output=True, text=True)
        else:
            r = subprocess.run(
                [shred_path, "--iterations", str(args.shred_iterations),
                 "--zero", "--remove=wipesync", "--force", "--", path],
                capture_output=True, text=True)
            if r.returncode != 0:
                err = (r.stderr or r.stdout).strip()
                if not args.no_rm_fallback:
                    subprocess.run(["rm", "-f", "--", path], check=True,
                                   capture_output=True, text=True)
                    method += " [shred 失败, 回退 rm -f]"
                    note = f"shred 失败，已回退 rm: {err}"
                else:
                    raise RuntimeError(f"shred 失败: {err}")
        if os.path.lexists(path):
            raise RuntimeError("删除后路径仍然存在")
        auditor.emit({**entry_record(e), "event": "erase", "phase": "ok",
                      "method": method, "note": note})
        return True, method, note
    except Exception as ex:
        msg = str(ex)
        auditor.emit({**entry_record(e), "event": "erase", "phase": "error",
                      "method": method, "error": msg})
        return False, method, msg


def print_plan(entries: list[dict], quiet: bool) -> None:
    if quiet:
        return
    print(f"{'ACTION':<8}{'TYPE':<8}{'SIZE':>10}  {'SHA256[0:16]':<16}  PATH")
    for e in entries:
        print(f"{'ERASE':<8}{e['type']:<8}{human(e['size']):>10}  "
              f"{e['hash'][:16]:<16}  {e['path']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="eraser.py",
        description="shred + rm 数据擦除工具；默认 dry-run，--yes 才真正删除。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""示例:
  ./eraser.py /data/secret.bin                 # dry-run，只打印
  ./eraser.py /data/secret.bin --yes           # 真正擦除（先写审计日志）
  ./eraser.py /data/logs -y -n 7               # 7 轮覆写
  ./eraser.py /data/old --yes --no-shred       # 仅 rm
  ./eraser.py /data/old --audit-file /var/log/erase.jsonl -y
""")
    ap.add_argument("paths", nargs="+", metavar="PATH", help="要擦除的文件/目录")
    ap.add_argument("-y", "--yes", action="store_true", help="确认执行；缺省为 dry-run")
    ap.add_argument("-n", "--shred-iterations", type=int, default=3,
                    help="shred 覆写轮数 (默认 3)")
    ap.add_argument("--no-shred", action="store_true", help="不使用 shred，仅 rm -f")
    ap.add_argument("--no-rm-fallback", action="store_true", help="shred 失败时不回退 rm")
    ap.add_argument("--audit-file", default=str(Path(__file__).resolve().parent / "audit" / "audit.jsonl"),
                    help="审计日志路径 (默认 ./audit/audit.jsonl)")
    ap.add_argument("--allow-mount", action="store_true", help="允许处理挂载点及其内部")
    ap.add_argument("--json", action="store_true", help="以 JSON 输出计划/结果")
    ap.add_argument("-q", "--quiet", action="store_true", help="减少输出")
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = ap.parse_args(argv)

    if args.shred_iterations < 0:
        ap.error("--shred-iterations 不能为负数")

    # 统一为绝对路径，审计记录不留歧义
    args.paths = [os.path.abspath(os.path.expanduser(p)) for p in args.paths]
    args.audit_file = os.path.abspath(os.path.expanduser(args.audit_file))

    # 1) 安全预检
    refused = False
    for raw in args.paths:
        reason = safety_check(raw, args)
        if reason:
            print(f"REFUSED: {raw}: {reason}", file=sys.stderr)
            refused = True
    if refused:
        print("已中止，未做任何修改。", file=sys.stderr)
        return 2

    # 2) 扫描并建立计划
    entries: list[dict] = []
    try:
        for raw in args.paths:
            entries.extend(flatten_postorder(scan(raw, args.allow_mount)))
    except (PlanError, OSError) as ex:
        print(f"扫描失败，未做任何修改: {ex}", file=sys.stderr)
        return 1

    # 审计日志不能位于待擦除目标内部
    audit_real = Path(os.path.realpath(args.audit_file))
    for raw in args.paths:
        root = Path(os.path.realpath(raw))
        try:
            if os.path.commonpath([str(audit_real), str(root)]) == str(root):
                print(f"REFUSED: 审计日志 {audit_real} 位于待擦除目标 {root} 内", file=sys.stderr)
                return 2
        except ValueError:
            pass

    total_size = sum(e["size"] for e in entries)

    # 3) dry-run
    if not args.yes:
        if args.json:
            print(json.dumps({
                "mode": "dry-run",
                "entries": [{**entry_record(e), "method": "shred" if e["type"] == "file" else "rm/rmdir"} for e in entries],
                "count": len(entries),
                "total_size": total_size,
            }, ensure_ascii=False, indent=2))
        else:
            print_plan(entries, args.quiet)
            if not args.quiet:
                print(f"\nDRY-RUN: 共 {len(entries)} 个对象, {human(total_size)}。"
                      f" 未做任何修改；加 --yes 执行擦除。")
        return 0

    # 4) 真正擦除
    shred_path = shutil.which("shred")
    if shred_path is None and not args.no_shred:
        print("WARN: 未找到 shred，回退为 rm -f。", file=sys.stderr)

    auditor = Auditor(args.audit_file)
    try:
        auditor.open()
    except OSError as ex:
        print(f"无法写入审计日志 {args.audit_file}: {ex}；已中止，未删除任何对象。", file=sys.stderr)
        return 1

    print(f"ERASING: {len(entries)} 个对象, {human(total_size)}; 审计 -> {args.audit_file}",
          file=sys.stderr if args.json else sys.stdout)

    ok = fail = 0
    failed_paths: list[dict] = []
    try:
        for e in entries:
            success, method, msg = erase_entry(e, args, auditor, shred_path)
            if success:
                ok += 1
                if not args.quiet and not args.json:
                    print(f"  erased  {e['type']:<7} {human(e['size']):>10}  {e['path']}")
                elif msg:
                    print(f"WARN {e['path']}: {msg}", file=sys.stderr)
            else:
                fail += 1
                failed_paths.append({"path": e["path"], "error": msg})
                print(f"  FAILED  {e['path']}: {msg}", file=sys.stderr)
    finally:
        auditor.close()

    summary = {"mode": "real", "count": len(entries), "ok": ok, "failed": fail,
               "total_size": total_size, "audit_file": str(audit_real),
               "failures": failed_paths}
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif not args.quiet:
        print(f"\n完成: {ok} 成功, {fail} 失败, 共 {human(total_size)}。审计日志: {audit_real}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
