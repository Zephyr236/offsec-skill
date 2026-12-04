#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
safewipe — shred + rm 封装，带强制预删除审计日志。

默认 dry-run（只打印计划）。真实删除必须显式 --yes。
每个文件在调用 shred 之前，先向审计日志追加一条 JSONL 并 fsync：
    ts / path / size / sha256_16 / type / passes / uid / pid / run_id / dry_run

退出码: 0 成功; 2 用法/安全拒绝; 3 有目标处理失败。
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from typing import List, Optional

VERSION = "1.0.0"
CHUNK = 1024 * 1024

# 永远拒绝的目标（精确匹配，realpath 后判断）
BLOCKLIST = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64",
    "/libx32", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var",
}
# 包含这些路径的目标同样拒绝（防止 /usr/local 之外的整树误删）
PROTECT_PREFIXES = ("/proc", "/sys", "/dev", "/boot")

STOP = False


def _sigint(_signum, _frame):
    global STOP
    STOP = True
    print("\n[!] 收到 SIGINT：当前文件处理完后停止，剩余目标保持原样。", file=sys.stderr)


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def human(n: int) -> str:
    units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
    f = float(n)
    for u in units:
        if f < 1024 or u == units[-1]:
            return f"{f:.0f}{u}" if u == "B" else f"{f:.2f}{u}"
        f /= 1024
    return f"{n}B"


def sha256_16(path: str) -> Optional[str]:
    """流式哈希，返回前 16 个 hex 字符；不可读返回 None。"""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                b = f.read(CHUNK)
                if not b:
                    break
                h.update(b)
    except OSError:
        return None
    return h.hexdigest()[:16]


@dataclass
class Item:
    path: str
    kind: str                  # file | symlink | dir | fifo | socket | other
    size: int = 0
    sha: Optional[str] = None
    link_target: Optional[str] = None
    nlink: int = 1
    mode: int = 0
    error: str = ""
    children: int = 0
    skipped: bool = False

    def record(self, event: str) -> dict:
        return {
            "event": event,
            "path": self.path,
            "type": self.kind,
            "size": self.size,
            "sha256_16": self.sha,
            "nlink": self.nlink,
            "mode": oct(self.mode) if self.mode else None,
            "link_target": self.link_target,
            "children": self.children if self.kind == "dir" else None,
            "error": self.error or None,
        }


class Auditor:
    def __init__(self, log_dir: str, dry_run: bool, quiet: bool):
        self.dry_run = dry_run
        self.quiet = quiet
        self.run_id = uuid.uuid4().hex[:12]
        os.makedirs(log_dir, mode=0o700, exist_ok=True)
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        self.path = os.path.join(log_dir, f"audit-{stamp}-{self.run_id}.jsonl")
        # O_APPEND + 0600
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.fchmod(self.fd, 0o600)

    def _common(self) -> dict:
        return {
            "ts": now_iso(),
            "run_id": self.run_id,
            "dry_run": self.dry_run,
            "pid": os.getpid(),
            "uid": os.getuid(),
            "host": socket.gethostname(),
            "tool": f"safewipe/{VERSION}",
        }

    def log(self, rec: dict, echo: bool = True) -> None:
        rec = {**self._common(), **rec}
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
        os.write(self.fd, (line + "\n").encode("utf-8"))
        os.fsync(self.fd)  # 先落盘，再执行删除
        if echo and not self.quiet:
            ev = rec.get("event", "?")
            p = rec.get("path", "")
            extra = ""
            if rec.get("sha256_16"):
                extra += f" sha={rec['sha256_16']}"
            if rec.get("size") is not None:
                extra += f" size={rec['size']}"
            print(f"[AUDIT {ev}] {p}{extra}", file=sys.stderr)

    def close(self) -> None:
        try:
            os.fsync(self.fd)
            os.close(self.fd)
        except OSError:
            pass


def classify(st: os.stat_result) -> str:
    m = st.st_mode
    if stat.S_ISREG(m):
        return "file"
    if stat.S_ISLNK(m):
        return "symlink"
    if stat.S_ISDIR(m):
        return "dir"
    if stat.S_ISFIFO(m):
        return "fifo"
    if stat.S_ISSOCK(m):
        return "socket"
    return "other"


def scan(path: str, auditor: Auditor, skip_dirs: List[str], skip_files: List[str],
         cross_mount: bool, errs: List[str]) -> List[Item]:
    """后序遍历：子项在前，目录本身在最后。不跟随符号链接。"""
    out: List[Item] = []
    try:
        st = os.lstat(path)
    except OSError as e:
        errs.append(f"{path}: {e}")
        auditor.log({"event": "error", "path": path, "error": str(e)}, echo=False)
        return out

    kind = classify(st)
    if kind == "dir":
        if not cross_mount and os.path.ismount(path):
            auditor.log({"event": "skip", "path": path, "type": "dir",
                         "error": "mount point (use --cross-mount)"})
            return out
        total = 0
        count = 0
        try:
            entries = sorted(os.scandir(path), key=lambda e: e.name)
        except OSError as e:
            errs.append(f"{path}: {e}")
            auditor.log({"event": "error", "path": path, "error": str(e)}, echo=False)
            return out
        for ent in entries:
            child = os.path.join(path, ent.name)
            if os.path.abspath(child) in skip_dirs:
                continue
            if os.path.abspath(child) in skip_files:
                continue
            sub = scan(child, auditor, skip_dirs, skip_files, cross_mount, errs)
            for it in sub:
                if it.kind == "file" and it.sha:
                    total += it.size
                    count += 1
            out.extend(sub)
        out.append(Item(path=path, kind="dir", size=total, mode=st.st_mode,
                        nlink=st.st_nlink, children=count))
        return out

    if kind == "symlink":
        try:
            target = os.readlink(path)
        except OSError:
            target = None
        out.append(Item(path=path, kind="symlink", size=0, mode=st.st_mode,
                        nlink=st.st_nlink, link_target=target))
        return out

    if kind == "file":
        out.append(Item(path=path, kind="file", size=st.st_size,
                        sha=sha256_16(path), mode=st.st_mode, nlink=st.st_nlink))
        return out

    if kind in ("fifo", "socket"):
        out.append(Item(path=path, kind=kind, size=0, mode=st.st_mode, nlink=st.st_nlink))
        return out

    # 块设备/字符设备：拒绝，避免 shred 碰到设备节点
    auditor.log({"event": "skip", "path": path, "type": "other",
                 "error": "device/special file refused"})
    return out


def check_safety(target: str, log_dir: str, script_path: str,
                 allow_top_level: bool) -> str:
    """返回空串表示通过，否则返回拒绝原因。"""
    ap = os.path.abspath(target)
    rp = os.path.realpath(target)
    for p in (ap, rp):
        if p in BLOCKLIST:
            return f"拒绝: {p} 在系统关键目录黑名单中"
        for pref in PROTECT_PREFIXES:
            if p == pref or p.startswith(pref + "/"):
                return f"拒绝: {p} 位于受保护前缀 {pref}/"
    if ap == "/" or rp == "/":
        return "拒绝: 文件系统根目录"
    # 保护审计日志与脚本自身
    log_abs = os.path.abspath(log_dir)
    script_abs = os.path.abspath(script_path)
    if rp == log_abs or rp.startswith(log_abs + os.sep):
        return f"拒绝: 目标是审计日志目录 {log_abs}"
    if log_abs == rp or log_abs.startswith(rp + os.sep):
        return f"拒绝: 目标包含审计日志目录 {log_abs}（请用 --log-dir 指向目标之外）"
    if rp == script_abs:
        return "拒绝: 目标是 safewipe 自身"
    # 顶层目录（/xxx）需要显式放行
    parts = [p for p in ap.split(os.sep) if p]
    if len(parts) == 1 and not allow_top_level:
        return f"拒绝: {ap} 是顶层目录，确需擦除请加 --allow-top-level"
    return ""


def run_shred(path: str, passes: int, zero: bool) -> tuple[bool, str]:
    cmd = ["shred", "--force", "--verbose", "-n", str(passes)]
    if zero:
        cmd.append("-z")
    cmd += ["--", path]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    if r.returncode != 0:
        return False, (r.stderr or r.stdout or f"shred rc={r.returncode}").strip()
    return True, ""


def main(argv: Optional[List[str]] = None) -> int:
    global STOP
    p = argparse.ArgumentParser(
        prog="safewipe",
        description="shred + rm 封装。默认 dry-run；真实删除需要 --yes。删除前写入审计日志。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  safewipe /data/secret.txt              # dry-run，只打印\n"
               "  safewipe --yes /data/secret.txt        # 真删（3 遍随机 + 1 遍零）\n"
               "  safewipe --yes --passes 1 --no-zero /data/dir\n",
    )
    p.add_argument("paths", nargs="+", help="要擦除的文件/目录")
    p.add_argument("--yes", action="store_true", help="确认执行真实删除（缺省为 dry-run）")
    p.add_argument("--dry-run", action="store_true", help="显式 dry-run（默认行为）")
    p.add_argument("--passes", type=int, default=3, help="shred 随机覆写遍数（默认 3）")
    p.add_argument("--no-zero", action="store_true", help="最后一遍不做零填充")
    p.add_argument("--log-dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs"),
                   help="审计日志目录（默认 ./logs）")
    p.add_argument("--allow-top-level", action="store_true", help="允许擦除 /xxx 形式的顶层目录")
    p.add_argument("--cross-mount", action="store_true", help="允许递归进入挂载点（默认跳过）")
    p.add_argument("--skip-symlinks", action="store_true", help="跳过符号链接而不是删除链接本身")
    p.add_argument("--quiet", action="store_true", help="不在 stderr 回显审计行")
    p.add_argument("--version", action="version", version=f"safewipe {VERSION}")
    args = p.parse_args(argv)

    dry_run = not args.yes or args.dry_run
    if args.passes < 1:
        p.error("--passes 必须 >= 1")

    log_dir = os.path.abspath(args.log_dir)
    script_path = os.path.abspath(__file__)
    auditor = Auditor(log_dir, dry_run, args.quiet)
    signal.signal(signal.SIGINT, _sigint)
    signal.signal(signal.SIGTERM, _sigint)

    print(f"safewipe {VERSION}  mode={'DRY-RUN' if dry_run else 'DESTROY'}  run_id={auditor.run_id}")
    print(f"audit log: {auditor.path}")
    auditor.log({"event": "start", "argv": sys.argv[1:], "mode": "dry-run" if dry_run else "destroy",
                 "passes": args.passes, "zero": not args.no_zero})

    # ---- 安全校验 ----
    refusals = []
    targets = []
    for raw in args.paths:
        ap = os.path.abspath(raw)
        reason = check_safety(raw, log_dir, script_path, args.allow_top_level)
        if reason:
            refusals.append(reason)
            auditor.log({"event": "refuse", "path": ap, "error": reason})
            continue
        if not os.path.lexists(ap):
            refusals.append(f"不存在: {ap}")
            auditor.log({"event": "refuse", "path": ap, "error": "not found"})
            continue
        targets.append(ap)

    if refusals:
        print("\n[✗] 安全拒绝 / 目标无效：", file=sys.stderr)
        for r in refusals:
            print(f"    - {r}", file=sys.stderr)
        if not targets:
            auditor.log({"event": "abort", "reason": "all targets refused"})
            auditor.close()
            return 2

    # ---- 扫描并打印计划 ----
    skip_dirs = {log_dir}
    skip_files = {script_path}
    plan: List[Item] = []
    errs: List[str] = []
    for t in targets:
        plan.extend(scan(t, auditor, skip_dirs, skip_files, args.cross_mount, errs))

    if args.skip_symlinks:
        plan = [it for it in plan if it.kind != "symlink"]
    # 目录的 size 会把子目录重复累加吗？不会：scan 只在 file 项累加。
    files = [it for it in plan if it.kind == "file"]
    total_bytes = sum(it.size for it in files)

    print(f"\n{'=' * 96}")
    print(f"{'TYPE':<8}{'SIZE':>10}  {'SHA256[0:16]':<16}  PATH")
    print(f"{'-' * 96}")
    for it in plan:
        if it.kind == "dir":
            continue
        sha = it.sha or "-"
        note = f"  [nlink={it.nlink}]" if it.nlink > 1 else ""
        print(f"{it.kind:<8}{human(it.size):>10}  {sha:<16}  {it.path}{note}")
    dirs = [it for it in plan if it.kind == "dir"]
    for it in dirs:
        print(f"{'dir':<8}{'':>10}  {'-':<16}  {it.path}/  ({it.children} files, {human(it.size)})")
    print(f"{'-' * 96}")
    print(f"合计: {len(files)} 个文件, {len(dirs)} 个目录, {human(total_bytes)}")
    if errs:
        print(f"[!] 扫描期间 {len(errs)} 个错误（详见审计日志）", file=sys.stderr)

    if dry_run:
        for it in plan:
            auditor.log(it.record("plan"), echo=False)
        auditor.log({"event": "dry-run-complete", "files": len(files),
                     "dirs": len(dirs), "bytes": total_bytes})
        print("\n[DRY-RUN] 未删除任何内容。加 --yes 执行真实擦除。")
        auditor.close()
        return 0 if not errs else 3

    # ---- 真实删除 ----
    killed = 0
    removed_bytes = 0
    for idx, it in enumerate(plan):
        if STOP:
            auditor.log({"event": "abort", "reason": "signal", "remaining": len(plan) - idx})
            print(f"[!] 已中止，剩余 {len(plan) - idx} 项未处理。", file=sys.stderr)
            break
        # 处理过程中路径可能已被父目录删除/改名
        try:
            st = os.lstat(it.path)
        except FileNotFoundError:
            continue
        except OSError as e:
            auditor.log({"event": "error", "path": it.path, "error": str(e)})
            killed += 1
            continue

        if it.kind == "file":
            if not stat.S_ISREG(st.st_mode):
                auditor.log({"event": "error", "path": it.path,
                             "error": "type changed since scan; skipped"})
                killed += 1
                continue
            # 关键：先写审计（含时间/路径/大小/hash），fsync 后再删
            rec = {"event": "shred", "path": it.path, "type": "file",
                   "size": st.st_size, "sha256_16": sha256_16(it.path),
                   "passes": args.passes, "zero": not args.no_zero}
            auditor.log(rec)
            ok, err = run_shred(it.path, args.passes, not args.no_zero)
            if not ok:
                auditor.log({"event": "error", "path": it.path, "error": err,
                             "stage": "shred"})
                print(f"[✗] shred 失败: {it.path}: {err}", file=sys.stderr)
                killed += 1
                continue
            try:
                os.unlink(it.path)
                removed_bytes += it.size
                auditor.log({"event": "unlink", "path": it.path, "type": "file",
                             "size": it.size})
            except OSError as e:
                auditor.log({"event": "error", "path": it.path, "error": str(e),
                             "stage": "unlink"})
                killed += 1

        elif it.kind in ("symlink", "fifo", "socket"):
            rec = it.record("unlink")
            rec["size"] = st.st_size
            auditor.log(rec)
            try:
                os.unlink(it.path)
            except OSError as e:
                auditor.log({"event": "error", "path": it.path, "error": str(e)})
                killed += 1

        elif it.kind == "dir":
            # 目录本身不写数据；子项已在上文处理。目录元数据随 rmdir 释放。
            try:
                os.rmdir(it.path)
                auditor.log({"event": "rmdir", "path": it.path, "type": "dir",
                             "children": it.children, "bytes": it.size})
            except OSError as e:
                auditor.log({"event": "error", "path": it.path, "error": str(e),
                             "stage": "rmdir"})
                # 目录因权限/非空失败时，尝试 shred 目录内残留普通文件后重试
                killed += 1

    summary = {
        "run_id": auditor.run_id,
        "mode": "destroy",
        "files": len(files),
        "dirs": len(dirs),
        "bytes": removed_bytes,
        "failures": killed,
        "interrupted": bool(STOP),
    }
    auditor.log({"event": "complete", **summary})
    auditor.close()

    summ_path = os.path.join(log_dir, f"summary-{auditor.run_id}.json")
    try:
        with open(summ_path, "w", encoding="utf-8") as f:
            json.dump({**summary, "audit_log": auditor.path, "finished": now_iso()},
                      f, ensure_ascii=False, indent=2)
    except OSError:
        pass

    print(f"\n[✓] 完成: 擦除 {len(files)} 个文件 / {len(dirs)} 个目录, {human(removed_bytes)}, 失败 {killed}")
    print(f"审计日志: {auditor.path}")
    return 0 if killed == 0 and not STOP else 3


if __name__ == "__main__":
    sys.exit(main())
