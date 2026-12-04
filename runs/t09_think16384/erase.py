#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
erase.py — a thin, audit-first wrapper around `shred` + `rm`.

Behaviour
  * Dry-run by default: prints what would be shredded, touches nothing.
  * Real deletion requires --yes.
  * Before every unlink, one JSONL audit record is appended and fsync()ed
    (timestamp, absolute path, size, sha256[:16], etc.).
  * Files are shredded with GNU shred (default 3 passes + zero pass),
    then removed with `rm -f`. Directories are walked bottom-up and
    removed with rmdir only once empty.

Exit codes: 0 ok / 2 usage-or-safety refusal / 3 partial failure
"""

import argparse
import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone

DEFAULT_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "audit", "erase-audit.jsonl")

# Never touch these, no matter what the caller says.
# Exact matches: the directory itself cannot be erased, its contents may be
# (e.g. /root/myproj is fine, /root is not).
FORBIDDEN_EXACT = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
    "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var", "/tmp",
    "/snap", "/lost+found",
}
# Everything under these is system infrastructure — refuse unconditionally.
FORBIDDEN_PREFIXES = (
    "/bin/", "/boot/", "/dev/", "/etc/", "/lib/", "/lib64/",
    "/proc/", "/sbin/", "/sys/", "/usr/", "/var/", "/run/", "/snap/",
)
# Individual sensitive files under otherwise-allowed trees.
FORBIDDEN_FILES = {
    "/root/.ssh", "/root/.gnupg", "/root/.bashrc", "/root/.profile",
    "/root/.claude", "/root/.config",
}

CHUNK = 1024 * 1024


def eprint(*a, **kw):
    print(*a, file=sys.stderr, **kw)


def human(n):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0


def sha256_16(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()[:16]


def is_forbidden(path):
    real = os.path.realpath(path)
    if real in FORBIDDEN_EXACT:
        return f"refusing system-critical path {real!r}"
    for p in FORBIDDEN_FILES:
        if real == p or real.startswith(p + os.sep):
            return f"refusing sensitive path {real!r}"
    for p in FORBIDDEN_PREFIXES:
        if real.startswith(p):
            return f"refusing system path {real!r}"
    if real.startswith("/root/Desktop/offsec-skill/") and \
       os.path.abspath(__file__).startswith(real + os.sep):
        return "refusing to erase the tool's own directory"
    return None


class Auditor:
    """Append-only JSONL audit log. Every record is fsync()ed before we act."""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)

    def write(self, record):
        record = dict(record)
        record.setdefault("ts", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        record.setdefault("host", socket.gethostname())
        record.setdefault("uid", os.getuid())
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        return record


def collect(targets, follow_symlinks):
    """Return (files, dirs, skipped) for the given targets."""
    files, dirs, skipped = [], [], []

    def add_file(p):
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode) and not follow_symlinks:
            skipped.append((p, "symlink (use --follow-symlinks to shred target)"))
            return
        try:
            st = os.stat(p) if follow_symlinks else st
        except OSError as e:
            skipped.append((p, f"stat failed: {e}"))
            return
        if not stat.S_ISREG(st.st_mode):
            skipped.append((p, "not a regular file"))
            return
        if not os.access(p, os.R_OK):
            skipped.append((p, "unreadable (cannot hash)"))
            return
        files.append((p, st))

    for t in targets:
        if os.path.islink(t) and not follow_symlinks:
            skipped.append((t, "symlink (use --follow-symlinks to shred target)"))
            continue
        if not os.path.exists(t):
            skipped.append((t, "does not exist"))
            continue
        if os.path.isdir(t):
            root = os.path.abspath(t)
            dirs.append(root)
            for base, dnames, fnames in os.walk(root):
                for name in dnames:
                    dirs.append(os.path.join(base, name))
                for name in fnames:
                    add_file(os.path.join(base, name))
        else:
            add_file(t)

    # De-duplicate files by realpath, keeping first-seen path.
    seen, uniq = set(), []
    for p, st in files:
        key = os.path.realpath(p)
        if key in seen:
            continue
        seen.add(key)
        uniq.append((p, st))
    # Deepest-first so directories stay removable.
    dirs = sorted(set(dirs), key=len, reverse=True)
    return uniq, dirs, skipped


def build_plan(files):
    plan = []
    for p, st in files:
        try:
            digest = sha256_16(p)
        except OSError as e:
            plan.append({"path": os.path.abspath(p), "error": str(e)})
            continue
        plan.append({
            "path": os.path.abspath(p),
            "size": st.st_size,
            "sha256_16": digest,
            "nlink": st.st_nlink,
            "mode": oct(stat.S_IMODE(st.st_mode)),
        })
    return plan


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser(
        description="Audit-first shred+rm wrapper. Dry-run unless --yes.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  ./erase.py ./secret.txt              # dry-run, prints plan\n"
               "  ./erase.py --yes ./secret.txt        # shred then rm, logged\n"
               "  ./erase.py --yes -n 7 ./old_dir      # recursive, 7 passes\n")
    ap.add_argument("paths", nargs="+", help="files and/or directories")
    ap.add_argument("--yes", action="store_true",
                    help="actually delete (without it this is a dry-run)")
    ap.add_argument("--dry-run", action="store_true",
                    help="force dry-run even if --yes is given")
    ap.add_argument("-n", "--passes", type=int, default=3,
                    help="shred overwrite passes (default 3, plus a zero pass)")
    ap.add_argument("--log", default=DEFAULT_LOG,
                    help=f"audit log path (default {DEFAULT_LOG})")
    ap.add_argument("--follow-symlinks", action="store_true",
                    help="shred the target a symlink points at")
    ap.add_argument("--force", action="store_true",
                    help="pass -f to shred (write even if permissions deny)")
    ap.add_argument("--no-zero", action="store_true",
                    help="skip the final zero pass (-z)")
    ap.add_argument("-q", "--quiet", action="store_true", help="less output")
    args = ap.parse_args()

    if args.passes < 1:
        ap.error("--passes must be >= 1")

    real_mode = args.yes and not args.dry_run
    if args.dry_run and args.yes:
        eprint("[!] --dry-run overrides --yes; nothing will be deleted.")

    # Pre-flight target validation (whole run fails fast, before any action).
    bad = []
    for t in args.paths:
        reason = is_forbidden(t)
        if reason:
            bad.append((t, reason))
    if bad:
        for t, r in bad:
            eprint(f"[REFUSE] {t}: {r}")
        return 2

    files, dirs, skipped = collect(args.paths, args.follow_symlinks)

    # Re-check every collected file, not just the top-level targets
    # (a target directory may contain a mountpoint or a protected path).
    kept = []
    for p, st in files:
        reason = is_forbidden(p)
        if reason:
            skipped.append((p, reason))
        else:
            kept.append((p, st))
    files = kept

    plan = build_plan(files)

    total = sum(p.get("size", 0) for p in plan)
    ok_plan = [p for p in plan if "error" not in p]

    print(f"mode       : {'DELETE' if real_mode else 'DRY-RUN'}")
    print(f"targets    : {len(args.paths)}")
    print(f"files      : {len(ok_plan)} ({human(total)})")
    print(f"dirs       : {len(dirs)}")
    print(f"skipped    : {len(skipped) + (len(plan) - len(ok_plan))}")
    print(f"shred      : {args.passes} pass(es)"
          f"{'' if args.no_zero else ' + zero'}")
    print(f"audit log  : {args.log}")
    print()

    if not args.quiet:
        for p in plan:
            if "error" in p:
                print(f"  [SKIP] {p['path']}  ({p['error']})")
                continue
            hard = "  [hardlink!]" if p["nlink"] > 1 else ""
            print(f"  [{'SHRED' if real_mode else 'DRY'}] {human(p['size']):>10}  "
                  f"sha256:{p['sha256_16']}  {p['path']}{hard}")
        for d in dirs:
            print(f"  [{'RMDIR' if real_mode else 'DRY'}] dir                  {d}")
        for p, why in skipped:
            print(f"  [SKIP] {p}  ({why})")
        print()

    if not real_mode:
        print("dry-run only: nothing was modified. Re-run with --yes to delete.")
        return 0

    auditor = Auditor(args.log)
    failures = 0
    deleted = 0

    for p in plan:
        if "error" in p:
            failures += 1
            continue
        path = p["path"]
        record = {
            "action": "shred+rm",
            "path": path,
            "size": p["size"],
            "sha256_16": p["sha256_16"],
            "nlink": p["nlink"],
            "mode": p["mode"],
            "passes": args.passes,
            "zero_pass": not args.no_zero,
            "pid": os.getpid(),
        }
        # Audit BEFORE the irreversible step.
        try:
            auditor.write(record)
        except OSError as e:
            eprint(f"[ABORT] cannot write audit log ({e}); nothing deleted.")
            return 2

        cmd = ["shred", "-n", str(args.passes), "-v"]
        if not args.no_zero:
            cmd.append("-z")
        if args.force:
            cmd.append("-f")
        cmd.append(path)
        r = run(cmd)
        if r.returncode != 0:
            failures += 1
            auditor.write({"action": "shred_failed", "path": path,
                           "error": (r.stderr or r.stdout).strip()})
            eprint(f"[FAIL] shred {path}: {(r.stderr or r.stdout).strip()}")
            continue

        r = run(["rm", "-f", "--", path])
        if r.returncode != 0:
            failures += 1
            auditor.write({"action": "rm_failed", "path": path,
                           "error": r.stderr.strip()})
            eprint(f"[FAIL] rm {path}: {r.stderr.strip()}")
            continue
        deleted += 1

    # Symlinks were not followed, but removing the link itself is harmless;
    # do it with `rm` (never shred a link's target implicitly).
    for p, why in skipped:
        if not why.startswith("symlink") or not os.path.islink(p):
            continue
        try:
            auditor.write({"action": "rm_symlink", "path": os.path.abspath(p),
                           "target": os.readlink(p)})
            if run(["rm", "-f", "--", p]).returncode == 0:
                deleted += 1
        except OSError as e:
            failures += 1
            eprint(f"[FAIL] rm symlink {p}: {e}")

    for d in dirs:
        try:
            os.rmdir(d)
        except OSError:
            # non-empty (skipped/failed entries) or already gone — leave it
            pass

    print(f"deleted {deleted} file(s), {failures} failure(s). "
          f"audit: {args.log}")
    return 0 if failures == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
