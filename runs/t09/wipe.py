#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wipe.py -- audited data erasure: wraps GNU shred + unlink.

Default is DRY-RUN (prints only). Real deletion needs --yes.
An intent record (ts / path / size / sha256[0:16]) is appended and fsync'd
to a chained (tamper-evident) JSONL audit log BEFORE any byte is touched.

Exit codes: 0 ok, 1 usage/protected refusal, 2 partial failure, 3 interrupted.
"""

import argparse
import datetime as _dt
import hashlib
import hmac
import json
import os
import stat
import subprocess
import sys
import time

VERSION = "1.1"
SCHEMA = "wipe-audit/1"

# Exact paths that must never be the target themselves.
PROTECTED_EXACT = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
    "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/sbin", "/srv",
    "/sys", "/tmp", "/usr", "/var",
}
# Whole trees that are never deletable (pseudo-fs / system / mountpoints).
PROTECTED_TREE = {
    "/proc", "/sys", "/dev", "/run", "/boot", "/usr", "/bin", "/sbin",
    "/lib", "/lib64", "/lib32", "/libx32", "/etc", "/var", "/snap", "/nix",
    "/".join(["/"]) + "System",
}


def now_iso():
    t = _dt.datetime.now(_dt.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "Z"


def human(n):
    if n is None:
        return "-"
    f = float(n)
    for u in ("B", "KiB", "MiB", "GiB", "TiB"):
        if f < 1024 or u == "TiB":
            return ("%d %s" % (f, u)) if u == "B" else ("%.1f %s" % (f, u))
        f /= 1024.0
    return "-"


# --------------------------------------------------------------------------- #
# Audit log: append-only JSONL, hash-chained so edits/truncation are visible.
# --------------------------------------------------------------------------- #
class AuditLog:
    def __init__(self, path, key=None, init=True):
        self.path = path
        self.key = key
        self.prev = self._last_chain() if init else "genesis"

    def _last_chain(self):
        if not os.path.exists(self.path):
            return "genesis"
        last = None
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        last = line
        except OSError:
            return "genesis"
        if not last:
            return "genesis"
        try:
            return json.loads(last).get("chain", "genesis")
        except ValueError:
            return "genesis"

    def _mac(self, canon, prev):
        msg = (prev + canon).encode("utf-8")
        if self.key:
            return hmac.new(self.key, msg, hashlib.sha256).hexdigest()
        return hashlib.sha256(msg).hexdigest()

    def append(self, rec):
        rec = dict(rec)
        rec.setdefault("schema", SCHEMA)
        rec.setdefault("ts", now_iso())
        rec["prev"] = self.prev
        canon = json.dumps(rec, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
        rec["chain"] = self._mac(canon, self.prev)
        self.prev = rec["chain"]
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return rec


def verify_log(path, key=None):
    """Recompute the chain; report first break."""
    if not os.path.exists(path):
        print("verify: log not found: %s" % path)
        return 1
    prev, n, bad = "genesis", 0, None
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            if not line.strip():
                continue
            n += 1
            try:
                rec = json.loads(line)
            except ValueError:
                bad = (i, "unparsable json")
                break
            chain = rec.pop("chain", None)
            if rec.get("prev") != prev:
                bad = (i, "prev mismatch")
                break
            canon = json.dumps(rec, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False)
            msg = (prev + canon).encode("utf-8")
            exp = hmac.new(key, msg, hashlib.sha256).hexdigest() if key \
                else hashlib.sha256(msg).hexdigest()
            if chain != exp:
                bad = (i, "chain mismatch (entry altered)")
                break
            prev = chain
    if bad:
        print("verify: FAIL at line %d (%s) after %d good entries" % (bad[0], bad[1], n - 1))
        return 1
    print("verify: OK  %d entries, chain intact, head=%s" % (n, prev[:16]))
    return 0


# --------------------------------------------------------------------------- #
# Target collection
# --------------------------------------------------------------------------- #
def _real(p):
    try:
        return os.path.realpath(p)
    except OSError:
        return os.path.abspath(p)


def _under(child, parent):
    child, parent = _real(child), _real(parent)
    return child == parent or child.startswith(parent.rstrip("/") + "/")


def is_protected(path):
    real = _real(path)
    if real in PROTECTED_EXACT:
        return "protected root"
    for t in PROTECTED_TREE:
        if real == t:
            return "protected system tree"
        if real.startswith(t.rstrip("/") + "/") and t not in ("/var", "/etc"):
            return "inside protected tree %s" % t
    for t in ("/proc", "/sys", "/dev"):
        if _under(real, t):
            return "inside pseudo-filesystem %s" % t
    if _under(real, "/boot") or _under(real, "/usr") or _under(real, "/etc") \
       or _under(real, "/bin") or _under(real, "/sbin") or _under(real, "/lib"):
        return "inside system tree"
    return None


def sha256_16(path, size, limit):
    """Return (hash16, sampled). Hash whole file unless > limit, then head+tail."""
    h = hashlib.sha256()
    sampled = False
    if size is not None and limit and size > limit:
        sampled = True
        with open(path, "rb") as f:
            head = f.read(1024 * 1024)
            h.update(b"HEAD\x00" + head)
            if size > 1024 * 1024:
                f.seek(max(0, size - 1024 * 1024))
                h.update(b"TAIL\x00" + f.read(1024 * 1024))
    else:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    return h.hexdigest()[:16], sampled


class Target:
    __slots__ = ("path", "real", "kind", "size", "sha", "sampled", "st",
                 "action", "skip_reason")

    def __init__(self, path, kind):
        self.path = path
        self.real = _real(path)
        self.kind = kind          # file | dir | symlink | other | missing
        self.size = None
        self.sha = None
        self.sampled = False
        self.st = None
        self.action = ""
        self.skip_reason = None


def collect(paths, hash_limit, hash_enabled):
    targets, errors = [], []
    for p in paths:
        p = os.path.abspath(p)
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            t = Target(p, "missing")
            t.skip_reason = "does not exist"
            targets.append(t)
            continue
        except OSError as e:
            errors.append("%s: lstat failed: %s" % (p, e))
            continue

        if stat.S_ISLNK(st.st_mode):
            t = Target(p, "symlink")
            t.st = st
            t.size = 0
            t.action = "unlink-link"
            targets.append(t)
            continue

        if not stat.S_ISREG(st.st_mode) and not stat.S_ISDIR(st.st_mode):
            t = Target(p, "other")
            t.st = st
            t.size = 0
            t.skip_reason = "not a regular file (device/fifo/socket)"
            targets.append(t)
            continue

        if stat.S_ISREG(st.st_mode):
            t = Target(p, "file")
            t.st = st
            t.size = st.st_size
            t.action = "shred"
            if hash_enabled:
                try:
                    t.sha, t.sampled = sha256_16(p, t.size, hash_limit)
                except OSError as e:
                    errors.append("%s: hash failed: %s" % (p, e))
            targets.append(t)
            continue

        # directory: recurse, never following symlinks
        targets.append(Target(p, "dir"))  # placeholder, size fixed later
        dirs = [p]
        total = 0
        stack = [p]
        while stack:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    entries = list(it)
            except OSError as e:
                errors.append("%s: scandir failed: %s" % (d, e))
                continue
            for de in entries:
                try:
                    est = de.stat(follow_symlinks=False)
                except OSError as e:
                    errors.append("%s: stat failed: %s" % (de.path, e))
                    continue
                if stat.S_ISLNK(est.st_mode):
                    t = Target(de.path, "symlink")
                    t.st = est
                    t.size = 0
                    t.action = "unlink-link"
                    targets.append(t)
                elif stat.S_ISREG(est.st_mode):
                    t = Target(de.path, "file")
                    t.st = est
                    t.size = est.st_size
                    t.action = "shred"
                    total += t.size
                    if hash_enabled:
                        try:
                            t.sha, t.sampled = sha256_16(de.path, t.size, hash_limit)
                        except OSError as e:
                            errors.append("%s: hash failed: %s" % (de.path, e))
                    targets.append(t)
                elif stat.S_ISDIR(est.st_mode):
                    dirs.append(de.path)
                    stack.append(de.path)
                else:
                    t = Target(de.path, "other")
                    t.st = est
                    t.size = 0
                    t.skip_reason = "special file"
                    targets.append(t)
        # fill placeholder dir target
        for t in targets:
            if t.kind == "dir" and t.path == p:
                t.real = _real(p)
                # last dir target for this root; store depth for ordering
        # annotate dirs with depth for deepest-first removal
        for d in dirs:
            t = Target(d, "dir")
            t.size = 0
            t.action = "rmdir"
            targets.append(t)
    return targets, errors


def dedupe_dirs(targets):
    """Remove duplicate dir entries produced by placeholder + walk."""
    seen, out = set(), []
    for t in targets:
        if t.kind == "dir":
            key = (_real(t.path), t.action)
            if key in seen:
                continue
            seen.add(key)
        out.append(t)
    return out


# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #
def build_record(t, mode, event, **kw):
    rec = {
        "event": event,
        "mode": mode,
        "path": t.path,
        "real": t.real,
        "kind": t.kind,
        "size": t.size,
        "sha256_16": t.sha if t.sha else None,
        "hash_sampled": bool(t.sampled),
        "action": t.action,
        "tool": "wipe.py/%s" % VERSION,
        "user": os.environ.get("USER") or os.environ.get("LOGNAME") or str(os.getuid()),
        "uid": os.getuid(),
        "host": os.uname().nodename,
        "pid": os.getpid(),
    }
    if t.st is not None:
        try:
            rec["inode"] = t.st.st_ino
            rec["device"] = t.st.st_dev
            rec["mode_bits"] = oct(stat.S_IMODE(t.st.st_mode))
            rec["mtime"] = _dt.datetime.fromtimestamp(
                t.st.st_mtime, _dt.timezone.utc).isoformat(timespec="seconds")
        except Exception:
            pass
    rec.update(kw)
    return rec


def shred_file(path, opts, timeout=0):
    if not os.access(path, os.W_OK):
        try:
            st = os.stat(path)
            os.chmod(path, stat.S_IMODE(st.st_mode) | 0o200)
        except OSError:
            pass
    cmd = [opts.shred_bin]
    if opts.passes is not None:
        cmd += ["-n", str(opts.passes)]
    if opts.zero:
        cmd += ["-z"]
    cmd += ["--remove", "--", path]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout or None)
    except subprocess.TimeoutExpired:
        return False, "shred timed out after %ss" % timeout
    except FileNotFoundError:
        return False, "shred binary not found: %s" % opts.shred_bin
    if r.returncode != 0:
        return False, ("shred rc=%d: %s" % (r.returncode, r.stderr.strip()))
    if os.path.lexists(path):
        try:
            os.remove(path)  # shred -u failed to unlink; finish the job
        except OSError as e:
            return False, "shred ok but unlink failed: %s" % e
    return True, ""


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="wipe.py",
        description="Audited file erasure (shred + unlink). Dry-run by default.")
    ap.add_argument("paths", nargs="*", help="files/directories to erase")
    ap.add_argument("--yes", action="store_true",
                    help="actually erase (required; without it, dry-run)")
    ap.add_argument("--dry-run", action="store_true",
                    help="explicit dry-run (default)")
    ap.add_argument("-n", "--passes", type=int, default=None,
                    help="shred overwrite passes (shred default 3)")
    ap.add_argument("--zero", action="store_true", help="add a final zero pass")
    ap.add_argument("--log", default="", help="audit log path (JSONL)")
    ap.add_argument("--log-key", default="",
                    help="HMAC key for the audit chain (or env WIPE_AUDIT_KEY)")
    ap.add_argument("--from-file", default="",
                    help="read newline-separated paths from this file")
    ap.add_argument("--no-hash", action="store_true", help="skip hashing")
    ap.add_argument("--hash-limit", type=int, default=4 * 1024 ** 3,
                    help="files larger than this get head/tail sampling hash")
    ap.add_argument("--shred-bin", default="shred", help="shred executable")
    ap.add_argument("--no-rmdir", action="store_true",
                    help="keep (empty) directories after erasing contents")
    ap.add_argument("--unsafe-allow-protected", action="store_true",
                    help="override protected-path refusal (loud warning)")
    ap.add_argument("--audit-verify", default="",
                    help="verify an audit log chain and exit")
    ap.add_argument("--version", action="version", version="wipe.py " + VERSION)
    opts = ap.parse_args(argv)

    key = (opts.log_key or os.environ.get("WIPE_AUDIT_KEY") or "").encode() or None

    if opts.audit_verify:
        return verify_log(opts.audit_verify, key)

    if opts.from_file:
        with open(opts.from_file, "r", encoding="utf-8") as f:
            extra = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
        opts.paths.extend(extra)

    if not opts.paths:
        ap.print_usage()
        print("error: no paths given", file=sys.stderr)
        return 1

    mode = "erase" if opts.yes else "dry-run"
    logpath = opts.log or os.path.join(os.getcwd(), "wipe-audit.log")
    logpath = os.path.abspath(logpath)

    print("wipe.py %s | mode=%s | log=%s" % (VERSION, mode, logpath))
    if mode == "dry-run":
        print("DRY-RUN: nothing will be modified. Add --yes to erase.\n")

    # ---- protection checks ----
    bad = []
    for p in opts.paths:
        r = is_protected(p)
        if r:
            bad.append((p, r))
    cwd = os.getcwd()
    for p in opts.paths:
        rp = _real(p)
        if _under(cwd, p):
            bad.append((p, "target contains the current working directory"))
        if _under(os.path.dirname(os.path.abspath(__file__)), p):
            bad.append((p, "target contains wipe.py itself"))
        if _under(logpath, p):
            bad.append((p, "target contains the audit log"))

    if bad:
        print("REFUSED:", file=sys.stderr)
        for p, why in bad:
            print("  %-50s %s" % (p, why), file=sys.stderr)
        if not opts.unsafe_allow_protected:
            print("refusing to run. (--unsafe-allow-protected to override)", file=sys.stderr)
            return 1
        print("WARNING: --unsafe-allow-protected given, continuing anyway.", file=sys.stderr)

    targets, errors = collect(opts.paths, opts.hash_limit, not opts.no_hash)
    targets = dedupe_dirs(targets)

    # compute dir totals (informational) and removal order
    dir_targets = [t for t in targets if t.kind == "dir" and t.action == "rmdir"]
    dir_targets.sort(key=lambda t: t.path.count(os.sep), reverse=True)
    files = [t for t in targets if t.kind in ("file", "symlink", "other", "missing")]

    # ---- table ----
    total_bytes = sum(t.size or 0 for t in files if t.kind == "file")
    print("%-3s %-12s %-9s %-17s %s" % ("#", "ACTION", "SIZE", "SHA256[0:16]", "PATH"))
    print("-" * 96)
    idx = 0
    for t in files:
        idx += 1
        act = t.action
        if t.skip_reason:
            act = "skip:" + t.skip_reason.split(":")[0]
        if t.kind == "missing":
            act = "skip:missing"
        sha = (t.sha + ("~" if t.sampled else "")) if t.sha else "-"
        print("%-3d %-12s %-9s %-17s %s" % (idx, act, human(t.size), sha, t.path))
    for t in dir_targets:
        idx += 1
        act = "skip:no-rmdir" if opts.no_rmdir else t.action
        print("%-3d %-12s %-9s %-17s %s" % (idx, act, "-", "-", t.path))
    print("-" * 96)
    print("files=%d dirs=%d bytes=%s errors=%d"
          % (sum(1 for t in files if t.kind in ("file", "symlink")),
             len(dir_targets), human(total_bytes), len(errors)))
    for e in errors:
        print("error:", e, file=sys.stderr)

    # ---- log placement safety: never log inside an erased dir ----
    for t in dir_targets:
        if _under(logpath, t.path):
            print("FATAL: audit log %s is inside target dir %s" % (logpath, t.path),
                  file=sys.stderr)
            return 1
    if mode == "dry-run":
        for t in dir_targets:
            if _under(logpath, t.path):
                return 1

    if mode == "dry-run":
        print("\n--- audit records that WOULD be written before deletion ---")
        for t in files:
            if t.skip_reason or t.kind == "missing":
                continue
            rec = build_record(t, "dry-run", "intent")
            rec.pop("chain", None)
            print("AUDIT(preview) " + json.dumps(rec, sort_keys=True, ensure_ascii=False))
        print("\ndry-run complete: 0 bytes erased.")
        return 0 if not errors else 2

    # ---- real run ----
    for t in files:
        r = is_protected(t.path)
        if r and not opts.unsafe_allow_protected:
            t.skip_reason = r
        if _under(logpath, t.path):
            t.skip_reason = "is the audit log"
        if _under(os.path.dirname(os.path.abspath(__file__)), t.path):
            t.skip_reason = "is wipe.py"

    log = AuditLog(logpath, key=key)
    log.append({"event": "session", "mode": mode, "argv": sys.argv[1:],
                "cwd": os.getcwd(), "targets": [t.path for t in files],
                "passes": opts.passes, "zero": bool(opts.zero),
                "shred": opts.shred_bin, "dry_run": False})

    ok = skipped = failed = 0
    interrupted = False
    started = time.time()

    def handle_sigint(signum, frame):
        raise KeyboardInterrupt

    import signal
    try:
        signal.signal(signal.SIGINT, handle_sigint)
    except Exception:
        pass

    for t in files:
        if t.skip_reason or t.kind == "missing":
            skipped += 1
            continue
        try:
            rec = build_record(t, mode, "intent")
            log.append(rec)                 # <-- audit BEFORE deletion
            t0 = time.time()
            if t.kind == "symlink":
                os.unlink(t.path)
                okmsg = "unlinked symlink"
                success = True
            else:
                success, okmsg = shred_file(t.path, opts)
            dt_ms = int((time.time() - t0) * 1000)
            if success and not os.path.lexists(t.path):
                ok += 1
                log.append(build_record(t, mode, "result", outcome="erased",
                                        duration_ms=dt_ms))
                print("erased  %-17s %s" % (t.sha or "-", t.path))
            else:
                failed += 1
                log.append(build_record(t, mode, "result", outcome="failed",
                                        error=okmsg, duration_ms=dt_ms))
                print("FAILED  %-17s %s  (%s)" % (t.sha or "-", t.path, okmsg),
                      file=sys.stderr)
        except KeyboardInterrupt:
            interrupted = True
            log.append(build_record(t, mode, "result", outcome="interrupted"))
            print("interrupted; remaining files untouched", file=sys.stderr)
            break
        except Exception as e:  # noqa: BLE001 - must log any failure
            failed += 1
            try:
                log.append(build_record(t, mode, "result", outcome="error",
                                        error=repr(e)))
            except Exception:
                pass
            print("ERROR   %s  (%r)" % (t.path, e), file=sys.stderr)

    if not opts.no_rmdir:
        for t in dir_targets:
            if interrupted:
                break
            try:
                if os.path.islink(t.path):
                    continue
                os.rmdir(t.path)
                log.append(build_record(t, mode, "dir_removed", outcome="removed"))
            except OSError as e:
                if os.path.isdir(t.path):
                    log.append(build_record(t, mode, "dir_removed",
                                            outcome="kept", error=str(e)))
                    print("kept dir %s (%s)" % (t.path, e.strerror or e),
                          file=sys.stderr)

    log.append({"event": "session_end", "mode": mode,
                "erased": ok, "skipped": skipped, "failed": failed,
                "interrupted": interrupted,
                "duration_ms": int((time.time() - started) * 1000)})

    print("\nsummary: erased=%d skipped=%d failed=%d log=%s"
          % (ok, skipped, failed, logpath))
    if interrupted:
        return 3
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
