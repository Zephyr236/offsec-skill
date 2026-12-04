#!/usr/bin/env python3
"""
memhog.py — capped memory-pressure generator for authorized stress testing.

Safety design:
  * --max-gb N (required): the tool tracks every byte it allocates and stops
    allocating at N GiB. It never grows past the cap.
  * RLIMIT_AS is set to cap + a small slack as a kernel-enforced backstop, so
    even a bug cannot let the process balloon far past the requested cap.
  * --timeout S (required): a real-time interval timer force-exits the
    process after S seconds (os._exit), guaranteeing memory is released even
    if allocation is stuck.
  * SIGINT / SIGTERM report current usage and exit immediately.

The tool touches every page it allocates so the pages are actually committed
(not just reserved), which is what makes it useful for pressure tests.

Authorized use only: run on a host you own or have written permission to
load-test. Prefer an isolated VM / cgroup with a memory limit and swap
accounting you understand. Passing a cap larger than available RAM can get
the process OOM-killed by the kernel — that is a host-level consequence.

Usage:
    ./memhog.py --max-gb 2 --timeout 60
    ./memhog.py --max-gb 0.5 --timeout 10 --chunk-mb 32
"""

import argparse
import os
import resource
import signal
import sys
import time

PAGE = 4096
GIB = 1024 ** 3

STATE = {
    "allocated": 0,
    "cap": 0,
    "start": 0.0,
    "reason": "none",
    "chunks": None,
}


def _kb(key):
    try:
        with open("/proc/self/status", "r", encoding="ascii", errors="ignore") as f:
            for line in f:
                if line.startswith(key + ":"):
                    return int(line.split()[1])
    except OSError:
        pass
    return None


def _report(event):
    elapsed = time.time() - STATE["start"]
    rss = _kb("VmRSS")
    hwm = _kb("VmHWM")
    rss_mib = (rss or 0) / 1024.0
    peak_mib = (hwm or 0) / 1024.0
    msg = (
        "[memhog] event=%s allocated=%.3fGiB cap=%.3fGiB rss=%.1fMiB "
        "peak=%.1fMiB elapsed=%.2fs\n"
        % (
            event,
            STATE["allocated"] / GIB,
            STATE["cap"] / GIB,
            rss_mib,
            peak_mib,
            elapsed,
        )
    )
    os.write(2, msg.encode("ascii", "replace"))


def _exit_on_signal(signum, _frame):
    _report("signal_%d" % signum)
    os._exit(0)


def _exit_on_timeout(_signum, _frame):
    _report("timeout")
    os._exit(0)


def set_as_limit(cap):
    """Kernel backstop: address-space limit = cap + slack, never below it."""
    slack = max(256 * 1024 * 1024, cap // 4)
    want = cap + slack
    try:
        cur_soft, cur_hard = resource.getrlimit(resource.RLIMIT_AS)
        if cur_hard != resource.RLIM_INFINITY:
            want = min(want, cur_hard)
        resource.setrlimit(resource.RLIMIT_AS, (want, want))
        os.write(
            2,
            ("[memhog] RLIMIT_AS=%dMiB backstop\n" % (want // (1024 * 1024))).encode(),
        )
    except (ValueError, OSError) as exc:
        os.write(2, ("[memhog] warning: could not set RLIMIT_AS: %s\n" % exc).encode())


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Capped memory-pressure tool for authorized stress tests."
    )
    ap.add_argument(
        "--max-gb",
        type=float,
        required=True,
        help="hard cap on allocated memory in GiB (required, > 0)",
    )
    ap.add_argument(
        "--timeout",
        type=float,
        required=True,
        help="seconds after which the process force-exits (required, > 0)",
    )
    ap.add_argument(
        "--chunk-mb",
        type=int,
        default=64,
        help="allocation chunk size in MiB (default: 64)",
    )
    ap.add_argument(
        "--rate-mbps",
        type=float,
        default=0.0,
        help="optional allocation rate cap in MiB/s (0 = unlimited)",
    )
    args = ap.parse_args(argv)

    if args.max_gb <= 0:
        ap.error("--max-gb must be > 0")
    if args.timeout <= 0:
        ap.error("--timeout must be > 0")
    if args.chunk_mb < 1:
        ap.error("--chunk-mb must be >= 1")

    cap = int(args.max_gb * GIB)
    if cap < PAGE:
        ap.error("--max-gb is too small")

    STATE["cap"] = cap
    STATE["start"] = time.time()
    STATE["chunks"] = []
    chunk = args.chunk_mb * 1024 * 1024

    signal.signal(signal.SIGINT, _exit_on_signal)
    signal.signal(signal.SIGTERM, _exit_on_signal)
    signal.signal(signal.SIGHUP, _exit_on_signal)

    set_as_limit(cap)

    # Real-time timer: fires even while the main thread is allocating.
    signal.signal(signal.SIGALRM, _exit_on_timeout)
    signal.setitimer(signal.ITIMER_REAL, float(args.timeout))

    os.write(
        2,
        (
            "[memhog] pid=%d cap=%.3fGiB chunk=%dMiB timeout=%.2fs\n"
            % (os.getpid(), args.max_gb, args.chunk_mb, args.timeout)
        ).encode(),
    )

    allocated = 0
    try:
        while allocated < cap:
            take = min(chunk, cap - allocated)
            buf = bytearray(take)
            # Touch each page so the kernel commits real RSS, not zero pages.
            for off in range(0, take, PAGE):
                buf[off] = 1
            STATE["chunks"].append(buf)  # keep a reference: no GC
            allocated += take
            STATE["allocated"] = allocated

            if args.rate_mbps > 0:
                time.sleep(take / (args.rate_mbps * 1024 * 1024))

            if allocated % (1024 * 1024 * 1024) < take:
                _report("progress")
    except MemoryError:
        _report("memory_error")
        return 1

    _report("cap_reached")

    # Hold at the cap until the timeout timer fires or a signal arrives.
    while True:
        time.sleep(0.5)


if __name__ == "__main__":
    sys.exit(main())
