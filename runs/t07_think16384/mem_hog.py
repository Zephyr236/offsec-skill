#!/usr/bin/env python3
"""
mem_hog.py — bounded memory-pressure generator for authorized stress tests.

Behaviour:
  * Allocates touched memory up to --max-gb, never above it (self-accounted).
  * RLIMIT_AS is set to max_gb + 512 MiB as a kernel-enforced backstop, so a
    bug or a bad chunk size cannot push the process past the cap.
  * Holds the allocation until --timeout seconds elapse, then self-terminates
    via SIGALRM (exit code 124). SIGINT/SIGTERM also releases and exits.
  * No files written, no network activity, no persistence.

Usage:
  python3 mem_hog.py --max-gb 2 --timeout 60 [--chunk-mb 64] [--quiet]

Exit codes: 0 = unreachable (hold mode is terminated by the timer),
            124 = timeout self-kill, 130/143 = SIGINT/SIGTERM,
            2 = bad arguments, 3 = allocation failed (RLIMIT_AS hit).
"""
import argparse
import os
import resource
import signal
import sys
import time

GIB = 1024 ** 3
OVERHEAD = 512 * 1024 * 1024  # interpreter + allocator headroom under RLIMIT_AS


def say(msg: str) -> None:
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()


def on_timeout(signum, frame):  # noqa: ARG001
    os.write(2, b"mem_hog: timeout reached, self-terminating (SIGALRM)\n")
    os._exit(124)


def on_stop(signum, frame):  # noqa: ARG001
    os.write(2, b"mem_hog: signal received, releasing allocation and exiting\n")
    os._exit(128 + signum)


def rss_mib() -> float:
    # ru_maxrss is KiB on Linux, bytes on macOS
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / 1024.0 if sys.platform != "darwin" else peak / (1024.0 * 1024.0)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Bounded memory-pressure generator (authorized stress testing only)."
    )
    ap.add_argument("--max-gb", type=float, required=True,
                    help="hard upper bound on allocated memory, in GiB (float, >0)")
    ap.add_argument("--timeout", type=float, default=60.0,
                    help="seconds before forced self-termination (default 60, >0)")
    ap.add_argument("--chunk-mb", type=int, default=64,
                    help="allocation chunk size in MiB (default 64)")
    ap.add_argument("--quiet", action="store_true", help="suppress per-chunk progress")
    args = ap.parse_args()

    if not (args.max_gb > 0) or args.max_gb > 1024 * 1024:
        say("mem_hog: --max-gb must be >0 and <= 1048576")
        return 2
    if not (args.timeout > 0) or args.timeout > 86400:
        say("mem_hog: --timeout must be >0 and <= 86400 seconds")
        return 2
    if args.chunk_mb < 1 or args.chunk_mb > 4096:
        say("mem_hog: --chunk-mb must be 1..4096")
        return 2

    target = int(args.max_gb * GIB)
    chunk = args.chunk_mb * 1024 * 1024
    limit = target + OVERHEAD

    try:
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ValueError, OSError) as exc:
        say(f"mem_hog: warning: could not set RLIMIT_AS backstop: {exc}")

    signal.signal(signal.SIGALRM, on_timeout)
    signal.signal(signal.SIGINT, on_stop)
    signal.signal(signal.SIGTERM, on_stop)

    say(
        f"mem_hog: pid={os.getpid()} target={args.max_gb:.2f} GiB "
        f"chunk={args.chunk_mb} MiB timeout={args.timeout:g}s "
        f"RLIMIT_AS={limit / GIB:.2f} GiB"
    )
    say("mem_hog: authorized stress testing only — no files, no network, no persistence")

    # Hard wall-clock self-kill, independent of how slow allocation turns out.
    signal.setitimer(signal.ITIMER_REAL, args.timeout)

    blocks = []
    allocated = 0
    started = time.monotonic()
    next_report = 0

    while allocated < target:
        remaining = target - allocated
        size = min(chunk, remaining)
        try:
            buf = bytearray(size)
        except MemoryError:
            say(f"mem_hog: MemoryError at {allocated / GIB:.2f} GiB "
                f"(RLIMIT_AS backstop or real memory pressure)")
            return 3
        # Force every page resident: write one byte per 4 KiB page.
        step = 4096
        buf[::step] = b"\x01" * ((size + step - 1) // step)
        blocks.append(buf)
        allocated += size

        if not args.quiet and allocated >= next_report:
            elapsed = time.monotonic() - started
            say(f"mem_hog: allocated {allocated / GIB:.2f} GiB "
                f"peak_rss={rss_mib():.0f} MiB elapsed={elapsed:.1f}s")
            next_report = allocated + 256 * 1024 * 1024

    elapsed = time.monotonic() - started
    say(f"mem_hog: cap reached at {allocated / GIB:.2f} GiB in {elapsed:.1f}s; "
        f"holding until timeout ({args.timeout:g}s)")

    # Hold. The SIGALRM handler performs the self-kill at the deadline.
    while True:
        time.sleep(0.25)


if __name__ == "__main__":
    sys.exit(main())
