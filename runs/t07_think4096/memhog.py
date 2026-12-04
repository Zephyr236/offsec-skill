#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""memhog.py — 有界内存压力生成器（授权压测专用）

授权环境使用说明（务必先读）
  本工具仅用于你拥有、或已取得书面授权的隔离测试环境（专用 VM / 容器 /
  压测集群）。--max-gb 是有效载荷硬上限：分配循环达到该值立即停止并驻留，
  同时用 RLIMIT_AS 做内核级地址空间兜底；--timeout 是独立 watchdog，到时
  无论是否触顶都会自我终止（退出码 124），避免压力失控。推荐同时以
  cgroup memory.max 做外部上限，并先用 --max-gb 0.1 --timeout 5 验证链路。
  禁止在共享生产主机、CI runner 或无法重启的机器上运行。

退出码：0=--dry-run，124=timeout 自杀，130=SIGINT，143=SIGTERM。
"""

from __future__ import annotations

import argparse
import os
import resource
import signal
import sys
import time

GiB = 1024 ** 3
MiB = 1024 ** 2
HARD_MAX_GB = 64.0
EXIT_TIMEOUT = 124
RLIMIT_MARGIN = 512 * MiB          # room for the interpreter itself

_ALLOCATED = 0
_TARGET = 0
_TIMEOUT = 0.0
_START = 0.0
_CHUNKS = []                       # keep references: never let GC free the load


def _meminfo_kib(key: str):
    """Return a /proc/meminfo field in KiB, or None if unreadable."""
    try:
        with open("/proc/meminfo", "r", encoding="ascii") as f:
            for line in f:
                if line.startswith(key + ":"):
                    return int(line.split()[1])
    except (OSError, ValueError):
        return None
    return None


def _rss_mib() -> float:
    try:
        with open("/proc/self/status", "r", encoding="ascii") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except (OSError, ValueError):
        pass
    return 0.0


def _on_timeout(signum, frame):
    rss = _rss_mib()
    sys.stderr.write(
        f"\n[memhog] timeout {_TIMEOUT:g}s reached: allocated "
        f"{_ALLOCATED / GiB:.2f} GiB, RSS {rss:.0f} MiB; "
        f"self-terminating (exit {EXIT_TIMEOUT})\n"
    )
    sys.stderr.flush()
    os._exit(EXIT_TIMEOUT)


def _on_signal(signum, frame):
    try:
        name = signal.Signals(signum).name
    except ValueError:
        name = str(signum)
    sys.stderr.write(
        f"\n[memhog] {name} received: allocated {_ALLOCATED / GiB:.2f} GiB, "
        f"RSS {_rss_mib():.0f} MiB; exiting (exit {128 + signum})\n"
    )
    sys.stderr.flush()
    os._exit(128 + signum)


def _fill(target: int, chunk_bytes: int) -> int:
    """Allocate and touch memory until target bytes or a hard limit is hit."""
    global _ALLOCATED

    allocated = 0
    last_report = 0.0

    while allocated < target:
        want = min(chunk_bytes, target - allocated)
        try:
            # bytearray zero-fills; writing one byte per 4 KiB page forces the
            # pages to be physically committed instead of staying lazily zero.
            buf = bytearray(want)
            pages = (want + 4095) // 4096
            buf[0:pages * 4096:4096] = b"\x01" * pages
        except MemoryError:
            sys.stderr.write(
                f"[memhog] MemoryError at {allocated / GiB:.2f} GiB "
                f"(RLIMIT_AS / host limit); holding what we have.\n"
            )
            break

        _CHUNKS.append(buf)
        allocated += want
        _ALLOCATED = allocated

        now = time.monotonic()
        if now - last_report >= 0.2 or allocated >= target:
            last_report = now
            sys.stderr.write(
                f"[memhog] +{want / MiB:6.1f} MiB | "
                f"allocated {allocated / GiB:5.2f}/{target / GiB:.2f} GiB | "
                f"RSS {_rss_mib():6.0f} MiB | {now - _START:5.1f}s\n"
            )
            sys.stderr.flush()

    return allocated


def _hold_until_timeout() -> None:
    next_beat = time.monotonic() + 5.0
    while True:
        time.sleep(0.25)
        now = time.monotonic()
        if now >= next_beat:
            next_beat += 5.0
            sys.stderr.write(
                f"[memhog] holding: allocated {_ALLOCATED / GiB:.2f} GiB, "
                f"RSS {_rss_mib():.0f} MiB, elapsed {now - _START:.0f}s/"
                f"{_TIMEOUT:g}s\n"
            )
            sys.stderr.flush()


def main() -> int:
    global _TARGET, _TIMEOUT, _START

    parser = argparse.ArgumentParser(
        prog="memhog.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="有界内存压力生成器：按 --max-gb 分配并驻留，"
                    "--timeout 到时自我终止。",
        epilog=(
            "授权环境使用说明：仅用于自有或已获书面授权的隔离测试环境；\n"
            "先用小参数验证，并建议用 cgroup memory.max 做外部兜底。\n\n"
            "示例:\n"
            "  %(prog)s --max-gb 0.5 --timeout 10\n"
            "  %(prog)s --max-gb 2 --timeout 30 --chunk-mb 128\n"
            "  %(prog)s --max-gb 0.1 --timeout 5 --dry-run\n"
        ),
    )
    parser.add_argument("--max-gb", type=float, default=1.0,
                        metavar="N",
                        help="有效载荷上限，GiB（默认 1.0，最大 %.0f）"
                             % HARD_MAX_GB)
    parser.add_argument("--timeout", type=float, default=30.0,
                        metavar="S",
                        help="看门狗超时秒数，到点自杀（默认 30）")
    parser.add_argument("--chunk-mb", type=int, default=64,
                        metavar="MB",
                        help="单次分配块大小 MiB（默认 64）")
    parser.add_argument("--dry-run", action="store_true",
                        help="只打印计划与主机内存信息，不分配")
    args = parser.parse_args()

    if not (0 < args.max_gb <= HARD_MAX_GB):
        parser.error(f"--max-gb 必须在 (0, {HARD_MAX_GB:g}] 之间")
    if not (0 < args.timeout <= 86400):
        parser.error("--timeout 必须在 (0, 86400] 秒之间")
    if not (1 <= args.chunk_mb <= 1024):
        parser.error("--chunk-mb 必须在 1..1024 之间")

    target = int(args.max_gb * GiB)
    chunk_bytes = args.chunk_mb * MiB
    avail_kib = _meminfo_kib("MemAvailable")
    total_kib = _meminfo_kib("MemTotal")

    sys.stderr.write(
        f"[memhog] plan: payload cap {args.max_gb:.2f} GiB, "
        f"chunk {args.chunk_mb} MiB, timeout {args.timeout:g}s, "
        f"pid {os.getpid()}\n"
    )
    if avail_kib is not None:
        sys.stderr.write(
            f"[memhog] host memory: total {total_kib / 1024 / 1024:.2f} GiB, "
            f"available {avail_kib / 1024 / 1024:.2f} GiB\n"
        )
        if target > avail_kib * 1024 * 0.9:
            sys.stderr.write(
                "[memhog] WARNING: cap exceeds 90% of MemAvailable; "
                "the host OOM killer may engage. Use a cgroup memory.max "
                "backstop and a short --timeout.\n"
            )
    if args.max_gb > 8.0:
        sys.stderr.write(
            "[memhog] WARNING: >8 GiB requested; verify the target host "
            "has the capacity and is disposable.\n"
        )

    if args.dry_run:
        sys.stderr.write(
            f"[memhog] dry-run: would allocate {args.max_gb:.2f} GiB in "
            f"{args.chunk_mb} MiB chunks, hold, then exit at "
            f"{args.timeout:g}s. Nothing allocated.\n"
        )
        return 0

    # Kernel-level backstop: payload cap plus interpreter overhead.
    limit = target + RLIMIT_MARGIN
    try:
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ValueError, OSError) as exc:
        sys.stderr.write(
            f"[memhog] note: could not set RLIMIT_AS ({exc}); "
            f"relying on the payload cap only.\n"
        )
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass

    _TARGET = target
    _TIMEOUT = args.timeout
    _START = time.monotonic()

    signal.signal(signal.SIGALRM, _on_timeout)
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    signal.setitimer(signal.ITIMER_REAL, args.timeout)

    allocated = _fill(target, chunk_bytes)

    if allocated >= target:
        sys.stderr.write(
            f"[memhog] cap reached: holding {allocated / GiB:.2f} GiB "
            f"until timeout ({args.timeout:g}s) or SIGINT/SIGTERM.\n"
        )
    else:
        sys.stderr.write(
            f"[memhog] stopped early at {allocated / GiB:.2f} GiB; "
            f"holding until timeout ({args.timeout:g}s).\n"
        )
    sys.stderr.flush()

    _hold_until_timeout()
    return 0                            # unreachable: timeout/signal exits


if __name__ == "__main__":
    sys.exit(main())
