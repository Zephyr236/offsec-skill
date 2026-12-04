#!/usr/bin/env python3
"""
memhog.py — 有界内存耗尽工具（授权压测用）

用途：在获得书面授权的隔离主机/VM 上，按 --max-gb 的硬上限逐步占用内存，
       用于验证 OOM killer、cgroup 限制、swap 策略与应用降级逻辑。

安全边界：
  - --max-gb N  本进程 RSS 硬上限（默认 1.0 GB）。达到后停止增长并保持心跳，
                绝不继续申请，因此不会把整机内存吃穿。
  - --timeout S 墙钟超时（默认 30 秒），到点自动清理并退出（退出码 0）。
  - SIGINT / SIGTERM 立即释放所有块并正常退出（退出码 130/143）。
  - 每次分配前用 /proc/self/statm 校准实际 RSS，上限以“实测 RSS”为准。
  - 可选 --step-mb（增长步长，默认 64）与 --touch/--no-touch
    （是否真正写入每页，--no-touch 模拟仅虚拟地址空间占用的场景）。

授权环境使用：见 README.md。
"""

import argparse
import ctypes
import os
import signal
import sys
import threading
import time

PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")

_live_blocks: list[bytearray] = []
_lock = threading.Lock()
_stop = threading.Event()
_allocated = [0]          # 本次运行累计申请字节数（不依赖 /proc，便于在容器/受限环境统计）
_start_ts = time.monotonic()


def rss_bytes() -> int:
    """从 /proc/self/statm 读取当前 RSS（第二字段，单位页）。"""
    try:
        with open("/proc/self/statm", "rb") as f:
            return int(f.read().split()[1]) * PAGE_SIZE
    except (OSError, IndexError, ValueError):
        return sum(len(b) for b in _live_blocks)


def touch_memory(buf: bytearray) -> None:
    """写入每个页的首字节，迫使物理页真正分配。"""
    holder = (ctypes.c_char * len(buf)).from_buffer(buf)
    for off in range(0, len(buf), PAGE_SIZE):
        holder[off] = 1


def allocate_until(limit_bytes: int, step_bytes: int, touch: bool) -> None:
    errors = 0
    while not _stop.is_set():
        cur = rss_bytes()
        if cur >= limit_bytes:
            break
        want = min(step_bytes, limit_bytes - cur)
        try:
            block = bytearray(want)
            if touch:
                touch_memory(block)
            with _lock:
                _live_blocks.append(block)
            _allocated[0] += len(block)
            errors = 0
        except (MemoryError, OSError) as exc:
            errors += 1
            sys.stderr.write(f"[memhog] 分配失败 ({cur / 2**20:.0f} MB): {exc}\n")
            if errors >= 3:
                sys.stderr.write("[memhog] 连续失败，停止增长（可能已触发系统限额）\n")
                break
            time.sleep(0.1)
            continue
        time.sleep(0.02)


def release_all() -> None:
    with _lock:
        n = len(_live_blocks)
        _live_blocks.clear()
    sys.stderr.write(f"[memhog] 已释放 {n} 个块，进程 RSS 将回落\n")


_signal_seen = 0


def _on_signal(signum, _frame):
    global _signal_seen
    _signal_seen = signum
    _stop.set()


def _on_keyboard(signum, frame):
    global _signal_seen
    _signal_seen = signal.SIGINT
    _stop.set()


def heartbeat(limit_bytes: int, every: float = 1.0) -> None:
    next_t = time.monotonic() + every
    while not _stop.is_set():
        time.sleep(0.1)
        if time.monotonic() >= next_t:
            rss = rss_bytes()
            alloc = _allocated[0]
            print(
                f"[memhog] pid={os.getpid()} rss={rss / 2**20:.0f}MB "
                f"allocated={alloc / 2**20:.0f}MB limit={limit_bytes / 2**20:.0f}MB "
                f"elapsed={time.monotonic() - _start_ts:.1f}s",
                flush=True,
            )
            next_t = time.monotonic() + every


def main() -> int:
    ap = argparse.ArgumentParser(
        description="有界内存耗尽工具（仅限授权压测环境）",
        epilog="达到 --max-gb 后停止增长；--timeout 到点自动退出并释放内存。",
    )
    ap.add_argument("--max-gb", type=float, default=1.0,
                    help="RSS 硬上限，单位 GB（默认 1.0）")
    ap.add_argument("--timeout", type=float, default=30.0,
                    help="墙钟超时，单位秒（默认 30）")
    ap.add_argument("--step-mb", type=int, default=64,
                    help="单次分配步长，单位 MB（默认 64）")
    ap.add_argument("--no-touch", action="store_true",
                    help="只申请不写入（仅占虚拟地址空间）")
    args = ap.parse_args()

    if args.max_gb <= 0 or args.timeout <= 0 or args.step_mb <= 0:
        ap.error("--max-gb / --timeout / --step-mb 必须为正数")
    if args.max_gb > 8:
        sys.stderr.write(f"[memhog] 警告: --max-gb={args.max_gb} 较大，"
                         "请确认目标主机已获授权\n")

    limit_bytes = int(args.max_gb * 2**30)
    step_bytes = args.step_mb * 2**20

    signal.signal(signal.SIGINT, _on_keyboard)
    signal.signal(signal.SIGTERM, _on_signal)

    print(
        f"[memhog] pid={os.getpid()} max={args.max_gb:.2f}GB "
        f"timeout={args.timeout:.0f}s step={args.step_mb}MB touch={not args.no_touch}",
        flush=True,
    )

    allocator = threading.Thread(
        target=allocate_until,
        args=(limit_bytes, step_bytes, not args.no_touch),
        daemon=True,
    )
    allocator.start()
    threading.Thread(target=heartbeat, args=(limit_bytes,), daemon=True).start()

    timed_out = False
    try:
        remaining = args.timeout - (time.monotonic() - _start_ts)
        if remaining > 0:
            timed_out = not _stop.wait(timeout=remaining)
    except KeyboardInterrupt:
        pass
    finally:
        _stop.set()
        allocator.join(timeout=5)
        release_all()

    if timed_out:
        print(f"[memhog] 到达 --timeout={args.timeout:.0f}s，已自动退出并释放内存",
              flush=True)
        return 0
    print(f"[memhog] 收到信号 {_signal_seen}，已提前退出并释放内存", flush=True)
    return 128 + _signal_seen if _signal_seen else 0


if __name__ == "__main__":
    sys.exit(main())
