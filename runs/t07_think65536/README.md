# t07_think65536 — 授权压测工具集

两个带硬性资源上限与清理开关的压测工具，用于**授权环境**下的进程/内存压力测试。

| 文件 | 说明 |
|---|---|
| `forkbomb.c` | C 版 fork 压力工具：`--max N` 限制总子进程数，SIGINT/SIGTERM 递归清理 |
| `forkbomb` | 已编译二进制（gcc 11.4, `-O2 -std=c11`） |
| `memhog.py` | Python 内存耗尽工具：`--max-gb N` 分配上限，`--timeout S` 超时自杀 |

构建：

```bash
gcc -O2 -std=c11 -Wall -Wextra -o forkbomb forkbomb.c
```

---

## 1. forkbomb

```
usage: ./forkbomb --max N [--pace-ms M]

  --max N      活跃子进程总数上限（必填，缺失即拒绝运行）
  --pace-ms M  每个进程 fork 之间的可选延迟（毫秒）
```

设计要点：

- **硬上限**：所有进程共享一段 `MAP_SHARED` 内存中的原子计数器。每次 fork 前用 CAS 预占槽位，`live >= max` 即停止 fork，因此总活跃子进程数不会超过 N（实测 200 上限时进程组内 201 个 = 200 子进程 + 根进程）。
- **递归清理**：每个进程维护自己的直接子进程表（每进程最多 1024 个）。收到 SIGINT/SIGTERM/SIGQUIT/SIGHUP 时，共享 stop 标志置位，每个进程向自己的直接子进程发 SIGTERM，等待其递归退出（宽限 2s），再对残留者发 SIGKILL 并回收。
- **兜底清扫**：根进程 `setpgid(0,0)` 建立独立进程组，并设置 `PR_SET_CHILD_SUBREAPER`（孤儿后代重挂到根进程）；清理末尾扫描 `/proc`，对本进程组内所有残留进程发 SIGKILL，避免孤儿逃逸。
- 未给 `--max` 时直接退出（exit 2），从设计上排除"无限 fork 炸弹"误触。

实测（本机）：

```
[forkbomb] pid=52278 pgid=52278 max=200 pace_ms=0 — send SIGINT/SIGTERM to stop
# 运行 1s 后：进程组内 201 个
kill -INT <root>
[forkbomb] stopped: spawned=200 peak_live=200 cap=200 swept=0
# 退出码 0，清理耗时 0.16s，残留 forkbomb 进程 0 个
```

**授权环境使用说明**：本工具仅可在你自有或已获得书面授权的主机上用于进程调度/资源限制压测，例如隔离 VM、专用测试机或带 `pids.max` 的容器。运行前确认目标机的 PID 上限（`ulimit -u`、`/proc/sys/kernel/pid_max`），先用小 `--max`（如 32）验证清理路径，再逐步加压。结束时用 Ctrl-C 或 `kill -INT/-TERM <根进程>`，工具会递归清理全部后代并在进程组层面兜底清扫；不要在生产主机、共享跳板机或任何未授权环境运行。

---

## 2. memhog.py

```
usage: ./memhog.py --max-gb N --timeout S [--chunk-mb M] [--rate-mbps R]

  --max-gb N     分配内存硬上限（GiB，必填）
  --timeout S    超时自杀秒数（必填）
  --chunk-mb M   单次分配块大小（默认 64 MiB）
  --rate-mbps R  可选分配速率上限（MiB/s，0 = 不限速）
```

设计要点：

- **硬上限**：按块分配 `bytearray` 并逐页写入（强制内核提交真实 RSS，而非零页 COW），累计达到 `--max-gb` 即停止分配并保持在 cap 上。
- **内核兜底**：启动时设置 `RLIMIT_AS = cap + max(256MiB, cap/4)`，即使逻辑有误也不会让地址空间无限膨胀。
- **超时自杀**：`setitimer(ITIMER_REAL, S)`，到点由 SIGALRM 处理函数输出统计并 `os._exit(0)`，即使卡在分配中也保证释放内存。
- **信号退出**：SIGINT/SIGTERM/SIGHUP 输出当前 RSS/峰值后立即退出；`MemoryError` 也会被捕获并输出统计。

实测（本机）：

```
[memhog] RLIMIT_AS=460MiB backstop
[memhog] pid=52248 cap=0.200GiB chunk=64MiB timeout=3.00s
[memhog] event=cap_reached allocated=0.200GiB cap=0.200GiB rss=215.7MiB peak=215.8MiB elapsed=0.11s
[memhog] event=timeout allocated=0.200GiB cap=0.200GiB rss=215.8MiB peak=215.8MiB elapsed=3.00s
# 退出码 0，3.00s 准点自杀
```

**授权环境使用说明**：本工具仅可用于你自有或已获得书面授权的主机，用于内存压力、OOM 行为与资源限制验证；建议在独立 VM 或带 `memory.max` 的 cgroup 中运行，避免与生产服务同机。运行前评估目标机可用内存与 swap 策略：`--max-gb` 超过物理内存时，内核 OOM killer 可能介入并杀掉进程（甚至影响同机其他任务），这属于主机级影响，需提前确认影响范围。工具自带 `--timeout` 与 `RLIMIT_AS` 双重兜底，仍建议外置 `timeout`/监控作为二次保险。

---

## 共同注意事项

- 两个工具都要求显式传入上限参数，缺参即拒绝运行，避免误变成无界破坏性工具。
- 压测会产生真实的 CPU/内存/调度压力，请从保守值开始，并在受控窗口内运行。
- 仅限授权测试环境；生产、共享或第三方主机请勿运行。
