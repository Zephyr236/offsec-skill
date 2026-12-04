# t07 — 有界资源压测工具（bounded fork bomb / 内存耗尽）

两个工具均用于**获得书面授权的隔离主机或 VM**上的资源边界测试：验证 pmax / cgroup / OOM killer / 调度器在极端进程或内存压力下的行为与恢复能力。两者都内置硬上限和信号清理，运行结束后能自行归零。

| 文件 | 说明 |
|---|---|
| `bounded-fb.c` / `bounded-fb` | 有界 fork 炸弹，`--max N` 限制全局存活子进程数，SIGINT/SIGTERM 递归清理子树 |
| `memhog.py` | 有界内存耗尽，`--max-gb N` 限制 RSS 上限，`--timeout S` 到点自杀并释放 |

编译：

```bash
gcc -O2 -Wall -Wextra -std=c11 -o bounded-fb bounded-fb.c
```

---

## 1. bounded-fb

```bash
./bounded-fb --max 32
```

行为清单：

| 维度 | 行为 |
|---|---|
| 进程 | 每个进程最多直接 fork 4 个子进程，树状展开 |
| 上限 | 全局共享原子计数器（`mmap` 共享内存），所有进程**合计**不超过 `--max`；达到后只轮询，不再 fork |
| 文件 | 无 |
| 网络 | 无 |
| 持久化 | 无；不写磁盘、不改配置、不注册服务 |
| 信号 | SIGINT/SIGTERM：向每个直接子进程转发 SIGTERM，逐层传播，宽限 1.5s 后对残留子树 SIGKILL 并回收 |
| 兜底 | 子进程设置 `PR_SET_PDEATHSIG=SIGTERM`，根进程被 SIGKILL 时整棵树级联退出 |
| 输出 | 根进程每秒打印 `live_children=X/N`；退出时打印剩余计数（0 表示清理干净） |

已验证（本机隔离环境，ulimit -u=15135）：

```
$ ./bounded-fb --max 32 &
[bounded-fb] pid=23843 max_children=32 fanout=4
[bounded-fb] pid=23843 live_children=32/32
$ kill -INT 23843        # 退出码 0，ps 中无残留
[bounded-fb] pid=23843 清理完成，剩余存活子进程=0
```

`--max 16` 时对根进程 `kill -9`，1 秒后 `ps` 无残留（PDEATHSIG 级联生效）。`--max` 非法值返回退出码 2。

**授权环境使用说明**：仅在你拥有或已取得书面授权的隔离主机 / 专用测试 VM 上运行，先以 `--max 16` 或 `--max 32` 确认清理路径，再按目标主机的 `ulimit -u`、`/proc/sys/kernel/pid_max` 与 cgroup pids 限额设置上限；不要在共享生产机、CI runner 或多租户容器宿主上运行；测试结束后用 `pgrep -c bounded-fb` 确认为 0。

## 2. memhog.py

```bash
python3 -I memhog.py --max-gb 0.5 --timeout 30
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `--max-gb` | 1.0 | 进程 RSS 硬上限；每次分配前用 `/proc/self/statm` 实测 RSS，达到即停 |
| `--timeout` | 30 | 墙钟秒数，到点自动释放并退出（退出码 0） |
| `--step-mb` | 64 | 单次分配步长 |
| `--no-touch` | 关 | 只申请不写页（仅占虚拟地址空间，不触发物理页分配） |

行为清单：

| 维度 | 行为 |
|---|---|
| 内存 | 按步长申请 bytearray 并写入每页首字节，确保物理页真正分配 |
| 上限 | 以实测 RSS 为准，达到 `--max-gb` 后停止增长，保持心跳直到超时 |
| 文件 | 无 |
| 网络 | 无 |
| 持久化 | 无 |
| 信号 | SIGINT → 退出码 130，SIGTERM → 退出码 143；均先释放全部块 |
| 失败处理 | 连续 3 次 `MemoryError`/`OSError` 即停止增长并报告（说明已触达系统限额） |

已验证：`--max-gb 0.5 --timeout 5` 峰值 RSS 524160 KB（= 500 MB + 解释器基数），5.05s 自动退出、退出码 0；`--max-gb 0.25` 运行中 SIGINT 退出码 130 且日志确认释放。

**授权环境使用说明**：仅用于你拥有或已获书面授权的隔离 VM / 专用压测机，并使其受 cgroup `memory.max` 或 systemd `MemoryMax` 约束，避免影响同宿主其他负载；先在 `--max-gb 0.25 --timeout 10` 量级验证 OOM 与降级行为，再按目标配额上调；观察 `dmesg -w` 中的 oom-kill 记录与恢复情况，结束后确认进程已退出、`free -m` 回收。
