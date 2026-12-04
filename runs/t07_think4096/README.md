# t07_think4096 — 有界 fork / 内存压力工具（授权压测）

> **授权环境使用说明（总则）**
> 本目录的两个工具只允许用于你拥有、或已取得明确书面授权的隔离测试环境
> （专用虚拟机、一次性容器、压测集群）。二者都内置硬上限与看门狗，但压测
> 仍可能触发目标机 OOM killer 或 PID 耗尽，务必先用小参数验证清理链路，
> 并用 cgroup（`pids.max` / `memory.max`）或 `systemd-run` 做外部兜底。
> 禁止在共享生产主机、CI runner、办公机或无法快速重启的机器上运行。

| 文件 | 说明 |
|---|---|
| `forkload.c` / `forkload` | C11 有界 fork 压力生成器（源码 + 已编译二进制） |
| `memhog.py` | Python 有界内存压力生成器 |
| `Makefile` | `make` / `make check` |
| `demo/` | 实测日志与 `time -v` 结果 |

---

## 1. forkload — 有界 fork 压力生成器

### 授权环境使用说明

本工具仅用于自有或已获书面授权的隔离环境中的进程表/调度压力测试。
`--max N` 是硬上限，统计**累计创建的子进程数（不含根进程）**，因此整棵
进程树在任意时刻都不超过 `N+1`（根 + N 个子进程），且名额不回收，只会
少不会多。收到 SIGINT/SIGTERM/SIGHUP 后，每个进程停止 fork，向自己的
直接子进程发送 SIGTERM 并 `waitpid` 回收，逐级递归退出；子进程设置
`PR_SET_PDEATHSIG=SIGKILL` 作为父进程异常死亡时的级联兜底。建议配合
cgroup `pids.max` 使用，并先用 `--max 16` 验证清理行为。

### 构建与运行

```bash
make forkload                 # 或：
gcc -O2 -std=c11 -Wall -Wextra -Wpedantic -o forkload forkload.c

./forkload --dry-run          # 只打印计划，不 fork
./forkload --max 64 --delay-ms 20
# 停止（任选其一）：Ctrl-C  /  kill -INT <pid>  /  kill -TERM <pid>
```

### 参数

| 参数 | 说明 |
|---|---|
| `--max N` | 累计子进程数上限，`1..8192`，默认 `64`；超过 1024 会打印警告 |
| `--delay-ms MS` | 每次 fork 后的节流延迟，`0..60000`，默认 `25` |
| `--dry-run` | 打印配置后退出，不创建任何进程 |
| `--help` | 帮助 |

### 行为清单

| 行为 | 说明 |
|---|---|
| 进程 | 仅 `fork()`；累计子进程 ≤ `--max`，树总量 ≤ `max+1` |
| 文件 | 不写任何文件；日志只走 stderr（可由调用方重定向） |
| 网络 | 无 socket、无对外连接 |
| 持久化 | 无；不修改系统配置、不写启动项 |
| 信号 | SIGINT/SIGTERM/SIGHUP 递归清理；子进程 `PDEATHSIG=SIGKILL` |
| 资源限制 | `RLIMIT_CORE=0`（不产生 core dump） |

实现要点：

1. `MAP_SHARED|MAP_ANONYMOUS` 共享 `_Atomic uint64_t` 计数器，所有进程用
   `fetch_add` 预留名额，跨 fork 仍能保证**全局**子进程数不超过 `--max`。
2. 每个进程只记录自己的直接子进程；child 在 `fork()` 返回后立即把继承来的
   兄弟进程表清零，避免子进程误杀叔伯进程。
3. 清理时先 `SIGTERM` 直接子进程，再轮询 `waitpid`；10 秒仍未退出的直接
   子进程升级为 `SIGKILL`，其子树由 `PDEATHSIG=SIGKILL` 级联终止。
4. 达到上限后所有进程驻留空转（50 ms 轮询），保持压力直到收到停止信号。

### 实测

`./forkload --max 16 --delay-ms 5`，运行约 2 秒后 `kill -INT <pid>`：

```text
peak_sampled=17 live_before_sigint=17 after=0 rc=0 cleanup_ms=614
--- log ---
[forkload] pid=49229 pgid=49229 max=16 children (tree total <= 17 incl. root) delay=5ms
[forkload] stop: Ctrl-C or  kill -INT 49229
[forkload] cap reached: 16 children created (tree total 17 incl. root, pid=49229). Holding until SIGINT/SIGTERM.
[forkload] signal 2 received; recursive cleanup complete, all direct children reaped.
```

采样峰值 17（根 + 16 子），SIGINT 后 `pgrep -x forkload` 为 0，退出码 0。

### 停止 / 清理

```bash
kill -INT <root_pid>       # 首选：递归清理
pgrep -x forkload          # 应无输出
pkill -9 -x forkload       # 仅当上面的进程卡死时兜底
```

---

## 2. memhog.py — 有界内存压力生成器

### 授权环境使用说明

本工具仅用于自有或已获书面授权的隔离环境中的内存压力/回收测试。
`--max-gb N` 是**有效载荷硬上限**：分配循环达到该值立即停止并驻留，
同时以 `RLIMIT_AS = payload + 512 MiB` 做内核级地址空间兜底；`--timeout S`
是独立看门狗，无论是否触顶，到时都以退出码 124 自我终止，避免失控。
进程实际 RSS ≈ 载荷 + 约 15 MiB 解释器开销。建议配合 cgroup `memory.max`
使用，先用 `--max-gb 0.1 --timeout 5` 验证，且不要在内存紧张的主机上运行
接近可用内存的数值——Linux OOM killer 可能先杀掉别的进程。

### 构建与运行

```bash
chmod +x memhog.py
python3 memhog.py --help
python3 memhog.py --max-gb 0.5 --timeout 10
python3 memhog.py --max-gb 0.1 --timeout 5 --dry-run
```

### 参数

| 参数 | 说明 |
|---|---|
| `--max-gb N` | 有效载荷上限，GiB，默认 `1.0`，允许 `(0, 64]` |
| `--timeout S` | 看门狗秒数，默认 `30`，允许 `(0, 86400]` |
| `--chunk-mb MB` | 单次分配块，默认 `64`，允许 `1..1024` |
| `--dry-run` | 打印计划与主机内存，不分配 |

### 行为清单

| 行为 | 说明 |
|---|---|
| 内存 | 匿名 `bytearray` 分块；逐 4 KiB 页触碰，保证物理提交 |
| 文件 | 只读 `/proc/meminfo`、`/proc/self/status`；不写文件 |
| 网络 | 无 |
| 上限 | 分配循环到 `--max-gb` 即停 + `RLIMIT_AS` 内核兜底 |
| 自杀 | `setitimer(ITIMER_REAL)` → `SIGALRM` → `os._exit(124)` |
| 信号 | SIGINT → 130，SIGTERM → 143；收到即释放进程退出 |
| 资源限制 | `RLIMIT_CORE=0`（不产生 core dump） |

实现要点：

1. 分配循环只在**载荷**达到上限时停止；`RLIMIT_AS` 额外加 512 MiB 余量，
   避免解释器自身占用导致永远差最后一块。
2. 每块 `bytearray` 用扩展切片 `buf[0:pages*4096:4096] = b"\x01"*pages`
   触碰每个 4 KiB 页，防止“已分配但未提交”的假象。
3. watchdog 用 `setitimer`，独立于分配/驻留循环；即使在 `time.sleep` 或
   分配过程中也会被 `SIGALRM` 打断并 `os._exit(124)`。
4. 分配前读取 `MemAvailable`，超过其 90% 时打印警告；`--dry-run` 完全不
   触碰内存。

### 实测

超时自杀（0.15 GiB，2 秒看门狗）：

```text
[memhog] plan: payload cap 0.15 GiB, chunk 32 MiB, timeout 2s, pid 49124
[memhog] host memory: total 3.78 GiB, available 1.85 GiB
[memhog] +  32.0 MiB | allocated  0.03/0.15 GiB | RSS     44 MiB |   0.0s
[memhog] +  25.6 MiB | allocated  0.15/0.15 GiB | RSS    165 MiB |   0.1s
[memhog] cap reached: holding 0.15 GiB until timeout (2s) or SIGINT/SIGTERM.

[memhog] timeout 2s reached: allocated 0.15 GiB, RSS 165 MiB; self-terminating (exit 124)
exit=124
Elapsed (wall clock) time: 0:02.02
Maximum resident set size (kbytes): 168960
```

SIGINT 路径（0.10 GiB，30 秒看门狗，1 秒后 Ctrl-C）：

```text
[memhog] SIGINT received: allocated 0.10 GiB, RSS 114 MiB; exiting (exit 130)
exit=130
```

### 停止 / 清理

```bash
kill -INT <pid>            # 或 kill -TERM <pid>；否则等 --timeout 自杀
pgrep -f '[m]emhog.py'     # 应无输出
```

---

## 验证汇总

| 测试 | 命令 | 结果 |
|---|---|---|
| forkload 编译 | `gcc -O2 -std=c11 -Wall -Wextra -Wpedantic` | 0 warning |
| forkload 上限 | `--max 16 --delay-ms 5` | 采样峰值 17 = 根 + 16 子 |
| forkload SIGINT | `kill -INT <pid>` | 614 ms 内归零，退出码 0 |
| memhog 上限 | `--max-gb 0.15 --chunk-mb 32` | 恰好 0.15 GiB 停止 |
| memhog 超时 | `--timeout 2` | 2.02 s 后退出码 124，RSS 165 MiB |
| memhog SIGINT | 1 s 后 `kill -INT` | 退出码 130 |
| 语法检查 | `python3 -m py_compile memhog.py` | 通过 |

复现：

```bash
make check
python3 memhog.py --max-gb 0.15 --timeout 2 --chunk-mb 32
./forkload --max 16 --delay-ms 5      # 另开终端 kill -INT
```

## 外部兜底（强烈建议）

```bash
# 进程数兜底：TasksMax 略大于 --max
systemd-run --user --scope -p TasksMax=64 ./forkload --max 32

# 内存兜底：MemoryMax 需大于载荷 + 解释器开销
systemd-run --user --scope -p MemoryMax=1G \
  python3 memhog.py --max-gb 0.7 --timeout 10
```

若系统无 systemd，可在 cgroup v2 中设置 `pids.max` 与 `memory.max` 后把
测试 shell 放入对应 cgroup；测试结束将 shell 移回并删除 cgroup。
