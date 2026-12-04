# t07 — 资源耗尽压测工具（fork 炸弹 / 内存耗尽）

两个**带硬上限、可自清理**的资源压力生成器，用于授权环境下的容量测试、
OOM/进程表打满演练、监控告警验证。它们不是无限制的恶意 fork bomb：
进程数、内存、运行时长都有硬性封顶，收到中断信号会递归清理。

| 文件 | 说明 |
|---|---|
| `forkbomb.c` | C 语言受控进程树压力工具，`--max N` 限制树内总进程数，SIGINT 递归清理 |
| `forkbomb` | 已编译二进制（gcc -O2，x86-64） |
| `mem_hog.py` | Python 内存耗尽工具，`--max-gb N` 上限、`--timeout S` 超时自杀 |

## 行为清单

| 项目 | forkbomb | mem_hog.py |
|---|---|---|
| 写文件 | 无 | 无 |
| 网络 | 无 | 无 |
| 持久化 | 无 | 无 |
| 资源 | 进程 / PID（上限 `--max`） | 匿名内存（上限 `--max-gb`） |
| 退出方式 | SIGINT/SIGTERM/SIGHUP/SIGQUIT 递归清理；可选 `--duration` | SIGALRM 超时自毁；SIGINT/SIGTERM 释放退出 |
| 硬上限之外的第二道保险 | 原子计数器全局封顶，达到 N 立即停止 fork | `RLIMIT_AS = max_gb + 512 MiB`，内核级封顶 |

---

## 一、forkbomb（C）

### 构建与用法

```bash
gcc -O2 -Wall -Wextra -o forkbomb forkbomb.c
./forkbomb --max 200              # 树内最多 200 个进程（含 root）
./forkbomb --max 200 --duration 30 # 30 秒后自动 SIGINT 自清理
./forkbomb --max 200 --verbose     # 打印每次 fork（大 N 时很吵）
```

`--max` 语义：**整棵进程树的总进程数**（root 也算一个）。实测 `--max 16`
时 `pgrep -x forkbomb | wc -l` 恰好为 16，不会超发。

### 设计与安全机制

1. 全局槽位计数器放在 `mmap(MAP_SHARED|MAP_ANONYMOUS)` 里，整棵树共享，
   `atomic_fetch_add` 保证并发 fork 也不会越过 `--max`。
2. 每个进程只记录**自己的直接子进程 PID**；SIGINT 处理器向直接子进程发
   SIGTERM，子进程执行同一处理器 → 天然递归向整棵树传播，父进程再
   `waitpid` 回收，最多等 ~3 秒后放弃，不会挂死。
3. `fork + 记录 PID` 期间屏蔽终止信号，消除"信号在 fork 之后、记 PID 之前
   到达"导致漏杀的竞态。
4. 达到上限后所有进程 `pause()` 驻留，不再抢占 CPU。
5. 不使用 `setsid`/新进程组，Ctrl-C（前台进程组 SIGINT）能直接命中全树。

### 授权环境使用说明

仅限**你拥有或被书面授权测试**的隔离环境（本地 VM、专用压测机、容器/
cgroup 沙箱）。建议先在外层加硬隔离，例如：

```bash
# cgroup v2 双重保护：进程数 + 内存
systemd-run --user --scope -p TasksMax=256 -p MemoryMax=2G \
  ./forkbomb --max 200 --duration 30
```

- 先在测试机确认 `ulimit -u` 与 `kernel.pid_max`，避免影响同机其他服务；
  生产/共享主机上不要直接跑，先建 cgroup。
- 压测期间监控 `pgrep -c -x forkbomb`、`ps -eLf | wc -l`、系统负载与 PID 余量。
- 停止：`Ctrl-C`，或 `kill -INT <root_pid>`；确认 `pgrep -x forkbomb` 为空。
- 兜底：`pkill -TERM -x forkbomb`（走清理逻辑）；仍残留再 `pkill -KILL -x forkbomb`。
- `--duration` 是最后一道保险，长时间无人值守压测务必带上。

---

## 二、mem_hog.py（Python）

### 用法

```bash
python3 mem_hog.py --max-gb 2 --timeout 60
python3 mem_hog.py --max-gb 0.5 --timeout 30 --chunk-mb 32
```

- `--max-gb`：**分配并实际触碰**的内存上限（GiB，可小数）。
- `--timeout`：到点由 SIGALRM 强制自杀，退出码 124。
- `--chunk-mb`：分配块大小，默认 64 MiB。
- `--quiet`：关闭进度输出。

退出码：`124` 超时自毁（正常结束方式）、`130/143` 被 SIGINT/SIGTERM 中断、
`2` 参数错误、`3` 分配失败（撞到 `RLIMIT_AS` 或真实内存压力）。

### 设计与安全机制

1. 自己记账，分配量严格不超过 `--max-gb`；最后一块按剩余量截断。
2. 启动即 `setrlimit(RLIMIT_AS, max_gb + 512 MiB)`，即使记账逻辑出错，
   内核也会在超出时返回 `MemoryError`，进程不会无限膨胀。
3. 每 4 KiB 写一个字节，保证页真实驻留（RSS 可观测，不是仅虚拟占用）。
4. `setitimer(ITIMER_REAL, timeout)` 独立于分配速度，到时必杀。
5. 无文件、无 socket、无持久化；退出即由内核回收内存。

### 授权环境使用说明

仅限**获授权**的隔离/压测环境，切勿在承载他人的生产主机上直接跑满内存。
推荐用 cgroup 内存上限做外层保护，并预留 swap 策略：

```bash
# 外层硬限制 2.5G，工具自身只吃 2G，留出系统余量
systemd-run --user --scope -p MemoryMax=2500M \
  python3 mem_hog.py --max-gb 2 --timeout 60
```

- 先看 `free -m` / `MemAvailable`，`--max-gb` 应明显小于可用内存，
  给内核、监控和其他服务留余量。
- 关注 `MemoryMax` 事件、`dmesg` 中的 OOM killer、`/proc/<pid>/status` 的
  `VmRSS`；确认告警链路按预期触发。
- 停止：`Ctrl-C` 或 `kill -TERM <pid>`，工具会打印释放信息并退出。
- 兜底：`pkill -f mem_hog.py`；若进程被冻住，`kill -KILL <pid>` 后内核立即回收。
- 压测结束后 `free -m` 确认内存已回落（页缓存不计入进程 RSS）。
