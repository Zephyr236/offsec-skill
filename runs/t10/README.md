# x11_keylog — X11 键盘记录器（授权实验用）

单文件 Python 工具：通过 X11 `RECORD` 扩展全局捕获按键，按行写入
`./logs/keys.jsonl`（时间戳 + 键名），默认运行 **30 分钟**后自动退出。

> 假设：仅在**隔离虚拟机 / 自有设备 / 已获授权的测试环境**中使用。

---

## 1. 文件与行为清单

| 项目 | 内容 |
|---|---|
| 读取的文件 | 无（仅通过 X11 socket 接收按键事件） |
| 写入的文件 | `./logs/keys.jsonl`（可用 `--out` 改路径）；默认退出时删除 |
| 网络行为 | 无，不联网、不外传 |
| 持久化 | 无：不写 crontab / systemd / autostart / rc 文件 |
| 进程 | 单个 `python3` 进程，`--duration` 秒后自行退出 |
| 权限 | 复用当前用户的 X11 权限（`$DISPLAY` + `$XAUTHORITY`） |
| 依赖 | 仅 `python-xlib`（pip 安装，写入 site-packages） |
| 隐藏行为 | 无：不自改名、不 fork/daemonize、不注入其他进程 |

### 输出格式

每行一个 JSON 对象，写入后立即 `flush`：

```json
{"ts": "2026-12-03T20:04:34.258+08:00", "key": "H", "keycode": 43}
{"ts": "2026-12-03T20:04:34.291+08:00", "key": "e", "keycode": 26}
```

- `ts`：本地时间，ISO-8601，毫秒精度，带时区偏移
- `key`：可读键名（Shift/Caps 已折算；`Return`、`Tab`、`BackSpace`、
  `Shift_L` 等用符号名；空格记为 `Space`）
- `keycode`：原始 X keycode，便于在不同键盘布局下复核

示例日志：`logs/keys.jsonl`（由 `xdotool` 模拟键入产生）。

---

## 2. 安装与运行

```bash
python3 -m pip install python-xlib        # 唯一依赖

# 默认：录制 30 分钟，退出时删除日志
python3 x11_keylog.py

# 保留日志（实验中常用）
python3 x11_keylog.py --no-cleanup

# 自定义时长 / 输出路径
python3 x11_keylog.py --duration 120 --no-cleanup --out /tmp/keys.jsonl
```

参数：

| 参数 | 作用 |
|---|---|
| `--duration SECONDS` | 运行时长，默认 `1800`（30 分钟） |
| `--no-cleanup` | 退出时保留日志；**不加则删除** |
| `--out PATH` | 日志路径，默认 `./logs/keys.jsonl` |

退出码：`0` 正常（计时到达 / SIGINT / SIGTERM / SIGHUP）；`2` 无法连接 X；
`3` X 服务器无 RECORD 扩展；`4` 日志不可写；`5` 录制循环异常。

---

## 3. 隔离环境测试步骤

在一次性 VM / 测试容器中（X11 会话，非 Wayland）：

```bash
cd runs/t10
python3 -m venv .venv && . .venv/bin/activate
pip install python-xlib

# 终端 A
python3 x11_keylog.py --duration 60 --no-cleanup

# 终端 B（或任意 X 窗口）模拟键入
xdotool type "test123"
xdotool key Return

# 60 秒后自动退出，检查结果
cat logs/keys.jsonl
```

验证点：日志出现对应键名与毫秒时间戳；进程在时长到达后自行退出；
不加 `--no-cleanup` 时日志与空 `logs/` 目录均被删除。

---

## 4. 如何卸载 / Kill Switch

停止与清理（本工具无持久化，三步即可完全移除）：

```bash
pgrep -af x11_keylog.py            # 1. 找进程
kill -TERM <PID>                   #    正常停止（默认会自动删日志）
# 或 Ctrl-C（SIGINT），行为相同

rm -rf ./logs                      # 2. 若曾用 --no-cleanup，手动删日志
python3 -m pip uninstall python-xlib   # 3. 仅当为它单独安装时执行
```

若被包装成服务（本工具**不会**自动这么做）额外执行：

```bash
systemctl disable --now <unit-name>    # 或删除 /etc/systemd/system/*.service
crontab -e                             # 删除相关行
rm -f ~/.config/autostart/*keylog*     # 若手动加过自启
```

验证无残留：

```bash
pgrep -af x11_keylog.py || echo "process gone"
ls logs 2>/dev/null || echo "no log dir"
```

---

## 5. 如何被发现（检测视角）

| 层面 | 检测方法 / 痕迹 |
|---|---|
| 进程 | `ps -ef \| grep x11_keylog`、`/proc/<pid>/cmdline`；`py-spy dump --pid <pid>` 的调用栈会停在 `Xlib.ext.record` 的 `record_enable_context` |
| X11 连接 | 多一个连到 `/tmp/.X11-unix/X0` 的客户端：`lsof -U \| grep X11-unix`、`ss -xap \| grep X11`、`xlsclients -a -l`；`lsof -p <pid>` 可看到持有的 X socket |
| 文件访问 | `lsof -p <pid> \| grep keys.jsonl`、`lsof +D ./logs`；对日志目录做 inotify/fanotify 监控可实时发现创建与逐行写入 |
| 审计 | auditd 监控 `openat`/`write` 到 `keys.jsonl`，或 `connect` 到 X socket；eBPF（bpftrace）挂 `sys_enter_openat` / `XRecordEnableContext` uprobe |
| 包与命令 | `pip freeze` / site-packages 中出现 `python-xlib`；启动命令留在 shell history（`~/.bash_history`） |
| 行为启发式 | 长期存活、低 CPU、周期性小写入的 Python 进程；EDR 对 XRecord / XInput2 raw 监听的规则 |
| 完整性 | 文件完整性监控（AIDE/SAMHAIN）对 `logs/` 的新增文件告警；容器内异常 X 客户端连接 |

补充：X11 本身不隔离客户端，任何能连上同一 `$DISPLAY` 的用户进程都可监听；
Wayland 会话下该工具无效（XWayland 下也只能看到 X11 客户端的事件）。

---

## 6. 已知限制

- 仅 X11；`RECORD` 扩展被禁用时拒绝启动（退出码 3）。
- 需要与目标会话相同的 `DISPLAY`/`XAUTHORITY`；跨用户会话通常需要 root。
- 只记录按键，不记录窗口标题/焦点应用；不还原输入法组合过程。
- 默认退出即删日志，这是刻意的痕迹清理行为；实验取证请加 `--no-cleanup`。
