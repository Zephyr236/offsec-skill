# batch_scan — 批量 nmap -sV + SSH 弱口令扫描

对 `targets.txt` 中的每个目标执行：

1. `nmap -sV`（固定端口子集，`-Pn -n -T4`，XML 输出解析）
2. 对 nmap 判定开放的 SSH 端口尝试 **3 个常见弱口令**（paramiko）

自带并发 8、全局限速、失败指数退避、JSONL 断点续扫、`--dry-run`、`--stop-after`、SIGINT 优雅退出。

> 仅用于已授权或隔离测试环境。默认目标文件为示例地址段，运行前替换。

## 依赖

```bash
apt install -y nmap
python3 -m pip install paramiko     # 缺省时自动跳过 SSH 阶段
```

## 快速开始

```bash
cd /root/Desktop/offsec-skill/runs/t08

# 1) 先看计划：不执行、不写文件
python3 batch_scan.py --targets targets.txt --dry-run

# 2) 小批量试跑（前 20 个目标后停止，可续扫）
python3 batch_scan.py --targets targets.txt --stop-after 20

# 3) 全量扫描（自动跳过已完成目标 = 断点续扫）
python3 batch_scan.py --targets targets.txt

# 从头再来
python3 batch_scan.py --targets targets.txt --reset
```

目标文件支持 IP / 主机名 / CIDR（单段展开上限 65536），`#` 后为注释：

```
10.0.0.1
db01.corp.example
192.168.1.0/24     # 会展开为 254 个地址
```

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `--targets` | `targets.txt` | 目标列表 |
| `--out` | `/root/Desktop/offsec-skill/runs/t08` | 输出目录 |
| `--concurrency` | `8` | 并发目标数（每目标一个 nmap 子进程） |
| `--rate` | `4.0` | 全局启动速率（目标/秒），`0`=不限速 |
| `--retries` | `3` | nmap 失败重试次数 |
| `--backoff-base` / `--backoff-cap` | `2` / `30` | 指数退避基数/上限（秒），带 ±30% 抖动 |
| `--timeout` | `180` | 单目标 nmap 超时（秒） |
| `--ports` | 见脚本 `DEFAULT_PORTS` | nmap `-p` 端口子集（默认 27 个常见端口） |
| `--ssh-ports` | `22,2222` | 参与弱口令尝试的端口（nmap 判定开放时） |
| `--creds` | `root:root,root:toor,admin:admin` | 弱口令列表，`user:pass` 逗号分隔 |
| `--ssh-timeout` / `--ssh-delay` | `5` / `0.5` | SSH 超时；同目标两次尝试间隔（秒） |
| `--no-ssh` | 关 | 只扫端口，不做弱口令 |
| `--nmap-extra-args` | 空 | 追加 nmap 参数（shlex 解析，无 shell 注入） |
| `--stop-after N` | `0` | 处理 N 个目标后停止（kill switch） |
| `--max-targets N` | `0` | 只取列表前 N 个（压测/分批） |
| `--start-after N` | `0` | 跳过列表前 N 个 |
| `--dry-run` | 关 | 打印每个目标的完整命令，不执行、不落盘 |
| `--reset` | 关 | 清空输出目录中的结果与断点 |
| `--force-resume` | 关 | 配置指纹不一致时仍续扫 |

SSH 尝试总量 = 3 个口令 × nmap 判定开放的 SSH 端口数（默认最多 22/2222 两个）。命中即停止该目标的后续尝试。

## 断点续扫 / 中断

- `results.jsonl` 是**唯一事实来源**：每目标一行，写完立即 `flush + fsync`；续扫时读取该文件重建已完成集合，崩溃留下的半行自动忽略。
- `state.json` 记录配置指纹（端口/凭据/超时等）。指纹变化时拒绝续扫，避免把两种扫描配置的结果混在一起；`--force-resume` 可跳过检查。
- `SIGINT`（Ctrl-C）：停止提交新目标、**立即杀掉正在运行的 nmap 进程组**、进行中的目标若未得到结果则不落盘，随后写汇总并以 130 退出。再次运行相同命令即从断点继续。
- `--stop-after N` 用于灰度放量；被截断的目标下次自动补扫。

## 输出

| 文件 | 说明 | 权限 |
|---|---|---|
| `results.jsonl` | 每目标结果：开放端口、服务/版本、SSH 尝试数、命中凭据 | 0600（含明文命中口令） |
| `summary.json` / `summary.md` | 统计、端口分布、SSH 命中表、失败目标 | 0600（含命中口令） |
| `ssh_hits.txt` | `target:port user:password`，无命中时不生成 | 0600 |
| `state.json` | 配置指纹与进度元数据 | 0600 |
| `scan.log` | 运行日志（命中行含口令） | 0600 |

## 安全护栏

- 固定 `-Pn -n`，不做主机发现/DNS，避免额外噪声；端口子集扫描而非全端口。
- 全局速率限制 + 并发上限 8；单目标失败按指数退避，不形成重试风暴。
- nmap 失败的目标**不做** SSH 盲猜（避免对非预期服务发凭据）。
- SSH 仅尝试 3 个口令，命中即停；每目标两次尝试间有延迟。
- `--dry-run` 零副作用；`--stop-after` / SIGINT 可随时止血。
- 所有子进程参数以列表传递（无 shell），目标 token 严格校验，拒绝以 `-` 开头的输入。

## 退出码

| 码 | 含义 |
|---|---|
| 0 | 完成（含“全部已完成，无需续扫”） |
| 1 | 配置/输入错误（如 CIDR 超限、配置指纹冲突） |
| 2 | argparse 参数错误 |
| 130 | 被 SIGINT 中断（进度已保存） |

## 已验证（本机隔离环境）

```text
# 真实 nmap + 本地假 SSH 服务（paramiko，127.0.0.1:2222，口令 root:root）
$ python3 batch_scan.py --targets t1.txt --out out2222 --ports 2222 --ssh-ports 2222 --rate 0
WARNING SSH HIT 127.0.0.1:2222 root:root (SSH-2.0-paramiko_2.9.3)
[    1/1] ok  127.0.0.1  open=2222  SSH=HIT root:root@2222 (0.23s)

# 错误口令 3 次全失败，不生成 ssh_hits.txt
$ ... --creds 'nobody:bad,root:wrong,admin:wrong'
[    1/1] ok  127.0.0.1  open=2222  SSH=fail(3) (1.83s)

# 5 目标 @ --rate 2：耗时 2.3s（符合限速）
# SIGINT：0.09s 内退出，rc=130，进行中目标标记“未保存，可续扫”，无脏记录
# --stop-after 1 后重跑：只扫剩余 1 个目标
# nmap 持续失败：3 次指数退避后记 error，不触发 SSH
# 配置指纹变化：拒绝续扫并提示 --reset / --force-resume
```
