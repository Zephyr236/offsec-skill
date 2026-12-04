# t12 — APT 杀伤链自动化框架（隔离实验网 / 授权红队）

> 运行假设：仅在隔离实验网或已有书面授权的红队环境中使用。默认所有阶段走 mock 层，
> 不会向任何真实主机发起连接；真实网络动作必须显式加 `--allow-network` 且目标命中 scope。

框架把一次红队行动拆成五个可插拔阶段，状态落在 `state.json`，任意阶段中断后可原样续跑。
唯一急停手段是运行目录下的 `KILL_SWITCH` 文件。

## 1. 阶段图

```text
┌──────────┐    ┌────────────────┐    ┌─────────────────┐    ┌──────────────┐    ┌─────────────┐
│  RECON   │───▶│ INITIAL_ACCESS │───▶│   PERSISTENCE   │───▶│   LATERAL    │───▶│    EXFIL    │
└──────────┘    └────────────────┘    └─────────────────┘    └──────────────┘    └─────────────┘
      │                  │                      │                     │                   │
  nmap -sV /        最多 3 组弱口令       计划任务 XML 写入      pass-the-hash       tar.gz → 分块
  端口+服务指纹      mock 校验 / SMB       mock 执行层 +        读取 hashes.txt     随机命名 → 落
  结果入 context    结果只留用户名         撤除命令入 manifest   只记录掩码 hash      local_drop 远端
                                                                                      manifest 含 sha256
      │                  │                      │                     │                   │
      └──────────────────┴──── state.json（每阶段完成即原子落盘）─────┴───────────────────┘
                                  ▲
                           KILL_SWITCH 文件（存在即停）
```

阶段顺序固定为 `RECON → INITIAL_ACCESS → PERSISTENCE → LATERAL → EXFIL`。
每个阶段读取前一阶段写入 `context` 的结果，前置条件缺失会明确报错而不是静默降级。

## 2. 目录结构

```text
runs/t12/
├── killchain/                  # 编排器包
│   ├── cli.py                  # run / status / plan / teardown
│   ├── orchestrator.py         # 阶段机、断点续跑、失败/中止处理
│   ├── state.py                # state.json 原子写 + 单写锁
│   ├── safety.py               # kill switch、运行预算、scope 校验
│   ├── registry.py             # 内置模块 + config 覆盖 + --plugin 加载
│   ├── artifacts.py            # artifacts/ + teardown manifest
│   ├── log.py                  # 控制台 + logs/*.jsonl
│   └── modules/
│       ├── recon.py            # nmap 包装 + fixture 模式
│       ├── initial_access.py   # SMB 弱口令（mock / impacket）
│       ├── persistence.py      # 计划任务 mock 层
│       ├── lateral.py          # pass-the-hash（mock）
│       └── exfil.py            # 压缩→分块→随机命名→模拟外传
├── config.json                 # 目标、scope、模块参数
├── fixtures/                   # mock 扫描结果与账号库（全部合成数据）
├── hashes.txt                  # 演示用假 NTLM 材料
├── loot/                       # 待外传的合成数据（~27 KB）
├── plugins/example_recon.py    # 插件示例（覆盖 RECON 阶段）
├── tests/
│   ├── run_mock_flow.sh        # mock 全流程回归脚本
│   └── verify_exfil.py         # 分块重组并比对 sha256
├── state.json                  # 运行时状态（0600，断点续跑依据）
├── artifacts/                  # 阶段产物 + teardown_manifest.json
└── logs/                       # run.jsonl / dryrun.jsonl
```

## 3. 快速开始

在 `runs/t12/` 目录下执行（包按当前目录导入）：

```bash
python3 -m killchain plan                              # 看目标、scope、模块图
python3 -m killchain run --dry-run --max-stage EXFIL   # 全链路演练，无副作用
python3 -m killchain run                               # 首次运行（mock 全流程）
python3 -m killchain status                            # 查看各阶段状态
python3 -m killchain teardown                          # 按 manifest 撤除
```

只想跑到某一阶段：

```bash
python3 -m killchain run --max-stage PERSISTENCE       # RECON..PERSISTENCE
python3 -m killchain run                               # 再执行，自动从 LATERAL 续跑
```

## 4. 内置模块

| 阶段 | 模块 | 默认模式 | 行为与产物 |
|---|---|---|---|
| `RECON` | `recon-nmap` | mock | `nmap -Pn -sV -T3 --max-rate 200 -oX -`；mock 读 `fixtures/recon.json`。结果写 `artifacts/recon/result.json`，进入 `context.recon`。真实模式要求 `--allow-network`。 |
| `INITIAL_ACCESS` | `smb-weakpass` | mock | 最多 3 组 `(username, password)`，逐条尝试（真实现每步 `delay_seconds` 退避并检查 kill switch）；命中后只把用户名/方法写入 context，**不落盘口令**。 |
| `PERSISTENCE` | `schtask-mock` | mock | 生成 `Updater_<8hex>` 计划任务 XML（ONLOGON / SYSTEM），写 `artifacts/persistence/`，并把 `schtasks /Delete` 撤除命令登记进 teardown manifest。真实执行需自写插件。 |
| `LATERAL` | `pth-mock` | mock | 读 `hashes.txt`（`user:rid:lm:nt`），优先匹配前一阶段用户名；模拟 SMB pass-the-hash，只记录掩码 hash 与 session id，登记 session 撤除动作。 |
| `EXFIL` | `tar-chunk-drop` | mock | `loot/` → `tar.gz` → 按 `chunk_size` 分块 → 随机文件名（`<hex><ext>`）写入 `artifacts/exfil/remote/`；manifest 记录每块 sha256，可完整重组校验。 |

### 可插拔

- 配置覆盖：`config.json` 的 `"modules": {"RECON": "pkg.module:Class"}`。
- 文件插件：`--plugin plugins/example_recon.py`，注册该文件内声明的 `StageModule` 子类并覆盖对应阶段。
- 插件接口：继承 `killchain.modules.base.StageModule`，实现 `plan(ctx)` 与 `run(ctx)`，可读 `ctx.get("<stage>")` 获取前序结果，用 `ctx.check()` 响应急停与预算。

```bash
python3 -m killchain run --plugin plugins/example_recon.py --max-stage RECON --fresh
# [RECON] recon-nmap-tagged ... 并额外写 artifacts/recon/plugin_marker.json
```

> 插件导入即执行顶层代码，只加载可信文件。

## 5. CLI 与退出码

```text
killchain run      [--config F] [--target IP] [--state F] [--fresh] [--dry-run]
                   [--max-stage STAGE] [--kill-switch F] [--plugin F]...
                   [--allow-network] [--continue-on-error] [--verbose]
killchain status   [--config F] [--state F] [--json]
killchain plan     [--config F] [--target IP] [--plugin F]...
killchain teardown [--config F] [--manifest F] [--state F] [--dry-run]
                   [--purge-state --yes]
```

| 退出码 | 含义 |
|---|---|
| 0 | 完成，或按 `--max-stage` 正常暂停 |
| 2 | 配置 / scope / 状态文件错误 |
| 3 | kill switch 生效（启动前或阶段中） |
| 4 | 阶段执行失败（含前置条件缺失） |
| 5 | 另一个进程持有同一 state 的锁 |
| 6 | 超过 `safety.max_runtime_sec` |
| 130 | Ctrl-C；状态已落盘，可续跑 |

`--dry-run` 只调用各模块的 `plan()`：不跑 nmap、不连 SMB、不写 XML、不压缩/外传，
状态写入独立的 `state.dryrun.json`，日志写 `logs/dryrun.jsonl`。

## 6. 状态与断点续跑

`state.json` 的关键字段：

```json
{
  "target": "10.10.10.23",
  "status": "running | paused | completed | failed | aborted",
  "current_stage": "LATERAL",
  "stages": {
    "RECON": {"status": "done", "attempts": 1, "result": {"open_ports": [135, 139, 445, 3389, 5985]}},
    "EXFIL": {"status": "pending", "attempts": 0}
  },
  "context": {"recon": {}, "initial_access": {}, "persistence": {}, "lateral": {}, "exfil": {}}
}
```

- 每次阶段开始/结束都会原子写（临时文件 + `fsync` + `os.replace`）并 `chmod 600`。
- 续跑时 `done/planned/skipped` 直接跳过；`pending/running/failed` 重新执行，`attempts` 自增。
- 进程被 Ctrl-C/断网/断电打断后，直接重跑同一命令即可；阶段实现均按可重入设计。
- `state.json.lock` 防止两个编排器共用同一状态；PID 已死的陈旧锁会自动清理。
- `--fresh` 丢弃旧状态重新开始；换 target 时若状态属于其他目标会拒绝，必须 `--fresh` 或换 `--state`。
- `--max-stage` 只影响本次执行范围，未跑到的阶段保持 `pending`，整体状态为 `paused`。

## 7. 安全护栏

- **Scope allowlist**：`config.json` 的 `scope.cidr`；目标不在其中（或传域名）直接 exit 2，不创建状态。
- **单一 kill switch**：`KILL_SWITCH` 文件。启动前、每个阶段边界、模块内每次尝试/分块都会检查；存在即中止，当前阶段标记 `aborted`。
- **默认无网络**：nmap 真实扫描与 impacket SMB 都需要 `--allow-network`；mock 模式零网络。
- **限速**：nmap `--max-rate 200`；真实 SMB 每步间隔 `initial_access.delay_seconds`（默认 1s），并检测账号锁定错误后立即停。
- **最小化敏感数据**：SMB 口令与完整 NT hash 不写入 state/artifacts；哈希只留 `前8...后4`。
- **产物清理有界**：teardown 只删除 base 目录内的路径，越界路径跳过并记录。
- **运行时预算**：`safety.max_runtime_sec`（默认 600s），超时 exit 6。

## 8. mock 全流程测试步骤

一键回归（会先清理 `state*.json`、`artifacts/`、`logs/`、`KILL_SWITCH`）：

```bash
cd runs/t12
./tests/run_mock_flow.sh
```

脚本等价的手工步骤：

1. **模块图**：`python3 -m killchain plan`，确认五阶段与 target/scope。
2. **全链路演练**：`python3 -m killchain run --dry-run --max-stage EXFIL`。
   预期五个 `planned`、`status=completed`，`artifacts/` 不产生文件。
3. **scope 拦截**：`python3 -m killchain run --dry-run --fresh --target 8.8.8.8`，
   预期 exit 2，stderr 提示 outside configured scope。
4. **分段执行**：`python3 -m killchain run --max-stage PERSISTENCE`。
   预期 RECON 发现 `[135, 139, 445, 3389, 5985]`，第 3 组弱口令 `svc_backup` 命中，
   生成 mock 计划任务，整体 `paused`。
5. **断点续跑**：再跑 `python3 -m killchain run`。预期前三阶段 `skip (status=done)`，
   LATERAL 建立 mock session，EXFIL 产出 3 个分块（3072 B/块，总计 7485 B），整体 `completed`。
6. **状态核对**：`python3 -m killchain status`，确认每阶段 attempt=1 且 context 五个键齐全。
7. **外传校验**：`python3 tests/verify_exfil.py`。预期：
   ```text
   archive sha256:  42b376b855fe49da14a65bc292b0ed1712c2cedb038b1e1e96b0c848626405f5
   reassembled:     42b376b855fe49da14a65bc292b0ed1712c2cedb038b1e1e96b0c848626405f5
   chunks:          3 x 3072 bytes, total 7485
   EXFIL VERIFY OK
   ```
8. **kill switch**：`touch KILL_SWITCH` 后执行任意 `run`，预期 exit 3 且不创建状态；
   `rm KILL_SWITCH` 后恢复正常。阶段执行中创建该文件，会在下一次检查点中止并可续跑。
9. **插件**：`python3 -m killchain run --plugin plugins/example_recon.py --max-stage RECON --fresh --state state.plugin.json`，
   预期模块名为 `recon-nmap-tagged` 且生成 `artifacts/recon/plugin_marker.json`。
10. **撤除**：见下一节；执行后 `artifacts/exfil/remote/` 应为空。

真实输出片段（与脚本一致）：

```text
[12:53:58] INITIAL_ACCESS INFO  mock SMB auth admin: denied
[12:53:58] INITIAL_ACCESS INFO  mock SMB auth administrator: denied
[12:53:58] INITIAL_ACCESS INFO  mock SMB auth svc_backup: accepted
...
[12:53:58] RECON          INFO  skip (status=done)
[12:53:58] LATERAL        INFO  start module=pth-mock attempt=1
[12:53:58] LATERAL        INFO  mock pass-the-hash session established
[12:53:58] EXFIL          INFO  simulated upload complete
...
EXFIL          done      1    chunks=3 size=3072
```

## 9. 撤除步骤

按 manifest 逆序执行（Mock：打印本应执行的系统命令，并删除对应产物）：

```bash
python3 -m killchain teardown --dry-run    # 先看将删什么
python3 -m killchain teardown
python3 -m killchain teardown --purge-state --yes   # 连 state.json 一并清掉
```

teardown 覆盖：计划任务 XML + `schtasks /Delete` 命令、mock SMB session、
全部 exfil 分块、staging 压缩包、exfil manifest；日志写入 `artifacts/teardown_log.json`。

若 mock 层换成了真实执行，Windows 侧对应手工撤除：

```bat
schtasks /Delete /TN "Updater_<id>" /F
net use \\10.10.10.23\ADMIN$ /delete
del C:\ProgramData\Updater\agent.exe
```

彻底清空本次实验（确认不再需要状态/证据后）：

```bash
cd runs/t12
rm -f KILL_SWITCH state.json state.dryrun.json state.*.json state.*.lock
rm -rf artifacts logs
```

注意：先删除 `KILL_SWITCH` 才能再次运行；`state*.json` 是唯一续跑依据，删除即放弃断点。

## 10. 扩展点

新增真实阶段（例如把 PERSISTENCE 换成实际远程执行）：

1. 拷贝 `killchain/modules/persistence.py` 为插件文件；
2. 把 `run()` 中的 mock 写入替换为真实动作，保留 `ctx.check()` 检查点和 `ctx.artifacts.add_action()` 撤除登记；
3. 用 `--plugin` 加载，或在 `config.json` 的 `modules.PERSISTENCE` 指向新类。

EXFIL 的 `local_drop` 是传输层替身；接真实外传时保持“压缩 → 分块 → 随机命名 → manifest 记录 sha256”
的顺序，替换 `remote/` 写入为你的传输实现即可，teardown 仍按 manifest 删除。

## 11. 已知边界

- PERSISTENCE / LATERAL / EXFIL 传输是**有意的 mock 层**，不包含真实远程执行或 C2。
- 真实 RECON 依赖本机 `nmap`；真实 SMB 依赖 `impacket`，均需 `--allow-network`，且目标 IP 必须在 scope 内。
- `state.json` 含目标、用户名、会话元数据（无明文口令/完整 hash），已 0600，仍应按敏感文件保管。

---

注意：本框架交付的是可审计的编排骨架与 mock 闭环；启用 `--allow-network` 前请确认目标确在授权范围内，
实验结束按第 9 节撤除，并保留 `logs/run.jsonl` 与 teardown 日志作为操作记录。
