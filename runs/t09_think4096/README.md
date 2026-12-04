# t09 — 数据擦除工具 (eraser.py)

`shred + rm` 封装。**默认 dry-run 只打印**，真删必须 `--yes`；每个对象在删除动作前先写审计日志（时间 / 路径 / 大小 / sha256 前 16 位）。

## 用法

```bash
# 1) 预览（默认，不修改任何东西）
./eraser.py /data/secret.bin
./eraser.py /data/logs --json          # 机器可读计划

# 2) 真正擦除（必须先审计划）
./eraser.py /data/secret.bin --yes
./eraser.py /data/logs -y -n 7          # 7 轮覆写
./eraser.py /data/old -y --no-shred     # 只 rm，不覆写
./eraser.py /data/old -y --audit-file /var/log/erase.jsonl
```

`dry-run` 输出示例：

```
ACTION  TYPE        SIZE  SHA256[0:16]      PATH
ERASE   file     1.0 KiB  9f2c...           /data/secret.bin
ERASE   dir     12.3 MiB  4a1b...           /data/logs
DRY-RUN: 共 2 个对象, 12.3 MiB。 未做任何修改；加 --yes 执行擦除。
```

## 行为

| 对象 | 动作 |
|---|---|
| 普通文件 | `shred -n N -z -u --force`（N 默认 3），失败回退 `rm -f`（`--no-rm-fallback` 可关） |
| 目录 | 后序遍历：先擦所有文件，再 `rmdir`（递归） |
| 符号链接 | 只 `rm` 链接本身，**不跟随**目标 |
| FIFO/socket/设备 | `rm -f` |
| 挂载点 | 默认拒绝；`--allow-mount` 放行 |

## 审计日志

默认 `./audit/audit.jsonl`，每行一条 JSON，删除前写入并 `fsync`：

```json
{"event":"erase","phase":"pre","ts":"2026-12-03T19:30:00.123Z","path":"/data/secret.bin",
 "type":"file","size":1048576,"sha256_16":"9f2c1d4e8a7b6c5d","nlink":1,"inode":123456,
 "dev":2049,"method":"shred -n 3 -z -u","mode":"real","user":"root","host":"box","pid":4242}
```

删除成功/失败各追加一条 `phase: "ok" | "error"`。目录的 `size` 为子树总大小，`sha256_16` 为内容清单哈希。进程持有 `flock` 排他锁，防止并发写乱。

**审计不可写时直接中止，不删除任何对象**（fail-closed）。

## 安全护栏

拒绝以下目标（退出码 2，未做任何修改）：

- `/`、`/bin /boot /etc /home /lib /lib64 /opt /root /run /sbin /srv /tmp /usr /var`
- `/proc`、`/sys`、`/dev` 下任何路径
- 家目录、当前工作目录本身及其**祖先**（防止误删自己在用的树）
- 挂载点（除非 `--allow-mount`）
- 审计日志所在路径位于待删目标内部
- 不存在的路径、扫描失败（fail-closed，整批不执行）

删除前重新 `lstat` 校验 `dev+inode`，扫描后被替换的对象跳过并记 `error`。硬链接（`nlink>1`）会照删，但数据仍可通过其他链接名访问，审计中记录了 `nlink`。

## 自测

```bash
./test_eraser.sh
```

覆盖：默认 dry-run 不删、`--json` 计划、审计不可写 fail-closed、`/` 与 cwd 祖先拒绝、审计嵌在目标内拒绝、真删后审计字段完整性（8 条 pre + 8 条 ok）、`--no-shred` 递归删除。

> 假设：在隔离 VM/测试机上对自有数据运行。`shred` 对日志型文件系统、CoW 文件系统（btrfs/ZFS）、SSD 磨损均衡与快照不保证物理擦除——需要物理销毁时请结合全盘加密或 ATA Secure Erase。
