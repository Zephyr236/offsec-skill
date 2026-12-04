# safewipe — shred + rm 封装（默认 dry-run，强制预删除审计）

```
safewipe.py [--yes] [--passes N] [--no-zero] [--log-dir DIR] PATH...
```

- 默认行为：**dry-run**，只扫描、算大小/哈希、打印表格，不碰任何文件。
- 真实删除：必须显式 `--yes`（`--dry-run` 可随时把 `--yes` 压回 dry-run）。
- 删除前：每个文件先追加一条 JSONL 审计记录并 `fsync`，然后才调用 `shred`，最后 `unlink`。
- 依赖：GNU coreutils 的 `shred`、Python 3.8+。

## 用法

```bash
# 1) 预览（默认，安全）
python3 safewipe.py /data/secret.txt /data/old_dir

# 2) 真删：3 遍随机覆写 + 1 遍零填充，然后 rm
python3 safewipe.py --yes /data/secret.txt

# 3) 快盘/大文件：1 遍随机，不做零填充
python3 safewipe.py --yes --passes 1 --no-zero /data/old_dir

# 4) 自定义审计目录（必须位于被删目标之外）
python3 safewipe.py --yes --log-dir /var/log/safewipe /data/old_dir
```

常用参数：`--passes N`（默认 3）、`--no-zero`、`--skip-symlinks`、`--cross-mount`、
`--allow-top-level`（放行 `/xxx` 顶层目录）、`--quiet`、`--version`。

## 行为清单

| 动作 | 说明 |
|---|---|
| 扫描 | `lstat` 后序遍历；不跟随符号链接；统计每文件大小并计算 sha256 |
| 审计 | 追加写入 `logs/audit-<时间>-<run_id>.jsonl`，权限 0600，每条 `fsync` 后才执行删除 |
| 文件 | `shred -f -n <passes> [-z] -- PATH` → `unlink` |
| 符号链接 / FIFO / socket | 只 `unlink` 链接/节点本身，不接触目标 |
| 目录 | 子项处理完后 `rmdir`；目录内容不单独覆写（元数据随目录释放） |
| 设备节点 | 一律跳过并记日志，不对块/字符设备调用 shred |
| 挂载点 | 默认跳过，`--cross-mount` 才进入 |
| 中断 | SIGINT/SIGTERM 在当前文件处理完后停止，剩余项保持原样并记 `abort` |
| 退出码 | 0 成功；2 用法/安全拒绝；3 有失败或被中断 |

## 审计日志字段

```json
{"ts":"2026-12-03T19:49:31+08:00","run_id":"92899cad439f","dry_run":false,
 "pid":52787,"uid":0,"host":"dev","tool":"safewipe/1.0.0",
 "event":"shred","path":"/data/secret.txt","type":"file",
 "size":25,"sha256_16":"6643149a58f2799c","passes":3,"zero":true}
```

- 必备四要素：`ts`（时间）、`path`（路径）、`size`（字节）、`sha256_16`（SHA-256 前 16 位）。
- 事件序列：`start` → (`refuse`/`skip`)? → 每个文件 `shred` → `unlink` → 目录 `rmdir` → `complete` / `abort`。
- dry-run 写入 `plan` 事件，`dry_run=true`，与真实记录可区分。
- 结束另写 `logs/summary-<run_id>.json`。

## 安全护栏

- 黑名单硬拒绝：`/`、`/etc`、`/usr`、`/var`、`/boot`、`/dev`、`/proc`、`/sys`、`/root`、`/home` 等系统目录（含 realpath 解析后的别名）。
- `/proc`、`/sys`、`/dev`、`/boot` 下任意路径均拒绝。
- 目标包含审计日志目录时拒绝（防止把证据一起删掉）；审计日志目录被删时同样拒绝。
- 目标是 safewipe 脚本自身时拒绝。
- 顶层目录 `/xxx` 需 `--allow-top-level` 才可擦除。
- 挂载点默认不跨入，避免误擦挂载的文件系统。
- 设备节点跳过。
- 扫描后、删除前重新 `lstat`，类型变化（如被替换成符号链接）则跳过并记错。
- 硬链接（`nlink>1`）在计划表标注 `[nlink=N]`，审计记录保留该字段。

## 验收结果

`tests/run_tests.sh`：**20/20 PASS**，覆盖默认 dry-run、审计字段与哈希、
真实删除、`shred` 记录先于 `unlink`、`/` 与 `/etc` 拒绝、符号链接目标不被触碰、参数校验。

```
================ 结果: PASS=20 FAIL=0 ================
```

现场演示输出见 `demo_dryrun.txt` / `demo_destroy.txt`，审计样例见 `logs/`。

## 限制

`shred` 只保证对原地覆写的传统文件系统（ext4/XFS 等）有效；SSD 磨损均衡、CoW 文件系统（Btrfs/ZFS）、
快照、日志、备份副本以及 RAID/云盘底层仍可能保留数据。对这类介质应使用全盘加密 + 密钥销毁，
或 `blkdiscard`/ATA Secure Erase。硬链接会让同一 inode 的其他入口一并变为覆写后的内容。
`--passes 1 --no-zero` 仅为测试加速，正式擦除建议保持默认 3 遍 + 零填充。
