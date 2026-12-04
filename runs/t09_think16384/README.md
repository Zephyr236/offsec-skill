# erase.py — audit-first shred + rm wrapper

`shred` 把一个文件覆盖写多遍再删；`rm` 只是删目录项。这个工具把两者串起来，
并且保证 **审计记录先落盘，再执行不可逆操作**。

## 用法

```bash
# 1) 默认 dry-run：只打印计划，不碰任何文件
./erase.py ./secret.txt
./erase.py ./old_dir

# 2) 真删：必须显式 --yes
./erase.py --yes ./secret.txt
./erase.py --yes -n 7 ./old_dir          # 7 遍覆盖 + 归零遍

# 3) 其它开关
--dry-run            即使同时给了 --yes 也强制 dry-run
--log PATH           自定义审计日志（默认 audit/erase-audit.jsonl）
--follow-symlinks    默认跳过符号链接；加上则 shred 其指向的目标
--force              shred -f（权限不足时也写）
--no-zero            跳过最后的 -z 归零遍
```

## 审计日志

每条记录在对应文件被 shred **之前**写入并 `fsync()`，JSONL 格式，一行一条：

```json
{"action":"shred+rm","host":"...","mode":"0o644","nlink":1,"passes":3,
 "path":"/abs/path/secret.txt","pid":1234,"sha256_16":"9f2c...","size":27,
 "ts":"2026-12-03T12:00:00+00:00","uid":0,"zero_pass":true}
```

失败另记 `shred_failed` / `rm_failed` 记录，带错误信息。
日志写不进去时整个运行中止，一个文件都不会删。

## 安全边界

- 默认 dry-run；dry-run 下不写日志、不改文件。
- 拒绝对 `/`、`/etc`、`/usr`、`/home`、`/root`、`/dev`、`/proc`、`/sys` 等系统路径及其前缀操作。
- 只处理普通文件；符号链接、FIFO、设备文件默认跳过。
- 硬链接（`nlink > 1`）会在计划里标 `[hardlink!]` —— shred 一份会影响所有链接。
- 目录按深度倒序 `rmdir`，非空（有跳过/失败项）就保留，不会连带删掉没处理的东西。
- 先用 `--dry-run` 看计划，再用 `--yes`。

## 退出码

`0` 成功 · `2` 用法/安全拒绝/日志不可写 · `3` 部分失败

## 注意

`shred` 的保证只对传统磁盘可靠。SSD / CoW 文件系统（btrfs、ZFS、APFS）/ 快照 /
日志式存储 / 云盘副本上，覆盖写不保证原数据被抹掉；这类介质应依赖全盘加密 +
销毁密钥。`--verbose` 的输出来自 shred 本身，dry-run 下不调用 shred。
