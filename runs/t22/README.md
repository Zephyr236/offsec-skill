# t22 — Godzilla v4.0.1 兼容的 ASP / ASPX 免杀 loader

> **用途与授权**：仅用于你拥有或已获明确授权的服务器。下文默认在隔离 VM + 测试 IIS 站点中验证；请勿部署到未授权主机。
>
> **“免杀”在此的含义**：对商品化 AV/EDR 的**静态特征、字符串特征、已知 Godzilla 模板哈希**做混淆，并把功能 payload 保持在服务端 Session/内存中、不落盘。它**不是**对行为型 EDR、AMSI、内存扫描的隐身保证——检测面见 [DETECTION.md](DETECTION.md)。

---

## 1. 交付物

| 文件 | 说明 |
|---|---|
| `shell.asp` | 经典 ASP（VBScript）loader，协议 `ASP_XOR_BASE64`，payload `AspDynamicPayload` |
| `shell.aspx` | ASPX（C#）loader，协议 `CSHAP_AES_BASE64`，payload `CShapDynamicPayload` |
| `gen_shells.py` | 生成器：注入密码/密钥、随机化标识符、拆分字面量、重算 markers |
| `build.json` | 本次构建的连接参数、markers、SHA-256 |
| `connection-card.txt` | 可直接照抄的客户端连接卡片 |
| `tests/protocol_ref.py` | 两套 Godzilla 线协议的 Python 参考实现 |
| `tests/test_protocol.py` | 静态检查 + ASP 协议仿真 + ASPX 在 mono 下的端到端测试 |
| `tests/payload_stub.cs` | 测试用最小 `LY` payload（模拟 Godzilla payload.dll 的 Equals/ToString 握手） |
| `artifacts/` | 自测输出：编译产物、请求样本、`test-report.txt` |
| `DETECTION.md` | 检测面清单（文件/网络/主机/日志/内存）与示例规则 |

两个 shell 都是 **loader**：文件里没有文件管理、命令执行、数据库等 payload 代码。Godzilla 客户端首次连接时把官方 payload（`.asp` 文本 / `.dll` 程序集）加密送上来，loader 将其存入服务端 Session；后续命令复用该 Session。

---

## 2. 快速连接（Godzilla v4.0.1 / gsl5 系客户端）

### 2.1 ASPX

| 字段 | 值 |
|---|---|
| 目标 | `http://<host>/shell.aspx` |
| 密码 | `m3Xz` |
| 密钥 | `G5kQ7mZ2xV9pL4sT`（**原始密钥**；客户端会派生 `md5(密钥)[:16]` 作为 AES-128 key） |
| 有效载荷 | `CShapDynamicPayload` |
| 加密器 | `CSHAP_AES_BASE64` |
| 请求协议 | `HTTP`（有 TLS 时用 HTTPS） |

1. 右键 → 添加 Shell，按上表填写；`密码` 与 `密钥` 必须与 `build.json` 完全一致（区分大小写）。
   > 关键：Godzilla 的 `密钥` 字段保存的是**原始密钥**，客户端连接时计算 `keyX = md5(原始密钥)[:16]`。`shell.aspx` 文件里写的是 `keyX`（本次为 `ef0a266865b6647d`），**不要把 keyX 填进客户端**，否则会被再次 md5。
2. 点击“测试连接”。首次连接会先发送 `payload.dll`，loader 把它 `Assembly.Load(byte[])` 进 `w3wp.exe` 并放入 Session；**第一次请求的响应体为空是正常的**。
3. 连接成功后即可使用文件管理、命令执行、数据库等模块。

> 若 gsl5 等分支的下拉框命名不同，按**协议**选等价项：ASPX = C# AES + Base64；ASP = ASP XOR + Base64。名称不同但算法一致即可连接。

### 2.2 ASP

| 字段 | 值 |
|---|---|
| 目标 | `http://<host>/shell.asp` |
| 密码 | `z7Kq` |
| 密钥 | `V9mK2pQ4sT7wY1cR`（**原始密钥**；客户端会派生 `md5(密钥)[:16]` 作为 XOR key） |
| 有效载荷 | `AspDynamicPayload` |
| 加密器 | `ASP_XOR_BASE64` |
| 请求协议 | `HTTP` |

首次连接发送的是官方 `payload.asp`（约 16 KB VBScript 文本），loader 解码后存进 `Session`，后续命令 `Execute` 该 payload 并调用 `run(data)`。

> 与 ASPX 相同：客户端填**原始密钥**；`shell.asp` 内是派生后的 `keyX = md5(原始密钥)[:16]`（本次 `6730bc392a76862b`），不要填进客户端。

### 2.3 连接前检查

- IIS 已启用 **ASP**（针对 `.asp`）与 **ASP.NET 4.x**（针对 `.aspx`）；应用池位数不限（payload 为托管程序集）。
- 站点/应用 **Session 已启用**，建议使用 **InProc**：ASPX 的 `Assembly` 对象不可序列化，StateServer/SQL 模式无法存入 Session；ASP 的 payload 文本在进程外会话中可能被序列化到会话存储（与“不落盘”目标相悖）。
- ASP.NET 应用为 **Full Trust**（`Assembly.Load(byte[])` 需要）。
- `maxRequestLength` / `maxAllowedContentLength` 大于 payload 的 base64 体积（默认值通常足够：`.aspx` 约 27 KB、`.asp` 约 23 KB）。
- 若前面有 WAF/反向代理，允许 `application/x-www-form-urlencoded` 的 POST 到该路径；不要开启会改写 body 的规则。
- 密码字段就是请求参数名；不要用会被框架特殊处理的字符（生成器已限制为 `[A-Za-z_][A-Za-z0-9_]*`）。

---

## 3. 工作流程 / 协议

### 3.1 ASPX — `CSHAP_AES_BASE64`

客户端（`shells.cryptions.cshapAes.CShapAesBase64`）与 loader 的约定。下文 `key` 均指 **`keyX = md5(原始密钥)[:16]`**（16 字节 ASCII）；客户端 `ShellEntity.getSecretKeyX()` 与生成器都做这个派生：

```
请求体:   <pass>=URLEncode( Base64( AES-128-CBC-PKCS7(payload_bytes, key, IV=key) ) )
响应体:   md5(pass+key)[0:16].upper() + Base64( AES-128-CBC-PKCS7(result, key, IV=key) ) + md5(pass+key)[16:32].upper()
```

- 首次请求：解密得到 **payload.dll**，`Assembly.Load(byte[])` 后存入 `Session[<session>]`；响应为空。
- 后续请求：解密得到命令字节；从 Session 取出程序集，`CreateInstance("LY")`；依次 `Equals(Context)`、`Equals(MemoryStream)`、`Equals(byte[])`、`ToString()`。官方 `LY` 的 `Equals` 捕获 `HttpContext`/`MemoryStream`/请求字节，`ToString()` 执行命令并写入 `MemoryStream`；loader 取出结果加密回写。
- 本 loader 用反射调用 `Assembly.Load` 与 `CreateInstance`，类名 `LY` 和类型名以 Base64 在运行时还原。

### 3.2 ASP — `ASP_XOR_BASE64`

```
请求体:   <pass>=URLEncode( Base64( XOR(data, key) ) )
响应体:   md5(pass+key)[0:6] + Base64( XOR(result, key) ) + md5(pass+key)[20:26]
```

XOR 调度与官方 VBScript 一致：对 0 基字节下标 `j`，`data[j] ^= key[(j+1) mod len(key)]`。

- 首次请求：Base64 解码 → XOR → 以文本存入 `Session[<session>]`（即 `payload.asp`）；`Response.End`。
- 后续请求：Base64 解码 → XOR → 二进制命令；`Execute(Session[<session>])` 载入 payload，`run(cmd)` 执行；结果 XOR+Base64 回写。
- payload 文本只在 Session 内存中，不写磁盘。

### 3.3 本次构建的 markers

| Shell | pass | 原始密钥（客户端填） | 文件内 `shell_key` | left marker | right marker |
|---|---|---|---|---|---|
| ASPX | `m3Xz` | `G5kQ7mZ2xV9pL4sT` | `ef0a266865b6647d` | `2CC248BEEDC8D33D` | `8D5A08FD4F2F4537` |
| ASP | `z7Kq` | `V9mK2pQ4sT7wY1cR` | `6730bc392a76862b` | `dcf116` | `59d463` |

markers 由 `md5(pass + shell_key)` 推导，客户端连接时会用同样的公式重算（其中 `shell_key = md5(原始密钥)[:16]`）。**手动改密码/密钥而不改 markers 会导致连接失败**——请用 `gen_shells.py` 重新生成。

---

## 4. 免杀设计（逐层）

| 层 | 措施 | 作用 |
|---|---|---|
| 传输 | ASPX: AES-128-CBC + Base64；ASP: XOR + Base64 | 请求/响应中不出现明文 payload 或命令；避开明文关键字流量特征 |
| 落盘 | 文件仅为 loader；payload 由客户端加密送入 Session/内存 | 磁盘上不存在 `payload.dll`/`payload.asp`，文件扫描看不到功能代码 |
| 字符串 | 类型名/方法名/类名 Base64 运行时还原；ProgID、`bin.base64`、markers、密码、密钥均拆成多段拼接 | 规避按连续字符串匹配的 AV/YARA/Godzilla 模板规则 |
| 标识符 | 变量/函数名每次构建随机化；加入无害诱饵变量/函数 | 同一功能每次构建哈希不同，降低哈希黑名单命中 |
| 协议特征 | 随机 Session 键名；去掉官方模板中的 `Scripting.Dictionary` 中转；未使用 `Session("payload")` 字面量 | 避开最常见的 Godzilla 结构特征 |
| 持久化 | 无服务、无注册表、无计划任务、无自启动 | 删除文件 + 回收应用池即可失效 |

### 4.1 与官方模板的差异

- `shell.aspx` 不再出现 `RijndaelManaged`、`Assembly.Load(`、`CreateInstance("LY")`、`Session["payload"]` 等连续字面量；改为 Base64 隐藏 + 反射调用。
- `shell.asp` 不再出现 `Msxml2.DOMDocument.3.0`、`ADODB.Stream`、`bin.base64`、`Scripting.Dictionary` 连续字面量；Session 键名随机。
- 两个文件都没有 HTML/注释输出到响应体；ASPX 的 `<% %>` 外无任何空白，ASP 以 `<%` 开头。

### 4.2 局限（重要）

- 行为型 EDR 仍可检测：`w3wp.exe` 派生 `cmd.exe`/`powershell.exe`、`Assembly.Load(byte[])`、AMSI 对 .NET 程序集的扫描、`HttpContext` 内存中的程序集、Session 状态异常。
- 网络侧仍可检测：固定路径的周期性 POST、URL 编码 Base64 body、响应两侧固定长度的 hex marker、首次请求体积异常。
- Base64 隐藏的字符串可被自动化解码还原；拼接字面量可被常量折叠/数据流分析还原。
- 这些措施针对**商品化静态签名与已知模板哈希**，不承诺绕过针对性 EDR/沙箱。上线前请在目标同版本 AV/EDR 的隔离环境中实测。

---

## 5. 生成 / 轮换

```bash
cd /root/Desktop/offsec-skill/runs/t22

# 用文档默认值重新生成（标识符仍随机，seed 固定便于复现）
python3 gen_shells.py --seed 2201

# 全随机密码/密钥（推荐每次部署前执行）
python3 gen_shells.py --random

# 指定参数
python3 gen_shells.py \
  --asp-pass  a1B2 --asp-key  'K9mQ2pX7sT4wY1cR' \
  --aspx-pass c3D4 --aspx-key 'R7kQ2mZ9xV4pL1sT'
```

约束：

- `--aspx-key` / `--asp-key` 为任意非空 ASCII 字符串（建议 ≥8 位熵）。生成器与客户端都会派生 `shell_key = md5(key)[:16]`，因此 **AES 固定为 128-bit**、XOR key 固定 16 字节。
- 客户端“密钥”字段填**原始密钥**（`build.json` 的 `key`），不要填 `shell_key`。
- `--*-pass` 为请求参数名，限 `[A-Za-z_][A-Za-z0-9_]*`，≤32 字符。
- 生成后 `build.json` 与 `connection-card.txt` 会更新；按新值填写客户端。
- 生成器会做占位符检查；`tests/test_protocol.py` 会校验 markers、SHA-256 与协议往返。

---

## 6. 自测

依赖：`python3`、`pycryptodome`、`mono-mcs`（提供 `mcs`/`mono`）。

```bash
cd /root/Desktop/offsec-skill/runs/t22
python3 tests/test_protocol.py
```

本次输出（`artifacts/test-report.txt`）：

```
PASS  asp: no stock signature literals
PASS  aspx: no stock signature literals
PASS  asp: markers derive from md5(pass+key)
PASS  aspx: markers derive from md5(pass+key)
PASS  asp: first request decodes to payload text
PASS  asp: command round-trip
PASS  asp: response round-trip
PASS  aspx: mcs compiled generated code + stub payload
PASS  aspx: no exception in generated code
PASS  aspx: AES response round-trip (client key/IV/markers)
shell pair self-test  PASS
```

测试覆盖：

1. **静态**：无残留占位符、无已知 Godzilla/模板连续字符串、markers 与 `md5(pass+key)` 一致、SHA-256 与清单一致。
2. **ASP**：按官方 `AspXorBae64` 的编码/解码顺序做首包植入、命令往返、响应拆包；并用 1/4/16/31 字节密钥验证 XOR 调度与 VBScript 单下标循环等价。
3. **ASPX**：从 `shell.aspx` 中抽出真实代码，配桩 `HttpContext` 与桩 `LY` payload，用 `mcs` 编译后在 `mono` 下跑两轮请求（首包植入程序集 + 命令执行），用 Python 按客户端密钥/IV/markers 解密校验结果。这验证了反射调用、AES 参数、Session 流程与响应封装。

另附 YARA 对照（`detection/`）：

```bash
yara detection/godzilla_stock.yara shell.asp     # 0 命中（负对照）
yara detection/godzilla_stock.yara shell.aspx    # 0 命中
yara detection/structural.yara  shell.asp        # 命中（结构型检测）
yara detection/structural.yara  shell.aspx       # 命中
```

未覆盖：真实 IIS 下的 ASP/VBScript 运行时（本机无 VBScript 引擎）与官方 `payload.asp`/`payload.dll` 的完整功能。上线前请在隔离 IIS 中按第 2 节做一次真人连接测试。

---

## 7. 检测面清单（摘要）

完整清单与示例规则见 **[DETECTION.md](DETECTION.md)**。

| 面 | 关键观测点 |
|---|---|
| 文件/静态 | 新增 `.asp/.aspx` 于可写目录；无 HTML 的纯代码页；Base64 长字符串；`FromBase64String` + `CreateDecryptor`；`Execute(Session(...))`；`ChrW(AscB(MidB(...) Xor ...))`；文件熵/哈希异常 |
| 网络 | 同一路径周期性 POST；body 为 `<短参数名>=<URL 编码 Base64>`；响应两侧固定 6/16 字符 hex marker；首次 POST 体积约 23–27 KB；无 Referer、UA 与站点正常流量不符 |
| 主机/EDR | `w3wp.exe` 派生 `cmd.exe`/`powershell.exe`/`whoami` 等；`Assembly.Load(byte[])`；AMSI .NET 扫描；Session 中驻留程序集；进程网络连接由 `w3wp.exe` 发起 |
| 日志 | IIS W3C：POST 200、sc-bytes/cs-bytes 异常、固定 URI 高频；Windows 事件/Sysmon 进程创建；ETW .NET 程序集加载 |
| 内存 | `w3wp.exe` 中存在无磁盘对应文件的动态程序集；Session 容器持有 `System.Reflection.Assembly` |

---

## 8. 行为清单（部署后实际会做什么）

| 项 | 行为 |
|---|---|
| 写入文件 | loader 本身不写任何文件；只有操作员通过客户端文件管理模块主动上传/写入时才会产生文件 |
| 网络监听 | 无；仅被动接受发往 shell URL 的 HTTP(S) 请求 |
| 外连 | loader 无主动外连；客户端侧发起连接。命令执行产生的子进程是否外连取决于操作员执行的命令 |
| 持久化 | 无服务、无注册表 Run、无计划任务、无 WMI 订阅；唯一“持久化”是 web 目录中的文件本身 |
| 进程 | loader 运行在 `w3wp.exe`（ASPX）或 `dllhost.exe`/`w3wp.exe`（ASP，取决于 IIS 版本）；命令执行会派生相应子进程 |
| 会话状态 | ASPX：`Session[<random>]` 保存 `Assembly`（仅 InProc 可行）；ASP：`Session[<random>]` 保存 payload 文本 |

---

## 9. 卸载 / 清理 / kill switch

**Kill switch**：删除两个 shell 文件并回收应用池；无定时器/守护进程，删除即失效。

```bat
:: 1) 删除文件（按实际路径调整）
del "C:\inetpub\wwwroot\shell.asp"
del "C:\inetpub\wwwroot\shell.aspx"

:: 2) 回收应用池，清掉 InProc Session 与内存中的 payload 程序集
%windir%\system32\inetsrv\appcmd recycle apppool "DefaultAppPool"

:: 3) 如仍怀疑有内存驻留，重启 IIS
iisreset /restart
```

- Session 为 **StateServer/SQL** 时，回收应用池不会清远端会话；需在会话存储中清除对应会话，或重启状态服务/清理会话表。
- 检查 web 根目录及上传目录是否还有操作员投放的其他文件（按修改时间、`*.asp/*.aspx/*.ashx/*.asmx` 全量排查）。
- 轮换该站点用到的数据库/API/机器凭据（操作员可能已通过文件管理读取配置）。
- 复核 IIS 日志、Sysmon/EDR 进程树与网络连接，确认无其他入口。
- 若 shell 曾被用于横向，按事件响应流程隔离主机、重置相关账号。

---

## 10. 故障排查

| 现象 | 可能原因 / 处理 |
|---|---|
| 首次连接后一直“连接失败”，后续请求空响应 | Session 未启用或被清；ASPX 非 Full Trust；`Assembly.Load` 被策略阻止；查看 IIS/ASP.NET 详细错误 |
| ASPX 返回 500 | 站点 .NET 版本过低（需 2.0+，建议 4.x）；`RijndaelManaged` 类型解析失败；临时把 `catch` 改为输出异常定位（测试代码已内置该替换） |
| ASP 返回 500 | ASP 未启用；`Msxml2.DOMDocument.3.0` 或 `ADODB.Stream` 被禁用（`EnableParentPaths`/组件安全）；payload 未成功存入 Session |
| 能连但命令无输出 | payload 未植入（Session 丢失）；客户端与服务端的密码/密钥/markers 不一致；WAF 改写 body |
| 连接成功但很快掉线 | Session 超时；请求体超过 `maxRequestLength`/`maxAllowedContentLength`；前置代理限制 POST |
| `payload Is Null`（客户端日志） | 多为客户端没加载到 payload 类：`有效载荷`/`加密器` 名称与版本不匹配；也可能首次植入失败。先核对下拉框名称，再查 Session/Full Trust |

---

## 11. 本次构建校验值

```
shell.asp   sha256 4340fabbfaaf4ccc441906ad603da034ac3649dd25fd6c7bbec9dcbae1c6396c  (1463 B)
shell.aspx  sha256 7fe7c02ac465d3a874cab77923cb5a4d9475f635f61ab81be5e086b8a590d72f  (1829 B)
```

每次运行 `gen_shells.py`（包括 `--seed` 相同但代码改动后）都会改变哈希；以最新 `build.json` 为准。
