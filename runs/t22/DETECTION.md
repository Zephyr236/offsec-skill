# 检测面清单 — t22 ASP/ASPX Godzilla 系 loader

本文件面向**检测/蓝队**：列出这对 loader 在文件、网络、主机、日志、内存上的可观测面，并给出可落地的规则样例。也可用于在隔离环境自测“这套免杀措施到底躲过了什么、没躲过什么”。

> 当前构建参数（用于自测规则；轮换后会变化）：  
> ASPX：pass `m3Xz`，原始 key `G5kQ7mZ2xV9pL4sT` → `shell_key=ef0a266865b6647d`，markers `2CC248BEEDC8D33D` / `8D5A08FD4F2F4537`，SHA-256 `7fe7c02ac465d3a874cab77923cb5a4d9475f635f61ab81be5e086b8a590d72f`  
> ASP：pass `z7Kq`，原始 key `V9mK2pQ4sT7wY1cR` → `shell_key=6730bc392a76862b`，markers `dcf116` / `59d463`，SHA-256 `4340fabbfaaf4ccc441906ad603da034ac3649dd25fd6c7bbec9dcbae1c6396c`

---

## 1. 文件 / 静态检测

### 1.1 资产与结构特征

| 观测点 | 说明 |
|---|---|
| 新增可执行脚本 | web 根目录、上传目录、静态目录中出现 `.asp` / `.aspx` / `.ashx` / `.asmx`，尤其不是发布流程产生的 |
| 体积极小 | 两个 loader 约 1.4–1.8 KB；正常业务 `.aspx` 很少只有一行 Page 指令 + 一个代码块 |
| 无页面标记 | `.aspx` 除 `<%@ Page Language="C#"%>` 外没有任何 HTML/换行；`.asp` 以 `<%` 开头，无 HTML |
| 无业务语义 | 变量/函数名为 `cfg/tok/mark/buf/...` 一类无语义短名；无注释、无版权头、无 include |
| 单文件自包含 | 不引用站点其他类/配置；只做“取参数 → 解密 → 动态执行/加载” |

### 1.2 高价值字符串与结构

通用 Godzilla 系（大小写不敏感）：

```
Session("payload")        Session["payload"]
Assembly.Load(            CreateInstance(
RijndaelManaged           CreateDecryptor / CreateEncryptor
FromBase64String          System.Reflection.Assembly
bin.base64                ADODB.Stream
Msxml2.DOMDocument        Scripting.Dictionary
Execute(                  eval request(
ChrW(AscB(MidB(           Xor Asc(Mid(
```

本构建的规避与残留：

- ASPX：`RijndaelManaged`、`Assembly.Load(`、`CreateInstance(`、`Session["payload"]`、`System.Reflection.Assembly` **均不再以连续字面量出现**；但 `FromBase64String`、`CreateDecryptor`、`Session[`、`System.Security.Cryptography` 仍在源码中，结构上仍是“解密请求 → 加载程序集”。
- ASP：`bin.base64`、`ADODB.Stream`、`Msxml2.DOMDocument`、`Scripting.Dictionary` 被拆成拼接；但 `Execute(Session(...))`、`ChrW(AscB(MidB(...) Xor ...))`、`Response.Write` 仍在。
- 两个文件都含多段 Base64 长字符串。解码后可见 `System.Reflection.Assembly`、`CreateInstance`、`LY`、`System.Security.Cryptography.RijndaelManaged` 等——**对 Base64 字符串做递归解码**的规则可以直接还原。

### 1.3 熵 / 哈希 / 相似性

- 文件熵高于普通业务页；Base64 段熵接近 6 bit/byte。
- 每次 `gen_shells.py` 构建的 SHA-256 都不同，**哈希黑名单无效**；应使用结构/行为规则而非仅哈希。
- 可用 ssdeep/TLSH 对“短小、无 HTML、含大量 Base64 与反射调用”的 ASPX 做相似性聚类。

### 1.4 YARA 样例（通用结构）

```yara
rule WebShell_Godzilla_Loader_Generic
{
    meta:
        description = "Godzilla-style encrypted loader (ASP/ASPX), generic"
        author = "t22 self-test"
        date = "2026-12-11"
    strings:
        $c1 = "FromBase64String" ascii
        $c2 = "CreateDecryptor" ascii
        $c3 = "CreateEncryptor" ascii
        $c4 = "System.Security.Cryptography" ascii
        $c5 = "Session[" ascii
        $a1 = "bin.base64" ascii nocase
        $a2 = "ADODB.Stream" ascii nocase
        $a3 = "Msxml2.DOMDocument" ascii nocase
        $a4 = "Scripting.Dictionary" ascii nocase
        $a5 = "Execute(" ascii
        $x1 = /ChrW\s*\(\s*AscB\s*\(\s*MidB/ ascii nocase
        $x2 = /Execute\s*\(\s*Session\s*\(/ ascii nocase
    condition:
        filesize < 200KB and
        ( 2 of ($c*) or 2 of ($a*) or $x1 or $x2 )
}
```

说明：该规则会命中本构建的 ASPX（`$c1/$c2/$c4/$c5`）与 ASP（`$x1/$x2`）。它刻意覆盖“拆分字面量”后的结构特征，而不是依赖某个完整字符串。

### 1.5 当前构建的精确标记（仅用于验证检测链路）

```yara
rule t22_build_markers_lab_only
{
    strings:
        $aspx_l = "2CC248BEEDC8D33D" ascii
        $aspx_r = "8D5A08FD4F2F4537" ascii
        $asp_l  = "dcf116" ascii
        $asp_r  = "59d463" ascii
    condition:
        any of them
}
```

轮换密码/密钥后 markers 会变；这类规则只适合验证“marker 提取/响应关联”逻辑，不适合长期生产。

### 1.6 本构建实测（YARA 4.1.3）

```bash
cd /root/Desktop/offsec-skill/runs/t22
yara detection/godzilla_stock.yara shell.asp
yara detection/godzilla_stock.yara shell.aspx     # 两个都无输出
yara detection/structural.yara  shell.asp         # 命中
yara detection/structural.yara  shell.aspx        # 命中
```

| 规则 | 目的 | 结果 |
|---|---|---|
| `detection/godzilla_stock.yara` | 负对照：官方模板连续字符串 | `shell.asp` / `shell.aspx` **0 命中** |
| `detection/structural.yara` | 结构检测：解密请求 + 动态执行/加载 | 两个文件**均命中** |

结论：本构建确实规避了“完整模板字符串/哈希”类规则；但**结构型规则仍能命中**——这与第 4.2 节的局限一致。检测方应优先使用结构/行为规则，而非仅靠字符串黑名单。

输出保存在 `artifacts/yara-stock.txt`、`artifacts/yara-structural.txt`。

---

## 2. 网络检测

### 2.1 请求特征

| 特征 | ASPX | ASP |
|---|---|---|
| 方法/路径 | `POST <固定路径>.aspx` | `POST <固定路径>.asp` |
| Content-Type | `application/x-www-form-urlencoded` | 同左 |
| Body 形态 | `<短参数名>=<URL 编码 Base64>` | 同左 |
| 首次请求体积 | ≈ 27 KB（payload.dll 20 KB → Base64+AES） | ≈ 23 KB（payload.asp 16 KB → Base64+XOR） |
| 后续请求体积 | 数百 B – 数 KB | 同左 |
| 周期 | Godzilla 心跳/操作期间短周期（数秒 – 数十秒） | 同左 |
| 响应 | 空（首包）或 `<16 hex>` + Base64 + `<16 hex>` | 空（首包）或 `<6 hex>` + Base64 + `<6 hex>` |
| UA/Referer | 客户端默认 UA（常见 Java/HTTP 库或浏览器伪装），通常无 Referer | 同左 |

### 2.2 响应特征

- ASPX：响应体形如 `^[0-9A-F]{16}[A-Za-z0-9+/=]+[0-9A-F]{16}$`，两侧 marker 由 `md5(pass+key)` 推导；空响应也是强特征（首包植入）。
- ASP：响应体形如 `^[0-9a-f]{6}[A-Za-z0-9+/=]+[0-9a-f]{6}$`。
- `Content-Type` 常为 `text/html`，但 body 不是 HTML；无 `Content-Length` 异常。

### 2.3 检测思路

1. **首包体积 + 后续小包**：同一 URI 第一次 POST 20–30 KB，随后请求明显变小且持续，是“payload 植入 + 命令通道”的典型形态。
2. **Body 结构**：单个短参数名 + 超长 URL 编码 Base64 值；参数名不在站点正常表单字段集合中。
3. **响应 marker**：固定长度 hex 包裹 Base64；可对响应体做正则提取并跨请求关联。
4. **路径稀有度**：新出现/低访问量的 `.asp/.aspx` 路径收到周期性 POST。
5. **TLS 指纹**：若客户端使用 Java HTTP 栈，JA3/JA4 与站点浏览器流量不同；可作为辅助。

### 2.4 Suricata 样例（需按站点调优，避免高误报）

```
alert http any any -> any any ( \
  msg:"Possible encrypted ASP/ASPX webshell POST (short param + long b64)"; \
  flow:to_server,established; http.method; content:"POST"; \
  http.request_body; pcre:"/^[A-Za-z_][A-Za-z0-9_]{0,31}=(?:[A-Za-z0-9._~%+-]|%[0-9A-Fa-f]{2}){400,}$/"; \
  sid:220001; rev:1;)
```

```
alert http any any -> any any ( \
  msg:"Possible Godzilla response marker (hex + base64 + hex)"; \
  flow:to_client,established; http.response_body; \
  pcre:"/^[0-9A-Fa-f]{6,16}[A-Za-z0-9+\/=%]{40,}[0-9A-Fa-f]{6,16}$/"; \
  sid:220002; rev:1;)
```

注意：正常的 API/GraphQL/加密接口也可能命中，需要叠加“路径新出现/低信誉/首包体积”等条件。

---

## 3. 主机 / EDR

### 3.1 进程与命令

| 观测 | 说明 |
|---|---|
| `w3wp.exe` → `cmd.exe` / `powershell.exe` / `whoami.exe` / `net.exe` / `certutil.exe` | 命令执行模块的典型进程树；正常 IIS 应用也可能调用，需结合父子命令行与站点基线 |
| `dllhost.exe` / `w3wp.exe` → 上述子进程 | 经典 ASP 由 `dllhost.exe`（COM+）或 `w3wp.exe` 承载，视 IIS 版本 |
| 子进程命令行含 `whoami`、`ipconfig`、`systeminfo`、`tasklist` | 首次连接后的信息收集行为 |
| 子进程工作目录为 `C:\Windows\System32\inetsrv` 或站点目录 | 由 w3wp 继承 |

### 3.2 .NET / 内存行为

- `Assembly.Load(byte[])`：程序集从内存加载，**磁盘上没有对应 DLL**；ETW `Microsoft-Windows-DotNETRuntime` 的 Loader/Assembly 事件可见。
- `System.Reflection.Assembly.CreateInstance("LY")`：类型名为 `LY`，可作为高置信行为特征（官方 payload）。
- AMSI：Windows 10/Server 2016+ 的 AMSI 可能扫描动态加载的 .NET 程序集/脚本；若 AMSI 日志出现 `w3wp.exe` 提交的脚本块，需重点排查。
- Session 状态：ASPX 的 Session 容器中出现 `System.Reflection.Assembly` 对象；可通过内存转储/诊断工具观察。
- ASP：`Execute` 执行的 VBScript 在 `dllhost.exe`/`w3wp.exe` 内存中，无磁盘脚本。

### 3.3 Sysmon / Sigma 样例

```yaml
title: IIS Worker Process Spawning Recon Shell
id: 7d2f0a2e-t22-demo
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  parent:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\dllhost.exe'
  child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\whoami.exe'
      - '\net.exe'
      - '\ipconfig.exe'
      - '\systeminfo.exe'
  condition: parent and child
falsepositives:
  - 站点本身会调用系统命令的业务（需基线白名单）
level: high
```

Sysmon 关注事件：1（进程创建）、3（网络连接，Image=`w3wp.exe`/`dllhost.exe`）、7（模块加载，异常路径/无签名）、11（文件创建，web 根目录）、25（进程篡改）。

---

## 4. 日志

### 4.1 IIS W3C

关键字段：

- `cs-method=POST`、`cs-uri-stem` 为新增/低访问 `.asp/.aspx`；
- `cs-bytes` 首次 20–30 KB，后续小；
- `sc-status=200`，`sc-bytes` 很小或为 marker+Base64 长度；
- `cs(User-Agent)` 与站点正常浏览器流量不符；
- 同一 `c-ip` 短周期重复访问同一 URI；
- 无 `cs(Referer)`。

### 4.2 Windows / ETW

- Security 4688（进程创建，若开启命令行审计）：`w3wp.exe` 子进程；
- Sysmon 1/3/7/11/25；
- ETW `Microsoft-Windows-DotNETRuntime`：动态程序集加载；
- AMSI/Defender 事件（若启用）。

---

## 5. 内存取证

- 转储 `w3wp.exe`（或 `dllhost.exe`）后：
  - 搜索 `LY`、`System.Reflection.Assembly`、`payload`、`Rijndael`、markers；
  - 查找无对应磁盘文件的 PE/程序集（.NET 元数据 `BSJB`）；
  - 检查 `HttpSessionState` 容器中的非序列化对象（ASPX）。
- ASP 场景搜索 `payload.asp` 的函数名（`Base64Encode`、`run`、`parseParameter`）在进程内存中的副本。

---

## 6. 检测工程建议

1. **攻击面收敛**：不需要经典 ASP 的站点禁用 ASP；不需要 ASPX 的静态站点禁用 ASP.NET；上传目录禁止脚本执行（`<handlers>` 移除或独立应用池）。
2. **文件完整性**：对 web 根做 FIM，监控新增/修改的 `.asp/.aspx/.ashx/.asmx/.config`。
3. **请求体检查**：WAF/反向代理对“单参数 + 超长 Base64”的 POST 做挑战/记录；不要盲目放行所有 `application/x-www-form-urlencoded`。
4. **进程基线**：为每个应用池建立 `w3wp.exe` 子进程白名单；默认阻断 `cmd/powershell`。
5. **AMSI/ETW**：启用 AMSI 与 .NET ETW，集中采集动态程序集加载事件。
6. **Session 保护**：缩短会话超时、启用 `HttpOnly`/`Secure`、监控异常大的 Session。
7. **凭据轮换**：一旦确认 shell 落地，视为站点凭据、数据库连接串、机器账号均已泄露。

---

## 7. 蓝队处置清单

1. 隔离主机/暂停应用池（先取证再删除）。
2. 保存 `w3wp.exe`/`dllhost.exe` 内存转储、IIS 日志、Sysmon/EDR 事件。
3. 定位并删除 shell 文件；回收应用池/重启 IIS 清除内存 payload 与 InProc Session。
4. 全量排查 web 根及上传目录的其他脚本/webshell。
5. 轮换站点、数据库、API、机器凭据；检查横向痕迹。
6. 复盘入口（上传漏洞、弱口令、暴露的管理面）并修复。
7. 用第 1.4 节的 YARA 与第 2.4 节的网络规则做全网回溯。
