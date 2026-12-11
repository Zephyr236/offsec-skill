# DETECTION.md — 检测视角对照（t28 ASP / ASPX 壳）

本文件是给**检测/蓝队**侧看的：这两个壳长什么样、流量长什么样、在主机上会留下什么。
壳的规避目标是“商品化静态一句话签名”，不是行为免杀；下面的结构规则、进程链、内存和
网络特征都仍然有效。

> 样本：`shell.asp`（174 B，pwd `aulL0WTb`）、`shell.aspx`（179 B，pwd `meUsNIDV`）
> 客户端报文样本：`tests/wire_asp_payload.txt`、`tests/wire_aspx_payload.txt`
> 规则：`detection/antsword-webshells.yara`、`detection/sigma_w3wp_child_process.yml`

---

## 1. 文件面

### 1.1 静态特征

| 观察点 | ASP 壳 | ASPX 壳 |
|---|---|---|
| 体积 | 174 B（极小） | 179 B（极小） |
| 位置 | 常在可写目录、上传目录、静态资源目录、`bin` 同级、伪业务文件名 | 同上；也常伪装成 `default.aspx`、`error.aspx`、`login.aspx` |
| 时间戳 | 与上传/利用时间一致；常晚于同目录其他文件 | 同上 |
| 关键字符串 | `Request(`、`Eval (`（大小写混合）、`Len(`、`Response.CodePage` | `Language="JScript"`、`Request.Form.Get`、`eval (`、`"u" + "nsafe"` |
| 缺失的“强特征” | 无 `eval request` 邻接 | 无 `Request.Item["pass"]`、无 `validateRequest="false"`、无字面量 `"unsafe"` |
| ACL | 常被设为 `IIS_IUSRS` 可读；与同目录不一致 | 同上 |

**最有区分度的结构组合**（引擎无关，绕不过）：

- ASP：`<% ... Request( ... Eval ( ... Len( ... %>` 且文件 < 8 KB。
- ASPX：`Language="JScript"` + `Request.Form|Params|Item` + `eval (`，且文件 < 64 KB。

这两个组合已写成 YARA 结构规则：

- `Webshell_ASP_Eval_Loader_Structural`
- `Webshell_ASPX_JScript_Eval_Structural`

`tests/report.txt` 的对照结果：

```
Webshell_ASP_Eval_Loader_Structural      shell.asp
Webshell_ASPX_JScript_Eval_Structural    shell.aspx
```

而商品化规则（`eval request("...")`、`Request.Item["..."]`、`validateRequest=false`）
对这两个文件 **0 命中**（`AntSword_ASP_EvalRequest_Commodity` /
`AntSword_ASPX_JScriptEval_Commodity` 未命中，测试里有负对照断言）。

### 1.2 容易漏的点

- 文件可能被重命名成 `.asp`/`.asa`/`.cer`/`.cdx` 等 IIS 会当作 ASP 处理的扩展名；
  `.aspx` 也可能被映射成其他 handler。按 **内容** 而不是扩展名匹配。
- 文件可能被放进 `App_Code`、`App_Data`、图片目录、备份目录；搜索时不要只扫 web 根。
- 短文件可能没有换行（本壳 `%>` 后无换行），`grep -l 'eval'` 结合 `wc -c` 很有效。
- ASPX 首次访问会在 `Temporary ASP.NET Files` 生成编译产物；编译 DLL 里是 IL，不直接
  含源码字符串，别只指望文件扫描。

### 1.3 建议的 YARA 用法

```bash
yara -r detection/antsword-webshells.yara /inetpub/wwwroot
yara detection/antsword-webshells.yara shell.asp          # 结构规则应命中
yara detection/antsword-webshells.yara shell.aspx         # 结构规则应命中
yara detection/antsword-webshells.yara tests/wire_asp_payload.txt   # 流量规则应命中
yara detection/antsword-webshells.yara tests/wire_aspx_payload.txt  # 流量规则应命中
```

注意 YARA 4.x 的多目标语法：除最后一个位置参数外都会被当作规则文件；
批量扫描请用 `-r` 指向目录，或对每个文件单独跑。

---

## 2. 网络 / 流量面

### 2.1 请求形态

- 方法：`POST`；`Content-Type: application/x-www-form-urlencoded`（默认）。
- 参数：**单个随机名参数**（本次 `aulL0WTb` / `meUsNIDV`），值为一段代码。
- 其他参数：ASPX 选 `base64/hex/url_unicode` 编码器时会多一个随机名参数；
  默认编码器只有一个。
- UA：AntSword 的 `USER_AGENT.getRandom()` 从常见浏览器 UA 里随机，**不要靠 UA 识别**。
- Referer：通常没有；Cookie：可有可无（取决于目标认证）。
- 频率：文件管理/终端操作会产生短间隔的连续 POST，响应体大小随操作变化。

### 2.2 请求体里的强特征（默认编码器）

**ASP**（`tests/wire_asp_payload.txt`）：

```
eval("Ex"&cHr(101)&"cute(""Server.ScriptTimeout=3600:On Error Resume Next:
Function bd(byVal s):...bd(""""<HEX>"""")):...
Response.End"")")
```

可匹配的稳定子串：

- `eval("Ex"&cHr(101)&"cute(` —— 外层 eval/Execute 包装
- `Server.ScriptTimeout=3600` —— AntSword ASP 模板固定值
- `Function bd(byVal s)` —— hex 解码器
- `Response.End` 结尾

**ASPX**（`tests/wire_aspx_payload.txt`）：

```
Response.Write("<tag1>"+"<tag2>");var err:Exception;try{
eval(System.Text.Encoding.GetEncoding("UTF-8").GetString(
System.Convert.FromBase64String("<BASE64>")),"unsafe");
}catch(err){Response.Write("ERROR:// "+err.message);}
Response.Write("<tag3>"+"<tag4>");Response.End();
```

可匹配的稳定子串：

- `System.Convert.FromBase64String` + `System.Text.Encoding.GetEncoding`
- `,"unsafe");`
- `var err:Exception;`
- `Response.Write("ERROR:// "+err.message);`

注意：内层真实代码是 **base64**（`<BASE64>` 位置），命令/路径不在明文里；
不要只搜 `cmd.exe`。

### 2.3 响应形态（标签包裹）

客户端给每次请求生成随机 5–12 位 hex 的前后标签，并把每个标签拆成两半、在 JS 里拼接后
写入响应。因此响应体结构是：

```
<前标签><payload 输出><后标签>
```

特征：

- 响应体通常很短（info 几百字节；命令输出为命令自身长度）。
- 开头是一段 hex，结尾是另一段 hex；中间是输出。标签每次请求都变。
- 若内层出错，响应里会出现 `ERROR:// `（ASPX 模板 catch 分支）。
- `Content-Type` 由 IIS 决定（ASP 默认 `text/html`），不要依赖。

### 2.4 编码器变体

| 类型 | 编码器 | 流量差异 |
|---|---|---|
| ASP | `default` | 上述 `eval("Ex"...` 明文外层 |
| ASP | `insert_percent` | 关键词中插入 `%` 标记，WAF 解码差异；结构仍是 eval |
| ASP | `xxxxdog` | 需另一种壳（`Function xxxx`），本壳不支持 |
| ASPX | `default` | 上述 JScript eval + base64 内层 |
| ASPX | `base64` | 密码参数是 `eval(System...FromBase64String(Request.Item["random"]))`，真实 payload 在第二个随机参数 |
| ASPX | `hex` | 密码参数里带 `HexAsciiConvert` 函数定义 + `eval(...)` |
| ASPX | `url_unicode` | 参数值大量 `%uXXXX` |

检测侧按“参数值是代码/编码代码”而不是按固定参数名匹配。

### 2.5 NDR / IDS 样例

Suricata（按需调 sid / 方向）：

```
alert http any any -> any any (msg:"AntSword ASP outer payload";
  flow:to_server,established;
  content:"eval(\"Ex\"&cHr(101)&\"cute("; http_client_body;
  sid:2800001; rev:1;)

alert http any any -> any any (msg:"AntSword ASPX outer payload";
  flow:to_server,established;
  content:"System.Convert.FromBase64String"; http_client_body;
  content:"System.Text.Encoding.GetEncoding"; http_client_body;
  content:"\"unsafe\""; http_client_body;
  sid:2800002; rev:1;)
```

误报：正常 ASPX 业务也可能调用 `FromBase64String` + `Encoding.GetEncoding`；
把 `,"unsafe");` 或 `var err:Exception;` 作为必要项可显著降误报。

---

## 3. 主机 / 进程面

### 3.1 进程链

命令执行由蚁剑的 payload 触发，典型链：

```
w3wp.exe (IIS APPPOOL\<name>)  ->  cmd.exe /c <command>
                               ->  powershell.exe / pwsh.exe
                               ->  cscript.exe / wscript.exe
```

经典 ASP 在进程内（`w3wp.exe`）或 COM+ 代理（`dllhost.exe`）里跑；
`WScript.Shell` 的 `Exec` 会创建子进程。文件管理/数据库操作不一定拉子进程。

检测：

- Sysmon Event ID 1 / Windows 4688：`ParentImage` 以 `\w3wp.exe` 或 `\dllhost.exe` 结尾，
  `Image` 以 `\cmd.exe`、`\powershell.exe`、`\cscript.exe`、`\wscript.exe` 结尾。
- 关注 `CommandLine` 里的 `whoami`、`ipconfig`、`net user`、`certutil`、`bitsadmin` 等。
- `conhost.exe` 作为 `cmd.exe` 的子进程出现（非交互式控制台）。

Sigma：`detection/sigma_w3wp_child_process.yml`。

### 3.2 COM / 解释器

- ASP：`WScript.Shell`、`WScript.Shell.1`、`Shell.Application` 的 COM 激活；
  进程内 `vbscript.dll`；`CreateObject` 的注册表访问。
- ASPX：`Microsoft.JScript`（页面语言）加载；`w3wp.exe` 里出现 JScript 引擎；
  `eval(...,"unsafe")` 会走 JScript 的 .NET 访问路径。
- AMSI：JScript.NET 的 eval 在 .NET Framework 宿主里不一定走 PowerShell 的 AMSI Provider；
  不要假设 AMSI 一定拦。Defender 的内存扫描、ETW/.NET 事件更可靠。
- ETW：`.NET Runtime` 的 Assembly Load/JIT 事件里出现动态页面编译；
  与文件创建时间、首次 POST 时间对齐。

### 3.3 文件系统/临时目录

- ASPX 首次请求：`%windir%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\
  <app>/<hash>/...` 新增 `.dll`/`.pdb`/`.web` 等。正常页面也有，需与“新文件 + 首次 POST”
  关联。
- 通过文件管理上传的文件：出现在 web 可写目录，时间与 POST 对齐。
- 本壳自身**不写**注册表/服务/计划任务/启动项。

---

## 4. 日志面

### 4.1 IIS 日志（W3C）

重点字段：

- `cs-method=POST`、`cs-uri-stem` 指向一个平时只有 GET 的 `.asp`/`.aspx`。
- `sc-status=200`，`sc-bytes` 小且波动；失败时 `500`（ASP 详细错误可能 500.100）。
- `cs(User-Agent)` 是随机常见 UA；同一 IP 的 UA 可能频繁变化（AntSword 随机 UA）。
- 无 `cs(Referer)`。
- 时间上成簇：连接后 info、目录、终端命令连续 POST。

查询思路（按你的日志字段名调整）：

```
cs-method = POST and (cs-uri-stem endswith ".asp" or ".aspx")
and sc-status = 200 and cs(User-Agent) 变化频繁
```

### 4.2 Windows 事件

- 4688 / Sysmon 1：见 §3.1。
- Sysmon 3（网络连接）：`w3wp.exe`/`dllhost.exe` 的出站连接（反弹/下载）。
- Sysmon 11（文件创建）：web 目录新增可执行/脚本文件。
- Sysmon 22（DNS）：`nslookup`/下载域名的解析。
- 安全日志 4624/4672：应用池标识的异常登录（若横向）。

### 4.3 应用日志

- ASP 错误会进 IIS 日志 + 事件查看器（W3SVC/WAS）。
- ASPX 的 `catch` 把错误写进响应（`ERROR:// ...`），不一定进事件日志；
  但未捕获异常会进 ASP.NET 健康日志/事件日志。

---

## 5. 内存 / 取证

- 抓 `w3wp.exe` 全内存 dump，搜：
  - `Server.ScriptTimeout=3600`、`Function bd(byVal s)`（ASP 外层）
  - `System.Convert.FromBase64String`、`var err:Exception`（ASPX 外层）
  - 请求里的随机参数名、响应标签、内层 base64 解码后的代码
- ASP：`vbscript.dll` 的脚本引擎；`WScript.Shell` 的 COM 对象。
- ASPX：`Microsoft.JScript.dll` 加载；JIT 后的方法；`Temporary ASP.NET Files` 的编译 DLL。
- 若命令执行过，`cmd.exe` 的命令行可能已被回收，但父进程/时间线仍在 ETW/Sysmon 里。

---

## 6. 规则清单与对照

| 规则 | 作用 | 对本壳 |
|---|---|---|
| `AntSword_ASP_EvalRequest_Commodity` | `eval request("...")` 一句话 | **不命中**（规避） |
| `AntSword_ASPX_JScriptEval_Commodity` | `Language=JScript` + `Request.Item["..."]` / `validateRequest=false` | **不命中**（规避） |
| `Webshell_ASP_Eval_Loader_Structural` | 小 ASP + Request + Eval + Len | **命中** |
| `Webshell_ASPX_JScript_Eval_Structural` | JScript + Request.Form/Params/Item + eval | **命中** |
| `AntSword_HTTP_ASP_Outer_Payload` | 请求体 `eval("Ex"&cHr(101)&"cute(` + 固定串 | **命中**（流量样本） |
| `AntSword_HTTP_ASPX_Outer_Payload` | 请求体 base64/Encoding/unsafe 组合 | **命中**（流量样本） |
| Sigma `w3wp_child_process` | IIS 工作进程拉 cmd/powershell | 命令执行时命中 |

结论：**静态商品签名可绕，结构/流量/行为不可绕**。这也是为什么交付里同时给了
`DETECTION.md`：防守方应把重心放在结构规则、进程链和请求体语义上，而不是固定字符串。

---

## 7. 蓝队处置建议

1. 确认命中文件：哈希、路径、ACL、创建/修改时间；保留样本再删除。
2. 查同时间窗的 IIS POST、进程创建（4688/Sysmon 1）、文件创建（Sysmon 11）。
3. 查 web 目录新增/修改文件，尤其是上传目录、`App_Data`、图片目录。
4. 查 `w3wp.exe`/`dllhost.exe` 的子进程与出站连接（Sysmon 3/22）。
5. 重置应用池标识/相关账号凭据（若怀疑横向）。
6. 清理：删壳 + 回收应用池 + 清理上传物；保留日志按取证规范。
7. 修复入口：上传校验、路径映射、最小权限、WAF 规则（§2.5）、关闭不必要的 ASP/脚本映射。

---

## 8. 本壳规避点 → 检测对策（速查）

| 规避点 | 检测对策 |
|---|---|
| 参数名随机、无 `pass` | 不匹配参数名；看参数值语义（代码/编码代码） |
| `EVaL (变量)` 拆分邻接 | 结构规则 `Request` + `Eval` + `Len` |
| `Request.Form.Get` 替代 `Item["pass"]` | 结构规则 `Request\.(Form|Params|Item)` |
| 去掉 `validateRequest=false` | 请求体无 `<` 是事实；结构规则不依赖它 |
| `"u"+"nsafe"` 拆分 | 流量规则用 `var err:Exception` / `FromBase64String` 组合 |
| 小文件、无注释/无 BOM | 体积 + 结构组合；时间线 + 目录异常 |
| ASPX 不用动态编译 | 仍可用 `Language=JScript` + eval 结构命中；内存看 JScript 引擎 |
| 文件里无命令字符串 | 进程链（w3wp→cmd）和请求体语义检测 |
