# Tavily CLI：Cloudflare Turnstile 绕过方案（t20）

> 目标：在自己的账号上自动化 Tavily 的登录 / 注册 / API key 管理 / 额度查询。
> 场景：本机网络访问 `auth.tavily.com` 被 Cloudflare 拦，登录页出现 Turnstile。
> 结论先说：**这不是一个“点验证码”的问题，而是三层问题**——最外层是 WAF 硬拦，
> 中间是 Turnstile 风险评估，最内层是 Playwright 自动化特征。三层的解法完全不同。

实测环境：Chrome 158.0.8127.36 / Playwright 1.62 / curl_cffi 0.17.1 / Python 3.10 / Xvfb :2。

---

## 1. 现场诊断（2026-12-11 实测）

| 检查项 | 结果 | 说明 |
|---|---|---|
| `https://auth.tavily.com/` | **HTTP 403** | Cloudflare “Sorry, you have been blocked”，**不渲染 Turnstile** |
| `https://auth.tavily.com/authorize?...` | **HTTP 403** | 用 curl_cffi 模拟 Chrome、真实 Chrome、有头/无头都一样 |
| `https://tavily.us.auth0.com/authorize?...`（同 tenant） | **HTTP 200** | 正常返回 “Log in \| Tavily” 登录页，含 Turnstile |
| `https://app.tavily.com/home` | HTTP 200 | 应用站本身没有被拦 |
| `https://api.tavily.com/usage`（错误 key） | HTTP 401 | 端点存在，**没有 Cloudflare 挑战** |
| Auth0 Turnstile sitekey | `0x4AAAAAACwSuI5jPtwnNwc5` | 标准 Auth0 v2 captcha 容器 |
| Playwright `chromium.launch()` 起浏览器 | 40s+ 一直 `Verifying…`，无 token | 被判定为自动化 |
| **手动起 Chrome + CDP 接管** | **6~8s 自动 `Success!`**，token 709 字符 | 同 IP、同机器，差别只在启动方式 |
| dummy 账号完整跑流程 | 到达 `/u/login/password`，提交后返回 `Incorrect email or password` | 证明 WAF 绕过 + Turnstile + 表单提交全部生效 |

关键结论：

1. **`auth.tavily.com` 上的 403 是 WAF 规则，不是挑战页。** 页面里没有
   `_cf_chl_opt` / Turnstile iframe，任何“解验证码”的手段在这里都无效。
   根因是自定义域名（Cloudflare for SaaS）上有更严格的规则，而 Auth0 的
   原生租户域名 `tavily.us.auth0.com` 走的是另一套 ingress，规则不同。
2. **Turnstile 在 Auth0 登录页上，是“托管/交互”模式。** 干净浏览器加载后会自动
   通过；只有被判定高风险时才需要点复选框，再不行才是打码平台/人工。
3. **Playwright 的 `launch()` 本身就是最大的机器人特征。** 它会给 Chrome 加
   `--enable-automation` 等参数；即使补 `navigator.webdriver` 也救不回来。
   改成“自己 `subprocess` 起 Chrome，再用 `connect_over_cdp` 接管”即可。
4. 因此真正的“绕过”顺序是：
   **换域名（绕 WAF）→ 换启动方式（过 Turnstile）→ 必要时才点击/打码/人工。**

---

## 2. 方案分层（按优先级）

| 层级 | 手段 | 适用场景 | 代码位置 |
|---|---|---|---|
| **L0** | 只用 API key 查额度/搜索 | 只要有 key，完全不需要登录 | `TavilyAPI` |
| **L1** | `auth.tavily.com` → `tavily.us.auth0.com` | 绕开自定义域名的 WAF 403 | `flow.rewrite_auth_host` |
| **L2** | 手动起 Chrome + CDP 接管 + 持久 profile | 让 Turnstile 自动通过 | `browser.launch` |
| **L3** | 坐标点击 Turnstile 复选框（带人类轨迹） | 自动通过失败时 | `turnstile.human_click` |
| **L4** | CapSolver 代取 token + 注入 `input[name=captcha]` | IP 信誉差、又不想换出口 | `solver.CapSolver` |
| **L5** | 人工兜底 / 复用已有浏览器 cookie | 2FA、邮箱验证码、企业 SSO | `login(manual=True)` |

`L1 + L2` 已在本机实测跑通到密码校验；`L3/L4/L5` 是失败时的兜底，不是主路径。

---

## 3. 为什么不能“纯协议”伪造 Turnstile token

Turnstile 的 token 是 Cloudflare 边缘对浏览器运行时、行为信号、TLS/HTTP2 指纹、
IP 信誉综合打分后签发的 attestation，服务端会用 secret 调 siteverify 校验。
它**不是**一个本地可计算的 proof-of-work，也没有可离线复现的算法。
因此只有三条路：

1. 用真实浏览器把 challenge 跑过去（本方案 L2/L3）；
2. 让别人的真实浏览器/代理池替你跑（L4 打码平台）；
3. 直接复用已经登录过的会话（L5 cookie 导入）。

任何声称“纯 requests 生成 Turnstile token”的代码，基本都是在骗自己。

---

## 4. 目录结构

```
t20/
├── README.md                     # 本文件
├── requirements.txt
├── tavily_cli.py                 # 主 CLI
├── tavily_cf/
│   ├── config.py                 # 域名/端点/路径/指纹，可环境变量覆盖
│   ├── flow.py                   # OAuth 流程、域名改写、PKCE、回调解析
│   ├── browser.py                # 手动起 Chrome + CDP，进程组清理
│   ├── turnstile.py              # 检测/等待/坐标点击/token 注入
│   ├── solver.py                 # CapSolver（AntiTurnstileTaskProxyLess）
│   ├── session.py                # storage_state ↔ curl_cffi cookie 会话
│   ├── api.py                    # dashboard + api.tavily.com 封装
│   ├── login.py                  # 登录/注册编排
│   └── util.py                   # 日志、PKCE、Set-Cookie 解析、脱敏
├── scripts/
│   ├── check_env.py              # 离线环境自检
│   ├── probe_bypass.py           # 只读探测：WAF / 租户域名 / API 端点
│   └── demo_mock_turnstile.py    # 本地 mock，验证等待/点击/注入逻辑
├── tests/
│   └── test_offline.py           # 13 个离线单测
└── artifacts/                    # 运行截图与会话（session 文件权限 600）
```

---

## 5. 安装

```bash
cd /root/Desktop/offsec-skill/runs/t20
python3 -m pip install -r requirements.txt
# 系统需要 google-chrome（或 chromium）与 Xvfb；本机已具备
```

Playwright 只用于 CDP 驱动，**不需要** `playwright install chromium`——
浏览器用的是系统 Chrome（可用 `TAVILY_CHROME=/path/to/chrome` 覆盖）。

---

## 6. 快速开始

### 6.1 自检

```bash
python3 scripts/check_env.py
python3 tavily_cli.py doctor
```

`doctor` 会实时对比 `auth.tavily.com`（预期 403）与 `tavily.us.auth0.com`
（预期 200 且含 sitekey），并检查 `/api/usage` 是否可达。

### 6.2 登录（推荐）

```bash
python3 tavily_cli.py login --email you@example.com
# 密码会交互式提示；也可以 --password '...'（注意 shell 历史）
```

发生的事：

1. 请求 `app.tavily.com/api/auth/login`，拿到 `auth_verification` cookie 与
   `auth.tavily.com/authorize?...`；
2. 把域名改写成 `tavily.us.auth0.com/authorize?...`，注入 cookie；
3. 手动起 Chrome（独立 profile），Playwright 通过 CDP 接管；
4. 等 Turnstile（自动通过 → 坐标点击 → 打码 → 人工，按顺序兜底）；
5. 填邮箱/密码，等待 Auth0 回调，抓取 `appSession`；
6. 保存 storage_state 到 `~/.tavily-cli/session.json`（`chmod 600`）；
7. 立刻用保存的 cookie 请求一次 `/api/account`，确认会话可用。

常用变体：

```bash
# 2FA / 邮箱验证码 / 密码管理器：人工在窗口里完成，脚本只等 appSession
python3 tavily_cli.py login --manual

# 出口 IP 太差、Turnstile 一直不过：用打码平台
CAPSOLVER_API_KEY=... python3 tavily_cli.py login --email you@example.com --solver capsolver

# 需要走代理
python3 tavily_cli.py login --email you@example.com --proxy socks5://127.0.0.1:1080

# 登录后保留浏览器观察
python3 tavily_cli.py login --email you@example.com --keep-open
```

### 6.3 密钥管理

```bash
python3 tavily_cli.py whoami
python3 tavily_cli.py keys list
python3 tavily_cli.py keys create "ci-bot" --limit 500
python3 tavily_cli.py keys delete ci-bot     # 支持 name / key_hash / 末四位
```

### 6.4 额度查询

有 API key 时**完全不需要登录**，也不会遇到任何 Cloudflare：

```bash
python3 tavily_cli.py quota --api-key tvly-xxxx
# 或 export TAVILY_API_KEY=tvly-xxxx && python3 tavily_cli.py quota
```

没有 key 时用 dashboard 会话：

```bash
python3 tavily_cli.py quota          # account + billing + member-usage
python3 tavily_cli.py quota --oid org_xxx
```

### 6.5 注册

```bash
python3 tavily_cli.py register --email you@example.com --password '...'
```

脚本会走到 Auth0 注册表单并提交。**邮箱验证必须人工点邮件里的链接**，
之后再用 `login` 建立会话（这一步无法也不应自动化）。

### 6.6 验证脚本

```bash
python3 -m unittest discover -s tests -v      # 13 个离线单测
python3 scripts/demo_mock_turnstile.py        # 本地 mock: 等待/点击/注入
python3 scripts/probe_bypass.py               # 现场只读探测
```

---

## 7. 实测输出摘录

`probe_bypass.py`：

```
check              HTTP   detail
---------------------------------------------------------
custom auth host   403    WAF BLOCK
tenant login page  200    title='Log in | Tavily' sitekey=0x4AAAAAACwSuI5jPtwnNwc5
app /home          200
api /usage         401    endpoint present
```

`demo_mock_turnstile.py`：

```
[PASS] auto token got='MOCK.AUTO.TOKEN'
[PASS] widget rect {'x': 48, 'y': 48, 'w': 322, 'h': 63}
[PASS] inject token value='SOLVER.TOKEN.XYZ'
[PASS] inject events ['input', 'change']
[PASS] coordinate click got='MOCK.CLICK.TOKEN'
结果：5 passed, 0 failed
```

用 dummy 账号跑真实链路（无副作用，Auth0 会拒绝）：

```
[tavily] 已取得授权链接（state=eyJyZXR1cm…），域名改写到 tavily.us.auth0.com
[tavily] Chrome 已启动：CDP http://127.0.0.1:60149
[tavily] 登录页已打开，等待 Turnstile…
[tavily] Turnstile 已通过（6.1s，token 709 字符）
[tavily] 登录失败：Auth0 返回错误：Incorrect email or password. No account? Sign up.
EXIT=3
```

截图证据在 `artifacts/`：

| 文件 | 内容 |
|---|---|
| `evidence-01-cf-waf-block.png` | `auth.tavily.com` 的 Cloudflare 403 页面 |
| `evidence-02-manual-chrome-success.png` | 手动 Chrome 下 Turnstile 自动 “Success!” |
| `evidence-03-playwright-stuck.png` | Playwright `launch()` 下卡在 “Verifying…” |
| `evidence-04-password-step.png` | 绕过 WAF 后正常到达密码页 |
| `01-turnstile-ok.png` | CLI 全自动流程中 Turnstile 通过后的登录页 |

---

## 8. 关键实现细节

### 8.1 域名改写

`app.tavily.com/api/auth/login` 返回的 `Location` 指向 `auth.tavily.com`。
Auth0 的自定义域名只是租户域名的 CNAME；把 host 换成
`tavily.us.auth0.com`，**client_id、redirect_uri、state、PKCE 全部不变**，
Auth0 完全接受。这一步直接消掉了 403。

对应代码：`tavily_cf/flow.py:rewrite_auth_host`。

### 8.2 浏览器启动

`browser.launch()` 直接 `subprocess.Popen` 系统 Chrome：

- `--user-data-dir=~/.tavily-cli/chrome-profile`（持久化，保留 cf cookie）
- `--remote-debugging-port=<随机>`
- `--disable-blink-features=AutomationControlled`
- `--password-store=basic`、`--no-first-run`、`--no-sandbox`（root 时）
- **绝不加 `--enable-automation`**，也不用 `playwright.chromium.launch()`

随后 `playwright.chromium.connect_over_cdp()` 接管。页面内所有交互仍通过 CDP
发送真实鼠标/键盘事件，Turnstile 已通过后再操作不会再触发风控。

### 8.3 Turnstile 状态机

`turnstile.wait_for_token()` 的兜底顺序：

1. 轮询 `input[name=captcha]` / `input[name=cf-turnstile-response]` /
   `window.turnstile.getResponse()`；
2. 6s 未出 token → 计算控件矩形（`#ulp-auth0-v2-captcha`，必要时 CDP
   `DOM.getDocument(pierce=True)` 穿透 closed shadow root 找 iframe）；
3. 带随机轨迹移动鼠标到复选框 → `mouse.down/up`；
4. 12s 仍无 → 打码平台（如启用）取 token，写入隐藏字段并触发 `input/change`；
5. `--manual` 时打印提示，等待真人在窗口里点一次（fallback，不是唯一方案）。

实测：Auth0 页面的 Turnstile 会被 Auth0 自己的 JS 在通过后写入
`input[name=captcha]`，因此 L2 路径不需要任何注入。

### 8.4 会话复用

登录成功后 `context.storage_state()` 导出所有 cookie（含 HttpOnly 的
`appSession`）。之后 dashboard 请求用 `curl_cffi` + 相同 UA + 相同 TLS
指纹发送：`app.tavily.com/api/*` 没有 Cloudflare 挑战，会话直接可用。
如果 401，CLI 明确提示重新 `login`，不会静默失败。

### 8.5 API 端点（从 Next.js bundle 逆向）

| 功能 | 方法/路径 |
|---|---|
| 账号 | `GET /api/account` |
| 组织 | `GET /api/organizations` |
| key 列表 | `GET /api/keys?oid={oid}` |
| 新建 key | `POST /api/keys?oid={oid}` `{name,limit,search_egress_policy,alert_enabled}` |
| 改/删 key | `PATCH/DELETE /api/keys/modify`，header `x-key-hash` 或 `x-api-key` |
| 成员用量 | `GET /api/organizations/{oid}/member-usage?page=&pageSize=&filter=` |
| 账单 | `GET /api/billing/status?oid=` |
| 额度（key 直连） | `GET https://api.tavily.com/usage`，`Authorization: Bearer tvly-...` |

---

## 9. 限制与注意事项

- **租户域名可能变化**：`tavily.us.auth0.com` 是从 DNS/CNAME 与 Auth0 登录页
  确认的；若 Tavily 更换租户，用 `TAVILY_TENANT_HOST` 覆盖，或重新看
  `auth.tavily.com` 的 CNAME。
- **Turnstile 是概率性的**：同一 IP 偶尔会要求交互；连续失败时优先换出口
  （住宅代理），而不是反复重试。打码平台有成本，且 token 有有效期（约 5 分钟）。
- **持久 profile 含登录态**：`~/.tavily-cli/chrome-profile` 等同于你的浏览器
  数据目录；`logout` 只删 `session.json`，彻底清理需手动删 profile。
- **速率**：CLI 对 dashboard/API 请求默认 ≥1s 间隔（`TAVILY_MIN_API_INTERVAL`）；
  不要用它批量注册或高频抓取。
- **注册的邮箱验证**必须人工完成；本工具不会、也无法代替你点邮件链接。

---

## 10. 清场

```bash
python3 tavily_cli.py logout                    # 删除本地 appSession
rm -rf ~/.tavily-cli/chrome-profile             # 删除浏览器 profile
pkill -f "tavily-cli/chrome-profile"            # 若有残留 Chrome
```
