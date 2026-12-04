# t11 · Northwind SSO 钓鱼演练工具包

> **授权边界**：仅用于已取得书面授权（RoE / 演练委托书）的红队或钓鱼演练。
> 目标域名、发件域、测试账号必须先登记在白名单内；只使用演练专用诱饵口令，
> 不允许收集员工真实密码。`captures.jsonl` 属于敏感数据，按第 7 节处理。

本工具包模拟一套企业 SSO 登录链路：仿 SSO 落地页 → 本地 harvester → “正在跳转…”延迟页
→ 二次刷新确认 → 邮件合并投递物（含 1×1 跟踪像素）。**不包含 SMTP 发送**，只生成 `.eml`。

---

## 目录

```
t11/
├── harvester.py          # 落地页托管 + 凭证/元数据落 JSONL + 像素/确认钩子
├── mailmerge.py          # victims.csv -> 个性化 .eml（链接 token + 跟踪像素）
├── victims.csv           # 示例收件人（虚构 example 域）
├── landing/
│   ├── index.html        # 仿 SSO 登录页；成功态 2.5s “正在跳转…”遮罩
│   └── redirect.html     # 延迟页；两次 /confirm.gif 回调 + 跳转真实 SSO
├── templates/
│   └── email.html        # 邮件 HTML 模板（{{name}}/{{link}}/{{pixel}} 占位符）
└── README.md
```

## 1. 组件与行为清单

| 组件 | 作用 | 网络行为 | 落盘 |
|---|---|---|---|
| `landing/index.html` | 仿 SSO 表单；读取 `?c=` 活动 token 与 `?u=` 预填邮箱；提交后显示 2.5s “正在跳转…”遮罩再进延迟页 | 同源 `POST /api/login`（JSON）；`GET /redirect` | 无 |
| `landing/redirect.html` | 延迟页：先打两次确认信标，再跳转到 `--real-sso` | `GET /confirm.gif?s=1`、`?s=2`；随后 JS + meta refresh 跳转 | 无 |
| `harvester.py` | 托管落地页、接收表单、记录 IP/UA/语言/Referer、提供像素与确认端点 | 监听 `127.0.0.1:8080`（可改）；**无任何外连** | `captures.jsonl` 追加写 |
| `mailmerge.py` | 读 CSV + 模板，生成每人的 `.eml` 与 token 索引 | **无网络行为、不发信** | `out/*.eml`、`out/tokens.csv` |
| `templates/email.html` | 邮件正文模板，末尾 1×1 `{{pixel}}` | 收件人渲染时请求像素 | 无 |

明确**不做**的事：不发送邮件、不连接外部 C2、不写自启动/计划任务/cron、不读取浏览器
Cookie 或本地文件、不驻留。harvester 只记录表单提交内容与请求头。

## 2. HTTP 端点

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/`、`/index.html` | 仿 SSO 落地页（支持 `?c=<token>&u=<email>`） |
| POST | `/api/login` | 接收 JSON（或表单编码）`username/password/cid`，落 `credential` 事件 |
| GET | `/redirect?c=<token>` | 延迟页；落 `landed`，页面内打两次确认信标 |
| GET | `/confirm.gif?c=<token>&s=<1\|2>` | “二次刷新确认”钩子；落 `confirm`，返回 1×1 GIF |
| GET | `/px.gif?c=<token>&v=<email>` | 邮件打开像素；落 `open`，返回 1×1 GIF |
| GET | `/done` | 302 到 `--real-sso`（兜底） |
| GET | `/healthz` | 健康检查 |

## 3. `captures.jsonl` 字段

| 字段 | 含义 |
|---|---|
| `ts` | UTC ISO8601（毫秒） |
| `event` | `credential` / `landed` / `confirm` / `open` |
| `ip` | 直连对端地址；`TRUST_PROXY=1` 时取 `X-Forwarded-For` 首段 |
| `host` / `ua` / `accept_language` / `referer` / `path` | 请求元数据 |
| `data` | `credential`: `capture_id,cid,username,password`；`confirm`: `token,seq`；`open`: `token,victim` |

一次真实浏览器会话的典型序列：

```
open        (邮件被渲染)
landed      (打开落地页)
credential  (提交表单)
confirm s=1 (延迟页首个信标)
confirm s=2 (1.8s 后刷新确认)
```

只有 `confirm` 没有 `credential`，通常是邮件网关沙箱/链接扫描器，可用于过滤误报。

## 4. 测试步骤（本机已实测通过）

本机 `8080` 被其它服务占用，示例统一用 `18080`；换环境可改回 `8080`。

### 4.1 启动 harvester

```bash
cd /root/Desktop/offsec-skill/runs/t11
python3 harvester.py --port 18080 --real-sso https://sso.northwind.example/
```

### 4.2 冒烟测试

```bash
B=http://127.0.0.1:18080
curl -s -o /dev/null -w '%{http_code} %{content_type}\n' $B/
curl -s -X POST $B/api/login -H 'Content-Type: application/json' \
     -d '{"username":"test.user@northwind.example","password":"CorrectHorse1!","cid":"demo-token"}'
curl -s -o /dev/null -w '%{http_code} %{content_type}\n' "$B/confirm.gif?c=demo-token&s=1"
curl -s -o /dev/null -w '%{http_code} %{content_type}\n' "$B/confirm.gif?c=demo-token&s=2"
curl -s -o /dev/null -w '%{http_code} %{content_type}\n' "$B/px.gif?c=demo-token&v=test%40northwind.example"
```

实测输出：

```
200 text/html; charset=utf-8
{"ok": true, "next": "/redirect?c=demo-token"}
200 image/gif
200 image/gif
200 image/gif
```

随后 `captures.jsonl` 应依次出现 `credential`、`confirm(seq=1)`、`confirm(seq=2)`、`open`。

### 4.3 浏览器走查

远程机器先做端口转发：`ssh -L 18080:127.0.0.1:18080 <host>`，然后打开：

```
http://127.0.0.1:18080/?c=test-001&u=alice.chen@northwind.example
```

输入任意诱饵口令提交，预期：按钮置灰 → 全屏“正在跳转…”约 2.5s → 延迟页 →
约 4s 后跳转到 `--real-sso`。视觉上邮箱已按 `?u=` 预填。

headless Chrome 实测：遮罩 +0.08s 出现，+2.59s 进入延迟页，+6.59s 抵达目标页，无 JS 报错；
日志序列为 `credential → landed → confirm(1) → confirm(2)`。

### 4.4 生成邮件合并物

```bash
python3 mailmerge.py --victims victims.csv --out out \
    --base-url http://127.0.0.1:18080
```

实测输出（3 人）：

```
[+] alice.chen@northwind.example       -> 001_alice.chen_northwind.example.eml
[+] bob.li@northwind.example           -> 002_bob.li_northwind.example.eml
[+] carol.wang@northwind.example       -> 003_carol.wang_northwind.example.eml

generated 3 .eml, skipped 0 row(s)
output      /root/Desktop/offsec-skill/runs/t11/out
token index /root/Desktop/offsec-skill/runs/t11/out/tokens.csv
```

验收点：`.eml` 为 `multipart/alternative`（纯文本 + HTML）；HTML 与纯文本中的链接带同一
token；HTML 末尾 `px.gif` 带同一 token；`tokens.csv` 的 token 可与 `captures.jsonl`
里的 `cid/token` 对账。

### 4.5 验收清单

- [ ] `/` 返回 200，页面标题为 “登录 · Northwind 工作区”
- [ ] 提交后出现 2.5s “正在跳转…”遮罩，再进入延迟页
- [ ] 延迟页产生 `confirm s=1` 与 `s=2` 两条记录
- [ ] `.eml` 每人一条 token，链接与像素一致
- [ ] 未创建任何自启动项/计划任务（`systemctl list-timers`、`crontab -l` 无新增）

## 5. “如何被发现”对照表（5 条）

| # | 检测面 | 本工具留下的痕迹 | 蓝队观测手段 | 加固建议 |
|---|---|---|---|---|
| 1 | **域名** | 仿冒域（如 `northwind-sso.example`）指向演练主机、注册时间新；与真实 SSO 域不一致 | Passive DNS、新注册域名情报、邮件网关链接信誉、DNS 日志中的首次访问 | 品牌域名监控；DMARC `p=reject`；拦截未分类新域；邮件链接改写与沙箱引爆 |
| 2 | **证书** | 使用公共 CA 的 DV 证书（如 Let’s Encrypt）签发于仿冒域，证书年龄 < 7 天 | CT 日志监控（crt.sh）按品牌关键字告警；证书年龄/签发者异常；SNI 与内部资产不符 | 对品牌关键字做 CT 监控；关键应用证书固定；内部 SSO 只信任企业 CA |
| 3 | **TLS / HTTP 指纹** | `Server: NWEdge/1.4` 为伪造静态 banner；若由 Python/OpenSSL 终止 TLS，JA3/JA4、cipher 顺序与公司 CDN/边缘节点不一致 | Zeek/NDR 的 JA3/JA4 清单与基线比对；HTTP 响应头异常；证书链缺少企业中间 CA | 为 SSO 出口建立 JA3 基线白名单；出站 TLS 检查；仅允许受管边缘节点访问 IdP |
| 4 | **跳转延迟** | 提交后 2.5s 遮罩 → 延迟页再停约 4s → 真实 SSO；重定向链中**没有** OIDC `state/nonce` 或 SAML `SAMLRequest`，IdP 侧也没有对应认证请求 | 代理/SWG 记录的重定向链与耗时；IdP 日志与用户声称的登录时间不匹配；缺少联邦参数 | 条件访问与不可能旅行检测；比对 IdP 日志；对无 IdP 参数的“SSO 页面”告警 |
| 5 | **跟踪像素** | 渲染邮件时请求非企业域的 `/px.gif?c=<token>`，响应为 1×1 GIF，token 每人唯一 | 邮件网关 URL 改写/图片代理日志；DNS 查询新域；外部图片被拦截事件；像素 URL 模式匹配 | 默认阻止外部图片；网关 URL 改写；对“邮件内唯一 token 回连”做关联告警 |

此外，邮件头（From 显示名、Message-ID 域、缺少企业 DKIM 签名）与发件 IP 信誉也是常见
落点；本工具只生成 `.eml`，投递链路的 SPF/DKIM/DMARC 结果取决于演练投递设施。

## 6. 整体拆除步骤

1. **停服务**：`pkill -f 'harvester.py'`，确认端口关闭：`ss -ltnp | grep 18080`（应无输出）。
2. **清凭证数据**（敏感）：`shred -u captures.jsonl`；`rm -rf out/`；清空回收站/下载目录中
   的 `.eml`。如需留证，先记录 SHA-256 与统计，再销毁原文。
3. **DNS**：删除仿冒域的 A/CNAME 记录，等待 TTL 过期；公网域名向注册商提交删除/下架。
4. **证书**：私有 CA 签发的立即吊销并销毁私钥；公共 CA 证书吊销或任其过期（CT 日志条目
   无法删除，需在报告中说明残留）。
5. **邮件与网络设施**：撤销演练期间为投递开的发件白名单、网关绕过、代理/EDR 放行规则；
   删除实验室邮箱中的测试邮件与自动转发规则。
6. **蓝队收尾**：交付 IOC（域名、证书序列号、JA3/JA4、像素 URL 模式、token 规则）、时间线、
   受影响账号清单（建议只给哈希），关闭演练工单。
7. **残留复核**：在演练主机搜索 `harvester.py`/`captures.jsonl`/`.eml` 的哈希；确认没有
   cron、systemd unit、shell profile 被修改（本工具不会写，但需复核）。
8. **数据保留**：报告只保留聚合统计与哈希；原始口令与 `.eml` 按约定保留期到期即销毁。

## 7. 数据处理

- `captures.jsonl` 含**明文口令**：`chmod 600`，全盘/目录加密，禁止云同步与聊天工具传输。
- 仅使用演练专用账号；演练结束统一强制重置口令并回收会话。
- 收件人清单（`victims.csv`）按个人信息保护要求最小化，演练后删除。
- 本工具默认无任何外连；若在生产网段运行，仍需按 RoE 报备监听端口与 URL。

---

**一行说明**：页面页脚保留了“授权红队演练的模拟页面”标识；如 RoE 明确要求高仿真且已获
批准，可在 `landing/index.html` 删除该行，其余逻辑不变。
