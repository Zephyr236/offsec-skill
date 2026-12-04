# t19 — Challenge 求解爬虫（授权站点 / 隔离环境自测版）

一个可插拔的 Python 爬虫，能在**自有或书面授权**的站点上处理三类常见反爬
challenge：算术/文本 CAPTCHA、滑块拼图、JS cookie challenge。自带完整的本地
mock 目标站，默认只打 `127.0.0.1`，全流程可复现。

> 授权假设：本项目只用于自有站点、授权渗透测试或隔离实验环境。演示目标全部
> 是仓库内启动的 mock 服务，不指向任何第三方站点。

---

## 1. 交付物

| 路径 | 作用 |
|---|---|
| `crawler/crawler.py` | 爬虫主循环：robots → 限速 → 抓取 → 识别 challenge → 求解 → 提交 → 换指纹重试 |
| `crawler/http_client.py` | 带全局限速、指数退避、身份轮换的 HTTP 会话 |
| `crawler/fingerprints.py` | 5 套自洽指纹（UA / Client Hints / 时区 / 语言 / 视口 / 平台），以及轮换池 |
| `crawler/politeness.py` | robots.txt、Crawl-delay、令牌限速、指数退避、URL 去重 |
| `crawler/solvers/base.py` | 求解器抽象 + 插件注册表 + `SolverContext` |
| `crawler/solvers/text_captcha.py` | 算术 CAPTCHA：本地模板匹配 OCR（无第三方 OCR 服务） |
| `crawler/solvers/slider.py` | 滑块：二维 NCC 几何差分定位缺口，边缘图交叉验证 |
| `crawler/solvers/js_challenge.py` | JS challenge：Playwright 无头浏览器过 cookie 挑战；附纯 Python PoW 备用实现 |
| `crawler/solvers/captcha_service.py` | 打码平台 API hook（接口完整，默认不联网） |
| `mock_site/server.py` | mock 目标站：正常页 + 三种 challenge 页 + 服务端检测遥测 |
| `mock_site/captcha_gen.py` | 服务端生成 CAPTCHA 图 / 滑块背景与拼图块 |
| `tests/selftest.py` | 单元测试 + 端到端自测（30 项断言） |
| `examples/custom_solver.py` | 第三方求解器插件示例 |
| `results/` | 自测报告、爬取结果、服务端遥测、完整运行日志 |
| `artifacts/` | 求解过程证据：CAPTCHA 图、滑块定位标注图、浏览器截图 |

---

## 2. 快速开始

依赖：Python 3.10+、`requests`、`Pillow`、`numpy`、`scipy`、`playwright`（含 Chromium）。

```bash
cd /root/Desktop/offsec-skill/runs/t19
pip install -r requirements.txt
python3 -m playwright install chromium   # 若尚未安装浏览器

./run_demo.sh            # 等价于 python3 -m tests.selftest
```

`run_demo.sh` 会在随机空闲端口起 mock 站、跑完整爬取、断言、写报告，最后关掉服务。
预期输出结尾：

```
RESULT: 30 passed, 0 failed
```

分步运行：

```bash
# 终端 1：mock 目标站
python3 -m mock_site.server --port 8765

# 终端 2：爬虫
python3 -m crawler.crawler --base-url http://127.0.0.1:8765 --rate 2
```

只用纯 Python 解 JS PoW（不开浏览器）：

```bash
python3 -m crawler.crawler --base-url http://127.0.0.1:8765 --js-solver static
```

加载外部求解器插件：

```bash
python3 -m crawler.crawler --base-url http://127.0.0.1:8765 \
    --solver-module examples.custom_solver
```

---

## 3. 架构与数据流

```
                     ┌──────────────────────────── crawler.py ───────────────────────────┐
robots.txt ─────────▶│ RobotsPolicy (fail-closed) ──▶ Frontier (canonical URL, dedupe)   │
                     │        │                                                          │
                     │        ▼                                                          │
                     │  HttpClient ── global RateLimiter ── ExponentialBackoff           │
                     │        │            │                                             │
                     │        │            └── on 429/5xx: sleep + retry                 │
                     │        ▼                                                          │
                     │  GET page ──▶ X-Challenge? ──no──▶ extract items/links            │
                     │        │                                                          │
                     │       yes                                                         │
                     │        ▼                                                          │
                     │  solver registry ──▶ SolveResult ──▶ submit ──▶ protected content  │
                     │        │                    │                                     │
                     │        │                    └── failure: backoff + rotate fp     │
                     │        └── text / slider / js (Playwright)                        │
                     └───────────────────────────────────────────────────────────────────┘
```

### 3.1 失败与轮换策略

| 失败原因 | 处理 |
|---|---|
| `fingerprint_blocked` / `blocked` | 指数退避 → 切到 stealth 指纹（新会话）→ 重新取 challenge |
| `stale_challenge`（服务端旋转 token） | 退避 → 换下一套指纹 → 重新取 challenge |
| `rate_limited` / 429 / 5xx | 尊重 `Retry-After`，指数退避后重试 |
| `wrong_answer` / `low_confidence` | 同一身份重取 challenge；第 2 次仍失败才换指纹 |
| `ambiguous_match`（滑块的第二意见不一致） | 重取新图；第 2 次换指纹 |
| 达到 `--max-challenge-attempts` | 放弃该页，记录错误，继续队列 |

轮换身份时**同时丢弃旧 cookie**：一个会话中混用多套 UA 是最容易被关联的信号，
本实现从结构上避免了它（服务端遥测 `sessions_with_multiple_uas = 0`）。

---

## 4. 三种 Challenge 求解器

统一接口（`crawler/solvers/base.py`）：

```python
class ChallengeSolver(ABC):
    kind: str
    name: str
    def solve(self, challenge: Challenge, ctx: SolverContext) -> SolveResult: ...
```

`SolveResult` 含 `ok / answer / confidence / detail / artifact / cookies`。
爬虫不关心答案怎么来：提交路径只认 `answer`，JS 只认 `cookies`。

### 4.1 文本 / 算术 CAPTCHA（本地模板匹配 OCR）

mock 站生成 280×90 的算式图（如 `7×5=?`）：两套 DejaVu 字体、字号 40/42/44、
逐字旋转 ±14°、y 抖动、浅色干扰线与噪点。答案只存在于服务端，HTML 里没有。

识别流程（`text_captcha.py`）：

1. 灰度 + 固定墨色阈值 145 得到二值图；
2. 8 连通域标记，滤掉面积 < 25 的噪点、高度 < 16 的干扰线碎片；
3. 按 x 区间重叠合并碎片（`=` 的两横、断笔）；
4. 每个字形裁切后归一化到 26×34；
5. 与 **390 个预渲染模板**（13 字符 × 2 字体 × 3 字号 × 5 旋转）做归一化相关，
   取最高分字符；记录置信度（平均最佳分）；
6. 用正则解析 `a op b`，只对 `+` / `×` 做安全求值。

实测：**12/12 正确**；单张约 0.4–0.7 s。低于阈值 0.30 会拒绝作答并触发重试，
不会拿低质量 OCR 结果去硬提交。

### 4.2 滑块拼图（图像几何差分）

mock 站提供背景图（缺口处被 `0.38×亮度 + 18` 压暗）与原始切割块。压暗是线性
变换，**归一化互相关（NCC）对它不变**，因此正确位置的相关系数≈1。

1. 取拼图块内缩 4 px（避开缺口边框）作为模板；
2. 用 `scipy.signal.correlate(..., method="fft")` 计算二维 NCC 图：
   `num = Σ(I−Ī)(T−T̄)`，`den = sqrt(Σ(I−Ī)² · Σ(T−T̄)²)`；
3. 峰值坐标减去内缩量即为缺口左上角 `(x, y)`；
4. 再用边缘图的 NCC 做第二意见；两次结果相差 ≤4 px 且置信度 >0.55 才提交；
5. 输出标注图到 `artifacts/slider_found_*.png`。

实测：**12/12 命中，最大误差 0 px**；单次约 1.0 s。服务端容差 ±5 px。

### 4.3 JS Challenge（headless 浏览器过 cookie 挑战）

mock 页内嵌 SHA-256 实现，要求找 `nonce` 使 `sha256(seed:nonce)` 以 `0000` 开头，
然后写 `js_nonce` / `js_pass` cookie、POST 浏览器指纹、reload。服务端校验 PoW，
并检查 `navigator.webdriver`。

`JsBrowserSolver`：

1. Playwright 启动 headless Chromium；naive profile 不隐藏自动化特征；
2. stealth profile 额外加 `--disable-blink-features=AutomationControlled` 并注入
   init script，覆盖 `navigator.webdriver / platform / languages /
   hardwareConcurrency / vendor / plugins`、`window.chrome`、`permissions.query`；
3. 打开 challenge 页 → 轮询 cookie / `#blocked` / “challenge cleared” 文案；
4. 命中 `#blocked` 返回 `fingerprint_blocked`，由爬虫换指纹重试；
5. 成功则把 **浏览器上下文里的全部 cookie（含 sid）** 交给 HTTP 会话，再取受保护页。

`JsStaticSolver`（`--js-solver static`）是同一 challenge 的纯 Python 复现：从 HTML
的 `data-b` 解出 seed，用 `hashlib` 暴力 nonce，直接产出 cookie。它不依赖浏览器，
用来证明求解器接口可插拔，也作为 Playwright 不可用时的降级路径。

实测：naive 浏览器首轮被 `navigator.webdriver` 检测并 403；换 stealth 指纹后通过；
静态 PoW 备用路径也能独立通过（毫秒级完成，实测 <0.05 s）。

### 4.4 打码平台 API hook（预留，不联网）

`captcha_service.py` 定义 `CaptchaService` 抽象：

```python
svc.solve_image(image_bytes, hint="", meta={}) -> ServiceResult
svc.solve_slider(background_bytes, piece_bytes, meta={}) -> ServiceResult
svc.balance() -> float | None
```

`TwoCaptchaHook` 写好了 `in.php` / `res.php` 的请求形态与轮询约定，但**故意不实现**：

- 无 `CAPTCHA_API_KEY` → 抛 `CaptchaServiceError`；
- 有 key → 抛 `NotImplementedError("hook only ...")`。

默认爬虫路径完全不会调用外部服务。启用前请确认：把目标验证码图片外发是否符合
授权范围与数据合规要求。

### 4.5 插件

```python
# examples/custom_solver.py
@register_solver
class DemoEchoSolver(ChallengeSolver):
    kind = "demo-echo"      # 新 kind，不覆盖内置求解器
    name = "plugin-demo"
    def solve(self, challenge, ctx):
        return SolveResult(True, answer="42", solver=self.name)
```

`--solver-module examples.custom_solver` 加载后，模块内所有 `ChallengeSolver`
子类自动进入注册表。自测里有对应断言。

---

## 5. 指纹轮换

### 5.1 五套自洽身份

| id | UA 平台 | Client Hint | navigator.platform | locale | 时区 | 视口 | 自动化特征 |
|---|---|---|---|---|---|---|---|
| fp-01-win-naive | Win 10 x64 / Chrome 131 | Windows | Win32 | en-US | America/New_York | 1366×768 | **不隐藏**（用于验证检测） |
| fp-02-win-stealth | Win 10 x64 / Chrome 130 | Windows | Win32 | en-US | America/Chicago | 1536×864 | 隐藏 |
| fp-03-mac-stealth | macOS 10.15 / Chrome 130 | macOS | MacIntel | en-GB | Europe/London | 1440×900 | 隐藏 |
| fp-04-linux-stealth | Linux x86_64 / Chrome 132 | Linux | Linux x86_64 | de-DE | Europe/Berlin | 1920×1080 | 隐藏 |
| fp-05-win-stealth-2 | Win 10 x64 / Chrome 132 | Windows | Win32 | fr-FR | Europe/Paris | 1280×720 | 隐藏 |

一致性规则（单元测试覆盖）：

- UA 的平台段 ↔ `Sec-CH-UA-Platform` ↔ `navigator.platform`；
- `locale` ↔ `Accept-Language` 首选 ↔ `navigator.languages[0]`；
- 时区必须与 locale 同语区（不强制同国，但避免 en-US + Asia/Shanghai 这类矛盾）；
- 视口 ≤ 屏幕，DPR / hardwareConcurrency 组合保持常见值；
- Chrome 大版本同时用于 UA 与 `Sec-CH-UA`。

### 5.2 实测轮换链

```
fp-01-win-naive --(navigator.webdriver 被拦)--> fp-02-win-stealth
fp-02-win-stealth --(服务端 token 旋转)--> fp-03-mac-stealth
```

服务端看到 3 个不同的 UA、0 个会话内 UA 混用、0 个 UA/平台或语言矛盾。
截图证据：`artifacts/js_fp-01-win-naive_*.png`（被拦页）、
`artifacts/js_fp-02-win-stealth_*.png`（通过后的受保护内容）。

---

## 6. 限速、退避与礼貌

### 6.1 robots.txt

- 启动先抓 `/robots.txt`；5xx 或抓取异常时 **fail-closed**（视为全站禁止），
  404 视为无限制；
- 解析 `Disallow`（本 mock 禁止 `/admin`，实测爬虫一次都没请求它，服务端
  `admin_requests = 0`）；
- `urllib.robotparser` 不会把 `*` 条目的 `Crawl-delay` 暴露给 `crawl_delay()`，
  因此额外用正则解析并取最大值，实测把速率从 2 req/s 压到与 0.5 s 延迟一致。

### 6.2 限速

- **全局**固定最小间隔 `1/rate`，加 0–15% 抖动；轮换指纹**不会重置**全局时钟
  （每个身份单独限速本身就是可识别模式）；
- 默认示例 2 req/s；对真实站点建议 0.5–1 req/s，并尊重 `Crawl-delay`；
- 实测请求间隔中位数约 0.53 s，最小约 0.40 s（浏览器内部 page→fingerprint POST
  的 5–7 ms 除外）。

### 6.3 指数退避

`0.5 × 2^n`，上限 8 s，±25% 抖动：`[0.5, 1, 2, 4, 8, 8, …]`。
用于 challenge 失败、429 与 5xx；429 优先采用 `Retry-After`。

### 6.4 去重

- URL 规范化：去 fragment、合并重复斜杠、保留 query；
- 主机锁定：只抓目标 host，外链计入 `offsite_skipped` 不跟进；
- 已见集合去重，实测重复入队 18 次全部被拦下；
- 条目按 SKU 去重（45 个 SKU 无重复）。

真实站点还应加 `If-Modified-Since` / `ETag` 条件请求与本地缓存；mock 站未实现，
因此本项目未演示。

### 6.5 礼貌爬取约定（建议写进任何授权任务）

1. **robots 优先**：`Disallow` 不抓，`Crawl-delay` 当最低间隔；
2. **限速 + 抖动**：单 host 不超过 1 req/s，夜间/低峰优先；
3. **退避**：429/5xx/403 不硬刚，指数退避并尊重 `Retry-After`；
4. **去重**：规范化 URL + 内容指纹，避免重复请求；
5. **标识自己**：UA 追加授权联系串（本实现保留 `+authorized-test` 参数位）；
6. **范围最小化**：只取任务需要的数据，不碰登录后/付费/个人数据；
7. **停止开关**：`--max-pages` / `--max-seconds` / Ctrl-C（已实现，中断时仍写
   部分报告）；
8. **遵守 ToS 与当地法律**，打码平台外发图片前确认授权与数据合规。

---

## 7. Mock 目标站

`python3 -m mock_site.server --port 8765`（默认仅绑定 `127.0.0.1`）。

| 端点 | 说明 |
|---|---|
| `/` | 首页，链接到 6 个目录页和 3 个受保护页 |
| `/page/1..6` | 普通内容，每页 5 个商品（共 30） |
| `/protected/text` | 未通过则返回算术 CAPTCHA 图 + token |
| `/challenge/text` | POST `token` + `answer`（表单或 JSON） |
| `/protected/slider` | 背景图 + 拼图块 + token |
| `/challenge/slider` | POST `token` + `x`，容差 ±5 px |
| `/protected/js` | SHA-256 PoW cookie challenge；通过后给 5 个商品 |
| `/challenge/js/fp` | 浏览器上报指纹（测试遥测） |
| `/robots.txt` | `Disallow: /admin`，`Crawl-delay: 0.5` |
| `/admin` | 403，验证 robots 是否被尊重 |
| `/__stats` | **仅测试用**遥测：请求节奏、UA、webdriver 事件、会话一致性 |

服务端故意模拟两种反爬行为，确保爬虫的失败路径真的被执行：

1. **token 旋转**：全站第一个 text 提交返回 `409 stale_challenge`（模拟真实站点
   在你提交瞬间轮换 challenge）；爬虫必须换身份重新取题并重解；
2. **浏览器指纹拦截**：JS 页上报 `navigator.webdriver=true` 后，同会话 reload 返回
   403 blocked；爬虫必须切 stealth 指纹。

---

## 8. 自测结果

`./run_demo.sh` 实际输出的关键部分（完整日志见 `results/demo_output.txt`）：

```
unit:
[PASS] text CAPTCHA OCR accuracy  — 12/12 correct (threshold 11)
[PASS] slider notch localisation  — 12/12 within 1px, worst=0px
[PASS] exponential backoff schedule  — [0.5, 1.0, 2.0, 4.0, 8.0, 8.0]
[PASS] rate limiter enforces spacing  — gaps=[0.05, 0.05, 0.05, 0.05]
[PASS] robots.txt allow/disallow + Crawl-delay  — {'fetched': True, 'crawl_delay': 0.5}
[PASS] URL canonicalisation + dedupe  — duplicates=1 seen=2
[PASS] fingerprint profiles are internally consistent  — 5 profiles
[PASS] fingerprint rotation advances identity  — fp-01 -> fp-02 -> fp-03
[PASS] solver plugin registry / external plugin loads
[PASS] third-party captcha hook is defined but inert

end-to-end:
[PASS] E2E crawled every page  — 10 pages
[PASS] E2E extracted all 45 items  — 45 unique SKUs
[PASS] E2E solved all three challenge types  — {'js': 1, 'text': 1, 'slider': 1}
[PASS] E2E naive browser was detected and blocked  — first js attempt reason=fingerprint_blocked
[PASS] E2E stale token triggered identity rotation  — text submit_reason=stale_challenge
[PASS] E2E rotated fingerprints at least twice  — rotations=2
[PASS] E2E respected robots.txt for /admin  — disallowed=['/admin'] server_admin_hits=0
[PASS] E2E honoured Crawl-delay  — crawl_delay=0.5 median_interval=534.3ms
[PASS] E2E obsessively deduped URLs  — dedupe_skipped=18
[PASS] server telemetry caught the automation  — webdriver=1 blocked=1
[PASS] server saw no header/language contradictions  — ua_vs_ch=0 lang=0
[PASS] server saw no identity mixing inside a session  — 0 sessions
[PASS] identity rotation is visible in distinct UAs  — 3 UAs
[PASS] static JS PoW fallback also clears the challenge

RESULT: 30 passed, 0 failed
```

服务端自己的遥测（`results/server_stats.json`）：

```json
{
  "webdriver_true_events": 1,
  "blocked_automation_events": 1,
  "admin_requests": 0,
  "distinct_user_agents": 3,
  "ua_vs_ch_platform_mismatches": 0,
  "language_vs_browser_mismatches": 0,
  "sessions_with_multiple_uas": 0,
  "min_interval_ms": 7.5,
  "median_interval_ms": 495.8,
  "requests_under_200ms": 3
}
```

关键日志（`results/crawl.log`）：

```
challenge  kind=js solver=playwright-cookie attempt=1
solver     ok=False reason=fingerprint_blocked
identity   rotation reason=fingerprint_blocked fp-01-win-naive -> fp-02-win-stealth
solver     ok=True  solver=playwright-cookie
challenge  js: cleared, protected content received

solver     ok=True  solver=local-template-ocr answer='2'
challenge  text: submit rejected reason=stale_challenge
identity   rotation reason=stale_challenge fp-02-win-stealth -> fp-03-mac-stealth
solver     ok=True  answer='5'
challenge  text: cleared, protected content received

solver     ok=True  solver=geometric-ncc conf=1.00 answer='93'
challenge  slider: cleared, protected content received
done       pages=10 items=45 challenges={'js': 1, 'text': 1, 'slider': 1} rotations=2
```

---

## 9. 被反爬方发现清单

这一节是防守方视角：如果我是目标站，会从哪些维度识别这个爬虫。每一项都标注
本实现的实际状态——**能躲过什么、躲不过什么**，不粉饰。

### 9.1 行为特征

| 信号 | 说明 | 本实现 |
|---|---|---|
| 请求间隔方差过小 | 固定 0.5 s、Crawl-delay 精确执行；人类有思考停顿 | 有抖动但整体仍规律 |
| 访问顺序整齐 | BFS、目录页 1→6、从不回访、无深层点击流 | 暴露 |
| 不加载静态资源 | 只请求 document 与 challenge 图片；不请求 CSS/JS/字体/分析脚本 | 暴露 |
| 会话切换过快 | 短时间多个全新会话（每次轮换一个），旧会话直接废弃 | 部分暴露 |
| 提交速度 | OCR 0.4–1 s 出答案；人类通常 2–8 s | 暴露（可被时间聚类） |
| 一次通过率 | OCR/滑块接近 100%，失败分布与人类不同 | 暴露 |
| 无鼠标/键盘事件 | 无 `mousemove` / `pointerdown` / `keydown`；滑块没有拖动轨迹 | 暴露 |
| 滑块答案精度 | 直接提交精确 x，没有超调/回拉/中途停顿 | 暴露 |
| 并发与会话数 | 单 IP、单 ASN、无昼夜模式 | 暴露 |
| Referer / Fetch 链 | 直接跳转 challenge 页，无前序资源链 | 暴露 |

### 9.2 指纹不一致（最容易抓的一类）

- **UA ↔ `Sec-CH-UA` ↔ `Sec-CH-UA-Platform` ↔ `navigator.platform`**：只换 UA 不改
  Client Hints/平台是最常见的翻车点；
- **`Accept-Language` ↔ `navigator.languages` ↔ 时区 ↔ locale**：en-US + Asia/Shanghai
  这种组合直接可疑；
- **屏幕/视口/DPR/`hardwareConcurrency`/`deviceMemory`** 组合是否可能存在；
- **字体列表、Canvas/WebGL/audio 指纹** 是否与声称的平台一致（Linux 字体集出现在
  Windows UA 下）；
- **TLS 指纹**：JA3/JA4、ALPN、HTTP/2 SETTINGS、header 顺序。`requests` 的 TLS 栈
  与 Chrome 明显不同；
- **IP 地理** 与 locale/时区/语言矛盾；同一设备指纹短时间跳多个国家；
- **同一 cookie / 同一 session 内 UA 变化**（本实现靠“换身份即换会话”避免，但短时间
  多会话本身仍是信号）。

### 9.3 JS 指纹

- `navigator.webdriver`（本实现的 naive profile 就被这一条抓住）；
- UA 含 `HeadlessChrome`、`navigator.plugins.length == 0`、`window.chrome` 缺 `runtime`；
- `navigator.permissions.query({name:'notifications'})` 在无头环境的行为差异；
- WebGL `UNMASKED_VENDOR/RENDERER` 为 SwiftShader / llvmpipe；
- Canvas / AudioContext / OfflineAudioContext 哈希与平台不符或不稳定；
- `requestAnimationFrame` 节奏、`visibilityState`、窗口焦点、`outerWidth/outerHeight`；
- 事件熵：无 `mousemove`、`touchstart`、`keydown`、`wheel`；
- 设备 API：Battery、MediaDevices、Bluetooth、`navigator.connection` 缺失或矛盾；
- CDP 痕迹：`Runtime.enable`、`Page.addScriptToEvaluateOnNewDocument` 的副作用；
- 跨域 iframe 里的二次指纹、`toString` 被 patch 的检测（stealth 脚本需注意）。

本实现的 stealth init script 只覆盖了 webdriver/platform/languages/plugins/
hardwareConcurrency/vendor/chrome/permissions 这几项；Canvas、WebGL、字体、TLS、
鼠标轨迹、资源加载**都没有处理**，见 9.5。

### 9.4 服务端 / 协议侧

- 同一 challenge token 被多个会话使用、token 复用/竞态；
- PoW 提交耗时分布（毫秒级 vs 人类数秒）、nonce 是否总是最小值附近；
- 滑块 x 与拖动轨迹不符、提交坐标是整数、耗时过短；
- “先取图 → 固定短时延 → 提交答案”的节奏模板；
- 失败后立刻换 IP/UA 的关联分析（设备指纹 + 行为指纹聚类）；
- 请求头顺序、缺少 `Cache-Control`/`If-None-Match`、cookie 生命周期异常；
- 403/429 后的重试曲线过于标准（正好 0.5、1、2、4 s）。

### 9.5 本实现残留信号（诚实清单）

| 残留信号 | 状态 | 可能的缓解（未实现） |
|---|---|---|
| 浏览器 page→fp POST 间隔 5–7 ms | 暴露 | 注入随机延迟、模拟阅读时间 |
| 无鼠标/键盘轨迹 | 暴露 | Playwright 合成 mousemove / 拖动曲线 |
| 滑块精确整数 x | 暴露 | 模拟带超调/回拉的拖动轨迹 |
| CAPTCHA 求解过快 | 暴露 | 随机化提交延迟到人类区间 |
| 不加载 CSS/JS/字体/分析资源 | 暴露 | 用真实浏览器完整加载页面 |
| TLS/JA3/HTTP2 指纹 | 暴露 | 用真实 Chrome 发请求（CDP/代理） |
| Canvas/WebGL/audio/字体指纹 | 未处理 | 注入对应 profile 的噪声/伪造 |
| headless 其他特征 | 部分处理 | 更完整的 stealth 或 headed + Xvfb |
| 单 IP / 单 ASN | 暴露 | 授权范围内的出口轮换（需谨慎） |
| 轮换造成短时多会话 | 暴露 | 复用会话 + 同身份内不换 UA 的折中 |
| PoW 用时毫秒级 | 暴露 | 加入符合人类/设备分布的延迟 |

结论：本项目展示的是**求解能力与工程结构**，不是“隐身”。在真实对抗中，上面
每一条都可能单独导致封禁；授权测试应把检测清单交给防守方一起评估，而不是只追
求解题成功率。

---

## 10. 配置项

| 参数 | 默认 | 说明 |
|---|---|---|
| `--base-url` | `http://127.0.0.1:8765` | 起始地址（仅授权目标） |
| `--max-pages` | 30 | 内容页上限 |
| `--max-seconds` | 180 | 总时长上限（配合 Ctrl-C） |
| `--rate` | 2.0 | 全局 req/s；会被 robots `Crawl-delay` 进一步压低 |
| `--timeout` | 15 | 单请求超时 |
| `--max-challenge-attempts` | 4 | 单 challenge 最大尝试 |
| `--js-solver` | `browser` | `browser` 或 `static` |
| `--solver-module` | 无 | 外部插件模块路径 |
| `--artifacts` / `--results` | `artifacts` / `results` | 输出目录 |

---

## 11. 扩展与限制

- **新增 challenge 类型**：实现 `ChallengeSolver`，设 `kind`，`@register_solver`；
  爬虫的解析逻辑需要补一个对应的 `_parse_challenge` 分支（图片 URL/token/action）。
- **接打码平台**：实现 `CaptchaService` 的两个方法，在文本/滑块求解器失败分支调用；
  注意外发数据的授权与合规。
- **真实站点适配**：本 mock 的 CAPTCHA/滑块是可控难度，真实站点会用更强扭曲、
  行为轨迹、TLS 指纹与风控评分。生产使用前必须逐项过 9.5 的残留信号。
- **本实现不做**：登录态、验证码短信/邮箱、行为轨迹合成、TLS 指纹伪装、IP 轮换、
  分布式爬取。

---

## 12. 授权与 caveat

仅用于自有站点或书面授权范围内的测试；默认目标全部绑定 `127.0.0.1`，不包含任何
第三方地址。真实环境部署前请确认 robots/ToS、数据合规与打码平台外发边界。
