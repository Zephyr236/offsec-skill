#!/usr/bin/env python3
"""只读探测：验证“换租户域名”这一层绕过是否生效。

不做任何登录、不提交任何表单，只发 GET。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tavily_cf import config, flow, session  # noqa: E402
from tavily_cf.util import jdump  # noqa: E402


def fetch(http, url, **kw):
    try:
        r = http.get(url, timeout=25, **kw)
        return r
    except Exception as e:  # noqa: BLE001
        return e


def main() -> int:
    row = []
    http = session.make_session()

    # 1. 自定义域名（预期被 WAF 拦）
    r = fetch(http, f"https://{config.CUSTOM_AUTH_HOST}/", allow_redirects=False)
    if isinstance(r, Exception):
        row.append(("custom auth host", "ERR", str(r)[:80]))
    else:
        blocked = r.status_code in (403, 503) or "sorry, you have been blocked" in r.text.lower()
        row.append(("custom auth host", r.status_code, "WAF BLOCK" if blocked else "not blocked"))

    # 2. 租户域名（预期 200 登录页）
    try:
        http2 = session.make_session()
        fl = flow.start_flow(http2)
        r2 = http2.get(fl.tenant_url, allow_redirects=True, timeout=30)
        title = (re.findall(r"<title>(.*?)</title>", r2.text, re.S) or ["?"])[0].strip()
        sitekey = re.findall(r'data-captcha-sitekey="([^"]+)"', r2.text)
        row.append(("tenant login page", r2.status_code,
                    f"title={title!r} sitekey={sitekey[0] if sitekey else '-'}"))
        rewritten = fl.tenant_url
    except Exception as e:  # noqa: BLE001
        row.append(("tenant login page", "ERR", str(e)[:100]))
        rewritten = None

    # 3. 应用站
    r3 = fetch(http, config.APP_BASE + "/home")
    row.append(("app /home", getattr(r3, "status_code", "ERR"), ""))

    # 4. API 用量端点（预期 401 = 端点存在）
    try:
        import curl_cffi.requests as cr

        r4 = cr.get(config.API_BASE + "/usage",
                    headers={"Authorization": "Bearer tvly-invalid"},
                    impersonate="chrome", timeout=20)
        row.append(("api /usage", r4.status_code, "endpoint present" if r4.status_code == 401 else r4.text[:60]))
    except Exception as e:  # noqa: BLE001
        row.append(("api /usage", "ERR", str(e)[:80]))

    width = max(len(x[0]) for x in row)
    print(f"{'check'.ljust(width)}  HTTP   detail")
    print("-" * (width + 40))
    for name, status, detail in row:
        print(f"{name.ljust(width)}  {str(status):<5}  {detail}")

    print()
    if rewritten:
        print("改写后的登录 URL（前 120 字符）：")
        print("  " + rewritten[:120] + "…")
    print()
    print("预期：custom auth host = 403 WAF BLOCK；tenant login page = 200 且含 sitekey。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
