#!/usr/bin/env python3
"""本地 mock 验证 Turnstile 处理逻辑（不需要外网、不需要真实账号）。

覆盖：
  1. 自动等待 token（模拟 Turnstile 自动通过后写入 input[name=captcha]）；
  2. 坐标点击兜底（模拟必须点复选框才出 token）；
  3. 外部 token 注入（打码平台路径）；
  4. widget 矩形识别。

运行：python3 scripts/demo_mock_turnstile.py
"""
from __future__ import annotations

import http.server
import socket
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tavily_cf import browser, turnstile  # noqa: E402

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>mock turnstile</title>
<style>body{font-family:sans-serif;padding:40px}
#ulp-auth0-v2-captcha{width:322px;height:63px;border:1px solid #bbb;background:#fafafa;
  display:flex;align-items:center;padding-left:14px;box-sizing:border-box;cursor:pointer}
</style></head>
<body>
<form><div id="ulp-auth0-v2-captcha" data-captcha-sitekey="0xMOCKKEY"><span>Verify you are human</span></div>
<input type="hidden" name="captcha" value="">
<button type="submit">Continue</button></form>
<script>
window.turnstile = { getResponse: () => document.querySelector('input[name=captcha]').value || null };
const MODE = new URLSearchParams(location.search).get('mode') || 'auto';
const inp = document.querySelector('input[name=captcha]');
if (MODE === 'auto') {
  setTimeout(() => { inp.value = 'MOCK.AUTO.TOKEN'; }, 1200);
} else if (MODE === 'click') {
  document.querySelector('#ulp-auth0-v2-captcha').addEventListener('click', () => {
    inp.value = 'MOCK.CLICK.TOKEN';
  });
}
window.__events = [];
['input','change'].forEach(t => inp.addEventListener(t, () => window.__events.push(t)));
</script></body></html>
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main() -> int:
    port = free_port()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    profile = Path(tempfile.mkdtemp(prefix="t20-mock-profile-"))
    cp = browser.launch(profile, headless=True)
    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"[PASS] {name} {detail}")
        else:
            failed += 1
            print(f"[FAIL] {name} {detail}")

    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            b = browser.connect(pw, cp.cdp_url)
            ctx = b.contexts[0] if b.contexts else b.new_context()

            # 1) 自动通过
            page = ctx.new_page()
            page.goto(f"http://127.0.0.1:{port}/?mode=auto")
            token = turnstile.wait_for_token(page, timeout=8)
            check("auto token", token == "MOCK.AUTO.TOKEN", f"got={token!r}")

            # 2) widget 矩形
            rect = turnstile.widget_rect(page)
            check("widget rect", bool(rect) and rect["w"] > 100 and rect["h"] > 20,
                  str(rect))

            # 3) 外部注入 + 事件
            turnstile.inject_token(page, "SOLVER.TOKEN.XYZ")
            val = page.eval_on_selector('input[name=captcha]', "e => e.value")
            evt = page.evaluate("() => window.__events")
            check("inject token", val == "SOLVER.TOKEN.XYZ", f"value={val!r}")
            check("inject events", "input" in evt and "change" in evt, str(evt))

            # 4) 坐标点击
            page2 = ctx.new_page()
            page2.goto(f"http://127.0.0.1:{port}/?mode=click")
            page2.wait_for_timeout(300)
            r2 = turnstile.widget_rect(page2)
            turnstile.human_click(page2, r2)
            page2.wait_for_timeout(400)
            t2 = turnstile.get_token(page2)
            check("coordinate click", t2 == "MOCK.CLICK.TOKEN", f"got={t2!r}")

            b.close()
    finally:
        cp.close()
        srv.shutdown()

    print(f"\n结果：{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
